//! Read-only suppression computed against the same redb transaction as the answer.
//! No mutable secondary cache and no use of the caller's selected source subset.
use super::*;
use crate::{config::Config, scope::Scope};
use std::sync::atomic::{AtomicUsize, Ordering};

#[derive(Debug)]
pub(crate) struct Policy {
    scope: Option<Scope>,
    exempt: HashSet<String>,
    priorities: Vec<(String, i32)>,
}

impl Policy {
    pub(crate) fn load(config: &Config) -> Result<Option<Arc<Self>>> {
        if config.query_scope.is_none() && config.route_object_preference.is_empty() {
            return Ok(None);
        }
        let mut exempt = HashSet::new();
        let scope = if let Some(s) = &config.query_scope {
            ensure!(
                s.exempt_sources.iter().all(|s| config.sources.contains(s)),
                "unknown exempt query source"
            );
            exempt.clone_from(&s.exempt_sources);
            Some(Scope::compile(&s.prefixes, &s.asns)?)
        } else {
            None
        };
        let mut priorities = Vec::new();
        for (source, priority) in &config.route_object_preference {
            ensure!(
                config.sources.contains(source),
                "unknown route preference source"
            );
            priorities.push((source.clone(), *priority));
        }
        priorities.sort_unstable_by_key(|(_, value)| std::cmp::Reverse(*value));
        Ok(Some(Arc::new(Self {
            scope,
            exempt,
            priorities,
        })))
    }
    pub(crate) fn scope_enabled(&self, source: &str) -> bool {
        self.scope.is_some() && !self.exempt.contains(source)
    }
    pub(crate) fn priority(&self, source: &str) -> Option<i32> {
        self.priorities
            .iter()
            .find_map(|(name, n)| (name == source).then_some(*n))
    }
    /// A higher-ranked source can hide routes of this one.
    pub(super) fn suppressible(&self, source: &str) -> bool {
        self.priority(source)
            .is_some_and(|priority| self.priorities[0].1 > priority)
    }
    pub(super) fn scope_status(
        &self,
        source: &str,
        class: &str,
        key: &str,
    ) -> Result<&'static str> {
        let Some(scope) = &self.scope else {
            return Ok("in_scope");
        };
        if self.exempt.contains(source) {
            return Ok("in_scope");
        }
        let origin = match class {
            "route" | "route6" => {
                let (prefix, origin) = key.rsplit_once("AS").context("invalid route key")?;
                if scope.excludes_prefix(prefix)? {
                    return Ok("out_scope_prefix");
                }
                origin
            }
            "aut-num" => key.strip_prefix("AS").context("invalid ASN")?,
            _ => return Ok("in_scope"),
        };
        Ok(if scope.excludes_asn(origin.parse()?) {
            "out_scope_as"
        } else {
            "in_scope"
        })
    }
}

pub(crate) struct Pinned {
    policy: Arc<Policy>,
    transaction: Arc<ReadTransaction>,
    remaining: AtomicUsize,
    prefixes: std::sync::OnceLock<ReadTable<PrefixIndexKey, ()>>,
    pub(crate) include_scope: bool,
    pub(crate) include_suppressed: bool,
}
impl Pinned {
    pub(super) fn new(
        policy: Arc<Policy>,
        transaction: Arc<ReadTransaction>,
        include_scope: bool,
        include_suppressed: bool,
    ) -> Self {
        Self {
            policy,
            transaction,
            prefixes: Default::default(),
            remaining: AtomicUsize::new(2_000_000),
            include_scope,
            include_suppressed,
        }
    }
    /// For a scan of one whole source outside any query.
    pub(super) fn unbounded(mut self) -> Self {
        self.remaining = AtomicUsize::new(usize::MAX);
        self
    }
    fn charge(&self) -> Result<()> {
        check_query_deadline()?;
        self.remaining
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |v| v.checked_sub(1))
            .map_err(|_| QueryScanLimit)?;
        Ok(())
    }
    pub(crate) fn permits(
        &self,
        source: &str,
        class: &str,
        key: &str,
        skip_scope: bool,
        skip_pref: bool,
    ) -> Result<bool> {
        if !matches!(class, "route" | "route6" | "aut-num") {
            return Ok(true);
        }
        self.charge()?;
        if !skip_scope
            && !self.include_scope
            && self.policy.scope_status(source, class, key)? != "in_scope"
        {
            return Ok(false);
        }
        if skip_pref || self.include_suppressed || class == "aut-num" {
            return Ok(true);
        }
        self.preferred(source, class, key)
    }
    pub(super) fn preferred(&self, source: &str, class: &str, key: &str) -> Result<bool> {
        let Some(priority) = self.policy.priority(source) else {
            return Ok(true);
        };
        if self.policy.priorities[0].1 == priority {
            return Ok(true);
        }
        let (prefix, _) = key.rsplit_once("AS").context("invalid indexed route")?;
        let p = RoutePrefix::parse(class, prefix)?;
        let index = if let Some(table) = self.prefixes.get() {
            table
        } else {
            let table = super::leaf::read_table(&self.transaction, PREFIXES)?;
            self.prefixes.get_or_init(|| table)
        };
        for (higher, _) in self
            .policy
            .priorities
            .iter()
            .take_while(|(_, n)| *n > priority)
        {
            self.charge()?;
            let other = higher.as_str();
            // Any route starting inside this range is an exact, more-specific
            // or aligned covering route. The origin need not be the same.
            let lo = (other, class, p.network, 0u8, 0u32);
            let hi = (
                other,
                class,
                p.network | p.host_mask(p.length),
                p.width,
                u32::MAX,
            );
            if index.range(lo..=hi)?.next().transpose()?.is_some() {
                return Ok(false);
            }
            // Check the remaining possible ancestor starts. Do not confuse
            // an adjacent sibling with a covering route.
            for len in 0..p.length {
                let start = p.network_at(len);
                if start == p.network {
                    break;
                }
                self.charge()?;
                let lo = (other, class, start, len, 0u32);
                let hi = (other, class, start, len, u32::MAX);
                if index.range(lo..=hi)?.next().transpose()?.is_some() {
                    return Ok(false);
                }
            }
        }
        Ok(true)
    }
}

impl Store {
    pub(crate) fn with_query_policy(mut self, policy: Option<Arc<Policy>>) -> Self {
        self.query_policy = policy;
        self
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rpsl;

    fn records<'a>(source: &'a str, rows: &'a [&str]) -> impl Iterator<Item = Result<Object>> + 'a {
        rows.iter().map(move |r| {
            rpsl::parse(&format!("{r}\nsource: {source}\n")).map_err(anyhow::Error::msg)
        })
    }

    #[test]
    fn overlapping_preferences_use_pinned_global_sources_and_scope_is_independent() -> Result<()> {
        let d = tempfile::tempdir()?;
        let policy = Policy {
            scope: Some(Scope::compile(
                &["203.0.113.0/25".into()],
                &["64499-64501".into()],
            )?),
            exempt: HashSet::from(["RAW".into()]),
            priorities: vec![("HIGH".into(), 10), ("EQUAL".into(), 10), ("LOW".into(), 0)],
        };
        let store = Store::open(&d.path().join("db"))?.with_query_policy(Some(Arc::new(policy)));
        let lower = [
            "route: 192.0.2.128/25\norigin: AS64496\nmnt-by: RAW-MNT",
            "route6: 2001:db8::/32\norigin: AS64496",
            "route: 198.51.100.0/25\norigin: AS64496",
            "route: 203.0.113.0/24\norigin: AS64496",
            "aut-num: AS64500",
            "route: 198.51.100.128/25\norigin: AS64499",
        ];
        for source in ["LOW", "RAW"] {
            store.replace_source(source, records(source, &lower))?;
        }
        store.replace_source("EQUAL", records("EQUAL", &lower[..1]))?;
        store.replace_source(
            "HIGH",
            records(
                "HIGH",
                &[
                    "route: 192.0.2.0/24\norigin: AS64497",
                    "route6: 2001:db8:1234::/48\norigin: AS64497",
                    "route: 198.51.100.128/25\norigin: AS64499",
                ],
            ),
        )?;
        let sources = ["LOW".into()];
        let key = "192.0.2.128/25AS64496";
        let old = store.public_query_view()?;
        old.clone().run(|| -> Result<()> {
            assert!(store.first("route", key, &sources)?.is_none());
            assert!(store.exact(key, &sources, 1)?.is_empty());
            assert!(store.inverse("mnt-by", "RAW-MNT", &sources, 1)?.is_empty());
            assert!(
                store
                    .routes_at_prefix("route", "192.0.2.128/25", &sources, 1)?
                    .is_empty()
            );
            assert!(
                store
                    .origin_prefixes("route6", "AS64496", &sources, 99)?
                    .is_empty()
            );
            assert_eq!(
                store.origin_prefixes("route", "AS64496", &sources, 99)?,
                ["198.51.100.0/25"]
            );
            assert!(store.exact("AS64500", &sources, 2)?.is_empty());
            assert_eq!(store.exact("AS64500", &["RAW".into()], 2)?.len(), 1);
            assert_eq!(store.exact(key, &["EQUAL".into()], 2)?.len(), 1);
            assert_eq!(store.exact(key, &["RAW".into()], 2)?.len(), 1);
            Ok(())
        })?;
        store
            .selected_query_view(true, true, false)?
            .run(|| -> Result<()> {
                assert_eq!(store.exact("AS64500", &sources, 2)?.len(), 1);
                assert!(store.exact(key, &sources, 2)?.is_empty());
                Ok(())
            })?;
        store
            .selected_query_view(false, false, true)?
            .run(|| -> Result<()> {
                assert!(store.exact("AS64500", &sources, 2)?.is_empty());
                assert_eq!(store.exact(key, &sources, 2)?.len(), 1);
                Ok(())
            })?;
        store.replace_source("HIGH", records("HIGH", &["aut-num: AS64502"]))?;
        // EQUAL still overlaps, proving that all higher sources matter.
        assert!(
            store
                .public_query_view()?
                .run(|| store.exact(key, &sources, 1))?
                .is_empty()
        );
        store.replace_source("EQUAL", records("EQUAL", &["aut-num: AS64502"]))?;
        assert_eq!(
            store
                .public_query_view()?
                .run(|| store.exact(key, &sources, 1))?
                .len(),
            1
        );
        assert!(old.run(|| store.exact(key, &sources, 1))?.is_empty());
        Ok(())
    }
}
