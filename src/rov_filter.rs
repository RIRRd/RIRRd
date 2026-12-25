//! Route-origin visibility for public query snapshots only.
//! One validator and one scan allowance span every alias and set expansion.

use std::{
    collections::HashSet,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
};

use anyhow::{Context, Result, ensure};

use crate::{
    rpki::Snapshot,
    storage::{QueryScanLimit, check_query_deadline},
};

const MAX_ROUTE_CHECKS: usize = 2_000_000;

#[derive(Debug)]
pub(crate) struct Unavailable;
impl std::fmt::Display for Unavailable {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("RPKI validation unavailable")
    }
}
impl std::error::Error for Unavailable {}

#[derive(Clone, Default)]
pub(crate) struct Visibility(
    Option<Arc<Filter>>,
    pub(crate) Option<Arc<crate::storage::policy::Pinned>>,
);

struct Filter {
    snapshot: Option<Arc<Snapshot>>,
    // Always visible, even without a validator view.
    excluded: Arc<HashSet<String>>,
    checks: AtomicUsize,
    limit: usize,
}

impl Visibility {
    pub fn filtered(snapshot: Option<Arc<Snapshot>>, excluded: Arc<HashSet<String>>) -> Self {
        Self(
            Some(Arc::new(Filter {
                snapshot,
                excluded,
                checks: AtomicUsize::new(0),
                limit: MAX_ROUTE_CHECKS,
            })),
            None,
        )
    }

    /// As `filtered`, for a scan of one whole source outside any query.
    pub fn complete(snapshot: Option<Arc<Snapshot>>, excluded: Arc<HashSet<String>>) -> Self {
        Self(
            Some(Arc::new(Filter {
                snapshot,
                excluded,
                checks: AtomicUsize::new(0),
                limit: usize::MAX,
            })),
            None,
        )
    }

    pub(crate) fn unrestricted(&self) -> bool {
        self.0.is_none() && self.1.is_none()
    }

    pub fn object_at(&self, source: &str, class: &str, key: &str) -> Result<bool> {
        self.selected(source, class, key, false, false, false)
    }
    pub fn selected(
        &self,
        source: &str,
        class: &str,
        key: &str,
        scope: bool,
        pref: bool,
        rov: bool,
    ) -> Result<bool> {
        if let Some(filter) = &self.1
            && !filter.permits(source, class, key, scope, pref)?
        {
            return Ok(false);
        }
        if rov {
            // An explicit status selection still needs every status.
            if let Some(filter) = &self.0
                && matches!(class, "route" | "route6")
                && !filter.excluded.contains(source)
            {
                ensure!(filter.snapshot.is_some(), Unavailable);
            }
            return Ok(true);
        }
        self.object(source, class, key)
    }
    pub fn route_at(&self, source: &str, class: &str, prefix: &str, origin: &str) -> Result<bool> {
        if let Some(filter) = &self.1 {
            let key = format!("{prefix}AS{}", origin.strip_prefix("AS").unwrap_or(origin));
            if !filter.permits(source, class, &key, false, false)? {
                return Ok(false);
            }
        }
        self.route(source, prefix, origin)
    }
    pub fn require_snapshot(&self) -> Result<()> {
        // With exempt sources the answer depends on each candidate, and any
        // other source still fails there.
        if let Some(filter) = &self.0
            && filter.excluded.is_empty()
        {
            ensure!(filter.snapshot.is_some(), Unavailable);
        }
        Ok(())
    }

    fn route(&self, source: &str, prefix: &str, origin: &str) -> Result<bool> {
        let Some(filter) = &self.0 else {
            return Ok(true);
        };
        filter.permits(source, prefix, origin.strip_prefix("AS").unwrap_or(origin))
    }

    fn object(&self, source: &str, class: &str, key: &str) -> Result<bool> {
        let Some(filter) = &self.0 else {
            return Ok(true);
        };
        if !matches!(class, "route" | "route6") {
            return Ok(true);
        }
        let (prefix, origin) = key.rsplit_once("AS").context("invalid indexed route")?;
        filter.permits(source, prefix, origin)
    }
}

impl Filter {
    fn permits(&self, source: &str, prefix: &str, origin: &str) -> Result<bool> {
        check_query_deadline()?;
        if self.excluded.contains(source) {
            return Ok(true);
        }
        let validator = self.snapshot.as_ref().ok_or(Unavailable)?;
        // Charge even rejected candidates before deduplication or the output
        // limit. A suppressed run cannot turn a small lookup into a full scan.
        ensure!(
            self.checks.fetch_add(1, Ordering::Relaxed) < self.limit,
            QueryScanLimit
        );
        match validator.status(prefix, origin.parse()?) {
            Some("valid" | "not_found") => Ok(true),
            Some("invalid") => Ok(false),
            _ => Err(Unavailable.into()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::storage::{InverseFilter, PrefixMatch, Store};
    use crate::{rpki, rpsl, sets};

    fn snapshot(directory: &std::path::Path, origin: u32) -> Result<Arc<Snapshot>> {
        let path = directory.join("test.json");
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)?
            .as_secs();
        let roas = [("192.0.2.0/24",24), ("203.0.113.0/24",24), ("2001:db8::/32",48)]
            .map(|(prefix, max)| serde_json::json!({"prefix":prefix,"asn":origin,"maxLength":max,"ta":"test"}));
        std::fs::write(
            &path,
            serde_json::json!({"metadata":{"generated":now},"roas":roas}).to_string(),
        )?;
        let cfg = toml::from_str(&format!("export = {:?}", path.to_str().unwrap()))?;
        Ok(Arc::new(rpki::read_snapshot(&cfg)?))
    }

    fn fixture(directory: &std::path::Path, enabled: bool) -> Result<Store> {
        populate(
            Store::open(&directory.join("test.redb"))?,
            directory,
            enabled,
        )
    }

    fn populate(store: Store, directory: &std::path::Path, enabled: bool) -> Result<Store> {
        let store = store.with_rpki(true).with_rpki_filter(enabled);
        let records = [
            "route: 192.0.2.0/24\norigin: AS64496\nmnt-by: DEMO-MNT\nmember-of: RS-ROUTES",
            "route: 192.0.2.0/24\norigin: AS64497\nmnt-by: DEMO-MNT",
            "route: 192.0.2.0/25\norigin: AS64497",
            "route: 198.51.100.0/24\norigin: AS64496\nmnt-by: DEMO-MNT\nmember-of: RS-ROUTES",
            "route: 203.0.113.0/24\norigin: AS64496",
            "route: 203.0.112.0/23\norigin: AS64496",
            "route6: 2001:db8::/32\norigin: AS64496",
            "route6: 2001:db9::/32\norigin: AS64496",
            "aut-num: AS64496",
            "as-set: AS-ROOT\nmembers: AS-CHILD",
            "as-set: AS-CHILD\nmembers: AS64496",
            "route-set: RS-ROUTES\nmbrs-by-ref: ANY",
        ];
        store.replace_source(
            "TEST",
            records
                .map(|r| rpsl::parse(&format!("{r}\nsource: TEST\n")).map_err(anyhow::Error::msg)),
        )?;
        store.publish_rpki(Some(snapshot(directory, 64497)?));
        Ok(store)
    }

    const BAD: &str = "192.0.2.0/24AS64496";
    const GOOD: &str = "192.0.2.0/24AS64497";

    #[test]
    fn rov_filter_precedes_limits_and_every_public_route_access_path() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let store = fixture(dir.path(), true)?;
        let sources = ["TEST".into()];
        let view = store.public_query_view()?;
        view.run(|| -> Result<()> {
            assert!(store.first("route", BAD, &sources)?.is_none());
            assert!(store.exact(BAD, &sources, 1)?.is_empty());
            assert_eq!(
                store.exact_objects(&[BAD.into(), GOOD.into()], &sources, &["route".into()], 1)?[0]
                    .key,
                GOOD
            );
            assert_eq!(
                store.inverse("mnt-by", "DEMO-MNT", &sources, 1)?[0].key,
                GOOD
            );
            let unknown = "198.51.100.0/24AS64496";
            assert_eq!(
                store.inverse("origin", "AS64496", &sources, 1)?[0].key,
                unknown
            );
            let filter = InverseFilter {
                field: "mnt-by",
                values: vec!["DEMO-MNT".into()],
            };
            assert_eq!(
                store.filtered_objects(None, &sources, &[], &[filter], 1)?[0].key,
                GOOD
            );
            assert_eq!(
                store.filtered_objects_rpki(
                    Some(&[BAD.into()]),
                    &sources,
                    &[],
                    &[],
                    &["invalid".into()],
                    1
                )?[0]
                    .key,
                BAD
            );
            assert_eq!(
                store.routes_at_prefix("route", "192.0.2.0/24", &sources, 1)?[0].key,
                GOOD
            );
            let closest = store.routes_matching_prefix(
                "route",
                "203.0.113.0/25",
                PrefixMatch::ClosestCovering,
                &sources,
                1,
            )?;
            assert_eq!(closest[0].key, "203.0.112.0/23AS64496");
            let all = store.routes_matching_prefix(
                "route",
                "203.0.113.0/25",
                PrefixMatch::AllCovering,
                &sources,
                1,
            )?;
            assert_eq!(all, closest);
            assert!(
                store
                    .routes_matching_prefix(
                        "route",
                        "192.0.2.0/24",
                        PrefixMatch::MoreSpecific,
                        &sources,
                        10
                    )?
                    .is_empty()
            );
            assert_eq!(
                store.origin_prefixes("route", "AS64496", &sources, 1)?,
                ["198.51.100.0/24"]
            );
            assert_eq!(
                store.origin_prefixes("route6", "AS64496", &sources, 1)?,
                ["2001:db9::/32"]
            );
            assert_eq!(
                store.object_keys("TEST", "route", None, 1)?,
                (vec![GOOD.into()], true)
            );
            assert_eq!(
                store.object_keys("TEST", "route", Some(GOOD), 1)?,
                (vec![unknown.into()], true)
            );
            assert_eq!(
                sets::members(&store, &sources, "RS-ROUTES", true, &[])?,
                ["198.51.100.0/24"]
            );
            assert_eq!(
                sets::members(&store, &sources, "RS-ROUTES", false, &[])?,
                ["198.51.100.0/24"]
            );
            Ok(())
        })?;
        // The same stored registration remains visible to maintenance and exports.
        assert_eq!(store.exact(BAD, &sources, 1)?[0].key, BAD);
        assert_eq!(
            store.query_view()?.run(|| store.exact(BAD, &sources, 1))?[0].key,
            BAD
        );
        let mut bytes = Vec::new();
        assert_eq!(store.export_source("TEST", &mut bytes)?, 12);
        assert!(String::from_utf8(bytes)?.contains("route: 192.0.2.0/24\norigin: AS64496"));
        assert_eq!(store.verify()?, 12);
        Ok(())
    }

    #[test]
    fn origin_projection_rechecks_visibility_on_a_warm_reader() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let native = fixture(dir.path(), true)?;
        check_origin_projection(&native, dir.path())?;
        let compact = Store::open_compact(&dir.path().join("compact.redb"))?;
        check_origin_projection(&populate(compact, dir.path(), true)?, dir.path())
    }

    fn check_origin_projection(store: &Store, directory: &std::path::Path) -> Result<()> {
        let sources = ["TEST".into()];
        let origins = || store.origins_at_prefix("route", "192.0.2.0/24", &sources, 2);
        let raw = store.query_view()?;
        assert_eq!(raw.run(origins)?, ["AS64496", "AS64497"]);
        let old = store.public_query_view()?;
        assert_eq!(
            old.run(|| store.origins_at_prefix("route", "192.0.2.0/24", &sources, 1))?,
            ["AS64497"]
        );
        store.publish_rpki(Some(snapshot(directory, 64496)?));
        let current = store.public_query_view()?;
        assert_eq!(current.run(origins)?, ["AS64496"]);
        store.publish_rpki(None);
        let missing = store.public_query_view()?;
        assert!(missing.run(origins).unwrap_err().is::<Unavailable>());
        assert_eq!(old.run(origins)?, ["AS64497"]);
        assert_eq!(current.run(origins)?, ["AS64496"]);
        assert_eq!(raw.run(origins)?, ["AS64496", "AS64497"]);
        Ok(())
    }

    #[test]
    fn rov_filter_uses_one_validator_and_never_reuses_unfiltered_set_results() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let store = fixture(dir.path(), true)?;
        let sources = ["TEST".into()];
        let routes = || sets::routes_for_as_set(&store, &sources, "AS-ROOT", Some(false), &[]);
        let all = store.query_view()?.run(routes)?;
        assert_eq!(all.len(), 4);
        let old = store.public_query_view()?;
        let visible = old.run(routes)?;
        assert_eq!(visible, ["198.51.100.0/24", "203.0.112.0/23"]);
        store.publish_rpki(Some(snapshot(dir.path(), 64496)?));
        assert_eq!(store.public_query_view()?.run(routes)?, all);
        assert_eq!(old.run(routes)?, visible);
        store.publish_rpki(None);
        let missing = store.public_query_view()?;
        assert!(missing.run(routes).unwrap_err().is::<Unavailable>());
        assert!(
            missing
                .run(|| store.origin_prefixes("route", "AS100", &sources, 1))
                .unwrap_err()
                .is::<Unavailable>()
        );
        assert_eq!(
            missing
                .run(|| store.first("aut-num", "AS64496", &sources))?
                .unwrap()
                .key,
            "AS64496"
        );
        assert_eq!(old.run(routes)?, visible);
        assert_eq!(store.query_view()?.run(routes)?, all);
        store.publish_rpki(Some(snapshot(dir.path(), 64497)?));
        assert_eq!(store.public_query_view()?.run(routes)?, visible);
        Ok(())
    }

    #[test]
    fn disabled_rov_filter_retains_report_only_and_scans_are_shared_when_enabled() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let store = fixture(dir.path(), false)?;
        let sources = ["TEST".into()];
        assert_eq!(
            store
                .public_query_view()?
                .run(|| store.exact(BAD, &sources, 1))?
                .len(),
            1
        );
        let visibility = Visibility::filtered(store.current_rpki(), Default::default());
        visibility
            .0
            .as_ref()
            .unwrap()
            .checks
            .store(MAX_ROUTE_CHECKS - 1, Ordering::Relaxed);
        assert!(!visibility.object("TEST", "route", BAD)?);
        assert!(
            visibility
                .clone()
                .object("TEST", "route", GOOD)
                .unwrap_err()
                .is::<QueryScanLimit>()
        );
        assert!(visibility.object("TEST", "person", "AB1-TEST")?);
        store.publish_rpki(None);
        assert_eq!(
            store
                .public_query_view()?
                .run(|| store.exact(BAD, &sources, 1))?
                .len(),
            1
        );
        Ok(())
    }

    #[test]
    fn excluded_sources_are_never_validated_in_queries_or_status() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let store = fixture(dir.path(), true)?.with_rpki_excluded(HashSet::from(["LAB".into()]));
        let copy = "route: 192.0.2.0/24\norigin: AS64496\nmnt-by: DEMO-MNT\nsource: LAB\n";
        store.replace_source("LAB", [rpsl::parse(copy).map_err(anyhow::Error::msg)])?;
        let (normal, exempt) = (["TEST".to_owned()], ["LAB".to_owned()]);
        let both = [normal[0].clone(), exempt[0].clone()];
        let check = || -> Result<()> {
            let found = store.first("route", BAD, &both)?.context("exempt route")?;
            assert_eq!(found.source, "LAB");
            assert_eq!(
                store.inverse("mnt-by", "DEMO-MNT", &exempt, 9)?,
                std::slice::from_ref(&found)
            );
            assert_eq!(
                store.origin_prefixes("route", "AS64496", &exempt, 9)?,
                ["192.0.2.0/24"]
            );
            let status = |source| store.rpki_status(source, "route", BAD);
            assert_eq!(status("LAB"), Some("not_found"));
            // The filter argument and the reported status agree.
            let pick = |state: &str| {
                let states = [state.to_owned()];
                store.filtered_objects_rpki(Some(&[BAD.into()]), &exempt, &[], &[], &states, 9)
            };
            assert_eq!(pick("not_found")?, [found]);
            assert!(pick("invalid")?.is_empty());
            Ok(())
        };
        store.public_query_view()?.run(|| {
            check()?;
            assert!(store.first("route", BAD, &normal)?.is_none());
            assert_eq!(store.rpki_status("TEST", "route", BAD), Some("invalid"));
            anyhow::Ok(())
        })?;
        // Only sources which need the validator fail without it.
        store.publish_rpki(None);
        store.public_query_view()?.run(|| {
            assert_eq!(store.first("route", BAD, &exempt)?.unwrap().source, "LAB");
            let missing = [
                store.first("route", BAD, &both).unwrap_err(),
                store
                    .filtered_objects_rpki(
                        Some(&[BAD.into()]),
                        &normal,
                        &[],
                        &[],
                        &["not_found".into()],
                        9,
                    )
                    .unwrap_err(),
            ];
            assert!(missing.iter().all(|e| e.is::<Unavailable>()));
            anyhow::Ok(())
        })
    }
}
