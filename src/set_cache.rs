//! Bounded expansion results. Readers pin either the registry snapshot or,
//! for complete small public answers, the revision through cache lookup.
//! Values contain public members/prefixes, never redb guards.
use std::{
    collections::{HashMap, VecDeque},
    sync::{Arc, Mutex, RwLock},
};

use anyhow::Result;

use super::ResultBudget;
use crate::storage::{Store, check_query_deadline};

const MAX_ITEMS: usize = 512;
const MAX_BYTES: usize = 4 * 1024 * 1024;
const MAX_ENTRY: usize = 256 * 1024;
// A wire frame is copied as a single string. Reserve no more than a quarter
// of the existing cache for any one large origin, including key overhead.
const MAX_ORIGIN_ENTRY: usize = MAX_BYTES / 4;
const MAX_KEY: usize = 8192;

#[derive(Clone, Copy, Default, Debug, PartialEq, Eq)]
pub(crate) struct Revision {
    members: u64,
    routes: u64,
}

#[derive(Default)]
pub(crate) struct Changes {
    members: bool,
    routes: bool,
}

impl Changes {
    pub(crate) fn touch(&mut self, class: &str) {
        match class {
            "as-set" | "aut-num" => self.members = true,
            "route-set" | "route" | "route6" => self.routes = true,
            _ => {}
        }
    }
}

#[derive(Hash, Eq, PartialEq)]
pub(super) enum Mode {
    Members(bool),
    Root(String, Option<usize>),
    Routes(Option<bool>),
    Origin { ipv6: bool },
}

#[derive(Hash, Eq, PartialEq)]
pub(super) struct Key {
    name: String,
    sources: String,
    excluded: Vec<String>,
    mode: Mode,
}

struct Value {
    revision: Revision,
    depends_on_routes: bool,
    values: Arc<str>,
    count: usize,
    weight: usize,
}

#[derive(Default)]
struct Entries {
    lookups: u64,
    hits: u64,
    values: HashMap<Arc<Key>, Value>,
    order: VecDeque<Arc<Key>>,
    bytes: usize,
}

#[derive(Default)]
pub(crate) struct Cache {
    revision: RwLock<Revision>,
    entries: Mutex<Entries>,
}

pub(crate) struct Statistics {
    pub entries: usize,
    pub bytes: usize,
    pub hits: u64,
    pub misses: u64,
}

impl Cache {
    pub(crate) fn statistics(&self) -> Statistics {
        let entries = self.entries.lock().unwrap_or_else(|e| e.into_inner());
        Statistics {
            entries: entries.values.len(),
            bytes: entries.bytes,
            hits: entries.hits,
            misses: entries.lookups.saturating_sub(entries.hits),
        }
    }

    /// Opening a redb snapshot and observing its revisions must be indivisible
    /// with respect to publication. A concurrent commit skips caching instead
    /// of delaying a reader for the writer's fsync.
    pub(crate) fn snapshot<T>(
        &self,
        open: impl FnOnce() -> Result<T>,
    ) -> Result<(T, Option<Revision>)> {
        let guard = self.revision.try_read().ok();
        let snapshot = open()?;
        Ok((snapshot, guard.as_deref().copied()))
    }

    pub(crate) fn commit<T>(
        &self,
        changes: Changes,
        publish: impl FnOnce() -> Result<T>,
    ) -> Result<T> {
        if !changes.members && !changes.routes {
            return publish();
        }
        let mut revision = self.revision.write().unwrap_or_else(|e| e.into_inner());
        // A failed durability acknowledgement can have an indeterminate outcome.
        // Invalidate in either case and keep the write guard through publication.
        if changes.members {
            revision.members += 1;
        }
        if changes.routes {
            revision.routes += 1;
        }
        publish()
    }
}

fn string_bytes(values: &[String]) -> usize {
    size_of_val(values) + values.iter().map(String::len).sum::<usize>()
}

impl Key {
    fn build(
        sources: &[String],
        name: &str,
        excluded: &[String],
        mode: Mode,
    ) -> Option<(Self, usize)> {
        let root_size = match &mode {
            Mode::Root(root, _) => root.len(),
            _ => 0,
        };
        let bytes = size_of::<Key>()
            + root_size
            + name.len()
            + string_bytes(sources)
            + string_bytes(excluded);
        // Keep the same conservative weight. Source names are nonempty
        // and cannot contain the separator, so the encoding preserves order
        // and distinguishes every list without one allocation per name.
        if bytes > MAX_KEY || sources.iter().any(|s| s.is_empty() || s.contains('\0')) {
            return None;
        }
        Some((
            Self {
                name: name.into(),
                sources: sources.join("\0"),
                excluded: excluded.to_vec(),
                mode,
            },
            bytes,
        ))
    }
}

impl Entries {
    fn current(&self, key: &Key, revision: Revision) -> Option<&Value> {
        self.values.get(key).filter(|item| {
            item.revision.members == revision.members
                && (!item.depends_on_routes || item.revision.routes == revision.routes)
        })
    }
}

/// Only TCP !i can consume the entire cached answer without additional reads.
/// Match selected_query_view(false, false, false): diagnostic flags never
/// disable suppression for set expansion. Policy and ROV require a worker.
/// Misses, busy locks and large answers are counted only by the worker.
pub(crate) fn try_public_members(
    store: &Store,
    sources: &[String],
    name: &str,
    recursive: bool,
    excluded: &[String],
) -> Option<Arc<str>> {
    if store.rpki_rov_filter
        || store.query_policy.is_some()
        || sources.len() > 64
        || excluded.len() > 64
    {
        return None;
    }
    let (key, _) = Key::build(sources, name, excluded, Mode::Members(recursive))?;
    // The revision guard excludes commit until the immutable answer is pinned.
    // Neither guard is held during formatting or socket writes.
    let revision = store.set_cache.revision.try_read().ok()?;
    let mut entries = store.set_cache.entries.try_lock().ok()?;
    let item = entries.current(&key, *revision)?;
    if item.count > 256 || item.values.len() >= 4096 {
        return None;
    }
    let packed = item.values.clone();
    entries.lookups = entries.lookups.saturating_add(1);
    entries.hits = entries.hits.saturating_add(1);
    Some(packed)
}

pub(super) struct Request<'a> {
    cache: &'a Cache,
    key: Key,
    revision: Revision,
    key_bytes: usize,
}

impl<'a> Request<'a> {
    pub(super) fn new(
        store: &'a Store,
        sources: &[String],
        name: &str,
        excluded: &[String],
        mode: Mode,
    ) -> Option<Self> {
        let revision = store.set_revision()?;
        let (key, key_bytes) = Key::build(sources, name, excluded, mode)?;
        Some(Self {
            cache: &store.set_cache,
            key,
            revision,
            key_bytes,
        })
    }

    fn packed(&self) -> Result<Option<(Arc<str>, usize)>> {
        check_query_deadline()?;
        let mut entries = self.cache.entries.lock().unwrap_or_else(|e| e.into_inner());
        entries.lookups = entries.lookups.saturating_add(1);
        let Some(item) = entries.current(&self.key, self.revision) else {
            return Ok(None);
        };
        let hit = (item.values.clone(), item.count);
        entries.hits = entries.hits.saturating_add(1);
        Ok(Some(hit))
    }

    pub(super) fn lookup(&self, budget: Option<&ResultBudget>) -> Result<Option<Vec<String>>> {
        let Some((result, count)) = self.packed()? else {
            return Ok(None);
        };
        let mut output = Vec::with_capacity(count);
        for value in result.split('\0') {
            check_query_deadline()?;
            if let Some(budget) = budget {
                if matches!(self.key.mode, Mode::Routes(_)) {
                    budget.charge_route(value.len() + 1)?;
                } else {
                    budget.charge(value.len() + 1)?;
                }
            }
            output.push(value.to_owned());
        }
        Ok(Some(output))
    }

    pub(super) fn publish(self, values: &[String], depends_on_routes: bool) {
        // Reject oversized results before walking a multi-million-prefix list.
        if values.is_empty() || values.len() > MAX_ENTRY {
            return;
        }
        // A single packed allocation avoids retaining one heap object per
        // prefix. Keep the byte cap independent of the member count.
        let mut weight = self.key_bytes + size_of::<Value>() + 128;
        for value in values {
            weight += value.len() + 1;
            if weight > MAX_ENTRY || value.contains('\0') {
                return;
            }
        }
        self.insert(
            values.join("\0").into(),
            values.len(),
            weight,
            depends_on_routes,
        );
    }

    fn insert(self, values: Arc<str>, count: usize, weight: usize, depends_on_routes: bool) {
        let value = Value {
            revision: self.revision,
            depends_on_routes,
            values,
            count,
            weight,
        };
        let key = Arc::new(self.key);
        let mut entries = self.cache.entries.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(previous) = entries.values.remove(&key) {
            entries.bytes -= previous.weight;
            entries.order.retain(|k| k != &key);
        }
        while entries.values.len() >= MAX_ITEMS || entries.bytes + weight > MAX_BYTES {
            let oldest = entries.order.pop_front().expect("cache FIFO entry");
            entries.bytes -= entries.values.remove(&oldest).expect("cached value").weight;
        }
        entries.bytes += weight;
        entries.order.push_back(key.clone());
        entries.values.insert(key, value);
    }
}

/// Only WHOIS consumes this representation. Keep the complete wire frame
/// under the existing byte and entry limits.
/// A policy or ROV decision can change independently of registry revisions.
pub(crate) fn origin_reply(
    store: &Store,
    sources: &[String],
    origin: &str,
    ipv6: bool,
    load: impl FnOnce() -> Result<(String, usize)>,
) -> Result<String> {
    let cache = if sources.len() > 1 && !store.rpki_rov_filter && store.query_policy.is_none() {
        Request::new(store, sources, origin, &[], Mode::Origin { ipv6 })
    } else {
        None
    };
    if let Some(request) = &cache
        && let Some((reply, _)) = request.packed()?
    {
        crate::storage::charge_reply(0, reply.len())?;
        return Ok(reply.to_string());
    }
    let (reply, count) = load()?;
    // Tiny queries already have point caching. A scan through unrelated
    // ASNs should not evict more expensive recursive expansions.
    if let Some(request) = cache
        && reply.len() >= 4096
    {
        let weight = request.key_bytes + size_of::<Value>() + 128 + reply.len();
        if weight <= MAX_ORIGIN_ENTRY {
            request.insert(Arc::from(reply.as_str()), count, weight, true);
        }
    }
    Ok(reply)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rpsl::parse_snapshot;
    use crate::sets::{LimitExceeded, members, routes_for_as_set_with_budget};

    fn records(text: &[&str]) -> Vec<Result<crate::rpsl::Object>> {
        text.iter()
            .map(|r| parse_snapshot(&format!("{r}\nsource: TEST\n")).map_err(anyhow::Error::msg))
            .collect()
    }

    #[test]
    fn packed_source_keys_preserve_boundaries_and_priority() {
        let key = |names: &[&str]| {
            let names = names.iter().map(|s| s.to_string()).collect::<Vec<_>>();
            Key::build(&names, "AS-TEST", &[], Mode::Members(true)).map(|(key, _)| key)
        };
        let first = key(&["A", "BC"]).unwrap();
        assert!(first != key(&["AB", "C"]).unwrap());
        assert!(first != key(&["BC", "A"]).unwrap());
        assert!(key(&["A\0BC"]).is_none());
        assert!(key(&[""]).is_none());
    }

    #[test]
    fn packed_origin_frames_obey_the_shared_memory_limit() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let store = Store::open(&dir.path().join("test.redb"))?;
        let sources = ["AA".to_owned(), "BB".to_owned()];
        store.public_query_view()?.run(|| -> Result<()> {
            let frame = |origin: &str, size| {
                origin_reply(&store, &sources, origin, false, || {
                    Ok(("x".repeat(size), 1))
                })
            };
            frame("AS1", 4095)?;
            frame("AS2", MAX_ORIGIN_ENTRY)?;
            assert_eq!(store.set_cache.statistics().entries, 0);
            let size = MAX_ORIGIN_ENTRY - 4096;
            for asn in 3..=7 {
                frame(&format!("AS{asn}"), size)?;
            }
            assert_eq!(frame("AS7", 0)?.len(), size);
            assert!(frame("AS3", 0)?.is_empty());
            let stats = store.set_cache.statistics();
            assert_eq!((stats.entries, stats.hits), (4, 1));
            assert!(stats.bytes <= MAX_BYTES);
            Ok(())
        })
    }

    #[test]
    fn public_member_hits_require_current_unfiltered_uncontended_answers() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let store = Store::open(&dir.path().join("test.redb"))?;
        let sources = ["TEST".to_owned()];
        let hit = |store: &Store| try_public_members(store, &sources, "AS-FOO", true, &[]);
        store.replace_source(
            "TEST",
            records(&["as-set: AS-FOO\nmembers: AS64496, AS64497"]),
        )?;
        assert!(hit(&store).is_none());
        let before = store.public_query_view()?;
        before.run(|| members(&store, &sources, "AS-FOO", true, &[]))?;
        assert_eq!(hit(&store).as_deref(), Some("AS64496\0AS64497"));
        assert!(try_public_members(&store, &sources, "AS-FOO", false, &[]).is_none());
        assert!(try_public_members(&store, &sources, "AS-FOO", true, &["AS-X".into()]).is_none());
        assert!(try_public_members(&store, &["B".into()], "AS-FOO", true, &[]).is_none());
        {
            let _entries = store.set_cache.entries.lock().unwrap();
            assert!(hit(&store).is_none());
        }
        {
            let _commit = store.set_cache.revision.write().unwrap();
            assert!(hit(&store).is_none());
        }
        let stats = store.set_cache.statistics();
        assert_eq!((stats.hits, stats.misses), (1, 1));
        store.replace_source("TEST", records(&["as-set: AS-FOO\nmembers: AS64498"]))?;
        assert!(hit(&store).is_none());
        before.run(|| members(&store, &sources, "AS-FOO", true, &[]))?;
        assert!(hit(&store).is_none());
        store
            .public_query_view()?
            .run(|| members(&store, &sources, "AS-FOO", true, &[]))?;
        assert_eq!(hit(&store).as_deref(), Some("AS64498"));
        let config: crate::config::Config = toml::from_str(
            r#"database = "test.redb"
               sources = ["TEST"]
               listen = "127.0.0.1:0"
               max_connections = 1
               io_timeout_seconds = 5
               max_snapshot_bytes = 4096
               route_object_preference.TEST = 1"#,
        )?;
        let policy = crate::storage::policy::Policy::load(&config)?;
        let store = store.with_query_policy(policy);
        assert!(hit(&store).is_none());
        let store = store.with_query_policy(None);
        assert!(hit(&store.with_rpki_filter(true)).is_none());
        Ok(())
    }

    #[test]
    fn public_member_probe_leaves_oversized_hits_for_the_worker() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let store = Store::open(&dir.path().join("test.redb"))?;
        let sources = ["TEST".to_owned()];
        store.public_query_view()?.run(|| -> Result<()> {
            for values in [vec!["x".repeat(4096)], vec!["x".to_owned(); 257]] {
                let make =
                    || Request::new(&store, &sources, "AS-FOO", &[], Mode::Members(false)).unwrap();
                make().publish(&values, false);
                assert!(try_public_members(&store, &sources, "AS-FOO", false, &[]).is_none());
                assert_eq!(make().lookup(None)?, Some(values));
            }
            Ok(())
        })?;
        let stats = store.set_cache.statistics();
        assert_eq!((stats.hits, stats.misses), (2, 0));
        Ok(())
    }

    #[test]
    fn pinned_views_and_live_reconciliation_do_not_cross_epochs() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let store = Store::open(&dir.path().join("test.redb"))?;
        let sources = ["TEST".to_owned()];
        let root = "as-set: AS-FOO\nmembers: AS64496";
        let a = "route: 192.0.2.0/24\norigin: AS64496";
        let b = "route: 198.51.100.0/24\norigin: AS64496";
        store.replace_source("TEST", records(&[root, a]))?;
        let before = store.query_view()?;
        let query = || routes_for_as_set_with_budget(&store, &sources, "AS-FOO", None, &[], None);
        before.run(|| -> Result<()> {
            assert_eq!(members(&store, &sources, "AS-FOO", true, &[])?, ["AS64496"]);
            assert_eq!(query()?, ["192.0.2.0/24"]);
            let budget = Arc::new(ResultBudget::new(0, 0));
            assert!(
                routes_for_as_set_with_budget(&store, &sources, "AS-FOO", None, &[], Some(budget))
                    .unwrap_err()
                    .is::<LimitExceeded>()
            );
            Ok(())
        })?;
        store.reconcile_snapshot("TEST", records(&[root, b]))?;
        let after = store.query_view()?;
        after.run(|| -> Result<()> {
            let lookup = |mode| {
                Request::new(&store, &sources, "AS-FOO", &[], mode)
                    .unwrap()
                    .lookup(None)
            };
            assert!(lookup(Mode::Members(true))?.is_some());
            assert!(lookup(Mode::Members(false))?.is_none());
            assert!(lookup(Mode::Routes(None))?.is_none());
            assert_eq!(query()?, ["198.51.100.0/24"]);
            Ok(())
        })?;
        // An old calculation finishing late cannot poison newer views.
        assert_eq!(before.run(query)?, ["192.0.2.0/24"]);
        assert_eq!(after.run(query)?, ["198.51.100.0/24"]);
        assert!(
            store
                .replace_source("TEST", records(&[root, root]))
                .is_err()
        );
        assert_eq!(store.query_view()?.run(query)?, ["198.51.100.0/24"]);
        store.replace_source("TEST", records(&["as-set: AS-FOO\nmembers: AS64497", b]))?;
        assert!(store.query_view()?.run(query)?.is_empty());
        assert_eq!(after.run(query)?, ["198.51.100.0/24"]);
        Ok(())
    }

    #[test]
    fn cache_keys_include_priority_scope_and_budget_bounds() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let store = Store::open(&dir.path().join("test.redb"))?;
        let sources = ["A".into(), "B".into()];
        store.query_view()?.run(|| -> Result<()> {
            let make = |name: &str| {
                Request::new(&store, &sources, name, &[], Mode::Members(true)).unwrap()
            };
            make("AS-FOO").publish(&["AS1".into()], false);
            assert!(
                Request::new(
                    &store,
                    &["B".into(), "A".into()],
                    "AS-FOO",
                    &[],
                    Mode::Members(true)
                )
                .unwrap()
                .lookup(None)?
                .is_none()
            );
            assert!(
                Request::new(
                    &store,
                    &sources,
                    "AS-FOO",
                    &["AS-CHILD".into()],
                    Mode::Members(true)
                )
                .unwrap()
                .lookup(None)?
                .is_none()
            );
            assert!(
                Request::new(
                    &store,
                    &sources,
                    "AS-FOO",
                    &[],
                    Mode::Root("A".into(), Some(1))
                )
                .unwrap()
                .lookup(None)?
                .is_none()
            );
            make("large").publish(&["x".repeat(MAX_ENTRY)], true);
            assert!(make("large").lookup(None)?.is_none());
            for i in 0..MAX_ITEMS + 1 {
                make(&i.to_string()).publish(&["AS1".into()], false);
            }
            assert!(make("AS-FOO").lookup(None)?.is_none());
            let entries = store.set_cache.entries.lock().unwrap();
            assert_eq!(entries.values.len(), MAX_ITEMS);
            assert!(entries.bytes <= MAX_BYTES);
            Ok(())
        })
    }
}
