use super::{ExactFields, Identity, QueryView, Store, compact::tables::Guard, policy};
use anyhow::{Context, Result};

impl QueryView {
    // Pin the decoded page so eviction by unrelated parallel tests cannot
    // turn an expected weak-reference hit into a legitimate cache miss.
    pub(crate) fn pin_exact_for_test(&self, id: Identity<'_>) -> Result<Guard<'_, &'static str>> {
        self.tables
            .objects
            .get()
            .context("object table not open")?
            .get(id)?
            .context("missing object")
    }
}

#[test]
fn cached_exact_matches_only_the_current_first_source() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let store = Store::open_compact(&dir.path().join("registry.redb"))?;
    let record = |asn: u32, marker: &str| {
        crate::rpsl::parse(&format!(
            "aut-num: AS{asn}\nremarks: {marker}\nsource: TEST\n"
        ))
        .map_err(anyhow::Error::msg)
    };
    let sources = ["TEST".into(), "OTHER".into()];
    let lookup = |store: &Store| store.first("aut-num", "AS64496", &sources);
    let cached = |store: &Store| store.try_cached_first("aut-num", "AS64496", &sources);
    store.replace_source("TEST", [record(64496, "original"), record(64498, "last")])?;
    let old = store.public_query_view()?;
    assert_eq!(cached(&store), None);
    let original = old.run(|| lookup(&store))?;
    let _guard = old.pin_exact_for_test(("TEST", "aut-num", "AS64496"))?;
    assert_eq!(cached(&store), original);
    assert_eq!(
        store.try_cached_first("aut-num", "AS64498", &sources),
        old.run(|| store.first("aut-num", "AS64498", &sources))?
    );
    assert_eq!(store.try_cached_first("aut-num", "AS64497", &sources), None);
    assert_eq!(store.try_cached_first("as-set", "AS64496", &sources), None);
    assert_eq!(
        store.try_cached_first("aut-num", "AS64496", &["OTHER".into(), "TEST".into()]),
        None
    );
    {
        let _publishing = store.shared_read.write().unwrap();
        assert_eq!(cached(&store), None);
    }
    let store = store.with_rpki_filter(true);
    assert_eq!(cached(&store), None);
    let config = toml::from_str(
        r#"
        database = "registry.redb"
        sources = ["TEST"]
        listen = "127.0.0.1:0"
        max_connections = 8
        io_timeout_seconds = 2
        max_snapshot_bytes = 4194304
        [query_scope]
        asns = ["64496"]
        prefixes = []
        "#,
    )?;
    let store = store
        .with_rpki_filter(false)
        .with_query_policy(policy::Policy::load(&config)?);
    assert_eq!(cached(&store), None);
    let store = store.with_query_policy(None);
    assert_eq!(cached(&store), original);
    store.replace_source("TEST", [record(64496, "changed"), record(64498, "last")])?;
    assert_eq!(cached(&store), None);
    let current = store.public_query_view()?;
    let changed = current.run(|| lookup(&store))?;
    let _current_guard = current.pin_exact_for_test(("TEST", "aut-num", "AS64496"))?;
    assert_ne!(changed, original);
    assert_eq!(old.run(|| lookup(&store))?, original);
    assert_eq!(cached(&store), changed);
    Ok(())
}

#[test]
fn cached_exact_defers_large_records_and_route_annotations() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let store = Store::open_compact(&dir.path().join("registry.redb"))?;
    let records = [
        format!(
            "aut-num: AS64496\n{}source: TEST\n",
            "remarks: a repeated attribute\n".repeat(160)
        ),
        "route: 192.0.2.0/24\norigin: AS64496\nsource: TEST\n".to_owned(),
        "route6: 2001:db8::/32\norigin: AS64496\nsource: TEST\n".to_owned(),
    ];
    let objects = records
        .iter()
        .map(|text| crate::rpsl::parse(text).map_err(anyhow::Error::msg));
    store.replace_source("TEST", objects)?;
    let view = store.public_query_view()?;
    let sources = ["TEST".into()];
    for (class, key) in [
        ("aut-num", "AS64496"),
        ("route", "192.0.2.0/24AS64496"),
        ("route6", "2001:DB8::/32AS64496"),
    ] {
        assert!(view.run(|| store.first(class, key, &sources))?.is_some());
        let _guard = view.pin_exact_for_test(("TEST", class, key))?;
        assert_eq!(store.try_cached_first(class, key, &sources), None);
    }
    Ok(())
}

fn parsed(text: &str) -> Result<crate::rpsl::Object, anyhow::Error> {
    crate::rpsl::parse(text).map_err(anyhow::Error::msg)
}

fn leaf_decodes() -> usize {
    super::leaf::DECODES.with(|n| n.get())
}

// The regression workload. A batch of new, absent keys over several sources
// once expanded a leaf per source and query. Count expansions, not seconds.
// Every leaf of this fixture fits the digest budget of its table. The sparse
// tests cover a table with more leaves than fit.
#[test]
fn unseen_absent_keys_expand_each_leaf_once_within_the_digest_budget() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let store = Store::open_compact(&dir.path().join("registry.redb"))?;
    let sources: Vec<String> = (0..6).map(|i| format!("TEST{i}")).collect();
    for (i, source) in sources.iter().enumerate() {
        // Several leaves per table. Sources overlap in half of their keys.
        let objects = (i * 1000..i * 1000 + 2000).flat_map(|n| {
            let asn = 64512 + 2 * n;
            [
                parsed(&format!(
                    "aut-num: AS{asn}\nas-name: AS-TEST-{n}\ndescr: {}\nsource: {source}\n",
                    "padding ".repeat(20)
                )),
                parsed(&format!(
                    "route: 10.{}.{}.0/24\norigin: AS{asn}\nsource: {source}\n",
                    n >> 8,
                    n & 255
                )),
            ]
        });
        store.replace_source(source, objects)?;
    }
    let exact = |asn: usize| store.first("aut-num", &format!("AS{asn}"), &sources);
    let origin = |asn: usize| store.origin_prefixes("route", &format!("AS{asn}"), &sources, 100);
    let batch = |view: &super::QueryView, number: usize, interleaved: bool| -> Result<usize> {
        let start = leaf_decodes();
        view.run(|| -> Result<()> {
            for j in 0..512 {
                // Absent keys either follow every stored key or fall between
                // stored keys all over the key space.
                let absent = if interleaved {
                    64513 + 2 * ((number * 512 + j) * 37 % 7000)
                } else {
                    4_201_000_000 + number * 512 + j
                };
                if j % 64 == 0 {
                    let n = (number * 8 + j / 64) * 997 % 7000;
                    let object = exact(64512 + 2 * n)?.context("positive control")?;
                    assert_eq!(
                        object.source,
                        format!("TEST{}", n.saturating_sub(1000) / 1000)
                    );
                    assert_eq!(
                        origin(64512 + 2 * n)?,
                        [format!("10.{}.{}.0/24", n >> 8, n & 255)]
                    );
                } else if j % 2 == 0 {
                    assert!(exact(absent)?.is_none());
                } else {
                    assert!(origin(absent)?.is_empty());
                }
            }
            Ok(())
        })?;
        Ok(leaf_decodes() - start)
    };
    let leaves = |view: &super::QueryView| -> Result<usize> {
        use redb::ReadableTableMetadata;
        let mut pages = 0;
        for name in ["objects_v1", "origins_v1"] {
            let table = redb::TableDefinition::<&[u8], &[u8]>::new(name);
            pages += view.transaction.open_table(table)?.len()?;
        }
        Ok(pages as usize)
    };
    let view = store.public_query_view()?;
    assert!(leaves(&view)? >= 4 * sources.len());
    // Each batch has eight new controls. The exact lookup expands one leaf.
    // The origin lookup expands one per source holding the origin, at most
    // two, and the following leaf where the origin's rows end a leaf. All
    // other work is bounded by the number of leaves, not by the 504 absent
    // keys times six sources of every batch.
    let mut total = 0;
    for (count, (number, interleaved)) in (0..8).map(|i| (i, i >= 4)).enumerate() {
        total += batch(&view, number, interleaved)?;
        assert!(
            total <= leaves(&view)? + 24 * (count + 1),
            "{count}: {total}"
        );
    }
    assert!(total >= 8 * 16);
    assert_eq!(batch(&view, 7, true)?, 0);
    assert_eq!(batch(&view, 0, false)?, 0);
    // A commit starts again from nothing. A pinned view keeps its proofs.
    store.replace_source("TEST0", [parsed("aut-num: AS1\nsource: TEST0\n")])?;
    let current = store.public_query_view()?;
    let start = leaf_decodes();
    assert!(current.run(|| exact(4_201_000_000))?.is_none());
    assert!(leaf_decodes() > start);
    assert!(current.run(|| exact(64512))?.is_none());
    assert!(current.run(|| exact(66512))?.is_some());
    assert!(view.run(|| exact(64512))?.is_some());
    assert_eq!(batch(&view, 0, false)?, 0);
    Ok(())
}

#[test]
fn commits_into_proven_gaps_reach_new_views_and_spare_pinned_ones() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let store = Store::open_compact(&dir.path().join("registry.redb"))?;
    let aut_num = |asn: u32, source: &str| parsed(&format!("aut-num: AS{asn}\nsource: {source}\n"));
    let route = |n: u8, source: &str| {
        parsed(&format!(
            "route: 192.0.{n}.0/24\norigin: AS64497\nsource: {source}\n"
        ))
    };
    let route_other = parsed("route: 192.0.9.0/24\norigin: AS64496\nsource: TEST\n");
    store.replace_source("OTHER", [aut_num(64497, "OTHER")])?;
    store.replace_source(
        "TEST",
        [aut_num(64496, "TEST"), aut_num(64498, "TEST"), route_other],
    )?;
    // OTHER sorts first but is queried last. Its entry must never answer for TEST.
    let sources = ["ABSENT".to_owned(), "TEST".to_owned()];
    let exact = |asn: u32| store.first("aut-num", &format!("AS{asn}"), &sources);
    let origins = || store.origin_prefixes("route", "AS64497", &sources, 10);
    let empty = store.public_query_view()?;
    for _ in 0..2 {
        // Both neighbours are hits, at either end of the proven gap.
        assert!(empty.run(|| exact(64496))?.is_some());
        assert!(empty.run(|| exact(64497))?.is_none());
        assert!(empty.run(|| exact(64498))?.is_some());
        assert!(empty.run(|| exact(64499))?.is_none());
        assert!(empty.run(origins)?.is_empty());
    }
    store.apply_nrtm3(
        "TEST",
        (1, 3),
        Some(0),
        [
            (1, aut_num(64497, "TEST")?),
            (2, route(1, "TEST")?),
            (3, aut_num(64499, "TEST")?),
        ]
        .map(|(serial, object)| {
            Ok(crate::nrtm3::Operation {
                kind: crate::nrtm3::Kind::Add,
                serial,
                object,
            })
        }),
    )?;
    let filled = store.public_query_view()?;
    for _ in 0..2 {
        assert_eq!(filled.run(|| exact(64497))?.unwrap().source, "TEST");
        assert!(filled.run(|| exact(64499))?.is_some());
        assert_eq!(filled.run(origins)?, ["192.0.1.0/24"]);
        assert!(empty.run(|| exact(64497))?.is_none());
        assert!(empty.run(|| exact(64499))?.is_none());
        assert!(empty.run(origins)?.is_empty());
    }
    store.apply_nrtm3(
        "TEST",
        (4, 5),
        None,
        [(4, aut_num(64497, "TEST")?), (5, route(1, "TEST")?)].map(|(serial, object)| {
            Ok(crate::nrtm3::Operation {
                kind: crate::nrtm3::Kind::Delete,
                serial,
                object,
            })
        }),
    )?;
    let removed = store.public_query_view()?;
    for _ in 0..2 {
        assert!(removed.run(|| exact(64497))?.is_none());
        assert!(removed.run(|| exact(64499))?.is_some());
        assert!(removed.run(origins)?.is_empty());
        assert!(filled.run(|| exact(64497))?.is_some());
        assert_eq!(filled.run(origins)?, ["192.0.1.0/24"]);
        assert!(empty.run(|| exact(64497))?.is_none());
    }
    Ok(())
}

#[test]
fn warm_point_reads_recheck_policy_and_redaction() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let config = toml::from_str(
        r#"
        database = "registry.redb"
        sources = ["TEST"]
        listen = "127.0.0.1:0"
        max_connections = 8
        io_timeout_seconds = 2
        max_snapshot_bytes = 4194304
        [query_scope]
        asns = ["64497"]
        prefixes = []
        "#,
    )?;
    let store = Store::open_compact(&dir.path().join("registry.redb"))?
        .with_query_policy(policy::Policy::load(&config)?);
    let records = [
        "aut-num: AS64496\n",
        "aut-num: AS64497\n",
        "mntner: TEST-MNT\nauth: BCRYPT-PW private\n",
        "route: 192.0.2.0/24\norigin: AS64496\n",
        "route: 192.0.2.0/24\norigin: AS64497\n",
    ];
    store.replace_source(
        "TEST",
        records.map(|r| parsed(&format!("{r}source: TEST\n"))),
    )?;
    let sources = ["OTHER".to_owned(), "TEST".to_owned()];
    let exact = |class: &str, key: &str| store.first(class, key, &sources);
    let origins = |origin: &str| store.origin_prefixes("route", origin, &sources, 10);
    // Both views share one snapshot and therefore one set of retained rows.
    let raw = store.query_view()?;
    let public = store.public_query_view()?;
    for _ in 0..3 {
        assert!(raw.run(|| exact("aut-num", "AS64497"))?.is_some());
        assert!(public.run(|| exact("aut-num", "AS64497"))?.is_none());
        assert!(public.run(|| exact("aut-num", "AS64496"))?.is_some());
        assert!(raw.run(|| exact("route", "192.0.2.0/24AS64497"))?.is_some());
        assert!(
            public
                .run(|| exact("route", "192.0.2.0/24AS64497"))?
                .is_none()
        );
        assert_eq!(raw.run(|| origins("AS64497"))?, ["192.0.2.0/24"]);
        assert!(public.run(|| origins("AS64497"))?.is_empty());
        assert_eq!(public.run(|| origins("AS64496"))?, ["192.0.2.0/24"]);
        let mntner = public.run(|| exact("mntner", "TEST-MNT"))?.unwrap();
        assert!(mntner.text.contains("BCRYPT-PW private"));
        assert!(!mntner.public_text().contains("private"));
    }

    Ok(())
}

// Route origin validation uses the validator state of each request.
#[test]
fn warm_point_reads_recheck_route_origin_validation() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let store = Store::open_compact(&dir.path().join("registry.redb"))?
        .with_rpki(true)
        .with_rpki_filter(true);
    let records = [
        "route: 192.0.2.0/24\norigin: AS64496\n",
        "route: 192.0.2.0/24\norigin: AS64497\n",
    ];
    store.replace_source(
        "TEST",
        records.map(|r| parsed(&format!("{r}source: TEST\n"))),
    )?;
    let sources = ["OTHER".to_owned(), "TEST".to_owned()];
    let exact = |class: &str, key: &str| store.first(class, key, &sources);
    let origins = |origin: &str| store.origin_prefixes("route", origin, &sources, 10);
    let path = dir.path().join("roas.json");
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)?
        .as_secs();
    let publish = |asn: u32| -> Result<()> {
        let roas =
            [serde_json::json!({"prefix":"192.0.2.0/24","asn":asn,"maxLength":24,"ta":"test"})];
        std::fs::write(
            &path,
            serde_json::json!({"metadata":{"generated":now},"roas":roas}).to_string(),
        )?;
        let config = toml::from_str(&format!("export = {:?}", path.to_str().unwrap()))?;
        store.publish_rpki(Some(std::sync::Arc::new(crate::rpki::read_snapshot(
            &config,
        )?)));
        Ok(())
    };
    publish(64496)?;
    let first = store.public_query_view()?;
    publish(64497)?;
    let second = store.public_query_view()?;
    let raw = store.query_view()?;
    for _ in 0..3 {
        assert!(
            first
                .run(|| exact("route", "192.0.2.0/24AS64496"))?
                .is_some()
        );
        assert!(
            first
                .run(|| exact("route", "192.0.2.0/24AS64497"))?
                .is_none()
        );
        assert!(
            second
                .run(|| exact("route", "192.0.2.0/24AS64496"))?
                .is_none()
        );
        assert!(
            second
                .run(|| exact("route", "192.0.2.0/24AS64497"))?
                .is_some()
        );
        assert!(raw.run(|| exact("route", "192.0.2.0/24AS64496"))?.is_some());
        assert!(first.run(|| origins("AS64497"))?.is_empty());
        assert_eq!(second.run(|| origins("AS64497"))?, ["192.0.2.0/24"]);
        assert_eq!(raw.run(|| origins("AS64496"))?, ["192.0.2.0/24"]);
        assert!(second.run(|| origins("AS64496"))?.is_empty());
    }
    Ok(())
}

#[test]
fn authoritative_writes_never_change_a_churning_readers_view() -> Result<()> {
    use std::collections::BTreeSet;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    let dir = tempfile::tempdir()?;
    let store = Store::open_compact(&dir.path().join("registry.redb"))?;
    let passwords = ["fixture password".to_owned()];
    let hash = bcrypt::hash(&passwords[0], 4)?;
    let fixed = (0..400).map(|n| parsed(&format!("aut-num: AS{}\nsource: OTHER\n", 64512 + 2 * n)));
    store.replace_source("OTHER", fixed)?;
    store.replace_source(
        "AUTH",
        [parsed(&format!(
            "mntner: AUTH-MNT\nauth: BCRYPT-PW {hash}\nmnt-by: AUTH-MNT\nsource: AUTH\n"
        ))],
    )?;
    let person = |n: usize| {
        parsed(&format!(
            "person: Example Operator\naddress: Example Office\nphone: +1 555 0100\n\
             e-mail: operator@example.net\nnic-hdl: EO{n}-AUTH\nmnt-by: AUTH-MNT\nsource: AUTH\n"
        ))
    };
    let sources = ["OTHER".to_owned(), "AUTH".to_owned()];
    let done = AtomicBool::new(false);
    const ROUNDS: usize = 24;
    const READERS: usize = 3;
    // The writer starts once every reader holds its first view.
    let start = std::sync::Barrier::new(READERS + 1);
    let opened = AtomicUsize::new(0);
    std::thread::scope(|scope| -> Result<()> {
        let readers: Vec<_> = (0..READERS)
            .map(|reader| {
                let (store, sources, done) = (&store, &sources, &done);
                let (start, opened) = (&start, &opened);
                scope.spawn(move || -> Result<BTreeSet<Vec<bool>>> {
                    let mut views = 0;
                    let mut states = BTreeSet::new();
                    while !done.load(Ordering::Relaxed) {
                        let view = store.public_query_view();
                        if views == 0 {
                            // Also on failure, or the writer waits forever.
                            start.wait();
                        }
                        let view = view?;
                        opened.fetch_add(1, Ordering::Relaxed);
                        let present = |n: usize| -> Result<bool> {
                            let key = format!("EO{n}-AUTH");
                            Ok(view.run(|| store.first("person", &key, sources))?.is_some())
                        };
                        let before = (0..ROUNDS).map(present).collect::<Result<Vec<_>>>()?;
                        // Persons are added in order and the previous one removed.
                        assert!(before.iter().filter(|found| **found).count() <= 1);
                        for i in 0..64 {
                            let absent =
                                format!("AS{}", 64513 + 2 * ((views * 64 + i + reader) % 400));
                            let stored = format!("AS{}", 64512 + 2 * ((views * 64 + i) % 400));
                            assert!(
                                view.run(|| store.first("aut-num", &absent, sources))?
                                    .is_none()
                            );
                            assert!(
                                view.run(|| store.first("aut-num", &stored, sources))?
                                    .is_some()
                            );
                            let unseen = format!("EO{}-AUTH", ROUNDS + views * 64 + i);
                            assert!(
                                view.run(|| store.first("person", &unseen, sources))?
                                    .is_none()
                            );
                        }
                        let after = (0..ROUNDS).map(present).collect::<Result<Vec<_>>>()?;
                        assert_eq!(before, after);
                        states.insert(before);
                        views += 1;
                    }
                    Ok(states)
                })
            })
            .collect();
        let written = (|| -> Result<()> {
            start.wait();
            for n in 0..ROUNDS {
                // Let the readers open views between commits. Each reader may
                // have opened one view before the last commit and counted it
                // after, so wait for one more than that. A reader that has
                // already failed is reported below.
                let seen = opened.load(Ordering::Relaxed);
                while opened.load(Ordering::Relaxed) <= seen + READERS
                    && !readers.iter().any(|reader| reader.is_finished())
                {
                    std::thread::yield_now();
                }
                let mut changes = vec![super::Change::Upsert(person(n)?)];
                if n > 0 {
                    changes.push(super::Change::Delete(person(n - 1)?));
                }
                store.apply_authoritative("AUTH", changes, &passwords)?;
                let view = store.public_query_view()?;
                let key = format!("EO{n}-AUTH");
                assert!(
                    view.run(|| store.first("person", &key, &sources))?
                        .is_some()
                );
                if n > 0 {
                    let key = format!("EO{}-AUTH", n - 1);
                    assert!(
                        view.run(|| store.first("person", &key, &sources))?
                            .is_none()
                    );
                }
            }
            Ok(())
        })();
        done.store(true, Ordering::Relaxed);
        let mut states = BTreeSet::new();
        for reader in readers {
            let seen = reader.join().unwrap()?;
            assert!(!seen.is_empty());
            states.extend(seen);
        }
        written?;
        // No single view changed, yet the readers did not all see one state.
        assert!(states.len() > 1, "{states:?}");
        Ok(())
    })
}

#[test]
fn pending_routes_are_checked_again_under_a_replaced_validator_view() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let config = toml::from_str(
        r#"
        database = "registry.redb"
        sources = ["TEST"]
        authoritative_rpki_sources = ["TEST"]
        listen = "127.0.0.1:0"
        max_connections = 8
        io_timeout_seconds = 2
        max_snapshot_bytes = 4194304
    "#,
    )?;
    let policy = crate::route_policy::RoutePolicy::load(&config)?;
    let store = Store::open(&dir.path().join("registry.redb"))?.with_route_policy(policy);
    let feed = dir.path().join("vrps.json");
    let cfg: crate::rpki::Config = toml::from_str(&format!("export = {feed:?}"))?;
    let publish = |asn: u32, other: u32| -> Result<()> {
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)?;
        let roas = [("192.0.2.0/24", asn), ("203.0.113.0/24", other)].map(|(prefix, asn)| {
            serde_json::json!({"prefix":prefix,"asn":asn,"maxLength":24,"ta":"test"})
        });
        let data = serde_json::json!({"metadata":{"generated":now.as_secs()},"roas":roas});
        std::fs::write(&feed, data.to_string())?;
        store.publish_rpki(Some(crate::rpki::read_snapshot(&cfg)?.into()));
        Ok(())
    };
    let route = crate::rpsl::parse("route: 192.0.2.0/24\norigin: AS64496\nsource: TEST\n")
        .map_err(anyhow::Error::msg)?;
    let admit = || -> Result<_> {
        let mut pending = None;
        store.admit_route("TEST", &route, &mut pending)?;
        Ok(pending)
    };
    assert!(admit().is_err());
    publish(64496, 64496)?;
    let (unrelated, conflicting, missing) = (admit()?, admit()?, admit()?);
    publish(64496, 64497)?;
    store.check_admission(unrelated)?;
    publish(64497, 64497)?;
    assert!(store.check_admission(conflicting).is_err());
    store.publish_rpki(None);
    assert!(store.check_admission(missing).is_err());
    store.check_admission(None)
}

#[test]
fn resident_rows_match_the_worker_for_their_own_view() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let store = Store::open_compact(&dir.path().join("registry.redb"))?;
    let record = |asn: u32, size: usize| {
        crate::rpsl::parse(&format!(
            "aut-num: AS{asn}\n{}source: TEST\n",
            "remarks: a repeated attribute\n".repeat(size)
        ))
        .map_err(anyhow::Error::msg)
    };
    let records = || (64496..64504).map(|asn| record(asn, 100));
    store.replace_source("TEST", records())?;
    assert!(store.resident_query_view().is_none());
    let old = store.public_query_view()?;
    let names = |keys: &[&str]| keys.iter().map(|k| (*k).to_owned()).collect::<Vec<_>>();
    let (sources, classes) = (names(&["TEST"]), names(&["aut-num"]));
    let resident = |view: &QueryView, keys: &[&str], limit, fields| {
        store.resident_objects(view, &names(keys), &sources, &classes, limit, fields)
    };
    let worker = |view: &QueryView, keys: &[&str], limit, fields| {
        view.run(|| store.exact_object_fields(&names(keys), &sources, &classes, limit, fields))
    };
    let keys = ["as64497", "AS64496", "AS64497", "AS64499"];
    assert!(resident(&old, &keys, 8, ExactFields::Complete).is_none());
    worker(&old, &keys, 8, ExactFields::Complete)?;
    let _page = old.pin_exact_for_test(("TEST", "aut-num", "AS64496"))?;
    for fields in [ExactFields::Complete, ExactFields::Identity] {
        for limit in [1, 2, 8] {
            assert_eq!(
                resident(&old, &keys, limit, fields),
                Some(worker(&old, &keys, limit, fields)?)
            );
        }
    }
    // One unknown key, or more text than an I/O task may copy, is not partial.
    assert!(resident(&old, &["AS64496", "AS1"], 8, ExactFields::Identity).is_none());
    let all: Vec<_> = (64496..64504).map(|asn| format!("AS{asn}")).collect();
    let all: Vec<_> = all.iter().map(String::as_str).collect();
    assert!(resident(&old, &all, 8, ExactFields::Complete).is_none());
    for (sources, classes) in [
        (names(&["TEST", "OTHER"]), classes.clone()),
        (sources.clone(), names(&["aut-num", "as-set"])),
        (sources.clone(), Vec::new()),
    ] {
        let keys = names(&["AS64496"]);
        let rows =
            store.resident_objects(&old, &keys, &sources, &classes, 8, ExactFields::Identity);
        assert!(rows.is_none());
    }
    // A commit leaves the old view answering for itself only.
    let before = resident(&old, &["AS64496"], 8, ExactFields::Complete);
    store.replace_source("TEST", (64496..64504).map(|asn| record(asn, 1)))?;
    assert!(store.resident_query_view().is_none());
    let new = store.public_query_view()?;
    assert!(resident(&new, &["AS64496"], 8, ExactFields::Complete).is_none());
    let after = worker(&new, &["AS64496"], 8, ExactFields::Complete)?;
    let _new_page = new.pin_exact_for_test(("TEST", "aut-num", "AS64496"))?;
    assert_eq!(
        resident(&new, &["AS64496"], 8, ExactFields::Complete).as_ref(),
        Some(&after)
    );
    assert_eq!(
        resident(&old, &["AS64496"], 8, ExactFields::Complete),
        before
    );
    assert_ne!(before, Some(after));
    let filtered = store.with_rpki_filter(true);
    let (keys, fields) = (names(&["AS64496"]), ExactFields::Identity);
    assert!(filtered.resident_query_view().is_none());
    let rows = filtered.resident_objects(&new, &keys, &sources, &classes, 8, fields);
    assert!(rows.is_none());
    Ok(())
}
