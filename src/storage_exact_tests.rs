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
