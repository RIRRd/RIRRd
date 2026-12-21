use super::{Identity, QueryView, Store, compact::tables::Guard, policy};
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
