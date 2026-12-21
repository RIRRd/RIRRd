use super::{Store, policy};
use anyhow::Result;

#[test]
fn cached_origins_require_complete_visible_answers_from_the_current_reader() -> Result<()> {
    check_cached_origins("route", "192.0.2.0/24", "198.51.100.0/24")?;
    check_cached_origins("route6", "2001:db8:a::/48", "2001:db8:b::/48")
}

#[test]
fn cached_origins_fall_back_instead_of_truncating_large_answers() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let store = Store::open_compact(&dir.path().join("registry.redb"))?;
    let sources = ["TEST".to_owned()];
    let records = [(64496, 1), (64497, 32), (64498, 33), (64499, 1)]
        .into_iter()
        .flat_map(|(asn, count)| {
            (0..count).map(move |n| {
                crate::rpsl::parse(&format!(
                    "route: 192.0.2.{n}/32\norigin: AS{asn}\nsource: TEST\n"
                ))
                .map_err(anyhow::Error::msg)
            })
        });
    store.replace_source("TEST", records)?;
    let view = store.public_query_view()?;
    let lookup = |asn: &str| view.run(|| store.origin_prefixes("route", asn, &sources, 64));
    let expected = lookup("AS64497")?;
    assert_eq!(expected.len(), 32);
    let index = view.tables.origins.get().unwrap();
    let _pinned = index.get(("TEST", "route", "AS64497"))?.next().unwrap()?;
    assert_eq!(
        store.try_cached_origin_prefixes("route", "AS64497", &sources),
        Some(expected)
    );
    assert_eq!(
        store.try_cached_origin_prefixes("route", "AS64498", &sources),
        None
    );
    assert_eq!(lookup("AS64498")?.len(), 33);
    Ok(())
}

fn check_cached_origins(class: &str, first: &str, second: &str) -> Result<()> {
    let dir = tempfile::tempdir()?;
    let store = Store::open_compact(&dir.path().join("registry.redb"))?;
    let sources = ["TEST".to_owned()];
    let record = |asn: u32, prefix: &str| {
        crate::rpsl::parse(&format!(
            "{class}: {prefix}\norigin: AS{asn}\nsource: TEST\n"
        ))
        .map_err(anyhow::Error::msg)
    };
    store.replace_source(
        "TEST",
        [
            record(64496, first),
            record(64497, second),
            record(64497, first),
            record(64499, second),
            record(64500, first),
        ],
    )?;
    let cached =
        |store: &Store, origin: &str| store.try_cached_origin_prefixes(class, origin, &sources);
    assert_eq!(cached(&store, "AS64497"), None);
    let old = store.public_query_view()?;
    let lookup = |store: &Store| store.origin_prefixes(class, "AS64497", &sources, 8);
    let expected = old.run(|| lookup(&store))?;
    assert_eq!(expected, [first, second]);

    // Keep a guard alive so unrelated parallel tests can evict the shared
    // page without invalidating the reader's weak reference to this run.
    let index = old.tables.origins.get().unwrap();
    let pinned = index.get(("TEST", class, "AS64497"))?.next().unwrap()?;
    assert_eq!(cached(&store, "AS64497"), Some(expected.clone()));
    assert_eq!(cached(&store, "AS64498"), Some(Vec::new()));
    for edge in ["AS64496", "AS64500"] {
        assert_eq!(cached(&store, edge), None);
    }
    assert_eq!(
        store.try_cached_origin_prefixes(class, "AS64497", &["TEST".into(), "OTHER".into()]),
        None
    );

    // Change the policy on this same warm store. A cold store would miss
    // even if the shortcut accidentally bypassed visibility.
    let store = store.with_rpki_filter(true);
    assert_eq!(cached(&store, "AS64497"), None);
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
    let store = store
        .with_rpki_filter(false)
        .with_query_policy(policy::Policy::load(&config)?);
    assert_eq!(cached(&store, "AS64497"), None);
    let store = store.with_query_policy(None);
    assert_eq!(cached(&store, "AS64497"), Some(expected.clone()));

    // The new generation has the same final fence but different answers.
    store.replace_source(
        "TEST",
        [
            record(64496, first),
            record(64497, second),
            record(64498, first),
            record(64500, first),
        ],
    )?;
    assert_eq!(cached(&store, "AS64497"), None);
    assert_eq!(cached(&store, "AS64498"), None);
    let current = store.public_query_view()?;
    assert_eq!(current.run(|| lookup(&store))?, [second]);
    assert_eq!(old.run(|| lookup(&store))?, expected);
    assert_eq!(pinned.value().to_ascii_lowercase(), first);
    Ok(())
}
