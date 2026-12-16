use super::*;
use serde_json::Value;

fn config() -> Config {
    Config {
        enabled: true,
        ..Config::default()
    }
}

fn service(store: Arc<Store>, config: Config) -> Service {
    let visible = vec!["RADB".into(), "RIPE".into(), "ARIN".into()];
    Service {
        defaults: config.defaults(&visible),
        visible,
        config,
        store,
        slots: Arc::new(Semaphore::new(2)),
        timeout: Duration::from_secs(5),
    }
}

fn load(store: &Store, source: &str, objects: &[&str]) -> Result<()> {
    store.replace_source(
        source,
        objects.iter().map(|value| {
            crate::rpsl::parse(&format!("{value}\nsource: {source}\n")).map_err(anyhow::Error::msg)
        }),
    )?;
    Ok(())
}

const JSON: Vendor = Vendor("json", Format::Json);

#[test]
fn default_sources_and_explicit_selection_never_escape_http_scope() -> Result<()> {
    let tmp = tempfile::tempdir()?;
    let store = Arc::new(Store::open(&tmp.path().join("scope.redb"))?);
    let mut service = service(store, config());
    assert_eq!(service.select(None).unwrap(), ["RIPE", "ARIN"]);
    assert_eq!(
        service.select(Some("radb, ARIN,radb")).unwrap(),
        ["RADB", "ARIN"]
    );
    for invalid in ["", "RIPE,", "RADB,,RIPE", "HIDDEN", "RADB\n"] {
        assert_eq!(
            service.select(Some(invalid)).unwrap_err().0,
            StatusCode::BAD_REQUEST
        );
    }
    service.config.allow_source_override = false;
    assert_eq!(
        service.select(Some("RIPE")).unwrap_err().0,
        StatusCode::FORBIDDEN
    );
    service.defaults.clear();
    assert_eq!(
        service.select(None).unwrap_err().0,
        StatusCode::SERVICE_UNAVAILABLE
    );
    assert!(service.config.validate(&["TEST".into()]).is_err());
    service.config.sources = Some(vec![]);
    assert_eq!(service.config.defaults(&service.visible), service.visible);
    for bad in [vec!["RIPE".into(), "RIPE".into()], vec!["UNKNOWN".into()]] {
        service.config.sources = Some(bad);
        assert!(service.config.validate(&service.visible).is_err());
    }
    assert!(toml::from_str::<Config>("cache_secons = 10").is_err());
    Ok(())
}

#[test]
fn forward_only_known_paths_and_restrict_target_and_name_grammar() -> Result<()> {
    assert!(public_path(INFO));
    for &(vendor, _) in VENDORS {
        for mode in ["v4", "v6", "as-path-in", "as-path-out"] {
            assert!(public_path(&format!("/{vendor}/{mode}/AS13335_AS-TEST")));
        }
    }
    for path in [
        "/ui/meta.json",
        "/api/prefix-lists/",
        "/cisco/v4/AS1/",
        "/bird/v6/AS%0A",
        "/bad/v4/AS1",
        "/cisco/other/AS1",
        "/json/v6/AS1/extra",
    ] {
        assert!(!public_path(path));
    }
    assert_eq!(Target::parse("as013335"), Some(Target::Origin(13335)));
    assert_eq!(
        Target::parse("as13335_as-test"),
        Some(Target::Set("AS13335:AS-TEST".into()))
    );
    assert_eq!(
        Target::parse("AS-Parent:AS-Child"),
        Some(Target::Set("AS-PARENT:AS-CHILD".into()))
    );
    for bad in [
        "AS",
        "AS0",
        "AS+1",
        "AS4294967296",
        "AS-X:",
        "AS-",
        "AS1:AS2",
        "AS-Ä",
        "AS-TEST\n",
        "AS-AS;cmd",
        "AS-TEST//",
    ] {
        assert!(Target::parse(bad).is_none(), "{bad}");
    }
    let tmp = tempfile::tempdir()?;
    let service = service(
        Arc::new(Store::open(&tmp.path().join("inputs.redb"))?),
        config(),
    );
    for name in [
        "",
        "foo bar",
        "list\nother",
        "a;b",
        "a/b",
        "\"key\"",
        "\0",
        &"x".repeat(65),
    ] {
        assert!(
            service
                .request(
                    JSON,
                    "v4",
                    "AS1",
                    Options {
                        name: Some(name.into()),
                        ..Default::default()
                    }
                )
                .is_err()
        );
    }
    for peer in ["", "+1", "0", "AS4294967295", "peer"] {
        assert!(
            service
                .request(
                    JSON,
                    "as-path-in",
                    "AS-TEST",
                    Options {
                        asn: Some(peer.into()),
                        ..Default::default()
                    }
                )
                .is_err()
        );
    }
    assert!(
        service
            .request(JSON, "as-path-in", "AS-TEST", Options::default())
            .is_err()
    );
    assert!(
        service
            .request(JSON, "as-path-out", "AS13335", Options::default())
            .is_err()
    );
    assert!(
        service
            .request(
                Vendor("ext-acl", Format::CiscoExtAcl),
                "v6",
                "AS13335",
                Options::default()
            )
            .is_err()
    );
    assert!(
        service
            .request(
                Vendor("junos-prefix-list", Format::JuniperPrefixList),
                "v4",
                "AS13335",
                Options {
                    aggregate: Some("true".into()),
                    ..Default::default()
                }
            )
            .is_err()
    );
    assert!(finish_output("invalid".into(), "json", "NN").is_err());
    assert!(finish_output("\0".into(), "cisco", "NN").is_err());
    assert!(
        bounded(MAX_PREFIXES + 1, MAX_PREFIXES)
            .unwrap_err()
            .is::<storage::QueryMaterializationLimit>()
    );
    Ok(())
}

fn validator(directory: &std::path::Path, asn: u32) -> Result<Arc<crate::rpki::Snapshot>> {
    let path = directory.join("export.json");
    let generated = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)?
        .as_secs();
    std::fs::write(
        &path,
        json!({
            "metadata":{"generated":generated},
            "roas":[{"asn":asn,"prefix":"192.0.2.0/24","maxLength":24,"ta":"test"}]
        })
        .to_string(),
    )?;
    let settings = toml::from_str(&format!(
        "export = {:?}\nmax_age_seconds = 120",
        path.to_str().unwrap()
    ))?;
    Ok(Arc::new(crate::rpki::read_snapshot(&settings)?))
}

#[test]
fn recursive_sets_filter_each_origin_in_one_pinned_irr_and_rpki_view() -> Result<()> {
    let tmp = tempfile::tempdir()?;
    let store = Arc::new(Store::open(&tmp.path().join("views.redb"))?.with_rpki(true));
    load(
        &store,
        "RIPE",
        &[
            "as-set: AS-PARENT\nmembers: AS-CHILD, AS13335",
            "as-set: AS-CHILD\nmembers: AS15169, AS-PARENT",
            "route: 192.0.2.0/24\norigin: AS13335",
            "route: 192.0.2.0/24\norigin: AS15169",
            "route: 198.51.100.0/24\norigin: AS13335",
            "route: 198.51.101.0/25\norigin: AS13335",
            "route6: 2001:db8::/32\norigin: AS13335",
        ],
    )?;
    let service = service(store.clone(), config());
    let make = |target| {
        service
            .request(JSON, "v4", target, Options::default())
            .unwrap()
    };
    let parent = make("AS-PARENT");
    let one = make("AS13335");
    let render = |request: &Request| -> Result<Value> {
        let (output, label) = request.render(&store)?;
        assert_eq!(label, "invalid-excluded");
        Ok(serde_json::from_str(&output)?)
    };
    assert!(render(&one).unwrap_err().is::<Unavailable>());
    store.publish_rpki(Some(validator(tmp.path(), 15169)?));
    let old = store.query_view()?;
    let first = old.run(|| render(&one))?;
    assert_eq!(first["NN"].as_array().unwrap().len(), 1);
    assert_eq!(first["NN"][0]["prefix"], "198.51.100.0/24");
    assert_eq!(
        old.run(|| render(&parent))?["NN"].as_array().unwrap().len(),
        2
    );
    store.publish_rpki(Some(validator(tmp.path(), 13335)?));
    assert_eq!(
        store.query_view()?.run(|| render(&one))?["NN"]
            .as_array()
            .unwrap()
            .len(),
        2
    );
    load(&store, "RIPE", &["route: 203.0.113.0/24\norigin: AS13335"])?;
    assert_eq!(old.run(|| render(&one))?, first);
    assert_eq!(
        store.query_view()?.run(|| render(&one))?["NN"][0]["prefix"],
        "203.0.113.0/24"
    );
    store.publish_rpki(None);
    assert!(render(&one).unwrap_err().is::<Unavailable>());
    let paths = service
        .request(JSON, "as-path-in", "AS13335", Options::default())
        .unwrap();
    assert_eq!(paths.render(&store)?.1, "not-applicable");
    Ok(())
}

#[test]
fn scope_exemptions_apply_per_source_before_prefix_deduplication() -> Result<()> {
    let tmp = tempfile::tempdir()?;
    let settings = toml::from_str(
        r#"
        database = "test.redb"
        sources = ["RIPE", "ARIN"]
        listen = "127.0.0.1:0"
        max_connections = 4
        max_snapshot_bytes = 4096
        io_timeout_seconds = 5
        [authoritative_scope]
        prefixes = ["192.0.2.0/24"]
        exempt_sources = ["ARIN"]
    "#,
    )?;
    let policy = crate::route_policy::RoutePolicy::load(&settings)?;
    let store = Arc::new(Store::open(&tmp.path().join("scope.redb"))?.with_route_policy(policy));
    for source in ["RIPE", "ARIN"] {
        load(&store, source, &["route: 192.0.2.0/24\norigin: AS13335"])?;
    }
    let service = service(store.clone(), config());
    for (names, expected) in [("RIPE", 0), ("ARIN", 1), ("RIPE,ARIN", 1), ("ARIN,RIPE", 1)] {
        let request = service
            .request(
                JSON,
                "v4",
                "AS13335",
                Options {
                    sources: Some(names.into()),
                    ..Default::default()
                },
            )
            .unwrap();
        let (output, label) = request.render(&store)?;
        assert_eq!(label, "disabled");
        assert_eq!(
            serde_json::from_str::<Value>(&output)?["NN"]
                .as_array()
                .unwrap()
                .len(),
            expected
        );
    }
    Ok(())
}

#[tokio::test]
async fn worker_capacity_deadlines_and_missing_validator_return_no_partial_list() -> Result<()> {
    let tmp = tempfile::tempdir()?;
    let store = Arc::new(Store::open(&tmp.path().join("timeouts.redb"))?.with_rpki(true));
    for (slots, timeout, status) in [
        (0, 5, StatusCode::SERVICE_UNAVAILABLE),
        (1, 0, StatusCode::GATEWAY_TIMEOUT),
        (1, 5, StatusCode::SERVICE_UNAVAILABLE),
    ] {
        let mut service = service(store.clone(), config());
        service.slots = Arc::new(Semaphore::new(slots));
        service.timeout = Duration::from_secs(timeout);
        let response = generate(
            State(Arc::new(service)),
            Extension(JSON),
            "/json/v4/AS13335".parse()?,
            Path(("v4".into(), "AS13335".into())),
            Ok(Query(Options::default())),
        )
        .await;
        assert_eq!(response.status(), status);
        assert!(!response.headers().contains_key("x-rirrd-rpki"));
    }
    Ok(())
}

#[test]
fn as_paths_order_filter_split_and_handle_absent_peer() -> Result<()> {
    for n in [23456, 64496, 64512, 65535, 65551, 4_200_000_000, u32::MAX] {
        assert!(special_asn(n));
    }
    for n in [1, 23455, 23457, 64495, 65552, 4_199_999_999] {
        assert!(!special_asn(n));
    }
    let input = vec![
        15169,
        13335,
        1,
        2,
        1,
        23456,
        65552,
        4_199_999_999,
        64512,
        4_200_000_000,
    ];
    assert_eq!(
        paths::render(input.clone(), AsPath::Input, Format::Cisco, 13335, "P")?,
        concat!(
            "no ip as-path access-list P\n",
            "ip as-path access-list P permit ^13335(_13335)*$\n",
            "ip as-path access-list P permit ^13335(_[0-9]+)*_(1|2|15169|65552)$\n",
            "ip as-path access-list P permit ^13335(_[0-9]+)*_(4199999999)$\n"
        )
    );
    assert_eq!(
        paths::render(input, AsPath::Input, Format::Json, 32934, "P")?,
        "{\"P\": [\n  1,2,13335,15169,65552,4199999999\n]}\n"
    );
    assert_eq!(
        paths::render(vec![15169], AsPath::Output, Format::Cisco, 13335, "P")?,
        concat!(
            "no ip as-path access-list P\n",
            "ip as-path access-list P permit ^(_[0-9]+)*_(15169)$\n"
        )
    );
    Ok(())
}

#[test]
fn empty_results_and_direction_rejections_are_explicit_for_every_vendor() -> Result<()> {
    let mut supported = 0;
    for &(vendor, format) in VENDORS {
        for direction in [AsPath::Input, AsPath::Output] {
            let rendered = paths::render(vec![64512], direction, format, 13335, "NN");
            if paths::supported(format, direction) {
                supported += 1;
                finish_output(rendered?, vendor, "NN")?;
            } else {
                assert!(rendered.is_err());
            }
        }
        for v6 in [false, true] {
            if v6 && format == Format::CiscoExtAcl {
                continue;
            }
            let body = prefixes::render(BTreeSet::new(), v6, format, None, false, "NN")?;
            assert_eq!(finish_output(body, vendor, "NN").is_err(), vendor == "eos");
        }
    }
    assert_eq!(supported, 26);
    Ok(())
}

#[test]
fn renderers_observe_the_query_deadline() {
    let input = [Prefix::parse("192.0.2.0/24").unwrap()].into();
    let error = QueryControl::new(Duration::ZERO)
        .run(|| prefixes::render(input, false, Format::Json, None, true, "P"))
        .unwrap_err();
    assert!(error.is::<storage::QueryDeadlineExceeded>());
    let error = QueryControl::new(Duration::ZERO)
        .run(|| paths::render(vec![123], AsPath::Input, Format::Cisco, 123, "P"))
        .unwrap_err();
    assert!(error.is::<storage::QueryDeadlineExceeded>());
}
