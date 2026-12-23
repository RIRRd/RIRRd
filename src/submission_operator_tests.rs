use super::*;
use serde_json::Value;
use std::fs;

const SECRET: &str = "synthetic HTTP operator";
const CONTACT: &str = "person: Example Contact\naddress: Example Road\nphone: +1 202 555 0100\ne-mail: admin@example.invalid\nnic-hdl: CT1-TEST\nmnt-by: EXAMPLE-MNT\nsource: TEST\n";

fn config() -> Result<Config> {
    Ok(toml::from_str(
        r#"
        database = "fixture.redb"
        listen = "127.0.0.1:0"
        http_listen = "127.0.0.1:0"
        sources = ["TEST", "SECOND", "MIRROR"]
        authoritative_sources = ["TEST", "SECOND"]
        http_authoritative_updates = true
        max_connections = 8
        io_timeout_seconds = 5
        max_snapshot_bytes = 65536
    "#,
    )?)
}

fn fixture(path: &Path) -> Result<Store> {
    // Low-cost hashes are injected directly in unit tests. Production
    // credentials must pass the separate startup checks below.
    Ok(
        Store::open(path)?.with_authoritative_override(Some(Operator {
            hash: Zeroizing::new(bcrypt::hash(SECRET, 4)?),
            sources: config()?.authoritative_sources,
        })),
    )
}

fn request(host: &str, peer: &str, body: String) -> Result<Request> {
    let mut req = Request::builder()
        .uri("/v1/submit/")
        .method("POST")
        .header("host", host)
        .header("content-type", "application/json; charset=utf-8")
        .body(Body::from(body))?;
    req.extensions_mut()
        .insert(ConnectInfo(peer.parse::<SocketAddr>()?));
    Ok(req)
}

fn maintainer(hash: &str) -> String {
    format!(
        "mntner: EXAMPLE-MNT\nadmin-c: CT1-TEST\nupd-to: notify@example.invalid\nauth: BCRYPT-PW {hash}\nmnt-by: EXAMPLE-MNT\nsource: TEST\n"
    )
}

fn body(objects: &[&str], password: &str) -> Value {
    json!({"objects": objects.iter().map(|s|json!({"object_text":s})).collect::<Vec<_>>(), "override":password})
}

fn http(store: Arc<Store>) -> Result<HttpState> {
    Ok(HttpState {
        store,
        sources: Arc::new(config()?.authoritative_sources),
        partial: false,
        timeout: Duration::from_secs(8),
        body_slots: Arc::new(Semaphore::new(4)),
        write_slot: Arc::new(Semaphore::new(1)),
    })
}

async fn transaction(
    state: &HttpState,
    objects: &[&str],
    password: &str,
    delete: bool,
    expected: &str,
) -> Result<()> {
    let mut req = request(
        "127.0.0.1:8080",
        "127.0.0.1:4567",
        body(objects, password).to_string(),
    )?;
    if delete {
        *req.method_mut() = Method::DELETE;
    }
    let response = submit(State(state.clone()), req).await;
    assert_eq!(response.status(), StatusCode::OK);
    let bytes = read_body(response.into_body())
        .await
        .map_err(|_| anyhow!("bad response"))?;
    let text = std::str::from_utf8(&bytes)?;
    assert!(!text.contains(password) && !text.contains("BCRYPT-PW") && !text.contains("$2"));
    let report: Value = serde_json::from_slice(&bytes)?;
    assert_eq!(report["summary"][expected], objects.len(), "{report}");
    Ok(())
}

#[test]
fn private_file_requires_explicit_scope_valid_cost_and_distinct_credentials() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("operator.hash");
    #[cfg(unix)]
    let other = dir.path().join("alias");
    let mut cfg = config()?;
    let hash = bcrypt::hash(SECRET, 10)?;
    fs::write(&path, format!("{hash}\r\n"))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::{PermissionsExt, symlink};
        fs::set_permissions(&path, fs::Permissions::from_mode(0o640))?;
        assert!(load_operator(&cfg, Some(&path), None).is_err());
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600))?;
        symlink(&path, &other)?;
        assert!(load_operator(&cfg, Some(&other), None).is_err());
        fs::remove_file(&other)?;
        fs::hard_link(&path, &other)?;
        assert!(load_operator(&cfg, Some(&path), None).is_err());
        fs::remove_file(&other)?;
    }
    assert!(load_operator(&cfg, None, None)?.is_none());
    assert!(load_operator(&cfg, Some(&path), None)?.is_some());
    assert!(load_operator(&cfg, Some(&path), Some(&hash)).is_err());
    assert!(load_operator(&cfg, Some(dir.path()), None).is_err());
    cfg.http_public_queries = true;
    assert!(load_operator(&cfg, Some(&path), None).is_err());
    cfg.http_public_queries = false;
    cfg.http_authoritative_updates = false;
    assert!(load_operator(&cfg, Some(&path), None).is_err());
    cfg.http_authoritative_updates = true;
    cfg.http_listen = Some("0.0.0.0:8080".parse()?);
    assert!(load_operator(&cfg, Some(&path), None).is_err());
    for invalid in [
        hash.replace("$10$", "$15$"),
        hash.replace("$10$", "$09$"),
        hash.replace("$2b$", "$2x$"),
        format!("{hash}\n\n"),
        format!("{hash}extra"),
        "x".repeat(60),
    ] {
        fs::write(&path, invalid)?;
        let error = load_operator(&config()?, Some(&path), None)
            .err()
            .expect("accepted invalid file");
        assert!(!error.to_string().contains(&hash));
    }
    Ok(())
}

#[test]
fn accepts_only_direct_loopback_with_one_proof() -> Result<()> {
    for host in ["127.0.0.1", "localhost:9050", "[::1]:7000"] {
        let mut req = request(host, "[::1]:12345", String::new())?;
        assert!(direct(&req));
        req.extensions_mut().remove::<ConnectInfo<SocketAddr>>();
        assert!(!direct(&req));
    }
    for (host, peer) in [
        ("localhost", "192.0.2.1:9000"),
        ("external.example", "127.0.0.1:1234"),
        ("fake@localhost", "127.0.0.1:1234"),
        ("localhost:bad-port", "127.0.0.1:1234"),
    ] {
        assert!(!direct(&request(host, peer, String::new())?));
    }
    for name in [
        "forwarded",
        "x-forwarded-for",
        "x-forwarded-host",
        "via",
        "x-real-ip",
        "x-rirrd-client",
        "authorization",
        "x-api-key",
        "cookie",
        "origin",
        "referer",
        "host",
        "content-type",
    ] {
        let mut req = request("localhost", "127.0.0.1:1234", String::new())?;
        req.headers_mut().append(name, "value".parse()?);
        assert!(!direct(&req), "{name}");
    }
    let mut data = body(&[CONTACT], SECRET);
    assert!(decode_http(&serde_json::to_vec(&data)?, false, true, false, false).is_err());
    assert!(matches!(
        decode_http(&serde_json::to_vec(&data)?, false, true, true, false)?,
        Decoded::Ready(submission) if submission.operator.is_some()
    ));
    for (name, value) in [
        ("api_keys", json!(["00000000-0000-4000-8000-000000000000"])),
        ("passwords", json!(["other"])),
        ("signature", json!("not accepted")),
    ] {
        data[name] = value;
        assert!(decode_http(&serde_json::to_vec(&data)?, false, true, true, false).is_err());
        data.as_object_mut().unwrap().remove(name);
    }
    Ok(())
}

#[test]
fn proof_cannot_cross_stores_sources_or_suspension_passwords() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let store = fixture(&dir.path().join("one"))?;
    let other = fixture(&dir.path().join("two"))?;
    let approve = |db: &Store, source: &str, password: &str| {
        Approval::authenticate(db, source.to_owned(), Zeroizing::new(password.to_owned()))
    };
    assert!(approve(&store, "MIRROR", SECRET).is_none());
    for invalid in [
        "different operator",
        "tiny",
        "contains\0a NUL byte",
        &"x".repeat(73),
    ] {
        assert!(approve(&store, "TEST", invalid).is_none());
    }
    let grant = approve(&store, "TEST", SECRET).expect("approved synthetic proof");
    assert!(grant.require_grant(&other, "TEST").is_err());
    assert!(grant.require_grant(&store, "SECOND").is_err());
    grant.require_grant(&store, "TEST")?;
    let duplicate = store.with_suspension(Some(bcrypt::hash(SECRET, 4)?));
    assert!(approve(&duplicate, "TEST", SECRET).is_none());
    Ok(())
}

#[tokio::test]
async fn protected_identities_scope_constraints_and_suspension_survive_override() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let mut config = config()?;
    config.authoritative_scope = Some(toml::from_str("prefixes=['192.0.2.0/24']")?);
    config.authoritative_rpki_sources.insert("TEST".into());
    let db = fixture(&dir.path().join("registry"))?
        .with_route_policy(crate::route_policy::RoutePolicy::load(&config)?)
        .with_suspension(Some(bcrypt::hash("other private operator", 4)?));
    let state = http(Arc::new(db))?;
    let owner = maintainer(&bcrypt::hash("new maintainer password", 4)?);
    let pair = [owner.as_str(), CONTACT];
    transaction(&state, &pair, "wrong operator password", false, "failed").await?;
    for invalid in [
        maintainer("DummyValue"),
        maintainer(&bcrypt::hash(SECRET, 4)?),
        maintainer("bogus"),
        owner.replace("CT1-TEST", "MISSING-TEST"),
        owner.replace("upd-to:", "unknown:"),
        owner.replace("source: TEST", &format!("remarks: {SECRET}\nsource: TEST")),
    ] {
        transaction(&state, &[&invalid, CONTACT], SECRET, false, "failed").await?;
    }
    assert_eq!(state.store.verify()?, 0);
    transaction(&state, &pair, SECRET, false, "successful_create").await?;
    let wrong_source = CONTACT.replace("TEST", "MIRROR");
    transaction(&state, &[&wrong_source], SECRET, false, "failed").await?;
    for denied in [
        "key-cert: PGPKEY-ABCDEF12\nmnt-by: EXAMPLE-MNT\nsource: TEST\n",
        "route: 192.0.2.0/24\norigin: AS64496\nmnt-by: EXAMPLE-MNT\nsource: TEST\n",
        "route6: 2001:db8::/32\norigin: AS64496\nmnt-by: EXAMPLE-MNT\nsource: TEST\n",
        "person: Bad Example\nnic-hdl: A2-TEST\nmnt-by: EXAMPLE-MNT\nsource: TEST\n",
    ] {
        transaction(&state, &[denied], SECRET, false, "failed").await?;
    }
    transaction(&state, &[CONTACT], SECRET, true, "failed").await?;
    transaction(&state, &[&owner], SECRET, true, "failed").await?;
    let extra = CONTACT.replace("CT1-TEST", "CT2-TEST");
    transaction(&state, &[&extra], SECRET, false, "successful_create").await?;
    transaction(&state, &[&extra], SECRET, true, "successful_delete").await?;
    transaction(&state, &[&extra], SECRET, false, "failed").await?;
    assert_eq!(state.store.verify()?, 2);
    let history = state.store.source_history("TEST", 10)?;
    assert_eq!(history.len(), 4);
    assert_eq!(history[0].action, "override-delete");
    let (_, journal) = state
        .store
        .nrtm3_journal("TEST", 1, None, 10, 32768)?
        .unwrap();
    assert_eq!(journal.len(), 4);
    assert!(matches!(journal[3].kind, crate::nrtm3::Kind::Delete));
    assert!(!journal[0].object.text.contains("auth:"));
    let mut req: crate::storage::suspension::Request = serde_json::from_value(
        json!({"mntner":"EXAMPLE-MNT","source":"TEST","request_type":"suspend"}),
    )?;
    let suspend = |request: &crate::storage::suspension::Request| {
        let guard = state.store.query_gate().clone().try_write_owned().unwrap();
        state
            .store
            .change_suspension(std::slice::from_ref(request), &guard)
    };
    suspend(&req)?;
    transaction(&state, &pair, SECRET, false, "failed").await?;
    req.request_type = crate::storage::suspension::Action::Reactivate;
    suspend(&req)?;
    assert_eq!(state.store.verify()?, 2);
    // Override and suspension rows share the source's journal suffix. Both the
    // affected object and its neighbour stay readable, without operator provenance.
    let history = |text: &str| -> Result<Vec<(&str, &str)>> {
        let parent = crate::rpsl::parse(text).map_err(anyhow::Error::msg)?;
        let rows = state
            .store
            .graphql_journal(&[parent], &Default::default(), 1)?;
        Ok(rows[0]
            .iter()
            .map(|row| (row.operation, row.origin))
            .collect())
    };
    let cycle = [
        ("add_or_update", "auth_change"),
        ("delete", "suspension"),
        ("add_or_update", "suspension"),
    ];
    assert_eq!(history(CONTACT)?, cycle);
    assert_eq!(history(&owner)?, cycle);
    Ok(())
}

#[tokio::test]
async fn override_delete_accepts_fetched_text_with_generated_attributes() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let state = http(Arc::new(fixture(&dir.path().join("registry"))?))?;
    let owner = maintainer(&bcrypt::hash("new maintainer password", 4)?);
    let extra = CONTACT.replace("CT1-TEST", "CT2-TEST");
    let route = "route: 192.0.2.0/24\norigin: AS64496\nmnt-by: EXAMPLE-MNT\nsource: TEST\n";
    let created = [owner.as_str(), CONTACT, extra.as_str(), route];
    transaction(&state, &created, SECRET, false, "successful_create").await?;
    // WHOIS output carries both generated lines; the delete must not trip on them.
    let stamp = "last-modified: 2026-01-01T00:00:00Z\n";
    let fetched = [
        format!("{extra}{stamp}"),
        format!("{route}{stamp}rpki-ov-state: not_found\n"),
    ];
    // Only a route has the generated RPKI attribute.
    let unknown = format!("{extra}rpki-ov-state: not_found\n");
    transaction(&state, &[&unknown], SECRET, true, "failed").await?;
    let fetched = [fetched[0].as_str(), fetched[1].as_str()];
    transaction(&state, &fetched, SECRET, true, "successful_delete").await?;
    assert_eq!(state.store.verify()?, 2);
    Ok(())
}
