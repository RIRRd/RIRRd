use super::*;
use p256::{
    PublicKey,
    ecdsa::{Signature, SigningKey, signature::Signer},
    pkcs8::{EncodePublicKey, LineEnding},
};
use std::fs;

struct Fixture {
    root: tempfile::TempDir,
    portal: Portal,
    signer: SigningKey,
}

impl Fixture {
    fn new() -> Result<Self> {
        let root = tempfile::tempdir()?;
        let database = root.path().join("registry.redb");
        fs::write(&database, [])?;
        let acl = Config {
            directory: root.path().join("acl"),
        };
        let out = root.path().join("outbox");
        for path in [&out, &acl.directory] {
            fs::create_dir(path)?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                fs::set_permissions(path, fs::Permissions::from_mode(0o700))?;
            }
        }
        let mail = mail::Outbox::new(out, &acl.directory, &database)?;
        let signer = SigningKey::from_slice(&rand::random::<[u8; 32]>()).unwrap();
        let public_key =
            PublicKey::from(signer.verifying_key()).to_public_key_pem(LineEnding::LF)?;
        let admin = User {
            enrollment: random::<16>()?,
            public_key,
            password_hash: bcrypt::hash("fixture-only operator", 4)?,
            disabled: false,
            pending: None,
            email: Some("admin@example.invalid".into()),
            session_epoch: None,
        };
        let instance = random::<16>()?;
        let state = State {
            version: 1,
            database: database.canonicalize()?,
            instance: instance.clone(),
            admin: "admin".into(),
            revision: 0,
            users: [("admin".into(), admin)].into(),
            grants: Default::default(),
            tokens: Default::default(),
            audit: Default::default(),
        };
        {
            let _lock = acl.lock(true)?;
            acl.save(&state, true)?;
        }
        let mut cfg: config::Config = toml::from_str(
            "database='registry.redb'\nsources=['TEST']\nauthoritative_sources=['TEST']\nlisten='127.0.0.1:0'\nmax_connections=8\nio_timeout_seconds=5\nmax_snapshot_bytes=65536\n",
        )?;
        cfg.database = database;
        let authority = Authority::new(&cfg, None);
        let portal = Portal {
            acl,
            authority,
            instance,
            mail,
            sessions: BTreeMap::new(),
            attempts: Vec::new(),
        };
        Ok(Self {
            root,
            portal,
            signer,
        })
    }
    fn login(&mut self, open: &http::Reply) -> Result<Vec<u8>> {
        let start = call(
            &mut self.portal,
            open,
            "start",
            br#"{"operation":"login","user":"admin"}"#,
        )?;
        let message = start.data["message"].as_str().unwrap();
        let sig: Signature = self.signer.sign(message.as_bytes());
        let payload =
            json!({"password":"fixture-only operator","signature":STANDARD.encode(sig.to_der())});
        Ok(serde_json::to_vec(&payload)?)
    }
}

fn call(
    portal: &mut Portal,
    session: &http::Reply,
    action: &str,
    body: &[u8],
) -> Result<http::Reply> {
    portal.handle(
        &format!("/api/{action}"),
        session.cookie.as_ref().unwrap(),
        session.data["csrf"].as_str().unwrap(),
        body,
    )
}

#[test]
fn invalid_proof_consumes_challenge_and_login_rotates_cookie_and_csrf() -> Result<()> {
    let mut lab = Fixture::new()?;
    let guest = lab.portal.open(None, now()?)?;
    let proof = lab.login(&guest)?;
    assert!(call(&mut lab.portal, &guest, "finish", b"{}").is_err());
    assert!(call(&mut lab.portal, &guest, "finish", &proof).is_err());
    let proof = lab.login(&guest)?;
    let auth = call(&mut lab.portal, &guest, "finish", &proof)?;
    assert!(auth.cookie != guest.cookie && auth.data["csrf"] != guest.data["csrf"]);
    assert!(call(&mut lab.portal, &guest, "view", b"{}").is_err());
    assert!(call(&mut lab.portal, &auth, "finish", &proof).is_err());
    assert_eq!(
        call(&mut lab.portal, &auth, "view", b"{}")?.data["operator"],
        "admin"
    );
    let mut state = lab.portal.acl.load(&lab.portal.authority.database)?;
    state.users.get_mut("admin").unwrap().session_epoch = Some(random::<16>()?);
    lab.portal.acl.save(&state, false)?;
    assert!(call(&mut lab.portal, &auth, "view", b"{}").is_err());
    Ok(())
}

#[test]
fn stale_revision_expiry_and_session_capacity() -> Result<()> {
    let mut lab = Fixture::new()?;
    let time = now()?;
    let guest = lab.portal.open(None, time)?;
    let proof = lab.login(&guest)?;
    let mut state = lab.portal.acl.load(&lab.portal.authority.database)?;
    state.revision += 1;
    lab.portal.acl.save(&state, false)?;
    assert!(call(&mut lab.portal, &guest, "finish", &proof).is_err());
    let proof = lab.login(&guest)?;
    lab.portal.prune(now()? + CHALLENGE);
    assert!(call(&mut lab.portal, &guest, "finish", &proof).is_err());
    for _ in 0..SESSION_LIMIT + 5 {
        lab.portal.open(None, time)?;
    }
    assert_eq!(lab.portal.sessions.len(), SESSION_LIMIT);
    lab.portal.prune(time + IDLE + 3);
    assert!(lab.portal.sessions.is_empty());
    let active = Session {
        issued: time,
        seen: time + ABSOLUTE - 1,
        csrf: String::new(),
        operator: None,
        pending: None,
    };
    assert!(!active.current(time + ABSOLUTE) && !active.current(time - 1));
    Ok(())
}

#[test]
fn only_verified_mail_and_existing_key_allow_recovery() -> Result<()> {
    let mut lab = Fixture::new()?;
    let guest = lab.portal.open(None, now()?)?;
    let staff = br#"{"operation":"invite","user":"guest","email":"new@example.invalid"}"#;
    assert!(call(&mut lab.portal, &guest, "start", staff).is_err());
    let start = call(
        &mut lab.portal,
        &guest,
        "start",
        br#"{"operation":"recover","user":"admin"}"#,
    )?;
    let dir = lab.root.path().join("outbox");
    let file = fs::read_dir(dir)?.next().unwrap()?.path();
    let msg: Value = serde_json::from_slice(&fs::read(file)?)?;
    let code = msg["text"].as_str().unwrap().lines().nth(2).unwrap();
    assert_eq!(msg["to"], "admin@example.invalid");
    assert!(!start.data.to_string().contains(code));
    let wrong = SigningKey::from_slice(&rand::random::<[u8; 32]>()).unwrap();
    let sig: Signature = wrong.sign(start.data["message"].as_str().unwrap().as_bytes());
    let payload = serde_json::to_vec(
        &json!({"signature":STANDARD.encode(sig.to_der()),"secret":"replacement credential","code":code}),
    )?;
    assert!(call(&mut lab.portal, &guest, "finish", &payload).is_err());
    assert_eq!(
        lab.portal
            .acl
            .load(&lab.portal.authority.database)?
            .revision,
        0
    );
    assert!(
        call(
            &mut lab.portal,
            &guest,
            "start",
            br#"{"operation":"recover","user":"missing"}"#
        )?
        .data["message"]
            .is_string()
    );
    for address in [
        "a@example.invalid\nCc: other@example.invalid",
        "x..z@example.invalid",
        "two@examples.org,a@b.com",
    ] {
        assert!(mail::validate(address).is_err());
    }
    Ok(())
}

#[test]
fn invitations_require_commit_and_are_revocable_and_short_lived() -> Result<()> {
    let mut lab = Fixture::new()?;
    let now = now()?;
    let mut state = lab.portal.acl.load(&lab.portal.authority.database)?;
    let mail = &mut lab.portal.mail;
    let invite = mail.prepare_invite(&state, "new", "a@example.invalid", now)?;
    let dir = lab.root.path().join("outbox");
    let file = fs::read_dir(dir)?.next().unwrap()?.path();
    let msg: Value = serde_json::from_slice(&fs::read(file)?)?;
    let code = msg["text"].as_str().unwrap().lines().nth(2).unwrap();
    assert!(mail.verified_email(&state, "new", code, now).is_err());
    state.record("admin", "invite".into(), "new".into(), now)?;
    mail.activate("new".into(), invite);
    let mut recycled = lab.portal.acl.load(&lab.portal.authority.database)?;
    recycled.record("admin", "invite".into(), "new".into(), now)?;
    recycled.record("admin", "create_user".into(), "new".into(), now)?;
    recycled.record("admin", "remove_user".into(), "new".into(), now)?;
    assert!(mail.verified_email(&recycled, "new", code, now).is_err());
    assert!(mail.verified_email(&state, "other", code, now).is_err());
    assert!(mail.verified_email(&state, "new", code, now + 900).is_err());
    assert!(mail.verified_email(&state, "new", "wrong", now).is_err());
    assert_eq!(
        mail.verified_email(&state, "new", code, now)?,
        "a@example.invalid"
    );
    mail.cancel("new")?;
    assert!(mail.verified_email(&state, "new", code, now).is_err());
    assert!(
        mail.prepare_invite(&state, "user", "a@example.invalid", now)
            .is_err()
    );
    let invite = mail.prepare_invite(&state, "user", "b@example.invalid", now)?;
    mail.activate("user".into(), invite);
    mail.cancel("user")?;
    assert!(mail.invitations().is_empty());
    Ok(())
}

#[test]
fn restoring_a_previous_key_does_not_restore_browser_sessions() -> Result<()> {
    let lab = Fixture::new()?;
    let mut state = lab.portal.acl.load(&lab.portal.authority.database)?;
    let old = Operator::new(&state, "admin")?;
    let first = state.active("admin")?.public_key.clone();
    let replacement = SigningKey::from_slice(&rand::random::<[u8; 32]>()).unwrap();
    let second = PublicKey::from(replacement.verifying_key()).to_public_key_pem(LineEnding::LF)?;
    for public_key in [second, first] {
        state.apply(
            &lab.portal.authority,
            "admin",
            Action::ChangeKey { public_key },
            None,
            now()?,
        )?;
        assert!(old.check(&state).is_err());
    }
    Ok(())
}

#[test]
fn retired_authority_cannot_publish_delegate_or_issue_but_can_revoke() -> Result<()> {
    use crate::accounts::Scope;

    let mut lab = Fixture::new()?;
    let mut state = lab.portal.acl.load(&lab.portal.authority.database)?;
    let store = Arc::new(Store::open(&lab.portal.authority.database)?);
    let time = now()?;
    let scope = Scope {
        classes: ["person".to_owned()].into(),
        operations: ["create".to_owned()].into(),
        expires: time + 3600,
    };
    let maintainer = "OWNER-MNT";
    let secret = random::<24>()?;
    let hash = bcrypt::hash(&secret, 4)?;
    let mut links = BTreeMap::new();
    lab.portal.authority.store = Some(store.clone());
    lab.portal
        .authority
        .authoritative_sources
        .insert("OLD".into());
    for source in ["TEST", "OLD"] {
        let text = format!(
            "mntner: {maintainer}\nauth: BCRYPT-PW {hash}\nmnt-by: {maintainer}\nsource: {source}\n"
        );
        store.replace_authoritative_source(
            source,
            [crate::rpsl::parse(&text).map_err(anyhow::Error::msg)],
            None,
        )?;
        let result = state.apply(
            &lab.portal.authority,
            "admin",
            Action::Migrate {
                user: "admin".into(),
                source: source.into(),
                maintainer: maintainer.into(),
                scope: scope.clone(),
            },
            Some(&secret),
            time,
        )?;
        let grant = serde_json::from_slice::<Value>(&result)?["grant"]
            .as_str()
            .unwrap()
            .to_owned();
        links.insert(source, grant);
    }
    lab.portal.acl.save(&state, false)?;
    let guest = lab.portal.open(None, time)?;
    let proof = lab.login(&guest)?;
    let session = call(&mut lab.portal, &guest, "finish", &proof)?;
    let create = |source: &str| {
        serde_json::to_vec(&json!({
            "operation":"publish",
            "grant":links[source],
            "action":"create",
            "object_text":format!("person: Portal Test\naddress: Example Street\nphone: +1 202 555 0100\ne-mail: test@example.invalid\nnic-hdl: ID7-TEST\nmnt-by: OWNER-MNT\nsource: {source}\n")
        }))
    };
    let sign = |reply: &http::Reply| {
        let sig: Signature = lab
            .signer
            .sign(reply.data["message"].as_str().unwrap().as_bytes());
        serde_json::to_vec(
            &json!({"password":"fixture-only operator","signature":STANDARD.encode(sig.to_der())}),
        )
    };

    // Simulate a narrower authority list over the same ACL and store. Check
    // both preparing a new operation and revalidating a signed one.
    let old = create("OLD")?;
    let prepared = call(&mut lab.portal, &session, "start", &old)?;
    let proof = sign(&prepared)?;
    lab.portal.authority.authoritative_sources.remove("OLD");
    assert!(call(&mut lab.portal, &session, "finish", &proof).is_err());
    assert!(call(&mut lab.portal, &session, "start", &old).is_err());
    assert_eq!(store.source_local_serial("OLD")?, Some(0));
    let prepared = call(&mut lab.portal, &session, "start", &create("TEST")?)?;
    let result = call(&mut lab.portal, &session, "finish", &sign(&prepared)?)?;
    assert_eq!(result.data["published"], "create");
    assert_eq!(store.source_local_serial("TEST")?, Some(1));

    let colleague = Fixture::new()?;
    let staff = colleague
        .portal
        .acl
        .load(&colleague.portal.authority.database)?
        .users
        .remove("admin")
        .unwrap();
    state.users.insert("staff".into(), staff);
    let grant = links["OLD"].clone();
    for request in [
        Action::IssueToken {
            grant: grant.clone(),
            scope: scope.clone(),
        },
        Action::Delegate {
            grant: grant.clone(),
            user: "staff".into(),
            scope,
        },
    ] {
        assert!(
            state
                .apply(&lab.portal.authority, "admin", request, None, time)
                .is_err()
        );
    }
    assert!(state.tokens.is_empty());
    assert_eq!(state.grants.len(), 2);
    state.apply(
        &lab.portal.authority,
        "admin",
        Action::RevokeGrant { grant },
        None,
        time,
    )?;
    assert_eq!(state.grants.len(), 1);
    assert!(state.grants.contains_key(&links["TEST"]));
    Ok(())
}

#[test]
fn enrollment_can_retry_with_fresh_bounded_proofs_until_commit() -> Result<()> {
    let mut lab = Fixture::new()?;
    let time = now()?;
    let portal = &mut lab.portal;
    let mut state = portal.acl.load(&portal.authority.database)?;
    let invite = portal
        .mail
        .prepare_invite(&state, "new", "new@example.invalid", time)?;
    state.record("admin", "invite".into(), "new".into(), time)?;
    portal.acl.save(&state, false)?;
    portal.mail.activate("new".into(), invite);
    let path = fs::read_dir(lab.root.path().join("outbox"))?
        .next()
        .unwrap()?
        .path();
    let msg: Value = serde_json::from_slice(&fs::read(path)?)?;
    let code = msg["text"].as_str().unwrap().lines().nth(2).unwrap();
    let key = SigningKey::from_slice(&rand::random::<[u8; 32]>()).unwrap();
    let guest = portal.open(None, time)?;
    let request = |signer: &SigningKey| -> Result<Vec<u8>> {
        let public_key =
            PublicKey::from(signer.verifying_key()).to_public_key_pem(LineEnding::LF)?;
        Ok(serde_json::to_vec(
            &json!({"operation":"enroll", "user":"new", "public_key":public_key}),
        )?)
    };
    let prove = |portal: &mut Portal,
                 signer: &SigningKey,
                 secret: &str,
                 email_code: &str|
     -> Result<Vec<u8>> {
        let start = call(portal, &guest, "start", &request(signer)?)?;
        let sig: Signature = signer.sign(start.data["message"].as_str().unwrap().as_bytes());
        Ok(serde_json::to_vec(
            &json!({"signature":STANDARD.encode(sig.to_der()), "secret":secret, "code":email_code}),
        )?)
    };
    let secret = random::<24>()?;
    let duplicate_key = prove(portal, &lab.signer, &secret, code)?;
    assert!(call(portal, &guest, "finish", &duplicate_key).is_err());
    let weak_password = prove(portal, &key, "short", code)?;
    assert!(call(portal, &guest, "finish", &weak_password).is_err());
    let mut retry: Value = serde_json::from_slice(&weak_password)?;
    retry["secret"] = json!(secret);
    assert!(call(portal, &guest, "finish", &serde_json::to_vec(&retry)?).is_err());
    for _ in 2..12 {
        let wrong = prove(portal, &key, &secret, "invalid")?;
        assert!(call(portal, &guest, "finish", &wrong).is_err());
    }
    let another_guest = portal.open(None, time)?;
    assert!(call(portal, &another_guest, "start", &request(&key)?).is_err());
    assert_eq!(portal.mail.invitations().len(), 1);
    assert_eq!(portal.acl.load(&portal.authority.database)?.revision, 1);
    portal.prune(now()? + WINDOW);
    let valid = prove(portal, &key, &secret, code)?;
    call(portal, &guest, "finish", &valid)?;
    assert!(portal.mail.invitations().is_empty());
    assert!(call(portal, &guest, "finish", &valid).is_err());
    let saved = portal.acl.load(&portal.authority.database)?;
    assert_eq!(saved.revision, 2);
    assert_eq!(
        saved.active("new")?.email.as_deref(),
        Some("new@example.invalid")
    );
    assert!(saved.grants.is_empty() && saved.tokens.is_empty());
    Ok(())
}

#[test]
fn administrator_key_invites_are_scoped_and_not_interchangeable_with_mail() -> Result<()> {
    let mut lab = Fixture::new()?;
    let root = lab.portal.open(None, now()?)?;
    let proof = lab.login(&root)?;
    let root = call(&mut lab.portal, &root, "finish", &proof)?;
    let portal = &mut lab.portal;
    let guest = portal.open(None, now()?)?;
    let pem = |signer: &SigningKey| {
        PublicKey::from(signer.verifying_key()).to_public_key_pem(LineEnding::LF)
    };
    let approved = SigningKey::from_slice(&rand::random::<[u8; 32]>()).unwrap();
    let other = SigningKey::from_slice(&rand::random::<[u8; 32]>()).unwrap();
    let new_key = pem(&approved)?;
    let invitation =
        serde_json::to_vec(&json!({"operation":"invite_key","user":"new","public_key":new_key}))?;
    assert!(call(portal, &guest, "start", &invitation).is_err());
    let approve = call(portal, &root, "start", &invitation)?;
    assert_eq!(approve.data["key_digest"], digest(&new_key));
    let sig: Signature = lab
        .signer
        .sign(approve.data["message"].as_str().unwrap().as_bytes());
    let proof = serde_json::to_vec(
        &json!({"password":"fixture-only operator","signature":STANDARD.encode(sig.to_der())}),
    )?;
    call(portal, &root, "finish", &proof)?;
    let state = portal.acl.load(&portal.authority.database)?;
    assert!(
        portal
            .mail
            .verify_key_invite(&state, "new", &new_key, now()? + 900)
            .is_err()
    );
    let mut retired = portal.acl.load(&portal.authority.database)?;
    retired.users.get_mut("admin").unwrap().session_epoch = Some(random::<16>()?);
    assert!(
        portal
            .mail
            .verify_key_invite(&retired, "new", &new_key, now()?)
            .is_err()
    );
    let enroll = |portal: &mut Portal,
                  signer: &SigningKey,
                  operation: &str,
                  code: &str,
                  secret: &str|
     -> Result<Vec<u8>> {
        let intent = serde_json::to_vec(
            &json!({"operation":operation,"user":"new","public_key":pem(signer)?}),
        )?;
        let start = call(portal, &guest, "start", &intent)?;
        let signature: Signature = signer.sign(start.data["message"].as_str().unwrap().as_bytes());
        Ok(serde_json::to_vec(
            &json!({"signature":STANDARD.encode(signature.to_der()),"secret":secret,"code":code}),
        )?)
    };
    let secret = random::<24>()?;
    for (key, op, code, pw) in [
        (&other, "enroll_key", "", secret.as_str()),
        (&approved, "enroll", "", secret.as_str()),
        (&approved, "enroll_key", "unused", secret.as_str()),
        (&approved, "enroll_key", "", "short"),
    ] {
        let attempt = enroll(portal, key, op, code, pw)?;
        assert!(call(portal, &guest, "finish", &attempt).is_err());
        assert!(call(portal, &guest, "finish", &attempt).is_err());
        assert_eq!(portal.mail.invitations().len(), 1);
    }
    let ok = enroll(portal, &approved, "enroll_key", "", &secret)?;
    call(portal, &guest, "finish", &ok)?;
    assert!(call(portal, &guest, "finish", &ok).is_err());
    assert!(portal.mail.invitations().is_empty());
    assert!(
        fs::read_dir(lab.root.path().join("outbox"))?
            .next()
            .is_none()
    );
    let state = portal.acl.load(&portal.authority.database)?;
    assert_eq!(state.active("new")?.public_key, new_key);
    assert!(state.active("new")?.email.is_none());
    assert!(state.grants.is_empty() && state.tokens.is_empty());
    assert!(state.revision == 2);
    Ok(())
}
