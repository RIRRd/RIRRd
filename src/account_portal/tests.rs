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
fn invitations_require_commit_and_are_single_use_revocable_and_short_lived() -> Result<()> {
    let mut lab = Fixture::new()?;
    let now = now()?;
    let mut state = lab.portal.acl.load(&lab.portal.authority.database)?;
    let mail = &mut lab.portal.mail;
    let invite = mail.prepare_invite(&state, "new", "a@example.invalid", now)?;
    let dir = lab.root.path().join("outbox");
    let file = fs::read_dir(dir)?.next().unwrap()?.path();
    let msg: Value = serde_json::from_slice(&fs::read(file)?)?;
    let code = msg["text"].as_str().unwrap().lines().nth(2).unwrap();
    assert!(mail.redeem(&state, "new", code, now).is_err());
    state.record("admin", "invite".into(), "new".into(), now)?;
    mail.activate("new".into(), invite);
    let mut recycled = lab.portal.acl.load(&lab.portal.authority.database)?;
    recycled.record("admin", "invite".into(), "new".into(), now)?;
    recycled.record("admin", "create_user".into(), "new".into(), now)?;
    recycled.record("admin", "remove_user".into(), "new".into(), now)?;
    assert!(mail.redeem(&recycled, "new", code, now).is_err());
    assert!(mail.redeem(&state, "other", code, now).is_err());
    assert!(mail.redeem(&state, "new", code, now + 900).is_err());
    assert!(mail.redeem(&state, "new", "wrong", now).is_err());
    assert_eq!(mail.redeem(&state, "new", code, now)?, "a@example.invalid");
    assert!(mail.redeem(&state, "new", code, now).is_err());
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
