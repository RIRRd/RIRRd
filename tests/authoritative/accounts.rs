//! Exercise the shipped CLI, live HTTP write path and hot ACL revocation.
//! Every operator signing key and token is created inside the temporary lab.
use super::*;
use p256::{
    PublicKey,
    ecdsa::{Signature, SigningKey, signature::Signer},
    pkcs8::{EncodePublicKey, LineEnding},
};
use std::time::{SystemTime, UNIX_EPOCH};

struct Operator<'a> {
    config: &'a Path,
    name: &'a str,
    password: &'a str,
    key: SigningKey,
}

fn pipe(command: &mut Command, passwords: &[&str]) -> Output {
    let mut child = command
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    writeln!(child.stdin.take().unwrap(), "{}", passwords.join("\n")).unwrap();
    let result = child.wait_with_output().unwrap();
    for secret in passwords {
        for data in [&result.stdout, &result.stderr] {
            assert!(!String::from_utf8_lossy(data).contains(secret));
        }
    }
    result
}

impl<'a> Operator<'a> {
    fn new(config: &'a Path, name: &'a str, password: &'a str) -> Self {
        let key = SigningKey::from_slice(&rand::random::<[u8; 32]>()).unwrap();
        Self {
            config,
            name,
            password,
            key,
        }
    }

    fn pem(&self) -> String {
        PublicKey::from(self.key.verifying_key())
            .to_public_key_pem(LineEnding::LF)
            .unwrap()
    }

    fn account(&self, action: &str) -> Command {
        let mut command = cli(self.config);
        command.args(["account", action, "--user", self.name]);
        command
    }

    fn init(&self) {
        let path = self.config.with_extension("pub");
        fs::write(&path, self.pem()).unwrap();
        success(pipe(
            self.account("init").arg("--public-key").arg(path),
            &[self.password],
        ));
    }

    fn request(&self, value: &Value) -> PathBuf {
        let path = self.config.with_extension("json");
        fs::write(&path, value.to_string()).unwrap();
        path
    }

    fn challenge(&self, value: &Value) -> Output {
        self.account("challenge")
            .arg("--request")
            .arg(self.request(value))
            .output()
            .unwrap()
    }

    fn sign(&self, value: &Value) -> Signature {
        let bytes = success(self.challenge(value));
        assert!(bytes.starts_with(b"RIRRd-Account-v1\n"));
        self.key.sign(&bytes)
    }

    fn apply(&self, value: &Value, signature: &Signature, passwords: &[&str]) -> Output {
        let path = self.config.with_extension("der");
        fs::write(&path, signature.to_der().as_bytes()).unwrap();
        pipe(
            self.account("apply")
                .arg("--request")
                .arg(self.request(value))
                .arg("--signature")
                .arg(path),
            passwords,
        )
    }

    fn run(&self, value: &Value, second: Option<&str>) -> Output {
        let mut secrets = vec![self.password];
        secrets.extend(second);
        self.apply(value, &self.sign(value), &secrets)
    }
    fn ok(&self, value: &Value, second: Option<&str>) -> Value {
        serde_json::from_slice(&success(self.run(value, second))).unwrap()
    }
}

fn registry(path: &Path) -> PathBuf {
    let config = setup(path);
    let directory = path.join("acl");
    fs::create_dir(&directory).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&directory, fs::Permissions::from_mode(0o700)).unwrap();
    }
    writeln!(
        fs::OpenOptions::new().append(true).open(&config).unwrap(),
        "[accounts]\ndirectory = \"acl\""
    )
    .unwrap();
    config
}

#[track_caller]
fn token_submit(address: SocketAddr, token: &str, objects: &[&str], delete: bool, result: &str) {
    let body = json!({"objects":objects.iter().map(|o|json!({"object_text":o})).collect::<Vec<_>>(),"api_keys":[token]});
    let report = http(
        address,
        if delete { "DELETE" } else { "POST" },
        "/v1/submit/",
        body,
    );
    assert!(!report.to_string().contains(token));
    assert_eq!(
        report["summary"][result],
        objects.len(),
        "{result}: {report}"
    );
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

const CONTACT: &str = "person: Account Test\naddress: Documentation Road\nphone: +1 202 555 0100\ne-mail: account@example.invalid\nnic-hdl: SCOPED-TEST\nmnt-by: OWNER-MNT\nsource: TEST\n";

#[test]
fn authoritative_operator_bootstrap_and_rotation_invalidate_same_text_account_links() {
    let dir = tempfile::tempdir().unwrap();
    let config = registry(dir.path());
    let admin = Operator::new(&config, "admin", "fixture enrollment password");
    admin.init();
    let scope = json!({"classes":["person"],"operations":["create","modify"],"expires":now()+3600});
    let grant = admin.ok(
        &json!({"action":"migrate","user":"admin","source":"TEST","maintainer":"OWNER-MNT","scope":scope}),
        Some(OWNER),
    )["grant"].clone();
    let issued = admin.ok(
        &json!({"action":"issue_token","grant":grant,"scope":scope}),
        None,
    );
    let token = issued["api_key"].as_str().unwrap();
    let password = "fixture override operator";
    let file = dir.path().join("operator.hash");
    fs::write(&file, bcrypt::hash(password, 10).unwrap()).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&file, fs::Permissions::from_mode(0o600)).unwrap();
    }
    let raw = fs::read_to_string(dir.path().join("bootstrap.rpsl")).unwrap();
    let same = raw.split("\n\n").nth(1).unwrap().to_owned() + "\n";
    let new_owner = same.replace("source: TEST", "source: OTHER");
    let contact = CONTACT
        .replace("SCOPED-TEST", "BOOT-TEST")
        .replace("source: TEST", "source: OTHER");
    {
        let (_server, address) = Server::start_with_args(
            &config,
            &["--authoritative-override-hash-file", file.to_str().unwrap()],
        );
        let write = |objects: &[&str], result: &str| {
            let body = json!({"objects":objects.iter().map(|s|json!({"object_text":s})).collect::<Vec<_>>(),"override":password});
            let report = http(address, "POST", "/v1/submit/", body);
            for secret in [password, token, "BCRYPT-PW", "$2"] {
                assert!(!report.to_string().contains(secret));
            }
            assert_eq!(
                report["summary"][result],
                objects.len(),
                "{result}: {report}"
            );
        };
        // No preexisting record in OTHER. The mutually referencing owner
        // and contact must enter in one transaction, in either input order.
        submit(address, &[&new_owner, &contact], &[OWNER], false, "failed");
        write(&[&new_owner], "failed");
        write(&[&contact, &new_owner], "successful_create");
        submit(address, &[&contact], &[OWNER], false, "successful_modify");
        token_submit(address, token, &[CONTACT], false, "successful_create");
        write(&[&same], "successful_modify");
        token_submit(address, token, &[CONTACT], false, "failed");
        submit(address, &[CONTACT], &[OWNER], false, "successful_modify");
    }
    let history = |source: &str| -> Vec<Value> {
        let data = success(
            cli(&config)
                .args(["source", "history", "--source", source])
                .output()
                .unwrap(),
        );
        assert!(!String::from_utf8_lossy(&data).contains(password));
        serde_json::from_slice(&data).unwrap()
    };
    assert_eq!(history("TEST")[1]["action"], "override-update");
    let bootstrap = history("OTHER");
    assert_eq!(bootstrap.len(), 3);
    assert_eq!(bootstrap[1]["action"], "override-create");
    assert_eq!(bootstrap[2]["action"], "override-create");
    success(cli(&config).args(["database", "verify"]).output().unwrap());
}

#[test]
fn accounts_require_both_factors_single_use_and_migration_proof() {
    let dir = tempfile::tempdir().unwrap();
    let config = registry(dir.path());
    let admin = Operator::new(&config, "admin", "initial test operator");
    let user = Operator::new(&config, "operator", "other test operator");
    admin.init();
    let list = json!({"action":"list"});
    let sig = admin.sign(&list);
    assert!(!admin.apply(&list, &sig, &[user.password]).status.success());
    assert!(!admin.apply(&list, &sig, &[admin.password]).status.success());
    let wrong_signature = user.key.sign(&success(admin.challenge(&list)));
    assert!(
        !admin
            .apply(&list, &wrong_signature, &[admin.password])
            .status
            .success()
    );
    let sig = admin.sign(&list);
    let replace = json!({"action":"change_key","public_key":user.pem()});
    assert!(
        !admin
            .apply(&replace, &sig, &[admin.password])
            .status
            .success()
    );
    assert!(!admin.apply(&list, &sig, &[admin.password]).status.success());
    assert!(!user.challenge(&list).status.success());
    assert!(
        !admin
            .challenge(&json!({"action":"change_key","public_key":"PRIVATE"}))
            .status
            .success()
    );
    let scope = json!({"classes":["person"],"operations":["create","delete"],"expires":now()+3600});
    let migrate = json!({"action":"migrate","user":"admin","source":"TEST","maintainer":"OWNER-MNT","scope":scope});
    let before = export(&config);
    assert!(!admin.run(&migrate, Some(PARENT)).status.success());
    let grant = admin.ok(&migrate, Some(OWNER))["grant"].clone();
    assert_eq!(before, export(&config));
    let mut wider = scope.clone();
    wider["classes"] = json!(["mntner"]);
    assert!(
        !admin
            .challenge(&json!({"action":"issue_token","grant":grant,"scope":wider}))
            .status
            .success()
    );
    let token = admin.ok(
        &json!({"action":"issue_token","grant":grant,"scope":scope}),
        None,
    );
    let secret = token["api_key"].as_str().unwrap();
    let state = fs::read_to_string(dir.path().join("acl/accounts-v1.json")).unwrap();
    for value in [secret, admin.password, OWNER] {
        assert!(!state.contains(value));
    }
    {
        let (_server, address) = Server::start(&config);
        token_submit(address, secret, &[CONTACT], false, "successful_create");
        token_submit(address, secret, &[CONTACT], false, "failed");
        token_submit(address, secret, &[CONTACT], true, "successful_delete");
        let key = token["token_id"].clone();
        let report = admin.ok(&list, None);
        assert_eq!(report["tokens"][0]["token_id"], key);
        for field in [
            secret,
            "password_hash",
            "public_key",
            "pending",
            "request_digest",
        ] {
            assert!(!report.to_string().contains(field));
        }
        admin.ok(&json!({"action":"revoke_token","token_id":key}), None);
        let fresh = CONTACT.replace("SCOPED-TEST", "SECOND-TEST");
        token_submit(address, secret, &[&fresh], false, "failed");
        submit(address, &[&fresh], &[OWNER], false, "successful_create");
    }
}

#[test]
fn accounts_enforce_narrowing_authority_and_recursive_hot_revocation() {
    let dir = tempfile::tempdir().unwrap();
    let config = registry(dir.path());
    let admin = Operator::new(&config, "admin", "primary test operator");
    let user = Operator::new(&config, "operator", "second test operator");
    admin.init();
    let allocation = "inetnum: 198.18.16.0 - 198.18.16.255\nnetname: Documentation\ncountry: GB\nadmin-c: BOOT-TEST\ntech-c: BOOT-TEST\nstatus: ASSIGNED PA\nmnt-by: PARENT-MNT\nsource: TEST\n";
    success(update(&config, allocation, &[PARENT], false));
    admin.ok(
        &json!({"action":"create_user","user":user.name,"public_key":user.pem()}),
        Some(user.password),
    );
    let scope = json!({"classes":["person","route"],"operations":["create","modify","delete"],"expires":now()+3600});
    let migration = json!({"action":"migrate","source":"TEST","maintainer":"OWNER-MNT","user":"admin","scope":scope});
    assert!(!user.run(&migration, Some(OWNER)).status.success());
    let grant = admin.ok(&migration, Some(OWNER))["grant"].clone();
    let mut narrower = scope.clone();
    narrower["operations"] = json!(["create", "modify"]);
    let delegate = json!({"action":"delegate","grant":grant,"user":user.name,"scope":narrower});
    let child = admin.ok(&delegate, None)["grant"].clone();
    let request = json!({"action":"issue_token","grant":child,"scope":narrower});
    assert!(!admin.run(&request, None).status.success());
    assert!(
        !user
            .run(
                &json!({"action":"issue_token","grant":child,"scope":scope}),
                None
            )
            .status
            .success()
    );
    let token = user.ok(&request, None);
    let secret = token["api_key"].as_str().unwrap();
    let (_server, address) = Server::start(&config);
    let changed = CONTACT.replace("Documentation Road", "Changed Road");
    let other = CONTACT.replace("SCOPED-TEST", "SECOND-TEST");
    let wrong = CONTACT.replace("OWNER-MNT", "PARENT-MNT");
    let route = "route: 198.18.16.0/24\norigin: AS64496\nmnt-by: OWNER-MNT\nsource: TEST\n";
    token_submit(
        address,
        secret,
        &[&CONTACT.replace("source: TEST", "source: OTHER")],
        false,
        "failed",
    );
    token_submit(address, secret, &[CONTACT, route], false, "failed");
    token_submit(address, secret, &[CONTACT], false, "successful_create");
    token_submit(address, secret, &[&wrong], false, "failed");
    token_submit(address, secret, &[&changed], false, "successful_modify");
    token_submit(address, secret, &[CONTACT], true, "failed");
    token_submit(address, secret, &[allocation], false, "failed");
    token_submit(
        address,
        secret,
        &["mntner: OWNER-MNT\nsource: TEST\n"],
        true,
        "failed",
    );
    let mut invalid = secret.to_string();
    invalid.replace_range(0..1, if secret.starts_with('0') { "1" } else { "0" });
    token_submit(address, &invalid, &[&other], false, "failed");
    admin.ok(&json!({"action":"disable","user":user.name}), None);
    token_submit(address, secret, &[&other], false, "failed");
    assert!(!user.challenge(&json!({"action":"list"})).status.success());
    admin.ok(&json!({"action":"enable","user":user.name}), None);
    token_submit(address, secret, &[&other], false, "failed");
    let new_child = admin.ok(&delegate, None)["grant"].clone();
    let replacement = user.ok(
        &json!({"action":"issue_token","grant":new_child,"scope":narrower}),
        None,
    );
    let new_secret = replacement["api_key"].as_str().unwrap();
    token_submit(address, new_secret, &[&other], false, "successful_create");
    admin.ok(&json!({"action":"revoke_grant","grant":grant}), None);
    token_submit(address, new_secret, &[&other], false, "failed");
    let final_state = admin.ok(&json!({"action":"list"}), None);
    assert_eq!(final_state["tokens"], json!([]));
    assert_eq!(final_state["grants"], json!([]));
}

#[test]
fn accounts_invalidate_after_same_text_maintainer_write_and_source_rebase() {
    exercise_account_invalidation(false);
}

#[test]
fn compact_conversion_preserves_live_tokens_and_invalidates_stale_bindings() {
    exercise_account_invalidation(true);
}

fn exercise_account_invalidation(convert: bool) {
    let dir = tempfile::tempdir().unwrap();
    let config = registry(dir.path());
    let admin = Operator::new(&config, "admin", "test registry operator");
    admin.init();
    let bootstrap = dir.path().join("bootstrap.rpsl");
    let raw = fs::read_to_string(&bootstrap).unwrap();
    let maintainer = raw.split("\n\n").nth(1).unwrap().to_owned() + "\n";
    let link = || {
        let scope =
            json!({"classes":["person"],"operations":["create","modify"],"expires":now()+3600});
        let grant=admin.ok(&json!({"action":"migrate","user":"admin","source":"TEST","maintainer":"OWNER-MNT","scope":scope}),Some(OWNER))["grant"].clone();
        let token = admin.ok(
            &json!({"action":"issue_token","grant":grant,"scope":scope}),
            None,
        );
        (grant, token["api_key"].as_str().unwrap().to_owned())
    };
    let (grant, token) = link();
    if convert {
        // Keep the ACL and issued token while switching the offline registry.
        let converted = dir.path().join("compact.redb");
        success(
            cli(&config)
                .args(["database", "to-compact", "--file"])
                .arg(&converted)
                .output()
                .unwrap(),
        );
        let path = dir.path().join("registry.redb");
        fs::rename(&path, dir.path().join("native.redb")).unwrap();
        fs::rename(converted, path).unwrap();
        let stats = success(cli(&config).args(["database", "stats"]).output().unwrap());
        assert_eq!(
            serde_json::from_slice::<Value>(&stats).unwrap()["compact"],
            true
        );
    }
    {
        let (_server, address) = Server::start(&config);
        let lock = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(dir.path().join("acl/accounts.lock"))
            .unwrap();
        fs2::FileExt::try_lock_exclusive(&lock).unwrap();
        token_submit(address, &token, &[CONTACT], false, "failed");
        // A concurrent process spawn can briefly inherit a descriptor until
        // exec. Release this test's lock before asking the server to write.
        fs2::FileExt::unlock(&lock).unwrap();
        drop(lock);
        token_submit(address, &token, &[CONTACT], false, "successful_create");
    }
    success(update(&config, &maintainer, &[OWNER], false));
    {
        let (_server, address) = Server::start(&config);
        token_submit(address, &token, &[CONTACT], false, "failed");
    }
    admin.ok(&json!({"action":"revoke_grant","grant":grant}), None);
    let (_, fresh) = link();
    {
        let (_server, address) = Server::start(&config);
        token_submit(address, &fresh, &[CONTACT], false, "successful_modify");
    }
    success(
        cli(&config)
            .args([
                "import",
                "snapshot",
                "--source",
                "TEST",
                "--authoritative-restore",
                "--file",
            ])
            .arg(bootstrap)
            .output()
            .unwrap(),
    );
    {
        let (_server, address) = Server::start(&config);
        token_submit(address, &fresh, &[CONTACT], false, "failed");
        submit(address, &[CONTACT], &[OWNER], false, "successful_create");
    }
    success(cli(&config).args(["database", "verify"]).output().unwrap());
}

#[test]
fn accounts_rotate_reset_and_remove_users_and_expire_stale_challenges() {
    let dir = tempfile::tempdir().unwrap();
    let config = registry(dir.path());
    let admin = Operator::new(&config, "admin", "first testing password");
    let user = Operator::new(&config, "worker", "second testing password");
    let changed = Operator::new(&config, "worker", "third testing password");
    let reset = Operator::new(&config, "worker", "fourth testing password");
    admin.init();
    let list = json!({"action":"list"});
    let create = json!({"action":"create_user","user":"worker","public_key":user.pem()});
    admin.ok(&create, Some(user.password));
    let pending = user.sign(&list);
    assert!(
        !admin
            .run(&json!({"action":"disable","user":"admin"}), None)
            .status
            .success()
    );
    let next = "final temporary password";
    admin.ok(&json!({"action":"change_password"}), Some(next));
    assert!(
        !user
            .apply(&list, &pending, &[user.password])
            .status
            .success()
    );
    assert!(!admin.run(&list, None).status.success());
    let admin = Operator {
        password: next,
        ..admin
    };
    user.ok(
        &json!({"action":"change_key","public_key":changed.pem()}),
        None,
    );
    assert!(!user.run(&list, None).status.success());
    let key = changed.sign(&list);
    success(changed.apply(&list, &key, &[user.password]));
    admin.ok(
        &json!({"action":"reset_user","user":"worker","public_key":reset.pem()}),
        Some(reset.password),
    );
    let stale = changed.sign(&list);
    assert!(
        !changed
            .apply(&list, &stale, &[user.password])
            .status
            .success()
    );
    let visible = reset.ok(&list, None);
    assert_eq!(visible["users"].as_array().unwrap().len(), 1);
    admin.ok(&json!({"action":"remove_user","user":"worker"}), None);
    assert!(!reset.challenge(&list).status.success());
    // A reused name cannot read a predecessor's audit targets.
    admin.ok(&create, Some(user.password));
    assert_eq!(user.ok(&list, None)["audit"], json!([]));
    assert!(
        admin.ok(&list, None)["audit"]
            .as_array()
            .unwrap()
            .iter()
            .any(|a| a["actor"] == "worker")
    );
}

#[test]
fn intake_http_token_uses_stored_contact_after_authorized_change() {
    let dir = tempfile::tempdir().unwrap();
    let config = registry(dir.path());
    let admin = Operator::new(&config, "admin", "mail test operator");
    admin.init();
    let scope = json!({"classes":["person"],"operations":["create","modify"],"expires":now()+3600});
    let grant=admin.ok(&json!({"action":"migrate","user":"admin","source":"TEST","maintainer":"OWNER-MNT","scope":scope}),Some(OWNER))["grant"].clone();
    let issued = admin.ok(
        &json!({"action":"issue_token","grant":grant,"scope":scope}),
        None,
    );
    let secret = issued["api_key"].as_str().unwrap();
    let outbox = dir.path().join("outbox");
    fs::create_dir(&outbox).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&outbox, fs::Permissions::from_mode(0o700)).unwrap();
    }
    let (_server, address) = Server::start_with_args(
        &config,
        &[
            "--mail-source",
            "TEST",
            "--mail-outbox",
            outbox.to_str().unwrap(),
        ],
    );
    let old = CONTACT.replace("source: TEST", "notify: test@example.invalid\nsource: TEST");
    let proposed = old.replace("notify: test@", "notify: unrelated@");
    token_submit(address, secret, &[&old], false, "successful_create");
    token_submit(address, secret, &[&proposed], false, "successful_modify");
    let start = std::time::Instant::now();
    let json = loop {
        if let Some(path) = fs::read_dir(&outbox)
            .unwrap()
            .map(|p| p.unwrap().path())
            .find(|p| p.extension().is_some_and(|e| e == "json"))
        {
            break fs::read_to_string(path).unwrap();
        }
        assert!(
            start.elapsed() < Duration::from_secs(20),
            "token mail missing"
        );
        thread::sleep(Duration::from_millis(100));
    };
    assert!(!json.contains(secret));
    assert!(!json.contains("unrelated@"));
    let message: Value = serde_json::from_str(&json).unwrap();
    assert_eq!(message["to"], "test@example.invalid");
    assert!(message["text"].as_str().unwrap().contains("Modified 1"));
}
