//! Synthetic Maildir producer and isolated local HTTP submissions.
//! No SMTP worker is started, even in recovery tests.
use super::*;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

fn wait(mut done: impl FnMut() -> bool) {
    let start = Instant::now();
    while !done() {
        assert!(
            start.elapsed() < Duration::from_secs(25),
            "mail processing deadline"
        );
        thread::sleep(Duration::from_millis(60));
    }
}
fn private(path: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = if path.is_dir() { 0o700 } else { 0o600 };
        fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
    }
    #[cfg(not(unix))]
    let _ = path;
}
fn plain(id: usize, body: &str) -> String {
    let t = time::OffsetDateTime::from_unix_timestamp(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64,
    )
    .unwrap();
    let month = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ][t.month() as usize - 1];
    let date = format!(
        "{:02} {month} {} {:02}:{:02}:{:02} +0000",
        t.day(),
        t.year(),
        t.hour(),
        t.minute(),
        t.second()
    );
    format!(
        "Return-Path: <untrusted@example.invalid>\nReceived: from local fixture\n by mail.example.invalid\nFrom: Synthetic Sender <untrusted@example.invalid>\nTo: updates@example.invalid\nMessage-ID: <event-{id}@example.invalid>\nSubject: IRR update\nDate: {date}\nMIME-Version: 1.0\nContent-Type: text/plain; charset=UTF-8\nContent-Transfer-Encoding: 8bit\n\n{body}\n"
    )
}

impl MailLab {
    fn inbox(&self) -> PathBuf {
        self.config.with_extension("maildir")
    }
    fn prepare(&self) {
        let path = self.inbox();
        for dir in [
            &path,
            &path.join("new"),
            &path.join("cur"),
            &path.join("tmp"),
        ] {
            fs::create_dir(dir).unwrap();
            private(dir);
        }
    }
    fn deliver(&self, name: &str, text: &str, in_cur: bool) {
        let tmp = self.inbox().join("tmp").join(name);
        fs::write(&tmp, text).unwrap();
        private(&tmp);
        fs::rename(
            tmp,
            self.inbox()
                .join(if in_cur { "cur" } else { "new" })
                .join(name),
        )
        .unwrap();
    }
    fn consume(&self, password: bool) -> (Server, SocketAddr) {
        let path = self.inbox();
        let mut args = vec![
            "--mail-source",
            "TEST",
            "--mail-inbox",
            path.to_str().unwrap(),
            "--mail-recipient",
            "updates@example.invalid",
            "--mail-outbox",
            self.spool.to_str().unwrap(),
            "--mail-verified-contact",
            "verified@EXAMPLE.invalid",
        ];
        if password {
            args.push("--mail-allow-passwords");
        }
        Server::start_with_args(&self.config, &args)
    }
    fn http_only(&self) -> (Server, SocketAddr) {
        Server::start_with_args(
            &self.config,
            &[
                "--mail-source",
                "TEST",
                "--mail-outbox",
                self.spool.to_str().unwrap(),
            ],
        )
    }
    fn idle(&self) {
        wait(|| {
            ["new", "cur"].iter().all(|dir| {
                fs::read_dir(self.inbox().join(dir))
                    .unwrap()
                    .next()
                    .is_none()
            })
        });
    }
    fn serial(&self) -> u64 {
        serde_json::from_slice::<Value>(&success(
            cli(&self.config)
                .args(["source", "status", "--source", "TEST"])
                .output()
                .unwrap(),
        ))
        .unwrap()["local_serial"]
            .as_u64()
            .unwrap()
    }
    fn reports(&self) -> Vec<Value> {
        fs::read_dir(&self.spool)
            .unwrap()
            .map(|p| p.unwrap().path())
            .filter(|p| p.extension().is_some_and(|x| x == "json"))
            .map(|p| {
                let raw = fs::read_to_string(p).unwrap();
                for secret in [
                    "untrusted@example.invalid",
                    "arbitrary@example.invalid",
                    OWNER,
                    PARENT,
                    "Signed Contact",
                    "notify:",
                    "signature:",
                    "remarks:",
                    "event-",
                ] {
                    assert!(
                        !raw.contains(secret),
                        "sensitive submission data leaked to mail"
                    );
                }
                serde_json::from_str(&raw).unwrap()
            })
            .collect()
    }
    fn expect(&self, recipients: &[&str]) {
        wait(|| self.reports().len() >= recipients.len());
        let mut result = self
            .reports()
            .into_iter()
            .map(|v| v["to"].as_str().unwrap().to_owned())
            .collect::<Vec<_>>();
        result.sort_unstable();
        let mut expected = recipients.to_vec();
        expected.sort_unstable();
        assert_eq!(result, expected);
    }
}

const OWNER_NFY: &str = "owner-nfy@example.invalid";
const OWNER_UPD: &str = "owner-upd@example.invalid";
const SIGNER: &str = "signer@example.invalid";
const VERIFIED: &str = "verified@example.invalid";

#[test]
fn intake_password_changes_are_atomic_replayed_once_and_alert_only_prior_contacts() {
    let lab = MailLab::new();
    lab.prepare();
    let contact = CONTACT.replace(
        "source: TEST",
        "notify: Verified@example.invalid\nnotify: verified@example.invalid\nnotify: arbitrary@example.invalid\nsource: TEST",
    );
    let create = plain(1, &format!("{contact}password: {OWNER}\n"));
    let second = CONTACT.replace("SIGNED-TEST", "SECOND-TEST");
    let batch = plain(
        2,
        &format!(
            "password: {OWNER}\n\n{second}\n{}",
            ROUTE.replace("source: TEST", "source: OTHER")
        ),
    );
    lab.deliver("001", &create, false);
    lab.deliver("002", &batch, false);
    let (server, _) = lab.consume(true);
    lab.idle();
    lab.expect(&[OWNER_NFY]);
    drop(server);
    assert_eq!(lab.serial(), 3);
    let rows = String::from_utf8(export(&lab.config)).unwrap();
    assert!(rows.contains("SIGNED-TEST"));
    assert!(!rows.contains("SECOND-TEST"));
    assert!(!rows.contains(OWNER));
    let modified = contact.replace("Documentation Road", "Changed Road");
    for (i, msg) in [
        create,
        plain(3, &format!("password: {PARENT}\n\n{contact}")),
        plain(4, &format!("{contact}password: {PARENT}")),
        plain(5, &format!("password: {OWNER}\n\n{modified}")),
    ]
    .iter()
    .enumerate()
    {
        lab.deliver(&format!("m-{i}"), msg, false);
    }
    let (server, _) = lab.consume(true);
    lab.idle();
    lab.expect(&[OWNER_NFY, OWNER_NFY, OWNER_UPD, VERIFIED]);
    drop(server);
    assert_eq!(lab.serial(), 4);
    assert!(
        String::from_utf8(export(&lab.config))
            .unwrap()
            .contains("Changed Road")
    );
    lab.deliver(
        "delete",
        &plain(
            6,
            &format!("{DELETE}delete: end of test\npassword: {OWNER}"),
        ),
        true,
    );
    let (server, _) = lab.consume(true);
    lab.idle();
    lab.expect(&[
        OWNER_NFY, OWNER_NFY, OWNER_NFY, OWNER_UPD, VERIFIED, VERIFIED,
    ]);
    drop(server);
    assert_eq!(lab.serial(), 5);
    assert!(
        !String::from_utf8(export(&lab.config))
            .unwrap()
            .contains("SIGNED-TEST")
    );
}

#[test]
fn intake_signed_mail_checks_delegation_and_never_downgrades_to_password() {
    let lab = MailLab::new();
    lab.prepare();
    let message = lab.message(2, "upsert", CONTACT);
    let trace = "Received: from test.example.invalid\r\n";
    let plain_bad = plain(2, &format!("{CONTACT}password: {OWNER}"));
    for (i, invalid) in [
        plain_bad,
        message.replace("Signed Contact", "Other Contact"),
        message.replacen(
            "Content-Type: multipart/signed",
            "Content-Transfer-Encoding: base64\r\nContent-Type: multipart/signed",
            1,
        ),
        message.replacen(
            "Content-Transfer-Encoding: 7bit",
            "Content-Transfer-Encoding: quoted-printable",
            1,
        ),
        message.replace("updates@example.invalid", "other@example.invalid"),
        message.replace("subject: RIRRd update", "subject: different"),
        message.replacen("From: signer", "From: wrong", 1),
    ]
    .iter()
    .enumerate()
    {
        lab.deliver(&i.to_string(), invalid, false);
    }
    lab.deliver("valid", &format!("{trace}{message}"), false);
    let (server, _) = lab.consume(false);
    lab.idle();
    lab.expect(&[OWNER_NFY, SIGNER]);
    drop(server);
    assert_eq!(lab.serial(), 3);
    let deletion = lab.message(3, "delete", DELETE);
    lab.deliver("delete", &deletion.replace("\r\n", "\n"), true);
    lab.deliver("repeat", &message, false);
    let (server, _) = lab.consume(false);
    lab.idle();
    lab.expect(&[OWNER_NFY, SIGNER, OWNER_NFY, SIGNER]);
    drop(server);
    assert_eq!(lab.serial(), 4);
    assert!(
        !String::from_utf8(export(&lab.config))
            .unwrap()
            .contains("SIGNED-TEST")
    );
}

#[test]
fn intake_http_notices_recover_after_commit_and_repack_and_throttle_denials() {
    let lab = MailLab::new();
    let disabled = lab.config.with_extension("outbox-disabled");
    let (server, address) = lab.http_only();
    fs::rename(&lab.spool, &disabled).unwrap();
    submit(address, &[CONTACT], &[OWNER], false, "successful_create");
    // Stop before a file could be enqueued. The database and plan survive.
    drop(server);
    fs::rename(disabled, &lab.spool).unwrap();
    assert_eq!(lab.serial(), 3);
    assert!(lab.reports().is_empty());
    let repacked = lab.config.with_extension("candidate");
    success(
        cli(&lab.config)
            .args(["database", "repack", "--file"])
            .arg(&repacked)
            .output()
            .unwrap(),
    );
    let settings = fs::read_to_string(&lab.config)
        .unwrap()
        .replace("registry.redb", "irrd.candidate");
    fs::write(&lab.config, settings).unwrap();
    let (server, address) = lab.http_only();
    lab.expect(&[OWNER_NFY]);
    for _ in 0..2 {
        submit(address, &[CONTACT], &[PARENT], false, "failed");
    }
    let spoofed = CONTACT
        .replace("SIGNED-TEST", "UNKNOWN-TEST")
        .replace("OWNER-MNT", "PARENT-MNT");
    submit(address, &[&spoofed], &[OWNER], false, "failed");
    lab.expect(&[OWNER_NFY, OWNER_UPD]);
    submit(address, &[CONTACT], &[OWNER], true, "successful_delete");
    lab.expect(&[OWNER_NFY, OWNER_UPD, OWNER_NFY]);
    drop(server);
    assert_eq!(lab.serial(), 4);
}

#[test]
fn intake_rejects_malformed_messages_and_persists_replay_after_authoritative_rebase() {
    let lab = MailLab::new();
    lab.prepare();
    let valid = plain(21, &format!("{CONTACT}password: {OWNER}"));
    for (i, invalid) in [
        valid.replace("To: updates", "To: other"),
        valid.replace("From: ", "Bcc: injected@example.invalid\nFrom: "),
        valid.replace("From: ", "From: duplicate@example.invalid\nFrom: "),
        valid.replace("password:", "override:"),
        valid.replace("password:", " +password:"),
        valid.replace("8bit", "base64"),
        valid.replace("text/plain", "multipart/mixed"),
        valid.replace("source: TEST", "source: OTHER"),
        valid.replace("Message-ID:", "X-Missing-Message-ID:"),
        valid.replace("Date: ", "Date: 1 Jan 2000 00:00:00 +0000\nX-Old: "),
    ]
    .iter()
    .enumerate()
    {
        lab.deliver(&i.to_string(), invalid, false);
    }
    let (server, _) = lab.consume(true);
    lab.idle();
    drop(server);
    assert_eq!(lab.serial(), 2);
    assert!(lab.reports().is_empty());
    lab.deliver("valid", &valid, false);
    let (server, _) = lab.consume(true);
    lab.idle();
    lab.expect(&[OWNER_NFY]);
    drop(server);
    let fixture = lab.config.parent().unwrap().join("bootstrap.rpsl");
    success(
        cli(&lab.config)
            .args([
                "import",
                "snapshot",
                "--source",
                "TEST",
                "--authoritative-restore",
                "--file",
            ])
            .arg(fixture)
            .output()
            .unwrap(),
    );
    let after = lab.serial();
    lab.deliver("replay", &valid, true);
    let (server, _) = lab.consume(true);
    lab.idle();
    drop(server);
    assert_eq!(lab.serial(), after);
    assert!(
        !String::from_utf8(export(&lab.config))
            .unwrap()
            .contains("SIGNED-TEST")
    );
}

#[test]
fn intake_needs_a_private_single_consumer_and_an_authoritative_source() {
    let lab = MailLab::new();
    lab.prepare();
    let try_start = |source: &str| {
        let mut child = cli(&lab.config)
            .args(["server", "--mail-source", source, "--mail-inbox"])
            .arg(lab.inbox())
            .args([
                "--mail-recipient",
                "updates@example.invalid",
                "--mail-outbox",
            ])
            .arg(&lab.spool)
            .arg("--mail-allow-passwords")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let start = Instant::now();
        loop {
            if let Some(status) = child.try_wait().unwrap() {
                assert!(!status.success());
                break;
            }
            if start.elapsed() > Duration::from_secs(8) {
                child.kill().unwrap();
                child.wait().unwrap();
                panic!("unsafe mail setup was accepted");
            }
            thread::sleep(Duration::from_millis(45));
        }
    };
    try_start("UNLISTED");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(lab.inbox(), fs::Permissions::from_mode(0o755)).unwrap();
        try_start("TEST");
        private(&lab.inbox());
    }
    let lock = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true)
        .open(lab.inbox().join(".rirrd-mail.lock"))
        .unwrap();
    private(&lab.inbox().join(".rirrd-mail.lock"));
    fs2::FileExt::try_lock_exclusive(&lock).unwrap();
    try_start("TEST");
    fs2::FileExt::unlock(&lock).unwrap();
    drop(lock);
    let (_server, _) = lab.consume(true);
}

#[test]
fn intake_decodes_plain_transfer_encodings_before_auth_and_source_checks() {
    use base64::engine::general_purpose::STANDARD;
    let lab = MailLab::new();
    lab.prepare();
    let encoded = |id, body: &str| {
        let bytes = STANDARD.encode(body.replace('\n', "\r\n"));
        let lines = bytes
            .as_bytes()
            .chunks(76)
            .map(|s| std::str::from_utf8(s).unwrap())
            .collect::<Vec<_>>()
            .join("\n");
        plain(id, &lines).replace("8bit", "base64")
    };
    let body = format!("{CONTACT}password: {OWNER}\n");
    let create =
        plain(1, &body.replace("password:", "passwo=\nrd=3A")).replace("8bit", "quoted-printable");
    let changed = body.replace("Documentation Road", "Latest Street");
    let update = encoded(2, &changed);
    let forged = encoded(3, &body.replace("source: TEST", "source: OTHER"));
    let mixed = encoded(4, &format!("{body}override: forbidden\n"));
    let duplicate = update.replace(
        "Content-Transfer-Encoding: base64",
        "Content-Transfer-Encoding: base64\nContent-Transfer-Encoding: 7bit",
    );
    let malformed = create.replace("=3A", "=ZA").replace("event-1", "event-5");
    let locked = update.replace("base64", "quoted-printable");
    for (index, msg) in [
        create,
        encoded(1, &body),
        forged,
        mixed,
        duplicate,
        malformed,
        locked,
        update,
    ]
    .iter()
    .enumerate()
    {
        lab.deliver(&format!("q{index}"), msg, false);
    }
    let (server, _) = lab.consume(true);
    lab.idle();
    lab.expect(&[OWNER_NFY, OWNER_NFY]);
    drop(server);
    assert_eq!(lab.serial(), 4);
    assert!(
        String::from_utf8(export(&lab.config))
            .unwrap()
            .contains("Latest Street")
    );
}

#[test]
fn intake_inline_signed_mail_honors_delegation_crlf_and_replay_without_password_fallback() {
    let lab = MailLab::new();
    lab.prepare();
    let create = lab.inline(2, "upsert", CONTACT);
    lab.deliver("a", &create, false);
    lab.deliver("b", &create.replace("\r\n", "\n"), false);
    let (server, _) = lab.consume(false);
    lab.idle();
    lab.expect(&[SIGNER, OWNER_NFY]);
    // The next signature must be made after the preceding serial commits.
    // Pre-signing consecutive serials races the audit timestamp check.
    let changed = lab.inline(
        3,
        "upsert",
        &CONTACT.replace("Documentation Road", "Updated Road"),
    );
    lab.deliver(
        "c",
        &format!(
            "Received: by mail.example.invalid\n{}",
            changed.replace("\r\n", "\n")
        ),
        false,
    );
    lab.idle();
    lab.expect(&[SIGNER, OWNER_NFY, SIGNER, OWNER_NFY]);
    drop(server);
    assert_eq!(lab.serial(), 4);
    assert!(
        String::from_utf8(export(&lab.config))
            .unwrap()
            .contains("Updated Road")
    );
    let deletion = lab.inline(4, "delete", DELETE);
    let signed = deletion.split_once("\r\n\r\n").unwrap().1;
    let mixed = format!("password: {OWNER}\n\n{DELETE}delete: test\n\n{signed}");
    for (i, msg) in [
        plain(5, &mixed),
        plain(
            6,
            &format!("password: {OWNER}\n\n{DELETE}delete: =2D----BEGIN PGP SIGNED MESSAGE-----"),
        )
        .replace("8bit", "quoted-printable"),
        deletion.replace("Signed Contact", "Forged Contact"),
        deletion.replace("7bit", "quoted-printable"),
        deletion.replacen("signer@", "wrong@", 1),
        deletion.replace("action: delete", "action: upsert"),
        deletion.replace("source: TEST", "source: OTHER"),
        format!("{deletion}password: {OWNER}\r\n"),
    ]
    .iter()
    .enumerate()
    {
        lab.deliver(&format!("bad{i}"), msg, false);
    }
    let (server, _) = lab.consume(true);
    lab.idle();
    drop(server);
    assert_eq!(lab.serial(), 4);
    lab.deliver("retry", &deletion.replace("\r\n", "\n"), true);
    let (server, _) = lab.consume(true);
    lab.idle();
    lab.expect(&[SIGNER, OWNER_NFY, SIGNER, OWNER_NFY, SIGNER, OWNER_NFY]);
    drop(server);
    assert_eq!(lab.serial(), 5);
    assert!(
        !String::from_utf8(export(&lab.config))
            .unwrap()
            .contains("SIGNED-TEST")
    );
}
