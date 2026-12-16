use super::*;
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use sha2::{Digest, Sha256};

struct MailLab {
    _dir: tempfile::TempDir,
    config: PathBuf,
    settings: String,
    signer: Signer,
    spool: PathBuf,
}

impl MailLab {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let config = setup(dir.path());
        let settings = fs::read_to_string(&config).unwrap();
        let bootstrap = dir.path().join("bootstrap.rpsl");
        let mut original = fs::read_to_string(&bootstrap).unwrap();
        for name in ["parent", "owner"] {
            original=original.replacen("upd-to: test@example.invalid",&format!("upd-to: {name}-upd@example.invalid\nmnt-nfy: {name}-nfy@example.invalid\nmnt-nfy: {name}-nfy@example.invalid"),1);
        }
        fs::write(&bootstrap, original).unwrap();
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
                .arg(&bootstrap)
                .output()
                .unwrap(),
        );
        let signer = Signer::new();
        success(update(&config, &signer.public_record(), &[OWNER], false));
        let spool = dir.path().join("outbox");
        fs::create_dir(&spool).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&spool, fs::Permissions::from_mode(0o700)).unwrap();
        }
        let settings = format!("{settings}{}", signer.grant(2, CONTEXT));
        let lab = Self {
            _dir: dir,
            signer,
            config,
            settings,
            spool,
        };
        lab.enable();
        lab
    }

    fn enable(&self) {
        fs::write(
            &self.config,
            format!(
                "{}mail_from=\"signer@example.invalid\"\nmail_to=\"updates@example.invalid\"\n",
                self.settings
            ),
        )
        .unwrap();
    }

    fn message(&self, serial: u64, action: &str, object: &str) -> String {
        let request = self
            .signer
            .request(serial, action, object)
            .replace("key-serial: 1", "key-serial: 2");
        let signed=format!("Content-Type: text/plain; charset=utf-8\nContent-Transfer-Encoding: 7bit\n\nRIRRd-Signed-Mail-v1\nfrom: signer@example.invalid\nto: updates@example.invalid\ndate: Wed, 16 Dec 2026 09:00:00 +0000\nmessage-id: <test-{serial}@example.invalid>\nsubject: RIRRd update\n\n{request}").replace('\n',"\r\n");
        let signature = DetachedSignature::sign_text_data(
            &mut rand::rng(),
            &self.signer.key.primary_key,
            &Password::empty(),
            HashAlgorithm::Sha256,
            signed.as_bytes(),
        )
        .unwrap()
        .to_armored_string(ArmorOptions::default())
        .unwrap()
        .trim_end()
        .replace('\n', "\r\n");
        let headers=format!("From: signer@example.invalid\nTo: updates@example.invalid\nDate: Wed, 16 Dec 2026 09:00:00 +0000\nMessage-ID: <test-{serial}@example.invalid>\nSubject: RIRRd update\nMIME-Version: 1.0\nContent-Type: multipart/signed; protocol=\"application/pgp-signature\";\n micalg=pgp-sha256; boundary=\"offline\"\n\n--offline\n").replace('\n',"\r\n");
        format!(
            "{headers}{signed}\r\n--offline\r\nContent-Type: application/pgp-signature\r\nContent-Transfer-Encoding: 7bit\r\n\r\n{signature}\r\n--offline--\r\n"
        )
    }

    fn submit(&self, message: &str, delete: bool) -> Output {
        let file = self.config.with_extension("eml");
        fs::write(&file, message).unwrap();
        let mut cmd = cli(&self.config);
        cmd.args(["mail-update", "--source", "TEST", "--file"])
            .arg(file)
            .arg("--spool")
            .arg(&self.spool);
        if delete {
            cmd.arg("--delete");
        }
        let output = cmd.output().unwrap();
        for secret in [
            "signer@example.invalid",
            "Signed Contact",
            "notify: ",
            OWNER,
            PARENT,
        ] {
            assert!(!String::from_utf8_lossy(&output.stdout).contains(secret));
            assert!(!String::from_utf8_lossy(&output.stderr).contains(secret));
        }
        output
    }

    fn basename(&self, message: &str) -> PathBuf {
        let part = message.split("\r\n--offline\r\n").nth(1).unwrap();
        self.spool
            .join(URL_SAFE_NO_PAD.encode(Sha256::digest(part.as_bytes())))
    }

    fn check(&self, message: &str, status: &str, action: &str, addresses: &[&str]) {
        let path = self.basename(message).with_extension("json");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(path.metadata().unwrap().permissions().mode() & 0o077, 0);
        }
        let text = fs::read_to_string(path).unwrap();
        for sensitive in [
            "Signed Contact",
            "Documentation Road",
            "PGP SIGNATURE",
            "owner fixture",
            "notify:",
            "BCRYPT",
            "signed@example.invalid",
        ] {
            assert!(!text.contains(sensitive));
        }
        let value: Value = serde_json::from_str(&text).unwrap();
        assert_eq!(value["submitter"], "signer@example.invalid");
        assert_eq!(
            value["class"],
            if message.contains("route: ") {
                "route"
            } else {
                "person"
            }
        );
        assert_eq!(value["source"], "TEST");
        assert_eq!(value["action"], action);
        assert_eq!(value["status"], status);
        assert_eq!(value["notifications"], json!(addresses));
        assert!(!self.basename(message).with_extension("pending").exists());
    }
}

#[test]
fn signed_mail_rejects_envelope_and_mime_confusion_without_spool_or_write() {
    let lab = MailLab::new();
    let message = lab.message(2, "upsert", CONTACT);
    let before = export(&lab.config);
    fs::write(&lab.config, &lab.settings).unwrap();
    denied(lab.submit(&message, false), "disabled");
    lab.enable();
    assert!(!lab.submit(&message, true).status.success());
    for bad in [
        message.replace("signer@example.invalid", "other@example.invalid"),
        message.replacen("signer@example.invalid", "other@example.invalid", 1),
        message.replace("From: ", "From: wrong@example.invalid\r\nFrom: "),
        message.replace("Subject: ", "Bcc: other@example.invalid\r\nSubject: "),
        message.replace(
            "Message-ID: ",
            "Reply-To: other@example.invalid\r\nMessage-ID: ",
        ),
        message.replace("micalg=pgp-sha256", "micalg=pgp-sha1"),
        message.replace(
            "boundary=\"offline\"",
            "boundary=\"offline\"; boundary=extra",
        ),
        message.replace("text/plain", "text/html"),
        message.replace("7bit", "base64"),
        message.replace("\r\n", "\n"),
        message.replace("Documentation Road", "Tampered Road"),
        message.replace("action: upsert", "action: delete"),
        message.replace(
            "--offline--",
            "--offline\r\nContent-Type: text/plain\r\n\r\nextra\r\n--offline--",
        ),
        format!("{message}unexpected epilogue\r\n"),
        "x".repeat(96 * 1024 + 1),
    ] {
        assert!(!lab.submit(&bad, false).status.success());
    }
    assert_eq!(fs::read_dir(&lab.spool).unwrap().count(), 0);
    assert_eq!(export(&lab.config), before);
}

#[test]
fn signed_mail_spools_prechange_recipients_atomically_without_credential_data() {
    let lab = MailLab::new();
    let before = export(&lab.config);
    let original = CONTACT.replace("mnt-by: ", "notify: first@example.invalid\nmnt-by: ");
    let create = lab.message(2, "upsert", &original);
    let pending = lab.basename(&create).with_extension("pending");
    fs::write(&pending, "occupied").unwrap();
    denied(lab.submit(&create, false), "staging signed mail report");
    assert_eq!(fs::read_to_string(&pending).unwrap(), "occupied");
    assert_eq!(export(&lab.config), before);
    fs::remove_file(&pending).unwrap();
    success(lab.submit(&create, false));
    denied(lab.submit(&create, false), "current authoritative serial");
    lab.check(
        &create,
        "accepted",
        "create",
        &["owner-nfy@example.invalid"],
    );
    let changed = lab.message(3, "upsert", &original.replace("first@", "second@"));
    success(lab.submit(&changed, false));
    lab.check(
        &changed,
        "accepted",
        "modify",
        &["first@example.invalid", "owner-nfy@example.invalid"],
    );
    let delete = lab.message(4, "delete", DELETE);
    success(lab.submit(&delete, true));
    lab.check(
        &delete,
        "accepted",
        "delete",
        &["owner-nfy@example.invalid", "second@example.invalid"],
    );
    assert_eq!(fs::read_dir(&lab.spool).unwrap().count(), 3);
    assert_eq!(export(&lab.config), before);
}

#[test]
fn signed_mail_routes_rejections_to_the_correct_existing_or_parent_maintainers() {
    let lab = MailLab::new();
    let invalid = lab.message(
        2,
        "upsert",
        &CONTACT.replace("e-mail: signed@example.invalid\n", ""),
    );
    denied(lab.submit(&invalid, false), "missing e-mail attribute");
    lab.check(&invalid, "rejected", "create", &[]);
    let unauthorized = lab.message(2, "upsert", &CONTACT.replace("OWNER-MNT", "PARENT-MNT"));
    denied(
        lab.submit(&unauthorized, false),
        "maintainer authentication failed",
    );
    lab.check(
        &unauthorized,
        "authorization_failed",
        "create",
        &["parent-upd@example.invalid"],
    );
    let create = lab.message(2, "upsert", CONTACT);
    success(lab.submit(&create, false));
    let transfer = lab.message(3, "upsert", &CONTACT.replace("OWNER-MNT", "PARENT-MNT"));
    denied(
        lab.submit(&transfer, false),
        "maintainer authentication failed",
    );
    lab.check(
        &transfer,
        "authorization_failed",
        "modify",
        &["owner-upd@example.invalid"],
    );
    let allocation = "inetnum: 198.18.16.0 - 198.18.16.255\nnetname: Documentation\ncountry: GB\nadmin-c: SIGNED-TEST\ntech-c: SIGNED-TEST\nstatus: ASSIGNED PA\nmnt-by: PARENT-MNT\nsource: TEST\n";
    success(update(&lab.config, allocation, &[PARENT], false));
    let child = lab.message(4, "upsert", ROUTE);
    denied(
        lab.submit(&child, false),
        "parent maintainer authentication failed",
    );
    lab.check(
        &child,
        "authorization_failed",
        "create",
        &["parent-upd@example.invalid"],
    );
    let deletion = lab.message(4, "delete", DELETE);
    denied(lab.submit(&deletion, true), "strong references");
    lab.check(&deletion, "rejected", "delete", &[]);
}

#[path = "mail_intake.rs"]
mod intake;

#[path = "inline_mail.rs"]
mod inline;
