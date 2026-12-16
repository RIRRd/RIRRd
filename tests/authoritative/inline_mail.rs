//! Real ephemeral primary key, one signature packet, no signer subprocess.
use super::*;

impl MailLab {
    pub(super) fn inline(&self, serial: u64, action: &str, record: &str) -> String {
        self.wrap_inline(serial, action, record, false, HashAlgorithm::Sha256)
    }

    fn wrap_inline(
        &self,
        serial: u64,
        action: &str,
        record: &str,
        binary: bool,
        algorithm: HashAlgorithm,
    ) -> String {
        let request = self
            .signer
            .request(serial, action, record)
            .replace("key-serial: 1", "key-serial: 2");
        let date = "Wed, 16 Dec 2026 09:00:00 +0000";
        let sender = "signer@example.invalid";
        let recipient = "updates@example.invalid";
        let id = format!("<inline-{serial}@example.invalid>");
        let text = format!(
            "RIRRd-Signed-Mail-v1\nfrom: {sender}\nto: {recipient}\ndate: {date}\nmessage-id: {id}\nsubject: RIRRd update\n\n{request}"
        ).replace('\n', "\r\n");
        let bytes = text.strip_suffix("\r\n").unwrap().as_bytes();
        let signature = if binary {
            DetachedSignature::sign_binary_data(
                &mut rand::rng(),
                &self.signer.key.primary_key,
                &Password::empty(),
                algorithm,
                bytes,
            )
        } else {
            DetachedSignature::sign_text_data(
                &mut rand::rng(),
                &self.signer.key.primary_key,
                &Password::empty(),
                algorithm,
                bytes,
            )
        }
        .unwrap()
        .to_armored_string(ArmorOptions::default())
        .unwrap()
        .trim_end()
        .replace('\n', "\r\n");
        let headers = format!(
            "From: {sender}\nTo: {recipient}\nDate: {date}\nMessage-ID: {id}\nSubject: RIRRd update\nMIME-Version: 1.0\nContent-Type: text/plain; charset=utf-8\nContent-Transfer-Encoding: 7bit\n\n-----BEGIN PGP SIGNED MESSAGE-----\nHash: SHA256\n\n"
        ).replace('\n', "\r\n");
        format!("{headers}{text}{signature}\r\n")
    }
}

#[test]
fn signed_mail_inline_rejects_ambiguous_or_mixed_input_without_side_effects() {
    let lab = MailLab::new();
    let message = lab.inline(2, "upsert", CONTACT);
    let before = export(&lab.config);
    let second = MailLab::new().inline(2, "upsert", CONTACT);
    let marker = "-----BEGIN PGP SIGNATURE-----";
    let substituted = format!(
        "{}{marker}{}",
        message.split_once(marker).unwrap().0,
        second.split_once(marker).unwrap().1
    );
    let embedded = CONTACT.replace("mnt-by:", "password: unexpected\nmnt-by:");
    let marker_line = "-----BEGIN PGP SIGNED MESSAGE-----";
    let bad = [
        substituted,
        lab.wrap_inline(2, "upsert", CONTACT, true, HashAlgorithm::Sha256),
        lab.wrap_inline(2, "upsert", CONTACT, false, HashAlgorithm::Sha512),
        lab.inline(2, "upsert", &embedded),
        message.replace("\r\n", "\n"),
        message.replacen("\r\n", "\n", 1),
        message.replace("Documentation Road", "Documentation Road "),
        message.replace("Documentation Road", "Documentation Road\t"),
        message.replace("Documentation Road", "Other Road"),
        message.replace("signer@example.invalid", "other@example.invalid"),
        message.replacen("inline-2@", "changed@", 1),
        message.replacen("09:00:00", "09:00:01", 1),
        message.replacen("Subject: RIRRd update", "Subject: Other", 1),
        message.replacen("To: updates", "To: another", 1),
        message.replace("action: upsert", "action: delete"),
        message.replace("source: TEST", "source: OTHER"),
        message.replace("Hash: SHA256", "Hash: SHA256\r\nHash: SHA256"),
        message.replace("Hash: SHA256", "Hash: SHA256\r\nComment: unsigned"),
        message.replace("Hash: SHA256", "Hash: SHA1"),
        message.replace("text/plain", "text/html"),
        message.replace("charset=utf-8", "charset=utf-8; charset=utf-8"),
        message.replace("7bit", "base64"),
        message.replace("MIME-Version: 1.0\r\n", ""),
        message.replace("7bit", "7bit\r\nContent-Transfer-Encoding: 7bit"),
        message.replace(marker_line, &format!("preamble\r\n{marker_line}")),
        message.replace(marker, &format!("\r\n{marker}")),
        message.replace(marker, &format!("{marker}\r\nVersion: unexpected")),
        message.replace(
            "-----END PGP SIGNATURE-----",
            "=zzz\r\n-----END PGP SIGNATURE-----",
        ),
        message.replace(
            "-----END PGP SIGNATURE-----",
            "AAAA\r\n-----END PGP SIGNATURE-----",
        ),
        message.replace("-----END PGP SIGNATURE-----", "-----END PGP MESSAGE-----"),
        message.replace(marker, &format!("{marker}\r\n\r\n{marker}")),
        message.replace("person: ", "-person: "),
        message.replace(
            "person: ",
            "- -----BEGIN PGP SIGNED MESSAGE-----\r\nperson: ",
        ),
        format!("{message}unsigned footer\r\n"),
        format!("{message}{message}"),
        message.trim_end().to_string(),
    ];
    for (i, input) in bad.iter().enumerate() {
        assert_ne!(*input, message, "unchanged fixture {i}");
        assert!(
            !lab.submit(input, false).status.success(),
            "unexpectedly accepted {i}"
        );
    }
    assert!(fs::read_dir(&lab.spool).unwrap().next().is_none());
    assert_eq!(export(&lab.config), before);
    // A well-formed message still commits after every rejected request.
    success(lab.submit(&message, false));
    denied(lab.submit(&message, false), "current authoritative serial");
}

#[test]
fn signed_mail_inline_canonical_text_is_the_only_authorized_update() {
    let lab = MailLab::new();
    let baseline = export(&lab.config);
    let unauthorized = lab.inline(2, "upsert", &CONTACT.replace("OWNER-MNT", "PARENT-MNT"));
    denied(
        lab.submit(&unauthorized, false),
        "maintainer authentication failed",
    );
    let create = lab.inline(2, "upsert", CONTACT);
    let escaped = create
        .replace("Hash: SHA256\r\n", "")
        .replace("Content-Transfer-Encoding: 7bit\r\n", "")
        .replace("\r\nperson: ", "\r\n- person: ");
    success(lab.submit(&escaped, false));
    denied(lab.submit(&create, false), "current authoritative serial");
    assert!(
        String::from_utf8(export(&lab.config))
            .unwrap()
            .contains("Signed Contact")
    );
    let update = lab.inline(
        3,
        "upsert",
        &CONTACT.replace("Documentation Road", "Edited Road"),
    );
    success(lab.submit(&update, false));
    assert!(
        String::from_utf8(export(&lab.config))
            .unwrap()
            .contains("Edited Road")
    );
    let delete = lab.inline(4, "delete", DELETE);
    denied(lab.submit(&delete, false), "does not match");
    success(lab.submit(&delete, true));
    assert_eq!(export(&lab.config), baseline);
    let reports = fs::read_dir(&lab.spool)
        .unwrap()
        .map(|item| {
            let data = fs::read_to_string(item.unwrap().path()).unwrap();
            assert!(!data.contains("Signed Contact") && !data.contains("PGP SIGNATURE"));
            serde_json::from_str::<Value>(&data).unwrap()
        })
        .collect::<Vec<_>>();
    assert_eq!(reports.len(), 4);
    assert_eq!(
        reports.iter().filter(|r| r["status"] == "accepted").count(),
        3
    );
    assert!(
        reports
            .iter()
            .all(|r| r["submitter"] == "signer@example.invalid")
    );
}
