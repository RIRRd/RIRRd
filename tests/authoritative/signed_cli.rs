//! Ephemeral signing keys live only in this test process. The registry
//! receives the public export, request bytes and detached signature.
use super::*;
use pgp::{
    composed::{
        ArmorOptions, DetachedSignature, EncryptionCaps, KeyType, SecretKeyParamsBuilder,
        SignedSecretKey, SubpacketConfig,
    },
    crypto::hash::HashAlgorithm,
    packet::{Subpacket, SubpacketData},
    ser::Serialize,
    types::{KeyDetails, Password, Timestamp},
};

const CONTEXT: &str = "F6AA23D8AE6D73A2FA5D03520EFA44FD";
const RENEWED: &str = "0E6A75B87F6F01B33C53920E826BD786";
const CONTACT: &str = "person: Signed Contact\naddress: Documentation Road\nphone: +1 202 555 0100\ne-mail: signed@example.invalid\nnic-hdl: SIGNED-TEST\nmnt-by: OWNER-MNT\nsource: TEST\n";
const DELETE: &str = "person: Signed Contact\nnic-hdl: SIGNED-TEST\nsource: TEST\n";
const ROUTE: &str = "route: 198.18.16.0/24\norigin: AS64496\nmnt-by: OWNER-MNT\nsource: TEST\n";

struct Signer {
    key: SignedSecretKey,
    fingerprint: String,
}

impl Signer {
    fn new() -> Self {
        let key = SecretKeyParamsBuilder::default()
            .key_type(KeyType::Ed25519Legacy)
            .can_certify(true)
            .can_sign(true)
            .can_encrypt(EncryptionCaps::None)
            .primary_user_id("Synthetic Test <signature@example.invalid>".into())
            .build()
            .unwrap()
            .generate(&mut rand::rng())
            .unwrap();
        let fingerprint = format!("{:X}", key.fingerprint());
        Self { key, fingerprint }
    }

    fn public_record(&self) -> String {
        let certif = self
            .key
            .to_public_key()
            .to_armored_string(ArmorOptions::default())
            .unwrap()
            .lines()
            .map(|line| format!("certif: {line}\n"))
            .collect::<String>();
        format!(
            "key-cert: PGPKEY-{}\n{certif}mnt-by: OWNER-MNT\nsource: TEST\n",
            &self.fingerprint[32..]
        )
    }
    fn grant(&self, serial: u64, context: &str) -> String {
        format!(
            "\n[[signed_cli_delegations]]\nsource = \"TEST\"\nmaintainer = \"OWNER-MNT\"\nfingerprint = \"{}\"\ncontext = \"{context}\"\nkey_serial = {serial}\n",
            self.fingerprint
        )
    }
    fn request(&self, serial: u64, action: &str, object: &str) -> String {
        format!(
            "RIRRd-Signed-Update-v1\ncontext: {CONTEXT}\nsource: TEST\nmaintainer: OWNER-MNT\nfingerprint: {}\nkey-serial: 1\naction: {action}\nserial: {serial}\n\n{object}",
            self.fingerprint
        )
    }
    fn sign(&self, input: &str) -> Vec<u8> {
        DetachedSignature::sign_binary_data(
            &mut rand::rng(),
            &self.key.primary_key,
            &Password::empty(),
            HashAlgorithm::Sha256,
            input.as_bytes(),
        )
        .unwrap()
        .to_bytes()
        .unwrap()
    }
    fn custom(&self, input: &str, hashed: Vec<SubpacketData>) -> Vec<u8> {
        let subpackets = SubpacketConfig::UserDefined {
            hashed: hashed
                .into_iter()
                .map(|v| Subpacket::regular(v).unwrap())
                .collect(),
            unhashed: vec![
                Subpacket::regular(SubpacketData::IssuerKeyId(self.key.legacy_key_id())).unwrap(),
            ],
        };
        DetachedSignature::sign_binary_data_with_subpackets(
            &mut rand::rng(),
            &self.key.primary_key,
            &Password::empty(),
            HashAlgorithm::Sha256,
            input.as_bytes(),
            subpackets,
        )
        .unwrap()
        .to_bytes()
        .unwrap()
    }
    fn submit(&self, config: &Path, request: &str, delete: bool) -> Output {
        invoke(config, request, &self.sign(request), "TEST", delete)
    }
}

fn invoke(config: &Path, request: &str, signature: &[u8], source: &str, delete: bool) -> Output {
    let document = config.with_extension("signed");
    let packet = config.with_extension("sig");
    let stdin = config.with_extension("stdin");
    fs::write(&document, request).unwrap();
    fs::write(&packet, signature).unwrap();
    // Even a correct password piped on stdin must never rescue a bad signature.
    fs::write(&stdin, format!("{OWNER}\n{PARENT}\n")).unwrap();
    let mut cmd = cli(config);
    cmd.args(["signed-update", "--source", source, "--file"])
        .arg(document)
        .arg("--signature")
        .arg(packet)
        .stdin(fs::File::open(stdin).unwrap());
    if delete {
        cmd.arg("--delete");
    }
    let output = cmd.output().unwrap();
    let stderr = String::from_utf8_lossy(&output.stderr);
    for secret in [OWNER, PARENT, "Signed Contact", "signature@example.invalid"] {
        assert!(!stderr.contains(secret));
        assert!(!String::from_utf8_lossy(&output.stdout).contains(secret));
    }
    output
}

fn denied(output: Output, reason: &str) {
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        !output.status.success() && stderr.contains(reason),
        "expected rejection containing {reason}, got {stderr}"
    );
}

#[test]
fn signed_cli_binds_every_byte_and_rejects_untrusted_signatures_and_replay() {
    let dir = tempfile::tempdir().unwrap();
    let config = setup(dir.path());
    let settings = fs::read_to_string(&config).unwrap();
    let signer = Signer::new();
    let other = Signer::new();
    success(update(&config, &signer.public_record(), &[OWNER], false));
    let request = signer.request(1, "upsert", CONTACT);
    let signature = signer.sign(&request);
    let before = export(&config);
    denied(signer.submit(&config, &request, false), "disabled");
    let grant = signer.grant(1, CONTEXT);
    let configure = |grant: &str| fs::write(&config, format!("{settings}{grant}")).unwrap();
    configure(&format!("{grant}{grant}"));
    denied(
        signer.submit(&config, &request, false),
        "duplicate signed CLI delegation",
    );
    configure(&grant);
    denied(
        invoke(&config, &request, &signature, "OTHER", false),
        "disabled",
    );
    denied(
        invoke(&config, &request, &signature, "TEST", true),
        "delegation or action",
    );
    let tampered = request.replace("Documentation Road", "Other Road");
    let invalid = "invalid or stale signed CLI update";
    denied(
        invoke(&config, &tampered, &signature, "TEST", false),
        invalid,
    );
    denied(
        invoke(
            &config,
            &request.replace("action: upsert", "action: delete"),
            &signature,
            "TEST",
            true,
        ),
        invalid,
    );
    denied(other.submit(&config, &request, false), invalid);
    let text_signature = DetachedSignature::sign_text_data(
        &mut rand::rng(),
        &signer.key.primary_key,
        &Password::empty(),
        HashAlgorithm::Sha256,
        request.as_bytes(),
    )
    .unwrap()
    .to_bytes()
    .unwrap();
    denied(
        invoke(&config, &request, &text_signature, "TEST", false),
        invalid,
    );
    let mut concatenated = signature.clone();
    concatenated.extend_from_slice(&other.key.to_public_key().to_bytes().unwrap());
    for bad in [
        vec![],
        vec![0xc5, 1, 4],
        vec![1; 1025],
        signature[..20].to_vec(),
        [signature.clone(), signature.clone()].concat(),
        concatenated,
    ] {
        assert!(
            !invoke(&config, &request, &bad, "TEST", false)
                .status
                .success()
        );
    }
    let now = Timestamp::now();
    let fp = SubpacketData::IssuerFingerprint(signer.key.fingerprint());
    let created = SubpacketData::SignatureCreationTime(now);
    for hashed in [
        vec![created.clone()],
        vec![fp.clone(), created.clone(), fp.clone()],
        vec![
            fp.clone(),
            SubpacketData::SignatureCreationTime(Timestamp::from_secs(now.as_secs() + 3600)),
        ],
        vec![
            fp.clone(),
            SubpacketData::SignatureCreationTime(Timestamp::from_secs(now.as_secs() - 3600)),
        ],
        vec![
            SubpacketData::IssuerFingerprint(other.key.fingerprint()),
            created,
        ],
    ] {
        denied(
            invoke(
                &config,
                &request,
                &signer.custom(&request, hashed),
                "TEST",
                false,
            ),
            invalid,
        );
    }
    for wrong in [
        request.replace("source: TEST\nmaintainer", "source: OTHER\nmaintainer"),
        request.replace("source: TEST\n", "source: OTHER\n"),
        request.replace(CONTEXT, RENEWED),
        signer.request(
            1,
            "upsert",
            &CONTACT.replace("source: TEST", "source: OTHER"),
        ),
        request.replace("serial: 1\n\n", "serial: 01\n\n"),
        request.replace('\n', "\r\n"),
        format!("{request}\n{CONTACT}"),
        signer.request(1, "upsert", &signer.public_record()),
        signer.request(1, "delete", "mntner: OWNER-MNT\nsource: TEST\n"),
    ] {
        assert!(
            !signer
                .submit(&config, &wrong, wrong.contains("action: delete"))
                .status
                .success()
        );
    }
    // A substituted full fingerprint with an identical short ID and a
    // delegated key whose sole owner differs must both fail.
    let false_fingerprint = format!("{}{}", &other.fingerprint[..32], &signer.fingerprint[32..]);
    configure(&grant.replace(&signer.fingerprint, &false_fingerprint));
    denied(
        signer.submit(
            &config,
            &request.replace(&signer.fingerprint, &false_fingerprint),
            false,
        ),
        invalid,
    );
    configure(&grant.replace("OWNER-MNT", "PARENT-MNT"));
    denied(
        signer.submit(
            &config,
            &request.replace("maintainer: OWNER-MNT", "maintainer: PARENT-MNT"),
            false,
        ),
        invalid,
    );
    configure(&grant);
    assert_eq!(export(&config), before);
    success(signer.submit(&config, &request, false));
    denied(
        signer.submit(&config, &request, false),
        "current authoritative serial",
    );
    let transferred = signer.request(2, "upsert", &CONTACT.replace("OWNER-MNT", "PARENT-MNT"));
    denied(
        signer.submit(&config, &transferred, false),
        "maintainer authentication failed",
    );
    let delete = signer.request(2, "delete", DELETE);
    success(signer.submit(&config, &delete, true));
    denied(
        signer.submit(&config, &delete, true),
        "current authoritative serial",
    );
    assert_eq!(export(&config), before);
}

#[test]
fn signed_cli_preserves_parent_and_reference_checks_and_invalidates_old_grants() {
    let dir = tempfile::tempdir().unwrap();
    let config = setup(dir.path());
    let settings = fs::read_to_string(&config).unwrap();
    let signer = Signer::new();
    let public = signer.public_record();
    success(update(&config, &public, &[OWNER], false));
    let configure = |serial, context| {
        fs::write(
            &config,
            format!("{settings}{}", signer.grant(serial, context)),
        )
        .unwrap()
    };
    configure(1, CONTEXT);
    success(signer.submit(&config, &signer.request(1, "upsert", CONTACT), false));
    let allocation = "inetnum: 198.18.16.0 - 198.18.16.255\nnetname: Documentation\ncountry: GB\nadmin-c: SIGNED-TEST\ntech-c: SIGNED-TEST\nstatus: ASSIGNED PA\nmnt-by: PARENT-MNT\nsource: TEST\n";
    success(update(&config, allocation, &[PARENT], false));
    let before = export(&config);
    denied(
        signer.submit(&config, &signer.request(3, "upsert", ROUTE), false),
        "parent maintainer authentication failed",
    );
    denied(
        signer.submit(&config, &signer.request(3, "delete", DELETE), true),
        "strong references",
    );
    denied(
        signer.submit(&config, &signer.request(3, "delete", allocation), true),
        "maintainer authentication failed",
    );
    denied(
        signer.submit(
            &config,
            &signer.request(3, "upsert", &allocation.replace("PARENT-MNT", "OWNER-MNT")),
            false,
        ),
        "maintainer authentication failed",
    );
    assert_eq!(export(&config), before);
    let identity = format!(
        "key-cert: PGPKEY-{}\nsource: TEST\n",
        &signer.fingerprint[32..]
    );
    success(update(&config, &identity, &[OWNER], true));
    denied(
        signer.submit(&config, &signer.request(4, "upsert", CONTACT), false),
        "missing delegated key",
    );
    success(update(&config, &public, &[OWNER], false));
    denied(
        signer.submit(&config, &signer.request(5, "upsert", CONTACT), false),
        "delegation superseded",
    );
    configure(5, RENEWED);
    let renewed = |serial| {
        signer
            .request(serial, "upsert", CONTACT)
            .replace(CONTEXT, RENEWED)
            .replace("key-serial: 1", "key-serial: 5")
    };
    success(signer.submit(&config, &renewed(5), false));
    let mnt = format!(
        "mntner: OWNER-MNT\nadmin-c: BOOT-TEST\nupd-to: test@example.invalid\nauth: BCRYPT-PW {}\nmnt-by: OWNER-MNT\nsource: TEST\n",
        bcrypt::hash(OWNER, 4).unwrap()
    );
    success(update(&config, &mnt, &[OWNER], false));
    denied(
        signer.submit(&config, &renewed(7), false),
        "delegation superseded",
    );
}

#[test]
fn signed_cli_respects_scope_and_rejects_rebased_or_unretained_registrations() {
    let dir = tempfile::tempdir().unwrap();
    let config = setup(dir.path());
    let signer = Signer::new();
    let record = signer.public_record();
    success(update(&config, &record, &[OWNER], false));
    let settings = fs::read_to_string(&config).unwrap();
    fs::write(
        &config,
        format!(
            "{settings}{}\n[authoritative_scope]\nprefixes = [\"198.18.16.0/24\"]\n",
            signer.grant(1, CONTEXT)
        ),
    )
    .unwrap();
    denied(
        signer.submit(&config, &signer.request(1, "upsert", ROUTE), false),
        "outside the authoritative scope policy",
    );

    let snapshot = dir.path().join("bootstrap.rpsl");
    let prior = fs::read_to_string(&snapshot).unwrap();
    fs::write(&snapshot, format!("{prior}\n{record}")).unwrap();
    let restore = |floor: Option<&str>| {
        let mut command = cli(&config);
        command
            .args([
                "import",
                "snapshot",
                "--source",
                "TEST",
                "--authoritative-restore",
                "--file",
            ])
            .arg(&snapshot);
        if let Some(n) = floor {
            command.args(["--serial-floor", n]);
        }
        success(command.output().unwrap());
    };
    restore(None);
    denied(
        signer.submit(&config, &signer.request(2, "upsert", CONTACT), false),
        "missing signed delegation registration",
    );
    restore(Some("5000"));
    denied(
        signer.submit(&config, &signer.request(5001, "upsert", CONTACT), false),
        "left the retained journal",
    );
}

#[path = "key_lifecycle.rs"]
mod key_lifecycle;

#[path = "offline_mail.rs"]
mod offline_mail;
