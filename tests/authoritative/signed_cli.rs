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

#[test]
fn signed_cli_honours_pgpkey_auth_only_when_enabled_and_owned_by_the_maintainer() {
    let dir = tempfile::tempdir().unwrap();
    let config = setup(dir.path());
    let settings = fs::read_to_string(&config).unwrap();
    let (signer, foreign, shared) = (Signer::new(), Signer::new(), Signer::new());
    let name = |signer: &Signer| format!("PGPKEY-{}", &signer.fingerprint[32..]);
    // A migrated registry: every key arrives with the snapshot, never through
    // an authenticated registration.
    let snapshot = dir.path().join("bootstrap.rpsl");
    let bootstrap = fs::read_to_string(&snapshot).unwrap();
    let auth = |signer: &Signer| format!("auth: {}\n", name(signer).to_lowercase());
    let text = bootstrap.replace(
        "mnt-by: OWNER-MNT\n",
        &format!(
            "{}{}{}mnt-by: OWNER-MNT\n",
            auth(&signer),
            auth(&foreign),
            auth(&shared)
        ),
    );
    let text = format!(
        "{text}\n{}\n{}\n{}",
        signer.public_record(),
        foreign.public_record().replace("OWNER-MNT", "PARENT-MNT"),
        shared
            .public_record()
            .replace("OWNER-MNT", "OWNER-MNT, PARENT-MNT"),
    );
    fs::write(&snapshot, text).unwrap();
    success(
        cli(&config)
            .args(["import", "snapshot", "--source", "TEST"])
            .args(["--authoritative-restore", "--file"])
            .arg(&snapshot)
            .output()
            .unwrap(),
    );
    let status = success(
        cli(&config)
            .args(["source", "status", "--source", "TEST"])
            .output()
            .unwrap(),
    );
    let start = serde_json::from_slice::<Value>(&status).unwrap()["local_serial"]
        .as_u64()
        .unwrap();
    let request = |signer: &Signer, serial, action: &str, object: &str| {
        signer
            .request(serial, action, object)
            .replace("key-serial: 1\n", "key-serial: 0\n")
    };
    let upsert = request(&signer, start, "upsert", CONTACT);
    let before = export(&config);
    denied(signer.submit(&config, &upsert, false), "disabled");
    let enable = format!("{settings}\n[pgpkey_auth.TEST]\ncontext = \"{CONTEXT}\"\n");
    fs::write(&config, &enable).unwrap();

    let invalid = "invalid or stale signed CLI update";
    let unknown = "active delegation or action";
    // Listed by the maintainer, but someone else can replace the key-cert.
    for other in [&foreign, &shared] {
        let request = request(other, start, "upsert", CONTACT);
        denied(other.submit(&config, &request, false), invalid);
    }
    // Owns a key-cert, but the maintainer does not list it.
    denied(
        foreign.submit(
            &config,
            &request(&foreign, start, "upsert", CONTACT)
                .replace("maintainer: OWNER-MNT", "maintainer: PARENT-MNT"),
            false,
        ),
        "does not list the signing key",
    );
    denied(foreign.submit(&config, &upsert, false), invalid);
    let collision = format!(
        "{}{}",
        &foreign.fingerprint[..32],
        &signer.fingerprint[32..]
    );
    denied(
        signer.submit(
            &config,
            &upsert.replace(&signer.fingerprint, &collision),
            false,
        ),
        invalid,
    );
    for altered in [
        upsert.replace(CONTEXT, RENEWED),
        upsert.replace("key-serial: 0", "key-serial: 1"),
        upsert.replace("maintainer: OWNER-MNT", "maintainer: owner-mnt"),
    ] {
        denied(signer.submit(&config, &altered, false), unknown);
    }
    for class in [
        request(
            &signer,
            start,
            "delete",
            "mntner: OWNER-MNT\nsource: TEST\n",
        ),
        request(&signer, start, "upsert", &signer.public_record()),
    ] {
        let delete = class.contains("action: delete");
        denied(
            signer.submit(&config, &class, delete),
            "outside this profile",
        );
    }
    denied(
        invoke(
            &config,
            &upsert.replace("Documentation Road", "Other Road"),
            &signer.sign(&upsert),
            "TEST",
            false,
        ),
        invalid,
    );
    let stale = Timestamp::from_secs(Timestamp::now().as_secs() - 3600);
    let stale = signer.custom(
        &upsert,
        vec![
            SubpacketData::IssuerFingerprint(signer.key.fingerprint()),
            SubpacketData::SignatureCreationTime(stale),
        ],
    );
    denied(invoke(&config, &upsert, &stale, "TEST", false), invalid);
    assert_eq!(export(&config), before);

    success(signer.submit(&config, &upsert, false));
    let serial = start + 1;
    denied(
        signer.submit(&config, &upsert, false),
        "current authoritative serial",
    );
    let moved = CONTACT.replace("OWNER-MNT", "PARENT-MNT");
    denied(
        signer.submit(&config, &request(&signer, serial, "upsert", &moved), false),
        "maintainer authentication failed",
    );

    // PGPKEY lines can be stored only while the source opts in. A placeholder
    // update keeps those which are submitted.
    let mntner = |auth: &str| {
        format!(
            "mntner: OWNER-MNT\nadmin-c: BOOT-TEST\nupd-to: test@example.invalid\n{auth}auth: BCRYPT-PW DummyValue\nmnt-by: OWNER-MNT\nsource: TEST\n"
        )
    };
    let listed = mntner(&auth(&signer));
    fs::write(&config, &settings).unwrap();
    denied(
        update(&config, &listed, &[OWNER], false),
        "unsupported auth credential",
    );
    fs::write(&config, &enable).unwrap();
    success(update(&config, &listed, &[OWNER], false));
    let delete = |serial| request(&signer, serial, "delete", DELETE);
    success(signer.submit(&config, &delete(serial + 1), true));
    // Removing the line revokes the key at once.
    success(update(&config, &mntner(""), &[OWNER], false));
    denied(
        signer.submit(
            &config,
            &request(&signer, serial + 3, "upsert", CONTACT),
            false,
        ),
        "does not list the signing key",
    );
    assert!(
        !String::from_utf8(export(&config))
            .unwrap()
            .contains("auth:")
    );
}

#[path = "key_lifecycle.rs"]
mod key_lifecycle;

#[path = "offline_mail.rs"]
mod offline_mail;
