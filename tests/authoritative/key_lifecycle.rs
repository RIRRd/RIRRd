use super::*;
use pgp::packet::{SignatureConfig, SignatureType};

impl Signer {
    fn revocation(&self) -> Vec<u8> {
        let mut cfg = SignatureConfig::v4(
            SignatureType::KeyRevocation,
            self.key.algorithm(),
            HashAlgorithm::Sha256,
        );
        cfg.hashed_subpackets = vec![
            Subpacket::regular(SubpacketData::IssuerFingerprint(self.key.fingerprint())).unwrap(),
            Subpacket::regular(SubpacketData::SignatureCreationTime(Timestamp::now())).unwrap(),
        ];
        let sig = cfg
            .sign_key(
                &self.key.primary_key,
                &Password::empty(),
                &self.key.to_public_key().primary_key,
            )
            .unwrap();
        DetachedSignature::new(sig).to_bytes().unwrap()
    }
}

#[test]
fn key_lifecycle_verifies_revocations_and_blocks_reuse_even_after_disable_or_rebase() {
    let dir = tempfile::tempdir().unwrap();
    let config = setup(dir.path());
    let settings = fs::read_to_string(&config).unwrap();
    let signer = Signer::new();
    let public = signer.public_record();
    let identity = format!(
        "key-cert: PGPKEY-{}\nsource: TEST\n",
        &signer.fingerprint[32..]
    );
    let packet = signer.revocation();
    let revoke = |deletion: &str, sig: &[u8], password: &str| {
        let input = dir.path().join("identity.rpsl");
        let signature = dir.path().join("revocation.pgp");
        let answer = dir.path().join("stdin");
        fs::write(&input, deletion).unwrap();
        fs::write(&signature, sig).unwrap();
        fs::write(&answer, format!("{password}\n")).unwrap();
        cli(&config)
            .args(["update", "--source", "TEST", "--delete", "--revocation"])
            .arg(signature)
            .arg("--file")
            .arg(input)
            .stdin(fs::File::open(answer).unwrap())
            .output()
            .unwrap()
    };
    let before = export(&config);
    denied(revoke(&identity, &packet, OWNER), "disabled");
    fs::write(
        &config,
        format!("{settings}\nkey_lifecycle_sources = [\"TEST\"]\n"),
    )
    .unwrap();
    success(update(&config, &public, &[OWNER], false));
    success(update(&config, &identity, &[OWNER], true));
    assert_eq!(export(&config), before);
    let takeover = public.replace("OWNER-MNT", "PARENT-MNT");
    denied(
        update(&config, &takeover, &[PARENT], false),
        "maintainer mismatch",
    );
    success(update(&config, &public, &[OWNER], false));
    success(update(&config, &takeover, &[OWNER, PARENT], false));
    success(update(&config, &public, &[OWNER, PARENT], false));
    let active = export(&config);
    denied(
        revoke(&identity, &packet, PARENT),
        "maintainer authentication failed",
    );
    denied(
        revoke(&format!("{identity}\n{DELETE}"), &packet, OWNER),
        "exactly one key-cert",
    );
    let mut tampered = packet.clone();
    *tampered.last_mut().unwrap() ^= 1;
    for invalid in [
        Signer::new().revocation(),
        signer.sign(&identity),
        tampered,
        [packet.clone(), packet.clone()].concat(),
    ] {
        denied(
            revoke(&identity, &invalid, OWNER),
            "invalid OpenPGP key revocation",
        );
    }
    assert_eq!(export(&config), active);
    success(revoke(&identity, &packet, OWNER));
    assert_eq!(export(&config), before);
    denied(
        update(&config, &public, &[OWNER], false),
        "has been revoked",
    );
    fs::write(&config, &settings).unwrap();
    denied(
        update(&config, &public, &[OWNER], false),
        "has been revoked",
    );
    let path = dir.path().join("restore.rpsl");
    fs::write(&path, &public).unwrap();
    denied(
        cli(&config)
            .args([
                "import",
                "snapshot",
                "--source",
                "TEST",
                "--authoritative-restore",
                "--file",
            ])
            .arg(path)
            .output()
            .unwrap(),
        "has been revoked",
    );
    assert_eq!(export(&config), before);
    let history = success(
        cli(&config)
            .args(["source", "history", "--source", "TEST"])
            .output()
            .unwrap(),
    );
    let entries: Vec<Value> = serde_json::from_slice(&history).unwrap();
    assert_eq!(entries.len(), 6);
    assert_eq!(entries[0]["action"], "delete");
}
