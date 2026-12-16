//! Public-key registration after maintainer authentication. A registered key
//! is registry data only. It is never a credential for an unsigned request.
use std::fmt::Write;

use anyhow::{Context, Result, anyhow, ensure};
use base64::{Engine, engine::general_purpose::STANDARD};
use pgp::{
    composed::{ArmorOptions, Deserializable, SignedPublicKey},
    crypto::{hash::HashAlgorithm, public_key::PublicKeyAlgorithm},
    packet::{PacketHeader, Signature, SignatureType, SignatureVersion},
    ser::Serialize,
    types::{KeyDetails, KeyVersion, PacketLength, PublicParams, Tag, Timestamp},
};
use rsa::traits::PublicKeyParts;

use super::{Attribute, attributes};
use crate::{
    authoritative::Change,
    rpsl::{Object, parse},
};

const MAX_CHANGES: usize = 4;
const MAX_BINARY: usize = 16 * 1024;
const MAX_USERS: usize = 4;
const MAX_SUBKEYS: usize = 4;
const BEGIN: &str = "-----BEGIN PGP PUBLIC KEY BLOCK-----";
const END: &str = "-----END PGP PUBLIC KEY BLOCK-----";

pub(crate) fn prepare(
    changes: &mut [Change],
    previous: impl Fn(&str) -> Result<Option<Object>>,
) -> Result<()> {
    let count = changes
        .iter()
        .filter(|c| c.object().class == "key-cert")
        .count();
    ensure!(count <= MAX_CHANGES, "too many key-cert changes");
    for change in changes {
        let object = change.object();
        if object.class != "key-cert" {
            continue;
        }
        let fields = attributes(object)?;
        ensure!(
            object
                .key
                .strip_prefix("PGPKEY-")
                .is_some_and(|id| id.len() == 8 && id.bytes().all(|c| c.is_ascii_hexdigit())),
            "expected PGPKEY- followed by eight hex digits"
        );
        ensure!(
            !object.text.to_ascii_uppercase().contains("PRIVATE KEY"),
            "private keys are prohibited"
        );
        // Permit authenticated removal by identity even if a legacy
        // certificate has expired or cannot be parsed. If supplied, bind it.
        if matches!(&*change, Change::Delete(_)) && !fields.iter().any(|f| f.name == "certif") {
            continue;
        }
        let cert = certificate(&fields).map_err(|_| anyhow!("invalid key-cert public key"))?;
        let fingerprint = format!("{:X}", cert.fingerprint());
        ensure!(
            fingerprint.ends_with(&object.key[7..]),
            "key-cert name does not match public key"
        );
        if let Some(old) = previous(&object.key)? {
            let old_cert = certificate(&attributes(&old)?)
                .map_err(|_| anyhow!("cannot establish previous key-cert identity"))?;
            // Never trust a stored fingerpr field or the short RPSL identity.
            ensure!(
                cert.fingerprint() == old_cert.fingerprint(),
                "key-cert replacement must retain the full fingerprint"
            );
        }
        verify(&cert, u64::from(Timestamp::now().as_secs()))
            .map_err(|_| anyhow!("invalid or unsupported key-cert bindings"))?;
        if matches!(&*change, Change::Upsert(_)) {
            *change = Change::Upsert(render(object, &fields, &cert, &fingerprint)?);
        }
    }
    Ok(())
}

/// Resolve a delegated primary key from a previously authenticated record.
/// Recheck every binding and expiry at use time, ignoring displayed metadata.
pub(crate) fn signing_key(
    object: &Object,
    fingerprint: &str,
    maintainer: &str,
    now: u64,
) -> Result<SignedPublicKey> {
    super::validate(object)?;
    ensure!(
        object.class == "key-cert" && super::maintainers(object)? == [maintainer],
        "key-cert requires the delegated maintainer as sole owner"
    );
    let cert = certificate(&attributes(object)?)?;
    verify(&cert, now)?;
    ensure!(
        format!("{:X}", cert.fingerprint()) == fingerprint
            && cert
                .details
                .users
                .iter()
                .all(|user| user.signatures[0].key_flags().sign()),
        "key-cert is not the authorized signing key"
    );
    Ok(cert)
}

// Decode exactly one armored public block. Reject secret packets, compressed
// input and oversized or partial lengths before invoking the key parser.
fn certificate(fields: &[Attribute<'_>]) -> Result<SignedPublicKey> {
    let mut lines = fields
        .iter()
        .filter(|f| f.name == "certif")
        .flat_map(|f| f.raw.split(['\n', ',']))
        .map(str::trim);
    ensure!(lines.next() == Some(BEGIN), "missing public key armor");
    let mut payload = String::new();
    let mut checksum = None;
    let mut in_header = true;
    loop {
        let line = lines.next().context("missing end of public key")?;
        if line == END {
            break;
        }
        if in_header
            && (line.is_empty() || line.starts_with("Version: ") || line.starts_with("Comment: "))
        {
            continue;
        }
        in_header = false;
        ensure!(checksum.is_none() && !line.is_empty(), "bad armor line");
        if line.starts_with('=') {
            ensure!(line.len() == 5, "bad checksum");
            checksum = Some(line);
        } else {
            payload.push_str(line);
            ensure!(payload.len() <= MAX_BINARY.div_ceil(3) * 4, "oversized key");
        }
    }
    ensure!(lines.next().is_none(), "unexpected trailing armor");
    let bytes = STANDARD.decode(payload)?;
    check_packets(&bytes)?;
    let cert = SignedPublicKey::from_bytes(bytes.as_slice())?;
    // The high-level parser may skip unsupported packets or extra keys.
    ensure!(
        cert.to_bytes()? == bytes,
        "noncanonical or discarded packets"
    );
    if let Some(expected) = checksum {
        let armor = cert.to_armored_string(ArmorOptions::default())?;
        ensure!(armor.lines().any(|s| s == expected), "checksum mismatch");
    }
    Ok(cert)
}

fn check_packets(mut bytes: &[u8]) -> Result<()> {
    ensure!(bytes.len() <= MAX_BINARY, "oversized public key");
    let mut users = 0;
    let mut subkeys = 0;
    let mut index = 0;
    while !bytes.is_empty() {
        let header = PacketHeader::try_from_reader(&mut bytes)?;
        let PacketLength::Fixed(size) = header.packet_length() else {
            anyhow::bail!("non-fixed packet length")
        };
        ensure!(
            size != 0 && size as usize <= bytes.len(),
            "truncated packet"
        );
        let (packet, rest) = bytes.split_at(size as usize);
        match (index, header.tag()) {
            (0, Tag::PublicKey) => ensure!(packet[0] == 4, "expected v4 primary key"),
            (0, _) => anyhow::bail!("expected public key"),
            (n, Tag::UserId) if n % 2 == 1 && subkeys == 0 => {
                users += 1;
                ensure!(users <= MAX_USERS && size <= 256, "invalid user ID limits");
            }
            (n, Tag::PublicSubkey) if n % 2 == 1 && users > 0 => {
                subkeys += 1;
                ensure!(
                    subkeys <= MAX_SUBKEYS && packet[0] == 4,
                    "invalid subkey limits"
                );
            }
            (n, Tag::Signature) if n % 2 == 0 => ensure!(packet[0] == 4, "expected v4 signature"),
            _ => anyhow::bail!("unexpected key-cert packet"),
        }
        bytes = rest;
        index += 1;
    }
    ensure!(users > 0 && index % 2 == 1, "missing self-signature");
    Ok(())
}

fn check_key(key: &impl KeyDetails, now: u64) -> Result<()> {
    ensure!(
        key.version() == KeyVersion::V4 && u64::from(key.created_at().as_secs()) <= now,
        "invalid key version or creation"
    );
    match key.public_params() {
        PublicParams::RSA(rsa) => ensure!(
            (2048..=4096).contains(&rsa.key.n().bit_width()),
            "unsupported RSA size"
        ),
        PublicParams::EdDSALegacy(_)
        | PublicParams::Ed25519(_)
        | PublicParams::ECDSA(_)
        | PublicParams::ECDH(_)
        | PublicParams::X25519(_) => (),
        _ => anyhow::bail!("unsupported key algorithm"),
    }
    Ok(())
}

fn check_signature(
    cert: &SignedPublicKey,
    signature: &Signature,
    bound: &impl KeyDetails,
    now: u64,
) -> Result<()> {
    let created = u64::from(signature.created().context("undated signature")?.as_secs());
    let key_time = u64::from(bound.created_at().as_secs());
    ensure!(
        signature.version() == SignatureVersion::V4
            && created <= now
            && created >= key_time
            && created >= u64::from(cert.created_at().as_secs()),
        "signature timing"
    );
    ensure!(
        matches!(
            signature.hash_alg(),
            Some(HashAlgorithm::Sha256 | HashAlgorithm::Sha384 | HashAlgorithm::Sha512)
        ),
        "unsupported signature hash"
    );
    ensure!(
        signature
            .issuer_fingerprint()
            .into_iter()
            .all(|fp| fp == &cert.fingerprint())
            && signature
                .issuer_key_id()
                .into_iter()
                .all(|id| id == &cert.legacy_key_id()),
        "issuer mismatch"
    );
    for (start, duration) in [
        (key_time, signature.key_expiration_time()),
        (created, signature.signature_expiration_time()),
    ] {
        if let Some(seconds) = duration.and_then(|d| d.as_secs()) {
            ensure!(start + u64::from(seconds) > now, "expired");
        }
    }
    Ok(())
}

fn safe_owner(owner: &str) -> bool {
    // Reject line boundaries also recognised by other RPSL implementations,
    // visual direction overrides and markers that would alter public framing.
    !owner.is_empty()
        && owner.trim() == owner
        && !owner.contains('#')
        && !owner.to_ascii_uppercase().contains("PRIVATE KEY")
        && !owner.chars().any(|c| {
            c.is_control()
                || matches!(c, '\u{061c}' | '\u{200e}' | '\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
        })
}

fn verify(cert: &SignedPublicKey, now: u64) -> Result<()> {
    check_key(cert, now)?;
    ensure!(
        matches!(
            cert.algorithm(),
            PublicKeyAlgorithm::RSA
                | PublicKeyAlgorithm::ECDSA
                | PublicKeyAlgorithm::EdDSALegacy
                | PublicKeyAlgorithm::Ed25519
        ),
        "unsupported primary"
    );
    ensure!(!cert.details.users.is_empty(), "missing user");
    for user in &cert.details.users {
        let owner = user.id.as_str().context("invalid owner encoding")?;
        ensure!(safe_owner(owner), "unsafe RPSL owner");
        ensure!(user.signatures.len() == 1, "ambiguous self-certification");
        let signature = &user.signatures[0];
        ensure!(
            matches!(
                signature.typ(),
                Some(
                    SignatureType::CertGeneric
                        | SignatureType::CertPersona
                        | SignatureType::CertCasual
                        | SignatureType::CertPositive
                )
            ),
            "invalid UID binding"
        );
        check_signature(cert, signature, cert, now)?;
    }
    for subkey in &cert.public_subkeys {
        check_key(&subkey.key, now)?;
        ensure!(
            subkey.signatures.len() == 1
                && subkey.signatures[0].typ() == Some(SignatureType::SubkeyBinding),
            "invalid subkey binding"
        );
        check_signature(cert, &subkey.signatures[0], &subkey.key, now)?;
    }
    cert.verify_bindings()?;
    Ok(())
}

fn render(
    object: &Object,
    fields: &[Attribute<'_>],
    cert: &SignedPublicKey,
    fingerprint: &str,
) -> Result<Object> {
    let mut text = format!("key-cert: {}\nmethod: PGP\n", object.key);
    for user in &cert.details.users {
        writeln!(
            text,
            "owner: {}",
            user.id.as_str().context("invalid key-cert owner")?
        )?;
    }
    text.push_str("fingerpr:");
    for offset in (0..40).step_by(4) {
        if offset == 20 {
            text.push(' ');
        }
        write!(text, " {}", &fingerprint[offset..offset + 4])?;
    }
    text.push('\n');
    for line in cert.to_armored_string(ArmorOptions::default())?.lines() {
        writeln!(text, "certif: {line}")?;
    }
    for field in fields {
        if !matches!(
            field.name.as_str(),
            "key-cert" | "method" | "owner" | "fingerpr" | "certif"
        ) {
            writeln!(text, "{}:{}", field.name, field.raw.replace('\n', "\n+"))?;
        }
    }
    let rendered = parse(&text).map_err(|_| anyhow!("generated key-cert exceeds object limits"))?;
    ensure!(
        rendered.class == object.class
            && rendered.key == object.key
            && rendered.source == object.source,
        "key-cert identity changed"
    );
    super::validate(&rendered)?;
    Ok(rendered)
}

/// Recover identity from the actual public certificate, even after expiry.
pub(crate) fn fingerprint(object: &Object) -> Result<String> {
    let key = certificate(&attributes(object)?).map_err(|_| anyhow!("invalid stored key-cert"))?;
    let fp = format!("{:X}", key.fingerprint());
    ensure!(
        object.key == format!("PGPKEY-{}", &fp[32..]),
        "invalid key-cert identity"
    );
    Ok(fp)
}

pub(crate) fn verify_revocation(object: &Object, raw: &[u8]) -> Result<()> {
    use pgp::{composed::DetachedSignature, packet::SubpacketData};
    ensure!(raw.len() <= 2048, "oversized revocation");
    let mut bytes = raw;
    let header = PacketHeader::try_from_reader(&mut bytes)?;
    ensure!(
        header.tag() == Tag::Signature
            && matches!(header.packet_length(), PacketLength::Fixed(n) if n as usize==bytes.len())
            && bytes.first() == Some(&4),
        "expected one v4 signature packet"
    );
    let key = certificate(&attributes(object)?)?;
    let now = u64::from(Timestamp::now().as_secs());
    check_key(&key, now)?;
    let fp = format!("{:X}", key.fingerprint());
    ensure!(
        object.key == format!("PGPKEY-{}", &fp[32..]),
        "invalid key-cert identity"
    );
    let packet = DetachedSignature::from_bytes(raw)?;
    ensure!(packet.to_bytes()? == raw, "invalid signature framing");
    let signature = &packet.signature;
    let cfg = signature
        .config()
        .context("missing revocation configuration")?;
    ensure!(
        signature.typ() == Some(SignatureType::KeyRevocation) && cfg.pub_alg == key.algorithm(),
        "expected primary revocation"
    );
    let mut reason = false;
    let mut issuer = false;
    let mut creation = false;
    for field in &cfg.hashed_subpackets {
        match &field.data {
            SubpacketData::IssuerFingerprint(value) if !issuer && value == &key.fingerprint() => {
                issuer = true
            }
            SubpacketData::SignatureCreationTime(_) if !creation => creation = true,
            SubpacketData::RevocationReason(_, text) if !reason && text.len() <= 512 => {
                reason = true
            }
            _ => anyhow::bail!("unsupported revocation metadata"),
        }
    }
    ensure!(
        creation
            && issuer
            && cfg.unhashed_subpackets.len() <= 1
            && cfg.unhashed_subpackets.iter().all(
                |s| matches!(&s.data,SubpacketData::IssuerKeyId(id) if id==&key.legacy_key_id())
            ),
        "invalid revocation issuer"
    );
    check_signature(&key, signature, &key, now)?;
    signature.verify_key(&key.primary_key)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    const ID: &str = "PGPKEY-0783A18D";

    fn armor(name: &str) -> String {
        let data: serde_json::Value =
            serde_json::from_str(include_str!("../../tests/fixtures/key-cert-public.json"))
                .unwrap();
        data[name].as_str().unwrap().into()
    }

    fn data(name: &str) -> Vec<u8> {
        let raw = armor(name)
            .lines()
            .skip(2)
            .take_while(|s| !s.starts_with('='))
            .collect::<String>();
        STANDARD.decode(raw).unwrap()
    }

    fn object(id: &str, armor: &str) -> Object {
        let body = armor
            .lines()
            .map(|l| format!("certif: {l}\n"))
            .collect::<String>();
        parse(&format!("key-cert: {id}\nmethod: FAKE\nowner: impostor\nfingerpr: BAD\n{body}remarks: retain\nmnt-by: OWNER-MNT\nsource: TEST\n")).unwrap()
    }

    fn upsert(obj: Object, old: Option<Object>) -> Result<Object> {
        let mut batch = [Change::Upsert(obj)];
        prepare(&mut batch, |_| Ok(old.clone()))?;
        let [Change::Upsert(result)] = batch else {
            unreachable!()
        };
        Ok(result)
    }

    #[test]
    fn key_cert_derives_metadata_from_self_signed_user_ids_and_binds_subkeys() -> Result<()> {
        let primary = object(ID, &armor("primary"));
        let cert = certificate(&attributes(&primary)?)?;
        verify(&cert, 1_780_000_000)?;
        assert!(verify(&cert, 1_600_000_000).is_err());
        let stored = upsert(primary, None)?;
        assert!(stored.text.starts_with("key-cert: PGPKEY-0783A18D\nmethod: PGP\nowner: Synthetic Registry <example@example.invalid>\nfingerpr: 26E2 533C 130C C1A5 C4C0  733F 99F5 DB0D 0783 A18D\n"), "{}",stored.text);
        assert!(stored.text.contains("\nremarks: retain\n"));
        for forgery in ["impostor", "BAD", "FAKE"] {
            assert!(!stored.text.contains(forgery));
        }
        let same = upsert(stored.clone(), Some(stored.clone()))?;
        assert_eq!(same.text, stored.text);
        let replacement = object(ID, &armor("replacement"));
        let cert = certificate(&attributes(&replacement)?)?;
        assert_eq!(cert.public_subkeys.len(), 1);
        verify(&cert, 1_780_000_000)?;
        let changed = upsert(replacement, Some(stored))?;
        assert_eq!(changed.text.matches("owner: ").count(), 2);
        assert!(
            changed
                .text
                .contains("owner: Additional Identity <other@example.invalid>")
        );
        Ok(())
    }

    #[test]
    fn key_cert_supports_rsa_and_rpsl_encodings() -> Result<()> {
        let rsa = armor("other");
        let id = "PGPKEY-3515B21F";
        let canonical = upsert(object(id, &rsa), None)?;
        let commas = object(id, &rsa.trim_end().replace('\n', ","));
        let continued = object(id, &rsa);
        let continued = parse(&continued.text.replace("\ncertif: ", "\n+ ").replacen(
            "\n+ ",
            "\ncertif: ",
            1,
        ))
        .unwrap();
        for candidate in [commas, continued] {
            let stored = upsert(candidate, None)?;
            assert_eq!(stored.text, canonical.text);
        }
        Ok(())
    }

    #[test]
    fn key_cert_rejects_altered_self_signatures_without_relying_on_checksum() -> Result<()> {
        let mut bytes = data("primary");
        let uid = b"Synthetic Registry";
        let pos = bytes.windows(uid.len()).position(|w| w == uid).unwrap();
        bytes[pos] = b'X';
        let tampered = object(ID, &format!("{BEGIN}\n\n{}\n{END}", STANDARD.encode(bytes)));
        let cert = certificate(&attributes(&tampered)?)?;
        assert_eq!(format!("{:X}", cert.fingerprint()), armor("fingerprint"));
        assert!(verify(&cert, 1_780_000_000).is_err());
        assert!(upsert(tampered, None).is_err());
        Ok(())
    }

    #[test]
    fn key_cert_rejects_incorrect_names_and_full_fingerprint_substitution() {
        let primary = armor("primary");
        for id in [
            "PGPKEY-0783A18A",
            "PGPKEY-0783A18G",
            "OTHER-0783A18D",
            "PGPKEY-A18D",
        ] {
            assert!(upsert(object(id, &primary), None).is_err());
        }
        // Model a legacy import with the same short object name, a forged
        // fingerpr field and a different primary key. Compare the full keys.
        let mut previous = object(ID, &armor("other"));
        previous.text = previous.text.replace("BAD", &armor("fingerprint"));
        let error = upsert(object(ID, &primary), Some(previous)).unwrap_err();
        assert!(error.to_string().contains("full fingerprint"));
        let mut changes: Vec<_> = (0..=MAX_CHANGES)
            .map(|_| Change::Upsert(object(ID, &primary)))
            .collect();
        assert!(prepare(&mut changes, |_| panic!("limit must precede lookup")).is_err());
    }

    #[test]
    fn key_cert_rejects_extra_armor_secret_packets_and_invalid_lengths() {
        let primary = armor("primary");
        let mut secret = data("primary");
        secret[0] = 0xc5; // Secret-key packet tag. No private bytes in the fixture.
        let multiple = [data("primary"), data("other")].concat();
        for armor in [
            primary.replace("PUBLIC KEY", "PRIVATE KEY"),
            format!("{primary}{primary}"),
            primary.replace("\n=", "\n=0"),
            primary.replace("\n\n", "\n\n*"),
            format!("{BEGIN}\n\n{}\n{END}", STANDARD.encode(secret)),
            format!("{BEGIN}\n\n{}\n{END}", STANDARD.encode(multiple)),
            format!(
                "{BEGIN}\n\n{}\n{END}",
                STANDARD.encode([0u8; MAX_BINARY + 1])
            ),
        ] {
            assert!(upsert(object(ID, &armor), None).is_err());
        }
        for bad in [
            &[0xc6, 0xe0, 4][..],
            &[0xc6, 8, 4],
            &[0xc6, 0],
            &[0xc8, 1, 4],
        ] {
            assert!(check_packets(bad).is_err());
        }
    }

    #[test]
    fn key_cert_rejects_owner_line_injection_and_hidden_markers() {
        assert!(safe_owner("Élodie <contact@example.invalid>"));
        for owner in [
            "User\u{2028}source: OTHER",
            "User\u{2029}mnt-by: OTHER-MNT",
            "User\u{202e}ABC",
            "User\nadmin-c: OTHER",
            "owner # masked",
            "-----BEGIN PGP PRIVATE KEY BLOCK-----",
        ] {
            assert!(!safe_owner(owner));
        }
    }

    #[test]
    fn key_cert_rejects_expired_keys_and_broken_subkey_signatures() -> Result<()> {
        let expired = object(
            &format!("PGPKEY-{}", &armor("expired_fingerprint")[32..]),
            &armor("expired"),
        );
        let cert = certificate(&attributes(&expired)?)?;
        verify(&cert, 1_704_067_201)?;
        assert!(verify(&cert, 1_704_153_600).is_err());
        assert!(upsert(expired, None).is_err());

        let mut bytes = data("replacement");
        *bytes.last_mut().unwrap() ^= 1;
        let tampered = object(ID, &format!("{BEGIN}\n\n{}\n{END}", STANDARD.encode(bytes)));
        let cert = certificate(&attributes(&tampered)?)?;
        assert!(verify(&cert, 1_780_000_000).is_err());
        assert!(upsert(tampered, None).is_err());
        Ok(())
    }
}
