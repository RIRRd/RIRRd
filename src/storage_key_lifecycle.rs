//! Persist per-source key bindings in the existing protected-name table.
//! The category includes the short ID and its single row stores the full
//! fingerprint and owner-set digest. Revocation permanently closes the ID.
use anyhow::{Context, Result, ensure};
use redb::{ReadableTable, WriteTransaction};

use super::{Change, Object, ObjectWriteTable, PROTECTED_NAMES, Store, Submission, read_object};
use crate::authoritative_validation::{key_cert, maintainers};
use base64::{Engine, engine::general_purpose::STANDARD};
use sha2::{Digest, Sha256};

const REVOKED: &str = "pgp-revoked";
const UNKNOWN: &str = "unknown";

impl Store {
    pub(crate) fn apply_key_revocation(
        &self,
        source: &str,
        changes: Vec<Change>,
        passwords: &[String],
        signature: &[u8],
    ) -> Result<()> {
        ensure!(
            self.key_lifecycle_sources.contains(source),
            "OpenPGP key lifecycle disabled for this source"
        );
        ensure!(
            matches!(changes.as_slice(),[Change::Delete(object)] if object.class=="key-cert"),
            "revocation requires deletion of exactly one key-cert"
        );
        let _gate = self.query_gate.blocking_write();
        self.apply_authoritative_report_inner(
            source,
            Submission::Revocation {
                changes,
                passwords,
                signature,
            },
        )?;
        Ok(())
    }
}

fn binding(write: &WriteTransaction, source: &str, id: &str) -> Result<Option<String>> {
    let rows = write.open_table(PROTECTED_NAMES)?;
    ensure!(
        rows.get((source, REVOKED, id))?.is_none(),
        "OpenPGP key has been revoked"
    );
    let category = format!("pgp-binding:{id}");
    let mut matching =
        rows.range((source, category.as_str(), "")..=(source, category.as_str(), "\u{10ffff}"))?;
    let value = matching
        .next()
        .transpose()?
        .map(|(key, _)| key.value().2.to_owned());
    ensure!(
        matching.next().is_none(),
        "inconsistent OpenPGP identity records"
    );
    Ok(value)
}

fn pin(object: &Object) -> Result<String> {
    let mut owners = maintainers(object)?;
    owners.sort_unstable();
    let digest = Sha256::digest(owners.join(",").as_bytes());
    Ok(format!(
        "{}:{}",
        key_cert::fingerprint(object)?,
        STANDARD.encode(digest)
    ))
}

/// Apply existing pins even when enrollment has since been disabled.
/// Authoritative snapshot replacement cannot erase or bypass a reservation.
pub(super) fn check_existing(write: &WriteTransaction, object: &Object) -> Result<()> {
    if let Some(prior) = binding(write, &object.source, &object.key)? {
        ensure!(
            pin(object)? == prior,
            "protected key-cert fingerprint or maintainer mismatch"
        );
    }
    Ok(())
}

pub(super) fn apply(
    write: &WriteTransaction,
    records: &ObjectWriteTable<'_>,
    changes: &[Change],
    enroll: bool,
    revocation: Option<&[u8]>,
) -> Result<()> {
    for change in changes {
        let object = change.object();
        if object.class != "key-cert" {
            continue;
        }
        let source = object.source.as_str();
        let id = object.key.as_str();
        let existing = binding(write, source, id)?;
        if !enroll && existing.is_none() {
            continue;
        }
        let reservation = match change {
            Change::Upsert(object) => pin(object)?,
            Change::Delete(_) => {
                let stored =
                    read_object(records, source, "key-cert", id)?.context("missing key-cert")?;
                if let Some(signature) = revocation {
                    key_cert::verify_revocation(&stored, signature)
                        .map_err(|_| anyhow::anyhow!("invalid OpenPGP key revocation"))?;
                }
                // Preserve the ability to remove malformed historical imports
                // by name. A key with no provable identity cannot be reclaimed.
                pin(&stored).unwrap_or_else(|_| UNKNOWN.to_owned())
            }
        };
        let category = format!("pgp-binding:{id}");
        if let Some(prior) = existing.as_deref()
            && prior != reservation
        {
            // A normal transfer proves both maintainer sets. An absent
            // record has no old-owner proof, so it cannot change owners.
            let current = read_object(records, source, "key-cert", id)?
                .context("protected key-cert fingerprint or maintainer mismatch")?;
            ensure!(
                matches!(change, Change::Upsert(_))
                    && pin(&current)? == prior
                    && prior.split_once(':').map(|p| p.0)
                        == reservation.split_once(':').map(|p| p.0),
                "protected key-cert fingerprint or maintainer mismatch"
            );
            write
                .open_table(PROTECTED_NAMES)?
                .remove((source, category.as_str(), prior))?;
        }
        if existing.as_deref() != Some(&reservation) {
            write
                .open_table(PROTECTED_NAMES)?
                .insert((source, category.as_str(), reservation.as_str()), ())?;
        }
        if revocation.is_some() {
            write
                .open_table(PROTECTED_NAMES)?
                .insert((source, REVOKED, id), ())?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn key_lifecycle_repack_preserves_full_fingerprint_against_short_id_collision() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let source = Store::open(&dir.path().join("db.redb"))?;
        let fixture: serde_json::Value =
            serde_json::from_str(include_str!("../tests/fixtures/key-cert-public.json"))?;
        let armor = fixture["primary"]
            .as_str()
            .unwrap()
            .lines()
            .map(|s| format!("certif: {s}\n"))
            .collect::<String>();
        let key = crate::rpsl::parse(&format!(
            "key-cert: PGPKEY-0783A18D\n{armor}mnt-by: OWNER-MNT\nsource: TEST\n"
        ))
        .unwrap();
        let tx = source.db.begin_write()?;
        let prior = pin(&key)?.replace(
            "26E2533C130CC1A5C4C0733F99F5DB0D0783A18D",
            "000000000000000000000000000000000783A18D",
        );
        // Model an older registration with the same 32-bit suffix.
        tx.open_table(PROTECTED_NAMES)?
            .insert(("TEST", "pgp-binding:PGPKEY-0783A18D", prior.as_str()), ())?;
        tx.commit()?;
        let path = dir.path().join("packed.redb");
        source.repack(&path, 1024 * 1024)?;
        let store = Store::open_existing(&path)?;
        let tx = store.db.begin_write()?;
        assert!(check_existing(&tx, &key).is_err());
        assert!(binding(&tx, "OTHER", &key.key)?.is_none());
        Ok(())
    }
}
