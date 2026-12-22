//! Resolve a signing delegation using existing, atomic registry state.
//! No signature counter, alternate write path or extra persisted schema.
use anyhow::{Context, Result, ensure};
use redb::{ReadableTable, WriteTransaction};
use std::time::{SystemTime, UNIX_EPOCH};

use super::{
    AUTH_AUDIT, AUTH_NRTM3_SERIALS, JOURNAL, NRTM3_RETAINED_OPERATIONS, ObjectWriteTable,
    read_object,
};
use crate::{
    authoritative::Change,
    maintainer_auth::lists_key,
    rpsl::Object,
    signed_update::{Delegation, Request, Verified},
};

pub(super) fn verify(
    write: &WriteTransaction,
    records: &ObjectWriteTable<'_>,
    request: Request<'_>,
) -> Result<(Change, Verified, Option<crate::offline_mail::Notice>)> {
    let grant = request.grant();
    let source = grant.source.as_str();
    let key_id = grant.key_id();
    let current = write
        .open_table(AUTH_NRTM3_SERIALS)?
        .get(source)?
        .context("missing authoritative serial")?
        .value();
    ensure!(
        request.serial() == current,
        "signed request does not match current authoritative serial"
    );
    let key =
        read_object(records, source, "key-cert", &key_id)?.context("missing delegated key")?;

    super::key_lifecycle::check_existing(write, &key)?;
    let last_change = if grant.uses_registry() {
        // The maintainer itself must name the key. The key-cert must be its
        // own, or whoever maintains it could register a colliding short ID.
        let maintainer = read_object(records, source, "mntner", &grant.maintainer)?
            .context("missing signing maintainer")?;
        ensure!(
            lists_key(&maintainer, &key_id)?,
            "maintainer does not list the signing key"
        );
        let audit = write.open_table(AUTH_AUDIT)?;
        let last = audit.range((source, 0)..=(source, u64::MAX))?.next_back();
        last.transpose()?.map_or(0, |(_, entry)| entry.value().0)
    } else {
        delegated(write, &key, grant, current)?
    };
    let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
    request.verify(&key, last_change, now)
}

/// Check that nothing superseded the delegated registration. Returns the time
/// of the latest change to the source.
fn delegated(
    write: &WriteTransaction,
    key: &Object,
    grant: &Delegation,
    current: u64,
) -> Result<u64> {
    let source = grant.source.as_str();
    let key_id = grant.key_id();
    let distance = current
        .checked_sub(grant.key_serial)
        .context("future key registration")?;
    ensure!(
        distance < NRTM3_RETAINED_OPERATIONS,
        "signed delegation has left the retained journal"
    );
    // Authoritative rebases clear the journal and advance the source cursor.
    // A snapshot-only key has never been registered via authenticated writes.
    let journal = write.open_table(JOURNAL)?;
    let anchor = journal
        .get((source, grant.key_serial))?
        .context("missing signed delegation registration")?;
    let (add, class, name, text) = anchor.value();
    ensure!(
        add && class == "key-cert" && name == key_id && text == key.public_text(),
        "key no longer matches delegated registration"
    );

    // Since the anchor, every ordinary write advances the local serial and
    // audit sequence together. Scan at most one journal window of small audit
    // rows, never the bodies of unrelated records. Any intervening change
    // invalidates the delegation, even deletion followed by identical text.
    let audit = write.open_table(AUTH_AUDIT)?;
    let mut history = audit.range((source, 0)..=(source, u64::MAX))?.rev();
    let mut last_change = 0;
    for offset in 0..=distance {
        let (_, entry) = history
            .next()
            .transpose()?
            .context("incomplete signed delegation history")?;
        let (time, class, name, action) = entry.value();
        if offset == 0 {
            last_change = time;
        }
        if offset == distance {
            ensure!(
                class == "key-cert" && name == key_id && matches!(action, "create" | "update"),
                "missing key registration audit"
            );
        } else {
            ensure!(
                !(class == "key-cert" && name == key_id
                    || class == "mntner" && name == grant.maintainer),
                "signed delegation superseded"
            );
        }
    }
    Ok(last_change)
}
