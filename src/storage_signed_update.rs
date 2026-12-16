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
    signed_update::{Request, Verified},
};

pub(super) fn verify<'a>(
    write: &WriteTransaction,
    records: &ObjectWriteTable<'_>,
    request: Request<'a>,
) -> Result<(Change, Verified<'a>, Option<crate::offline_mail::Notice>)> {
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
    let distance = current
        .checked_sub(grant.key_serial)
        .context("future key registration")?;
    ensure!(
        distance < NRTM3_RETAINED_OPERATIONS,
        "signed delegation has left the retained journal"
    );
    let key =
        read_object(records, source, "key-cert", &key_id)?.context("missing delegated key")?;

    super::key_lifecycle::check_existing(write, &key)?;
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
    let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
    request.verify(&key, last_change, now)
}
