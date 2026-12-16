//! A committed mail update and its notification plan have one redb commit.
//! No passwords, headers or object bodies enter this bounded private table.
use std::collections::{BTreeMap, HashMap};

use anyhow::{Context, Result, ensure};
use redb::{
    ReadTransaction, ReadableTable, ReadableTableMetadata, TableDefinition, TableHandle,
    WriteTransaction,
};
use tokio::sync::OwnedRwLockWriteGuard;

use super::{
    Change, Durability, ObjectWriteTable, Store, Submission, canonical_source, read_object,
};
use crate::{
    authoritative_validation::notice_addresses,
    delivery::mailbox,
    mail_intake::{Batch, Envelope, Outcome, Payload, Settings, now},
    signed_update::Request,
};

// Key (source, opaque message id). Value (delivery deadline, pending batch).
// While still replay-protected a delivered row has no personal data.
pub(super) const RECEIPTS: TableDefinition<(&str, &str), (u64, &str)> =
    TableDefinition::new("authoritative_mail_v1");
const MAX_ROWS: u64 = 16_384;
const RETENTION: u64 = 86_400;

#[derive(Debug)]
enum QueueError {
    Duplicate,
    Busy,
}

impl std::fmt::Display for QueueError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Duplicate => "duplicate mail submission",
            Self::Busy => "mail intake queue full",
        })
    }
}
impl std::error::Error for QueueError {}

fn prune(write: &WriteTransaction, time: u64) -> Result<()> {
    let mut table = write.open_table(RECEIPTS)?;
    table.retain(|_, (deadline, _)| deadline.saturating_add(RETENTION) > time)?;
    Ok(())
}

pub(super) fn reserve(write: &WriteTransaction, source: &str, envelope: &Envelope) -> Result<()> {
    ensure!(envelope.deadline > now()?, "stale mail submission");
    let mut table = write.open_table(RECEIPTS)?;
    if table.get((source, envelope.id.as_str()))?.is_some() {
        return Err(QueueError::Duplicate.into());
    }
    if table.len()? >= MAX_ROWS {
        drop(table);
        prune(write, now()?)?;
        table = write.open_table(RECEIPTS)?;
        if table.len()? >= MAX_ROWS {
            return Err(QueueError::Busy.into());
        }
    }
    // A later authentication or storage error rolls this reservation back.
    table.insert((source, envelope.id.as_str()), (envelope.deadline, ""))?;
    Ok(())
}

pub(super) fn recipients(
    settings: &Settings,
    records: &ObjectWriteTable<'_>,
    envelope: &Envelope,
    authenticated: &HashMap<String, bool>,
    changes: &[Change],
) -> Result<Vec<String>> {
    let source = &settings.source;
    let mut addresses = BTreeMap::new();
    let mut verified = settings.verified.clone();
    let mut add = |address: String| -> Result<()> {
        ensure!(mailbox(&address), "unsupported stored mail address");
        addresses
            .entry(address.to_ascii_lowercase())
            .or_insert(address);
        ensure!(addresses.len() <= 64, "too many mail recipients");
        Ok(())
    };
    // The signed sender is bound to a configured delegation. Unsigned From
    // and Reply-To never authorize a delivery.
    if let Some(sender) = &envelope.signed_sender {
        add(sender.clone())?;
    }
    for (name, passed) in authenticated {
        if *passed {
            let owner = read_object(records, source, "mntner", name)?
                .context("missing authenticated maintainer")?;
            for address in notice_addresses(&owner, "mnt-nfy")? {
                add(address)?;
            }
            for address in notice_addresses(&owner, "upd-to")? {
                verified.insert(address.to_ascii_lowercase());
            }
        }
    }
    // Never honor arbitrary notify values, even in an old object. They must
    // also be confirmed by the operator or a proved maintainer's prior upd-to.
    for change in changes {
        let o = change.object();
        if let Some(prior) = read_object(records, source, &o.class, &o.key)? {
            for address in notice_addresses(&prior, "notify")? {
                if verified.contains(&address.to_ascii_lowercase()) {
                    add(address)?;
                }
            }
        }
    }
    Ok(addresses.into_values().collect())
}

pub(super) fn failed(
    settings: &Settings,
    records: &ObjectWriteTable<'_>,
    error: &anyhow::Error,
) -> Result<()> {
    let Some(denial) = error.downcast_ref::<crate::authoritative::Denial>() else {
        return Ok(());
    };
    if !denial.stored {
        return Ok(());
    }
    let mut addresses = BTreeMap::new();
    for name in &denial.maintainers {
        if let Some(mnt) = read_object(records, &settings.source, "mntner", name)? {
            for address in notice_addresses(&mnt, "upd-to")? {
                addresses
                    .entry(address.to_ascii_lowercase())
                    .or_insert(address);
                ensure!(addresses.len() <= 8, "too many failed-auth recipients");
            }
        }
    }
    for address in addresses.values() {
        crate::mail_intake::denied(settings, address)?;
    }
    Ok(())
}

pub(super) fn record(
    write: &WriteTransaction,
    source: &str,
    envelope: &Envelope,
    recipients: Vec<String>,
    actions: &[&str],
    serial: u64,
) -> Result<()> {
    if recipients.is_empty() {
        if envelope.id.starts_with('h') {
            write
                .open_table(RECEIPTS)?
                .remove((source, envelope.id.as_str()))?;
        }
        return Ok(());
    }
    let count = |kind| actions.iter().filter(|&&a| a == kind).count();
    let batch = Batch {
        recipients,
        serial,
        created: count("create"),
        modified: count("modify"),
        deleted: count("delete"),
    };
    batch.validate()?;
    let encoded = serde_json::to_string(&batch)?;
    write.open_table(RECEIPTS)?.insert(
        (source, envelope.id.as_str()),
        (envelope.deadline, encoded.as_str()),
    )?;
    Ok(())
}

pub(super) fn rebase(write: &WriteTransaction, source: &str) -> Result<()> {
    if !write.list_tables()?.any(|t| t.name() == RECEIPTS.name()) {
        return Ok(());
    }
    prune(write, now()?)?;
    let mut table = write.open_table(RECEIPTS)?;
    // Drop unqueued notices tied to the prior registry image, retaining
    // replay markers. Queue consumers may already have delivered a subset.
    let mut clear = Vec::new();
    for row in table.range((source, "")..=(source, "\u{10ffff}"))? {
        let (key, value) = row?;
        let (deadline, pending) = value.value();
        if !pending.is_empty() {
            clear.push((key.value().1.to_owned(), deadline));
        }
    }
    for (id, deadline) in clear {
        table.insert((source, id.as_str()), (deadline, ""))?;
    }
    Ok(())
}

pub(super) fn verify(read: &ReadTransaction) -> Result<()> {
    let table = match read.open_table(RECEIPTS) {
        Ok(t) => t,
        Err(redb::TableError::TableDoesNotExist(_)) => return Ok(()),
        Err(e) => return Err(e.into()),
    };
    ensure!(table.len()? <= MAX_ROWS, "mail receipt capacity exceeded");
    for entry in table.iter()? {
        let (key, value) = entry?;
        let (source, id) = key.value();
        let (deadline, pending) = value.value();
        ensure!(
            canonical_source(source)? == source && crate::mail_intake::valid_id(id) && deadline > 0,
            "invalid mail receipt metadata"
        );
        if !pending.is_empty() {
            let batch = Batch::parse(pending)?;
            let serial = super::read_serial(read, super::AUTH_NRTM3_SERIALS, source)?
                .context("mail receipt source missing")?;
            ensure!(batch.serial <= serial, "mail receipt ahead of registry");
        }
    }
    Ok(())
}

impl Store {
    pub(super) fn apply_http_submission(
        &self,
        source: &str,
        submission: Submission<'_>,
    ) -> Result<Vec<&'static str>> {
        let envelope = self
            .mail
            .get()
            .filter(|settings| settings.source == source)
            .map(|_| Envelope::http())
            .transpose()?;
        self.apply_authoritative_bundle(source, submission, envelope.as_ref())
    }
    pub(crate) fn apply_intake(
        &self,
        settings: &Settings,
        envelope: &Envelope,
        payload: Payload,
        guard: &OwnedRwLockWriteGuard<()>,
    ) -> Result<Outcome> {
        self.require_write_guard(guard)?;
        let source = settings.source.as_str();
        let passwords;
        let submission = match payload {
            Payload::Password { changes, secrets } => {
                passwords = secrets;
                Submission::Passwords {
                    changes,
                    passwords: &passwords,
                }
            }
            Payload::Signed(message) => {
                let delete = message.request.lines().nth(6) == Some("action: delete");
                let Ok(request) = Request::from_message(
                    &settings.grants,
                    source,
                    *message,
                    None,
                    delete,
                    settings.max_object,
                ) else {
                    return Ok(Outcome::Rejected);
                };
                Submission::Signed(Box::new(request))
            }
        };
        let route = |change: &Change| matches!(change,Change::Upsert(object) if matches!(object.class.as_str(), "route" | "route6"));
        let protected = self.route_policy.requires_rpki(source)
            && match &submission {
                Submission::Signed(s) => route(s.change()),
                Submission::Passwords { changes, .. } => changes.iter().any(route),
                _ => false,
            };
        let publication = if protected {
            let Some(snapshot) = self.current_rpki() else {
                return Ok(Outcome::Deferred);
            };
            Some(snapshot)
        } else {
            None
        };
        match self.apply_authoritative_bundle(source, submission, Some(envelope)) {
            Ok(_) => Ok(Outcome::Accepted),
            Err(e) => match e.downcast_ref::<QueueError>() {
                Some(QueueError::Duplicate) => Ok(Outcome::Replay),
                Some(QueueError::Busy) => Ok(Outcome::Deferred),
                None if e.is::<redb::StorageError>()
                    || e.is::<redb::TableError>()
                    || e.is::<redb::CommitError>()
                    || e.is::<redb::TransactionError>()
                    || e.is::<std::io::Error>() =>
                {
                    Err(e)
                }
                None if publication.is_some_and(|old| {
                    self.current_rpki()
                        .is_none_or(|current| !std::sync::Arc::ptr_eq(&old, &current))
                }) =>
                {
                    Ok(Outcome::Deferred)
                }
                None => Ok(Outcome::Rejected),
            },
        }
    }

    pub(crate) fn pending_mail(
        &self,
        source: &str,
        limit: usize,
    ) -> Result<Vec<(String, u64, Batch)>> {
        let read = self.read_transaction()?;
        let table = match read.open_table(RECEIPTS) {
            Ok(t) => t,
            Err(redb::TableError::TableDoesNotExist(_)) => return Ok(Vec::new()),
            Err(e) => return Err(e.into()),
        };
        let mut result = Vec::new();
        for row in table.range((source, "")..=(source, "\u{10ffff}"))? {
            let (key, value) = row?;
            let (deadline, raw) = value.value();
            if !raw.is_empty() {
                ensure!(
                    crate::mail_intake::valid_id(key.value().1),
                    "invalid receipt identity"
                );
                result.push((key.value().1.to_owned(), deadline, Batch::parse(raw)?));
                if result.len() == limit {
                    break;
                }
            }
        }
        Ok(result)
    }

    pub(crate) fn acknowledge_mail(
        &self,
        source: &str,
        processed: Vec<(String, u64)>,
        cleanup: bool,
        guard: &OwnedRwLockWriteGuard<()>,
    ) -> Result<()> {
        self.require_write_guard(guard)?;
        if !self
            .db
            .begin_read()?
            .list_tables()?
            .any(|t| t.name() == RECEIPTS.name())
        {
            return Ok(());
        }
        let mut write = self.db.begin_write()?;
        write.set_durability(Durability::Immediate);
        {
            let mut table = write.open_table(RECEIPTS)?;
            for (id, deadline) in processed {
                let key = (source, id.as_str());
                if table.get(key)?.is_some_and(|v| v.value().0 == deadline) {
                    if id.starts_with('h') {
                        table.remove(key)?;
                    } else {
                        table.insert(key, (deadline, ""))?;
                    }
                }
            }
        }
        if cleanup {
            prune(&write, now()?)?;
        }
        write.commit()?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn replay_receipts_expire_and_reject_corrupt_pending_payloads() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let store = Store::open(&dir.path().join("test.redb"))?;
        let key = format!("p{}", "x".repeat(43));
        let time = now()?;
        let write = store.db.begin_write()?;
        write
            .open_table(RECEIPTS)?
            .insert(("TEST", key.as_str()), (time, "{}"))?;
        write.commit()?;
        assert!(store.verify().is_err());
        let write = store.db.begin_write()?;
        rebase(&write, "TEST")?;
        write.commit()?;
        store.verify()?;
        assert!(store.pending_mail("TEST", 1)?.is_empty());
        let write = store.db.begin_write()?;
        prune(&write, time + RETENTION - 1)?;
        assert_eq!(write.open_table(RECEIPTS)?.len()?, 1);
        prune(&write, time + RETENTION)?;
        assert_eq!(write.open_table(RECEIPTS)?.len()?, 0);
        Ok(())
    }
}
