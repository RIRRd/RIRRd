//! Private, read-only history of current authoritative objects.
//! No new database tables. The retained journal and audit suffix advance
//! together on committed updates, but their sequence numbers can differ.

use std::sync::atomic::{AtomicUsize, Ordering};

use super::{
    AUTH_AUDIT, AUTH_NRTM3_SERIALS, JOURNAL, NRTM3_RETAINED_OPERATIONS, NRTM4_STATE, Object,
    QueryMaterializationLimit, SERIALS, Store, check_query_deadline, read_serial,
};
use anyhow::{Context, Result, ensure};

const SCAN_BYTES: usize = 16 * 1024 * 1024;
const RETURNED_ROWS: usize = 128;
const RETURNED_BYTES: usize = 512 * 1024;

#[derive(Default)]
pub(crate) struct Budget {
    scanned: AtomicUsize,
    scanned_bytes: AtomicUsize,
    rows: AtomicUsize,
    bytes: AtomicUsize,
}

fn charge(counter: &AtomicUsize, amount: usize, limit: usize) -> Result<()> {
    counter
        .try_update(Ordering::Relaxed, Ordering::Relaxed, |used| {
            used.checked_add(amount).filter(|&total| total <= limit)
        })
        .map_err(|_| QueryMaterializationLimit)?;
    Ok(())
}

pub(crate) struct Entry {
    pub object: Object,
    pub serial: i32,
    pub operation: &'static str,
    pub origin: &'static str,
    pub timestamp: String,
}

/// Every label the authoritative and suspension writers pair with a journal
/// row, as (is an ADD, public origin). Override provenance stays private.
pub(super) fn audit_origin(action: &str) -> Option<(bool, &'static str)> {
    Some(match action {
        "create" | "update" | "override-create" | "override-update" => (true, "auth_change"),
        "delete" | "override-delete" => (false, "auth_change"),
        "reactivate" => (true, "suspension"),
        "suspend" => (false, "suspension"),
        _ => return None,
    })
}

fn timestamp(seconds: u64) -> Result<String> {
    let time = time::OffsetDateTime::from_unix_timestamp(seconds.try_into()?)?;
    Ok(format!(
        "{} {:02}:{:02}:{:02}+00:00",
        time.date(),
        time.hour(),
        time.minute(),
        time.second()
    ))
}

impl Store {
    /// Only the GraphQL resolver for visible objects may call this method.
    /// Batch all parents in one field by source to scan each suffix once.
    /// All root fields share an operation budget. No partial histories.
    pub(crate) fn graphql_journal(
        &self,
        records: &[Object],
        budget: &Budget,
        copies: usize,
    ) -> Result<Vec<Box<[Entry]>>> {
        let read = self.read_transaction()?;
        let journal = read.open_table(JOURNAL)?;
        let audit = read.open_table(AUTH_AUDIT)?;
        let visibility = self.visibility();
        let mut result: Vec<Vec<Entry>> = records.iter().map(|_| Vec::new()).collect();
        for (index, parent) in records.iter().enumerate() {
            ensure!(
                visibility.object_at(&parent.source, &parent.class, &parent.key)?,
                "hidden parent"
            );
            let source = parent.source.as_str();
            if records[..index].iter().any(|other| other.source == source) {
                continue;
            }
            check_query_deadline()?;
            ensure!(
                read_serial(&read, SERIALS, source)?.is_none()
                    && read.open_table(NRTM4_STATE)?.get(source)?.is_none(),
                "journal source is mirrored"
            );
            let mut expected_serial = read_serial(&read, AUTH_NRTM3_SERIALS, source)?;
            let mut expected_sequence = None;
            let range = (source, 0)..=(source, u64::MAX);
            let mut updates = audit.range(range.clone())?.rev();
            // Rebasing clears the journal and advances the publication serial,
            // leaving prior audit history intact. Zip from the newest entry
            // and check every identity and action, never equate the counters.
            for row in journal.range(range)?.rev() {
                check_query_deadline()?;
                charge(&budget.scanned, 1, NRTM3_RETAINED_OPERATIONS as usize)?;
                let (id, raw) = row?;
                let serial = id.value().1;
                ensure!(
                    serial > 0 && Some(serial) == expected_serial,
                    "invalid journal suffix"
                );
                expected_serial = serial.checked_sub(1);
                let (add, class, key, text) = raw.value();
                let (audit_id, metadata) = updates.next().context("missing journal metadata")??;
                let sequence = audit_id.value().1;
                let (seconds, audit_class, audit_key, action) = metadata.value();
                let bytes = text.len() + source.len() + class.len() + key.len() + 64;
                charge(
                    &budget.scanned_bytes,
                    bytes + audit_class.len() + audit_key.len() + action.len(),
                    SCAN_BYTES,
                )?;
                let origin = audit_origin(action)
                    .filter(|&(audit_add, _)| audit_add == add)
                    .map(|(_, origin)| origin);
                ensure!(
                    sequence > 0
                        && expected_sequence.is_none_or(|expected| expected == sequence)
                        && (class, key) == (audit_class, audit_key)
                        && origin.is_some(),
                    "inconsistent journal metadata"
                );
                let origin = origin.unwrap_or_default();
                expected_sequence = sequence.checked_sub(1);
                for (record, history) in records.iter().zip(&mut result) {
                    if record.source != source || record.class != class || record.key != key {
                        continue;
                    }
                    charge(&budget.rows, copies, RETURNED_ROWS)?;
                    charge(
                        &budget.bytes,
                        bytes.checked_mul(copies).ok_or(QueryMaterializationLimit)?,
                        RETURNED_BYTES,
                    )?;
                    // Apply today's public redaction even to older journals.
                    // Re-parse only the sanitized text to check the embedded
                    // identity and reject malformed or submission-only fields.
                    let public = crate::rpsl::public_text(text);
                    ensure!(
                        !public.contains("PRIVATE KEY-----")
                            && !public.contains("PRIVATE KEY BLOCK-----"),
                        "private armor in journal"
                    );
                    let object = crate::rpsl::parse_snapshot_owned(public.into_owned())
                        .map_err(|_| anyhow::anyhow!("invalid journal record"))?;
                    ensure!(
                        object.source == source && object.class == class && object.key == key,
                        "journal identity mismatch"
                    );
                    history.push(Entry {
                        object,
                        serial: serial.try_into()?,
                        operation: if add { "add_or_update" } else { "delete" },
                        origin,
                        timestamp: timestamp(seconds)?,
                    });
                }
            }
        }
        // Official IRRd emits ascending local serials.
        Ok(result
            .into_iter()
            .map(|mut history| {
                history.reverse();
                history.into_boxed_slice()
            })
            .collect())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::storage::{QueryControl, QueryDeadlineExceeded};
    use std::time::Duration;

    const CURRENT: &str = "mntner: EXAMPLE-MNT\nsource: TEST\n";

    fn fixture() -> Result<(tempfile::TempDir, Store, Object)> {
        let dir = tempfile::tempdir()?;
        let store = Store::open(&dir.path().join("journal.redb"))?;
        let object = crate::rpsl::parse(CURRENT).map_err(anyhow::Error::msg)?;
        store.replace_authoritative_source("TEST", [Ok(object.clone())], Some(17))?;
        let write = store.db.begin_write()?;
        {
            let mut rows = write.open_table(JOURNAL)?;
            let mut updates = write.open_table(AUTH_AUDIT)?;
            // Older audit records precede a publication rebase. Another
            // class shares the same key and must never leak into this result.
            updates.insert(("TEST", 1), (10, "mntner", "EXAMPLE-MNT", "create"))?;
            for (serial, sequence, class, action, text) in [
                (
                    19,
                    2,
                    "mntner",
                    "create",
                    "mntner: EXAMPLE-MNT\nAuth: BCRYPT-PW secret\n+ folded\nremarks: registro.br ownerid: secret\n  continuation\nrpki-ov-state: invalid\ncertif: -----BEGIN \x50GP PRIVATE KEY BLOCK-----\n+ private\n+ -----END \x50GP PRIVATE KEY BLOCK-----\n# private\nsource: TEST\n",
                ),
                (
                    20,
                    3,
                    "role",
                    "create",
                    "role: private\nnic-hdl: EXAMPLE-MNT\nsource: TEST",
                ),
                (21, 4, "mntner", "delete", CURRENT),
                (22, 5, "mntner", "create", CURRENT),
            ] {
                rows.insert(
                    ("TEST", serial),
                    (action != "delete", class, "EXAMPLE-MNT", text),
                )?;
                updates.insert(
                    ("TEST", sequence),
                    (sequence + 10, class, "EXAMPLE-MNT", action),
                )?;
            }
            write.open_table(AUTH_NRTM3_SERIALS)?.insert("TEST", 22)?;
        }
        write.commit()?;
        Ok((dir, store, object))
    }

    #[test]
    fn journal_checks_the_authoritative_suffix_redacts_and_pins_rebases() -> Result<()> {
        let (_dir, store, parent) = fixture()?;
        let view = store.public_query_view()?;
        let read = || store.graphql_journal(std::slice::from_ref(&parent), &Budget::default(), 1);
        store.replace_authoritative_source("TEST", [Ok(parent.clone())], Some(500))?;
        assert!(read()?[0].is_empty());
        let rows = view.run(read)?;
        assert_eq!(
            rows[0]
                .iter()
                .map(|entry| (entry.serial, entry.operation, entry.timestamp.as_str()))
                .collect::<Vec<_>>(),
            [
                (19, "add_or_update", "1970-01-01 00:00:12+00:00"),
                (21, "delete", "1970-01-01 00:00:14+00:00"),
                (22, "add_or_update", "1970-01-01 00:00:15+00:00"),
            ]
        );
        assert!(rows[0].iter().all(|entry| entry.object.text == CURRENT));
        assert!(read()?[0].is_empty());
        Ok(())
    }

    #[test]
    fn journal_reads_override_and_suspension_rows_with_their_origin() -> Result<()> {
        let (_dir, store, parent) = fixture()?;
        let write = store.db.begin_write()?;
        {
            let mut audit = write.open_table(AUTH_AUDIT)?;
            for (sequence, class, action) in [
                (2, "mntner", "override-create"),
                (3, "role", "override-update"),
                (4, "mntner", "suspend"),
                (5, "mntner", "reactivate"),
            ] {
                audit.insert(
                    ("TEST", sequence),
                    (sequence + 10, class, "EXAMPLE-MNT", action),
                )?;
            }
        }
        write.commit()?;
        let rows = store.graphql_journal(std::slice::from_ref(&parent), &Budget::default(), 1)?;
        assert_eq!(
            rows[0]
                .iter()
                .map(|entry| (entry.serial, entry.operation, entry.origin))
                .collect::<Vec<_>>(),
            [
                (19, "add_or_update", "auth_change"),
                (21, "delete", "suspension"),
                (22, "add_or_update", "suspension"),
            ]
        );
        Ok(())
    }

    #[test]
    fn journal_fails_closed_on_missing_misaligned_or_malformed_metadata() -> Result<()> {
        let (_dir, store, parent) = fixture()?;
        let read = || store.graphql_journal(std::slice::from_ref(&parent), &Budget::default(), 1);
        for bad in [
            None,
            Some((10, "role", "EXAMPLE-MNT", "create")),
            Some((10, "mntner", "EXAMPLE-MNT", "delete")),
            Some((10, "mntner", "EXAMPLE-MNT", "suspend")),
            Some((10, "mntner", "EXAMPLE-MNT", "override-delete")),
            Some((10, "mntner", "EXAMPLE-MNT", "override")),
            Some((10, "mntner", "OTHER", "create")),
            Some((u64::MAX, "mntner", "EXAMPLE-MNT", "create")),
        ] {
            let write = store.db.begin_write()?;
            {
                let mut audit = write.open_table(AUTH_AUDIT)?;
                audit.remove(("TEST", 2))?;
                if let Some(bad) = bad {
                    audit.insert(("TEST", 2), bad)?;
                }
            }
            write.commit()?;
            assert!(read().is_err());
        }
        for text in [
            "mntner: EXAMPLE-MNT\npassword: secret\nsource: TEST\n",
            "mntner: EXAMPLE-MNT\nsource: OTHER\n",
            "mntner: OTHER-MNT\nsource: TEST\n",
            "mntner: EXAMPLE-MNT\nremarks: -----BEGIN RSA PRIVATE KEY-----\nsource: TEST\n",
        ] {
            let write = store.db.begin_write()?;
            write
                .open_table(AUTH_AUDIT)?
                .insert(("TEST", 2), (10, "mntner", "EXAMPLE-MNT", "create"))?;
            write
                .open_table(JOURNAL)?
                .insert(("TEST", 19), (true, "mntner", "EXAMPLE-MNT", text))?;
            write.commit()?;
            assert!(read().is_err());
        }
        let write = store.db.begin_write()?;
        write
            .open_table(JOURNAL)?
            .insert(("TEST", 19), (true, "mntner", "EXAMPLE-MNT", CURRENT))?;
        write.open_table(JOURNAL)?.remove(("TEST", 20))?;
        write.commit()?;
        assert!(read().is_err());
        Ok(())
    }

    #[test]
    fn journal_limits_share_work_across_aliases_and_stop_cancelled_reads() -> Result<()> {
        let (_dir, store, parent) = fixture()?;
        let read =
            |budget: &Budget| store.graphql_journal(std::slice::from_ref(&parent), budget, 1);
        for kind in 0..4 {
            let budget = Budget::default();
            read(&budget)?;
            let (counter, limit) = match kind {
                0 => (&budget.scanned, NRTM3_RETAINED_OPERATIONS as usize),
                1 => (&budget.scanned_bytes, SCAN_BYTES),
                2 => (&budget.rows, RETURNED_ROWS),
                _ => (&budget.bytes, RETURNED_BYTES),
            };
            assert!(counter.load(Ordering::Relaxed) > 0);
            counter.store(limit, Ordering::Relaxed);
            assert!(
                read(&budget)
                    .err()
                    .unwrap()
                    .is::<QueryMaterializationLimit>()
            );
        }
        let control = QueryControl::new(Duration::from_secs(10));
        let cancel = control.cancel_on_drop();
        let result = control.run(|| {
            drop(cancel);
            read(&Budget::default())
        });
        assert!(result.err().unwrap().is::<QueryDeadlineExceeded>());
        Ok(())
    }
}
