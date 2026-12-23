mod reader;

use crate::rpsl::Object;
use anyhow::{Result, anyhow};
pub use reader::{snapshot, snapshots, wide_records};

/// Overlap decompression and parsing with the single durable writer. A
/// rendezvous channel keeps at most one batch on each side. Only explicit
/// EOF can commit the replacement, even if the producer exits unexpectedly.
pub fn replace(
    store: &crate::storage::Store,
    source: &str,
    records: impl Iterator<Item = Result<Object>> + Send,
) -> Result<u64> {
    // The compact writer sorts each table itself. Keep the input runs intact
    // for that sort, including mirrors that already export in index order.
    let interleave = !store.is_compact();
    std::thread::scope(|scope| {
        let (tx, rx) = std::sync::mpsc::sync_channel(0);
        std::thread::Builder::new().spawn_scoped(scope, move || {
            let mut batch = Vec::new();
            let mut deferred = Vec::new();
            let mut bytes = 0;
            for item in records {
                if let Ok(object) = &item {
                    bytes += object.text.len();
                }
                let item = item.and_then(crate::storage::SnapshotRecord::prepare);
                let stop = item.is_err();
                // Sorted snapshots repeatedly split the rightmost leaf, leaving
                // half-empty pages behind. Lay down just over half the keys
                // first and fill the gaps on a second pass in this same batch.
                // Every error ends its batch and still reaches the writer last.
                let index = batch.len() + deferred.len();
                if interleave && !stop && matches!(index % 9, 2 | 4 | 6 | 8) {
                    deferred.push(item);
                } else {
                    if stop {
                        batch.append(&mut deferred);
                    }
                    batch.push(item);
                }
                if stop || bytes >= 256 * 1024 || index + 1 == 2048 {
                    batch.append(&mut deferred);
                    if tx.send(Some(std::mem::take(&mut batch))).is_err() || stop {
                        return;
                    }
                    bytes = 0;
                }
            }
            batch.append(&mut deferred);
            if batch.is_empty() || tx.send(Some(batch)).is_ok() {
                let _ = tx.send(None);
            }
        })?;
        let batches = std::iter::from_fn(move || {
            rx.recv()
                .unwrap_or_else(|_| Some(vec![Err(anyhow!("snapshot reader stopped before EOF"))]))
        });
        store.replace_prepared_source(source, batches.flatten())
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rpsl::parse_snapshot_owned;

    #[test]
    fn pipelined_replacement_rolls_back_a_late_failure() -> Result<()> {
        let dir = tempfile::tempdir()?;
        check_replacement(crate::storage::Store::open(&dir.path().join("db"))?)?;
        check_replacement(crate::storage::Store::open_compact(
            &dir.path().join("compact"),
        )?)
    }

    fn check_replacement(store: crate::storage::Store) -> Result<()> {
        let records = || {
            (1..=4100).map(|n| {
                parse_snapshot_owned(format!("aut-num: AS{n}\nsource: TEST\n"))
                    .map_err(anyhow::Error::msg)
            })
        };
        assert_eq!(replace(&store, "TEST", records())?, 4100);
        assert!(
            replace(
                &store,
                "TEST",
                records().skip(1).chain([Err(anyhow!("late failure"))])
            )
            .is_err()
        );
        assert_eq!(store.exact("AS1", &["TEST".into()], 1)?.len(), 1);
        assert!(replace(&store, "TEST", records().take(1).chain(records())).is_err());
        assert_eq!(store.class_counts()?["TEST"]["aut-num"], 4100);
        for number in [2, 3, 8, 9, 2047, 2048, 2049, 4096, 4100] {
            assert_eq!(
                store
                    .exact(&format!("AS{number}"), &["TEST".into()], 1)?
                    .len(),
                1
            );
        }
        assert_eq!(store.verify()?, 4100);
        Ok(())
    }

    #[test]
    fn prepared_snapshot_indexes_mixed_classes_and_large_records() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let store = crate::storage::Store::open(&dir.path().join("db"))?;
        let sources = ["TEST".into()];
        let records = (1..=1100)
            .map(|n| {
                if n % 2 == 0 {
                    format!("route: 192.0.2.0/24\norigin: AS{n}\nmnt-by: TEST-MNT\nsource: TEST\n")
                } else {
                    format!("aut-num: AS{n}\nmnt-by: TEST-MNT\nsource: TEST\n")
                }
            })
            .chain([
                "as-set: AS-EXAMPLE\nmembers: AS1,\n AS3\nsource: TEST\n".into(),
                format!(
                    "aut-num: AS64496\ndescr: {}\nmnt-by: LARGE-MNT\nsource: TEST\n",
                    "x".repeat(17 * 1024)
                ),
            ])
            .map(|text| parse_snapshot_owned(text).map_err(anyhow::Error::msg));
        assert_eq!(replace(&store, "TEST", records)?, 1102);
        let counts = store.class_counts()?;
        assert_eq!(counts["TEST"]["aut-num"], 551);
        assert_eq!(counts["TEST"]["route"], 550);
        assert_eq!(counts["TEST"]["as-set"], 1);
        assert_eq!(
            store.inverse("mnt-by", "TEST-MNT", &sources, 1200)?.len(),
            1100
        );
        assert_eq!(
            store.inverse("mnt-by", "LARGE-MNT", &sources, 1)?[0].key,
            "AS64496"
        );
        assert_eq!(
            store.inverse("members", "AS3", &sources, 1)?[0].key,
            "AS-EXAMPLE"
        );
        assert_eq!(store.verify()?, 1102);
        Ok(())
    }
}
