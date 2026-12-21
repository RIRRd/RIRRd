//! Offline accounting and bounded, lossless repacking into a separate file.
use super::*;
use sha2::{Digest, Sha256};

pub(super) fn check_cancelled(cancel: Option<&std::sync::atomic::AtomicBool>) -> Result<()> {
    ensure!(
        !cancel.is_some_and(|flag| flag.load(std::sync::atomic::Ordering::Relaxed)),
        "database repack cancelled"
    );
    Ok(())
}

const BATCH_BYTES: usize = 1024 * 1024;
const BATCH_ROWS: usize = 4096;

#[derive(Debug, serde::Serialize)]
pub struct RepackReport {
    objects: u64,
    tables: usize,
    logical_sha256: String,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn seeded(path: &Path) -> Result<Store> {
        let store = Store::open(path)?;
        store.replace_source(
            "TEST",
            [Ok(
                crate::rpsl::parse("aut-num: AS64496\nsource: TEST\n").unwrap()
            )],
        )?;
        Ok(store)
    }

    #[test]
    fn repack_uses_one_snapshot_during_concurrent_source_replacement() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let source = Store::open(&dir.path().join("source.redb"))?;
        let replace = |generation| -> Result<()> {
            source.replace_source(
                "TEST",
                (0..300).map(|index| {
                    crate::rpsl::parse(&format!(
                        "aut-num: AS{}\nas-name: GENERATION{generation}\nsource: TEST\n",
                        64496 + index
                    ))
                    .map_err(anyhow::Error::msg)
                }),
            )?;
            Ok(())
        };
        replace(0)?;
        let mut valid_snapshots = vec![logical_hash(&source.db.begin_read()?)?];
        let path = dir.path().join("packed.redb");
        std::thread::scope(|scope| -> Result<()> {
            let packed = scope.spawn(|| source.repack(&path, 1024 * 1024));
            for generation in 1..=10 {
                replace(generation)?;
                valid_snapshots.push(logical_hash(&source.db.begin_read()?)?);
            }
            packed.join().unwrap()?;
            Ok(())
        })?;
        let packed = Store::open_existing(&path)?;
        assert_eq!(packed.verify()?, 300);
        assert!(valid_snapshots.contains(&logical_hash(&packed.db.begin_read()?)?));
        assert_eq!(source.verify()?, 300);
        let cancel = std::sync::atomic::AtomicBool::new(true);
        let cancelled = dir.path().join("cancelled.redb");
        assert!(
            source
                .repack_with_cancel(&cancelled, 1024 * 1024, Some(&cancel))
                .is_err()
        );
        assert!(!cancelled.exists());
        assert!(source.verify_with_cancel(Some(&cancel)).is_err());
        Ok(())
    }

    #[test]
    fn accounting_and_repack_keep_original_rows_and_refuse_overwrite() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let source = seeded(&dir.path().join("source.redb"))?;
        let usage = source.storage_usage()?;
        assert!(usage.stored_bytes > 0);
        assert_eq!(
            usage
                .tables
                .iter()
                .find(|row| row.name == OBJECTS.name())
                .unwrap()
                .entries,
            1
        );
        let expected = logical_hash(&source.db.begin_read()?)?;
        let path = dir.path().join("packed.redb");
        let result = source.repack(&path, 1024 * 1024)?;
        assert_eq!(result.objects, 1);
        assert_eq!(result.logical_sha256, expected.1);
        let packed = Store::open_existing(&path)?;
        assert_eq!(logical_hash(&packed.db.begin_read()?)?, expected);
        assert_eq!(logical_hash(&source.db.begin_read()?)?, expected);
        assert!(source.repack(&path, 1024 * 1024).is_err());
        assert_eq!(packed.verify()?, 1);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(std::fs::metadata(path)?.permissions().mode() & 0o777, 0o600);
        }
        Ok(())
    }

    #[test]
    fn conversion_preserves_text_times_and_metadata_across_repack() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let source = seeded(&dir.path().join("source.redb"))?;
        let route = crate::rpsl::parse_snapshot(
            "route: 192.0.2.0/24\norigin: AS64496\ndescr: Café   du port\nmnt-by: A-MNT\nsource: ALT\n"
        ).unwrap();
        source.replace_prepared_source("ALT", [SnapshotRecord::prepare(route.clone())])?;
        let auth = crate::rpsl::parse("aut-num: AS64497\nsource: LOCAL\n").unwrap();
        source.replace_authoritative_source("LOCAL", [Ok(auth)], Some(100))?;
        let path = dir.path().join("leaves.redb");
        assert_eq!(source.to_compact(&path)?, (3, 3));
        assert!(source.to_compact(&path).is_err());
        let converted = Store::open_existing(&path)?;
        assert!(converted.is_compact());
        assert_eq!(converted.verify()?, 3);
        for name in ["ALT", "LOCAL", "TEST"] {
            let mut expected = Vec::new();
            let mut actual = Vec::new();
            source.export_source(name, &mut expected)?;
            converted.export_source(name, &mut actual)?;
            assert_eq!(expected, actual);
        }
        let read = converted.db.begin_read()?;
        let original = source.db.begin_read()?;
        for table in [object_times::DEFAULTS, AUTH_NRTM3_SERIALS] {
            for entry in original.open_table(table)?.iter()? {
                let (key, value) = entry?;
                assert_eq!(
                    read.open_table(table)?.get(key.value())?.unwrap().value(),
                    value.value()
                );
            }
        }
        for entry in original.open_table(object_times::TABLE)?.iter()? {
            let (key, value) = entry?;
            assert_eq!(
                read.open_table(object_times::TABLE)?
                    .get(key.value())?
                    .unwrap()
                    .value(),
                value.value()
            );
        }
        leaf::builder::verify(&read, "ALT", [Ok(route.clone().into())], None)?;
        assert!(leaf::builder::verify(&read, "ALT", std::iter::empty(), None).is_err());
        let mut changed = route;
        changed.text.push_str("remarks: changed\n");
        assert!(leaf::builder::verify(&read, "ALT", [Ok(changed.into())], None).is_err());

        let repacked = dir.path().join("packed.redb");
        assert_eq!(converted.repack(&repacked, 1024 * 1024)?.objects, 3);
        let reopened = Store::open_existing(&repacked)?;
        assert!(reopened.is_compact());
        assert_eq!(
            logical_hash(&read)?,
            logical_hash(&reopened.db.begin_read()?)?
        );
        drop(reopened);
        let archive = dir.path().join("leaf.backup");
        let restored = dir.path().join("restored.redb");
        let length = crate::backup::create(&repacked, &archive, 1024 * 1024)?;
        assert_eq!(
            crate::backup::restore(&archive, &restored, 1024 * 1024)?,
            length
        );
        let restored = Store::open_existing(&restored)?;
        assert!(restored.is_compact());
        assert_eq!(
            logical_hash(&read)?,
            logical_hash(&restored.db.begin_read()?)?
        );
        Ok(())
    }

    #[test]
    fn leaf_verification_rejects_text_with_a_different_identity() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("leaves.redb");
        let source = seeded(&dir.path().join("source.redb"))?;
        source.to_compact(&path)?;
        let store = Store::open_existing(&path)?;
        assert_eq!(store.verify()?, 1);
        // Keep the external key and every index row untouched. Both changed
        // bodies are well-formed RPSL with exactly the same inverse fields.
        for body in [
            "aut-num: AS64497\nsource: TEST\n",
            "aut-num: AS64496\nsource: OTHER\n",
        ] {
            let write = store.db.begin_write()?;
            {
                let mut objects = WriteTable::open(&write, OBJECTS)?;
                assert!(
                    objects
                        .insert(("TEST", "aut-num", "AS64496"), body)?
                        .is_some()
                );
            }
            write.commit()?;
            assert!(store.verify().is_err(), "accepted mismatched RPSL: {body}");
        }
        Ok(())
    }

    #[test]
    fn conversion_rejects_inconsistent_counts_without_publishing() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let source = seeded(&dir.path().join("source.redb"))?;
        let write = source.db.begin_write()?;
        write
            .open_table(CLASS_COUNTS)?
            .insert(("TEST", "aut-num"), 2)?;
        write.commit()?;
        let output = dir.path().join("leaves.redb");
        assert!(source.to_compact(&output).is_err());
        assert!(!output.exists());
        assert_eq!(source.object_count()?, 1);
        Ok(())
    }

    #[test]
    fn repack_rejects_unknown_tables_savepoints_and_corrupt_indexes() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let source = seeded(&dir.path().join("source.redb"))?;
        let path = dir.path().join("packed.redb");
        let foreign: TableDefinition<&str, u64> = TableDefinition::new("future_extension");
        let write = source.db.begin_write()?;
        write.open_table(foreign)?.insert("preserve", 42)?;
        write.commit()?;
        assert!(
            source
                .repack(&path, 1024 * 1024)
                .unwrap_err()
                .to_string()
                .contains("unknown")
        );
        assert!(!path.exists());
        let write = source.db.begin_write()?;
        write.delete_table(foreign)?;
        write.commit()?;
        let write = source.db.begin_write()?;
        let savepoint = write.persistent_savepoint()?;
        write.commit()?;
        assert!(
            source
                .repack(&path, 1024 * 1024)
                .unwrap_err()
                .to_string()
                .contains("savepoints")
        );
        assert!(!path.exists());
        let write = source.db.begin_write()?;
        write.delete_persistent_savepoint(savepoint)?;
        write
            .open_multimap_table(EXACT)?
            .remove_all(("TEST", "AS64496"))?;
        write.commit()?;
        assert!(source.repack(&path, 1024 * 1024).is_err());
        assert!(!path.exists());
        assert_eq!(std::fs::read_dir(dir.path())?.count(), 1);
        Ok(())
    }
    #[test]
    fn repack_preserves_large_rows_and_multiple_classes_for_one_key() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let source = Store::open(&dir.path().join("source.redb"))?;
        let policy = format!(
            "filter-set: FLTR-BIG\nfilter: {}\nsource: TEST\n",
            "AS64496 OR ".repeat(100_000) + "AS64497"
        );
        let texts = [
            "person: Example Person\nnic-hdl: SAME-TEST\nsource: TEST\n",
            "role: Example Role\nnic-hdl: SAME-TEST\nsource: TEST\n",
            &policy,
        ];
        source.replace_source(
            "TEST",
            texts
                .into_iter()
                .map(|text| crate::rpsl::parse_snapshot(text).map_err(anyhow::Error::msg)),
        )?;
        let path = dir.path().join("packed.redb");
        source.repack(&path, 1024 * 1024)?;
        let packed = Store::open_existing(&path)?;
        let sources = [String::from("TEST")];
        assert_eq!(packed.exact("SAME-TEST", &sources, 3)?.len(), 2);
        assert_eq!(
            packed
                .first("filter-set", "FLTR-BIG", &sources)?
                .unwrap()
                .text,
            policy
        );
        assert_eq!(packed.verify()?, 3);
        Ok(())
    }
}

// Give supported B-tree inserts a dispersed order within a bounded batch.
// Ascending inserts otherwise repeatedly split the growing edge into half-full
// leaves. This is solely a packing order, never a security/randomness primitive.
fn packing_order(rows: &mut [(Vec<u8>, Vec<u8>)]) {
    let mut state = 0x5249_5252_4450_4143_u64;
    for index in (1..rows.len()).rev() {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        rows.swap(index, (state % (index as u64 + 1)) as usize);
    }
}

fn hash_bytes(hash: &mut Sha256, value: &[u8]) {
    hash.update((value.len() as u64).to_le_bytes());
    hash.update(value);
}

fn flush<K: redb::Key + 'static, V: redb::Value + 'static>(
    rows: &mut Vec<(Vec<u8>, Vec<u8>)>,
    table: &mut Table<'_, K, V>,
) -> Result<()> {
    packing_order(rows);
    for (key, value) in rows.drain(..) {
        table.insert(K::from_bytes(&key), V::from_bytes(&value))?;
    }
    Ok(())
}

fn copy_table<K: redb::Key + 'static, V: redb::Value + 'static>(
    source: &ReadTransaction,
    destination: &WriteTransaction,
    definition: TableDefinition<'_, K, V>,
    hash: &mut Sha256,
    cancel: Option<&std::sync::atomic::AtomicBool>,
) -> Result<usize> {
    let original = match source.open_table(definition) {
        Ok(table) => table,
        Err(redb::TableError::TableDoesNotExist(_)) => return Ok(0),
        Err(error) => return Err(error.into()),
    };
    eprintln!("Repacking table {}", definition.name());
    hash.update([1]);
    hash_bytes(hash, definition.name().as_bytes());
    hash.update(original.len()?.to_le_bytes());
    let mut table = destination.open_table(definition)?;
    let mut rows = Vec::new();
    let mut bytes = 0;
    for entry in original.iter()? {
        check_cancelled(cancel)?;
        let (key, value) = entry?;
        let key = K::as_bytes(&key.value()).as_ref().to_vec();
        let value = V::as_bytes(&value.value()).as_ref().to_vec();
        hash_bytes(hash, &key);
        hash_bytes(hash, &value);
        bytes += key.len() + value.len();
        rows.push((key, value));
        if bytes >= BATCH_BYTES || rows.len() >= BATCH_ROWS {
            flush(&mut rows, &mut table)?;
            bytes = 0;
        }
    }
    flush(&mut rows, &mut table)?;
    Ok(1)
}

fn copy_multimap<K: redb::Key + 'static, V: redb::Key + 'static>(
    source: &ReadTransaction,
    destination: &WriteTransaction,
    definition: MultimapTableDefinition<'_, K, V>,
    hash: &mut Sha256,
    cancel: Option<&std::sync::atomic::AtomicBool>,
) -> Result<usize> {
    let original = source.open_multimap_table(definition)?;
    eprintln!("Repacking multimap {}", definition.name());
    hash.update([2]);
    hash_bytes(hash, definition.name().as_bytes());
    hash.update(original.len()?.to_le_bytes());
    let mut table = destination.open_multimap_table(definition)?;
    let mut rows = Vec::new();
    let mut bytes = 0;
    // Bound batches even inside a single high-cardinality multimap group.
    for entry in original.iter()? {
        check_cancelled(cancel)?;
        let (key, values) = entry?;
        for value in values {
            check_cancelled(cancel)?;
            let value = value?;
            let key = K::as_bytes(&key.value()).as_ref().to_vec();
            let value = V::as_bytes(&value.value()).as_ref().to_vec();
            hash_bytes(hash, &key);
            hash_bytes(hash, &value);
            bytes += key.len() + value.len();
            rows.push((key, value));
            if bytes >= BATCH_BYTES || rows.len() >= BATCH_ROWS {
                flush_multimap(&mut rows, &mut table)?;
                bytes = 0;
            }
        }
    }
    flush_multimap(&mut rows, &mut table)?;
    Ok(1)
}

fn flush_multimap<K: redb::Key + 'static, V: redb::Key + 'static>(
    rows: &mut Vec<(Vec<u8>, Vec<u8>)>,
    table: &mut MultimapTable<'_, K, V>,
) -> Result<()> {
    packing_order(rows);
    for (key, value) in rows.drain(..) {
        table.insert(K::from_bytes(&key), V::from_bytes(&value))?;
    }
    Ok(())
}

fn hash_table<K: redb::Key + 'static, V: redb::Value + 'static>(
    read: &ReadTransaction,
    definition: TableDefinition<'_, K, V>,
    hash: &mut Sha256,
    cancel: Option<&std::sync::atomic::AtomicBool>,
) -> Result<usize> {
    let table = match read.open_table(definition) {
        Ok(table) => table,
        Err(redb::TableError::TableDoesNotExist(_)) => return Ok(0),
        Err(error) => return Err(error.into()),
    };
    hash.update([1]);
    hash_bytes(hash, definition.name().as_bytes());
    hash.update(table.len()?.to_le_bytes());
    for entry in table.iter()? {
        check_cancelled(cancel)?;
        let (key, value) = entry?;
        hash_bytes(hash, K::as_bytes(&key.value()).as_ref());
        hash_bytes(hash, V::as_bytes(&value.value()).as_ref());
    }
    Ok(1)
}

fn hash_multimap<K: redb::Key + 'static, V: redb::Key + 'static>(
    read: &ReadTransaction,
    definition: MultimapTableDefinition<'_, K, V>,
    hash: &mut Sha256,
    cancel: Option<&std::sync::atomic::AtomicBool>,
) -> Result<usize> {
    let table = read.open_multimap_table(definition)?;
    hash.update([2]);
    hash_bytes(hash, definition.name().as_bytes());
    hash.update(table.len()?.to_le_bytes());
    for entry in table.iter()? {
        check_cancelled(cancel)?;
        let (key, values) = entry?;
        for value in values {
            check_cancelled(cancel)?;
            hash_bytes(hash, K::as_bytes(&key.value()).as_ref());
            hash_bytes(hash, V::as_bytes(&value?.value()).as_ref());
        }
    }
    Ok(1)
}

// Preserve the native v1 hash order and use the same table inventory
// for schema checks, hashing, repacking and conversion.
macro_rules! metadata {
    ($visit:ident) => {
        $visit!(
            SERIALS,
            MIRROR_FILTERS,
            AUTH_NRTM3_SERIALS,
            NRTM4_STATE,
            JOURNAL,
            AUTH_AUDIT,
            PROTECTED_NAMES,
            suspension::ARCHIVE,
            projection::MARKER,
            mail::RECEIPTS
        );
    };
}
macro_rules! normal_tables {
    ($visit:ident, $leaf:expr) => {
        if $leaf {
            $visit!(leaf::FORMAT);
            for definition in leaf::definitions() {
                $visit!(definition);
            }
            $visit!(object_times::TABLE, object_times::DEFAULTS);
        } else {
            $visit!(
                OBJECTS,
                object_times::TABLE,
                object_times::DEFAULTS,
                PREFIXES,
                INETNUM_COVER,
                AS_BLOCK_COVER,
                INVERSE
            );
        }
        $visit!(CLASS_COUNTS);
        metadata!($visit);
    };
}

#[cfg(test)]
fn logical_hash(read: &ReadTransaction) -> Result<(usize, String)> {
    logical_hash_with_cancel(read, None)
}

fn logical_hash_with_cancel(
    read: &ReadTransaction,
    cancel: Option<&std::sync::atomic::AtomicBool>,
) -> Result<(usize, String)> {
    // Hash canonical, length-delimited encodings, table kind/name and row count.
    let mut hash = Sha256::new();
    hash.update(b"RIRRd logical database v1");
    let mut tables = 0;
    macro_rules! table { ($($definition:expr),*) => {
        $(tables += hash_table(read, $definition, &mut hash, cancel)?;)*
    }; }
    let leaf = read
        .list_tables()?
        .any(|table| table.name() == leaf::FORMAT.name());
    normal_tables!(table, leaf);
    if !leaf {
        tables += hash_multimap(read, EXACT, &mut hash, cancel)?;
        tables += hash_multimap(read, ORIGINS, &mut hash, cancel)?;
    }
    let digest = hash
        .finalize()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    Ok((tables, digest))
}

#[derive(serde::Serialize)]
pub struct TableUsage {
    name: String,
    kind: &'static str,
    entries: u64,
    stored_bytes: u64,
    metadata_bytes: u64,
    fragmented_bytes: u64,
    leaf_pages: u64,
    branch_pages: u64,
}

#[derive(serde::Serialize)]
pub struct StorageUsage {
    compact: bool,
    page_size: usize,
    allocated_pages: u64,
    stored_bytes: u64,
    metadata_bytes: u64,
    fragmented_bytes: u64,
    tables: Vec<TableUsage>,
}

fn table_usage(
    name: String,
    kind: &'static str,
    entries: u64,
    stats: redb::TableStats,
) -> TableUsage {
    TableUsage {
        name,
        kind,
        entries,
        stored_bytes: stats.stored_bytes(),
        metadata_bytes: stats.metadata_bytes(),
        fragmented_bytes: stats.fragmented_bytes(),
        leaf_pages: stats.leaf_pages(),
        branch_pages: stats.branch_pages(),
    }
}

impl Store {
    fn check_repack_schema(&self, read: &ReadTransaction) -> Result<()> {
        ensure!(
            self.compact.is_none(),
            "immutable images cannot be repacked"
        );
        let mut normal = HashSet::<String>::new();
        macro_rules! register { ($($definition:expr),*) => {
            $(normal.insert($definition.name().to_owned());)*
        }; }
        normal_tables!(register, self.leaf);
        ensure!(
            read.list_tables()?
                .all(|table| normal.contains(table.name())),
            "repack refuses unknown application tables"
        );
        ensure!(
            read.list_multimap_tables()?
                .all(|table| !self.leaf && [EXACT.name(), ORIGINS.name()].contains(&table.name())),
            "repack refuses unknown multimap tables"
        );
        let check = self.db.begin_write()?;
        ensure!(
            check.list_persistent_savepoints()?.next().is_none(),
            "repack refuses persistent savepoints"
        );
        check.abort()?;
        Ok(())
    }

    /// Convert a pinned native snapshot into a separately published writable
    /// leaf database. Rebuild indexes using the original unmodified text.
    pub fn to_compact(&self, output: &Path) -> Result<(u64, u64)> {
        ensure!(!self.leaf, "database is already in compressed leaf format");
        crate::backup::require_absent(output)?;
        let read = self.db.begin_read()?;
        self.check_repack_schema(&read)?;
        let original = read.open_table(OBJECTS)?;
        // The Windows backup staging handle denies reopening by path. A
        // normal private tempfile permits Store::open_compact on this file.
        #[cfg(windows)]
        let stage = tempfile::NamedTempFile::new_in(
            output
                .parent()
                .filter(|p| !p.as_os_str().is_empty())
                .unwrap_or(Path::new(".")),
        )?;
        #[cfg(not(windows))]
        let stage = crate::backup::stage_for(output)?;
        let target = Store::open_compact(stage.path())?;
        let mut objects = 0u64;
        let mut sources = 0u64;
        let mut rows = original
            .iter()?
            .map(|row| -> Result<SnapshotRecord> {
                let (key, text) = row?;
                let (source, class, key) = key.value();
                Ok(Object {
                    source: source.to_owned(),
                    class: class.to_owned(),
                    key: key.to_owned(),
                    text: text.value().to_owned(),
                }
                .into())
            })
            .peekable();
        while let Some(first) = rows.next() {
            let first = first?;
            let source = first.object.source.clone();
            let rest = std::iter::from_fn(|| {
                rows.next_if(|entry| match entry {
                    Ok(record) => record.object.source == source,
                    Err(_) => true,
                })
            });
            let batch = std::iter::once(Ok(first)).chain(rest);
            // Keep transactions bounded by source. The final metadata commit
            // syncs this private staging database before publication.
            let mut write = target.db.begin_write()?;
            write.set_durability(Durability::None);
            let (count, skipped) = leaf::builder::build(&write, &source, batch)
                .with_context(|| format!("converting source {source}"))?;
            write.commit()?;
            warn_skipped_lookup_values(&source, skipped);
            objects = objects
                .checked_add(count)
                .context("object count overflow")?;
            sources += 1;
        }
        ensure!(
            objects == original.len()?,
            "converted object count mismatch"
        );

        let mut write = target.db.begin_write()?;
        write.set_durability(Durability::Immediate);
        // CLASS_COUNTS was derived while sorting. It must agree with any
        // existing counts, including the exact set of (source, class) keys.
        match read.open_table(CLASS_COUNTS) {
            Ok(before) => {
                let after = write.open_table(CLASS_COUNTS)?;
                ensure!(
                    before.len()? == after.len()?,
                    "converted class count mismatch"
                );
                for row in before.iter()? {
                    let (key, count) = row?;
                    ensure!(
                        after.get(key.value())?.map(|n| n.value()) == Some(count.value()),
                        "converted class count mismatch"
                    );
                }
            }
            Err(redb::TableError::TableDoesNotExist(_)) => (),
            Err(error) => return Err(error.into()),
        }
        let mut hash = Sha256::new();
        macro_rules! copy { ($($definition:expr),*) => {
            $(copy_table(&read, &write, $definition, &mut hash, None)?;)*
        }; }
        copy!(object_times::TABLE, object_times::DEFAULTS);
        metadata!(copy);
        write.commit()?;
        ensure!(
            target.object_count()? == objects,
            "converted database count mismatch"
        );
        drop(target);
        crate::backup::publish(stage, output)?;
        Ok((objects, sources))
    }

    pub fn repack(&self, output: &Path, cache_bytes: usize) -> Result<RepackReport> {
        self.repack_with_cancel(output, cache_bytes, None)
    }

    pub fn repack_with_cancel(
        &self,
        output: &Path,
        cache_bytes: usize,
        cancel: Option<&std::sync::atomic::AtomicBool>,
    ) -> Result<RepackReport> {
        check_cancelled(cancel)?;
        crate::backup::require_absent(output)?;
        let read = self.db.begin_read()?;
        self.check_repack_schema(&read)?;
        let objects = if self.leaf {
            // One physical leaf can hold many logical objects.
            let mut count = 0u64;
            for entry in read.open_table(CLASS_COUNTS)?.iter()? {
                count = count
                    .checked_add(entry?.1.value())
                    .context("object count overflow")?;
            }
            count
        } else {
            read.open_table(OBJECTS)?.len()?
        };
        // Hash the stable source snapshot in canonical order while copying it,
        // before dispersing each batch. The independently read final artifact
        // must match this digest and pass the complete semantic verifier.
        let mut hash = Sha256::new();
        hash.update(b"RIRRd logical database v1");
        let mut tables = 0;
        let expected;
        let stage = crate::backup::stage_for(output)?;
        {
            let db = Database::builder()
                .set_cache_size(cache_bytes)
                .create_file(stage.as_file().try_clone()?)?;
            let write = db.begin_write()?;
            macro_rules! copy { ($($definition:expr),*) => { $(tables += copy_table(&read, &write, $definition, &mut hash, cancel)?;)* }; }
            normal_tables!(copy, self.leaf);
            if !self.leaf {
                tables += copy_multimap(&read, &write, EXACT, &mut hash, cancel)?;
                tables += copy_multimap(&read, &write, ORIGINS, &mut hash, cancel)?;
            }
            ensure!(
                tables == read.list_tables()?.count() + read.list_multimap_tables()?.count(),
                "repack cannot account for every source table"
            );
            expected = (
                tables,
                hash.finalize()
                    .iter()
                    .map(|byte| format!("{byte:02x}"))
                    .collect::<String>(),
            );
            write.commit()?;
            let mut db = db;
            eprintln!("Compacting repacked database");
            db.compact()?;
        }
        // Reopen the closed database through the private staging handle. Windows
        // deliberately denies a second path-based read handle before publication.
        {
            eprintln!("Verifying closed and reopened database");
            let rebuilt = crate::backup::lock_existing_file(stage.as_file(), cache_bytes)?;
            ensure!(
                rebuilt.verify_with_cancel(cancel)? == objects,
                "repacked database failed reopen verification"
            );
            eprintln!("Comparing final logical database hash");
            ensure!(
                logical_hash_with_cancel(&rebuilt.db.begin_read()?, cancel)? == expected,
                "repacked database changed after reopen"
            );
        }
        check_cancelled(cancel)?;
        crate::backup::publish(stage, output)?;
        Ok(RepackReport {
            objects,
            tables: expected.0,
            logical_sha256: expected.1,
        })
    }

    pub fn storage_usage(&self) -> Result<StorageUsage> {
        let read = self.read_transaction()?;
        let mut tables = Vec::new();
        for handle in read.list_tables()? {
            let name = handle.name().to_owned();
            let table = read.open_untyped_table(handle)?;
            tables.push(table_usage(name, "table", table.len()?, table.stats()?));
        }
        for handle in read.list_multimap_tables()? {
            let name = handle.name().to_owned();
            let table = read.open_untyped_multimap_table(handle)?;
            tables.push(table_usage(name, "multimap", table.len()?, table.stats()?));
        }
        tables.sort_by(|a, b| a.name.cmp(&b.name));
        let write = self.db.begin_write()?;
        let stats = write.stats()?;
        write.abort()?;
        Ok(StorageUsage {
            compact: self.is_compact(),
            page_size: stats.page_size(),
            allocated_pages: stats.allocated_pages(),
            stored_bytes: stats.stored_bytes(),
            metadata_bytes: stats.metadata_bytes(),
            fragmented_bytes: stats.fragmented_bytes(),
            tables,
        })
    }
}
