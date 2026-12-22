//! Sort prepared mirror records into bounded runs for the leaf writer.
//! Only large tables spill. Temporary files are private and removed on drop,
//! including on a parse error, a failed merge, or an aborted transaction.
use super::*;
use crate::storage::compact::Run;
use redb::Key;
use std::{
    cmp::Ordering,
    collections::{BTreeMap, BinaryHeap, HashMap},
    fs::File,
    io::{BufReader, BufWriter, Read, Seek, Write},
    marker::PhantomData,
    path::PathBuf,
    thread,
};

// Per-table limits below sum to 448 MiB of logical bytes, including the slot
// directory. Capacity grows in smaller steps than Vec's default doubling.
// Bound merge file handles independently of the total input size.
const MIB: usize = 1 << 20;
const FAN_IN: usize = 24;
const IO_SIZE: usize = 128 << 10;

type Emit<'a> = dyn FnMut(&[u8], &[u8]) -> Result<()> + 'a;

struct Spill {
    file: File,
    rows: u64,
    max_size: usize,
}

impl Spill {
    // Row counts and size bounds live outside the unlinked file. A short
    // read is always an error, never an indication of a complete snapshot.
    fn write(scratch: &Path, produce: impl FnOnce(&mut Emit<'_>) -> Result<()>) -> Result<Self> {
        let mut file = tempfile::tempfile_in(scratch)
            .with_context(|| format!("creating snapshot sort file in {}", scratch.display()))?;
        let mut writer = BufWriter::with_capacity(IO_SIZE, &mut file);
        let mut rows = 0u64;
        let mut max_size = 0;
        produce(&mut |key, value| {
            writer.write_all(&u32::try_from(key.len())?.to_le_bytes())?;
            writer.write_all(&u32::try_from(value.len())?.to_le_bytes())?;
            writer.write_all(key)?;
            writer.write_all(value)?;
            rows += 1;
            max_size = max_size.max(key.len() + value.len());
            Ok(())
        })?;
        writer.flush()?;
        drop(writer);
        file.rewind()?;
        Ok(Self {
            file,
            rows,
            max_size,
        })
    }
}

struct Cursor<K> {
    reader: BufReader<File>,
    remaining: u64,
    max_size: usize,
    bytes: Vec<u8>,
    split: usize,
    multi: bool,
    marker: PhantomData<K>,
}

impl<K> Cursor<K> {
    fn advance(&mut self) -> Result<bool> {
        if self.remaining == 0 {
            return Ok(false);
        }
        let mut header = [0u8; 8];
        self.reader.read_exact(&mut header)?;
        self.split = u32::from_le_bytes(header[..4].try_into()?) as usize;
        let value = u32::from_le_bytes(header[4..].try_into()?) as usize;
        let size = self
            .split
            .checked_add(value)
            .context("snapshot sort length overflow")?;
        ensure!(size <= self.max_size, "invalid snapshot sort record");
        self.bytes.resize(size, 0);
        self.reader.read_exact(&mut self.bytes)?;
        self.remaining -= 1;
        Ok(true)
    }

    fn row(&self) -> (&[u8], &[u8]) {
        self.bytes.split_at(self.split)
    }
}

// BinaryHeap is a max heap. Reverse the redb comparison to pop the smallest
// key first. Multimaps sort equal keys by their UTF-8 value bytes.
impl<K: Key> Ord for Cursor<K> {
    fn cmp(&self, other: &Self) -> Ordering {
        let (a, av) = self.row();
        let (b, bv) = other.row();
        let order = K::compare(b, a);
        if order.is_eq() && self.multi {
            bv.cmp(av)
        } else {
            order
        }
    }
}
impl<K: Key> PartialOrd for Cursor<K> {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}
impl<K: Key> PartialEq for Cursor<K> {
    fn eq(&self, other: &Self) -> bool {
        self.cmp(other).is_eq()
    }
}
impl<K: Key> Eq for Cursor<K> {}

fn merge<K: Key>(
    parts: Vec<Spill>,
    kind: u8,
    cancel: Option<&AtomicBool>,
    mut emit: impl FnMut(&[u8], &[u8]) -> Result<()>,
) -> Result<()> {
    let mut heap = BinaryHeap::with_capacity(parts.len());
    for part in parts {
        maintenance::check_cancelled(cancel)?;
        let mut cursor = Box::new(Cursor::<K> {
            reader: BufReader::with_capacity(IO_SIZE, part.file),
            remaining: part.rows,
            max_size: part.max_size,
            bytes: Vec::new(),
            split: 0,
            multi: matches!(kind, EXACT_IDX | ORIGIN),
            marker: PhantomData,
        });
        if cursor.advance()? {
            heap.push(cursor);
        }
    }
    while let Some(mut cursor) = heap.pop() {
        maintenance::check_cancelled(cancel)?;
        // Each part is already strictly increasing. If another copy exists,
        // the next heap head is necessarily that copy.
        if heap
            .peek()
            .is_some_and(|next| next.as_ref() == cursor.as_ref())
        {
            ensure!(
                kind == INVERSE_IDX,
                "duplicate entry across snapshot sort runs"
            );
        } else {
            let (key, value) = cursor.row();
            emit(key, value)?;
        }
        if cursor.advance()? {
            heap.push(cursor);
        }
    }
    Ok(())
}

// An inverse index is ordered by (source, field, value, class, key). One
// source is built at a time. Keep its small set of canonical field names in
// order, so each row needs only the final three components during sorting.
// All fields share one spill budget, one sorted spill and one merge heap.
enum Buffer<'a> {
    Flat(Run),
    Inverse {
        source: &'a str,
        fields: BTreeMap<&'static str, Run>,
    },
}

struct Rows<'a, K> {
    cancel: Option<&'a AtomicBool>,
    kind: u8,
    limit: usize,
    used: usize,
    buffer: Buffer<'a>,
    parts: Vec<Spill>,
    /// Directory of the sort files.
    scratch: PathBuf,
    marker: PhantomData<K>,
}

impl<'a> Rows<'a, InverseKey> {
    fn grouped(source: &'a str, limit: usize, cancel: Option<&'a AtomicBool>) -> Self {
        Self {
            buffer: Buffer::Inverse {
                source,
                fields: BTreeMap::new(),
            },
            ..Self::new(INVERSE_IDX, limit, cancel)
        }
    }

    fn push_field(
        &mut self,
        field: &'static str,
        value: &str,
        class: &str,
        key: &str,
    ) -> Result<()> {
        let suffix = IdentityKey::as_bytes(&(value, class, key));
        self.append(Some(field), suffix.as_ref(), &[])
    }
}

impl<'a, K: Key + 'static> Rows<'a, K> {
    fn new(kind: u8, limit: usize, cancel: Option<&'a AtomicBool>) -> Self {
        Self {
            cancel,
            kind,
            limit,
            used: 0,
            buffer: Buffer::Flat(Run::default()),
            parts: Vec::new(),
            scratch: std::env::temp_dir(),
            marker: PhantomData,
        }
    }

    fn spill_to(mut self, scratch: Option<&Path>) -> Self {
        if let Some(scratch) = scratch {
            self.scratch = scratch.into();
        }
        self
    }

    fn push(&mut self, key: K::SelfType<'_>, value: &[u8]) -> Result<()> {
        let encoded = K::as_bytes(&key);
        self.append(None, encoded.as_ref(), value)
    }

    fn append(&mut self, field: Option<&'static str>, key: &[u8], value: &[u8]) -> Result<()> {
        let size = key.len() + value.len() + 3 * size_of::<u32>();
        if self.used != 0 && self.used + size > self.limit {
            self.sort()?;
            self.spill()?;
        }
        let run = match (&mut self.buffer, field) {
            (Buffer::Flat(run), None) => run,
            (Buffer::Inverse { fields, .. }, Some(field)) => fields.entry(field).or_default(),
            _ => anyhow::bail!("inconsistent snapshot sort key"),
        };
        run.push_for_sort(key, value)?;
        self.used += size;
        Ok(())
    }

    fn sort(&mut self) -> Result<()> {
        maintenance::check_cancelled(self.cancel)?;
        match &mut self.buffer {
            Buffer::Flat(run) => run.sort::<K>(
                matches!(self.kind, EXACT_IDX | ORIGIN),
                self.kind == INVERSE_IDX,
            )?,
            Buffer::Inverse { fields, .. } => {
                for run in fields.values_mut() {
                    maintenance::check_cancelled(self.cancel)?;
                    run.sort::<IdentityKey>(false, true)?;
                }
            }
        }
        maintenance::check_cancelled(self.cancel)
    }

    fn visit_run(&self, mut emit: impl FnMut(&[u8], &[u8]) -> Result<()>) -> Result<()> {
        match &self.buffer {
            Buffer::Flat(run) => {
                for i in 0..run.len() {
                    maintenance::check_cancelled(self.cancel)?;
                    emit(run.key(i), run.value(i))?;
                }
            }
            Buffer::Inverse { source, fields } => {
                for (&field, run) in fields {
                    for i in 0..run.len() {
                        maintenance::check_cancelled(self.cancel)?;
                        let (value, class, key) = IdentityKey::from_bytes(run.key(i));
                        let full = InverseKey::as_bytes(&(*source, field, value, class, key));
                        emit(full.as_ref(), &[])?;
                    }
                }
            }
        }
        Ok(())
    }

    fn spill(&mut self) -> Result<()> {
        let part = Spill::write(&self.scratch, |emit| self.visit_run(emit))?;
        match &mut self.buffer {
            Buffer::Flat(run) => *run = Run::default(),
            Buffer::Inverse { fields, .. } => fields.clear(),
        }
        self.used = 0;
        self.parts.push(part);
        if self.parts.len() == FAN_IN {
            // Merge the smallest parts so a long input does not cause the
            // entire sorted prefix to be copied at each subsequent spill.
            self.parts
                .sort_unstable_by_key(|part| std::cmp::Reverse(part.rows));
            let smallest = self.parts.split_off(FAN_IN / 2);
            let merged = Spill::write(&self.scratch, |emit| {
                merge::<K>(smallest, self.kind, self.cancel, emit)
            })?;
            self.parts.push(merged);
        }
        Ok(())
    }

    // Called once after the final run has been sorted alongside its peers.
    fn visit(mut self, emit: impl FnMut(&[u8], &[u8]) -> Result<()>) -> Result<()> {
        if self.parts.is_empty() {
            self.visit_run(emit)
        } else {
            self.spill()?;
            merge::<K>(self.parts, self.kind, self.cancel, emit)
        }
    }

    fn apply(self, target: Target<'_>, source: &str) -> Result<()> {
        let kind = self.kind;
        match target {
            Target::Build(write) => {
                let mut sink = LeafSink::new(write, kind)?;
                self.visit(|key, value| sink.push(key, value))?;
                sink.finish()
            }
            Target::Verify(read) => {
                let mut stored = super::source_rows::<K>(read, source, kind)?;
                self.visit(|key, value| {
                    let (k, v) = stored.next().transpose()?.with_context(|| {
                        format!("missing compact index {kind} row for {source}")
                    })?;
                    ensure!(
                        K::as_bytes(&k.value()).as_ref() == key && v.value() == value,
                        "compact index {kind} mismatch for {source}"
                    );
                    Ok(())
                })?;
                ensure!(
                    stored.next().transpose()?.is_none(),
                    "extra compact index {kind} row for {source}"
                );
                Ok(())
            }
        }
    }
}

#[derive(Clone, Copy)]
enum Target<'a> {
    Build(&'a WriteTransaction),
    Verify(&'a ReadTransaction),
}

pub(in crate::storage) fn build(
    write: &WriteTransaction,
    source: &str,
    records: impl IntoIterator<Item = Result<SnapshotRecord>>,
) -> Result<(u64, usize)> {
    build_in(write, source, records, None)
}

/// As `build`, with the sort files in this directory instead of TMPDIR.
pub(in crate::storage) fn build_in(
    write: &WriteTransaction,
    source: &str,
    records: impl IntoIterator<Item = Result<SnapshotRecord>>,
    scratch: Option<&Path>,
) -> Result<(u64, usize)> {
    prepare(Target::Build(write), source, records, None, scratch)
}

/// Re-derive every table from parsed records and compare ordered streams.
/// Counts, timestamps and the source list are validated by the caller.
pub(in crate::storage) fn verify(
    read: &ReadTransaction,
    source: &str,
    records: impl IntoIterator<Item = Result<SnapshotRecord>>,
    cancel: Option<&AtomicBool>,
) -> Result<()> {
    prepare(Target::Verify(read), source, records, cancel, None)?;
    Ok(())
}

fn prepare(
    target: Target<'_>,
    source: &str,
    records: impl IntoIterator<Item = Result<SnapshotRecord>>,
    cancel: Option<&AtomicBool>,
    scratch: Option<&Path>,
) -> Result<(u64, usize)> {
    maintenance::check_cancelled(cancel)?;
    let mut objects = Rows::<IdentityKey>::new(TEXT, 128 * MIB, cancel).spill_to(scratch);
    let mut exact = Rows::<ExactKey>::new(EXACT_IDX, 64 * MIB, cancel).spill_to(scratch);
    let mut inverse = Rows::grouped(source, 96 * MIB, cancel).spill_to(scratch);
    let mut prefixes = Rows::<PrefixIndexKey>::new(PREFIX, 48 * MIB, cancel).spill_to(scratch);
    let mut origins = Rows::<IdentityKey>::new(ORIGIN, 48 * MIB, cancel).spill_to(scratch);
    let mut inetnum = Rows::<CoverIndexKey>::new(INET, 48 * MIB, cancel).spill_to(scratch);
    let mut blocks = Rows::<CoverIndexKey>::new(BLOCK, 16 * MIB, cancel).spill_to(scratch);
    let mut counts = HashMap::<String, u64>::new();
    let mut total = 0u64;
    let mut skipped = 0usize;

    for record in records {
        let SnapshotRecord { object, attributes } = record?;
        let (source, class, key) = validate_identity(source, &object)?;
        ensure!(
            (1..=crate::rpsl::MAX_SNAPSHOT_OBJECT_BYTES).contains(&object.text.len()),
            "invalid snapshot object size"
        );
        objects.push((source, class, key), object.text.as_bytes())?;
        exact.push((source, key), class.as_bytes())?;
        if let Some((prefix, origin)) = route_index_parts(class, key)? {
            origins.push((source, class, origin), prefix.as_bytes())?;
            prefixes.push(prefix_index_key(source, class, prefix, origin)?, &[])?;
        }
        if class == "inetnum" {
            for entry in inetnum_cover_keys(source, key)? {
                inetnum.push(entry, &[])?;
            }
        }
        if class == "as-block" {
            for entry in as_block_cover_keys(source, key)? {
                blocks.push(entry, &[])?;
            }
        }
        let attributes = match attributes {
            Some(prepared) => prepared,
            None => object.lookup_attributes().map_err(anyhow::Error::msg)?,
        };
        for (field, value) in attributes.inverse_entries() {
            inverse.push_field(field, value.as_ref(), class, key)?;
        }
        skipped = skipped
            .checked_add(attributes.skipped_invalid_values)
            .context("invalid lookup count overflow")?;
        total = total
            .checked_add(1)
            .context("snapshot object count overflow")?;
        *counts.entry(object.class).or_default() += 1;
    }

    thread::scope(|scope| -> Result<()> {
        // Each worker owns a separate table, including its merge buffers.
        // All handles must finish before the caller can commit the transaction.
        let text = thread::Builder::new().spawn_scoped(scope, move || {
            objects.sort()?;
            objects.apply(target, source)
        })?;
        let lookups = thread::Builder::new().spawn_scoped(scope, move || {
            inverse.sort()?;
            inverse.apply(target, source)
        })?;
        let multi = thread::Builder::new().spawn_scoped(scope, move || {
            exact.sort()?;
            exact.apply(target, source)?;
            origins.sort()?;
            origins.apply(target, source)
        })?;
        prefixes.sort()?;
        prefixes.apply(target, source)?;
        inetnum.sort()?;
        inetnum.apply(target, source)?;
        blocks.sort()?;
        blocks.apply(target, source)?;
        for handle in [text, lookups, multi] {
            handle
                .join()
                .map_err(|_| anyhow::anyhow!("snapshot sort worker failed"))??;
        }
        Ok(())
    })?;
    if let Target::Build(write) = target {
        let mut table = write.open_table(CLASS_COUNTS)?;
        for (class, n) in counts {
            table.insert((source, class.as_str()), n)?;
        }
    }
    maintenance::check_cancelled(cancel)?;
    Ok((total, skipped))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sort_files_use_the_chosen_directory() -> Result<()> {
        let dir = tempfile::tempdir()?;
        for (scratch, found) in [(dir.path().into(), true), (dir.path().join("none"), false)] {
            let mut rows = Rows::<IdentityKey>::new(TEXT, 1, None).spill_to(Some(&scratch));
            rows.push(("TEST", "aut-num", "AS1"), b"one")?;
            assert_eq!(rows.push(("TEST", "aut-num", "AS2"), b"two").is_ok(), found);
        }
        Ok(())
    }

    #[test]
    fn grouped_inverse_matches_full_tuple_order_in_memory_and_across_spills() -> Result<()> {
        let long = "ab".repeat(200);
        let mut expected = Vec::new();
        for field in ["tech-c", "mnt-by", "members", "future-field", "admin-c"] {
            for value in ["X", "X0", "X\0Y", "Å", long.as_str()] {
                for class in ["route6", "route"] {
                    for key in ["AS1", "AS10", "AS2"] {
                        expected.push(("TEST", field, value, class, key));
                    }
                }
            }
        }
        expected.sort_unstable();
        for limit in [MIB, 1, 900] {
            let mut rows = Rows::grouped("TEST", limit, None);
            for &(_, field, value, class, key) in expected.iter().rev().chain(&expected) {
                rows.push_field(field, value, class, key)?;
            }
            assert_eq!(rows.parts.is_empty(), limit == MIB);
            rows.sort()?;
            let mut want = expected.iter();
            rows.visit(|key, value| {
                let next = want.next().unwrap();
                assert_eq!(key, InverseKey::as_bytes(next).as_ref());
                assert!(value.is_empty());
                Ok(())
            })?;
            assert!(want.next().is_none());
        }
        Ok(())
    }

    #[test]
    fn compact_sort_reservations_follow_the_logical_size() -> Result<()> {
        let mut rows = Rows::grouped("TEST", MIB, None);
        let mut plain = Rows::<InverseKey>::new(INVERSE_IDX, MIB, None);
        for i in 0..10_001 {
            let key = format!("AS{i}");
            rows.push_field("mnt-by", "TEST-MNT", "aut-num", &key)?;
            plain.push(("TEST", "mnt-by", "TEST-MNT", "aut-num", &key), &[])?;
        }
        let Buffer::Inverse { fields, .. } = &rows.buffer else {
            unreachable!();
        };
        let reserved: usize = fields.values().map(Run::memory).sum();
        assert!(rows.parts.is_empty() && plain.parts.is_empty());
        assert!(reserved <= rows.used + rows.used / 4);
        assert!(reserved < plain.used);
        Ok(())
    }

    #[test]
    fn duplicate_multimap_pairs_fail_in_memory_and_across_spills() -> Result<()> {
        for limit in [MIB, 1] {
            let mut rows = Rows::<ExactKey>::new(EXACT_IDX, limit, None);
            for value in [b"role".as_slice(), b"person", b"role"] {
                rows.push(("TEST", "X"), value)?;
            }
            let result = rows.sort().and_then(|_| rows.visit(|_, _| Ok(())));
            assert!(result.unwrap_err().to_string().contains("duplicate"));
        }
        Ok(())
    }

    #[test]
    fn merge_matches_in_memory_sort_including_multimap_ties() -> Result<()> {
        let collect = |limit| -> Result<Vec<_>> {
            let mut rows = Rows::<ExactKey>::new(EXACT_IDX, limit, None);
            for i in (0..3 * FAN_IN).rev() {
                let key = format!("AS{}", i / 2);
                let class = if i % 2 == 0 { "person" } else { "role" };
                rows.push(("TEST", &key), class.as_bytes())?;
            }
            assert_eq!(rows.parts.is_empty(), limit == MIB);
            rows.sort()?;
            let mut result = Vec::new();
            rows.visit(|key, value| {
                result.push((key.to_vec(), value.to_vec()));
                Ok(())
            })?;
            Ok(result)
        };
        let spilled = collect(1)?;
        assert_eq!(spilled.len(), 3 * FAN_IN);
        assert_eq!(spilled, collect(MIB)?);
        Ok(())
    }

    #[test]
    fn cancellation_stops_comparison_in_memory_and_during_merge() -> Result<()> {
        for limit in [MIB, 1] {
            let cancel = AtomicBool::new(false);
            let mut rows = Rows::<IdentityKey>::new(TEXT, limit, Some(&cancel));
            for key in ["AS3", "AS2", "AS1"] {
                rows.push(("TEST", "aut-num", key), b"value")?;
            }
            rows.sort()?;
            let mut calls = 0;
            let result = rows.visit(|_, _| {
                calls += 1;
                cancel.store(true, std::sync::atomic::Ordering::Relaxed);
                Ok(())
            });
            assert!(result.unwrap_err().to_string().contains("cancelled"));
            assert_eq!(calls, 1);
        }
        Ok(())
    }

    #[test]
    fn truncated_sort_files_are_not_treated_as_early_eof() -> Result<()> {
        let mut rows = Rows::<IdentityKey>::new(TEXT, 1, None);
        rows.push(("TEST", "aut-num", "AS1"), b"first")?;
        rows.push(("TEST", "aut-num", "AS2"), b"second")?;
        rows.parts[0].file.set_len(0)?;
        rows.sort()?;
        assert!(rows.visit(|_, _| Ok(())).is_err());
        Ok(())
    }

    #[test]
    fn merge_rejects_repeated_identity_but_deduplicates_inverse() -> Result<()> {
        let mut objects = Rows::<IdentityKey>::new(TEXT, 1, None);
        for text in ["first", "second"] {
            objects.push(("TEST", "aut-num", "AS1"), text.as_bytes())?;
        }
        objects.sort()?;
        assert!(objects.visit(|_, _| Ok(())).is_err());

        let mut inverse = Rows::<InverseKey>::new(INVERSE_IDX, 1, None);
        for _ in 0..3 {
            inverse.push(("TEST", "mnt-by", "A-MNT", "aut-num", "AS1"), &[])?;
        }
        inverse.sort()?;
        let mut emitted = 0;
        inverse.visit(|_, _| {
            emitted += 1;
            Ok(())
        })?;
        assert_eq!(emitted, 1);
        Ok(())
    }
}
