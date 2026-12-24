//! Indexed, immutable snapshots. Stored keys use the same codecs and ordering
//! as the writable tables. Every index is materialized before the atomic rename.
//! A reader expands the sorted runs into bounded arenas, with no disk sidecars.
use super::*;
use crate::config::Config;
use anyhow::bail;
use redb::Key;
use std::collections::BTreeMap;
use std::fs::File;
use std::io::Read;
use std::path::Path;

#[path = "storage_compact_builder.rs"]
mod builder;
#[path = "storage_compact_tables.rs"]
pub(crate) mod tables;
use tables::{ReadMulti, ReadTable};

const MAGIC: &[u8; 8] = b"RIRRPK01";
const LIMIT: usize = 512 << 20;

#[derive(Clone, Copy, Debug)]
struct Slot {
    start: u32,
    split: u32,
    end: u32,
}

impl Slot {
    fn key(self, arena: &[u8]) -> &[u8] {
        &arena[self.start as usize..self.split as usize]
    }
    fn value(self, arena: &[u8]) -> &[u8] {
        &arena[self.split as usize..self.end as usize]
    }
}

#[derive(Default)]
pub(crate) struct Run {
    arena: Vec<u8>,
    slots: Vec<Slot>,
    touched: AtomicBool,
}

impl Run {
    pub(in crate::storage) fn with_page_capacity(n_slots: usize, data_bytes: usize) -> Self {
        Self {
            arena: Vec::with_capacity(data_bytes),
            slots: Vec::with_capacity(n_slots),
            touched: AtomicBool::new(false),
        }
    }
    /// Note a use that bypassed the shared page cache's own bookkeeping.
    pub(in crate::storage) fn touch(&self) {
        // Readers share this line. Write only when the flag changes.
        if !self.touched.load(AtomicOrdering::Relaxed) {
            self.touched.store(true, AtomicOrdering::Relaxed);
        }
    }
    pub(in crate::storage) fn take_touched(&self) -> bool {
        self.touched.swap(false, AtomicOrdering::Relaxed)
    }
    pub(in crate::storage) fn len(&self) -> usize {
        self.slots.len()
    }
    pub(in crate::storage) fn key(&self, i: usize) -> &[u8] {
        self.slots[i].key(&self.arena)
    }
    pub(in crate::storage) fn value(&self, i: usize) -> &[u8] {
        self.slots[i].value(&self.arena)
    }
    pub(in crate::storage) fn data_len(&self) -> usize {
        self.arena.len()
    }
    pub(in crate::storage) fn memory(&self) -> usize {
        self.arena.capacity() + self.slots.capacity() * size_of::<Slot>()
    }

    // Writable snapshot sorts hold several runs at the same time. Grow each
    // vector independently in size classes, as in the read-only builder.
    // Reserving just before the first append in a new class avoids doubling
    // a nearly full buffer for the last few rows of a large source.
    pub(in crate::storage) fn push_for_sort(&mut self, key: &[u8], value: &[u8]) -> Result<()> {
        let end = self.arena.len() + key.len() + value.len();
        let rows = self.slots.len() + 1;
        if end > self.arena.capacity() || rows > self.slots.capacity() {
            ensure!(
                end <= LIMIT && rows <= LIMIT / size_of::<Slot>(),
                "compact table too large"
            );
            if end > self.arena.capacity() {
                let bytes = end.next_multiple_of((end.next_power_of_two() / 8).max(256));
                self.arena.try_reserve_exact(bytes - self.arena.len())?;
            }
            if rows > self.slots.capacity() {
                let slots = rows.next_multiple_of((rows.next_power_of_two() / 8).max(16));
                self.slots.try_reserve_exact(slots - self.slots.len())?;
            }
        }
        self.push(key, value)
    }

    pub(in crate::storage) fn push(&mut self, key: &[u8], value: &[u8]) -> Result<()> {
        let start = self.arena.len();
        let split = start + key.len();
        let end = split + value.len();
        ensure!(
            end <= LIMIT && self.slots.len() < LIMIT / size_of::<Slot>(),
            "compact table too large"
        );
        self.arena.extend_from_slice(key);
        self.arena.extend_from_slice(value);
        self.slots.push(Slot {
            start: start as u32,
            split: split as u32,
            end: end as u32,
        });
        Ok(())
    }

    pub(in crate::storage) fn compare<K: Key>(&self, i: usize, multi: bool) -> Ordering {
        let order = K::compare(self.key(i - 1), self.key(i));
        if multi && order.is_eq() {
            self.value(i - 1).cmp(self.value(i))
        } else {
            order
        }
    }

    pub(in crate::storage) fn sort<K: Key + 'static>(
        &mut self,
        multi: bool,
        allow_duplicate: bool,
    ) -> Result<()> {
        let data = &self.arena;
        let cmp = |a: &Slot, b: &Slot| {
            let order = K::compare(a.key(data), b.key(data));
            if multi && order.is_eq() {
                a.value(data).cmp(b.value(data))
            } else {
                order
            }
        };
        self.slots.sort_unstable_by(cmp);
        if allow_duplicate {
            self.slots.dedup_by(|a, b| cmp(a, b).is_eq());
        } else {
            ensure!(
                !self.slots.windows(2).any(|w| cmp(&w[0], &w[1]).is_eq()),
                "duplicate entry in compact snapshot"
            );
        }
        Ok(())
    }
}

#[derive(Default)]
struct Image {
    objects: Run,
    exact: Run,
    inverse: Run,
    prefixes: Run,
    origins: Run,
    inetnum: Run,
    blocks: Run,
    counts: BTreeMap<String, u64>,
    source: String,
    updated: u64,
}

impl Image {
    fn runs(&self) -> [&Run; 7] {
        [
            &self.objects,
            &self.exact,
            &self.inverse,
            &self.prefixes,
            &self.origins,
            &self.inetnum,
            &self.blocks,
        ]
    }
    fn verify(&self) -> Result<u64> {
        // Re-derive keys from RPSL, including every inverse and covering entry.
        let records = (0..self.objects.len()).map(|i| {
            let text = std::str::from_utf8(self.objects.value(i))?.to_owned();
            crate::rpsl::parse_snapshot_owned(text).map_err(anyhow::Error::msg)
        });
        let rebuilt = builder::build(&self.source, records, LIMIT)?;
        for (actual, expected) in self.runs().into_iter().zip(rebuilt.runs()) {
            ensure!(
                actual.len() == expected.len()
                    && (0..actual.len()).all(|i| actual.key(i) == expected.key(i)
                        && actual.value(i) == expected.value(i)),
                "compact database index mismatch"
            );
        }
        ensure!(
            rebuilt.counts == self.counts,
            "compact database count mismatch"
        );
        Ok(self.objects.len() as u64)
    }
}

// Compress common tuple prefixes before the deflater. Lengths and offsets
// are always relative to a single run. Empty values are legal for set indexes.
pub(in crate::storage) fn put_size(dst: &mut Vec<u8>, mut n: usize) {
    while n >= 128 {
        dst.push(n as u8 | 128);
        n >>= 7;
    }
    dst.push(n as u8);
}
#[inline]
pub(in crate::storage) fn get_size(src: &mut &[u8]) -> Result<usize> {
    // Nearly all lengths fit one byte.
    if let [byte @ 0..128, rest @ ..] = *src {
        *src = rest;
        return Ok(usize::from(*byte));
    }
    let mut n = 0u64;
    for shift in (0..=28).step_by(7) {
        let b = take(src, 1)?[0];
        n |= u64::from(b & 127) << shift;
        if b < 128 {
            ensure!(
                n <= LIMIT as u64 && (shift == 0 || b != 0),
                "invalid compact length"
            );
            return Ok(n as usize);
        }
    }
    bail!("bad compact length")
}
#[inline]
pub(in crate::storage) fn take<'a>(src: &mut &'a [u8], n: usize) -> Result<&'a [u8]> {
    let (a, b) = src
        .split_at_checked(n)
        .context("truncated compact database")?;
    *src = b;
    Ok(a)
}
#[inline]
pub(in crate::storage) fn common(a: &[u8], b: &[u8]) -> usize {
    let n = a.len().min(b.len());
    let mut i = 0;
    while i + 8 <= n && a[i..i + 8] == b[i..i + 8] {
        i += 8;
    }
    while i < n && a[i] == b[i] {
        i += 1;
    }
    i
}

fn pack(run: &Run) -> Result<Vec<u8>> {
    let mut buf = Vec::with_capacity(run.arena.len().min(4 << 20));
    let mut last: &[u8] = &[];
    let mut decoded = 0usize;
    for i in 0..run.len() {
        let k = run.key(i);
        let v = run.value(i);
        let shared = common(last, k);
        decoded += k.len() + v.len();
        put_size(&mut buf, shared);
        put_size(&mut buf, k.len() - shared);
        put_size(&mut buf, v.len());
        buf.extend_from_slice(&k[shared..]);
        buf.extend_from_slice(v);
        last = k;
    }
    let mut out = Vec::new();
    put_size(&mut out, run.len());
    put_size(&mut out, decoded);
    put_size(&mut out, buf.len());
    let mut w = flate2::write::DeflateEncoder::new(Vec::new(), flate2::Compression::new(5));
    w.write_all(&buf)?;
    let payload = w.finish()?;
    put_size(&mut out, payload.len());
    out.extend_from_slice(&payload);
    Ok(out)
}

// Never pass user-controlled lengths or invalid UTF-8 to redb's infallible
// tuple codec. Header words describe all components except the last.
pub(in crate::storage) fn checked_key(
    mut key: &[u8],
    layout: &[usize],
    source: &str,
) -> Result<()> {
    let mut lens = take(&mut key, 4 * (layout.len() - 1))?;
    for (i, width) in layout.iter().enumerate() {
        let size = if lens.is_empty() {
            key.len()
        } else {
            u32::from_le_bytes(take(&mut lens, 4)?.try_into()?) as usize
        };
        let part = take(&mut key, size)?;
        if *width == 0 {
            let text = std::str::from_utf8(part)?;
            if i == 0 {
                ensure!(text == source, "wrong compact source");
            }
        } else {
            ensure!(*width == size, "bad compact field width");
        }
    }
    Ok(())
}

/// `checked_key` for a key which follows a checked one, with their order.
///
/// Neighbours share most of their bytes. A field equal to its checked
/// neighbour is valid and leaves the order open, so only the others are read.
/// Text orders like its bytes and integers are little endian, as redb has it.
pub(in crate::storage) fn checked_successor(
    last: &[u8],
    key: &[u8],
    layout: &[usize],
) -> Result<Ordering> {
    let header = 4 * (layout.len() - 1);
    let equal = common(last, key);
    ensure!(key.len() >= header, "short compact key");
    let size = |key: &[u8], i: usize, at: usize| match key[..header][4 * i..].first_chunk() {
        Some(size) => u32::from_le_bytes(*size) as usize,
        None => key.len() - at,
    };
    let (mut last_at, mut at) = (header, header);
    let mut order = Ordering::Equal;
    for (i, &width) in layout.iter().enumerate() {
        let (last_end, end) = (last_at + size(last, i, last_at), at + size(key, i, at));
        ensure!(end <= key.len(), "short compact key");
        if last_at == at && last_end == end && end <= equal {
            (last_at, at) = (last_end, end);
            continue;
        }
        let (before, part) = (&last[last_at..last_end], &key[at..end]);
        (last_at, at) = (last_end, end);
        if before == part {
            continue;
        }
        ensure!(i > 0, "wrong compact source");
        let found = if width == 0 {
            std::str::from_utf8(part)?;
            before.cmp(part)
        } else {
            ensure!(width == part.len(), "bad compact field width");
            little_endian(before).cmp(&little_endian(part))
        };
        order = order.then(found);
    }
    Ok(order)
}

fn little_endian(bytes: &[u8]) -> u128 {
    let mut wide = [0; 16];
    wide[..bytes.len()].copy_from_slice(bytes);
    u128::from_le_bytes(wide)
}

// Validate every frame and charge its expanded size to one common budget
// before any worker allocates or inflates an index.
struct Frame<'a> {
    count: usize,
    arena: usize,
    encoded: usize,
    data: &'a [u8],
}

fn frame<'a>(src: &mut &'a [u8], budget: &mut usize) -> Result<Frame<'a>> {
    let count = get_size(src)?;
    let arena = get_size(src)?;
    let encoded = get_size(src)?;
    let size = get_size(src)?;
    let total = arena
        .checked_add(
            count
                .checked_mul(size_of::<Slot>())
                .context("compact row count overflow")?,
        )
        .context("compact length overflow")?;
    ensure!(
        total <= *budget && encoded <= total && count <= encoded / 3,
        "compact database exceeds memory budget"
    );
    *budget -= total;
    Ok(Frame {
        count,
        arena,
        encoded,
        data: take(src, size)?,
    })
}

fn unpack<K: Key>(frame: Frame<'_>, layout: &[usize], multi: bool, source: &str) -> Result<Run> {
    let Frame {
        count,
        arena,
        encoded,
        data,
    } = frame;
    let mut input = flate2::bufread::DeflateDecoder::new(data);
    let mut buf = Vec::new();
    buf.try_reserve_exact(encoded + 1)?;
    (&mut input)
        .take(encoded as u64 + 1)
        .read_to_end(&mut buf)?;
    ensure!(
        buf.len() == encoded && input.total_in() == data.len() as u64,
        "bad compact payload"
    );
    let mut cursor = buf.as_slice();
    let mut run = Run::default();
    run.slots.try_reserve_exact(count)?;
    run.arena.try_reserve_exact(arena)?;
    for i in 0..count {
        let prefix = get_size(&mut cursor)?;
        let suffix = get_size(&mut cursor)?;
        let value = get_size(&mut cursor)?;
        let start = run.arena.len();
        let split = start + prefix + suffix;
        let end = split + value;
        ensure!(end <= arena, "bad compact row length");
        if prefix > 0 {
            let last = *run.slots.last().context("missing preceding row")?;
            ensure!(prefix <= last.key(&run.arena).len(), "bad shared prefix");
            let last = last.start as usize;
            run.arena.extend_from_within(last..last + prefix);
        }
        run.arena
            .extend_from_slice(take(&mut cursor, suffix + value)?);
        run.slots.push(Slot {
            start: start as u32,
            split: split as u32,
            end: end as u32,
        });
        checked_key(run.key(i), layout, source)?;
        std::str::from_utf8(run.value(i))?;
        if i > 0 {
            ensure!(run.compare::<K>(i, multi).is_lt(), "unsorted compact index");
        }
    }
    ensure!(
        cursor.is_empty() && run.arena.len() == arena,
        "unexpected compact data"
    );
    Ok(run)
}

/// Also applied to a reloaded configuration; `nrtm3_serve` is reloadable.
pub(crate) fn validate(config: &Config, source: &str) -> Result<()> {
    ensure!(
        config.sources.len() == 1
            && config.snapshot_only(source)
            && config.nrtm3_serve.is_empty()
            && config.nrtm4_publish.is_empty()
            && config.imports.is_empty()
            && config.snapshot_control_socket.is_none()
            && !config.http_authoritative_updates
            && config.accounts.is_none()
            && config.route_object_preference.is_empty(),
        "compact databases require one static source without update services or inter-source preferences"
    );
    Ok(())
}

pub(crate) fn create(
    config: &Config,
    source: &str,
    records: impl Iterator<Item = Result<Object>> + Send,
) -> Result<u64> {
    use sha2::{Digest, Sha256};
    validate(config, source)?;
    crate::backup::require_absent(&config.database)?;
    let image = builder::build(source, records, LIMIT)?;
    ensure!(image.objects.len() > 0, "empty compact database");
    let count = image.objects.len() as u64;
    let mut out = crate::backup::stage_for(&config.database)?;
    let mut header = MAGIC.to_vec();
    put_size(&mut header, image.source.len());
    header.extend_from_slice(image.source.as_bytes());
    header.extend_from_slice(&image.updated.to_le_bytes());
    let mut hash = Sha256::new();
    hash.update(&header);
    out.write_all(&header)?;
    // Bound concurrency and temporary storage, preserving table order on disk.
    for group in image.runs().chunks(3) {
        std::thread::scope(|scope| -> Result<()> {
            let jobs = group
                .iter()
                .map(|r| std::thread::Builder::new().spawn_scoped(scope, move || pack(r)))
                .collect::<std::io::Result<Vec<_>>>()?;
            for job in jobs {
                let bytes = job
                    .join()
                    .map_err(|_| anyhow::anyhow!("compact compression worker failed"))??;
                hash.update(&bytes);
                out.write_all(&bytes)?;
            }
            Ok(())
        })?;
    }
    out.write_all(&hash.finalize())?;
    ensure!(
        out.as_file().metadata()?.len() <= LIMIT as u64,
        "compressed file exceeds size limit"
    );
    crate::backup::publish(out, &config.database)?;
    Ok(count)
}

pub(crate) fn detected(path: &Path) -> Result<bool> {
    if !path.is_file() {
        return Ok(false);
    }
    let mut magic = [0; 8];
    let mut file = File::open(path)?;
    if file.metadata()?.len() < 8 {
        return Ok(false);
    }
    file.read_exact(&mut magic)?;
    Ok(&magic == MAGIC)
}

fn load(config: &Config) -> Result<Image> {
    use sha2::{Digest, Sha256};
    let file = File::open(&config.database)?;
    let size = file.metadata()?.len();
    ensure!(
        (40..=LIMIT as u64).contains(&size),
        "invalid compact file length"
    );
    let mut all = Vec::new();
    file.take(size + 1).read_to_end(&mut all)?;
    ensure!(all.len() as u64 == size, "compact database changed");
    let (mut src, hash) = all.split_at(all.len() - 32);
    ensure!(
        &Sha256::digest(src)[..] == hash,
        "compact checksum mismatch"
    );
    ensure!(take(&mut src, 8)? == MAGIC, "bad compact magic");
    let len = get_size(&mut src)?;
    let source = std::str::from_utf8(take(&mut src, len)?)?.to_owned();
    validate(config, &source)?;
    let updated = u64::from_le_bytes(take(&mut src, 8)?.try_into()?);
    object_times::validate(updated)?;
    let mut left = LIMIT;
    let objects = frame(&mut src, &mut left)?;
    let exact = frame(&mut src, &mut left)?;
    let inverse = frame(&mut src, &mut left)?;
    let prefixes = frame(&mut src, &mut left)?;
    let origins = frame(&mut src, &mut left)?;
    let inetnum = frame(&mut src, &mut left)?;
    let blocks = frame(&mut src, &mut left)?;
    ensure!(
        src.is_empty()
            && objects.count > 0
            && objects.count == exact.count
            && prefixes.count == origins.count,
        "bad compact table counts"
    );
    // The text and inverse runs dominate real snapshots. Decode them on
    // separate workers while the caller reads the smaller routing indexes.
    std::thread::scope(|scope| -> Result<Image> {
        let objects = std::thread::Builder::new().spawn_scoped(scope, || -> Result<_> {
            let objects = unpack::<IdentityKey>(objects, &[0; 3], false, &source)?;
            let mut counts = BTreeMap::<String, u64>::new();
            for i in 0..objects.len() {
                let (_, class, _) = <IdentityKey as redb::Value>::from_bytes(objects.key(i));
                if let Some(count) = counts.get_mut(class) {
                    *count += 1;
                } else {
                    counts.insert(class.to_owned(), 1);
                }
            }
            Ok((objects, counts))
        })?;
        let inverse = std::thread::Builder::new().spawn_scoped(scope, || {
            unpack::<InverseKey>(inverse, &[0; 5], false, &source)
        })?;
        let exact = unpack::<ExactKey>(exact, &[0; 2], true, &source)?;
        let prefixes = unpack::<PrefixIndexKey>(prefixes, &[0, 0, 16, 1, 4], false, &source)?;
        let origins = unpack::<IdentityKey>(origins, &[0; 3], true, &source)?;
        let inetnum = unpack::<CoverIndexKey>(inetnum, &[0, 4, 1, 4, 0], false, &source)?;
        let blocks = unpack::<CoverIndexKey>(blocks, &[0, 4, 1, 4, 0], false, &source)?;
        let (objects, counts) = objects
            .join()
            .map_err(|_| anyhow::anyhow!("compact record decoder failed"))??;
        let inverse = inverse
            .join()
            .map_err(|_| anyhow::anyhow!("compact inverse decoder failed"))??;
        Ok(Image {
            source: source.clone(),
            updated,
            counts,
            objects,
            exact,
            inverse,
            prefixes,
            origins,
            inetnum,
            blocks,
        })
    })
}

pub(crate) fn verify(config: &Config) -> Result<u64> {
    load(config)?.verify()
}

pub(super) struct Catalog {
    objects: Arc<Run>,
    exact: Arc<Run>,
    pub(super) inverse: Arc<Run>,
    prefixes: Arc<Run>,
    pub(super) origins: Arc<Run>,
    inetnum: Arc<Run>,
    blocks: Arc<Run>,
}

pub(crate) fn open(config: &Config) -> Result<Store> {
    let image = load(config)?;
    // The existing metadata and policy machinery needs a transaction to pin.
    // Only the tiny counts and common time reside there. No record or index
    // is rebuilt and no writable database file is created.
    let db = Database::builder()
        .set_cache_size(1 << 20)
        .create_with_backend(redb::backends::InMemoryBackend::new())?;
    let mut store = Store::initialize(db)?;
    let txn = store.db.begin_write()?;
    {
        let mut counts = txn.open_table(CLASS_COUNTS)?;
        for (class, n) in &image.counts {
            counts.insert((image.source.as_str(), class.as_str()), *n)?;
        }
        txn.open_table(object_times::DEFAULTS)?
            .insert(image.source.as_str(), image.updated)?;
    }
    txn.commit()?;
    store.compact = Some(Arc::new(Catalog {
        objects: Arc::new(image.objects),
        exact: Arc::new(image.exact),
        inverse: Arc::new(image.inverse),
        prefixes: Arc::new(image.prefixes),
        origins: Arc::new(image.origins),
        inetnum: Arc::new(image.inetnum),
        blocks: Arc::new(image.blocks),
    }));
    Ok(store)
}

macro_rules! reader {
    ($method:ident,$field:ident,$def:ident,$key:ty,$value:ty) => {
        pub(super) fn $method(&self, read: &ReadTransaction) -> Result<ReadTable<$key, $value>> {
            match &self.compact {
                Some(image) => Ok(ReadTable::Packed(image.$field.clone())),
                None if self.leaf => Ok(ReadTable::Leaf(leaf::Read::open(read, $def.name())?)),
                None => Ok(ReadTable::Native(read.open_table($def)?)),
            }
        }
    };
}
impl Store {
    reader!(objects_table, objects, OBJECTS, IdentityKey, &'static str);
    reader!(inverse_table, inverse, INVERSE, InverseKey, ());
    reader!(prefixes_table, prefixes, PREFIXES, PrefixIndexKey, ());
    reader!(inetnum_table, inetnum, INETNUM_COVER, CoverIndexKey, ());
    reader!(blocks_table, blocks, AS_BLOCK_COVER, CoverIndexKey, ());

    pub(super) fn exact_table(&self, read: &ReadTransaction) -> Result<ReadMulti<ExactKey>> {
        match &self.compact {
            Some(image) => Ok(ReadMulti::Packed(image.exact.clone())),
            None if self.leaf => Ok(ReadMulti::Leaf(leaf::Read::open(read, EXACT.name())?)),
            None => Ok(ReadMulti::Native(read.open_multimap_table(EXACT)?)),
        }
    }
    pub(super) fn origins_table(&self, read: &ReadTransaction) -> Result<ReadMulti<IdentityKey>> {
        match &self.compact {
            Some(image) => Ok(ReadMulti::Packed(image.origins.clone())),
            None if self.leaf => Ok(ReadMulti::Leaf(leaf::Read::open(read, ORIGINS.name())?)),
            None => Ok(ReadMulti::Native(read.open_multimap_table(ORIGINS)?)),
        }
    }
}

#[cfg(test)]
mod framing_tests {
    use super::*;

    #[test]
    fn all_frames_share_one_uncompressed_budget() -> Result<()> {
        let mut run = Run::default();
        let identity = ("TEST", "route", "192.0.2.0/24AS64497");
        run.push(
            <IdentityKey as redb::Value>::as_bytes(&identity).as_ref(),
            b"body",
        )?;
        let bytes = pack(&run)?;
        let cost = run.arena.len() + size_of::<Slot>();
        let mut remaining = cost * 2 - 1;
        let first = frame(&mut bytes.as_slice(), &mut remaining)?;
        assert_eq!(first.count, 1);
        assert_eq!(remaining, cost - 1);
        assert!(frame(&mut bytes.as_slice(), &mut remaining).is_err());
        for end in 0..bytes.len() {
            let mut limit = cost;
            assert!(frame(&mut &bytes[..end], &mut limit).is_err());
        }
        let mut limit = cost;
        let second = frame(&mut bytes.as_slice(), &mut limit)?;
        assert_eq!(limit, 0);
        assert!(unpack::<IdentityKey>(second, &[0; 3], false, "OTHER").is_err());
        assert_eq!(
            unpack::<IdentityKey>(first, &[0; 3], false, "TEST")?.value(0),
            b"body"
        );
        Ok(())
    }
}
