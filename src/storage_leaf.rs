//! Transactional compact storage. A redb key is the inclusive upper bound of
//! one source-local leaf. Splits, index changes, serials and journal entries
//! share one redb write transaction. There is no delta file to replay.
use super::*;
use compact::{
    Run, checked_key, checked_successor, common, get_size, put_size,
    tables::{Guard, Rows, Values, equal_range, seek},
    take,
};
use redb::{Key, Value};
use std::collections::VecDeque;
use std::hash::{BuildHasher, RandomState};
use std::ops::{Bound, Range, RangeBounds};
use std::sync::{LazyLock, Mutex, OnceLock};

#[path = "storage_leaf_builder.rs"]
pub(super) mod builder;
#[path = "storage_leaf_routes.rs"]
pub(super) mod routes;
#[path = "storage_sparse.rs"]
pub(super) mod sparse;

type Bytes = &'static [u8];
type Def = TableDefinition<'static, Bytes, Bytes>;
type Pages<'a> = Table<'a, Bytes, Bytes>;
pub(super) const FORMAT: TableDefinition<u8, u8> = TableDefinition::new("rirrd_compact_v2");
const TEXT: u8 = 0;
const EXACT_IDX: u8 = 1;
const INVERSE_IDX: u8 = 2;
const PREFIX: u8 = 3;
const ORIGIN: u8 = 4;
const INET: u8 = 5;
const BLOCK: u8 = 6;
const TARGET: usize = 160 << 10;
const MAX: usize = 64 << 20;

pub(super) fn definitions() -> [Def; 7] {
    // Deliberately reuse the logical names with incompatible redb types.
    // An old executable must reject this database, even on a write-open.
    [
        "objects_v1",
        "exact_v1",
        "inverse_v1",
        "route_prefixes_v1",
        "origins_v1",
        "inetnum_cover_v1",
        "as_block_cover_v1",
    ]
    .map(TableDefinition::new)
}
/// Replace only the selected source's compressed pages. The temporary
/// tables must contain exactly one source prepared by the leaf builder.
pub(super) fn replace_pages(
    write: &WriteTransaction,
    staged: &ReadTransaction,
    source: &str,
    should_continue: &mut impl FnMut() -> bool,
) -> Result<()> {
    let (first, after) = limits(source);
    for def in definitions() {
        ensure!(should_continue(), "snapshot reconciliation cancelled");
        let mut active = write.open_table(def)?;
        active.retain_in(first.as_slice()..after.as_slice(), |_, _| false)?;
        for row in staged.open_table(def)?.iter()? {
            ensure!(should_continue(), "snapshot reconciliation cancelled");
            let (key, value) = row?;
            ensure!(
                source_of(key.value())? == source,
                "unexpected staged page source"
            );
            active.insert(key.value(), value.value())?;
        }
    }
    Ok(())
}

fn def(kind: u8) -> Def {
    definitions()[kind as usize]
}
fn multi(kind: u8) -> bool {
    matches!(kind, EXACT_IDX | ORIGIN)
}
pub(super) fn detected(read: &ReadTransaction) -> Result<bool> {
    let table = match read.open_table(FORMAT) {
        Ok(table) => table,
        Err(redb::TableError::TableDoesNotExist(_)) => return Ok(false),
        Err(e) => return Err(e.into()),
    };
    ensure!(
        table.len()? == 1 && table.get(1)?.is_some_and(|v| v.value() == 1),
        "unknown writable compact version"
    );
    for t in definitions() {
        read.open_table(t)?;
    }
    read.open_table(CLASS_COUNTS)?;
    Ok(true)
}
fn writable(write: &WriteTransaction) -> Result<bool> {
    Ok(write.list_tables()?.any(|t| t.name() == FORMAT.name()))
}
// The empty image sets a 256 MiB allocation region instead of redb's
// multi-GiB default. This bounds the space for each allocator map. All
// subsequent growth and recovery use the ordinary redb file backend.
// See tools/storage/generate_empty_layout.py for the reproducible input.
pub(super) fn empty_compact_database(file: std::fs::File, cache_bytes: usize) -> Result<Database> {
    use redb::{StorageBackend, backends::FileBackend};
    use std::io::Read;

    // Lock the staging handle before checking its length. Never apply an
    // image to a nonempty file or reopen a path between the check and write.
    let backend = FileBackend::new(file)?;
    ensure!(
        backend.len()? == 0,
        "compact creation requires an empty file"
    );
    const SIZE: usize = 204_800;
    let mut image = Vec::with_capacity(SIZE);
    flate2::read::GzDecoder::new(&include_bytes!("empty-layout.gz")[..])
        .take(SIZE as u64 + 1)
        .read_to_end(&mut image)?;
    ensure!(
        image.len() == SIZE,
        "invalid compact database template length"
    );
    backend.set_len(SIZE as u64)?;
    backend.write(0, &image)?;
    backend.sync_data(false)?;
    let db = Database::builder()
        .set_cache_size(cache_bytes)
        .create_with_backend(backend)?;
    let read = db.begin_read()?;
    ensure!(
        read.list_tables()?.next().is_none() && read.list_multimap_tables()?.next().is_none(),
        "compact database template is not empty"
    );
    Ok(db)
}

impl Store {
    pub fn is_compact(&self) -> bool {
        self.leaf
    }
    #[cfg(test)]
    pub fn open_compact(path: &Path) -> Result<Self> {
        let file = std::fs::File::options()
            .read(true)
            .write(true)
            .create_new(true)
            .open(path)?;
        Self::create_compact(
            file,
            crate::config::DEFAULT_DATABASE_CACHE_MIB * 1024 * 1024,
        )
    }

    pub fn create_compact(file: std::fs::File, cache_bytes: usize) -> Result<Self> {
        let db = empty_compact_database(file, cache_bytes)?;
        let w = db.begin_write()?;
        w.open_table(CLASS_COUNTS)?;
        w.open_table(SERIALS)?;
        w.open_table(MIRROR_FILTERS)?;
        w.open_table(AUTH_NRTM3_SERIALS)?;
        w.open_table(NRTM4_STATE)?;
        w.open_table(JOURNAL)?;
        w.open_table(AUTH_AUDIT)?;
        w.open_table(PROTECTED_NAMES)?;
        for t in definitions() {
            w.open_table(t)?;
        }
        w.open_table(FORMAT)?.insert(1, 1)?;
        w.commit()?;
        Self::from_database(db)
    }
}
// Match tuple ordering even on binary numeric fields, embedded zeros and
// query bounds ending in NUL. Valid source names are nonempty ASCII.
fn field(out: &mut Vec<u8>, s: &str) {
    for b in s.bytes() {
        out.push(b);
        if b == 0 {
            out.push(255);
        }
    }
    out.extend([0, 0]);
}
fn fence(kind: u8, key: &[u8], value: &[u8]) -> Vec<u8> {
    let mut b = Vec::with_capacity(key.len() + 32);
    match kind {
        TEXT | ORIGIN => {
            let (s, c, k) = IdentityKey::from_bytes(key);
            for x in [s, c, k] {
                field(&mut b, x);
            }
        }
        EXACT_IDX => {
            let (s, k) = ExactKey::from_bytes(key);
            field(&mut b, s);
            field(&mut b, k);
        }
        INVERSE_IDX => {
            let (s, f, v, c, k) = InverseKey::from_bytes(key);
            for x in [s, f, v, c, k] {
                field(&mut b, x);
            }
        }
        PREFIX => {
            let (s, c, n, l, a) = PrefixIndexKey::from_bytes(key);
            field(&mut b, s);
            field(&mut b, c);
            b.extend(n.to_be_bytes());
            b.push(l);
            b.extend(a.to_be_bytes());
        }
        INET | BLOCK => {
            let (s, n, l, a, k) = CoverIndexKey::from_bytes(key);
            field(&mut b, s);
            b.extend(n.to_be_bytes());
            b.push(l);
            b.extend(a.to_be_bytes());
            field(&mut b, k);
        }
        _ => unreachable!(),
    }
    if multi(kind) {
        b.extend(value);
    }
    b
}
fn source_of(key: &[u8]) -> Result<&str> {
    let end = key
        .iter()
        .position(|&b| b == 0)
        .context("missing compact source")?;
    ensure!(
        end > 0 && key.get(end + 1) == Some(&0),
        "invalid compact source"
    );
    Ok(std::str::from_utf8(&key[..end])?)
}
// Compare the complete, terminated source field. A query may use a NUL
// sentinel in an upper bound, so parse only the stored fence as a source.
fn same_source(upper: &[u8], key: &[u8]) -> Result<bool> {
    Ok(key.starts_with(&upper[..source_of(upper)?.len() + 2]))
}
fn limits(source: &str) -> (Vec<u8>, Vec<u8>) {
    let mut first = Vec::new();
    field(&mut first, source);
    let mut after = first.clone();
    *after.last_mut().unwrap() = 1;
    (first, after)
}

// Ordered keys often differ by a small numeric increment. Keep the common
// prefix, then byte differences for the suffix. For unrelated text, preserve
// literals so the compressor can find repeated RPSL fields across many rows.
fn encode_field(raw: &mut Vec<u8>, last: &mut Vec<u8>, bytes: &[u8], key: bool) {
    let shared = common(last, bytes);
    let tail = &bytes[shared..];
    let delta = last.len() == bytes.len()
        && tail.len() <= 4096
        && (key
            || tail.len() < 32
            || last[shared..]
                .iter()
                .zip(tail)
                .take(32)
                .filter(|(x, y)| x == y)
                .count()
                >= 16);
    put_size(raw, (shared << 1) | usize::from(delta));
    put_size(raw, tail.len());
    if delta {
        let paired = (last.len() - shared).min(tail.len());
        raw.extend(
            tail[..paired]
                .iter()
                .zip(&last[shared..shared + paired])
                .map(|(a, b)| a.wrapping_sub(*b)),
        );
        raw.extend_from_slice(&tail[paired..]);
    } else {
        raw.extend_from_slice(tail);
    }
    last.truncate(shared);
    last.extend_from_slice(tail);
}
fn decode_field(raw: &mut &[u8], last: &mut Vec<u8>) -> Result<()> {
    let tag = get_size(raw)?;
    let shared = tag >> 1;
    let tail = get_size(raw)?;
    ensure!(
        shared <= last.len() && tail <= MAX - shared,
        "invalid compact prefix"
    );
    let data = take(raw, tail)?;
    if tag & 1 == 1 {
        last.resize(shared + tail, 0);
        for (to, byte) in last[shared..].iter_mut().zip(data) {
            *to = to.wrapping_add(*byte);
        }
    } else {
        last.truncate(shared);
        last.extend_from_slice(data);
    }
    Ok(())
}

#[derive(Default)]
struct Encoder {
    raw: Vec<u8>,
    last: Vec<u8>,
    end_value: Vec<u8>,
    count: usize,
    bytes: usize,
}
impl Encoder {
    fn push(&mut self, kind: u8, key: &[u8], value: &[u8]) -> Result<()> {
        encode_field(&mut self.raw, &mut self.last, key, true);
        if kind == TEXT || multi(kind) {
            encode_field(&mut self.raw, &mut self.end_value, value, false);
        }
        self.bytes += key.len() + value.len();
        self.count += 1;
        ensure!(
            self.raw.len() <= MAX && self.bytes <= MAX,
            "oversize compact record"
        );
        Ok(())
    }
    fn flush(
        &mut self,
        pages: &mut Pages<'_>,
        kind: u8,
        compressor: &mut zstd::bulk::Compressor<'_>,
    ) -> Result<usize> {
        if self.count == 0 {
            return Ok(0);
        }
        let key = fence(kind, &self.last, &self.end_value);
        let mut payload = Vec::with_capacity(self.raw.len() / 3 + 32);
        put_size(&mut payload, self.count);
        put_size(&mut payload, self.raw.len());
        payload.extend(compressor.compress(&self.raw)?);
        ensure!(
            pages.insert(key.as_slice(), payload.as_slice())?.is_none(),
            "duplicate compact fence"
        );
        self.raw.clear();
        self.last.clear();
        self.end_value.clear();
        self.count = 0;
        self.bytes = 0;
        // A redb leaf holding one variable-length pair uses a four-byte
        // header and two four-byte offsets. This is only a sizing hint.
        Ok(12 + key.len() + payload.len())
    }
}

// A block just over an allocation boundary can occupy twice as many
// pages. Use the preceding block's compression ratio to aim a little
// below a nearby power of two. Never split a record or change the wire
// format. A single oversized row is a poor predictor for its neighbours.
fn next_leaf_target(logical: usize, stored: usize) -> usize {
    if logical == 0 || stored == 0 || logical > TARGET + TARGET / 4 {
        return TARGET;
    }
    let scaled = (stored as u64 * TARGET as u64 / logical as u64).max(1);
    let mut bucket = (scaled * 100 / 82).next_power_of_two().max(8192);
    if bucket > 8192 && bucket * 10 > scaled * 18 {
        bucket /= 2;
    }
    let goal = logical as u64 * bucket * 82 / 100 / stored as u64;
    goal.clamp(72 << 10, 192 << 10) as usize
}

struct LeafSink<'a> {
    pages: Pages<'a>,
    kind: u8,
    target: usize,
    encoder: Encoder,
    compressor: zstd::bulk::Compressor<'static>,
}
impl<'a> LeafSink<'a> {
    fn new(write: &'a WriteTransaction, kind: u8) -> Result<Self> {
        Ok(Self {
            pages: write.open_table(def(kind))?,
            kind,
            target: TARGET,
            encoder: Encoder::default(),
            compressor: zstd::bulk::Compressor::new(4)?,
        })
    }
    fn push(&mut self, key: &[u8], value: &[u8]) -> Result<()> {
        self.encoder.push(self.kind, key, value)?;
        let logical = self.encoder.bytes;
        if logical >= self.target {
            let stored = self
                .encoder
                .flush(&mut self.pages, self.kind, &mut self.compressor)?;
            self.target = next_leaf_target(logical, stored);
        }
        Ok(())
    }
    fn finish(mut self) -> Result<()> {
        self.encoder
            .flush(&mut self.pages, self.kind, &mut self.compressor)?;
        Ok(())
    }
}
#[cfg(test)]
thread_local! {
    // Counts this thread's page expansions, independently of machine speed.
    pub(super) static DECODES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}
/// The numbers of rows and of raw bytes, from the start of a stored page.
fn page_size(data: &mut &[u8]) -> Result<(usize, usize)> {
    let n = get_size(data)?;
    let len = get_size(data)?;
    ensure!(
        n > 0 && n <= MAX / 16 && len <= MAX,
        "invalid compact page header"
    );
    Ok((n, len))
}

/// Read the rows of a stored page in order. Every key and value is validated
/// before it is visited, and the order and the fence of the page as well.
fn page_rows(
    kind: u8,
    upper: &[u8],
    mut data: &[u8],
    mut visit: impl FnMut(&[u8], &[u8]) -> Result<()>,
) -> Result<()> {
    #[cfg(test)]
    DECODES.with(|n| n.set(n.get() + 1));
    let source = source_of(upper)?;
    let layout: &[usize] = match kind {
        TEXT | ORIGIN => &[0; 3],
        EXACT_IDX => &[0; 2],
        INVERSE_IDX => &[0; 5],
        PREFIX => &[0, 0, 16, 1, 4],
        INET | BLOCK => &[0, 4, 1, 4, 0],
        _ => unreachable!(),
    };
    let (n, len) = page_size(&mut data)?;
    let buf = zstd::bulk::decompress(data, len)?;
    ensure!(buf.len() == len, "short compact page");
    let mut raw = buf.as_slice();
    let mut bytes = 0usize;
    let (mut key, mut val) = (Vec::new(), Vec::new());
    let (mut last_key, mut last_val) = (Vec::new(), Vec::new());
    for i in 0..n {
        decode_field(&mut raw, &mut key)?;
        if kind == TEXT || multi(kind) {
            decode_field(&mut raw, &mut val)?;
        }
        bytes += key.len() + val.len();
        ensure!(bytes <= MAX, "compact page expansion exceeded");
        let order = if i == 0 {
            checked_key(&key, layout, source)?;
            Ordering::Less
        } else {
            checked_successor(&last_key, &key, layout)?
        };
        if kind == TEXT || multi(kind) {
            std::str::from_utf8(&val)?;
        } else {
            ensure!(val.is_empty(), "invalid compact unit");
        }
        let ordered = order.is_lt() || (order.is_eq() && multi(kind) && last_val < val);
        ensure!(ordered, "unordered compact page");
        visit(&key, &val)?;
        last_key.clear();
        last_key.extend_from_slice(&key);
        if multi(kind) {
            last_val.clear();
            last_val.extend_from_slice(&val);
        }
    }
    ensure!(
        raw.is_empty() && fence(kind, &key, &val) == upper,
        "incorrect compact page fence"
    );
    Ok(())
}

fn decode<const LENGTHS: bool>(kind: u8, upper: &[u8], data: &[u8]) -> Result<Run> {
    ensure!(!LENGTHS || kind == TEXT, "lengths require the object table");
    let (n, len) = page_size(&mut &*data)?;
    // Most rows share the source and class, which are not repeated in the
    // raw stream. Cap allocation hints separately from the expansion limit.
    let hint = if LENGTHS { n * 56 } else { len + n * 48 };
    let mut run = Run::with_page_capacity(n.min(16_384), hint.min(TARGET + TARGET / 4));
    page_rows(kind, upper, data, |key, val| {
        if LENGTHS {
            // All text was validated. Retain just the aggregate budget
            // charge. TEXT page ordering and fences use only the identity.
            run.push(key, &u32::as_bytes(&(val.len() as u32)))
        } else {
            run.push(key, val)
        }
    })?;
    Ok(run)
}

/// Decode one inverse page without keeping it in the shared page cache.
pub(super) fn inverse_rows(upper: &[u8], data: &[u8]) -> Result<Run> {
    decode::<false>(INVERSE_IDX, upper, data)
}

// Reuse decoded pages across blocking workers. An eight-entry per-thread
// cache thrashes even for a repeated lookup across 21 sources. The hash
// selects a shard only. A hit requires the entire fence and stored bytes,
// so old readers and unrelated databases cannot observe a different row.
const SHARDS: usize = 4;
const SHARD_BYTES: usize = (16 << 20) / SHARDS;
const PAGE_BYTES: usize = 2 << 20;
struct Cached {
    kind: u8,
    upper: Box<[u8]>,
    data: Box<[u8]>,
    run: Arc<Run>,
}
impl Cached {
    fn bytes(&self) -> usize {
        self.run.memory()
            + self.upper.len()
            + self.data.len()
            + size_of::<Self>()
            + size_of::<Run>()
    }
}
#[derive(Default)]
struct Shard {
    entries: VecDeque<Cached>,
    bytes: usize,
}
impl Shard {
    fn lookup(&mut self, kind: u8, upper: &[u8], data: &[u8]) -> Option<Arc<Run>> {
        let i = self
            .entries
            .iter()
            .position(|p| p.kind == kind && p.upper.as_ref() == upper && p.data.as_ref() == data)?;
        if i != 0 {
            let hit = self.entries.remove(i).unwrap();
            self.entries.push_front(hit);
        }
        Some(self.entries[0].run.clone())
    }
    fn insert(&mut self, entry: Cached) -> Arc<Run> {
        // A concurrent miss may already have filled the slot.
        if let Some(hit) = self.lookup(entry.kind, &entry.upper, &entry.data) {
            return hit;
        }
        let bytes = entry.bytes();
        // Lookups through a weak hint never reorder this queue. Give the pages
        // they used one more pass, at most once each per insertion.
        let mut chances = self.entries.len();
        while self.bytes + bytes > SHARD_BYTES || self.entries.len() >= 256 {
            let old = self.entries.pop_back().unwrap();
            if chances > 0 && old.run.take_touched() {
                self.entries.push_front(old);
            } else {
                self.bytes -= old.bytes();
            }
            chances = chances.saturating_sub(1);
        }
        self.bytes += bytes;
        self.entries.push_front(entry);
        self.entries[0].run.clone()
    }
}
fn page(kind: u8, upper: &[u8], data: &[u8]) -> Result<Arc<Run>> {
    page_with(kind, upper, data, decode::<false>)
}
fn page_with(
    kind: u8,
    upper: &[u8],
    data: &[u8],
    decode: fn(u8, &[u8], &[u8]) -> Result<Run>,
) -> Result<Arc<Run>> {
    static HASH: LazyLock<RandomState> = LazyLock::new(RandomState::new);
    static CACHE: LazyLock<[Mutex<Shard>; SHARDS]> = LazyLock::new(Default::default);
    let i = HASH.hash_one((kind, upper)) as usize % SHARDS;
    let lock = || CACHE[i].lock().unwrap_or_else(|e| e.into_inner());
    if let Some(hit) = lock().lookup(kind, upper, data) {
        return Ok(hit);
    }
    // Do not serialize zstd decompression or row validation behind a lock.
    check_query_deadline()?;
    let run = Arc::new(decode(kind, upper, data)?);
    if run.memory() + upper.len() + data.len() > PAGE_BYTES {
        return Ok(run);
    }
    let entry = Cached {
        kind,
        upper: upper.into(),
        data: data.into(),
        run,
    };
    Ok(lock().insert(entry))
}

// Only the owning immutable object table may reuse these projections.
// One redb snapshot has a unique value per fence, so cache neither a copy
// of the compressed page nor any visibility or RPKI decisions. The next
// commit gets a fresh object reader, even if the fences have not changed.
const LENGTH_BYTES: usize = 6 << 20;
#[derive(Default)]
struct LengthPages {
    runs: std::collections::BTreeMap<Arc<[u8]>, Arc<Run>>,
    order: VecDeque<Arc<[u8]>>,
    bytes: usize,
}
impl LengthPages {
    // A cached fence alone cannot prove a hit. An earlier, uncached
    // page can contain some or all of the requested range. Only use the
    // shortcut if *both* bounds fall within the validated page.
    fn covering(cache: &Mutex<Self>, low: &[u8], high: &[u8]) -> Option<Arc<Run>> {
        let first = fence(TEXT, low, &[]);
        let run = {
            let pages = cache.try_lock().ok()?;
            let bounds = (Bound::Included(first.as_slice()), Bound::Unbounded);
            pages.runs.range::<[u8], _>(bounds).next()?.1.clone()
        };
        if IdentityKey::compare(run.key(0), low).is_gt()
            || IdentityKey::compare(run.key(run.len() - 1), high).is_lt()
        {
            return None;
        }
        Some(run)
    }

    fn get(cache: &Mutex<Self>, upper: &[u8], data: &[u8]) -> Result<Arc<Run>> {
        let lock = || cache.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(hit) = lock().runs.get(upper) {
            return Ok(hit.clone());
        }
        check_query_deadline()?;
        let run = Arc::new(decode::<true>(TEXT, upper, data)?);
        let bytes = run.memory() + upper.len();
        if bytes > PAGE_BYTES {
            return Ok(run);
        }
        let mut pages = lock();
        if let Some(hit) = pages.runs.get(upper) {
            return Ok(hit.clone());
        }
        // Hits never reorder the eviction queue.
        while pages.bytes + bytes > LENGTH_BYTES || pages.runs.len() >= 1024 {
            let key = pages.order.pop_front().unwrap();
            let old = pages.runs.remove(&key).unwrap();
            pages.bytes -= old.memory() + key.len();
        }
        let key: Arc<[u8]> = upper.into();
        pages.bytes += bytes;
        pages.order.push_back(key.clone());
        pages.runs.insert(key, run.clone());
        Ok(run)
    }
}

type Physical<'a> = redb::Range<'a, Bytes, Bytes>;
type Slice = (Arc<Run>, Range<usize>);
pub(crate) struct Cursor<'a> {
    stream: bool,
    pages: Physical<'a>,
    lengths: Option<&'a Mutex<LengthPages>>,
    kind: u8,
    start: Option<(Vec<u8>, bool)>,
    end: Option<(Vec<u8>, bool)>,
    head: Option<Slice>,
    tail: Option<Slice>,
}
impl Cursor<'_> {
    pub(super) fn next_value<'a>(
        &mut self,
        reverse: bool,
    ) -> Option<Result<Guard<'a, &'static str>>> {
        match self.kind {
            EXACT_IDX => self
                .step::<ExactKey, &'static str>(reverse)?
                .map(|(_, v)| v),
            ORIGIN => self
                .step::<IdentityKey, &'static str>(reverse)?
                .map(|(_, v)| v),
            _ => unreachable!(),
        }
        .into()
    }
    pub(super) fn step<'a, K: Key + 'static, V: Value + 'static>(
        &mut self,
        reverse: bool,
    ) -> Option<Result<(Guard<'a, K>, Guard<'a, V>)>> {
        let (current, other) = if reverse {
            (&mut self.tail, &mut self.head)
        } else {
            (&mut self.head, &mut self.tail)
        };
        loop {
            if let Some((run, range)) = current
                && let Some(i) = if reverse {
                    range.next_back()
                } else {
                    range.next()
                }
            {
                return Some(Ok((
                    Guard::Leaf(run.clone(), i, true),
                    Guard::Leaf(run.clone(), i, false),
                )));
            }
            let next = if reverse {
                self.pages.next_back()
            } else {
                self.pages.next()
            };
            let Some(row) = next else {
                *current = Some(other.take()?);
                continue;
            };
            let (upper, data) = match row {
                Ok(v) => v,
                Err(e) => return Some(Err(e.into())),
            };
            let decoded = if let Some(cache) = self.lengths {
                LengthPages::get(cache, upper.value(), data.value())
            } else if self.stream {
                check_query_deadline().and_then(|()| {
                    decode::<false>(self.kind, upper.value(), data.value()).map(Arc::new)
                })
            } else {
                page(self.kind, upper.value(), data.value())
            };
            let run = match decoded {
                Ok(v) => v,
                Err(e) => return Some(Err(e)),
            };
            let a = self
                .start
                .as_ref()
                .map_or(0, |(k, skip)| seek::<K>(&run, k, *skip));
            let b = self
                .end
                .as_ref()
                .map_or(run.len(), |(k, skip)| seek::<K>(&run, k, *skip));
            *current = Some((run, a..b));
        }
    }
}
fn bound<'a, K: Key + 'static>(b: Bound<&K::SelfType<'a>>, end: bool) -> Option<(Vec<u8>, bool)> {
    match b {
        Bound::Unbounded => None,
        Bound::Included(v) => Some((K::as_bytes(v).as_ref().to_vec(), end)),
        Bound::Excluded(v) => Some((K::as_bytes(v).as_ref().to_vec(), !end)),
    }
}
fn cursor<'a, 'b, K: Key + 'static>(
    table: &'a impl ReadableTable<Bytes, Bytes>,
    kind: u8,
    bounds: impl RangeBounds<K::SelfType<'b>> + 'b,
) -> Result<Box<Cursor<'a>>> {
    cursor_after::<K>(table, kind, bounds, None)
}
// As `cursor`, but skip every leaf up to and including the fence `after`.
// The caller has already read the rows of that leaf.
fn cursor_after<'a, 'b, K: Key + 'static>(
    table: &'a impl ReadableTable<Bytes, Bytes>,
    kind: u8,
    bounds: impl RangeBounds<K::SelfType<'b>> + 'b,
    after: Option<&[u8]>,
) -> Result<Box<Cursor<'a>>> {
    let start = bound::<K>(bounds.start_bound(), false);
    let end = bound::<K>(bounds.end_bound(), true);
    let first = start.as_ref().map(|(k, _)| fence(kind, k, &[]));
    // Include the leaf straddling the upper edge. Its individual keys are
    // trimmed after decoding. A UTF-8 multimap value always sorts below FF.
    let last = if let Some((k, inclusive)) = &end {
        let key = fence(kind, k, if *inclusive { &[255] } else { &[] });
        match table.range(key.as_slice()..)?.next().transpose()? {
            Some((upper, _)) if same_source(upper.value(), &key)? => {
                Bound::Included(upper.value().to_vec())
            }
            // A leaf never straddles sources. A missing key at the end
            // of one source cannot require decoding its neighbour.
            Some((upper, _)) => Bound::Excluded(upper.value().to_vec()),
            None => Bound::Unbounded,
        }
    } else {
        Bound::Unbounded
    };
    let first = match after {
        Some(fence) => Bound::Excluded(fence),
        None => first.as_deref().map_or(Bound::Unbounded, Bound::Included),
    };
    let pages = table.range::<&[u8]>((first, last.as_ref().map(Vec::as_slice)))?;
    Ok(Box::new(Cursor {
        stream: false,
        pages,
        lengths: None,
        kind,
        start,
        end,
        head: None,
        tail: None,
    }))
}
fn source_rows<K: Key + 'static>(
    read: &ReadTransaction,
    source: &str,
    kind: u8,
) -> Result<Rows<'static, K, Bytes>> {
    let (a, b) = limits(source);
    let pages = read
        .open_table(def(kind))?
        .range(a.as_slice()..b.as_slice())?;
    Ok(Rows::Leaf(Box::new(Cursor {
        stream: false,
        pages,
        lengths: None,
        kind,
        start: None,
        end: None,
        head: None,
        tail: None,
    })))
}
fn get<'a, K: Key + 'static, V: Value + 'static>(
    table: &impl ReadableTable<Bytes, Bytes>,
    kind: u8,
    key: K::SelfType<'_>,
    hints: Option<&OnceLock<Box<PageHints>>>,
) -> Result<Option<Guard<'a, V>>> {
    let raw = K::as_bytes(&key);
    let lower = fence(kind, raw.as_ref(), &[]);
    let Some((upper, data)) = table.range(lower.as_slice()..)?.next().transpose()? else {
        return Ok(None);
    };
    if !same_source(upper.value(), &lower)? {
        return Ok(None);
    }
    let run = page(kind, upper.value(), data.value())?;
    if kind == TEXT
        && let Some(hints) = hints
    {
        hints
            .get_or_init(Default::default)
            .remember(upper.value(), &run);
    }
    let i = seek::<K>(&run, raw.as_ref(), false);
    Ok(
        (i < run.len() && K::compare(run.key(i), raw.as_ref()).is_eq())
            .then(|| Guard::Leaf(run, i, false)),
    )
}

// A hint belongs to a single immutable table. Weak pointers keep the
// decoded data subject to the shared page budget. Lookups never queue behind
// a writer or access redb on the async thread.
type Hints = std::collections::BTreeMap<Box<[u8]>, std::sync::Weak<Run>>;
#[derive(Default)]
struct PageHints {
    pages: std::sync::RwLock<Hints>,
}
impl PageHints {
    fn remember(&self, upper: &[u8], run: &Arc<Run>) {
        if upper.len() > 256 {
            return;
        }
        // Nearly every call finds its own page here. Do not take the write
        // lock for it, since that turns concurrent readers away.
        let known = |pages: &Hints| {
            pages
                .get(upper)
                .is_some_and(|page| std::ptr::eq(page.as_ptr(), Arc::as_ptr(run)))
        };
        if self.pages.try_read().is_ok_and(|pages| known(&pages)) {
            return;
        }
        let Ok(mut pages) = self.pages.try_write() else {
            return;
        };
        if let Some(entry) = pages.get_mut(upper) {
            *entry = Arc::downgrade(run);
            return;
        }
        if pages.len() >= 128 {
            pages.retain(|_, page| page.strong_count() > 0);
        }
        if pages.len() >= 128 {
            pages.pop_first();
        }
        pages.insert(upper.into(), Arc::downgrade(run));
    }

    fn candidate(&self, kind: u8, raw: &[u8]) -> Option<Arc<Run>> {
        let first = fence(kind, raw, &[]);
        let pages = self.pages.try_read().ok()?;
        let bounds = (Bound::Included(first.as_slice()), Bound::Unbounded);
        pages.range::<[u8], _>(bounds).next()?.1.upgrade()
    }

    fn prefixes(&self, key: Identity<'_>) -> Option<Vec<String>> {
        let raw = IdentityKey::as_bytes(&key);
        let run = self.candidate(ORIGIN, raw.as_ref())?;
        let rows = equal_range::<IdentityKey>(&run, raw.as_ref());
        // Require a strictly smaller AND a strictly larger key on the
        // same page. This also proves an empty result between neighbours.
        // Boundary origins can span more than one page.
        if rows.start == 0 || rows.end == run.len() || rows.len() > 32 {
            return None;
        }
        let mut prefixes = Vec::with_capacity(rows.len());
        for i in rows {
            let value = run.value(i);
            if value.len() > 64 {
                return None;
            }
            prefixes.push(std::str::from_utf8(value).ok()?.to_ascii_lowercase());
        }
        Some(prefixes)
    }
}

pub(crate) struct Read {
    table: redb::ReadOnlyTable<Bytes, Bytes>,
    kind: u8,
    lengths: OnceLock<Box<Mutex<LengthPages>>>,
    hints: OnceLock<Box<PageHints>>,
    points: OnceLock<Box<Mutex<sparse::Points>>>,
    absent: OnceLock<Box<sparse::Digests>>,
}
impl Read {
    pub(super) fn open(read: &ReadTransaction, name: &str) -> Result<Self> {
        let kind = kind_for(name);
        Ok(Self {
            table: read.open_table(def(kind))?,
            kind,
            lengths: OnceLock::new(),
            hints: OnceLock::new(),
            points: OnceLock::new(),
            absent: OnceLock::new(),
        })
    }
    pub(super) fn get<'a, K: Key + 'static, V: Value + 'static>(
        &self,
        key: K::SelfType<'_>,
    ) -> Result<Option<Guard<'a, V>>> {
        get::<K, V>(&self.table, self.kind, key, Some(&self.hints))
    }
    pub(super) fn range<'b, K: Key + 'static, V: Value + 'static>(
        &self,
        bounds: impl RangeBounds<K::SelfType<'b>> + 'b,
    ) -> Result<Rows<'_, K, V>> {
        Ok(Rows::Leaf(cursor::<K>(&self.table, self.kind, bounds)?))
    }
    pub(super) fn object_lengths<'b>(
        &self,
        bounds: impl RangeBounds<Identity<'b>> + 'b,
    ) -> Result<Rows<'_, IdentityKey, u32>> {
        ensure!(self.kind == TEXT, "lengths require the object table");
        let cache = self.lengths.get_or_init(Default::default);
        if let (Bound::Included(low), Bound::Excluded(high)) =
            (bounds.start_bound(), bounds.end_bound())
        {
            let low = IdentityKey::as_bytes(low);
            let high = IdentityKey::as_bytes(high);
            if let Some(run) = LengthPages::covering(cache, low.as_ref(), high.as_ref()) {
                let start = seek::<IdentityKey>(&run, low.as_ref(), false);
                let end = seek::<IdentityKey>(&run, high.as_ref(), false);
                return Ok(Rows::Page(run, start..end));
            }
        }
        let mut rows = cursor::<IdentityKey>(&self.table, self.kind, bounds)?;
        rows.lengths = Some(cache);
        Ok(Rows::Leaf(rows))
    }
    pub(super) fn cached_text(&self, key: Identity<'_>) -> Option<Guard<'static, &'static str>> {
        if self.kind != TEXT {
            return None;
        }
        let raw = IdentityKey::as_bytes(&key);
        let run = self.hints.get()?.candidate(TEXT, raw.as_ref())?;
        let i = seek::<IdentityKey>(&run, raw.as_ref(), false);
        // The hint directory is sparse. Only an exact identity match proves
        // anything about this key, including at the edges of a page.
        (i < run.len()
            && run.value(i).len() <= 4096
            && IdentityKey::compare(run.key(i), raw.as_ref()).is_eq())
        .then(|| {
            // A sparse hint can name a neighbour. Only keep pages that answer.
            run.touch();
            Guard::Leaf(run, i, false)
        })
    }
    pub(super) fn cached_prefixes(&self, key: Identity<'_>) -> Option<Vec<String>> {
        self.hints.get()?.prefixes(key)
    }
    pub(super) fn values<K: Key + 'static>(&self, key: K::SelfType<'_>) -> Result<Values<'_>> {
        let raw = K::as_bytes(&key);
        let first = fence(self.kind, raw.as_ref(), &[]);
        let Some((upper, data)) = self.table.range(first.as_slice()..)?.next().transpose()? else {
            return Ok(Values::Empty);
        };
        if !same_source(upper.value(), &first)? {
            return Ok(Values::Empty);
        }
        // A fence contains the complete terminated key followed by the
        // value. Only a leaf ending in this very key can have more matches
        // in the next leaf. Keep the double-ended cursor for that case.
        if !upper.value().starts_with(&first) {
            let run = page(self.kind, upper.value(), data.value())?;
            if self.kind == ORIGIN {
                self.hints
                    .get_or_init(Default::default)
                    .remember(upper.value(), &run);
            }
            let rows = equal_range::<K>(&run, raw.as_ref());
            return Ok(Values::Page(run, rows));
        }
        let lower = K::from_bytes(raw.as_ref());
        let upper = K::from_bytes(raw.as_ref());
        Ok(Values::Leaf(cursor::<K>(
            &self.table,
            self.kind,
            lower..=upper,
        )?))
    }
    /// The stored pages, still compressed, which hold the keys of one source
    /// from `low` up to `high`.
    pub(super) fn pages<'b>(
        &self,
        low: <InverseKey as Value>::SelfType<'b>,
        high: <InverseKey as Value>::SelfType<'b>,
        mut visit: impl FnMut(&[u8], &[u8]) -> Result<()>,
    ) -> Result<()> {
        ensure!(
            self.kind == INVERSE_IDX,
            "name pages require the inverse index"
        );
        let low = fence(self.kind, InverseKey::as_bytes(&low).as_ref(), &[]);
        let high = fence(self.kind, InverseKey::as_bytes(&high).as_ref(), &[]);
        for entry in self.table.range(low.as_slice()..)? {
            let (upper, data) = entry?;
            if !same_source(upper.value(), &low)? {
                break;
            }
            visit(upper.value(), data.value())?;
            if upper.value() >= high.as_slice() {
                break;
            }
        }
        Ok(())
    }
    pub(super) fn len(&self) -> Result<u64> {
        let mut count = 0;
        for entry in self.table.iter()? {
            let (_, v) = entry?;
            count += get_size(&mut v.value())? as u64;
        }
        Ok(count)
    }
}
fn kind_for(name: &str) -> u8 {
    definitions()
        .iter()
        .position(|t| t.name() == name)
        .expect("unknown compact table") as u8
}

pub(super) struct Writer<'a> {
    pages: Pages<'a>,
    kind: u8,
}
impl<'a> Writer<'a> {
    fn open(write: &'a WriteTransaction, name: &str) -> Result<Self> {
        let kind = kind_for(name);
        Ok(Self {
            pages: write.open_table(def(kind))?,
            kind,
        })
    }
    fn clear(&mut self, source: &str) -> Result<()> {
        let (a, b) = limits(source);
        self.pages
            .retain_in(a.as_slice()..b.as_slice(), |_, _| false)?;
        Ok(())
    }
    fn edit<K: Key + 'static, V: Value + 'static>(
        &mut self,
        key: K::SelfType<'_>,
        value: &[u8],
        delete: bool,
    ) -> Result<Option<Guard<'static, V>>> {
        let kind = self.kind;
        let raw = K::as_bytes(&key);
        let k = raw.as_ref();
        let lower = fence(kind, k, value);
        let (first, after) = limits(source_of(&lower)?);
        let existing = {
            let next = self
                .pages
                .range(lower.as_slice()..after.as_slice())?
                .next()
                .transpose()?;
            let item = match next {
                Some(row) => Some(row),
                None if delete => return Ok(None),
                None => self
                    .pages
                    .range(first.as_slice()..after.as_slice())?
                    .next_back()
                    .transpose()?,
            };
            item.map(|(upper, data)| -> Result<_> {
                Ok((
                    upper.value().to_vec(),
                    page(kind, upper.value(), data.value())?,
                ))
            })
            .transpose()?
        };
        let Some((old, run)) = existing else {
            let mut encoder = Encoder::default();
            encoder.push(kind, k, value)?;
            encoder.flush(&mut self.pages, kind, &mut zstd::bulk::Compressor::new(1)?)?;
            return Ok(None);
        };
        let compare = |i| {
            K::compare(run.key(i), k).then_with(|| {
                if multi(kind) {
                    run.value(i).cmp(value)
                } else {
                    Ordering::Equal
                }
            })
        };
        let mut pos = seek::<K>(&run, k, false);
        if multi(kind) {
            let mut end = seek::<K>(&run, k, true);
            while pos < end {
                let mid = (pos + end) / 2;
                if run.value(mid) < value {
                    pos = mid + 1;
                } else {
                    end = mid;
                }
            }
        }
        let found = pos < run.len() && compare(pos).is_eq();
        let previous = found.then(|| Guard::Leaf(run.clone(), pos, false));
        if (delete && !found) || (!delete && found && run.value(pos) == value) {
            return Ok(previous);
        }
        // Leave headroom on both halves after a split. Repeated inserts at
        // the start of a full leaf must not create a series of one-row tails.
        let removed = if found {
            run.key(pos).len() + run.value(pos).len()
        } else {
            0
        };
        let added = if delete { 0 } else { k.len() + value.len() };
        let bytes = run.data_len() - removed + added;
        let split = if bytes > TARGET + TARGET / 4 {
            bytes.div_ceil(2)
        } else {
            usize::MAX
        };
        self.pages.remove(old.as_slice())?;
        let mut compressor = zstd::bulk::Compressor::new(1)?;
        let mut encoder = Encoder::default();
        for i in 0..=run.len() {
            if i == pos && !delete {
                encoder.push(kind, k, value)?;
            }
            if i < run.len() && !(i == pos && found) {
                encoder.push(kind, run.key(i), run.value(i))?;
            }
            if encoder.bytes >= split {
                encoder.flush(&mut self.pages, kind, &mut compressor)?;
            }
        }
        encoder.flush(&mut self.pages, kind, &mut compressor)?;
        Ok(previous)
    }
}
pub(super) enum WriteTable<'a, K: Key + 'static, V: Value + 'static> {
    Native(Table<'a, K, V>),
    Leaf(Writer<'a>),
}
impl<'a, K: Key + 'static, V: Value + 'static> WriteTable<'a, K, V> {
    pub(super) fn open(write: &'a WriteTransaction, t: TableDefinition<'_, K, V>) -> Result<Self> {
        Ok(if writable(write)? {
            Self::Leaf(Writer::open(write, t.name())?)
        } else {
            Self::Native(write.open_table(t)?)
        })
    }
    pub(super) fn get(&self, k: K::SelfType<'_>) -> Result<Option<Guard<'_, V>>> {
        match self {
            Self::Native(t) => Ok(t.get(k)?.map(Guard::Native)),
            Self::Leaf(t) => get::<K, V>(&t.pages, t.kind, k, None),
        }
    }
    pub(super) fn range<'b>(
        &self,
        bounds: impl RangeBounds<K::SelfType<'b>> + 'b,
    ) -> Result<Rows<'_, K, V>> {
        match self {
            Self::Native(t) => Ok(Rows::Native(t.range(bounds)?)),
            Self::Leaf(t) => Ok(Rows::Leaf(cursor::<K>(&t.pages, t.kind, bounds)?)),
        }
    }
    pub(super) fn insert(
        &mut self,
        k: K::SelfType<'_>,
        v: V::SelfType<'_>,
    ) -> Result<Option<Guard<'_, V>>> {
        match self {
            Self::Native(t) => Ok(t.insert(k, v)?.map(Guard::Native)),
            Self::Leaf(t) => t.edit::<K, V>(k, V::as_bytes(&v).as_ref(), false),
        }
    }
    pub(super) fn remove(&mut self, k: K::SelfType<'_>) -> Result<Option<Guard<'_, V>>> {
        match self {
            Self::Native(t) => Ok(t.remove(k)?.map(Guard::Native)),
            Self::Leaf(t) => t.edit::<K, V>(k, &[], true),
        }
    }
    pub(super) fn clear(&mut self, source: &str) -> Result<()> {
        match self {
            Self::Native(_) => anyhow::bail!("expected compact table"),
            Self::Leaf(w) => w.clear(source),
        }
    }
}
impl ObjectLookup for ObjectWriteTable<'_> {
    fn text_at(&self, id: Identity<'_>) -> Result<Option<Guard<'_, &'static str>>> {
        self.get(id)
    }
}
pub(super) enum WriteMulti<'a, K: Key + 'static> {
    Native(MultimapTable<'a, K, &'static str>),
    Leaf(Writer<'a>),
}
impl<'a, K: Key + 'static> WriteMulti<'a, K> {
    pub(super) fn open(
        write: &'a WriteTransaction,
        t: MultimapTableDefinition<'_, K, &'static str>,
    ) -> Result<Self> {
        Ok(if writable(write)? {
            Self::Leaf(Writer::open(write, t.name())?)
        } else {
            Self::Native(write.open_multimap_table(t)?)
        })
    }
    pub(super) fn insert(&mut self, k: K::SelfType<'_>, v: &str) -> Result<bool> {
        match self {
            Self::Native(t) => Ok(t.insert(k, v)?),
            Self::Leaf(t) => Ok(t.edit::<K, Bytes>(k, v.as_bytes(), false)?.is_some()),
        }
    }
    pub(super) fn remove(&mut self, k: K::SelfType<'_>, v: &str) -> Result<bool> {
        match self {
            Self::Native(t) => Ok(t.remove(k, v)?),
            Self::Leaf(t) => Ok(t.edit::<K, Bytes>(k, v.as_bytes(), true)?.is_some()),
        }
    }
    pub(super) fn clear(&mut self, source: &str) -> Result<()> {
        match self {
            Self::Native(_) => anyhow::bail!("expected compact multimap"),
            Self::Leaf(w) => w.clear(source),
        }
    }
}
pub(super) fn read_table<K: Key + 'static, V: Value + 'static>(
    read: &ReadTransaction,
    t: TableDefinition<'_, K, V>,
) -> Result<ReadTable<K, V>> {
    Ok(if detected(read)? {
        ReadTable::Leaf(Read::open(read, t.name())?)
    } else {
        ReadTable::Native(read.open_table(t)?)
    })
}
pub(super) fn read_multi<K: Key + 'static>(
    read: &ReadTransaction,
    t: MultimapTableDefinition<'_, K, &'static str>,
) -> Result<ReadMulti<K>> {
    Ok(if detected(read)? {
        ReadMulti::Leaf(Read::open(read, t.name())?)
    } else {
        ReadMulti::Native(read.open_multimap_table(t)?)
    })
}

// Re-derive the complete set of indexes one source at a time. Ordered merge
// verification also detects dangling and duplicate entries without doing a
// random page decompression per inverse attribute on a full registry.
pub(super) fn verify(read: &ReadTransaction, cancel: Option<&AtomicBool>) -> Result<u64> {
    use std::collections::{BTreeMap, BTreeSet};
    let mut required = BTreeSet::new();
    let mut declared = BTreeMap::new();
    for row in read.open_table(CLASS_COUNTS)?.iter()? {
        let (id, count) = row?;
        let (source, class) = id.value();
        ensure!(
            canonical_source(source)? == source && !class.is_empty() && count.value() > 0,
            "invalid compact class count"
        );
        required.insert(source.to_owned());
        declared.insert((source.to_owned(), class.to_owned()), count.value());
    }
    for t in definitions() {
        for page in read.open_table(t)?.iter()? {
            maintenance::check_cancelled(cancel)?;
            let (upper, _) = page?;
            ensure!(
                required.contains(source_of(upper.value())?),
                "unexpected source in compact index"
            );
        }
    }
    object_times::verify_defaults(read)?;
    let times = object_times::read(read)?;
    let mut times = times
        .as_ref()
        .map(|t| t.iter())
        .transpose()?
        .into_iter()
        .flatten();
    let mut next_time = times.next().transpose()?;
    let mut total = 0;
    for source in required {
        let mut prev = None;
        let rows = source_rows::<IdentityKey>(read, &source, TEXT)?.map(|row| -> Result<_> {
            maintenance::check_cancelled(cancel)?;
            let (identity, value) = row?;
            let (s, class, key) = identity.value();
            if let Some((k, t)) = &next_time
                && k.value() == (s, class, key)
            {
                object_times::validate(t.value())?;
                next_time = times.next().transpose()?;
            }
            let id = (class.to_owned(), key.to_owned());
            ensure!(
                prev.as_ref().is_none_or(|p| p < &id),
                "unordered compact object table"
            );
            let n = declared
                .get_mut(&(source.clone(), class.to_owned()))
                .context("missing compact class count")?;
            *n = n.checked_sub(1).context("wrong compact class count")?;
            prev = Some(id);
            total += 1;
            let parsed =
                crate::rpsl::parse_snapshot_owned(std::str::from_utf8(value.value())?.to_owned())
                    .map_err(anyhow::Error::msg)?;
            ensure!(
                (
                    parsed.source.as_str(),
                    parsed.class.as_str(),
                    parsed.key.as_str()
                ) == (s, class, key),
                "compact object identity mismatch"
            );
            Ok(SnapshotRecord::from(parsed))
        });
        builder::verify(read, &source, rows, cancel)?;
    }
    ensure!(
        next_time.is_none(),
        "timestamp points to a missing registry object"
    );
    ensure!(
        declared.values().all(|n| *n == 0),
        "incorrect compact class counts"
    );
    Ok(total)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compact_target_allows_for_allocation_rounding_and_outliers() {
        assert_eq!(next_leaf_target(0, 0), TARGET);
        assert_eq!(next_leaf_target(TARGET * 2, 1000), TARGET);
        assert_eq!(next_leaf_target(TARGET, 512), 192 << 10);
        for logical in [72 << 10, TARGET, 192 << 10] {
            for stored in [1, 4096, 8193, 16384, 32000, 100000] {
                let next = next_leaf_target(logical, stored);
                assert!((72 << 10..=192 << 10).contains(&next));
            }
        }
        assert!(next_leaf_target(TARGET, 16 * 1024 + 1) < TARGET);
    }

    #[test]
    fn hinted_pages_get_one_more_pass_before_eviction() {
        let mut shard = Shard::default();
        let entry = |id: u8| Cached {
            kind: TEXT,
            upper: Box::new([id]),
            data: Box::new([id]),
            run: Arc::new(Run::with_page_capacity(1, SHARD_BYTES / 4)),
        };
        let held = |shard: &Shard| shard.entries.iter().map(|e| e.data[0]).collect::<Vec<_>>();
        shard.insert(entry(1)).touch();
        shard.insert(entry(2));
        shard.insert(entry(3));
        shard.insert(entry(4));
        assert_eq!(held(&shard), [4, 1, 3]);
        shard.insert(entry(5));
        assert_eq!(held(&shard), [5, 4, 1]);
        // The byte budget still holds when every page was used.
        for cached in &shard.entries {
            cached.run.touch();
        }
        shard.insert(entry(6));
        assert_eq!(shard.entries.len(), 3);
        assert_eq!(shard.entries[0].data[0], 6);
        assert!(shard.bytes <= SHARD_BYTES);
    }

    #[test]
    fn hints_replace_dead_pages_before_live_ones() {
        let hints = PageHints::default();
        let live = Arc::new(Run::default());
        hints.remember(&[0], &live);
        for id in 1..128 {
            hints.remember(&[id], &Arc::new(Run::default()));
        }
        assert_eq!(hints.pages.read().unwrap().len(), 128);
        {
            // A page that is already listed never needs the write lock.
            let _reader = hints.pages.read().unwrap();
            hints.remember(&[0], &live);
        }
        hints.remember(&[200], &live);
        let pages = hints.pages.read().unwrap();
        let kept: Vec<_> = pages.keys().map(|key| key[0]).collect();
        assert_eq!(kept, [0, 200]);
    }

    #[test]
    fn shared_pages_check_fence_payload_and_kind_and_evict_by_bytes() {
        let mut shard = Shard::default();
        let entry = |byte| Cached {
            kind: TEXT,
            upper: b"fence".as_slice().into(),
            data: Box::new([byte]),
            run: Arc::new(Run::with_page_capacity(1, SHARD_BYTES / 3)),
        };
        let first = shard.insert(entry(1));
        assert!(shard.lookup(ORIGIN, b"fence", &[1]).is_none());
        assert!(shard.lookup(TEXT, b"other", &[1]).is_none());
        assert!(shard.lookup(TEXT, b"fence", &[2]).is_none());
        shard.insert(entry(2));
        // A second worker finishing a decode reuses the existing entry.
        assert!(Arc::ptr_eq(&first, &shard.insert(entry(1))));
        assert_eq!(shard.entries.len(), 2);
        shard.insert(entry(3));
        assert!(shard.bytes <= SHARD_BYTES);
        assert_eq!(shard.entries.len(), 2);
        assert!(shard.lookup(TEXT, b"fence", &[2]).is_none());
        assert!(Arc::ptr_eq(
            &first,
            &shard.lookup(TEXT, b"fence", &[1]).unwrap()
        ));
    }

    #[test]
    fn projected_ranges_do_not_skip_uncached_pages() -> Result<()> {
        let db = Database::builder().create_with_backend(redb::backends::InMemoryBackend::new())?;
        let id = |n| {
            (
                "TEST",
                "route",
                match n {
                    0 => "192.0.2.0/24AS1",
                    1 => "192.0.2.0/24AS2",
                    2 => "192.0.2.0/24AS3",
                    3 => "192.0.2.0/24AS4",
                    _ => "192.0.2.0/24AS5",
                },
            )
        };
        let write = db.begin_write()?;
        for part in [0..2, 2..5] {
            let mut sink = LeafSink::new(&write, TEXT)?;
            for i in part {
                sink.push(IdentityKey::as_bytes(&id(i)).as_ref(), &b"hello"[..=i])?;
            }
            sink.finish()?;
        }
        write.commit()?;
        let table = Read::open(&db.begin_read()?, OBJECTS.name())?;
        let lengths = |low, high| -> Result<Vec<u32>> {
            table
                .object_lengths(id(low)..id(high))?
                .map(|row| Ok(row?.1.value()))
                .collect()
        };
        assert_eq!(lengths(2, 4)?, [3, 4]);
        let mut hits = table.object_lengths(id(2)..id(4))?;
        assert!(matches!(hits, Rows::Page(..)));
        assert_eq!(hits.next_back().unwrap()?.1.value(), 4);
        assert_eq!(hits.next().unwrap()?.1.value(), 3);
        assert!(hits.next_back().is_none());
        assert_eq!(lengths(0, 4)?, [1, 2, 3, 4]);
        assert_eq!(lengths(1, 4)?, [2, 3, 4]);
        assert!(lengths(1, 1)?.is_empty());
        Ok(())
    }

    #[test]
    fn object_length_pages_are_snapshot_local_and_validate_text() -> Result<()> {
        let db = Database::builder().create_with_backend(redb::backends::InMemoryBackend::new())?;
        let id = ("TEST", "route", "192.0.2.0/24AS64496");
        let raw = IdentityKey::as_bytes(&id);
        let upper = fence(TEXT, raw.as_ref(), &[]);
        let publish = |body: &[u8]| -> Result<()> {
            let w = db.begin_write()?;
            w.open_table(def(TEXT))?.remove(upper.as_slice())?;
            let mut sink = LeafSink::new(&w, TEXT)?;
            sink.push(raw.as_ref(), body)?;
            sink.finish()?;
            w.commit()?;
            Ok(())
        };
        let length = |table: &Read| -> Result<u32> {
            let mut rows = table.object_lengths(id..=id)?;
            let (identity, n) = rows.next_back().unwrap()?;
            assert_eq!(identity.value(), id);
            assert!(rows.next().is_none());
            Ok(n.value())
        };
        publish(b"first")?;
        let old = Read::open(&db.begin_read()?, OBJECTS.name())?;
        assert_eq!(length(&old)?, 5);
        assert_eq!(length(&old)?, 5);
        let cache = old.lengths.get().unwrap();
        assert_eq!(cache.lock().unwrap().runs.len(), 1);
        publish("updated ✓".as_bytes())?;
        let new = Read::open(&db.begin_read()?, OBJECTS.name())?;
        assert_eq!(length(&new)? as usize, "updated ✓".len());
        assert_eq!(length(&old)?, 5);
        assert_eq!(old.get::<IdentityKey, &str>(id)?.unwrap().value(), "first");
        publish(b"invalid \xff")?;
        let bad = Read::open(&db.begin_read()?, OBJECTS.name())?;
        assert!(length(&bad).is_err());
        assert!(bad.lengths.get().unwrap().lock().unwrap().runs.is_empty());
        Ok(())
    }

    #[test]
    fn source_boundaries_avoid_decoding_unrelated_leaves() -> Result<()> {
        let db = Database::builder().create_with_backend(redb::backends::InMemoryBackend::new())?;
        let w = db.begin_write()?;
        let mut exact = LeafSink::new(&w, EXACT_IDX)?;
        for (key, class) in [
            ("A", "person"),
            ("A", "role"),
            ("A\0", "aut-num"),
            ("Z", "role"),
        ] {
            exact.push(
                ExactKey::as_bytes(&("TEST", key)).as_ref(),
                class.as_bytes(),
            )?;
        }
        exact.finish()?;
        // A bad page in TEST2 must fail if read, but a miss in TEST must
        // not touch it. This includes the NUL sentinel for whole sources.
        let bad = fence(
            EXACT_IDX,
            ExactKey::as_bytes(&("TEST2", "Z")).as_ref(),
            b"role",
        );
        w.open_table(def(EXACT_IDX))?
            .insert(bad.as_slice(), b"".as_slice())?;
        let bad = fence(
            TEXT,
            IdentityKey::as_bytes(&("TEST2", "role", "Z")).as_ref(),
            &[],
        );
        w.open_table(def(TEXT))?
            .insert(bad.as_slice(), b"".as_slice())?;
        w.commit()?;
        let r = db.begin_read()?;
        let exact = Read::open(&r, EXACT.name())?;
        let mut both = exact.values::<ExactKey>(("TEST", "A"))?;
        assert_eq!(both.size_hint(), (2, Some(2)));
        assert_eq!(both.next_back().unwrap()?.value(), "role");
        assert_eq!(both.next().unwrap()?.value(), "person");
        assert!(both.next().is_none() && both.next_back().is_none());
        assert_eq!(
            exact
                .values::<ExactKey>(("TEST", "A\0"))?
                .next()
                .unwrap()?
                .value(),
            "aut-num"
        );
        assert!(exact.values::<ExactKey>(("TEST", "B"))?.next().is_none());
        assert!(
            exact
                .values::<ExactKey>(("TEST", "ZZ"))?
                .next_back()
                .is_none()
        );
        let mut last = exact.values::<ExactKey>(("TEST", "Z"))?;
        assert_eq!(last.next_back().unwrap()?.value(), "role");
        assert!(last.next().is_none());
        let objects = Read::open(&r, OBJECTS.name())?;
        assert!(
            objects
                .get::<IdentityKey, &str>(("TEST", "role", "Z"))?
                .is_none()
        );
        assert!(
            objects
                .get::<IdentityKey, &str>(("TEST2", "role", "Z"))
                .is_err()
        );
        let mut rows = objects.range::<IdentityKey, &str>(("TEST", "", "")..("TEST\0", "", ""))?;
        assert!(rows.next_back().is_none() && rows.next().is_none());
        Ok(())
    }

    #[test]
    fn empty_layout_is_pinned_and_never_overwrites_data() -> Result<()> {
        use sha2::{Digest, Sha256};
        use std::io::Read;
        let mut image = Vec::new();
        flate2::read::GzDecoder::new(&include_bytes!("empty-layout.gz")[..])
            .read_to_end(&mut image)?;
        assert_eq!(
            Sha256::digest(&image)
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect::<String>(),
            "b3ae3219fb58a89ea5572977f30899c55539a20436199001a8e8b5a2f149bcde"
        );
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("layout.redb");
        drop(Store::open_compact(&path)?);
        let original = std::fs::read(&path)?;
        assert!(original.len() < 1024 * 1024);
        let file = std::fs::File::options()
            .read(true)
            .write(true)
            .open(&path)?;
        assert!(Store::create_compact(file, 1024 * 1024).is_err());
        assert_eq!(std::fs::read(&path)?, original);
        let reopened = Store::open_existing_with_cache(&path, 1024 * 1024)?;
        assert!(reopened.is_compact());
        assert_eq!(reopened.verify()?, 0);
        Ok(())
    }

    #[test]
    fn short_and_binary_fields_round_trip_and_reject_bad_prefixes() -> Result<()> {
        for key in [true, false] {
            let mut prev = vec![];
            let mut decoded = vec![];
            for value in [
                b"longer\0".as_slice(),
                b"ab",
                b"ab",
                b"\xff",
                b"\x00",
                b"",
                b"ab\0c",
                b"ab\0d",
            ] {
                let mut raw = vec![];
                encode_field(&mut raw, &mut prev, value, key);
                let mut input = &raw[..];
                decode_field(&mut input, &mut decoded)?;
                assert!(input.is_empty());
                assert_eq!(decoded, value);
                raw.pop();
                assert!(decode_field(&mut &raw[..], &mut decoded).is_err());
            }
            assert!(decode_field(&mut &[250, 1, 0][..], &mut decoded).is_err());
        }
        Ok(())
    }

    #[test]
    fn large_origin_streams_both_ways_and_preserves_old_views() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("origins.redb");
        let db = Store::open_compact(&path)?;
        let id = ("TEST", "route", "AS64496");
        let w = db.db.begin_write()?;
        let mut sink = LeafSink::new(&w, ORIGIN)?;
        let raw = IdentityKey::as_bytes(&id);
        for i in 0..16000 {
            sink.push(
                raw.as_ref(),
                format!("10.{:03}.{:03}.0/24", i / 256, i % 256).as_bytes(),
            )?;
        }
        sink.finish()?;
        w.commit()?;
        let old = db.db.begin_read()?;
        assert!(old.open_table(def(ORIGIN))?.len()? > 2);
        let original = db.origins_table(&old)?;
        let mut values = original.get(id)?;
        let w = db.db.begin_write()?;
        {
            let mut changes = WriteMulti::open(&w, ORIGINS)?;
            assert!(changes.remove(id, "10.000.000.0/24")?);
            assert!(changes.remove(id, "10.015.127.0/24")?);
            assert!(!changes.remove(id, "10.015.127.0/24")?);
            assert!(!changes.insert(id, "192.0.2.0/24")?);
            assert!(changes.insert(id, "192.0.2.0/24")?);
            assert!(!changes.insert(("TEST", "route", "AS64500"), "198.51.100.0/24")?);
        }
        w.commit()?;
        let latest = db.origins_table(&db.db.begin_read()?)?;
        let rows = latest
            .get(id)?
            .map(|r| Ok(r?.value().to_owned()))
            .collect::<Result<Vec<_>>>()?;
        assert_eq!(rows.len(), 15999);
        assert_eq!(rows.first().unwrap(), "10.000.001.0/24");
        assert_eq!(rows.last().unwrap(), "192.0.2.0/24");
        assert!(rows.windows(2).all(|w| w[0] < w[1]));
        assert!(!rows.iter().any(|s| s == "10.015.127.0/24"));
        for i in 0..8000 {
            assert_eq!(
                values.next().unwrap()?.value(),
                format!("10.{:03}.{:03}.0/24", i / 256, i % 256)
            );
            let j = 15999 - i;
            assert_eq!(
                values.next_back().unwrap()?.value(),
                format!("10.{:03}.{:03}.0/24", j / 256, j % 256)
            );
        }
        assert!(values.next().is_none() && values.next_back().is_none());
        Ok(())
    }
}
