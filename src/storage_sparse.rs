//! A point lookup over many sources can touch dozens of unrelated leaves.
//! Retain only the raw matching values in the immutable table reader. Visibility,
//! deduplication and limits are applied by the caller on every read, even hits.
use super::*;

const MAX_KEYS: usize = 2048;
const MAX_KEY: usize = 1024;
const TEXT_BYTES: usize = 512 * 1024;
const ORIGIN_BYTES: usize = 3 * 1024 * 1024;

#[derive(Default)]
pub(super) struct Points {
    rows: HashMap<Box<[u8]>, Arc<Run>>,
    bytes: usize,
}

impl Points {
    fn insert(&mut self, key: &[u8], run: Arc<Run>, limit: usize) {
        let bytes = key.len() + run.memory() + size_of::<Run>() + 64;
        if key.len() > MAX_KEY || bytes > limit || self.rows.contains_key(key) {
            return;
        }
        // One generation at a time. Also bound negative entries independently
        // of the payload size, without maintaining another copy of each key.
        if self.rows.len() >= MAX_KEYS || self.bytes + bytes > limit {
            self.rows.clear();
            self.bytes = 0;
        }
        self.rows.insert(key.into(), run);
        self.bytes += bytes;
    }
}

// A workload of new, absent keys otherwise expands one leaf per source for
// every lookup. Keep a sorted 32-bit digest of each distinct key of a leaf
// that this snapshot has already expanded and validated. A digest that is not
// listed proves the key absent. Anything else expands the leaf again, so a
// collision costs time, never correctness. The fence identifies one leaf of
// one immutable table. The next commit starts from an empty reader.
//
// The budget holds about 900 leaves of 550 keys. A leaf whose digest was
// evicted is expanded again when it is next asked, so misses spread evenly
// over more leaves than fit are not bounded to one expansion per leaf.
const DIGEST_PAGES: usize = 4096;
const DIGEST_BYTES: usize = 2 << 20;

struct Digest {
    keys: Box<[u32]>,
    // Set by lookups under the shared lock, cleared by eviction.
    used: AtomicBool,
}

struct DigestPages {
    pages: HashMap<Arc<[u8]>, Digest>,
    order: VecDeque<Arc<[u8]>>,
    bytes: usize,
    limit: usize,
}

impl Default for DigestPages {
    fn default() -> Self {
        Self {
            pages: HashMap::new(),
            order: VecDeque::new(),
            bytes: 0,
            limit: DIGEST_BYTES,
        }
    }
}

impl DigestPages {
    fn cost(upper: &[u8], keys: usize) -> usize {
        2 * upper.len() + keys * size_of::<u32>() + 96
    }

    fn insert(&mut self, upper: &[u8], keys: Box<[u32]>) {
        let bytes = Self::cost(upper, keys.len());
        if bytes > self.limit / 8 || self.pages.contains_key(upper) {
            return;
        }
        // Second chance. A leaf that proved a miss since it was last
        // considered goes to the back of the queue once, so leaves that are
        // asked often outlive a scan over cold ones. Nobody can set a mark
        // while this holds the exclusive lock, so the queue is walked at
        // most twice.
        while self.bytes + bytes > self.limit || self.pages.len() >= DIGEST_PAGES {
            let old = self.order.pop_front().unwrap();
            if self.pages[&old].used.swap(false, AtomicOrdering::Relaxed) {
                self.order.push_back(old);
                continue;
            }
            let page = self.pages.remove(&old).unwrap();
            self.bytes -= Self::cost(&old, page.keys.len());
        }
        let upper: Arc<[u8]> = upper.into();
        self.bytes += bytes;
        self.order.push_back(upper.clone());
        let used = AtomicBool::new(false);
        self.pages.insert(upper, Digest { keys, used });
    }
}

#[derive(Default)]
pub(super) struct Digests {
    hash: RandomState,
    pages: std::sync::RwLock<DigestPages>,
}

impl Digests {
    #[cfg(test)]
    fn with_limit(limit: usize) -> Box<Self> {
        let digests = Box::<Self>::default();
        digests.pages.write().unwrap().limit = limit;
        digests
    }

    fn digest(&self, key: &[u8]) -> u32 {
        self.hash.hash_one(key) as u32
    }

    /// Whether the leaf is known, and if so whether it can hold the key.
    /// Only a lookup that could be spared an expansion counts as a use.
    fn find(&self, upper: &[u8], key: &[u8], lookup: bool) -> Option<bool> {
        let pages = self.pages.read().unwrap_or_else(|e| e.into_inner());
        let page = pages.pages.get(upper)?;
        // Readers share this line. Write it only when it changes.
        if lookup && !page.used.load(AtomicOrdering::Relaxed) {
            page.used.store(true, AtomicOrdering::Relaxed);
        }
        Some(page.keys.binary_search(&self.digest(key)).is_ok())
    }

    // Only a completely decoded and validated leaf reaches this point.
    fn remember(&self, upper: &[u8], run: &Run) {
        let mut keys = Vec::with_capacity(run.len());
        for i in 0..run.len() {
            if i == 0 || run.key(i) != run.key(i - 1) {
                keys.push(self.digest(run.key(i)));
            }
        }
        keys.sort_unstable();
        keys.dedup();
        // Never queue a reader behind another reader's bookkeeping.
        if let Ok(mut pages) = self.pages.try_write() {
            pages.insert(upper, keys.into());
        }
    }
}

impl Read {
    fn point(&self, raw: &[u8]) -> Option<Arc<Run>> {
        self.points.get()?.try_lock().ok()?.rows.get(raw).cloned()
    }

    fn remember_point(&self, raw: &[u8], run: Arc<Run>, limit: usize) {
        if let Ok(mut cache) = self.points.get_or_init(Default::default).try_lock() {
            cache.insert(raw, run, limit);
        }
    }

    /// Expand the only leaf that can hold the first row of this key, unless
    /// it is provably absent.
    fn leaf<K: Key>(&self, raw: &[u8]) -> Result<Option<Leaf>> {
        let lower = fence(self.kind, raw, &[]);
        let Some((upper, data)) = self.table.range(lower.as_slice()..)?.next().transpose()? else {
            return Ok(None);
        };
        // A leaf never straddles sources. The fence orders complete fields,
        // so a class or key boundary inside a source needs no special case.
        if !same_source(upper.value(), &lower)? {
            return Ok(None);
        }
        let digests = self.absent.get_or_init(Default::default);
        let known = digests.find(upper.value(), raw, true);
        if known == Some(false) {
            return Ok(None);
        }
        check_query_deadline()?;
        let page = Arc::new(decode::<K, false>(self.kind, upper.value(), data.value())?);
        if known.is_none() {
            digests.remember(upper.value(), &page);
        }
        Ok(Some(Leaf {
            page,
            more: upper.value().starts_with(&lower),
            upper: upper.value().to_vec(),
        }))
    }

    /// Whether the digest of this leaf now answers a miss of the key. It
    /// does not if the digest was not recorded, or lists the key by collision.
    fn proves_absent(&self, upper: &[u8], raw: &[u8]) -> bool {
        let digests = self.absent.get();
        digests.is_some_and(|digests| digests.find(upper, raw, false) == Some(false))
    }
}

struct Leaf {
    page: Arc<Run>,
    upper: Vec<u8>,
    // The leaf ends in the key. Only then can more of its rows follow.
    more: bool,
}

pub(in crate::storage) struct Objects<'a>(
    pub(in crate::storage) &'a ObjectReader,
    pub(in crate::storage) bool,
);

impl ObjectLookup for Objects<'_> {
    fn text_at(&self, id: Identity<'_>) -> Result<Option<Guard<'_, &'static str>>> {
        let (ReadTable::Leaf(reader), true) = (self.0, self.1) else {
            return self.0.get(id);
        };
        check_query_deadline()?;
        let key = IdentityKey::as_bytes(&id);
        let raw = key.as_ref();
        if let Some(run) = reader.point(raw) {
            return Ok((run.len() != 0).then(|| Guard::Leaf(run, 0, false)));
        }

        // A proven miss is cheap to prove again. Retaining it would only
        // displace values, which cost an expansion to recover.
        let Some(Leaf { page, upper, .. }) = reader.leaf::<IdentityKey>(raw)? else {
            return Ok(None);
        };
        let mut result = Run::default();
        let i = seek::<IdentityKey>(&page, raw, false);
        if i < page.len() && IdentityKey::compare(page.key(i), raw).is_eq() {
            if page.value(i).len() > 64 * 1024 {
                return Ok(Some(Guard::Leaf(page, i, false)));
            }
            result.push(&[], page.value(i))?;
        } else if reader.proves_absent(&upper, raw) {
            // The same holds for a miss that the expansion just made provable.
            return Ok(None);
        }
        let run = Arc::new(result);
        reader.remember_point(raw, run.clone(), TEXT_BYTES);
        Ok((run.len() != 0).then(|| Guard::Leaf(run, 0, false)))
    }
}

pub(in crate::storage) fn visit_origin(
    index: &OriginIndex,
    id: Identity<'_>,
    mut visit: impl FnMut(&str) -> Result<bool>,
) -> Result<bool> {
    let ReadMulti::Leaf(reader) = index else {
        for prefix in index.get(id)? {
            if visit(prefix?.value())? {
                return Ok(true);
            }
        }
        return Ok(false);
    };
    check_query_deadline()?;
    let key = IdentityKey::as_bytes(&id);
    let raw = key.as_ref();
    if let Some(run) = reader.point(raw) {
        for i in 0..run.len() {
            if visit(std::str::from_utf8(run.value(i))?)? {
                return Ok(true);
            }
        }
        return Ok(false);
    }

    let mut building = (raw.len() <= MAX_KEY).then(Run::default);
    let mut each = |prefix: &str| -> Result<bool> {
        if visit(prefix)? {
            // Early termination is never evidence of a complete range.
            building = None;
            return Ok(true);
        }
        if let Some(run) = &mut building {
            if run.memory() + prefix.len() > ORIGIN_BYTES / 2 {
                building = None;
            } else {
                run.push(&[], prefix.as_bytes())?;
            }
        }
        Ok(false)
    };
    let Some(leaf) = reader.leaf::<IdentityKey>(raw)? else {
        return Ok(false);
    };
    let mut stopped = false;
    for i in equal_range::<IdentityKey>(&leaf.page, raw) {
        if each(std::str::from_utf8(leaf.page.value(i))?)? {
            stopped = true;
            break;
        }
    }
    // The origin reaches the end of its first leaf. Stream the leaves after
    // it. The first one is already expanded and its digest recorded.
    if leaf.more && !stopped {
        let after = Some(leaf.upper.as_slice());
        let mut rows = cursor_after::<IdentityKey>(&reader.table, ORIGIN, id..=id, after)?;
        rows.stream = true;
        while let Some(row) = rows.next_value(false) {
            if each(row?.value())? {
                stopped = true;
                break;
            }
        }
    }
    if let Some(run) = building
        && (run.len() != 0 || !reader.proves_absent(&leaf.upper, raw))
    {
        reader.remember_point(raw, Arc::new(run), ORIGIN_BYTES);
    }
    Ok(stopped)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn misses_and_values_obey_both_bounds() {
        let mut points = Points::default();
        let empty = Arc::new(Run::default());
        for i in 0..=MAX_KEYS {
            points.insert(&i.to_be_bytes(), empty.clone(), TEXT_BYTES);
        }
        assert_eq!(points.rows.len(), 1);
        points.insert(&[0; MAX_KEY + 1], empty.clone(), TEXT_BYTES);
        assert_eq!(points.rows.len(), 1);
        points.insert(b"test", empty, 200);
        assert_eq!(points.rows.len(), 1);
        assert!(points.bytes <= 200);
    }

    #[test]
    fn digests_obey_page_and_byte_bounds_and_spare_used_leaves_once() {
        let mut pages = DigestPages::default();
        let fence = |i: usize| i.to_be_bytes();
        let exact = |pages: &DigestPages| {
            let costs = pages.pages.iter();
            let total: usize = costs.map(|(k, v)| DigestPages::cost(k, v.keys.len())).sum();
            assert_eq!(total, pages.bytes);
            assert_eq!(pages.pages.len(), pages.order.len());
            assert!(pages.bytes <= pages.limit && pages.pages.len() <= DIGEST_PAGES);
        };
        // Without lookups, leaves leave in arrival order.
        for i in 0..DIGEST_PAGES + 10 {
            pages.insert(&fence(i), Box::new([i as u32]));
            pages.insert(&fence(i), Box::new([0, 1]));
        }
        assert_eq!(pages.pages.len(), DIGEST_PAGES);
        assert!(!pages.pages.contains_key(&fence(9)[..]));
        assert_eq!(pages.pages[&fence(10)[..]].keys[..], [10]);
        exact(&pages);
        // A used leaf is passed over once, then leaves like any other.
        fn used(pages: &DigestPages, i: usize) -> &AtomicBool {
            &pages.pages[&i.to_be_bytes()[..]].used
        }
        used(&pages, 10).store(true, AtomicOrdering::Relaxed);
        used(&pages, 12).store(true, AtomicOrdering::Relaxed);
        for i in 0..3 {
            pages.insert(&fence(10_000 + i), Box::new([0]));
        }
        for (i, kept) in [
            (10, true),
            (11, false),
            (12, true),
            (13, false),
            (14, false),
        ] {
            assert_eq!(pages.pages.contains_key(&fence(i)[..]), kept, "{i}");
        }
        assert!(!used(&pages, 10).load(AtomicOrdering::Relaxed));
        for i in 0..DIGEST_PAGES - 5 {
            pages.insert(&fence(20_000 + i), Box::new([0]));
        }
        assert!(pages.pages.contains_key(&fence(10)[..]));
        pages.insert(&fence(30_000), Box::new([0]));
        assert!(!pages.pages.contains_key(&fence(10)[..]));
        assert!(pages.pages.contains_key(&fence(12)[..]));
        exact(&pages);
        // Even if every leaf is used, one insertion evicts and terminates.
        for page in pages.pages.values() {
            page.used.store(true, AtomicOrdering::Relaxed);
        }
        pages.insert(&fence(40_000), Box::new([0]));
        assert!(!pages.pages.contains_key(&fence(10_000)[..]));
        assert!(pages.pages.contains_key(&fence(12)[..]));
        assert!(pages.pages.contains_key(&fence(40_000)[..]));
        exact(&pages);

        let large = || vec![0; DIGEST_BYTES / 32 - 64].into_boxed_slice();
        for i in 0..32 {
            pages.insert(&[i], large());
            assert!(pages.bytes <= DIGEST_BYTES);
        }
        assert!(pages.pages.len() <= 9 && pages.pages.contains_key(&[31][..]));
        exact(&pages);
        let before = pages.bytes;
        pages.insert(b"oversized", vec![0; DIGEST_BYTES / 32].into());
        assert!(!pages.pages.contains_key(&b"oversized"[..]));
        assert_eq!(pages.bytes, before);
    }

    fn decodes() -> usize {
        DECODES.with(|n| n.get())
    }

    fn leaves(db: &Database, kind: u8, pages: &[&[(Identity<'_>, &str)]]) -> Result<()> {
        let write = db.begin_write()?;
        for page in pages {
            let mut sink = LeafSink::new(&write, kind)?;
            for (id, value) in *page {
                sink.push(IdentityKey::as_bytes(id).as_ref(), value.as_bytes())?;
            }
            sink.finish()?;
        }
        write.commit()?;
        Ok(())
    }

    #[test]
    fn absent_keys_follow_encoded_order_across_sources_classes_and_leaves() -> Result<()> {
        let db = Database::builder().create_with_backend(redb::backends::InMemoryBackend::new())?;
        let long = "L".repeat(MAX_KEY + 500);
        let large = "x".repeat(70 * 1024);
        let stored: &[&[(Identity<'_>, &str)]] = &[
            &[
                (("TES", "aut-num", "AS5"), "a"),
                (("TES", "route", "Z"), "b"),
            ],
            &[
                (("TEST", "aut-num", "AS1"), "c"),
                (("TEST", "aut-num", "AS3"), "d"),
                (("TEST", "aut-num", "AS5"), "e"),
            ],
            &[
                (("TEST", "aut-num", "AS7"), "f"),
                (("TEST", "aut-num", "AS7\0"), "g"),
                (("TEST", "aut-num", "AS9"), &large),
                (("TEST", "aut-num", &long), "h"),
            ],
            &[
                (("TEST", "aut-num\0", "AS2"), "i"),
                (("TEST", "route", ""), "j"),
                (("TEST", "route", "AS3"), "k"),
            ],
            &[(("TEST", "route", "AS4"), "l")],
        ];
        leaves(&db, TEXT, stored)?;
        // A bad page in the next source must fail if read. No miss in TEST
        // may reach it, even from a key after the last TEST leaf.
        let bad = IdentityKey::as_bytes(&("TEST2", "route", "Z"));
        let write = db.begin_write()?;
        write
            .open_table(def(TEXT))?
            .insert(fence(TEXT, bad.as_ref(), &[]).as_slice(), b"".as_slice())?;
        write.commit()?;

        let longer = format!("{long}L");
        let mut probes = Vec::new();
        for source in ["", "A", "TES", "TES\0", "TEST", "TEST1", "TESU"] {
            for class in ["", "aut-num", "aut-num\0", "aut-nun", "route", "route6"] {
                for key in [
                    "", "AS", "AS0", "AS1", "AS1\0", "AS2", "AS3", "AS4", "AS5", "AS6", "AS7",
                    "AS7\0", "AS7\0\0", "AS7\u{1}", "AS8", "AS9", "AS99", "Z", "ZZ", &long,
                    &longer,
                ] {
                    probes.push((source, class, key));
                }
            }
        }
        let expected = |id: &Identity<'_>| {
            let mut all = stored.iter().flat_map(|page| page.iter());
            all.find(|(stored, _)| stored == id).map(|(_, text)| *text)
        };
        assert_eq!(probes.iter().filter_map(expected).count(), 13);
        let mut random = probes.clone();
        let mut state = 7usize;
        for i in (1..random.len()).rev() {
            state = state
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            random.swap(i, (state >> 33) % (i + 1));
        }
        let reversed = probes.iter().rev().copied().collect::<Vec<_>>();
        for order in [&probes, &reversed, &random] {
            let reader = ReadTable::Leaf(Read::open(&db.begin_read()?, OBJECTS.name())?);
            let objects = Objects(&reader, true);
            let start = decodes();
            for id in order {
                let found = objects.text_at(*id)?;
                assert_eq!(
                    found.as_ref().map(|text| text.value()),
                    expected(id),
                    "{id:?}"
                );
            }
            // Each of the five leaves is expanded once to learn its keys and
            // once per stored key. No other miss expands anything.
            let first = decodes() - start;
            assert!((13..=18).contains(&first), "{first}");
            for id in order {
                let found = objects.text_at(*id)?;
                assert_eq!(
                    found.as_ref().map(|text| text.value()),
                    expected(id),
                    "{id:?}"
                );
            }
            // Neither the largest value nor the longest key is retained.
            assert_eq!(decodes() - start, first + 2);
            let digests = texts(&reader).absent.get().unwrap().pages.read().unwrap();
            assert_eq!(digests.pages.len(), 5);
            drop(digests);
            assert!(objects.text_at(("TEST2", "route", "A")).is_err());
        }
        Ok(())
    }

    #[test]
    fn origins_continue_across_leaves_and_never_cache_interrupted_scans() -> Result<()> {
        let db = Database::builder().create_with_backend(redb::backends::InMemoryBackend::new())?;
        fn id(origin: &str) -> Identity<'_> {
            ("TEST", "route", origin)
        }
        // AS2 ends exactly at a fence, then continues. AS4 fills its leaf.
        leaves(
            &db,
            ORIGIN,
            &[
                &[(id("AS1"), "10.0.1.0/24"), (id("AS2"), "10.0.2.0/24")],
                &[(id("AS2"), "10.0.3.0/24")],
                &[(id("AS2"), "10.0.4.0/24"), (id("AS4"), "10.0.5.0/24")],
                &[(id("AS4"), "10.0.6.0/24"), (id("AS4\0"), "10.0.7.0/24")],
                &[(("TEST", "route6", "AS1"), "2001:db8::/32")],
                &[(("TEST2", "route", "AS3"), "10.0.8.0/24")],
            ],
        )?;
        let reader = ReadMulti::Leaf(Read::open(&db.begin_read()?, ORIGINS.name())?);
        let ReadMulti::Leaf(read) = &reader else {
            unreachable!()
        };
        let all = |id: Identity<'_>| -> Result<Vec<String>> {
            let mut rows = Vec::new();
            let stopped = visit_origin(&reader, id, |prefix| {
                rows.push(prefix.to_owned());
                Ok(false)
            })?;
            assert!(!stopped);
            Ok(rows)
        };
        // A cancelled request and a full result buffer both stop early.
        let control = QueryControl::new(Duration::from_secs(60));
        let mut cancel = Some(control.cancel_on_drop());
        let interrupted = control.run(|| {
            visit_origin(&reader, id("AS2"), |_| {
                cancel.take();
                check_query_deadline()?;
                Ok(false)
            })
        });
        assert!(interrupted.unwrap_err().is::<QueryDeadlineExceeded>());
        assert!(control.run(|| all(id("AS3"))).is_err());
        let limited = visit_origin(&reader, id("AS2"), |_| Err(QueryScanLimit.into()));
        assert!(limited.unwrap_err().is::<QueryScanLimit>());
        assert!(visit_origin(&reader, id("AS2"), |_| Ok(true))?);
        assert!(visit_origin(&reader, id("AS4"), |prefix| Ok(
            prefix == "10.0.6.0/24"
        ))?);
        assert!(read.points.get().is_none());
        for _ in 0..2 {
            assert_eq!(
                all(id("AS2"))?,
                ["10.0.2.0/24", "10.0.3.0/24", "10.0.4.0/24"]
            );
            assert_eq!(all(id("AS4"))?, ["10.0.5.0/24", "10.0.6.0/24"]);
            assert_eq!(all(id("AS4\0"))?, ["10.0.7.0/24"]);
            assert_eq!(all(id("AS1"))?, ["10.0.1.0/24"]);
            assert_eq!(all(("TEST", "route6", "AS1"))?, ["2001:db8::/32"]);
            for origin in ["", "AS0", "AS1\0", "AS3", "AS4\0\0", "AS5"] {
                assert!(all(id(origin))?.is_empty(), "{origin:?}");
                assert!(all(("TEST", "route6", origin))?.is_empty() || origin == "AS1");
                assert!(all(("TEST1", "route", origin))?.is_empty());
            }
            assert!(all(("TES", "route", "AS2"))?.is_empty());
            assert!(all(("TEST", "rout", "AS2"))?.is_empty());
            assert!(all(("TEST", "route\0", "AS2"))?.is_empty());
            assert_eq!(all(("TEST2", "route", "AS3"))?, ["10.0.8.0/24"]);
        }
        let start = decodes();
        for i in 0..4000 {
            assert!(all(id(&format!("AS3{i}")))?.is_empty());
            assert!(all(("TEST", "route7", &format!("AS{i}")))?.is_empty());
        }
        assert_eq!(decodes(), start);
        let points = read.points.get().unwrap().lock().unwrap();
        assert!(points.rows.len() <= MAX_KEYS && points.bytes <= ORIGIN_BYTES);
        Ok(())
    }

    fn texts(reader: &ObjectReader) -> &Read {
        let ReadTable::Leaf(read) = reader else {
            unreachable!()
        };
        read
    }

    #[test]
    fn origins_ending_a_leaf_expand_every_leaf_once() -> Result<()> {
        let db = Database::builder().create_with_backend(redb::backends::InMemoryBackend::new())?;
        fn id(origin: &str) -> Identity<'_> {
            ("TEST", "route", origin)
        }
        // AS2 ends its first leaf and continues over three. AS4 ends a leaf
        // without continuing. AS6 ends the last leaf of its source.
        leaves(
            &db,
            ORIGIN,
            &[
                &[(id("AS1"), "10.0.1.0/24"), (id("AS2"), "10.0.2.0/24")],
                &[(id("AS2"), "10.0.3.0/24")],
                &[(id("AS2"), "10.0.4.0/24"), (id("AS4"), "10.0.5.0/24")],
                &[(id("AS5"), "10.0.6.0/24"), (id("AS6"), "10.0.7.0/24")],
                &[(("TEST2", "route", "AS3"), "10.0.8.0/24")],
            ],
        )?;
        let read = db.begin_read()?;
        // A new reader has neither digests nor retained rows.
        let count = |origin: &str, stop: usize, rows: &[&str]| -> Result<usize> {
            let reader = ReadMulti::Leaf(Read::open(&read, ORIGINS.name())?);
            let mut seen = Vec::new();
            let mut scan = || {
                seen.clear();
                let start = decodes();
                let stopped = visit_origin(&reader, id(origin), |prefix| {
                    seen.push(prefix.to_owned());
                    Ok(seen.len() == stop)
                })?;
                assert_eq!(stopped, stop != 0, "{origin}");
                assert_eq!(seen, rows, "{origin}");
                anyhow::Ok(decodes() - start)
            };
            let first = scan()?;
            // Only a complete scan is retained. An interrupted one repeats.
            assert_eq!(scan()?, if stop == 0 { 0 } else { first }, "{origin}");
            Ok(first)
        };
        let all = ["10.0.2.0/24", "10.0.3.0/24", "10.0.4.0/24"];
        assert_eq!(count("AS2", 0, &all)?, 3);
        assert_eq!(count("AS2", 1, &all[..1])?, 1);
        assert_eq!(count("AS2", 2, &all[..2])?, 2);
        // The next leaf must be read to learn that AS4 does not continue.
        assert_eq!(count("AS4", 0, &["10.0.5.0/24"])?, 2);
        assert_eq!(count("AS4", 1, &["10.0.5.0/24"])?, 1);
        assert_eq!(count("AS6", 0, &["10.0.7.0/24"])?, 1);
        assert_eq!(count("AS6", 1, &["10.0.7.0/24"])?, 1);
        assert_eq!(count("AS1", 0, &["10.0.1.0/24"])?, 1);
        assert_eq!(count("AS5", 0, &["10.0.6.0/24"])?, 1);

        // The first leaf of a continuing origin still teaches its keys.
        let reader = ReadMulti::Leaf(Read::open(&read, ORIGINS.name())?);
        let ReadMulti::Leaf(inner) = &reader else {
            unreachable!()
        };
        assert!(visit_origin(&reader, id("AS2"), |_| Ok(true))?);
        let start = decodes();
        for origin in ["AS0", "AS1\0", "AS11"] {
            assert!(!visit_origin(&reader, id(origin), |_| Ok(true))?);
        }
        assert_eq!(decodes(), start);
        let digests = inner.absent.get().unwrap().pages.read().unwrap();
        assert_eq!(digests.pages.len(), 1);
        Ok(())
    }

    #[test]
    fn decoded_misses_never_displace_retained_values() -> Result<()> {
        const LEAVES: usize = MAX_KEYS + 100;
        let db = Database::builder().create_with_backend(redb::backends::InMemoryBackend::new())?;
        let names: Vec<[String; 2]> = (0..LEAVES)
            .map(|i| [format!("AS{i:05}0"), format!("AS{i:05}5")])
            .collect();
        let pages: Vec<[(Identity<'_>, &str); 2]> = names
            .iter()
            .map(|[a, b]| {
                [
                    (("TEST", "route", &a[..]), "a"),
                    (("TEST", "route", &b[..]), "b"),
                ]
            })
            .collect();
        let pages: Vec<&[(Identity<'_>, &str)]> = pages.iter().map(|page| &page[..]).collect();
        leaves(&db, TEXT, &pages)?;
        leaves(&db, ORIGIN, &pages)?;
        let read = db.begin_read()?;
        let reader = ReadTable::Leaf(Read::open(&read, OBJECTS.name())?);
        let origins = ReadMulti::Leaf(Read::open(&read, ORIGINS.name())?);
        let ReadMulti::Leaf(inner) = &origins else {
            unreachable!()
        };
        let objects = Objects(&reader, true);
        let origin = |key: &str| -> Result<Vec<String>> {
            let mut rows = Vec::new();
            visit_origin(&origins, ("TEST", "route", key), |prefix| {
                rows.push(prefix.to_owned());
                Ok(false)
            })?;
            Ok(rows)
        };
        let stored = ("TEST", "route", "AS010005");
        let hit = || -> Result<()> {
            assert_eq!(objects.text_at(stored)?.unwrap().value(), "b");
            assert_eq!(origin("AS010005")?, ["b"]);
            Ok(())
        };
        hit()?;
        let start = decodes();
        hit()?;
        assert_eq!(decodes(), start);
        // One absent key per leaf. Each is decided by expanding its leaf.
        for round in 0..2 {
            let start = decodes();
            for i in 0..LEAVES {
                let key = format!("AS{i:05}3");
                assert!(objects.text_at(("TEST", "route", &key))?.is_none());
                assert!(origin(&key)?.is_empty());
            }
            // The stored key's own leaf was already known.
            assert_eq!(decodes() - start, (1 - round) * 2 * (LEAVES - 1));
        }
        let start = decodes();
        hit()?;
        assert_eq!(decodes(), start);
        for read in [texts(&reader), inner] {
            let points = read.points.get().unwrap().lock().unwrap();
            assert_eq!(points.rows.len(), 1);
            assert!(points.rows.values().all(|run| run.len() == 1));
        }
        Ok(())
    }

    #[test]
    fn misses_that_no_digest_proves_are_retained() -> Result<()> {
        let db = Database::builder().create_with_backend(redb::backends::InMemoryBackend::new())?;
        let names: Vec<String> = (0..3000).map(|i| format!("K{i:04}")).collect();
        let page: Vec<(Identity<'_>, &str)> = names
            .iter()
            .map(|name| (("TEST", "route", &name[..]), "v"))
            .collect();
        leaves(&db, TEXT, &[&page])?;
        leaves(&db, ORIGIN, &[&page])?;
        let read = db.begin_read()?;
        let twice =
            |reader: &ObjectReader, origins: &OriginIndex, key: &str| -> Result<[usize; 2]> {
                let mut counts = [0; 2];
                for count in &mut counts {
                    let start = decodes();
                    assert!(
                        Objects(reader, true)
                            .text_at(("TEST", "route", key))?
                            .is_none()
                    );
                    assert!(!visit_origin(origins, ("TEST", "route", key), |_| Ok(
                        true
                    ))?);
                    *count = decodes() - start;
                }
                Ok(counts)
            };

        // A digest that exceeds its share of the budget is not recorded.
        let reader = ReadTable::Leaf(Read::open(&read, OBJECTS.name())?);
        let origins = ReadMulti::Leaf(Read::open(&read, ORIGINS.name())?);
        let ReadMulti::Leaf(inner) = &origins else {
            unreachable!()
        };
        for read in [texts(&reader), inner] {
            assert!(read.absent.set(Digests::with_limit(64 * 1024)).is_ok());
        }
        assert_eq!(twice(&reader, &origins, "A1")?, [2, 0]);
        for read in [texts(&reader), inner] {
            assert!(
                read.absent
                    .get()
                    .unwrap()
                    .pages
                    .read()
                    .unwrap()
                    .pages
                    .is_empty()
            );
            assert_eq!(read.points.get().unwrap().lock().unwrap().rows.len(), 1);
        }

        // An absent key that shares its digest with a stored key of the
        // covering leaf expands that leaf. The answer is then retained.
        let reader = ReadTable::Leaf(Read::open(&read, OBJECTS.name())?);
        let origins = ReadMulti::Leaf(Read::open(&read, ORIGINS.name())?);
        let ReadMulti::Leaf(inner) = &origins else {
            unreachable!()
        };
        for read in [texts(&reader), inner] {
            let digests = read.absent.get_or_init(Default::default);
            let digest =
                |key: &str| digests.digest(IdentityKey::as_bytes(&("TEST", "route", key)).as_ref());
            let listed: HashSet<u32> = names.iter().map(|name| digest(name)).collect();
            let collision = (0..)
                .map(|n| format!("C{n}"))
                .find(|key| listed.contains(&digest(key)))
                .unwrap();
            let before = read
                .points
                .get()
                .map_or(0, |points| points.lock().unwrap().rows.len());
            // Another absent key expands the leaf first and is not retained.
            assert_eq!(twice(&reader, &origins, "A1")?[1], 0);
            let counts = twice(&reader, &origins, &collision)?;
            assert_eq!(counts, [1, 0], "{collision}");
            assert_eq!(digests.pages.read().unwrap().pages.len(), 1);
            let points = read.points.get().unwrap().lock().unwrap();
            assert_eq!(points.rows.len(), before + 1);
        }
        Ok(())
    }

    #[test]
    fn misses_over_more_leaves_than_the_digest_budget_stay_correct_and_bounded() -> Result<()> {
        const LEAVES: usize = 64;
        const FIT: usize = 16;
        const HOT: usize = 8;
        let db = Database::builder().create_with_backend(redb::backends::InMemoryBackend::new())?;
        let names: Vec<Vec<String>> = (0..LEAVES)
            .map(|leaf| (0..8).map(|k| format!("AS{leaf:03}{k}0")).collect())
            .collect();
        let pages: Vec<Vec<(Identity<'_>, &str)>> = names
            .iter()
            .map(|page| {
                let rows = page.iter();
                rows.map(|name| (("TEST", "aut-num", &name[..]), &name[2..]))
                    .collect()
            })
            .collect();
        let pages: Vec<&[(Identity<'_>, &str)]> = pages.iter().map(|page| &page[..]).collect();
        leaves(&db, TEXT, &pages)?;
        let oracle: HashSet<&str> = names.iter().flatten().map(|name| &name[..]).collect();
        let reader = ReadTable::Leaf(Read::open(&db.begin_read()?, OBJECTS.name())?);
        let read = texts(&reader);
        // Every digest costs the same. Leave room for a quarter of them.
        let upper = fence(TEXT, IdentityKey::as_bytes(&pages[0][7].0).as_ref(), &[]);
        let limit = FIT * DigestPages::cost(&upper, 8);
        assert!(read.absent.set(Digests::with_limit(limit)).is_ok());
        // One lookup, checked against the oracle. Returns its expansions.
        let objects = Objects(&reader, true);
        let ask = |key: &str| -> Result<usize> {
            let start = decodes();
            let found = objects.text_at(("TEST", "aut-num", key))?;
            let found = found.as_ref().map(|text| text.value());
            assert_eq!(found, oracle.get(key).map(|name| &name[2..]), "{key}");
            let digests = read.absent.get().unwrap().pages.read().unwrap();
            assert!(digests.bytes <= limit && digests.pages.len() <= FIT);
            let costs = digests.pages.iter();
            let total: usize = costs.map(|(k, v)| DigestPages::cost(k, v.keys.len())).sum();
            assert_eq!(total, digests.bytes);
            assert_eq!(digests.order.len(), digests.pages.len());
            Ok(decodes() - start)
        };
        // New absent keys sort between the stored keys of one leaf.
        let absent = |leaf: usize, serial: usize| format!("AS{leaf:03}{}5{serial}", serial % 7);

        // Skewed. A few leaves are asked all the time while single lookups
        // walk over more cold leaves than fit. Only the cold ones expand.
        let (mut hot, mut cold) = (0, 0);
        for round in 0..400 {
            for leaf in 0..HOT {
                hot += ask(&absent(leaf, round))?;
            }
            cold += ask(&absent(HOT + round % (LEAVES - HOT), round))?;
        }
        assert_eq!((hot, cold), (HOT, 400));

        // Even. Every leaf in turn, more than fit, so each new absent key
        // finds its digest evicted and expands its leaf again. One lookup
        // never costs more than one expansion.
        let mut expansions = 0;
        for pass in 0..3 {
            for leaf in 0..LEAVES {
                let cost = ask(&absent(leaf, 1000 + pass))?;
                assert!(cost <= 1);
                expansions += cost;
            }
        }
        assert!(expansions > 3 * (LEAVES - FIT), "{expansions}");
        // Stored keys are answered correctly throughout, expand a leaf once
        // and are then retained whether or not the digest is still held.
        let mut first = 0;
        for name in &oracle {
            first += ask(name)?;
        }
        assert_eq!(first, oracle.len());
        for leaf in 0..LEAVES {
            ask(&absent(leaf, 2000))?;
        }
        for name in &oracle {
            assert_eq!(ask(name)?, 0);
        }
        Ok(())
    }

    #[test]
    fn truncated_origins_and_misses_do_not_leak_into_later_requests() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let store = Store::open_compact(&dir.path().join("db"))?;
        let route = |n| {
            crate::rpsl::parse(&format!(
                "route: 192.0.{n}.0/24\norigin: AS64496\nsource: TEST\n"
            ))
            .map_err(anyhow::Error::msg)
        };
        store.replace_source("TEST", [route(1), route(2)])?;
        let sources = ["OTHER".into(), "TEST".into()];
        let query = |limit| store.origin_prefixes("route", "AS64496", &sources, limit);
        let missing = || store.first("route", "192.0.3.0/24AS64496", &sources);
        let old = store.public_query_view()?;
        assert_eq!(old.run(|| query(1))?.len(), 1);
        for _ in 0..2 {
            assert_eq!(old.run(|| query(5))?, ["192.0.1.0/24", "192.0.2.0/24"]);
            assert!(old.run(missing)?.is_none());
        }
        store.replace_source("TEST", [route(3)])?;
        let new = store.public_query_view()?;
        assert_eq!(new.run(|| query(5))?, ["192.0.3.0/24"]);
        assert!(new.run(missing)?.is_some());
        assert_eq!(old.run(|| query(5))?.len(), 2);
        assert!(old.run(missing)?.is_none());
        Ok(())
    }
}
