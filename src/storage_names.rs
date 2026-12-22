//! Substring search over `person` and `role` names.
//!
//! The names live in the inverse index. Walking it for every free-text query
//! would cost as much as the registry is large, so each stored leaf page gets a
//! small in-memory summary: its names, and per run of names a bitmap of their
//! trigrams which rules most runs out without reading them.
//!
//! A summary is reused only while the stored page is byte for byte the one it
//! was built from. A commit therefore costs one comparison per contact page,
//! and only the pages it rewrote are decoded again. Nothing is persisted.
use super::*;
use compact::tables::ReadTable;
use redb::Value;
use std::sync::Mutex;

const RUN: usize = 256;
const BITS: usize = 8192;
/// Summaries and page copies one store keeps, about three quarters of a
/// million names.
const CACHE_BYTES: usize = 48 << 20;
/// A database without leaf pages has nothing to reuse summaries by, so it
/// walks its names, up to this many.
const WALK_NAMES: usize = 32_768;
/// Most objects one WHOIS name search returns.
const MAX_MATCHES: usize = 4096;
const CONTACTS: [&str; 2] = ["person", "role"];

#[derive(Default)]
struct Segment {
    /// Every name followed by a newline, which no query can contain.
    names: String,
    keys: String,
    /// End of the name, end of the key and whether the object is a role.
    ends: Vec<(u32, u32, bool)>,
    runs: Vec<[u64; BITS / 64]>,
}

fn trigrams(text: &str) -> impl Iterator<Item = (usize, u64)> + '_ {
    text.as_bytes().windows(3).map(|gram| {
        let gram = u32::from_le_bytes([gram[0], gram[1], gram[2], 0]);
        let bit = gram.wrapping_mul(0x9E37_79B1) as usize >> (32 - BITS.trailing_zeros());
        (bit / 64, 1 << (bit % 64))
    })
}

impl Segment {
    fn push(&mut self, name: &str, role: bool, key: &str) {
        if self.ends.len().is_multiple_of(RUN) {
            self.runs.push([0; BITS / 64]);
        }
        let run = self.runs.last_mut().expect("a run was just ensured");
        for (word, bit) in trigrams(name) {
            run[word] |= bit;
        }
        self.names.push_str(name);
        self.names.push('\n');
        self.keys.push_str(key);
        self.ends
            .push((self.names.len() as u32, self.keys.len() as u32, role));
    }

    fn bytes(&self) -> usize {
        self.names.capacity()
            + self.keys.capacity()
            + self.ends.capacity() * size_of::<(u32, u32, bool)>()
            + self.runs.capacity() * size_of::<[u64; BITS / 64]>()
    }

    fn finish(mut self) -> Arc<Self> {
        self.names.shrink_to_fit();
        self.keys.shrink_to_fit();
        self.ends.shrink_to_fit();
        self.runs.shrink_to_fit();
        Arc::new(self)
    }

    /// Visit the class and key of each name containing `needle`, until the
    /// visitor asks to stop.
    fn search(
        &self,
        needle: &str,
        visit: &mut dyn FnMut(&'static str, &str) -> Result<bool>,
    ) -> Result<bool> {
        for (number, run) in self.runs.iter().enumerate() {
            if number.is_multiple_of(64) {
                check_query_deadline()?;
            }
            if !trigrams(needle).all(|(word, bit)| run[word] & bit != 0) {
                continue;
            }
            let mut index = number * RUN;
            let ends = &self.ends[..self.ends.len().min(index + RUN)];
            let mut from = index.checked_sub(1).map_or(0, |last| ends[last].0 as usize);
            let end = ends.last().map_or(0, |last| last.0 as usize);
            while let Some(found) = self.names[from..end].find(needle) {
                index += ends[index..].partition_point(|row| row.0 as usize <= from + found);
                let (name_end, key_end, role) = ends[index];
                let start = index.checked_sub(1).map_or(0, |last| ends[last].1 as usize);
                if visit(
                    CONTACTS[usize::from(role)],
                    &self.keys[start..key_end as usize],
                )? {
                    return Ok(true);
                }
                from = name_end as usize;
                index += 1;
            }
        }
        Ok(false)
    }
}

#[derive(Default)]
pub(crate) struct Names(Mutex<Cache>);

#[derive(Default)]
struct Cache {
    /// Keyed by the upper bound of a leaf page, or by the source of an
    /// immutable image.
    pages: HashMap<Box<[u8]>, Page>,
    bytes: usize,
    search: u64,
}

struct Page {
    data: Box<[u8]>,
    segment: Arc<Segment>,
    used: u64,
}

impl Cache {
    fn reuse(&mut self, key: &[u8], data: &[u8]) -> Option<Arc<Segment>> {
        let search = self.search;
        let page = self.pages.get_mut(key).filter(|page| *page.data == *data)?;
        page.used = search;
        Some(page.segment.clone())
    }

    fn keep(&mut self, key: &[u8], data: &[u8], segment: Arc<Segment>) -> Result<()> {
        let cost = |key: &[u8], page: &Page| key.len() + page.data.len() + page.segment.bytes();
        let page = Page {
            data: data.into(),
            segment,
            used: self.search,
        };
        self.bytes += cost(key, &page);
        if let Some(old) = self.pages.insert(key.into(), page) {
            self.bytes -= cost(key, &old);
        }
        if self.bytes > CACHE_BYTES {
            // Pages which splits and merges left behind go first.
            let search = self.search;
            self.pages.retain(|key, page| {
                let keep = page.used == search;
                if !keep {
                    self.bytes -= cost(key, page);
                }
                keep
            });
        }
        // The names of one search do not fit: refuse rather than rebuild
        // them on every query.
        ensure!(self.bytes <= CACHE_BYTES, QueryScanLimit);
        Ok(())
    }
}

/// Add the `person` and `role` rows of one source, at most `most` of them.
fn walk(table: &ReadTable<InverseKey, ()>, source: &str, most: &mut usize) -> Result<Segment> {
    let mut segment = Segment::default();
    for class in CONTACTS {
        let end = format!("{class}\0");
        for row in table.range((source, class, "", "", "")..(source, end.as_str(), "", "", ""))? {
            check_query_deadline()?;
            *most = most.checked_sub(1).ok_or(QueryScanLimit)?;
            let (identity, _) = row?;
            let (_, _, name, _, key) = identity.value();
            segment.push(name, class == "role", key);
        }
    }
    Ok(segment)
}

impl Store {
    /// Current summaries of the contact names of `sources`, in source order.
    fn name_segments(
        &self,
        read: &ReadTransaction,
        sources: &[String],
    ) -> Result<Vec<(usize, Arc<Segment>)>> {
        let table = self.inverse_table(read)?;
        let mut segments = Vec::new();
        let mut walk_budget = WALK_NAMES;
        if let ReadTable::Native(_) = table {
            for (number, source) in sources.iter().enumerate() {
                segments.push((number, Arc::new(walk(&table, source, &mut walk_budget)?)));
            }
            return Ok(segments);
        }
        // One builder at a time, so a cold cache is filled once.
        let mut cache = self.names.0.lock().unwrap_or_else(|poison| {
            let mut cache = poison.into_inner();
            *cache = Cache::default();
            cache
        });
        cache.search += 1;
        for (number, source) in sources.iter().enumerate() {
            let ReadTable::Leaf(leaves) = &table else {
                // An immutable image never changes, so its source is the key.
                let segment = match cache.reuse(source.as_bytes(), &[]) {
                    Some(segment) => segment,
                    None => {
                        let mut all = usize::MAX;
                        let segment = walk(&table, source, &mut all)?.finish();
                        cache.keep(source.as_bytes(), &[], segment.clone())?;
                        segment
                    }
                };
                segments.push((number, segment));
                continue;
            };
            let mut previous = Vec::new();
            for class in CONTACTS {
                let end = format!("{class}\0");
                leaves.pages(
                    (source, class, "", "", ""),
                    (source, end.as_str(), "", "", ""),
                    |upper, data| {
                        check_query_deadline()?;
                        // Both classes can share the page between them.
                        if previous == upper {
                            return Ok(());
                        }
                        previous.clear();
                        previous.extend_from_slice(upper);
                        let segment = match cache.reuse(upper, data) {
                            Some(segment) => segment,
                            None => {
                                let rows = leaf::inverse_rows(upper, data)?;
                                let mut segment = Segment::default();
                                for i in 0..rows.len() {
                                    let (found, field, name, _, key) =
                                        InverseKey::from_bytes(rows.key(i));
                                    if found == source && CONTACTS.contains(&field) {
                                        segment.push(name, field == "role", key);
                                    }
                                }
                                let segment = segment.finish();
                                cache.keep(upper, data, segment.clone())?;
                                segment
                            }
                        };
                        segments.push((number, segment));
                        Ok(())
                    },
                )?;
            }
        }
        Ok(segments)
    }

    /// Visit each `person` and `role` of `sources` whose name contains the
    /// uppercase `needle`, source by source, until the visitor stops it. An
    /// object with several matching names is visited more than once.
    pub(crate) fn search_contact_names(
        &self,
        read: &ReadTransaction,
        sources: &[String],
        needle: &str,
        visit: &mut dyn FnMut(&str, &'static str, &str) -> Result<bool>,
    ) -> Result<()> {
        if needle.is_empty() || needle.contains('\n') {
            return Ok(());
        }
        for (number, segment) in self.name_segments(read, sources)? {
            let source = sources[number].as_str();
            if segment.search(needle, &mut |class, key| visit(source, class, key))? {
                break;
            }
        }
        Ok(())
    }

    /// The contacts whose name contains `value`, other than one whose key is
    /// `value`. Either all of them, or `QueryScanLimit` when there are more
    /// than one reply lists.
    pub(crate) fn contacts_named(
        &self,
        value: &str,
        sources: &[String],
        classes: &[String],
        limit: usize,
    ) -> Result<Vec<Object>> {
        let visibility = self.visibility();
        let read = self.read_transaction()?;
        let most = limit.min(MAX_MATCHES);
        let mut seen = HashSet::new();
        let mut matches = Vec::new();
        let mut over = false;
        self.search_contact_names(&read, sources, value, &mut |source, class, key| {
            if key == value
                || !(classes.is_empty() || classes.iter().any(|c| c == class))
                || !visibility.object_at(source, class, key)?
            {
                return Ok(false);
            }
            let identity = (source.to_owned(), class, key.to_owned());
            if seen.insert(identity.clone()) {
                over = matches.len() == most;
                if !over {
                    matches.push(identity);
                }
            }
            Ok(over)
        })?;
        ensure!(!over, QueryScanLimit);
        let records = self.object_reader(&read)?;
        let mut remaining_bytes = query_object_bytes();
        matches
            .into_iter()
            .map(|(source, class, key)| {
                check_query_deadline()?;
                read_query_object(records.as_ref(), &source, class, &key, &mut remaining_bytes)?
                    .context("name index points to a missing object")
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::nrtm3::{Kind, Operation};

    fn person(number: usize, name: &str) -> Object {
        crate::rpsl::parse(&format!(
            "person: {name}\nnic-hdl: P{number}-TEST\nsource: TEST\n"
        ))
        .unwrap()
    }

    fn filler(number: usize) -> Object {
        // Distinct enough that compression does not fold the pages together.
        let mix = (number as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15);
        person(number, &format!("Person {mix:016x} Number {number}"))
    }

    fn found(store: &Store, needle: &str) -> Result<Vec<String>> {
        let mut keys = Vec::new();
        let read = store.read_transaction()?;
        store.search_contact_names(&read, &["TEST".into()], needle, &mut |_, class, key| {
            keys.push(format!("{class} {key}"));
            Ok(false)
        })?;
        Ok(keys)
    }

    fn decoded(work: impl FnOnce() -> Result<()>) -> Result<usize> {
        leaf::DECODES.with(|count| count.set(0));
        work()?;
        Ok(leaf::DECODES.with(std::cell::Cell::get))
    }

    #[test]
    fn leaf_summaries_follow_commits_and_decode_only_rewritten_pages() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let store = Store::open_compact(&directory.path().join("names.redb"))?;
        let mut objects: Vec<_> = (0..40_000).map(filler).collect();
        objects.push(person(90_000, "Zyx Original"));
        objects
            .push(crate::rpsl::parse("role: Zyx Desk\nnic-hdl: R1-TEST\nsource: TEST\n").unwrap());
        store.replace_source("TEST", objects.into_iter().map(Ok))?;

        let cold = decoded(|| {
            assert_eq!(
                found(&store, "ZYX")?,
                ["person P90000-TEST", "role R1-TEST"]
            );
            Ok(())
        })?;
        assert!(cold > 4, "the names must span several pages, not {cold}");
        let warm = decoded(|| {
            assert!(found(&store, "NO SUCH NAME")?.is_empty());
            assert_eq!(found(&store, "NUMBER 39999")?, ["person P39999-TEST"]);
            // Shorter than a trigram, so nothing is ruled out early.
            assert_eq!(found(&store, "YX")?.len(), 2);
            Ok(())
        })?;
        assert_eq!(warm, 0);

        let old = store.query_view()?;
        store.apply_nrtm3(
            "TEST",
            (1, 2),
            Some(0),
            [
                Operation {
                    serial: 1,
                    kind: Kind::Add,
                    object: person(90_000, "Zyx Renamed"),
                },
                Operation {
                    serial: 2,
                    kind: Kind::Delete,
                    object: filler(39_999),
                },
            ]
            .map(Ok),
        )?;
        let changed = decoded(|| {
            assert_eq!(found(&store, "ZYX RENAMED")?, ["person P90000-TEST"]);
            assert!(found(&store, "ZYX ORIGINAL")?.is_empty());
            assert!(found(&store, "NUMBER 39999")?.is_empty());
            Ok(())
        })?;
        assert!(changed > 0 && changed < cold / 2, "{changed} of {cold}");
        // A reader of the previous snapshot still sees it.
        old.run(|| -> Result<()> {
            assert_eq!(found(&store, "ZYX ORIGINAL")?, ["person P90000-TEST"]);
            Ok(())
        })?;
        assert_eq!(found(&store, "ZYX RENAMED")?, ["person P90000-TEST"]);
        Ok(())
    }

    #[test]
    fn immutable_images_and_small_native_databases_are_searched_too() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let file = directory.path().join("image.toml");
        std::fs::write(
            &file,
            "database=\"image.redb\"\nsources=[\"TEST\"]\nlisten=\"127.0.0.1:0\"\nmax_connections=8\nio_timeout_seconds=2\nmax_snapshot_bytes=4096\n",
        )?;
        let config = crate::config::Config::load(&file)?;
        let objects = [person(1, "Example One"), person(2, "Example Two")];
        compact::create(&config, "TEST", objects.iter().cloned().map(Ok))?;
        let image = compact::open(&config)?;
        let native = Store::open(&directory.path().join("native.redb"))?;
        native.replace_source("TEST", objects.into_iter().map(Ok))?;
        for store in [image, native] {
            for _ in 0..2 {
                assert_eq!(found(&store, "TWO")?, ["person P2-TEST"]);
                assert_eq!(found(&store, "EXAMPLE")?.len(), 2);
            }
        }
        Ok(())
    }

    #[test]
    fn a_large_database_without_leaf_pages_refuses_to_walk_it_all() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let store = Store::open(&directory.path().join("native.redb"))?;
        store.replace_source("TEST", (0..=WALK_NAMES).map(|n| Ok(filler(n))))?;
        assert!(found(&store, "PERSON").unwrap_err().is::<QueryScanLimit>());
        Ok(())
    }
}
