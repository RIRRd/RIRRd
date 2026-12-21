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

impl Read {
    fn point(&self, raw: &[u8]) -> Option<Arc<Run>> {
        self.points.get()?.try_lock().ok()?.rows.get(raw).cloned()
    }

    fn remember_point(&self, raw: &[u8], run: Arc<Run>, limit: usize) {
        if let Ok(mut cache) = self.points.get_or_init(Default::default).try_lock() {
            cache.insert(raw, run, limit);
        }
    }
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

        let mut rows = cursor::<IdentityKey>(&reader.table, TEXT, id..=id)?;
        rows.stream = true;
        let mut result = Run::default();
        if let Some(row) = rows.step::<IdentityKey, &'static str>(false) {
            let (_, text) = row?;
            if text.value().len() > 64 * 1024 {
                return Ok(Some(text));
            }
            result.push(&[], text.value().as_bytes())?;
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

    let mut rows = cursor::<IdentityKey>(&reader.table, ORIGIN, id..=id)?;
    rows.stream = true;
    let mut building = (raw.len() <= MAX_KEY).then(Run::default);
    while let Some(row) = rows.next_value(false) {
        let value = row?;
        let prefix = value.value();
        if visit(prefix)? {
            // Early termination is never evidence of a complete range.
            return Ok(true);
        }
        if let Some(run) = &mut building {
            if run.memory() + prefix.len() > ORIGIN_BYTES / 2 {
                building = None;
            } else {
                run.push(&[], prefix.as_bytes())?;
            }
        }
    }
    if let Some(run) = building {
        reader.remember_point(raw, Arc::new(run), ORIGIN_BYTES);
    }
    Ok(false)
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
