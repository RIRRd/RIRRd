//! Read the same validated rows from a redb transaction or a sorted, immutable
//! run. Packed guards borrow their run. Neither point reads nor range scans copy
//! the record body, and range bounds can be dropped immediately after the seek.
use super::*;
use redb::{Key, Value};
use std::ops::{Bound, Range, RangeBounds};

pub(crate) enum ReadTable<K: Key + 'static, V: Value + 'static> {
    Native(redb::ReadOnlyTable<K, V>),
    Leaf(leaf::Read),
    Packed(Arc<Run>),
}

pub(crate) enum ReadMulti<K: Key + 'static> {
    Native(redb::ReadOnlyMultimapTable<K, &'static str>),
    Leaf(leaf::Read),
    Packed(Arc<Run>),
}

pub(crate) enum Guard<'a, V: Value + 'static> {
    Native(redb::AccessGuard<'a, V>),
    Leaf(Arc<Run>, usize, bool),
    Packed(&'a [u8]),
}

impl<V: Value + 'static> Guard<'_, V> {
    pub(crate) fn value(&self) -> V::SelfType<'_> {
        match self {
            Self::Native(value) => value.value(),
            Self::Leaf(run, i, key) => {
                V::from_bytes(if *key { run.key(*i) } else { run.value(*i) })
            }
            Self::Packed(bytes) => V::from_bytes(bytes),
        }
    }
}

/// Skip keys less than the bound and, for a strict lower bound or inclusive
/// upper bound, the equal keys as well. Numeric and tuple encodings do not
/// have bytewise sort order. Use the same comparator as the original table.
pub(in crate::storage) fn seek<K: Key>(run: &Run, key: &[u8], after_equal: bool) -> usize {
    let (mut left, mut right) = (0, run.len());
    while left < right {
        let mid = left + (right - left) / 2;
        let order = K::compare(run.key(mid), key);
        if order.is_lt() || (after_equal && order.is_eq()) {
            left = mid + 1;
        } else {
            right = mid;
        }
    }
    left
}

pub(in crate::storage) fn equal_range<K: Key>(run: &Run, key: &[u8]) -> Range<usize> {
    let first = seek::<K>(run, key, false);
    let matches = |i| i < run.len() && K::compare(run.key(i), key).is_eq();
    // Most exact keys have a single class. Only seek again on a
    // genuine duplicate, keeping large origin groups logarithmic.
    let end = if !matches(first) {
        first
    } else if !matches(first + 1) {
        first + 1
    } else {
        seek::<K>(run, key, true)
    };
    first..end
}

fn edge<'a, K: Key + 'static>(run: &Run, b: Bound<&K::SelfType<'a>>, end: bool) -> usize {
    match b {
        Bound::Unbounded => {
            if end {
                run.len()
            } else {
                0
            }
        }
        Bound::Included(value) => seek::<K>(run, K::as_bytes(value).as_ref(), end),
        Bound::Excluded(value) => seek::<K>(run, K::as_bytes(value).as_ref(), !end),
    }
}

impl<K: Key + 'static, V: Value + 'static> ReadTable<K, V> {
    pub(crate) fn get<'a>(&self, key: K::SelfType<'a>) -> Result<Option<Guard<'_, V>>> {
        Ok(match self {
            Self::Leaf(t) => return t.get::<K, V>(key),
            Self::Native(table) => table.get(key)?.map(Guard::Native),
            Self::Packed(run) => {
                let key = K::as_bytes(&key);
                let pos = seek::<K>(run, key.as_ref(), false);
                (pos < run.len() && K::compare(run.key(pos), key.as_ref()).is_eq())
                    .then(|| Guard::Packed(run.value(pos)))
            }
        })
    }

    pub(crate) fn range<'a>(
        &self,
        bounds: impl RangeBounds<K::SelfType<'a>> + 'a,
    ) -> Result<Rows<'_, K, V>> {
        Ok(match self {
            Self::Leaf(t) => return t.range::<K, V>(bounds),
            Self::Native(table) => Rows::Native(table.range(bounds)?),
            Self::Packed(run) => {
                let start = edge::<K>(run, bounds.start_bound(), false);
                let end = edge::<K>(run, bounds.end_bound(), true);
                Rows::Packed(run, start..end)
            }
        })
    }

    #[cfg(test)]
    pub(crate) fn iter(&self) -> Result<Rows<'_, K, V>> {
        self.range(..)
    }

    pub(crate) fn len(&self) -> Result<u64> {
        Ok(match self {
            Self::Leaf(t) => t.len()?,
            Self::Native(t) => t.len()?,
            Self::Packed(run) => run.len() as u64,
        })
    }
}

pub(crate) enum Rows<'a, K: Key + 'static, V: Value + 'static> {
    Leaf(Box<leaf::Cursor<'a>>),
    Page(Arc<Run>, Range<usize>),
    Native(redb::Range<'a, K, V>),
    Packed(&'a Run, Range<usize>),
}

impl<'a, K: Key + 'static, V: Value + 'static> Iterator for Rows<'a, K, V> {
    type Item = Result<(Guard<'a, K>, Guard<'a, V>)>;
    fn next(&mut self) -> Option<Self::Item> {
        Some(match self {
            Self::Leaf(c) => return c.step::<K, V>(false),
            Self::Page(run, range) => {
                let i = range.next()?;
                Ok((
                    Guard::Leaf(run.clone(), i, true),
                    Guard::Leaf(run.clone(), i, false),
                ))
            }
            Self::Native(iter) => iter
                .next()?
                .map(|(k, v)| (Guard::Native(k), Guard::Native(v)))
                .map_err(Into::into),
            Self::Packed(run, rows) => {
                let i = rows.next()?;
                Ok((Guard::Packed(run.key(i)), Guard::Packed(run.value(i))))
            }
        })
    }
}

impl<K: Key + 'static, V: Value + 'static> DoubleEndedIterator for Rows<'_, K, V> {
    fn next_back(&mut self) -> Option<Self::Item> {
        Some(match self {
            Self::Leaf(c) => return c.step::<K, V>(true),
            Self::Page(run, range) => {
                let i = range.next_back()?;
                Ok((
                    Guard::Leaf(run.clone(), i, true),
                    Guard::Leaf(run.clone(), i, false),
                ))
            }
            Self::Native(iter) => iter
                .next_back()?
                .map(|(k, v)| (Guard::Native(k), Guard::Native(v)))
                .map_err(Into::into),
            Self::Packed(run, rows) => {
                let i = rows.next_back()?;
                Ok((Guard::Packed(run.key(i)), Guard::Packed(run.value(i))))
            }
        })
    }
}

impl<K: Key + 'static> ReadMulti<K> {
    pub(crate) fn get<'a>(&self, key: K::SelfType<'a>) -> Result<Values<'_>> {
        Ok(match self {
            Self::Leaf(t) => return t.values::<K>(key),
            Self::Native(table) => {
                let iter = table.get(key)?;
                Values::Native(iter.len(), iter)
            }
            Self::Packed(run) => {
                let encoded = K::as_bytes(&key);
                Values::Packed(run, equal_range::<K>(run, encoded.as_ref()))
            }
        })
    }
}

// This iterator only lives on the caller's stack. Boxing the native redb
// iterator would add a heap allocation to every exact and origin lookup.
#[allow(clippy::large_enum_variant)]
pub(crate) enum Values<'a> {
    Empty,
    Page(Arc<Run>, Range<usize>),
    Leaf(Box<leaf::Cursor<'a>>),
    Native(u64, redb::MultimapValue<'a, &'static str>),
    Packed(&'a Run, Range<usize>),
}

impl<'a> Iterator for Values<'a> {
    type Item = Result<Guard<'a, &'static str>>;
    fn size_hint(&self) -> (usize, Option<usize>) {
        match self {
            // redb 2.6 does not decrement the length on reverse reads.
            Self::Native(n, _) => (*n as usize, Some(*n as usize)),
            Self::Leaf(..) => (0, None),
            Self::Empty => (0, Some(0)),
            Self::Page(_, rows) | Self::Packed(_, rows) => {
                let n = rows.len();
                (n, Some(n))
            }
        }
    }
    fn next(&mut self) -> Option<Self::Item> {
        Some(match self {
            Self::Empty => return None,
            Self::Page(run, rows) => Ok(Guard::Leaf(run.clone(), rows.next()?, false)),
            Self::Leaf(c) => return c.next_value(false),
            Self::Native(remaining, iter) => iter
                .next()?
                .map(|value| {
                    *remaining -= 1;
                    Guard::Native(value)
                })
                .map_err(Into::into),
            Self::Packed(run, rows) => Ok(Guard::Packed(run.value(rows.next()?))),
        })
    }
}

impl DoubleEndedIterator for Values<'_> {
    fn next_back(&mut self) -> Option<Self::Item> {
        Some(match self {
            Self::Empty => return None,
            Self::Page(run, rows) => Ok(Guard::Leaf(run.clone(), rows.next_back()?, false)),
            Self::Leaf(c) => return c.next_value(true),
            Self::Native(remaining, iter) => iter
                .next_back()?
                .map(|value| {
                    *remaining -= 1;
                    Guard::Native(value)
                })
                .map_err(Into::into),
            Self::Packed(run, rows) => Ok(Guard::Packed(run.value(rows.next_back()?))),
        })
    }
}

/// Native write transactions also use the shared object materialization code.
pub(crate) trait ObjectLookup {
    fn text_at(&self, id: Identity<'_>) -> Result<Option<Guard<'_, &'static str>>>;
}
impl<T: ReadableTable<IdentityKey, &'static str>> ObjectLookup for T {
    fn text_at(&self, id: Identity<'_>) -> Result<Option<Guard<'_, &'static str>>> {
        Ok(self.get(id)?.map(Guard::Native))
    }
}
impl ObjectLookup for ReadTable<IdentityKey, &'static str> {
    fn text_at(&self, id: Identity<'_>) -> Result<Option<Guard<'_, &'static str>>> {
        self.get(id)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use redb::{Database, MultimapTableDefinition, TableDefinition, backends::InMemoryBackend};

    #[test]
    fn read_tables_match_for_typed_bounds_and_interleaved_directions() -> Result<()> {
        use Bound::{Excluded, Included, Unbounded};
        const DEFINITION: TableDefinition<u64, u64> = TableDefinition::new("numbers");
        let db = Database::builder().create_with_backend(InMemoryBackend::new())?;
        let write = db.begin_write()?;
        let mut run = Run::default();
        let keys = [0u64, 1, 255, 256, 65535, 65536, u64::MAX];
        {
            let mut native = write.open_table(DEFINITION)?;
            for k in keys {
                native.insert(k, !k)?;
                run.push(&k.to_le_bytes(), &(!k).to_le_bytes())?;
            }
        }
        write.commit()?;
        let read = db.begin_read()?;
        for table in [
            ReadTable::Native(read.open_table(DEFINITION)?),
            ReadTable::Packed(Arc::new(run)),
        ] {
            assert_eq!(table.len()?, keys.len() as u64);
            assert_eq!(table.iter()?.count(), keys.len());
            for k in keys {
                assert_eq!(table.get(k)?.unwrap().value(), !k);
            }
            assert!(table.get(254)?.is_none());
            for bounds in [
                (Unbounded, Unbounded),
                (Included(1), Excluded(256)),
                (Excluded(1), Included(256)),
                (Included(255), Included(255)),
                (Excluded(255), Included(255)),
                (Included(257), Unbounded),
                (Unbounded, Excluded(0)),
                (Excluded(u64::MAX), Unbounded),
            ] {
                let expected: Vec<_> = keys.into_iter().filter(|k| bounds.contains(k)).collect();
                let rows = table
                    .range(bounds)?
                    .map(|row| {
                        let (k, v) = row?;
                        assert_eq!(v.value(), !k.value());
                        Ok(k.value())
                    })
                    .collect::<Result<Vec<_>>>()?;
                assert_eq!(rows, expected);
            }
            let mut r = table.range(255..=65535)?;
            assert_eq!(r.next_back().unwrap()?.0.value(), 65535);
            assert_eq!(r.next().unwrap()?.0.value(), 255);
            assert_eq!(r.next_back().unwrap()?.0.value(), 256);
            assert!(r.next().is_none() && r.next_back().is_none());
        }
        let empty = ReadTable::<u64, u64>::Packed(Arc::new(Run::default()));
        assert!(empty.get(1)?.is_none());
        assert!(empty.iter()?.next_back().is_none());
        Ok(())
    }

    #[test]
    fn object_lookup_uses_tuple_order_and_permits_short_lived_bounds() -> Result<()> {
        const OBJECT: TableDefinition<IdentityKey, &str> = TableDefinition::new("objects");
        let db = Database::builder().create_with_backend(InMemoryBackend::new())?;
        let write = db.begin_write()?;
        let id = ("TEST", "as-set", "AS-EXAMPLE");
        let text = "as-set: AS-EXAMPLE\nremarks: café\nsource: TEST\n";
        let mut run = Run::default();
        {
            let mut native = write.open_table(OBJECT)?;
            for (key, value) in [
                (("T", "aut-num", "AS2"), "first"),
                (id, text),
                (("TEST", "aut-num", "AS3"), "last"),
            ] {
                native.insert(key, value)?;
                run.push(IdentityKey::as_bytes(&key).as_ref(), value.as_bytes())?;
            }
            assert_eq!(native.text_at(id)?.unwrap().value(), text);
        }
        write.commit()?;
        let read = db.begin_read()?;
        for table in [
            ReadTable::Native(read.open_table(OBJECT)?),
            ReadTable::Packed(Arc::new(run)),
        ] {
            assert_eq!(table.text_at(id)?.unwrap().value(), text);
            assert!(table.text_at(("TEST", "as-set", "AS-OTHER"))?.is_none());
            let mut rows = {
                let bound = String::from("TEST\0");
                table.range(("TEST", "", "")..(bound.as_str(), "", ""))?
            };
            let (k, v) = rows.next().unwrap()?;
            assert_eq!(k.value(), id);
            assert_eq!(v.value(), text);
            assert_eq!(rows.next_back().unwrap()?.1.value(), "last");
            assert!(rows.next().is_none());
        }
        Ok(())
    }

    #[test]
    fn multimap_stays_inside_the_selected_key_for_single_and_multiple_values() -> Result<()> {
        const MAP: MultimapTableDefinition<ExactKey, &str> = MultimapTableDefinition::new("exact");
        let db = Database::builder().create_with_backend(InMemoryBackend::new())?;
        let write = db.begin_write()?;
        let mut run = Run::default();
        let key = ("T", "AS-FOO");
        {
            let mut native = write.open_multimap_table(MAP)?;
            for (k, v) in [
                (key, "one"),
                (key, "three"),
                (key, "two"),
                (("TEST", "AS-FOO"), "single"),
            ] {
                native.insert(k, v)?;
                run.push(ExactKey::as_bytes(&k).as_ref(), v.as_bytes())?;
            }
        }
        write.commit()?;
        let read = db.begin_read()?;
        for table in [
            ReadMulti::Native(read.open_multimap_table(MAP)?),
            ReadMulti::Packed(Arc::new(run)),
        ] {
            let mut values = table.get(key)?;
            assert_eq!(values.size_hint().0, 3);
            assert_eq!(values.next().unwrap()?.value(), "one");
            assert_eq!(values.next_back().unwrap()?.value(), "two");
            assert_eq!(values.size_hint().0, 1);
            assert_eq!(values.next().unwrap()?.value(), "three");
            assert_eq!(values.size_hint().0, 0);
            assert!(values.next().is_none() && values.next_back().is_none());
            assert_eq!(
                table.get(("TEST", "AS-FOO"))?.next().unwrap()?.value(),
                "single"
            );
            for miss in [("A", ""), ("T", "AS-Z"), ("ZZ", "")] {
                assert!(table.get(miss)?.next_back().is_none());
            }
        }
        Ok(())
    }
}
