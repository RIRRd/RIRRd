//! String keys use the standard redb string codec. Comparing encoded slices
//! directly avoids validating UTF-8 for both sides of every B-tree comparison.
//! Rust strings already use bytewise ordering, including for non-ASCII text.
//! Only actual &str values can be written, and reads still validate UTF-8.

use redb::{Key, TypeName, Value};
use std::cmp::Ordering;

#[derive(Debug)]
pub(crate) struct IndexText;

impl Value for IndexText {
    type SelfType<'a> = &'a str;
    type AsBytes<'a> = &'a str;

    fn fixed_width() -> Option<usize> {
        <&str>::fixed_width()
    }

    fn from_bytes<'a>(data: &'a [u8]) -> Self::SelfType<'a>
    where
        Self: 'a,
    {
        <&str>::from_bytes(data)
    }

    fn as_bytes<'a, 'b: 'a>(value: &'a Self::SelfType<'b>) -> Self::AsBytes<'a>
    where
        Self: 'b,
    {
        <&str>::as_bytes(value)
    }

    fn type_name() -> TypeName {
        // Identical encoding and order. Existing tables and older readers
        // must continue to use the same schema in both directions.
        <&str>::type_name()
    }
}

impl Key for IndexText {
    fn compare(left: &[u8], right: &[u8]) -> Ordering {
        left.cmp(right)
    }
}

/// The pinned redb codec for variable-width tuples puts N-1 little-endian
/// u32 lengths before the concatenated fields. Equal headers mean equal
/// field boundaries, so one byte comparison has the same result as comparing
/// each UTF-8 component. This is common within an identity or inverse index.
/// Different headers still need tuple ordering (e.g. ("A", "Z") < ("AA", "")).
/// Keep this optimization exclusive to tuples consisting entirely of strings.
#[derive(Debug)]
pub(crate) struct TextTuple<const N: usize>;

macro_rules! text_key {
    ($count:literal, $tuple:ty) => {
        impl Value for TextTuple<$count> {
            type SelfType<'a> = <$tuple as Value>::SelfType<'a>;
            type AsBytes<'a> = <$tuple as Value>::AsBytes<'a>;

            fn fixed_width() -> Option<usize> {
                <$tuple>::fixed_width()
            }

            fn from_bytes<'a>(data: &'a [u8]) -> Self::SelfType<'a>
            where
                Self: 'a,
            {
                <$tuple>::from_bytes(data)
            }

            fn as_bytes<'a, 'b: 'a>(value: &'a Self::SelfType<'b>) -> Self::AsBytes<'a>
            where
                Self: 'b,
            {
                <$tuple>::as_bytes(value)
            }

            fn type_name() -> TypeName {
                <$tuple>::type_name()
            }
        }

        impl Key for TextTuple<$count> {
            fn compare(left: &[u8], right: &[u8]) -> Ordering {
                const HEADER: usize = ($count - 1) * size_of::<u32>();
                if left[..HEADER] == right[..HEADER] {
                    left[HEADER..].cmp(&right[HEADER..])
                } else {
                    <$tuple>::compare(left, right)
                }
            }
        }
    };
}

text_key!(2, (IndexText, IndexText));
text_key!(3, (IndexText, IndexText, IndexText));
text_key!(5, (IndexText, IndexText, IndexText, IndexText, IndexText));

#[cfg(test)]
mod tests {
    use super::*;
    use redb::{Database, ReadableTable, TableDefinition, backends::InMemoryBackend};

    #[test]
    fn text_tuple_boundaries_and_order_match_redb() {
        macro_rules! same {
            ($n:literal, $left:expr, $right:expr) => {{
                let left = TextTuple::<$n>::as_bytes(&$left);
                let right = TextTuple::<$n>::as_bytes(&$right);
                assert_eq!(TextTuple::<$n>::compare(&left, &right), $left.cmp(&$right));
            }};
        }
        let samples = ["", "a", "ab", "a\0", "bc", "z", "Å", "a🌐"];
        for a in samples {
            for b in samples {
                for c in samples {
                    for d in samples {
                        same!(2, (a, b), (c, d));
                        same!(3, ("A", a, b), ("A", c, d));
                        same!(
                            5,
                            ("SRC", "field", a, "class", b),
                            ("SRC", "field", c, "class", d)
                        );
                    }
                }
            }
        }
        // Any future storage codec change needs an explicit review.
        let encoded = TextTuple::<3>::as_bytes(&("a", "bc", "d"));
        assert_eq!(encoded.as_slice(), b"\x01\0\0\0\x02\0\0\0abcd");
    }

    #[test]
    fn text_keys_keep_native_order_and_round_trip_between_codecs() -> anyhow::Result<()> {
        let samples = ["", "\0", "a", "a\0", "ab", "z", "Å", "中文", "🌐"];
        for a in samples {
            for b in samples {
                assert_eq!(
                    IndexText::compare(a.as_bytes(), b.as_bytes()),
                    <&str>::compare(a.as_bytes(), b.as_bytes())
                );
            }
        }

        const NATIVE: TableDefinition<(&str, &str, &str), u64> = TableDefinition::new("compat");
        const FAST: TableDefinition<TextTuple<3>, u64> = TableDefinition::new("compat");
        let db = Database::builder().create_with_backend(InMemoryBackend::new())?;
        let first = db.begin_write()?;
        {
            let mut table = first.open_table(NATIVE)?;
            for (i, sample) in samples.iter().enumerate() {
                table.insert(("TEST", "role", *sample), i as u64)?;
            }
        }
        first.commit()?;
        let second = db.begin_write()?;
        {
            let mut table = second.open_table(FAST)?;
            for (i, sample) in samples.iter().enumerate() {
                let id = ("TEST", "role", *sample);
                assert_eq!(table.get(id)?.unwrap().value(), i as u64);
                table.insert(id, (i + 1) as u64)?;
            }
        }
        second.commit()?;
        let read = db.begin_read()?;
        let table = read.open_table(NATIVE)?;
        for (i, row) in table.iter()?.enumerate() {
            let (id, value) = row?;
            assert_eq!(id.value(), ("TEST", "role", samples[i]));
            assert_eq!(value.value(), (i + 1) as u64);
        }
        Ok(())
    }
}
