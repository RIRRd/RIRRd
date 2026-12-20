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

// redb serializes a key for the size check and again for the tree operation.
// Keep the common short keys on the stack, using exactly the same bytes as
// redb. Longer identifiers and attribute values retain the original codec.
pub(crate) enum TupleBytes<const CAPACITY: usize> {
    Short { data: [u8; CAPACITY], len: usize },
    Long(Vec<u8>),
}

impl<const CAPACITY: usize> AsRef<[u8]> for TupleBytes<CAPACITY> {
    fn as_ref(&self) -> &[u8] {
        match self {
            Self::Short { data, len } => &data[..*len],
            Self::Long(bytes) => bytes,
        }
    }
}

impl<const CAPACITY: usize> TupleBytes<CAPACITY> {
    #[inline]
    fn encode<const N: usize>(fields: [&str; N], fallback: impl FnOnce() -> Vec<u8>) -> Self {
        let header = (N - 1) * size_of::<u32>();
        let len = fields
            .iter()
            .fold(header, |n, field| n.saturating_add(field.len()));
        if len > CAPACITY {
            return Self::Long(fallback());
        }
        let mut data = [0; CAPACITY];
        for (i, field) in fields[..N - 1].iter().enumerate() {
            let offset = i * size_of::<u32>();
            data[offset..offset + 4].copy_from_slice(&(field.len() as u32).to_le_bytes());
        }
        let mut pos = header;
        for field in fields {
            data[pos..pos + field.len()].copy_from_slice(field.as_bytes());
            pos += field.len();
        }
        Self::Short { data, len }
    }
}

macro_rules! text_key {
    ($count:literal, $tuple:ty, $capacity:literal, [$($index:tt),+]) => {
        impl Value for TextTuple<$count> {
            type SelfType<'a> = <$tuple as Value>::SelfType<'a>;
            type AsBytes<'a> = TupleBytes<$capacity>;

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
                TupleBytes::encode([$(value.$index),+], || <$tuple>::as_bytes(value))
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

text_key!(2, (IndexText, IndexText), 64, [0, 1]);
text_key!(3, (IndexText, IndexText, IndexText), 80, [0, 1, 2]);
text_key!(
    5,
    (IndexText, IndexText, IndexText, IndexText, IndexText),
    96,
    [0, 1, 2, 3, 4]
);

#[cfg(test)]
mod tests {
    use super::*;
    use redb::{Database, ReadableTable, TableDefinition, backends::InMemoryBackend};

    #[test]
    fn short_and_long_keys_match_the_native_tuple_bytes() {
        macro_rules! check {
            ($n:literal, $native:ty, $row:expr, $capacity:literal) => {{
                let row = $row;
                let native = <$native>::as_bytes(&row);
                let encoded = TextTuple::<$n>::as_bytes(&row);
                assert_eq!(
                    matches!(encoded, TupleBytes::Short { .. }),
                    native.len() <= $capacity
                );
                assert_eq!(encoded.as_ref(), native);
                assert_eq!(TextTuple::<$n>::from_bytes(encoded.as_ref()), row);
            }};
        }
        // Exercise every byte around each size transition, including a long
        // final component whose length is implicit in the native layout.
        for n in (0..=100).chain([1024, 65537]) {
            let data = "x".repeat(n);
            let s = data.as_str();
            check!(2, (&str, &str), ("TEST", s), 64);
            check!(3, (&str, &str, &str), (s, "\0", "🌐"), 80);
            check!(
                5,
                (&str, &str, &str, &str, &str),
                ("", "Å", s, "role", "a\0"),
                96
            );
        }
    }

    #[test]
    fn text_tuple_boundaries_and_order_match_redb() {
        macro_rules! same {
            ($n:literal, $left:expr, $right:expr) => {{
                let left = TextTuple::<$n>::as_bytes(&$left);
                let right = TextTuple::<$n>::as_bytes(&$right);
                assert_eq!(
                    TextTuple::<$n>::compare(left.as_ref(), right.as_ref()),
                    $left.cmp(&$right)
                );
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
        assert_eq!(encoded.as_ref(), b"\x01\0\0\0\x02\0\0\0abcd");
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
