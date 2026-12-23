//! Every "what contains this" search against a plain scan of the same objects.
use super::graphql::{Filters, IpRelation, IpSpan, TextSearch};
use super::*;

struct Random(u64);
impl Random {
    fn below(&mut self, limit: u64) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0 % limit
    }
}

/// Clustered blocks, so that neighbours share long prefixes with each other.
fn block(random: &mut Random, width: u8) -> RoutePrefix {
    let base = [0x0a00_0000_u128, 0x0a01_8000, 0xc000_0200, 0xffff_ff00][random.below(4) as usize];
    let base = base << (width - 32);
    let length = match random.below(12) {
        0 => 0,
        1 => width,
        _ => random.below(u64::from(width) + 1) as u8,
    };
    let noise = u128::from(random.below(1 << 24)) << random.below(u64::from(width) - 23);
    let mut block = RoutePrefix {
        network: base ^ noise,
        length,
        width,
    };
    block.network = block.network_at(length);
    block
}

fn text(block: &RoutePrefix) -> String {
    if block.width == 32 {
        format!("{}/{}", Ipv4Addr::from(block.network as u32), block.length)
    } else {
        format!("{}/{}", Ipv6Addr::from(block.network), block.length)
    }
}

struct Row {
    source: usize,
    class: &'static str,
    key: String,
    /// Set for ranges as the block which contains the query, else the prefix.
    first: u128,
    last: u128,
    length: Option<u8>,
    origin: u32,
}

fn rows(random: &mut Random, sources: &[String]) -> Vec<Row> {
    let mut rows = Vec::new();
    for _ in 0..700 {
        // The last source stays without allocations, the one before without any row.
        let source = [0, 0, 0, 1, 1, 3][random.below(6) as usize];
        let kind = random.below(if source == 3 { 2 } else { 5 });
        let width = if kind == 1 || kind == 3 { 128 } else { 32 };
        let area = block(random, width);
        let (first, last) = (area.network, area.network | area.host_mask(area.length));
        let mut row = Row {
            source,
            class: "",
            key: text(&area),
            first,
            last,
            length: Some(area.length),
            origin: 64496 + random.below(3) as u32,
        };
        match kind {
            0 | 1 => {
                row.class = if width == 32 { "route" } else { "route6" };
                row.key = format!("{}AS{}", row.key, row.origin).to_ascii_uppercase();
            }
            3 => {
                row.class = "inet6num";
                row.key = row.key.to_ascii_uppercase();
            }
            _ => {
                // Allocations need not be aligned.
                let last = (last + u128::from(random.below(700))).min(u128::from(u32::MAX));
                (row.last, row.length) = (last, None);
                if kind == 2 {
                    row.class = "inetnum";
                    let address = |value: u128| Ipv4Addr::from(value as u32);
                    row.key = format!("{} - {}", address(first), address(last));
                } else {
                    row.class = "as-block";
                    row.key = format!("AS{first} - AS{last}");
                }
            }
        }
        rows.push(row);
    }
    rows.sort_by(|a, b| (a.source, a.class, &a.key).cmp(&(b.source, b.class, &b.key)));
    rows.dedup_by(|a, b| (a.source, a.class, &a.key) == (b.source, b.class, &b.key));
    assert_eq!(sources.len(), 4);
    rows
}

fn fill(store: &Store, sources: &[String], rows: &[Row]) -> Result<()> {
    for (index, source) in sources.iter().enumerate() {
        let objects = rows.iter().filter(|row| row.source == index).map(|row| {
            let text = match row.class {
                "route" | "route6" => {
                    let prefix = row.key.rsplit_once("AS").unwrap().0;
                    format!("{}: {prefix}\norigin: AS{}\n", row.class, row.origin)
                }
                class => format!("{class}: {}\n", row.key),
            };
            crate::rpsl::parse(&format!("{text}source: {source}\n")).map_err(anyhow::Error::msg)
        });
        store.replace_source(source, objects)?;
    }
    Ok(())
}

fn names(objects: &[Object], sources: &[String]) -> Vec<(usize, String, String)> {
    let place = |object: &Object| sources.iter().position(|s| *s == object.source).unwrap();
    objects
        .iter()
        .map(|object| (place(object), object.class.clone(), object.key.clone()))
        .collect()
}

#[test]
fn searches_for_containing_blocks_equal_a_scan() -> Result<()> {
    let sources = ["AA", "BB", "EMPTY", "ZZ"].map(str::to_owned);
    for seed in 1..=3u64 {
        let mut random = Random(seed.wrapping_mul(0x9e37_79b9_7f4a_7c15));
        let rows = rows(&mut random, &sources);
        let dir = tempfile::tempdir()?;
        let native = Store::open(&dir.path().join("native.redb"))?;
        let compact = Store::open_compact(&dir.path().join("compact.redb"))?;
        for store in [&native, &compact] {
            fill(store, &sources, &rows)?;
        }
        for round in 0..160 {
            let width = if round % 2 == 0 { 32 } else { 128 };
            let query = block(&mut random, width);
            let (first, last) = (query.network, query.network | query.host_mask(query.length));
            let (class, allocation) = if width == 32 {
                ("route", "inetnum")
            } else {
                ("route6", "inet6num")
            };
            let containing = |class: &str| {
                rows.iter()
                    .filter(|row| row.class == class && row.first <= first && row.last >= last)
                    .collect::<Vec<_>>()
            };
            let mut routes = containing(class);
            routes.sort_by_key(|row| (row.source, std::cmp::Reverse(row.length), row.origin));
            let identity = |row: &&Row| (row.source, row.class.to_owned(), row.key.clone());
            let expected: Vec<_> = routes.iter().map(identity).collect();
            let prefix = text(&query);
            let mut all: Vec<_> = expected.clone();
            all.extend(containing(allocation).iter().map(identity));
            all.sort();

            let shorter = routes.iter().filter(|row| row.length < Some(query.length));
            let nearest = shorter.clone().map(|row| row.length).max();
            let nearest: Vec<_> = shorter
                .filter(|row| Some(row.length) == nearest)
                .map(identity)
                .collect();

            let number = query.network as u32;
            let mut blocks: Vec<_> = rows
                .iter()
                .filter(|row| row.class == "as-block")
                .filter(|row| (row.first..=row.last).contains(&u128::from(number)))
                .map(|row| identity(&row))
                .collect();
            blocks.sort();

            for store in [&native, &compact] {
                let only = [class.to_owned()];
                let found = store.covering_resources(class, &prefix, &sources, &only, 5000)?;
                assert_eq!(names(&found, &sources), expected, "{seed} {prefix}");
                let few = store.covering_resources(class, &prefix, &sources, &only, 3)?;
                let few = names(&few, &sources);
                assert_eq!(few, expected[..expected.len().min(3)]);

                let found = store.covering_resources(class, &prefix, &sources, &[], 5000)?;
                let mut found = names(&found, &sources);
                assert!(found.is_sorted_by_key(|row| row.0));
                found.sort();
                assert_eq!(found, all, "{seed} {prefix}");

                let closest = PrefixMatch::ClosestCovering;
                let found =
                    store.routes_matching_prefix(class, &prefix, closest, &sources, 5000)?;
                assert_eq!(names(&found, &sources), nearest, "{seed} {prefix}");

                let mut origins = Vec::new();
                let area = crate::network_prefix::Prefix::parse(&prefix).unwrap();
                store.visit_route_origins(area, false, &sources, |source, found, asn| {
                    let key = format!("{found}AS{asn}").to_ascii_uppercase();
                    origins.push((source, class.to_owned(), key));
                    Ok(true)
                })?;
                assert_eq!(origins, expected, "{seed} {prefix}");

                let search = |classes: &[String], options: Filters| -> Result<_> {
                    let found =
                        store.graphql_objects(None, &sources, classes, &[], &options, 5000)?;
                    let mut found = names(&found, &sources);
                    found.sort();
                    Ok(found)
                };
                let span = || IpSpan::parse(&prefix);
                let classes = [class.to_owned(), allocation.to_owned()];
                let cover = Filters {
                    ip: vec![(IpRelation::Cover, span()?)],
                    ..Default::default()
                };
                assert_eq!(search(&classes, cover)?, all, "{seed} {prefix}");
                let exact = Filters {
                    ip: vec![(IpRelation::Exact, span()?)],
                    ..Default::default()
                };
                let mut same: Vec<_> = containing(class)
                    .into_iter()
                    .chain(containing(allocation))
                    .filter(|row| (row.first, row.last) == (first, last))
                    .map(|row| identity(&row))
                    .collect();
                same.sort();
                assert_eq!(search(&classes, exact)?, same, "{seed} {prefix}");
                let asn = Filters {
                    text: Some(TextSearch::Asn(number)),
                    ..Default::default()
                };
                let found = search(&["as-block".to_owned()], asn)?;
                assert_eq!(found, blocks, "{seed} AS{number}");
            }
        }
    }
    Ok(())
}

#[test]
fn packed_route_rows_equal_the_plain_index() -> Result<()> {
    let mut random = Random(0x2545_f491_4f6c_dd1d);
    let dir = tempfile::tempdir()?;
    let native = Store::open(&dir.path().join("native.redb"))?;
    let compact = Store::open_compact(&dir.path().join("compact.redb"))?;
    // Allocations of any size, so that several rows share one aligned block.
    for store in [&native, &compact] {
        let mut random = Random(99);
        let mut seen = std::collections::HashSet::new();
        let ranges = (0..5000).filter_map(|i| {
            let first = block(&mut random, 32).network as u32;
            let last = first.saturating_add(random.below(70_000) as u32 + i);
            let (first, last) = (Ipv4Addr::from(first), Ipv4Addr::from(last));
            seen.insert((first, last)).then(|| {
                crate::rpsl::parse(&format!("inetnum: {first} - {last}\nsource: AAB\n"))
                    .map_err(anyhow::Error::msg)
            })
        });
        store.replace_source("AAB", ranges)?;
    }
    // Enough rows for several pages, one of which holds the end of the IPv4
    // and the start of the IPv6 routes. Source names are prefixes of others.
    for (source, count) in [("AA", 9000), ("AAA", 40), ("BB", 1)] {
        let mut routes = std::collections::BTreeSet::new();
        while routes.len() < count {
            let width = [32, 32, 128][random.below(3) as usize];
            let class = if width == 32 { "route" } else { "route6" };
            routes.insert((class, text(&block(&mut random, width)), random.below(4)));
        }
        for store in [&native, &compact] {
            store.replace_source(
                source,
                routes.iter().map(|(class, prefix, origin)| {
                    crate::rpsl::parse(&format!(
                        "{class}: {prefix}\norigin: AS{origin}\nsource: {source}\n"
                    ))
                    .map_err(anyhow::Error::msg)
                }),
            )?;
        }
    }
    let read = compact.read_transaction()?;
    let pages = read.open_table(leaf::definitions()[3])?.len()?;
    assert!(pages >= 5, "{pages}");
    let (plain, packed) = (
        native.prefixes_table(&*native.read_transaction()?)?,
        compact.prefixes_table(&read)?,
    );
    let ranges = read.open_table(leaf::definitions()[5])?.len()?;
    assert!(ranges >= 3, "{ranges}");
    let (plain_ranges, packed_ranges) = (
        native.inetnum_table(&*native.read_transaction()?)?,
        compact.inetnum_table(&read)?,
    );
    for _ in 0..4000 {
        let source = ["AAB", "AAB", "AAB", "AA", "ZZ"][random.below(5) as usize];
        let block = block(&mut random, 32);
        assert_eq!(
            packed_ranges.last_block(source, block.network, block.length)?,
            plain_ranges.last_block(source, block.network, block.length)?,
            "{source} {}",
            text(&block)
        );
    }
    let mut found = 0;
    for round in 0..4000 {
        let source = ["AA", "AA", "AA", "AAA", "BB", "AB", "ZZ"][random.below(7) as usize];
        let (class, width) = [("route", 32), ("route6", 128)][random.below(2) as usize];
        let (a, b) = (block(&mut random, width), block(&mut random, width));
        let place = |block: &RoutePrefix| (block.network, block.length);
        assert_eq!(
            packed.last_route(source, class, a.network, a.length)?,
            plain.last_route(source, class, a.network, a.length)?,
            "{source} {class} {}",
            text(&a)
        );
        let (first, last) = match round % 4 {
            0 => (place(&a), place(&a)),
            1 => (place(&a), (a.network | a.host_mask(a.length), width)),
            2 => (place(&a).min(place(&b)), place(&a).max(place(&b))),
            _ => ((0, 0), place(&a)),
        };
        let take = if round % 40 < 4 { usize::MAX } else { 50 };
        let list = |table: &ReadTable<PrefixIndexKey, ()>| -> Result<Vec<_>> {
            table
                .routes(source, class, first, last)?
                .take(take)
                .collect()
        };
        let expected = list(&plain)?;
        found += expected.len();
        assert_eq!(
            list(&packed)?,
            expected,
            "{source} {class} {first:?} {last:?}"
        );
    }
    assert!(found > 100_000, "{found}");
    Ok(())
}

#[test]
fn damaged_pages_are_refused() -> Result<()> {
    use compact::checked_successor;
    const LAYOUT: &[usize] = &[0, 0, 16, 1, 4];
    let key = |source: &str, class: &str, net: u128, len: u8, origin: u32| {
        <PrefixIndexKey as redb::Value>::as_bytes(&(source, class, net, len, origin))
    };
    let mut random = Random(77);
    let mut pick = || {
        let name = ["A", "AB", "B", "é"][random.below(4) as usize];
        let net = u128::from(random.below(600)) << (8 * random.below(15));
        key(
            "S",
            name,
            net,
            random.below(3) as u8,
            255 + random.below(3) as u32,
        )
    };
    for _ in 0..20_000 {
        let (a, b) = (pick(), pick());
        let order = <PrefixIndexKey as redb::Key>::compare(&a, &b);
        assert_eq!(checked_successor(&a, &b, LAYOUT)?, order);
    }
    let last = key("S", "AB", 5, 8, 9);
    let refused = |key: &[u8]| assert!(checked_successor(&last, key, LAYOUT).is_err());
    refused(&key("T", "AB", 6, 8, 9));
    let good = key("S", "AC", 6, 8, 9);
    for cut in 0..good.len() {
        refused(&good[..cut]);
    }
    refused(&[good.as_slice(), &[0]].concat());
    let mut text = good.clone();
    text[18] = 0xff;
    refused(&text);
    for header in 0..4 {
        for size in [0, 200, u32::MAX] {
            let mut lens = good.clone();
            lens[4 * header..][..4].copy_from_slice(&size.to_le_bytes());
            refused(&lens);
        }
    }
    Ok(())
}
