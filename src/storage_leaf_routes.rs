//! Prefix and range index pages as plain rows for "what covers this address".
//!
//! These searches read one page for most registries they ask, and only need a
//! network, a length and an origin. A decoded index page repeats the names of
//! its source and class in every key. Big-endian rows without them take about
//! a seventh of the space, order like their bytes, and share the page cache.
use super::*;
use compact::tables::ReadTable;

/// Distinguishes these rows from decoded pages of the same table.
const ROWS: u8 = PREFIX | 1 << 7;
const V4: usize = 4 + 1 + 4;
const V6: usize = 16 + 1 + 4;
/// Fixed fields at the end of every key: network, length, origin.
const NUMBERS: usize = 16 + 1 + 4;

const BLOCK_ROW: usize = 4 + 1;

type Route = (u128, u8, u32);
type RouteTable = ReadTable<PrefixIndexKey, ()>;

fn width(class: &str) -> Result<usize> {
    match class {
        "route" => Ok(V4),
        "route6" => Ok(V6),
        _ => anyhow::bail!("unexpected class in the route index"),
    }
}

fn pack((net, len, origin): Route, width: usize) -> ([u8; V6], usize) {
    let mut row = [0; V6];
    let net_bytes = width - 5;
    row[..net_bytes].copy_from_slice(&net.to_be_bytes()[16 - net_bytes..]);
    row[net_bytes] = len;
    row[net_bytes + 1..width].copy_from_slice(&origin.to_be_bytes());
    (row, width)
}

fn unpack(row: &[u8]) -> Route {
    let net_bytes = row.len() - 5;
    let mut net = [0; 16];
    net[16 - net_bytes..].copy_from_slice(&row[..net_bytes]);
    let mut origin = [0; 4];
    origin.copy_from_slice(&row[net_bytes + 1..]);
    (
        u128::from_be_bytes(net),
        row[net_bytes],
        u32::from_be_bytes(origin),
    )
}

/// One row: all IPv4 routes of the page as its key, all IPv6 as its value.
fn decode_routes(kind: u8, upper: &[u8], data: &[u8]) -> Result<Run> {
    debug_assert_eq!(kind, ROWS);
    let (n, _) = page_size(&mut &*data)?;
    let mut v4 = Vec::with_capacity(n.min(16_384) * V4);
    let mut v6 = Vec::new();
    let (mut names, mut size) = (Vec::new(), 0);
    page_rows(PREFIX, upper, data, |key, _| {
        // The key was checked: lengths and names, then the numbers.
        let (before, numbers) = key.split_at(key.len() - NUMBERS);
        if before != names {
            size = width(PrefixIndexKey::from_bytes(key).1)?;
            names = before.to_vec();
        }
        let (net, rest) = numbers.split_at(16);
        let net = u128::from_le_bytes(net.try_into()?);
        ensure!(size == V6 || net >> 32 == 0, "invalid IPv4 route index row");
        let origin = u32::from_le_bytes(rest[1..].try_into()?);
        let (row, _) = pack((net, rest[0], origin), size);
        let rows = if size == V4 { &mut v4 } else { &mut v6 };
        rows.extend_from_slice(&row[..size]);
        Ok(())
    })?;
    let mut run = Run::with_page_capacity(1, v4.len() + v6.len());
    run.push(&v4, &v6)?;
    Ok(run)
}

/// The aligned blocks of a page of address or AS ranges: network and length.
fn decode_blocks(kind: u8, upper: &[u8], data: &[u8]) -> Result<Run> {
    let (n, _) = page_size(&mut &*data)?;
    let mut blocks = Vec::with_capacity(n.min(16_384) * BLOCK_ROW);
    page_rows(kind & !(1 << 7), upper, data, |key, _| {
        let (_, net, len, _, _) = CoverIndexKey::from_bytes(key);
        let row = block_row(net, len);
        // Ranges which share a block are neighbours.
        if !blocks.ends_with(&row) {
            blocks.extend_from_slice(&row);
        }
        Ok(())
    })?;
    let mut run = Run::with_page_capacity(1, blocks.len());
    run.push(&blocks, &[])?;
    Ok(run)
}

fn block_row(net: u32, len: u8) -> [u8; BLOCK_ROW] {
    let [a, b, c, d] = net.to_be_bytes();
    [a, b, c, d, len]
}

fn rows(run: &Run, width: usize) -> &[u8] {
    if width == V4 {
        run.key(0)
    } else {
        run.value(0)
    }
}

/// The number of leading rows which are at or before `bound`, or before it.
fn before(rows: &[u8], bound: Route, width: usize, inclusive: bool) -> usize {
    let (bound, _) = pack(bound, width);
    let (mut left, mut right) = (0, rows.len() / width);
    while left < right {
        let mid = left + (right - left) / 2;
        let order = rows[mid * width..][..width].cmp(&bound[..width]);
        if order.is_lt() || (inclusive && order.is_eq()) {
            left = mid + 1;
        } else {
            right = mid;
        }
    }
    left
}

/// The fence of this key, and how much of it names the source and class.
fn route_fence(source: &str, class: &str, (net, len, origin): Route) -> (Vec<u8>, usize) {
    let key = PrefixIndexKey::as_bytes(&(source, class, net, len, origin));
    let fence = fence(PREFIX, &key, &[]);
    let names = fence.len() - NUMBERS;
    (fence, names)
}

/// Routes of one source and class in index order.
pub(crate) enum Routes<'a> {
    Rows(Rows<'a, PrefixIndexKey, ()>),
    Leaf {
        pages: Physical<'a>,
        names: Vec<u8>,
        width: usize,
        last: Route,
        page: Option<(Arc<Run>, Range<usize>)>,
        ended: bool,
    },
}

impl Routes<'_> {
    fn step(&mut self) -> Result<Option<Route>> {
        let (pages, names, width, last, page, ended) = match self {
            Self::Rows(rows) => {
                let Some(row) = rows.next().transpose()? else {
                    return Ok(None);
                };
                let (_, _, net, len, origin) = row.0.value();
                return Ok(Some((net, len, origin)));
            }
            Self::Leaf {
                pages,
                names,
                width,
                last,
                page,
                ended,
            } => (pages, names, *width, *last, page, ended),
        };
        loop {
            if let Some((run, range)) = page
                && let Some(i) = range.next()
            {
                return Ok(Some(unpack(&rows(run, width)[i * width..][..width])));
            }
            if *ended {
                return Ok(None);
            }
            let Some(entry) = pages.next().transpose()? else {
                *ended = true;
                continue;
            };
            let (upper, data) = entry;
            let source = source_of(names)?.len() + 2;
            if !upper.value().starts_with(&names[..source]) {
                *ended = true;
                continue;
            }
            // A page which ends in a later class holds the end of this one.
            let within = upper.value().starts_with(names);
            let run = page_with(ROWS, upper.value(), data.value(), decode_routes)?;
            let end = before(rows(&run, width), last, width, true);
            *ended = !within || end < rows(&run, width).len() / width;
            *page = Some((run, 0..end));
        }
    }
}

impl Iterator for Routes<'_> {
    type Item = Result<Route>;
    fn next(&mut self) -> Option<Self::Item> {
        self.step().transpose()
    }
}

impl RouteTable {
    /// All routes from the first of one block up to the last of another.
    pub(crate) fn routes(
        &self,
        source: &str,
        class: &str,
        first: (u128, u8),
        last: (u128, u8),
    ) -> Result<Routes<'_>> {
        let (first, last) = ((first.0, first.1, 0), (last.0, last.1, u32::MAX));
        let Self::Leaf(read) = self else {
            let bound = |(net, len, origin)| (source, class, net, len, origin);
            return Ok(Routes::Rows(self.range(bound(first)..=bound(last))?));
        };
        let width = width(class)?;
        let (fence, names) = route_fence(source, class, first);
        let mut routes = Routes::Leaf {
            pages: read.table.range(fence.as_slice()..)?,
            names: fence[..names].to_vec(),
            width,
            last,
            page: None,
            ended: false,
        };
        // Only the first page can hold rows before the range.
        if let Some(row) = routes.step()?
            && let Routes::Leaf {
                page: Some((run, range)),
                ..
            } = &mut routes
        {
            range.start = if row < first {
                before(rows(run, width), first, width, false).min(range.end)
            } else {
                range.start - 1
            };
        }
        Ok(routes)
    }

    /// The last block with a route at or before this one.
    pub(crate) fn last_route(
        &self,
        source: &str,
        class: &str,
        net: u128,
        len: u8,
    ) -> Result<Option<(u128, u8)>> {
        let bound = (net, len, u32::MAX);
        let Self::Leaf(read) = self else {
            let last = (source, class, net, len, u32::MAX);
            let mut rows = self.range((source, class, 0, 0, 0)..=last)?;
            let Some(row) = rows.next_back().transpose()? else {
                return Ok(None);
            };
            let (_, _, net, len, _) = row.0.value();
            return Ok(Some((net, len)));
        };
        let width = width(class)?;
        let (fence, names) = route_fence(source, class, bound);
        if let Some(entry) = read.table.range(fence.as_slice()..)?.next() {
            let (upper, data) = entry?;
            if same_source(upper.value(), &fence)? {
                let run = page_with(ROWS, upper.value(), data.value(), decode_routes)?;
                let rows = rows(&run, width);
                if let Some(i) = before(rows, bound, width, true).checked_sub(1) {
                    let (net, len, _) = unpack(&rows[i * width..][..width]);
                    return Ok(Some((net, len)));
                }
            }
        }
        // The fence of the page before is itself the last key of that page.
        let Some(entry) = read.table.range(..fence.as_slice())?.next_back() else {
            return Ok(None);
        };
        let upper = entry?.0;
        let Some(numbers) = upper.value().strip_prefix(&fence[..names]) else {
            return Ok(None);
        };
        ensure!(numbers.len() == NUMBERS, "invalid route index fence");
        let (net, len, _) = unpack(numbers);
        Ok(Some((net, len)))
    }
}

impl ReadTable<CoverIndexKey, ()> {
    /// The last aligned block with a range at or before this one.
    pub(crate) fn last_block(
        &self,
        source: &str,
        net: u128,
        len: u8,
    ) -> Result<Option<(u128, u8)>> {
        let net = u32::try_from(net)?;
        let end = (source, net, len + 1, 0, "");
        let Self::Leaf(read) = self else {
            let mut rows = self.range((source, 0, 0, 0, "")..end)?;
            let Some(row) = rows.next_back().transpose()? else {
                return Ok(None);
            };
            let (_, net, len, _, _) = row.0.value();
            return Ok(Some((net.into(), len)));
        };
        let answer = |row: &[u8]| -> Result<Option<(u128, u8)>> {
            let (net, len) = row.split_first_chunk().context("short range index row")?;
            let len = *len.first().context("short range index row")?;
            Ok(Some((u32::from_be_bytes(*net).into(), len)))
        };
        let fence = fence(read.kind, &CoverIndexKey::as_bytes(&end), &[]);
        if let Some(entry) = read.table.range(fence.as_slice()..)?.next() {
            let (upper, data) = entry?;
            if same_source(upper.value(), &fence)? {
                let kind = read.kind | 1 << 7;
                let run = page_with(kind, upper.value(), data.value(), decode_blocks)?;
                let (rows, _) = run.key(0).as_chunks::<BLOCK_ROW>();
                let after = rows.partition_point(|row| *row <= block_row(net, len));
                if let Some(i) = after.checked_sub(1) {
                    return answer(&rows[i]);
                }
            }
        }
        // As above, the page before ends with its own fence.
        let Some(entry) = read.table.range(..fence.as_slice())?.next_back() else {
            return Ok(None);
        };
        let upper = entry?.0;
        match upper.value().strip_prefix(limits(source).0.as_slice()) {
            Some(rest) => answer(rest),
            None => Ok(None),
        }
    }
}
