//! Receive-only BGP-4 messages (RFC 4271, 4760, 5492, 6793, 7606).
//! We advertise neither ADD-PATH nor extended messages. A peer cannot enlarge
//! the framing budget or cause an allocation based on an unchecked length.
use crate::network_prefix::Prefix;
use anyhow::{Context, Result, ensure};
use std::net::Ipv4Addr;

pub(crate) const MAX_MSG_LEN: usize = 4096;
pub(super) const HEADER: usize = 19;
const AS_TRANS: u32 = 23456;

#[derive(Clone, Copy)]
struct Cursor<'a>(&'a [u8]);

impl<'a> Cursor<'a> {
    fn bytes(&mut self, count: usize) -> Result<&'a [u8]> {
        let (bytes, rest) = self
            .0
            .split_at_checked(count)
            .context("truncated BGP field")?;
        self.0 = rest;
        Ok(bytes)
    }
    fn byte(&mut self) -> Result<u8> {
        Ok(self.bytes(1)?[0])
    }
    fn short(&mut self) -> Result<u16> {
        Ok(u16::from_be_bytes(self.bytes(2)?.try_into()?))
    }
    fn long(&mut self) -> Result<u32> {
        Ok(u32::from_be_bytes(self.bytes(4)?.try_into()?))
    }
    fn block(&mut self, extended: bool) -> Result<Cursor<'a>> {
        let size = if extended {
            self.short()? as usize
        } else {
            self.byte()? as usize
        };
        Ok(Cursor(self.bytes(size)?))
    }
}

#[derive(Debug)]
pub(crate) struct Open {
    pub(super) asn: u32,
    pub(super) hold: u16,
    pub(super) four_octet: bool,
    pub(super) ipv6: bool,
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Segment {
    Seq(Vec<u32>),
    Set(Vec<u32>),
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Path(pub(crate) Vec<Segment>);

impl Path {
    pub(crate) fn origin(&self) -> Option<u32> {
        match self.0.last()? {
            Segment::Seq(seq) => seq.last().copied(),
            Segment::Set(_) => None,
        }
    }

    pub(super) fn heap_bytes(&self) -> usize {
        self.0.capacity() * size_of::<Segment>()
            + self
                .0
                .iter()
                .map(|s| match s {
                    Segment::Seq(v) | Segment::Set(v) => v.capacity() * size_of::<u32>(),
                })
                .sum::<usize>()
    }

    fn parse(mut input: Cursor<'_>, four_octet: bool) -> Result<Self> {
        let mut segments = Vec::new();
        while !input.0.is_empty() {
            let kind = input.byte()?;
            let n = usize::from(input.byte()?);
            ensure!(matches!(kind, 1 | 2) && n > 0, "invalid unicast AS segment");
            let mut seq = Vec::with_capacity(n);
            for _ in 0..n {
                let asn = if four_octet {
                    input.long()?
                } else {
                    u32::from(input.short()?)
                };
                ensure!(asn != 0, "AS0 in path");
                seq.push(asn);
            }
            segments.push(if kind == 1 {
                Segment::Set(seq)
            } else {
                Segment::Seq(seq)
            });
        }
        segments.shrink_to_fit();
        Ok(Self(segments))
    }

    // RFC 6793 §4.2.3: keep a leading span of the old path and append
    // AS4_PATH. A set counts as a single hop, including at the splice.
    fn hops(&self) -> usize {
        self.0
            .iter()
            .map(|s| match s {
                Segment::Seq(v) => v.len(),
                Segment::Set(_) => 1,
            })
            .sum()
    }
    fn restore(&mut self, suffix: Self) {
        let Some(mut keep) = self.hops().checked_sub(suffix.hops()) else {
            return;
        };
        self.0.retain_mut(|s| {
            if keep == 0 {
                return false;
            }
            match s {
                Segment::Seq(v) => {
                    v.truncate(keep);
                    keep -= v.len();
                }
                Segment::Set(_) => keep -= 1,
            }
            true
        });
        self.0.extend(suffix.0);
        self.0.shrink_to_fit();
    }
}

#[derive(Debug, Default)]
pub(crate) struct Update {
    pub(crate) announced: Vec<Prefix>,
    pub(crate) withdrawn: Vec<Prefix>,
    pub(crate) path: Option<Path>,
    pub(super) communities: Vec<u32>,
    pub(crate) treat_as_withdraw: bool,
    pub(super) ipv6: bool,
}

#[derive(Debug)]
pub(crate) enum Message {
    Open(Open),
    Keepalive,
    Update(Update),
    Notification,
}

pub(super) fn length(header: &[u8]) -> Result<usize> {
    ensure!(
        header.len() >= HEADER && header[..16] == [0xff; 16],
        "bad BGP marker"
    );
    let len = u16::from_be_bytes([header[16], header[17]]) as usize;
    let good = match header[18] {
        1 => len >= 29,
        2 => len >= 23,
        3 => len >= 21,
        4 => len == HEADER,
        _ => false,
    };
    ensure!(good && len <= MAX_MSG_LEN, "bad BGP type or size");
    Ok(len)
}

pub(crate) fn decode(bytes: &[u8], four_octet: bool) -> Result<Message> {
    ensure!(length(bytes)? == bytes.len(), "BGP framing mismatch");
    let body = Cursor(&bytes[HEADER..]);
    Ok(match bytes[18] {
        1 => Message::Open(open(body)?),
        2 => Message::Update(update(body, four_octet)?),
        3 => Message::Notification,
        4 => Message::Keepalive,
        _ => unreachable!("type already validated"),
    })
}

pub(super) fn frame(kind: u8, payload: &[u8]) -> Vec<u8> {
    let mut data = Vec::with_capacity(HEADER + payload.len());
    data.extend([0xff; 16]);
    data.extend(((HEADER + payload.len()) as u16).to_be_bytes());
    data.push(kind);
    data.extend(payload);
    data
}

pub(super) fn hello(local_as: u32, id: Ipv4Addr, hold: u16) -> Vec<u8> {
    let mut body = vec![4];
    let legacy = u16::try_from(local_as).unwrap_or(AS_TRANS as u16);
    body.extend(legacy.to_be_bytes());
    body.extend(hold.to_be_bytes());
    body.extend(id.octets());
    // One capability parameter. IPv4 and IPv6 unicast, four-octet ASNs.
    body.extend([20, 2, 18, 1, 4, 0, 1, 0, 1, 1, 4, 0, 2, 0, 1, 65, 4]);
    body.extend(local_as.to_be_bytes());
    frame(1, &body)
}

fn open(mut body: Cursor<'_>) -> Result<Open> {
    ensure!(body.byte()? == 4, "unsupported BGP version");
    let legacy = u32::from(body.short()?);
    let hold = body.short()?;
    let id = body.long()?;
    ensure!(
        legacy != 0 && id != 0 && !matches!(hold, 1 | 2),
        "invalid OPEN identity or hold"
    );
    let mut options = body.block(false)?;
    ensure!(body.0.is_empty(), "trailing OPEN bytes");
    let mut four = None;
    let mut ipv6 = false;
    while !options.0.is_empty() {
        ensure!(options.byte()? == 2, "unsupported OPEN option");
        let mut caps = options.block(false)?;
        while !caps.0.is_empty() {
            let code = caps.byte()?;
            let mut cap = caps.block(false)?;
            match code {
                1 => {
                    ensure!(cap.0.len() == 4, "bad MP capability");
                    ipv6 |= cap.0[..2] == [0, 2] && cap.0[3] == 1;
                }
                65 => {
                    ensure!(cap.0.len() == 4, "bad AS4 capability");
                    let number = cap.long()?;
                    ensure!(
                        number != 0 && four.is_none_or(|v| v == number),
                        "ambiguous OPEN ASN"
                    );
                    four = Some(number);
                }
                _ => {}
            }
        }
    }
    Ok(Open {
        asn: four.unwrap_or(legacy),
        hold,
        four_octet: four.is_some(),
        ipv6,
    })
}

fn nlri(mut input: Cursor<'_>, v6: bool, out: &mut Vec<Prefix>) -> Result<()> {
    while !input.0.is_empty() {
        let len = input.byte()?;
        ensure!(len <= if v6 { 128 } else { 32 }, "invalid NLRI length");
        let width = usize::from(len.div_ceil(8));
        let mut addr = [0; 16];
        let start = if v6 { 0 } else { 12 };
        addr[start..start + width].copy_from_slice(input.bytes(width)?);
        // Unused low bits in the final octet are not significant.
        out.push(
            Prefix {
                v6,
                net: u128::from_be_bytes(addr),
                len,
            }
            .truncate(len),
        );
    }
    Ok(())
}

fn multiprotocol(mut field: Cursor<'_>, reach: bool, routes: &mut Update) -> Result<()> {
    let family = field.short()?;
    ensure!(
        matches!(family, 1 | 2) && field.byte()? == 1,
        "unsupported AFI/SAFI"
    );
    let v6 = family == 2;
    routes.ipv6 |= v6;
    if reach {
        let hop = field.block(false)?;
        if !matches!((family, hop.0.len()), (1, 4) | (2, 16 | 32)) {
            routes.treat_as_withdraw = true;
        }
        field.byte()?; // Transmitter sets the reserved octet to zero, receiver ignores it.
        nlri(field, v6, &mut routes.announced)?;
    } else {
        nlri(field, v6, &mut routes.withdrawn)?;
    }
    Ok(())
}

fn update(mut body: Cursor<'_>, four: bool) -> Result<Update> {
    let mut data = Update::default();
    nlri(body.block(true)?, false, &mut data.withdrawn)?;
    let mut attrs = body.block(true)?;
    let mut seen = [false; 256];
    let mut suffix = None;
    let mut aggregator = None;
    let mut as4_aggregator = false;
    // Distinguish an ambiguous NLRI boundary (reset) from bad path data
    // (remove the affected routes). Never retain an older path on a rejected
    // replacement. Optional attributes we do not use are not retained.
    while !attrs.0.is_empty() {
        let flags = attrs.byte()?;
        let code = attrs.byte()?;
        let mut field = attrs.block(flags & 0x10 != 0)?;
        if std::mem::replace(&mut seen[usize::from(code)], true) {
            ensure!(!matches!(code, 14 | 15), "duplicate MP attribute");
            continue;
        }
        let class = flags & 0xe0;
        let valid_flags = match code {
            1..=3 | 5 | 6 => class == 0x40,
            4 | 9 | 10 | 14 | 15 => class == 0x80,
            7 | 8 | 16..=18 | 32 => matches!(class, 0xc0 | 0xe0),
            _ => flags & 0x80 != 0,
        };
        if !valid_flags {
            if matches!(code, 6 | 7 | 17 | 18) {
                continue;
            }
            data.treat_as_withdraw = true;
        }
        match code {
            1 => data.treat_as_withdraw |= !matches!(field.0, [0..=2]),
            2 => match Path::parse(field, four) {
                Ok(p) => data.path = Some(p),
                Err(_) => data.treat_as_withdraw = true,
            },
            3 | 4 | 5 | 9 => data.treat_as_withdraw |= field.0.len() != 4,
            7 if field.0.len() == if four { 8 } else { 6 } => {
                aggregator = Some(if four {
                    field.long()?
                } else {
                    u32::from(field.short()?)
                });
            }
            8 => {
                data.treat_as_withdraw |= field.0.is_empty() || !field.0.len().is_multiple_of(4);
                while field.0.len() >= 4 {
                    data.communities.push(field.long()?);
                }
            }
            10 => data.treat_as_withdraw |= field.0.is_empty() || !field.0.len().is_multiple_of(4),
            14 | 15 => multiprotocol(field, code == 14, &mut data)?,
            16 => data.treat_as_withdraw |= field.0.is_empty() || !field.0.len().is_multiple_of(8),
            17 if !four && !field.0.is_empty() => suffix = Path::parse(field, true).ok(),
            18 if !four && field.0.len() == 8 => as4_aggregator = field.long()? != 0,
            32 => data.treat_as_withdraw |= field.0.is_empty() || !field.0.len().is_multiple_of(12),
            _ => {}
        }
    }
    if !body.0.is_empty() {
        data.treat_as_withdraw |= !seen[3];
        nlri(body, false, &mut data.announced)?;
    }
    if !data.announced.is_empty() {
        data.treat_as_withdraw |= !seen[1] || !seen[2];
    }
    if let (Some(path), Some(as4)) = (&mut data.path, suffix)
        && !(as4_aggregator && aggregator.is_some_and(|a| a != AS_TRANS))
    {
        path.restore(as4);
    }
    Ok(data)
}
