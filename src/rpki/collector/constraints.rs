//! Apply operator-supplied trust-anchor resource boundaries. A ROA proves
//! control of the IP block, not ownership of its origin ASN. For an ASPA
//! the signed resource is the customer ASN, never the provider list.
use anyhow::{Context, Result, ensure};
use std::{collections::BTreeMap, net::IpAddr, path::Path};

#[derive(Default)]
struct Intervals(Vec<(u128, u128)>);
impl Intervals {
    fn merge(&mut self) {
        self.0.sort_unstable();
        let mut ranges = Vec::<(u128, u128)>::new();
        for (start, end) in self.0.drain(..) {
            if let Some(last) = ranges.last_mut()
                && last.1.saturating_add(1) >= start
            {
                last.1 = last.1.max(end);
            } else {
                ranges.push((start, end))
            }
        }
        self.0 = ranges;
    }
    fn first(&self, start: u128) -> Option<(u128, u128)> {
        self.0
            .get(self.0.partition_point(|&(_, end)| end < start))
            .copied()
    }
}
#[derive(Default)]
struct Bounds {
    allow: Intervals,
    deny: Intervals,
}
impl Bounds {
    fn accepts(&self, start: u128, end: u128) -> bool {
        (self.allow.0.is_empty()
            || self
                .allow
                .first(start)
                .is_some_and(|(left, right)| left <= start && end <= right))
            && self.deny.first(start).is_none_or(|(left, _)| left > end)
    }
}
#[derive(Default)]
pub(super) struct Limits([Bounds; 3]);

fn key(ip: IpAddr) -> (usize, u128) {
    match ip {
        IpAddr::V4(v) => (1, u32::from(v).into()),
        IpAddr::V6(v) => (2, v.into()),
    }
}
fn endpoint(s: &str) -> Result<(usize, u128)> {
    if let Ok(ip) = s.parse::<IpAddr>() {
        Ok(key(ip))
    } else {
        Ok((0, s.parse::<u32>()?.into()))
    }
}
impl Limits {
    fn parse(text: &str) -> Result<Self> {
        let mut ranges = Self::default();
        for line in text.lines() {
            let line = line.split('#').next().unwrap_or_default().trim();
            if line.is_empty() {
                continue;
            }
            let (op, value) = line
                .split_once(char::is_whitespace)
                .context("constraint lacks a range")?;
            let value = value.trim();
            let (family, start, end) = if value.contains('/') {
                let net = value.parse::<rpki::resources::Prefix>()?;
                let (f, a) = key(net.min_addr());
                (f, a, key(net.max_addr()).1)
            } else {
                let (a, b) = value.split_once('-').unwrap_or((value, value));
                let (f, start) = endpoint(a.trim())?;
                let (g, end) = endpoint(b.trim())?;
                ensure!(f == g && start <= end, "invalid constraint interval");
                (f, start, end)
            };
            let range = &mut ranges.0[family];
            match op {
                "allow" => &mut range.allow,
                "deny" => &mut range.deny,
                _ => anyhow::bail!("unknown TAL constraint operation"),
            }
            .0
            .push((start, end));
        }
        for r in &mut ranges.0 {
            r.allow.merge();
            r.deny.merge();
        }
        Ok(ranges)
    }
    pub(super) fn permits(&self, addr: IpAddr, len: u8) -> bool {
        let (family, start) = key(addr);
        let bits = (if family == 1 { 32 } else { 128 }) - len;
        let host = 1_u128.checked_shl(bits.into()).unwrap_or(0).wrapping_sub(1);
        self.0[family].accepts(start, start | host)
    }
    pub(super) fn customer(&self, asn: u32) -> bool {
        self.0[0].accepts(asn.into(), asn.into())
    }
}

pub(super) fn load(dir: &Path) -> Result<BTreeMap<String, Limits>> {
    let mut tals = BTreeMap::new();
    for entry in std::fs::read_dir(dir)? {
        let path = entry?.path();
        if path.extension().is_none_or(|ext| ext != "tal") {
            continue;
        }
        let id = path
            .file_stem()
            .and_then(|s| s.to_str())
            .context("invalid TAL name")?;
        ensure!(!id.starts_with('.') && path.is_file(), "unexpected TAL");
        let rules = path.with_extension("constraints");
        let limits = match std::fs::read_to_string(&rules) {
            Ok(s) => Limits::parse(&s).with_context(|| format!("invalid constraints for {id}"))?,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound && !rules.is_symlink() => {
                Limits::default()
            }
            Err(e) => return Err(e.into()),
        };
        tals.insert(id.to_owned(), limits);
    }
    ensure!(!tals.is_empty(), "no configured trust anchors");
    Ok(tals)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn enforce_whole_range_and_deny_precedence() -> Result<()> {
        let s = Limits::parse(
            "allow 192.0.2.0/25\nallow 192.0.2.128 - 192.0.2.255 # rest\ndeny 192.0.2.33\nallow 64496 - 64499\ndeny 64498\ndeny 2001:db8::/48",
        )?;
        assert!(!s.permits("192.0.2.0".parse()?, 24));
        assert!(s.permits("192.0.2.128".parse()?, 25));
        assert!(!s.permits("192.0.3.0".parse()?, 24));
        assert!(!s.permits("::".parse()?, 0));
        assert!(s.customer(64497) && !s.customer(64498) && !s.customer(64500));
        for bad in [
            "allow 3 - 1",
            "deny bad",
            "allow 1 - 192.0.2.0",
            "skip ::/0",
        ] {
            assert!(Limits::parse(bad).is_err());
        }
        Ok(())
    }
}
