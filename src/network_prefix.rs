//! Network-order prefix keys shared by origin validation, BGP and filter output.
use std::{
    fmt,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
};

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) struct Prefix {
    pub v6: bool,
    pub net: u128,
    pub len: u8,
}
impl Prefix {
    pub(crate) fn parse(text: &str) -> Option<Self> {
        let (ip, bits) = text.split_once('/')?;
        if bits.is_empty() || bits.len() > 3 || !bits.bytes().all(|x| x.is_ascii_digit()) {
            return None;
        }
        let ip = ip.parse::<IpAddr>().ok()?;
        let len = bits.parse::<u8>().ok()?;
        if len > if ip.is_ipv4() { 32 } else { 128 } {
            return None;
        }
        Some(Self::from_address(ip, len).truncate(len))
    }
    pub(crate) fn from_address(ip: IpAddr, len: u8) -> Self {
        let (v6, net) = match ip {
            IpAddr::V4(ip) => (false, u128::from(u32::from(ip))),
            IpAddr::V6(ip) => (true, u128::from(ip)),
        };
        Self { v6, net, len }
    }
    pub(crate) fn truncate(self, len: u8) -> Self {
        let width = if self.v6 { 128 } else { 32 };
        let net = self.net & u128::MAX.checked_shl(u32::from(width - len)).unwrap_or(0);
        Self { net, len, ..self }
    }
    pub(crate) fn ip_addr(self) -> IpAddr {
        if self.v6 {
            Ipv6Addr::from(self.net).into()
        } else {
            Ipv4Addr::from(self.net as u32).into()
        }
    }
}
impl fmt::Display for Prefix {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.ip_addr(), self.len)
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn networks_are_canonical_and_family_specific() {
        for (input, network) in [
            ("192.0.2.15/23", "192.0.2.0/23"),
            ("255.255.255.255/0", "0.0.0.0/0"),
            ("2001:0DB8::1/32", "2001:db8::/32"),
            ("ffff::/0", "::/0"),
            ("::1/128", "::1/128"),
        ] {
            let p = Prefix::parse(input).unwrap();
            assert_eq!(p.to_string(), network);
            assert_eq!(Prefix::parse(network), Some(p));
        }
        for bad in [
            "::/129",
            "::/1/",
            "::/+2",
            "0.0.0.0/33",
            "0.0.0.0/-0",
            "::",
            "::/",
            "a/0",
        ] {
            assert!(Prefix::parse(bad).is_none());
        }
    }
}
