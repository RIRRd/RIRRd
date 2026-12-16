//! GraphQL resource keys and query-time policy evaluated on the pinned view.
use super::*;
use std::net::IpAddr;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct IpSpan {
    pub first: u128,
    pub last: u128,
    pub v6: bool,
    pub length: Option<u8>,
}

impl IpSpan {
    pub(crate) fn parse(value: &str) -> Result<Self> {
        let value = value.trim();
        let (address, length) = value
            .split_once('/')
            .map_or((value, None), |(address, length)| (address, Some(length)));
        let ip = address.parse::<IpAddr>()?;
        let (first, width, v6) = match ip {
            IpAddr::V4(address) => (u128::from(u32::from(address)), 32u8, false),
            IpAddr::V6(address) => (u128::from(address), 128u8, true),
        };
        let length = length.map(str::parse::<u8>).transpose()?.unwrap_or(width);
        ensure!(length <= width, "invalid IP prefix length");
        let mask = u128::MAX
            .checked_shr(128 - u32::from(width - length))
            .unwrap_or(0);
        ensure!(first & mask == 0, "non-network IP prefix");
        Ok(Self {
            first,
            last: first | mask,
            v6,
            length: Some(length),
        })
    }

    pub(crate) fn for_key(class: &str, key: &str) -> Option<Self> {
        match class {
            "route" | "route6" => Self::parse(key.rsplit_once("AS")?.0).ok(),
            "inet6num" => Self::parse(key).ok(),
            "inetnum" => {
                if let Some((first, last)) = key.split_once(" - ") {
                    let first = Self::parse(first).ok()?;
                    let last = Self::parse(last).ok()?;
                    Some(Self {
                        first: first.first,
                        last: last.last,
                        v6: false,
                        length: None,
                    })
                } else {
                    Self::parse(key).ok()
                }
            }
            _ => None,
        }
    }

    pub(crate) fn address(&self, value: u128) -> String {
        if self.v6 {
            Ipv6Addr::from(value).to_string()
        } else {
            Ipv4Addr::from(value as u32).to_string()
        }
    }
}

pub(crate) fn asn_range(class: &str, key: &str) -> Option<(u32, u32)> {
    let asn = match class {
        "as-block" => {
            let (first, last) = key.split_once(" - ")?;
            return Some((stored_asn(first).ok()?, stored_asn(last).ok()?));
        }
        "aut-num" => stored_asn(key).ok()?,
        "route" | "route6" => key.rsplit_once("AS")?.1.parse().ok()?,
        _ => return None,
    };
    Some((asn, asn))
}

impl Store {
    /// An unconfigured validator reports the ordinary IRRd default for an
    /// IRR route. A configured but expired validator has no usable verdict.
    pub(crate) fn graphql_rpki_status(&self, class: &str, key: &str) -> Option<&'static str> {
        if !matches!(class, "route" | "route6") || !self.rpki_configured {
            return Some("not_found");
        }
        self.rpki_status(class, key)
    }

    pub(crate) fn route_preference_status(
        &self,
        _source: &str,
        _class: &str,
        _key: &str,
    ) -> Result<&'static str> {
        check_query_deadline()?;
        Ok("visible")
    }
}
