//! Convert an ordered IRR result to a sequence of prefix-length intervals.
//! Interval bounds refer to route lengths, never to host address ranges.
use std::{collections::BTreeSet, net::Ipv4Addr};

use anyhow::Result;

use super::{
    Format::{self, *},
    Output, Prefix, check_query_deadline,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Rule {
    prefix: Prefix,
    min: u8,
    max: u8,
}

/// Only the most recent retained parent can cover the next prefix in
/// network/length order. Without refinement, children remain independent.
fn rules(input: BTreeSet<Prefix>, refine: Option<u8>, aggregate: bool) -> Result<Vec<Rule>> {
    let mut result = Vec::with_capacity(input.len());
    let mut parent: Option<Prefix> = None;
    for (index, prefix) in input.into_iter().enumerate() {
        if index.is_multiple_of(512) {
            check_query_deadline()?;
        }
        if let Some(ancestor) = parent
            && prefix.len >= ancestor.len
            && prefix.truncate(ancestor.len) == ancestor
        {
            continue;
        }
        if refine.is_some() {
            parent = Some(prefix);
        }
        result.push(Rule {
            prefix,
            min: prefix.len,
            max: refine.unwrap_or(prefix.len),
        });
    }
    if aggregate {
        let count = fold(&mut result)?;
        result.truncate(count);
    }
    Ok(result)
}

/// Fold sibling rules in-place, returning the number of live rows at the
/// front of this slice. Split at the first differing network bit, skipping
/// unary branches. Recursion is bounded by the maximum retained prefix length.
fn fold(rows: &mut [Rule]) -> Result<usize> {
    if rows.len() < 2 {
        return Ok(rows.len());
    }
    if rows.len() >= 512 {
        check_query_deadline()?;
    }
    let first = rows[0].prefix;
    let width = if first.v6 { 128 } else { 32 };
    let diff = first.net ^ rows[rows.len() - 1].prefix.net;
    let common = diff.leading_zeros() as u8 - (128 - width);
    let root = first.truncate(first.len.min(common));
    let branch = 1u128 << (width - root.len - 1);
    let start = usize::from(root == first);
    let mid = start + rows[start..].partition_point(|r| r.prefix.net & branch == 0);
    let left = fold(&mut rows[start..mid])?;
    let right = fold(&mut rows[mid..])?;
    let mut left_end = start + left;
    let mut right_start = mid;

    // Both halves must cover the same lengths everywhere. A pair of exact
    // /24s therefore permits only /24s under its /23, never the /23 itself.
    if left > 0 && right > 0 {
        let a = rows[start];
        let b = rows[mid];
        if a.prefix.len == root.len + 1
            && b.prefix.len == a.prefix.len
            && a.min == b.min
            && a.max == b.max
        {
            right_start += 1;
            if start == 1 && rows[0].max + 1 == a.min {
                // Only bridge an explicit parent into a contiguous interval.
                rows[0].max = a.max;
                rows.copy_within(start + 1..left_end, start);
                left_end -= 1;
            } else {
                rows[start].prefix = root;
            }
        }
    }
    if left_end != right_start {
        rows.copy_within(right_start..mid + right, left_end);
    }
    Ok(left_end + mid + right - right_start)
}

pub(super) fn render(
    input: BTreeSet<Prefix>,
    v6: bool,
    format: Format,
    refine: Option<u8>,
    aggregate: bool,
    name: &str,
) -> Result<String> {
    let rows = rules(input, refine, aggregate)?;
    let mut out = Output::new();
    let family = if v6 { "ipv6" } else { "ip" };
    let empty = rows.is_empty();
    let default = if v6 { "::/0" } else { "0.0.0.0/0" };
    match format {
        Cisco | Arista => {
            writeln!(out, "no {family} prefix-list {name}")?;
            if empty {
                writeln!(out, "! generated prefix-list {name} is empty")?;
            }
            if format == Arista {
                writeln!(out, "{family} prefix-list {name}")?;
                if empty {
                    writeln!(out, "   seq 1 deny {default}")?;
                }
            } else if empty {
                writeln!(out, "{family} prefix-list {name} deny {default}")?;
            }
        }
        CiscoExtAcl => {
            writeln!(out, "no ip access-list extended {name}")?;
            if empty {
                writeln!(
                    out,
                    "! generated access-list {name} is empty\nip access-list extended {name} deny any any"
                )?;
            } else {
                writeln!(out, "ip access-list extended {name}")?;
            }
        }
        IosXr => writeln!(out, "no prefix-set {name}\nprefix-set {name}")?,
        Bird if empty => return Ok(format!("{name} = [];\n")),
        Bird => write!(out, "{name} = [")?,
        Json => write!(out, "{{ \"{name}\": [")?,
        JuniperPrefixList => writeln!(out, "policy-options {{\nreplace:\n prefix-list {name} {{")?,
        JuniperRouteFilter => {
            writeln!(
                out,
                "policy-options {{\n policy-statement {name} {{ \nreplace:\n  from {{"
            )?;
            if empty {
                writeln!(out, "    route-filter {default} orlonger reject;")?;
            }
        }
        JuniperRouteFilterList => {
            writeln!(
                out,
                "policy-options {{\nreplace:\n  route-filter-list {name} {{"
            )?;
            if empty {
                writeln!(out, "    {default} orlonger reject;")?;
            }
        }
        Nokia => writeln!(
            out,
            "configure router policy-options\nbegin\nno prefix-list \"{name}\"\nprefix-list \"{name}\""
        )?,
        NokiaMd => writeln!(
            out,
            "/configure policy-options\ndelete prefix-list \"{name}\"\nprefix-list \"{name}\" {{"
        )?,
        NokiaSrl => writeln!(
            out,
            "/routing-policy\ndelete prefix-set \"{name}\"\nprefix-set \"{name}\" {{"
        )?,
        Huawei => {
            writeln!(out, "undo ip {family}-prefix {name}")?;
            if empty {
                writeln!(out, "ip {family}-prefix {name} deny {default}")?;
            }
        }
        HuaweiXpl => writeln!(
            out,
            "no xpl {family}-prefix-list {name}\nxpl {family}-prefix-list {name}"
        )?,
        OpenBgpd => {
            if empty {
                writeln!(
                    out,
                    "# generated prefix-list {name} (AS 0) is empty\n# use -a <asn> to generate \"deny from ASN <asn>\" instead of this list"
                )?;
            }
            if name != "NN" {
                write!(out, "{name}=\"")?;
            }
            writeln!(out, "prefix {{ ")?;
        }
        OpenBgpdPrefixSet => writeln!(out, "prefix-set {name} {{")?,
        RouterOs6 | RouterOs7 if empty => writeln!(out, "# generated prefix-list {name} is empty")?,
        RouterOs6 | RouterOs7 => {}
    }
    for (i, rule) in rows.into_iter().enumerate() {
        if i.is_multiple_of(512) {
            check_query_deadline()?;
        }
        rule.write(&mut out, format, name, family, i)?;
    }
    let end = match format {
        Bird => "\n];\n",
        Json => "\n] }\n",
        IosXr => "\nend-set\n",
        HuaweiXpl => "\nend-list\n",
        JuniperPrefixList => " }\n}\n",
        JuniperRouteFilter => "  }\n }\n}\n",
        JuniperRouteFilterList => "  }\n}\n",
        Nokia => "exit\ncommit\n",
        NokiaMd | NokiaSrl | OpenBgpdPrefixSet => "}\n",
        OpenBgpd if name == "NN" => "\t}\n",
        OpenBgpd => "\t}\"\n",
        _ => "",
    };
    write!(out, "{end}")?;
    Ok(out.0)
}

impl Rule {
    fn write(
        self,
        out: &mut Output,
        format: Format,
        name: &str,
        family: &str,
        i: usize,
    ) -> Result<()> {
        let Rule {
            prefix: p,
            min,
            max,
        } = self;
        let exact = p.len == max;
        if i > 0 && matches!(format, Bird | Json | HuaweiXpl | IosXr) {
            write!(out, ",")?;
            if matches!(format, HuaweiXpl | IosXr) {
                writeln!(out)?;
            }
        }
        match format {
            Arista | Cisco | IosXr | Huawei | HuaweiXpl => {
                let addr = p.ip_addr();
                let len = p.len;
                match format {
                    Arista => write!(out, "    seq {} permit {p}", i + 1)?,
                    Cisco => write!(out, "{family} prefix-list {name} permit {p}")?,
                    IosXr => write!(out, " {p}")?,
                    Huawei => write!(out, "ip {family}-prefix {name} permit {addr} {len}")?,
                    HuaweiXpl => write!(out, "  {addr} {len}")?,
                    _ => unreachable!(),
                }
                let (ge, le) = if format == Huawei {
                    ("greater-equal", "less-equal")
                } else {
                    ("ge", "le")
                };
                if min > len {
                    write!(out, " {ge} {min}")?;
                }
                if !exact {
                    write!(out, " {le} {max}")?;
                }
                if !matches!(format, HuaweiXpl | IosXr) {
                    writeln!(out)?;
                }
            }
            CiscoExtAcl => self.acl(out)?,
            Bird => {
                write!(out, "\n    {p}")?;
                if !exact {
                    write!(out, "{{{min},{max}}}")?;
                }
            }
            Json => {
                write!(
                    out,
                    "\n    {{ \"prefix\": \"{}\\/{}\", \"exact\": {exact}",
                    p.ip_addr(),
                    p.len
                )?;
                if min > p.len {
                    write!(out, ",\n      \"greater-equal\": {min}")?;
                }
                if !exact {
                    write!(out, ", \"less-equal\": {max}")?;
                }
                write!(out, " }}")?;
            }
            JuniperPrefixList => writeln!(out, "    {p};")?,
            JuniperRouteFilter | JuniperRouteFilterList => {
                let keyword = if format == JuniperRouteFilter {
                    "route-filter "
                } else {
                    ""
                };
                write!(out, "    {keyword}{p} ")?;
                if exact {
                    writeln!(out, "exact;")?;
                } else if min == p.len {
                    writeln!(out, "upto /{max};")?;
                } else {
                    writeln!(out, "prefix-length-range /{min}-/{max};")?;
                }
            }
            Nokia => {
                write!(out, "    prefix {p} ")?;
                if exact {
                    writeln!(out, "exact")?;
                } else {
                    writeln!(out, "prefix-length-range {min}-{max}")?;
                }
            }
            NokiaMd => {
                write!(out, "    prefix {p} type ")?;
                if exact {
                    writeln!(out, "exact {{")?;
                } else if min == p.len {
                    writeln!(out, "through {{\n        through-length {max}")?;
                } else {
                    writeln!(
                        out,
                        "range {{\n        start-length {min}\n        end-length {max}"
                    )?;
                }
                writeln!(out, "    }}")?;
            }
            NokiaSrl => {
                write!(out, "    prefix {p} mask-length-range ")?;
                if exact {
                    writeln!(out, "exact {{ }}")?;
                } else {
                    writeln!(out, "{min}..{max} {{ }}")?;
                }
            }
            OpenBgpd | OpenBgpdPrefixSet => {
                write!(out, "\t{p}")?;
                if min == max && !exact {
                    write!(out, " prefixlen = {min}")?;
                } else if !exact {
                    write!(out, " prefixlen {min} - {max}")?;
                }
                writeln!(out)?;
            }
            RouterOs6 | RouterOs7 => {
                let version = if p.v6 { 6 } else { 4 };
                if format == RouterOs6 {
                    write!(
                        out,
                        "/routing filter add action=accept chain=\"{name}-V{version}\" prefix={p}"
                    )?;
                    if !exact {
                        write!(out, " prefix-length={min}-{max}")?;
                    }
                    writeln!(out)?;
                } else {
                    write!(out, "/routing filter rule add chain=\"{name}-V{version}\" ")?;
                    if exact {
                        writeln!(out, "rule=\"if (dst=={p}) {{accept}}\"")?;
                    } else {
                        writeln!(
                            out,
                            " rule=\"if (dst in {p} && dst-len in {min}-{max}) {{accept}}\""
                        )?;
                    }
                }
            }
        }
        Ok(())
    }

    fn acl(self, out: &mut Output) -> Result<()> {
        let mask = |length: u8| u32::MAX.checked_shl(u32::from(32 - length)).unwrap_or(0);
        let addr = self.prefix.ip_addr();
        let low = mask(self.min);
        let high = mask(self.max);
        if self.prefix.len == self.max {
            writeln!(out, " permit ip host {addr} host {}", Ipv4Addr::from(high))?;
        } else {
            // The source wildcard covers the variable address bits; the
            // destination wildcard covers just the variable netmask bits.
            let wildcard = Ipv4Addr::from(mask(self.prefix.len) ^ high);
            write!(out, " permit ip {addr} {wildcard} ")?;
            if low == high {
                writeln!(out, "host {}", Ipv4Addr::from(high))?;
            } else {
                writeln!(
                    out,
                    "{} {}",
                    Ipv4Addr::from(low),
                    Ipv4Addr::from(low ^ high)
                )?;
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_three_level_tree_preserves_exact_and_refined_authorizations() -> Result<()> {
        // Exhaustively compare all 128 subsets of seven routes to a direct
        // membership check. Include candidates just above, below and outside.
        for (net, root_len, width) in [("10.0.0.0/22", 22, 32), ("2001:db8::/46", 46, 128)] {
            let root = Prefix::parse(net).unwrap();
            let at = |len, index| Prefix {
                net: root.net + (index << (width - len)),
                len,
                v6: root.v6,
            };
            let tree: Vec<_> = (0..=2u8)
                .flat_map(|depth| (0..1u128 << depth).map(move |n| at(root_len + depth, n)))
                .collect();
            let mut probes = vec![root.truncate(root_len - 1), at(root_len, 1)];
            probes.extend_from_slice(&tree);
            probes.extend((0..8).map(|n| at(root_len + 3, n)));
            for bitmap in 0..128u32 {
                let input: BTreeSet<_> = tree
                    .iter()
                    .enumerate()
                    .filter_map(|(i, &p)| (bitmap & (1 << i) != 0).then_some(p))
                    .collect();
                for refine in [None, Some(root_len + 2)] {
                    for aggregate in [false, true] {
                        let result = rules(input.clone(), refine, aggregate)?;
                        assert!(result.len() <= input.len());
                        assert!(result.windows(2).all(|w| w[0].prefix <= w[1].prefix));
                        for &query in &probes {
                            let expected = input.iter().any(|p| {
                                (p.len..=refine.unwrap_or(p.len)).contains(&query.len)
                                    && query.truncate(p.len) == *p
                            });
                            let actual = result.iter().any(|r| {
                                (r.min..=r.max).contains(&query.len)
                                    && query.truncate(r.prefix.len) == r.prefix
                            });
                            assert_eq!(
                                actual, expected,
                                "{query} {input:?} {refine:?} {aggregate} {result:?}"
                            );
                        }
                    }
                }
            }
        }
        Ok(())
    }

    #[test]
    fn sibling_aggregation_does_not_permit_a_missing_prefix_or_length() -> Result<()> {
        let input = [
            "10.0.0.0/22",
            "10.0.0.0/24",
            "10.0.1.0/24",
            "10.0.2.0/24",
            "10.0.3.0/24",
        ]
        .map(|p| Prefix::parse(p).unwrap())
        .into();
        assert_eq!(
            render(input, false, Bird, None, true, "FILTER")?,
            "FILTER = [\n    10.0.0.0/22,\n    10.0.0.0/22{24,24}\n];\n"
        );
        let input = ["::/1", "8000::/1"]
            .map(|p| Prefix::parse(p).unwrap())
            .into();
        assert_eq!(
            render(input, true, Cisco, Some(48), true, "TEST")?,
            "no ipv6 prefix-list TEST\nipv6 prefix-list TEST permit ::/0 ge 1 le 48\n"
        );
        Ok(())
    }

    #[test]
    fn extended_acl_keeps_address_and_mask_wildcards_separate() -> Result<()> {
        let input = ["10.0.0.0/17", "10.0.128.0/17", "192.0.2.0/24"]
            .map(|p| Prefix::parse(p).unwrap())
            .into();
        let body = render(input, false, CiscoExtAcl, Some(24), true, "ACCEPT")?;
        assert!(body.ends_with(" permit ip 10.0.0.0 0.0.255.0 255.255.128.0 0.0.127.0\n permit ip host 192.0.2.0 host 255.255.255.0\n"));
        Ok(())
    }
}
