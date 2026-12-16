//! AS-path output. Direction and dialect are selected before any IRR lookup.
use anyhow::{Result, ensure};

use super::{
    AsPath,
    Format::{self, *},
    Output, check_query_deadline, special_asn,
};

pub(super) fn supported(format: Format, direction: AsPath) -> bool {
    match format {
        Arista | RouterOs6 | RouterOs7 | NokiaSrl => false,
        Bird | Json => direction == AsPath::Input,
        _ => true,
    }
}

pub(super) fn render(
    mut members: Vec<u32>,
    direction: AsPath,
    format: Format,
    peer: u32,
    name: &str,
) -> Result<String> {
    ensure!(supported(format, direction), "unsupported AS path");
    members.retain(|n| !special_asn(*n));
    members.sort_unstable();
    members.dedup();
    check_query_deadline()?;

    let mut out = Output::new();
    let inbound = direction == AsPath::Input;
    match format {
        Bird | Json => numbers(&mut out, format, name, &members)?,
        OpenBgpd | OpenBgpdPrefixSet => {
            let keyword = if inbound { "from" } else { "to" };
            if members.is_empty() {
                writeln!(out, "deny {keyword} AS {peer}")?;
            }
            for (i, member) in members.iter().enumerate() {
                if i.is_multiple_of(512) {
                    check_query_deadline()?;
                }
                writeln!(out, "allow {keyword} AS {peer} AS {member}")?;
            }
        }
        _ => {
            // A peer in the set gets its own expression, allowing prepending.
            // Do not add that exception for peers absent from the set.
            let includes_peer = if let Ok(index) = members.binary_search(&peer) {
                members.remove(index);
                true
            } else {
                false
            };
            let path = Expressions {
                format,
                inbound,
                name,
                peer,
            };
            path.write(&mut out, &members, includes_peer)?;
        }
    }
    Ok(out.0)
}

fn separated(out: &mut Output, numbers: &[u32], separator: &str) -> Result<()> {
    for (i, number) in numbers.iter().enumerate() {
        if i > 0 {
            write!(out, "{separator}")?;
        }
        write!(out, "{number}")?;
    }
    Ok(())
}

fn numbers(out: &mut Output, format: Format, name: &str, members: &[u32]) -> Result<()> {
    let (width, indent, sep, end) = if format == Bird {
        write!(out, "{name} = [")?;
        if members.is_empty() {
            return writeln!(out, "];");
        }
        (10, "\n    ", ", ", "\n];\n")
    } else {
        write!(out, "{{\"{name}\": [")?;
        (8, "\n  ", ",", "\n]}\n")
    };
    for (i, line) in members.chunks(width).enumerate() {
        if i.is_multiple_of(128) {
            check_query_deadline()?;
        }
        if i > 0 {
            write!(out, ",")?;
        }
        write!(out, "{indent}")?;
        separated(out, line, sep)?;
    }
    write!(out, "{end}")
}

struct Expressions<'a> {
    format: Format,
    inbound: bool,
    name: &'a str,
    peer: u32,
}

impl Expressions<'_> {
    fn write(&self, out: &mut Output, members: &[u32], includes_peer: bool) -> Result<()> {
        let Self {
            format,
            inbound,
            name,
            ..
        } = *self;
        let empty = members.is_empty() && !includes_peer;
        match format {
            Cisco | CiscoExtAcl => {
                writeln!(out, "no ip as-path access-list {name}")?;
                if empty {
                    writeln!(out, "ip as-path access-list {name} deny .*")?;
                }
            }
            Huawei => writeln!(out, "undo ip as-path-filter {name}")?,
            JuniperPrefixList | JuniperRouteFilter | JuniperRouteFilterList => {
                writeln!(out, "policy-options {{\nreplace:\n as-path-group {name} {{")?;
                if empty {
                    let indent = if inbound { "  " } else { " " };
                    writeln!(out, "{indent}as-path aNone \"!.*\";")?;
                }
            }
            Nokia => {
                let space = if inbound { " " } else { "" };
                writeln!(
                    out,
                    "configure router policy-options\nbegin\nno as-path-group{space}\"{name}\"\nas-path-group \"{name}\""
                )?;
            }
            NokiaMd => writeln!(
                out,
                "/configure policy-options\ndelete as-path-group \"{name}\"\nas-path-group \"{name}\" {{"
            )?,
            IosXr => write!(out, "as-path-set {name}")?,
            HuaweiXpl => write!(out, "xpl as-path-list {name}")?,
            _ => unreachable!(),
        }
        let width = match format {
            Cisco | CiscoExtAcl => {
                if inbound {
                    4
                } else {
                    5
                }
            }
            IosXr => {
                if inbound {
                    6
                } else {
                    7
                }
            }
            _ => 8,
        };
        if includes_peer {
            self.entry(out, 0, None)?;
        }
        for (i, line) in members.chunks(width).enumerate() {
            if i.is_multiple_of(128) {
                check_query_deadline()?;
            }
            self.entry(out, i + usize::from(includes_peer), Some(line))?;
        }
        match format {
            Huawei if empty || (!inbound && members.is_empty()) => {
                writeln!(out, "ip as-path-filter {name} deny .*")?
            }
            JuniperPrefixList | JuniperRouteFilter | JuniperRouteFilterList => {
                writeln!(out, " }}\n}}")?
            }
            Nokia if inbound => writeln!(out, "exit\ncommit")?,
            NokiaMd => writeln!(out, "}}")?,
            IosXr => writeln!(out, "\nend-set")?,
            HuaweiXpl => writeln!(out, "\nend-list")?,
            _ => {}
        }
        Ok(())
    }

    fn entry(&self, out: &mut Output, index: usize, members: Option<&[u32]>) -> Result<()> {
        let Self {
            format,
            inbound,
            name,
            peer,
        } = *self;
        let end = match format {
            Nokia => {
                write!(out, "  entry {} expression \"", index + 1)?;
                "\"\n"
            }
            NokiaMd => {
                write!(out, "  entry {} {{\n    expression \"", index + 1)?;
                "\"\n  }\n"
            }
            JuniperPrefixList | JuniperRouteFilter | JuniperRouteFilterList => {
                write!(out, "  as-path a{index} \"")?;
                "\";\n"
            }
            Cisco | CiscoExtAcl => {
                write!(out, "ip as-path access-list {name} permit ")?;
                "\n"
            }
            Huawei => {
                write!(out, "ip as-path-filter {name} permit ")?;
                "\n"
            }
            IosXr | HuaweiXpl => {
                // Match the 1.12 separator when the first input row is a group.
                if index > 0 || (inbound && members.is_some()) {
                    write!(out, ",")?;
                }
                if format == IosXr {
                    write!(out, "\n  ios-regex '")?;
                    "'"
                } else {
                    write!(out, "\n  regular ")?;
                    ""
                }
            }
            _ => unreachable!(),
        };

        if matches!(format, Nokia | NokiaMd) {
            if let Some(group) = members {
                if inbound {
                    write!(out, "{peer}")?;
                }
                write!(out, ".*[")?;
                separated(out, group, " ")?;
                write!(out, "]")?;
            } else {
                write!(out, "{peer}+")?;
            }
        } else {
            let junos = matches!(
                format,
                JuniperPrefixList | JuniperRouteFilter | JuniperRouteFilterList
            );
            write!(out, "^")?;
            if inbound || (junos && members.is_none()) {
                write!(out, "{peer}")?;
            }
            if let Some(group) = members {
                let body = if junos { "(.)*(" } else { "(_[0-9]+)*_(" };
                write!(out, "{body}")?;
                separated(out, group, "|")?;
                write!(out, ")$")?;
            } else {
                let sep = if junos { "" } else { "_" };
                write!(out, "({sep}{peer})*$")?;
            }
        }
        write!(out, "{end}")
    }
}
