//! IRRd `parsed_data`: attribute values by name, as the event stream sends
//! them. Follows IRRd's non-strict parsing: comments are removed, an attribute
//! outside the class template is left out, and so is a value which its field
//! type cannot read.

use std::{borrow::Cow, collections::HashMap, sync::LazyLock};

use serde_json::{Map, Value};

use super::{
    TEMPLATES, as_block, asn, canonical_prefix, dns_name, generic_name, ipv4_range,
    is_continuation, normalise_attribute, set_name,
};
use super::{
    lookup::{SetMember, parse_member},
    template,
};

#[derive(Clone, Copy)]
struct Field {
    multiple: bool,
    kind: Kind,
}

#[derive(Clone, Copy)]
enum Kind {
    Text,
    /// Any text, in upper case.
    Upper,
    Name,
    SetName,
    DnsName,
    Url,
    Email,
    Changed,
    Asn,
    AsBlock,
    Prefix(bool),
    Range,
    // Comma-separated lists.
    Prefixes(bool),
    Names,
    SetNames,
    Members(bool),
}

static FIELDS: LazyLock<HashMap<&'static str, HashMap<&'static str, Field>>> =
    LazyLock::new(|| {
        TEMPLATES
            .split("\n\n")
            .filter_map(|block| Some((block.split_once(':')?.0, block)))
            .map(|(class, block)| {
                let fields = block.lines().filter_map(|line| {
                    let (name, properties) = line.split_once(':')?;
                    let multiple = properties.contains("[multiple]");
                    let kind = kind(class, name);
                    Some((name, Field { multiple, kind }))
                });
                (class, fields.collect())
            })
            .collect()
    });

fn kind(class: &str, name: &str) -> Kind {
    match name {
        "as-set" | "route-set" | "filter-set" | "peering-set" | "rtr-set" => Kind::SetName,
        "aut-num" | "origin" | "local-as" => Kind::Asn,
        "as-block" => Kind::AsBlock,
        "route" => Kind::Prefix(false),
        "route6" | "inet6num" => Kind::Prefix(true),
        "inetnum" => Kind::Range,
        "holes" => Kind::Prefixes(class == "route6"),
        "mntner" | "irt" | "key-cert" | "organisation" | "as-name" | "source" => Kind::Name,
        "nic-hdl" | "admin-c" | "tech-c" | "zone-c" => Kind::Upper,
        "inet-rtr" | "alias" => Kind::DnsName,
        "geofeed" => Kind::Url,
        "e-mail" | "abuse-mailbox" | "notify" | "mnt-nfy" | "upd-to" => Kind::Email,
        "changed" => Kind::Changed,
        "mnt-by" | "mbrs-by-ref" => Kind::Names,
        "member-of" => Kind::SetNames,
        "members" => Kind::Members(false),
        "mp-members" => Kind::Members(true),
        _ => Kind::Text,
    }
}

enum Parsed {
    One(String),
    List(Vec<String>),
}

fn email(value: &str) -> bool {
    let Some((local, domain)) = value.rsplit_once('@') else {
        return false;
    };
    let local_byte =
        |byte: u8| byte.is_ascii_alphanumeric() || b"$!#%&\"*+/=?^_`{|}~\\.-".contains(&byte);
    let literal = domain
        .strip_prefix('[')
        .and_then(|domain| domain.strip_suffix(']'));
    !local.is_empty()
        && local.bytes().all(local_byte)
        && match literal {
            Some(address) => {
                !address.is_empty()
                    && address
                        .bytes()
                        .all(|byte| byte.is_ascii_hexdigit() || matches!(byte, b':' | b'.'))
            }
            None => {
                !domain.is_empty()
                    && domain
                        .bytes()
                        .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-'))
            }
        }
}

fn changed(value: &str) -> bool {
    // More than one space makes IRRd read the whole value as an address.
    let Some((address, date)) = value.split_once(' ') else {
        return email(value);
    };
    let number = |from: usize, to: usize| date.get(from..to).and_then(|part| part.parse().ok());
    let calendar = || {
        let year = number(0, 4)?;
        let month = time::Month::try_from(number(4, 6)? as u8).ok()?;
        time::Date::from_calendar_date(year, month, number(6, 8)? as u8).ok()
    };
    let digits = date.len() == 8 && date.bytes().all(|byte| byte.is_ascii_digit());
    email(address) && (date.is_empty() || (digits && calendar().is_some()))
}

fn url(value: &str) -> bool {
    value.split_once("://").is_some_and(|(scheme, rest)| {
        (scheme.eq_ignore_ascii_case("http") || scheme.eq_ignore_ascii_case("https"))
            && rest
                .split(['/', '?', '#'])
                .next()
                .is_some_and(|host| !host.is_empty())
    })
}

impl Kind {
    fn parse(self, class: &str, value: Cow<'_, str>) -> Option<Parsed> {
        let one = |valid: bool, value: String| valid.then_some(Parsed::One(value));
        let list = |item: &dyn Fn(&str) -> Option<String>| {
            value
                .split(',')
                .map(str::trim)
                .filter(|part| !part.is_empty())
                .map(item)
                .collect::<Option<Vec<_>>>()
                .map(Parsed::List)
        };
        match self {
            // IRRd drops characters which Python calls unprintable.
            Self::Text if value.contains(['\u{a0}', '\u{ad}', '\u{feff}']) => Some(Parsed::One(
                value.replace(['\u{a0}', '\u{ad}', '\u{feff}'], ""),
            )),
            Self::Text => Some(Parsed::One(value.into_owned())),
            Self::Upper => Some(Parsed::One(value.to_uppercase())),
            Self::Name => one(generic_name(&value), value.to_uppercase()),
            Self::SetName => set_name(&value).ok().map(Parsed::One),
            Self::DnsName => one(dns_name(&value), value.to_uppercase()),
            Self::Url => one(url(&value), value.to_uppercase()),
            Self::Email => one(email(&value), value.into_owned()),
            Self::Changed => one(changed(&value), value.into_owned()),
            Self::Asn => asn(&value).ok().map(|asn| Parsed::One(format!("AS{asn}"))),
            Self::AsBlock => as_block(&value).ok().map(Parsed::One),
            Self::Prefix(v6) => canonical_prefix(&value, v6).ok().map(Parsed::One),
            Self::Range => ipv4_range(&value).ok().map(Parsed::One),
            Self::Prefixes(v6) => list(&|part| canonical_prefix(part, v6).ok()),
            Self::Names => list(&|part| generic_name(part).then(|| part.to_uppercase())),
            Self::SetNames => list(&|part| set_name(part).ok()),
            Self::Members(multiprotocol) => {
                list(&|part| match parse_member(class, multiprotocol, part)? {
                    // Route set members keep the case they were written in.
                    SetMember::Set(..) if class == "route-set" => Some(part.to_owned()),
                    member => Some(member.to_string()),
                })
            }
        }
    }
}

/// `text` must be the public form of an object of this class.
pub(crate) fn parsed_data(class: &str, text: &str) -> Map<String, Value> {
    let mut data = Map::new();
    let Some(fields) = FIELDS.get(class) else {
        debug_assert!(template(class).is_none());
        return data;
    };
    let mut current: Option<(&str, Field, Cow<'_, str>)> = None;
    for line in text.lines() {
        if line.starts_with(['#', '%']) {
            continue;
        }
        if is_continuation(line) {
            if let Some((_, _, value)) = &mut current {
                let value = value.to_mut();
                value.push('\n');
                value.push_str(&line[1..]);
            }
            continue;
        }
        if let Some((name, field, value)) = current.take() {
            insert(&mut data, class, name, field, &value);
        }
        if let Some((name, value)) = line.split_once(':') {
            current = fields
                .get_key_value(name)
                .or_else(|| fields.get_key_value(name.to_ascii_lowercase().as_str()))
                .map(|(name, field)| (*name, *field, Cow::Borrowed(value)));
        }
    }
    if let Some((name, field, value)) = current {
        insert(&mut data, class, name, field, &value);
    }
    data
}

fn insert(data: &mut Map<String, Value>, class: &str, name: &str, field: Field, raw: &str) {
    let Some(parsed) = field.kind.parse(class, normalise_attribute(raw)) else {
        return;
    };
    let values = match parsed {
        Parsed::List(values) if values.is_empty() => vec![String::new()],
        Parsed::List(values) => values,
        Parsed::One(value) if !field.multiple => {
            // IRRd keeps the last of a repeated single value, after a newline.
            let value = if data.contains_key(name) {
                format!("\n{value}")
            } else {
                value
            };
            data.insert(name.to_owned(), value.into());
            return;
        }
        Parsed::One(value) => vec![value],
    };
    let values = values.into_iter().map(Value::from);
    if let Some(Value::Array(existing)) = data.get_mut(name) {
        existing.extend(values);
    } else {
        data.insert(name.to_owned(), Value::Array(values.collect()));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn data(class: &str, text: &str) -> Value {
        Value::Object(parsed_data(class, text))
    }

    #[test]
    fn values_are_normalised_by_field_and_unusable_ones_are_left_out() {
        assert_eq!(
            data(
                "route6",
                "route6: 2001:DB8::/48 # comment\ndescr: One, two\ndescr:\norigin: as065530\n\
                 holes: 2001:db8:0:1::/64,\n 2001:db8:0:2::/64\nmnt-by: one-mnt, Two-MNT\nmnt-by: THREE-MNT\n\
                 mnt-by: ok-mnt, not valid\nnotify: broken\nnotify: a@example.net\n\
                 changed: a@example.net 20190701\nchanged: a@example.net 20191340\nadmin-c: any thing\n\
                 last-modified: 2020-01-01T00:00:00Z\nsource: test\n"
            ),
            json!({"route6": "2001:db8::/48", "descr": ["One, two", ""], "origin": "AS65530",
                "holes": ["2001:db8:0:1::/64", "2001:db8:0:2::/64"],
                "mnt-by": ["ONE-MNT", "TWO-MNT", "THREE-MNT"], "notify": ["a@example.net"],
                "changed": ["a@example.net 20190701"], "admin-c": ["ANY THING"], "source": "TEST"})
        );
        assert_eq!(
            data(
                "route-set",
                "route-set: rs-Demo\nmembers: rs-other^+, 192.0.2.0/24^25, as064500\nsource: TEST\n"
            ),
            json!({"route-set": "RS-DEMO", "members": ["rs-other^+", "192.0.2.0/24^25", "AS64500"],
                "source": "TEST"})
        );
        assert_eq!(data("poem", "poem: X\n"), json!({}));
    }

    #[test]
    fn every_supported_class_has_a_field_table() {
        for class in super::super::SUPPORTED_CLASSES {
            assert!(FIELDS[class].contains_key("source"), "{class}");
        }
    }
}
