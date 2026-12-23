//! Structural RPSL parsing for mirror snapshots.
//!
//! Recognises the RFC 2622/4012 record structure and validates source and object
//! identity. Optional attributes are preserved verbatim. Authoritative use
//! requires additional attribute, policy, reference and authorisation checks.

use std::borrow::Cow;
use std::fmt;
use std::net::{Ipv4Addr, Ipv6Addr};

#[path = "rpsl/lookup.rs"]
pub mod lookup;
pub(crate) use lookup::{inverse_field_name, lookup_attributes};
#[path = "rpsl/parsed.rs"]
mod parsed;
pub(crate) use parsed::parsed_data;

/// Object templates in IRRd's `-t` layout, one blank-line separated block per
/// class in the pinned declaration order.
const TEMPLATES: &str = include_str!("rpsl/templates.txt");

pub(crate) fn template(class: &str) -> Option<&'static str> {
    TEMPLATES
        .split("\n\n")
        .map(str::trim_end)
        .find(|block| block.split_once(':').is_some_and(|(name, _)| name == class))
}

pub const MAX_OBJECT_BYTES: usize = 64 * 1024;
/// Large published routing policies are valid snapshot inputs. Submission and
/// NRTM paths retain their independent, smaller admission limits.
pub const MAX_SNAPSHOT_OBJECT_BYTES: usize = 8 * 1024 * 1024;

#[derive(Clone, PartialEq, Eq)]
pub struct Object {
    pub source: String,
    pub class: String,
    pub key: String,
    pub text: String,
}

impl fmt::Debug for Object {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Object")
            .field("source", &self.source)
            .field("class", &self.class)
            .field("key", &self.key)
            .finish_non_exhaustive()
    }
}

impl Object {
    /// Render for unprivileged queries. The stored text can contain credentials.
    pub fn public_text(&self) -> Cow<'_, str> {
        public_text(&self.text)
    }
}

/// Render borrowed database text with the same public redaction as queries.
pub(crate) fn public_text(text: &str) -> Cow<'_, str> {
    let sensitive = |name: &str, value: &str| {
        const OWNER_ID: &str = "registro.br ownerid:";
        name.eq_ignore_ascii_case("auth")
            || name.eq_ignore_ascii_case("rpki-ov-state")
            || (name.eq_ignore_ascii_case("remarks")
                && value
                    .trim_start()
                    .get(..OWNER_ID.len())
                    .is_some_and(|prefix| prefix.eq_ignore_ascii_case(OWNER_ID)))
    };
    let private_marker = text.contains("-----BEGIN PGP PRIVATE KEY BLOCK-----");
    let private_end = private_marker
        && text
            .lines()
            .any(|line| armor_value(line) == "-----END PGP PRIVATE KEY BLOCK-----");
    let needs_filtering = text.lines().any(|line| {
        line.starts_with(['#', '%'])
            || (private_marker && private_key_start(line, private_end))
            || line
                .split_once(':')
                .is_some_and(|(name, value)| sensitive(name, value))
    });
    if !needs_filtering {
        return Cow::Borrowed(text);
    }

    let mut result = String::with_capacity(text.len());
    let mut suppress_continuations = false;
    let mut private_block = false;
    for segment in text.split_inclusive('\n') {
        let line = segment.trim_end_matches(['\r', '\n']);
        if private_block {
            if armor_value(line) == "-----END PGP PRIVATE KEY BLOCK-----" {
                private_block = false;
            }
            continue;
        }
        if private_marker && private_key_start(line, private_end) {
            private_block = true;
            continue;
        }
        if line.starts_with(['#', '%']) {
            continue;
        }
        if !is_continuation(line) {
            suppress_continuations = line
                .split_once(':')
                .is_some_and(|(name, value)| sensitive(name, value));
        }
        if !suppress_continuations {
            result.push_str(segment);
        }
    }
    Cow::Owned(result)
}

fn armor_value(line: &str) -> &str {
    if is_continuation(line) {
        line[1..].trim()
    } else {
        line.split_once(':').map_or(line, |(_, value)| value).trim()
    }
}

fn private_key_start(line: &str, private_end: bool) -> bool {
    let begin = "-----BEGIN PGP PRIVATE KEY BLOCK-----";
    ((private_end || is_continuation(line)) && armor_value(line) == begin)
        || line.split_once(':').is_some_and(|(name, value)| {
            name.eq_ignore_ascii_case("certif") && value.contains(begin)
        })
}

// Scalar attributes borrow the already-owned record; only continuations need
// an intermediate string. Nothing borrowed is retained in the returned Object.
#[derive(Default)]
struct Identity<'text> {
    class: String,
    first: Option<Cow<'text, str>>,
    source: Option<Cow<'text, str>>,
    second: Option<Cow<'text, str>>,
}

/// Parse one UTF-8 object, keeping the input text and canonicalising its key.
pub fn parse(text: &str) -> Result<Object, String> {
    parse_with_limit(Cow::Borrowed(text), MAX_OBJECT_BYTES, false)
}

pub fn parse_snapshot(text: &str) -> Result<Object, String> {
    parse_with_limit(Cow::Borrowed(text), MAX_SNAPSHOT_OBJECT_BYTES, false)
}

/// Validate an imported record without copying its already-owned text buffer.
pub fn parse_snapshot_owned(text: String) -> Result<Object, String> {
    parse_with_limit(Cow::Owned(text), MAX_SNAPSHOT_OBJECT_BYTES, false)
}

/// Recognise RIPE's non-routing extensions only while consuming a filtered
/// mirror. They are validated structurally, then excluded by the storage filter.
pub(crate) fn parse_filtered_mirror(text: &str) -> Result<Object, String> {
    parse_with_limit(Cow::Borrowed(text), MAX_SNAPSHOT_OBJECT_BYTES, true)
}

/// As `parse_filtered_mirror`, for a snapshot record.
pub(crate) fn parse_filtered_snapshot_owned(text: String) -> Result<Object, String> {
    parse_with_limit(Cow::Owned(text), MAX_SNAPSHOT_OBJECT_BYTES, true)
}

fn parse_with_limit(
    text: Cow<'_, str>,
    max_bytes: usize,
    filtered_mirror: bool,
) -> Result<Object, String> {
    let object = parse_structural(text, max_bytes, filtered_mirror)?;
    // A malformed armor block can consume an identity field during
    // redaction. Never commit a record whose public form changes identity.
    // Only exceptional inputs pay for a second structural parse.
    if object
        .text
        .contains("-----BEGIN PGP PRIVATE KEY BLOCK-----")
    {
        let public = object.public_text();
        if public != object.text {
            let redacted = parse_structural(public, max_bytes, filtered_mirror)
                .map_err(|_| "private armor obscures the public object identity")?;
            if redacted.source != object.source
                || redacted.class != object.class
                || redacted.key != object.key
                || redacted.public_text() != redacted.text
            {
                return Err("unstable public identity after private armor removal".into());
            }
        }
    }
    Ok(object)
}

fn parse_structural(
    text: Cow<'_, str>,
    max_bytes: usize,
    filtered_mirror: bool,
) -> Result<Object, String> {
    if text.len() > max_bytes {
        return Err(format!("RPSL object exceeds {max_bytes} bytes"));
    }

    let mut identity = Identity::default();
    let mut current: Option<&mut Option<Cow<'_, str>>> = None;
    let mut separator = false;
    let mut has_attribute = false;
    for (index, line) in text.lines().enumerate() {
        let line_no = index + 1;
        if line
            .bytes()
            .any(|byte| byte.is_ascii_control() && byte != b'\t')
        {
            return Err(format!("line {line_no}: invalid control character"));
        }
        if line.starts_with(['#', '%']) {
            continue;
        }
        if line.is_empty() {
            separator = has_attribute;
            continue;
        }
        if separator {
            return Err(format!("line {line_no}: multiple objects in one record"));
        }
        if is_continuation(line) {
            if !has_attribute {
                return Err(format!("line {line_no}: continuation without an attribute"));
            }
            if let Some(value) = current.as_deref_mut().and_then(Option::as_mut) {
                let value = value.to_mut();
                value.push('\n');
                value.push_str(&line[1..]);
            }
            continue;
        }

        let (name, value) = line
            .split_once(':')
            .ok_or_else(|| format!("line {line_no}: expected an attribute"))?;
        if name.is_empty()
            || !name
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
        {
            return Err(format!("line {line_no}: invalid attribute name"));
        }
        let name = if name.bytes().any(|byte| byte.is_ascii_uppercase()) {
            Cow::Owned(name.to_ascii_lowercase())
        } else {
            Cow::Borrowed(name)
        };
        if matches!(name.as_ref(), "password" | "override" | "api-key") {
            return Err(format!(
                "line {line_no}: submission credentials in snapshot object"
            ));
        }

        if !has_attribute {
            if !supported_class(&name)
                && !(filtered_mirror && matches!(name.as_ref(), "poem" | "poetic-form"))
            {
                return Err(format!("line {line_no}: unsupported object class"));
            }
            identity.class = name.to_string();
            has_attribute = true;
        }

        let secondary_name = match identity.class.as_str() {
            "route" | "route6" => "origin",
            "person" | "role" => "nic-hdl",
            _ => "",
        };
        current = match name.as_ref() {
            "source" => Some(&mut identity.source),
            _ if name == identity.class => Some(&mut identity.first),
            _ if name == secondary_name => Some(&mut identity.second),
            _ => None,
        };
        if let Some(slot) = current.as_deref_mut() {
            if slot.is_some() {
                return Err(format!("line {line_no}: duplicate {name} attribute"));
            }
            *slot = Some(Cow::Borrowed(value));
        }
    }

    // Contact names are display/lookup text; nic-hdl is their primary key.
    // IRRd 4.5.4 accepts an empty person/role value, including in strict mode.
    // Display text is checked structurally above; lookup extraction handles its
    // normalisation independently, so it need not be materialised for the key.
    let first = if matches!(identity.class.as_str(), "person" | "role") {
        Cow::Borrowed("")
    } else {
        required(identity.first.as_deref(), "class identity")?
    };
    let source = required(identity.source.as_deref(), "source")?;
    if !generic_name(&source) {
        return Err("invalid source name".into());
    }
    if matches!(identity.class.as_str(), "poem" | "poetic-form") && source != "RIPE" {
        return Err("RIPE extension requires RIPE source".into());
    }
    let key = match identity.class.as_str() {
        "route" | "route6" => {
            let prefix = canonical_prefix(&first, identity.class == "route6")?;
            let origin = asn(&required(identity.second.as_deref(), "origin")?)?;
            let mut key = format!("{prefix}AS{origin}");
            key.make_ascii_uppercase();
            key
        }
        "aut-num" => format!("AS{}", asn(&first)?),
        "as-block" => as_block(&first)?,
        "inetnum" => ipv4_range(&first)?,
        "inet6num" => {
            let mut key = canonical_prefix(&first, true)?;
            key.make_ascii_uppercase();
            key
        }
        "person" | "role" => required(identity.second.as_deref(), "nic-hdl")?.to_uppercase(),
        "domain" => first.to_uppercase(),
        "inet-rtr" if dns_name(&first) => first.to_ascii_uppercase(),
        "as-set" | "filter-set" | "peering-set" | "route-set" | "rtr-set" => set_name(&first)?,
        "irt" | "key-cert" | "mntner" | "organisation" | "poem" | "poetic-form"
            if generic_name(&first) =>
        {
            first.to_ascii_uppercase()
        }
        _ => return Err("invalid object key".into()),
    };

    let mut source = source.into_owned();
    source.make_ascii_uppercase();
    Ok(Object {
        source,
        class: identity.class,
        key,
        text: text.into_owned(),
    })
}

pub(crate) const SUPPORTED_CLASSES: [&str; 19] = [
    "as-block",
    "as-set",
    "aut-num",
    "domain",
    "filter-set",
    "inet-rtr",
    "inet6num",
    "inetnum",
    "irt",
    "key-cert",
    "mntner",
    "organisation",
    "peering-set",
    "person",
    "role",
    "route",
    "route-set",
    "route6",
    "rtr-set",
];

pub(crate) fn supported_class(name: &str) -> bool {
    SUPPORTED_CLASSES.contains(&name)
}

fn is_continuation(line: &str) -> bool {
    line.starts_with([' ', '\t', '+'])
}

fn without_comment(value: &str) -> &str {
    value.split_once('#').map_or(value, |(prefix, _)| prefix)
}

fn required<'a>(value: Option<&'a str>, attribute: &str) -> Result<Cow<'a, str>, String> {
    let normalised = normalise_attribute(value.unwrap_or_default());
    if normalised.is_empty() {
        return Err(format!("missing or empty {attribute} attribute"));
    }
    Ok(normalised)
}

fn normalise_attribute(value: &str) -> Cow<'_, str> {
    if value.contains('\n') {
        let mut result = String::new();
        for part in value
            .split('\n')
            .map(|line| without_comment(line).trim_matches([',', ' ', '\t']))
            .filter(|part| !part.is_empty())
        {
            if !result.is_empty() {
                result.push(',');
            }
            result.push_str(part);
        }
        Cow::Owned(result)
    } else {
        Cow::Borrowed(without_comment(value).trim())
    }
}

pub(crate) fn generic_name(value: &str) -> bool {
    let bytes = value.as_bytes();
    bytes.len() >= 2
        && bytes.first().is_some_and(u8::is_ascii_alphabetic)
        && bytes.last().is_some_and(u8::is_ascii_alphanumeric)
        && bytes
            .iter()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
}

pub(crate) fn dns_name(value: &str) -> bool {
    value.split('.').all(|label| {
        let bytes = label.as_bytes();
        bytes.first().is_some_and(u8::is_ascii_alphanumeric)
            && bytes.last().is_some_and(u8::is_ascii_alphanumeric)
            && bytes
                .iter()
                .all(|byte| byte.is_ascii_alphanumeric() || *byte == b'-')
    })
}

fn set_name(value: &str) -> Result<String, String> {
    let mut key = String::with_capacity(value.len());
    for component in value.split(':') {
        if !key.is_empty() {
            key.push(':');
        }
        if let Ok(number) = asn(component) {
            use std::fmt::Write as _;
            write!(key, "AS{number}").expect("writing to a String cannot fail");
        } else if generic_name(component) {
            let start = key.len();
            key.push_str(component);
            key[start..].make_ascii_uppercase();
        } else {
            return Err("invalid set name component".into());
        }
    }
    Ok(key)
}

fn asn(value: &str) -> Result<u32, String> {
    let digits = value
        .get(..2)
        .filter(|prefix| prefix.eq_ignore_ascii_case("AS"))
        .map(|_| &value[2..])
        .filter(|digits| digits.bytes().all(|byte| byte.is_ascii_digit()))
        .ok_or("invalid AS number")?;
    digits.parse().map_err(|_| "invalid AS number".into())
}

fn as_block(value: &str) -> Result<String, String> {
    let (first, last) = value.split_once('-').ok_or("expected AS number range")?;
    let first = asn(first.trim())?;
    let last = asn(last.trim())?;
    if first > last {
        return Err("reversed AS number range".into());
    }
    Ok(format!("AS{first} - AS{last}"))
}

fn ipv4_range(value: &str) -> Result<String, String> {
    let value = value.replace(',', "");
    let (first, last) = value.split_once('-').unwrap_or((&value, &value));
    let (first_ip, first) = ipv4_range_end(first.trim())?;
    let (last_ip, last) = ipv4_range_end(last.trim())?;
    if first_ip > last_ip {
        return Err("reversed IPv4 range".into());
    }
    if value.contains('-') {
        Ok(format!("{first} - {last}"))
    } else {
        Ok(first)
    }
}

fn ipv4_range_end(value: &str) -> Result<(Ipv4Addr, String), String> {
    if let Some((address, length)) = value.split_once('/') {
        let length = prefix_length(length)?;
        let ip = ipv4_network(address, length, false)?;
        let key = if length == 32 {
            ip.to_string()
        } else {
            format!("{ip}/{length}")
        };
        Ok((ip, key))
    } else {
        let ip = ipv4_address(value, false).ok_or("invalid IPv4 address")?;
        Ok((ip, ip.to_string()))
    }
}

fn ipv4_address(value: &str, require_four_octets: bool) -> Option<Ipv4Addr> {
    let mut octets = [0; 4];
    let mut count = 0;
    for part in value.split('.') {
        if !part.bytes().all(|byte| byte.is_ascii_digit()) {
            return None;
        }
        *octets.get_mut(count)? = part.parse().ok()?;
        count += 1;
    }
    if require_four_octets && count != 4 {
        return None;
    }
    Some(Ipv4Addr::from(octets))
}

fn ipv4_network(value: &str, length: u8, require_four_octets: bool) -> Result<Ipv4Addr, String> {
    let address = ipv4_address(value, require_four_octets).ok_or("invalid IPv4 address")?;
    let host_bits = 32_u32
        .checked_sub(u32::from(length))
        .ok_or("invalid IPv4 prefix length")?;
    if u32::from(address).trailing_zeros() < host_bits {
        return Err("IPv4 prefix contains host bits".into());
    }
    Ok(address)
}

fn prefix_length(length: &str) -> Result<u8, String> {
    if !length.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err("invalid prefix length".into());
    }
    length.parse().map_err(|_| "invalid prefix length".into())
}

/// Validate and canonicalise a network prefix for the specified address family.
pub fn canonical_prefix(value: &str, ipv6: bool) -> Result<String, String> {
    let (address, length) = value.split_once('/').ok_or("expected CIDR prefix")?;
    let length = prefix_length(length)?;
    if ipv6 {
        let address: Ipv6Addr = address.parse().map_err(|_| "invalid IPv6 address")?;
        let host_bits = 128_u32
            .checked_sub(u32::from(length))
            .ok_or("invalid IPv6 prefix length")?;
        if u128::from(address).trailing_zeros() < host_bits {
            return Err("IPv6 prefix contains host bits".into());
        }
        Ok(format!("{address}/{length}"))
    } else {
        let address = ipv4_network(address, length, true)?;
        Ok(format!("{address}/{length}"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn templates_match_the_pinned_attribute_inventory() {
        let inventory: serde_json::Value = serde_json::from_str(
            &std::fs::read_to_string(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/docs/compatibility/IRRD_4_5_4_RPSL_ATTRIBUTES.json"
            ))
            .unwrap(),
        )
        .unwrap();
        let classes = inventory["classes"].as_object().unwrap();
        assert_eq!(TEMPLATES.split("\n\n").count(), classes.len());
        for (class, attributes) in classes {
            assert!(supported_class(class));
            let lines: Vec<_> = template(class).unwrap().lines().collect();
            let attributes = attributes.as_array().unwrap();
            assert_eq!(lines.len(), attributes.len(), "{class}");
            for (line, attribute) in lines.iter().zip(attributes) {
                let name = attribute["name"].as_str().unwrap();
                assert!(line.starts_with(&format!("{name}: ")), "{class}: {line}");
                let flag = |field: &str| attribute[field] == true;
                assert_eq!(line.contains("[mandatory]"), flag("required"), "{line}");
                assert_eq!(line.contains("[multiple]"), flag("multiple"), "{line}");
                assert_eq!(line.contains("look-up key"), flag("lookup_key"), "{line}");
                assert_eq!(line.contains("[primary"), flag("primary_key"), "{line}");
                for target in attribute["reference_targets"]
                    .as_array()
                    .into_iter()
                    .flatten()
                {
                    assert!(line.contains(target.as_str().unwrap()), "{line}");
                }
            }
        }
        assert!(template("poem").is_none());
        assert!(template("").is_none());
    }

    #[test]
    fn folded_identity_and_lookup_normalisation_preserves_comment_boundaries() {
        let text = "as-set: AS064496:AS-EXAMPLE # comment\n+ # empty\nsource: TEST\n+ # empty\nmembers: AS064496, # first\n+ ,AS64497, # second\n+ , # empty\n";
        let object = parse_snapshot_owned(text.into()).unwrap();
        assert_eq!(object.key, "AS64496:AS-EXAMPLE");
        assert_eq!(object.source, "TEST");
        assert_eq!(object.text, text);
        assert_eq!(object.lookup_attributes().unwrap().members.len(), 2);
        assert_eq!(normalise_attribute(" , # empty\n , # empty"), "");
        assert_eq!(
            normalise_attribute(" café # inline\n , opérateur, "),
            "café,opérateur"
        );
    }

    #[test]
    fn owned_policy_text_keeps_its_buffer_while_identity_fields_are_folded() {
        let text = format!(
            "route6: 2001:0DB8::/32\norigin: as064496\nsource: test\nremarks: {}\n",
            "unchanged policy ".repeat(10_000)
        );
        let pointer = text.as_ptr();
        let size = text.len();
        let object = parse_snapshot_owned(text).unwrap();
        assert_eq!(object.text.as_ptr(), pointer);
        assert_eq!(object.text.len(), size);
        assert_eq!(object.key, "2001:DB8::/32AS64496");
        assert_eq!(object.source, "TEST");
    }

    #[test]
    fn preserves_original_text_and_canonicalises_identity() {
        let text = "# example\r\nroute6: 2001:0db8:0000::/32\r\nremarks: multiple\r\n+\r\n\tlines\r\norigin: as064496 # example\r\nsource: test\r\n";
        let object = parse(text).unwrap();
        assert_eq!(object.class, "route6");
        assert_eq!(object.key, "2001:DB8::/32AS64496");
        assert_eq!(object.source, "TEST");
        assert_eq!(object.text, text);
    }

    #[test]
    fn validates_class_specific_identities() {
        for (text, expected) in [
            ("route: 0.0.0.0/0\norigin: AS0", "0.0.0.0/0AS0"),
            ("person: Example Operator\nnic-hdl: eO1-test", "EO1-TEST"),
            ("as-block: as064496-as64511", "AS64496 - AS64511"),
            (
                "inetnum: 192.0.2.0-\n+ 192.0.2.255",
                "192.0.2.0 - 192.0.2.255",
            ),
            ("as-set: as064496:as-example", "AS64496:AS-EXAMPLE"),
        ] {
            assert_eq!(
                parse(&format!("{text}\nsource: TEST")).unwrap().key,
                expected
            );
        }
    }

    #[test]
    fn owned_snapshot_records_use_the_same_identity_and_credential_checks() {
        for text in [
            "Aut-Num: AS064496\r\nAS-Name: TEST\r\nSource: test\r\n",
            "person: Café Operator\nnic-hdl: EX1-TEST\nsource: TEST\n",
            "route6: 2001:db8::/32\norigin: AS64496\nsource: TEST\n",
            "mntner: TEST-MNT\nauth: BCRYPT-PW DummyValue\nsource: TEST\n",
            "aut-num: AS64496\nsource: TEST\nPassword: secret\n",
            "aut-num: AS64496\nsource: TEST\nOVERRIDE: secret\n",
            "aut-num: AS64496\nsource: TEST\nAPI-KEY: secret\n",
            "aut-num: AS64496\nsource: TEST\nSOURCE: OTHER\n",
            "aut-num: AS64496\nsource: TEST\n\naut-num: AS64497\nsource: TEST\n",
            "aut-num: AS64496\nsource: TEST\0\n",
            "aut-num: AS64496\n",
        ] {
            assert_eq!(parse_snapshot_owned(text.to_owned()), parse_snapshot(text));
        }
    }

    #[test]
    fn empty_contact_display_names_keep_their_nic_handle_identity() {
        for class in ["person", "role"] {
            for display in ["", "  # publisher omitted the display name"] {
                let text = format!("{class}:{display}\nnic-hdl: EX1-TEST\nsource: TEST\n");
                for object in [parse(&text).unwrap(), parse_snapshot(&text).unwrap()] {
                    assert_eq!(object.key, "EX1-TEST");
                    assert_eq!(object.text, text);
                    let attributes = object.lookup_attributes().unwrap();
                    assert!(attributes.person.is_empty() && attributes.role.is_empty());
                }
            }
            assert!(parse_snapshot(&format!("{class}:\nsource: TEST\n")).is_err());
            assert!(parse_snapshot(&format!("{class}:\nnic-hdl:\nsource: TEST\n")).is_err());
        }
        assert!(parse_snapshot("mntner:\nsource: TEST\n").is_err());
        assert!(parse_snapshot("aut-num:\nsource: TEST\n").is_err());
    }

    #[test]
    fn matches_mirror_key_normalisation_cases_from_irrd_4_5_4() {
        for (text, expected) in [
            (
                "route: 198.051.0100.000/024\norigin: AS64497",
                "198.51.100.0/24AS64497",
            ),
            (
                "inetnum: 198.051.100.0, # fold\n+ -,\n+ 198.51.100.199",
                "198.51.100.0 - 198.51.100.199",
            ),
            ("inetnum: 198.51.100/24", "198.51.100.0/24"),
            ("inetnum: 198.51.100.29/32", "198.51.100.29"),
            (
                "person: Example Operator\nnic-hdl: noc@example.net",
                "NOC@EXAMPLE.NET",
            ),
            ("role: Example Role\nnic-hdl: AB.1-EXAMPLE", "AB.1-EXAMPLE"),
            (
                "domain: 0/25.100.51.198.in-addr.arpa",
                "0/25.100.51.198.IN-ADDR.ARPA",
            ),
            ("inet-rtr: r1.core-example.net", "R1.CORE-EXAMPLE.NET"),
        ] {
            let input = format!("{text}\nsource: TEST");
            let object = parse(&input).unwrap();
            assert_eq!(object.key, expected);
            assert_eq!(object.text, input);
        }
    }

    #[test]
    fn rejects_ambiguous_and_malformed_records() {
        for text in [
            "route: 192.0.2.1/24\norigin: AS64496\nsource: TEST",
            "route6: 2001:db8::/129\norigin: AS64496\nsource: TEST",
            "route: 192.0.2.0/24\norigin: AS4294967296\nsource: TEST",
            "route: 192.0.2.0/24\nsource: TEST",
            "route: 192.0.2.0/+24\norigin: AS64496\nsource: TEST",
            "route: 192.0.2/24\norigin: AS64496\nsource: TEST",
            "inet-rtr: example..net\nsource: TEST",
            "inet-rtr: _r1.example.net\nsource: TEST",
            "mntner: TEST.MNT\nsource: TEST",
            "aut-num: AS64496\nsource: TEST\nSOURCE: OTHER",
            "aut-num: AS64496\nsource: TEST\n\naut-num: AS64497\nsource: TEST",
            "aut-num: AS64496\npassword: secret\nsource: TEST",
            "aut-num: AS64496\nsource: T\0EST",
        ] {
            assert!(parse(text).is_err(), "{text}");
        }
    }

    #[test]
    fn public_text_filters_authentication_and_claimed_validation() {
        let object = parse("mntner: TEST-MNT\nAuTh: HASH first\n# comment\n+ second\n\tthird\nsource: TEST\nrpki-ov-state: valid\n").unwrap();
        assert_eq!(object.public_text(), "mntner: TEST-MNT\nsource: TEST\n");
        assert!(!format!("{object:?}").contains("HASH"));
    }

    #[test]
    fn generated_ipv6_spellings_share_the_same_identity() {
        // An integer sequence supplies reproducible address bits and ASNs.
        let mut bits = 0x2001_0db8_5a5a_f00d_9abc_0123_dead_beef_u128;
        for length in 0..=128 {
            bits = bits
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            let mask = u128::MAX.checked_shl(128 - length).unwrap_or(0);
            let network = Ipv6Addr::from(bits & mask);
            let expanded = network
                .segments()
                .map(|segment| format!("{segment:04X}"))
                .join(":");
            let origin = bits as u32;
            let standard =
                format!("route6: {network}/{length}\norigin: AS{origin}\nsource: TEST\n");
            let variant = format!(
                "Route6: {expanded}/{length}\r\nORIGIN: as{origin:010}\r\nSOURCE: test\r\n"
            );
            let first = parse(&standard).unwrap();
            let second = parse(&variant).unwrap();
            assert_eq!(first.key, second.key);
            assert_eq!(first.class, second.class);
            assert_eq!(first.source, second.source);
            assert_eq!(second.text, variant);
            if length < 128 {
                let host = Ipv6Addr::from((bits & mask) | 1);
                assert!(
                    parse(&format!(
                        "route6: {host}/{length}\norigin: AS{origin}\nsource: TEST\n"
                    ))
                    .is_err()
                );
            }
        }
    }

    #[test]
    fn generated_auth_continuations_keep_public_identity_and_hide_values() {
        for newline in ["\n", "\r\n"] {
            for leading in [" ", "\t", "+"] {
                for auth_name in ["auth", "AUTH", "AuTh"] {
                    let input = [
                        "mntner: TEST-MNT".into(),
                        format!("{auth_name}: secret-first"),
                        "% a snapshot comment".into(),
                        format!("{leading}secret-continuation"),
                        "remarks: public description".into(),
                        "source: TEST".into(),
                        "".into(),
                    ]
                    .join(newline);
                    let object = parse(&input).unwrap();
                    let public = object.public_text();
                    assert!(!public.contains("secret"));
                    assert!(public.contains("public description"));
                    let reparsed = parse(&public).unwrap();
                    assert_eq!(reparsed.source, object.source);
                    assert_eq!(reparsed.class, object.class);
                    assert_eq!(reparsed.key, object.key);
                    assert_eq!(reparsed.public_text(), public);
                }
            }
        }
    }
    #[test]
    fn public_text_withholds_private_armor_and_preserves_public_certificates() {
        let text = "key-cert: PGPKEY-01234567\ncertif: -----BEGIN PGP PRIVATE KEY BLOCK-----\ncertif: synthetic-private-payload\ncertif: -----END PGP PRIVATE KEY BLOCK-----\ncertif: public-certificate-fixture\nremarks: safe metadata\nsource: TEST\n";
        let object = parse_snapshot(text).unwrap();
        let public = object.public_text();
        assert!(!public.contains("PRIVATE KEY"));
        assert!(!public.contains("synthetic-private-payload"));
        assert!(public.contains("public-certificate-fixture"));
        assert!(public.contains("source: TEST"));
        let mention = "key-cert: PGPKEY-01234567\nremarks: Never publish -----BEGIN PGP PRIVATE KEY BLOCK----- here.\nsource: TEST\n";
        assert_eq!(parse_snapshot(mention).unwrap().public_text(), mention);
        let header_mention = "key-cert: PGPKEY-01234567\nremarks: -----BEGIN PGP PRIVATE KEY BLOCK-----\nsource: TEST\n";
        assert_eq!(
            parse_snapshot(header_mention).unwrap().public_text(),
            header_mention
        );
        let partial = "key-cert: PGPKEY-01234567\ncertif: -----BEGIN PGP PRIVATE KEY BLOCK-----\n+ synthetic-private-payload\n";
        let text = partial.to_owned() + "source: TEST\n";
        // Existing stores must still suppress incomplete private material.
        assert!(!public_text(&text).contains("synthetic-private-payload"));
        assert!(parse_snapshot(&text).is_err());
    }

    #[test]
    fn private_armor_cannot_swallow_public_identity() {
        let label = "PGP PRIVATE KEY BLOCK";
        let begin = format!("-----BEGIN {label}-----");
        let end = format!("-----END {label}-----");
        for text in [
            format!("mntner: TEST-MNT\nremarks: test\n\t{end}\n\t{begin}\nsource: TEST\n"),
            format!("mntner: TEST-MNT\nremarks: test\n+ {begin}\n+ secret\nsource: TEST\n"),
            format!(
                "person: Example\ncertif: {begin}\nnic-hdl: P1-TEST\ncertif: {end}\nsource: TEST\n"
            ),
            format!(
                "route: 192.0.2.0/24\ncertif: {begin}\norigin: AS64496\ncertif: {end}\nsource: TEST\n"
            ),
        ] {
            assert!(parse(&text).is_err());
            assert!(parse_snapshot(&text).is_err());
            assert!(parse_filtered_mirror(&text).is_err());
            assert!(parse_snapshot_owned(text).is_err());
        }
        let text = format!(
            "mntner: TEST-MNT\nremarks: test\n+ {begin}\n+ secret\n+ {end}\nsource: TEST\n"
        );
        let object = parse_snapshot(&text).unwrap();
        let public = object.public_text();
        assert!(!public.contains("secret"));
        assert_eq!(parse_snapshot(&public).unwrap().key, object.key);
    }

    #[test]
    fn converted_owner_identifiers_and_folds_are_not_public_routing_data() {
        let text = "route: 192.0.2.0/24\norigin: AS64496\nremarks: Registro.BR ownerid: 000.000.000-00\n+ private continuation\nremarks: Public conversion provenance\nsource: REGISTROBR\n";
        let object = parse_snapshot(text).unwrap();
        let public = object.public_text();
        assert!(!public.contains("000.000.000-00"));
        assert!(!public.contains("private continuation"));
        assert!(public.contains("Public conversion provenance"));
        assert!(public.contains("origin: AS64496"));
    }
}
