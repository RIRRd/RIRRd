//! Narrow offline RFC 5322 / OpenPGP input. An unverified envelope cannot
//! authorize a change or choose a notification address.
use std::{collections::HashMap, io::Read};

use anyhow::{Context, Result, anyhow, ensure};
use pgp::armor::{Dearmor, DearmorOptions};
use time::{OffsetDateTime, format_description::well_known::Rfc2822};

use crate::authoritative_validation::valid_email;

mod inline;
mod spool;
pub(crate) use spool::Notice;

pub(crate) const MAX_BYTES: usize = 96 * 1024;

#[derive(Clone, Copy)]
pub(crate) enum Format {
    PgpMime,
    Cleartext,
}

pub(crate) struct Message {
    pub(crate) format: Format,
    pub(crate) from: String,
    pub(crate) to: String,
    pub(crate) request: String,
    pub(crate) document: Vec<u8>,
    pub(crate) signature: Vec<u8>,
}

pub(crate) fn mailbox(value: &str) -> bool {
    valid_email(value)
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"@.-_+".contains(&b))
}

fn headers(raw: &str) -> Result<HashMap<String, String>> {
    ensure!(raw.len() <= 4096, "mail headers too large");
    let mut values = HashMap::new();
    let mut last = String::new();
    for line in raw.split("\r\n") {
        if line.starts_with(' ') {
            ensure!(last == "content-type", "unexpected folded mail header");
            let field: &mut String = values
                .get_mut(&last)
                .context("orphaned mail continuation")?;
            field.push_str(line);
        } else {
            let (name, value) = line.split_once(": ").context("expected RFC 5322 header")?;
            let name = name.to_ascii_lowercase();
            ensure!(
                matches!(
                    name.as_str(),
                    "from"
                        | "to"
                        | "subject"
                        | "date"
                        | "message-id"
                        | "mime-version"
                        | "content-type"
                        | "content-transfer-encoding"
                ) && values.insert(name.clone(), value.to_string()).is_none(),
                "duplicate or unsupported mail header"
            );
            last = name;
        }
    }
    ensure!(
        values.len() == 7 + usize::from(values.contains_key("content-transfer-encoding")),
        "incomplete mail headers"
    );
    Ok(values)
}

fn boundary(content_type: &str) -> Result<&str> {
    let mut fields = content_type.split(';').map(str::trim);
    ensure!(
        fields.next() == Some("multipart/signed"),
        "expected multipart/signed"
    );
    let mut parameters = HashMap::new();
    for field in fields {
        let (key, raw) = field.split_once('=').context("invalid MIME parameter")?;
        let value = raw
            .strip_prefix('"')
            .and_then(|s| s.strip_suffix('"'))
            .unwrap_or(raw);
        ensure!(
            parameters.insert(key, value).is_none(),
            "duplicate MIME parameter"
        );
    }
    ensure!(
        parameters.len() == 3
            && parameters.get("protocol") == Some(&"application/pgp-signature")
            && parameters.get("micalg") == Some(&"pgp-sha256"),
        "unsupported MIME parameters"
    );
    let value = *parameters
        .get("boundary")
        .context("missing MIME boundary")?;
    ensure!(
        (1..=70).contains(&value.len())
            && value
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"._+-".contains(&b)),
        "invalid MIME boundary"
    );
    Ok(value)
}

fn signature(part: &str) -> Result<Vec<u8>> {
    let armor = part
        .strip_prefix(
            "Content-Type: application/pgp-signature\r\nContent-Transfer-Encoding: 7bit\r\n\r\n",
        )
        .context("invalid PGP/MIME signature part")?;
    ensure!(
        armor.len() <= 4096
            && armor.starts_with("-----BEGIN PGP SIGNATURE-----\r\n\r\n")
            && armor.ends_with("-----END PGP SIGNATURE-----")
            && armor.matches("-----BEGIN").count() == 1
            && armor.matches("-----END").count() == 1,
        "expected one PGP signature armor block"
    );
    let mut decoder =
        Dearmor::with_options(armor.as_bytes(), DearmorOptions::new().set_limit(4096));
    let mut raw = Vec::new();
    decoder
        .read_to_end(&mut raw)
        .map_err(|_| anyhow!("invalid signature armor"))?;
    ensure!(
        (1..=1024).contains(&raw.len()),
        "invalid mail signature length"
    );
    Ok(raw)
}

pub(crate) fn parse(raw: &[u8]) -> Result<Message> {
    ensure!(raw.len() <= MAX_BYTES, "oversize signed mail");
    let text = std::str::from_utf8(raw).context("invalid email encoding")?;
    for line in text.split("\r\n") {
        ensure!(
            line.len() <= 998
                && !line.ends_with(' ')
                && line.bytes().all(|b| (32..=126).contains(&b)),
            "expected bounded 7bit mail lines with CRLF and no trailing whitespace"
        );
    }
    let (head, body) = text
        .split_once("\r\n\r\n")
        .context("missing mail header separator")?;
    let headers = headers(head)?;
    let from = &headers["from"];
    let to = &headers["to"];
    let date = &headers["date"];
    let id = &headers["message-id"];
    ensure!(
        mailbox(from)
            && mailbox(to)
            && id
                .strip_prefix('<')
                .and_then(|v| v.strip_suffix('>'))
                .is_some_and(mailbox)
            && date.len() <= 64
            && !date.contains(['(', ')'])
            && OffsetDateTime::parse(date, &Rfc2822).is_ok()
            && headers["subject"] == "RIRRd update"
            && headers["mime-version"] == "1.0",
        "unsupported mail envelope"
    );
    let envelope = format!(
        "RIRRd-Signed-Mail-v1\r\nfrom: {from}\r\nto: {to}\r\ndate: {date}\r\nmessage-id: {id}\r\nsubject: RIRRd update\r\n\r\n"
    );
    if inline::is_cleartext(body) {
        return inline::parse(&headers, body, &envelope);
    }
    ensure!(
        !headers.contains_key("content-transfer-encoding"),
        "invalid signed MIME transfer encoding"
    );
    let boundary = boundary(&headers["content-type"])?;
    let marker = format!("--{boundary}");
    let inner = body
        .strip_prefix(&format!("{marker}\r\n"))
        .and_then(|s| s.strip_suffix(&format!("\r\n{marker}--\r\n")))
        .context("invalid MIME delimiters")?;
    let (signed, part) = inner
        .split_once(&format!("\r\n{marker}\r\n"))
        .context("missing signature part")?;
    ensure!(
        ![signed, part]
            .iter()
            .any(|s| s.split("\r\n").any(|line| line.starts_with(&marker))),
        "ambiguous multipart body"
    );
    // The CRLF immediately introducing the MIME boundary does not belong to
    // the signed entity. Preserve the original bytes including all part headers.
    let prefix = format!(
        "Content-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: 7bit\r\n\r\n{envelope}"
    );
    let request = signed
        .strip_prefix(&prefix)
        .context("signed mail envelope mismatch")?
        .replace("\r\n", "\n");
    Ok(Message {
        format: Format::PgpMime,
        from: from.clone(),
        to: to.clone(),
        request,
        document: signed.as_bytes().to_vec(),
        signature: signature(part)?,
    })
}
