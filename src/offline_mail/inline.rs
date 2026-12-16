//! RFC 9580 section 7, restricted to one unencoded text/plain part.
//! The same cleartext supplies both the signed document and the parsed request.
use super::{Format, Message};
use anyhow::{Context, Result, ensure};
use base64::{Engine, engine::general_purpose::STANDARD};
use std::collections::HashMap;

const BEGIN: &str = "-----BEGIN PGP SIGNED MESSAGE-----\r\n";

pub(super) fn is_cleartext(body: &str) -> bool {
    body.starts_with(BEGIN)
}

fn content_type(value: &str) -> Result<()> {
    let mut parts = value.split(';').map(str::trim);
    ensure!(
        parts
            .next()
            .is_some_and(|x| x.eq_ignore_ascii_case("text/plain")),
        "expected inline text/plain"
    );
    if let Some(charset) = parts.next() {
        let (name, value) = charset.split_once('=').context("invalid inline charset")?;
        ensure!(
            name.trim().eq_ignore_ascii_case("charset")
                && matches!(
                    value.trim().to_ascii_lowercase().as_str(),
                    "utf-8" | "\"utf-8\"" | "us-ascii" | "\"us-ascii\""
                )
                && parts.next().is_none(),
            "unsupported inline charset"
        );
    }
    Ok(())
}

// No legacy Version/Comment fields, blank lines, ignored bytes or trailing
// data inside the armor. CRC24 is optional metadata, never authentication.
fn packet(armor: &str) -> Result<Vec<u8>> {
    ensure!(armor.len() <= 4096, "oversize signature armor");
    let encoded = armor
        .strip_prefix("\r\n")
        .and_then(|s| s.strip_suffix("\r\n-----END PGP SIGNATURE-----\r\n"))
        .context("invalid cleartext signature delimiters")?;
    let encoded = if let Some((data, crc)) = encoded.rsplit_once("\r\n=") {
        ensure!(
            crc.len() == 4 && STANDARD.decode(crc).is_ok_and(|b| b.len() == 3),
            "invalid cleartext checksum encoding"
        );
        data
    } else {
        encoded
    };
    let mut joined = String::with_capacity(encoded.len());
    for line in encoded.split("\r\n") {
        ensure!(
            (1..=76).contains(&line.len()) && line.len().is_multiple_of(4),
            "invalid cleartext signature line"
        );
        joined.push_str(line);
    }
    let raw = STANDARD
        .decode(joined)
        .map_err(|_| anyhow::anyhow!("invalid cleartext signature encoding"))?;
    ensure!(
        (1..=1024).contains(&raw.len()),
        "invalid cleartext signature size"
    );
    Ok(raw)
}

pub(super) fn parse(
    headers: &HashMap<String, String>,
    body: &str,
    envelope: &str,
) -> Result<Message> {
    content_type(&headers["content-type"])?;
    ensure!(
        headers
            .get("content-transfer-encoding")
            .is_none_or(|v| v.eq_ignore_ascii_case("7bit")),
        "unsupported cleartext encoding"
    );
    let rest = body
        .strip_prefix(BEGIN)
        .context("missing inline signature")?;
    // Accept GnuPG's legacy header or no header. The signature packet itself
    // always determines the digest and must specify SHA-256.
    let rest = rest.strip_prefix("Hash: SHA256\r\n").unwrap_or(rest);
    let rest = rest
        .strip_prefix("\r\n")
        .context("invalid cleartext armor header")?;
    // Only the separator CRLF immediately before the armor is excluded.
    let (escaped, signature) = rest
        .split_once("\r\n-----BEGIN PGP SIGNATURE-----\r\n")
        .context("missing cleartext signature")?;
    let packet = packet(signature)?;

    // The common parser has already rejected non-ASCII controls and trailing
    // whitespace. Never trim or collapse whitespace in the signed object.
    let mut document = String::with_capacity(escaped.len());
    for (i, line) in escaped.split("\r\n").enumerate() {
        if i != 0 {
            document.push_str("\r\n");
        }
        let plain = if line.starts_with('-') {
            line.strip_prefix("- ")
                .context("invalid cleartext dash escaping")?
        } else {
            line
        };
        ensure!(
            !plain.contains("-----BEGIN ") && !plain.contains("-----END "),
            "unexpected nested cleartext armor"
        );
        document.push_str(plain);
    }
    ensure!(
        !document.ends_with("\r\n"),
        "ambiguous cleartext terminator"
    );
    let payload = document
        .strip_prefix(envelope)
        .context("signed mail envelope mismatch")?;
    for line in payload.split("\r\n") {
        let attribute = line.trim_start().trim_start_matches('+').trim_start();
        if let Some((name, _)) = attribute.split_once(':') {
            ensure!(
                !matches!(
                    name.trim().to_ascii_lowercase().as_str(),
                    "password"
                        | "api-key"
                        | "override"
                        | "delete"
                        | "suspension"
                        | "auth"
                        | "signature"
                ),
                "unsupported cleartext update directive"
            );
        }
    }
    // The signed update parser expects a conventional file newline. It
    // represents the line ending before the armor and carries no input data.
    let mut request = payload.replace("\r\n", "\n");
    request.push('\n');
    Ok(Message {
        format: Format::Cleartext,
        from: headers["from"].clone(),
        to: headers["to"].clone(),
        request,
        document: document.into_bytes(),
        signature: packet,
    })
}
