//! Single-part RPSL or an exact signed entity. Transit headers are discarded
//! before processing. They are never consulted for authorization or replies.
use super::{Envelope, Payload, Settings, digest, now};
use crate::{
    authoritative::{Change, MAX_CHANGES},
    maintainer_auth::MAX_PASSWORDS,
    offline_mail::{MAX_BYTES, mailbox},
    rpsl,
};
use anyhow::{Context, Result, ensure};
use std::collections::BTreeMap;
use time::{OffsetDateTime, format_description::well_known::Rfc2822};
use zeroize::Zeroizing;

fn headers(raw: &str) -> Result<BTreeMap<String, String>> {
    ensure!(raw.len() <= 16384, "mail headers too large");
    let mut values = BTreeMap::<String, String>::new();
    let mut last = String::new();
    for line in raw.split('\n') {
        if line.starts_with([' ', '\t']) {
            ensure!(!last.is_empty(), "detached mail header");
            if let Some(current) = values.get_mut(&last) {
                ensure!(last == "content-type", "unexpected folded mail header");
                current.push(' ');
                current.push_str(line.trim_start());
            }
            continue;
        }
        let (name, value) = line.split_once(':').context("invalid mail header")?;
        ensure!(
            !name.is_empty() && name.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-'),
            "invalid mail field"
        );
        last = name.to_ascii_lowercase();
        let value = value.trim_matches([' ', '\t']);
        match last.as_str() {
            "from"
            | "to"
            | "date"
            | "subject"
            | "message-id"
            | "mime-version"
            | "content-type"
            | "content-transfer-encoding" => {
                ensure!(
                    !value.is_empty() && values.insert(last.clone(), value.to_owned()).is_none(),
                    "ambiguous mail header"
                );
            }
            "delivered-to"
            | "return-path"
            | "received"
            | "authentication-results"
            | "received-spf"
            | "dkim-signature"
            | "user-agent"
            | "organization" => {}
            "auto-submitted" if value.eq_ignore_ascii_case("no") => {}
            name if name.starts_with("x-") || name.starts_with("arc-") => {}
            _ => anyhow::bail!("unsupported mail header"),
        }
    }
    for name in ["from", "to", "date", "message-id"] {
        ensure!(values.contains_key(name), "required mail header missing");
    }
    Ok(values)
}

fn address(s: &str) -> Result<&str> {
    let addr = if let Some((name, tail)) = s.split_once('<') {
        ensure!(
            !name.contains([',', '>', '@', ':', ';']),
            "ambiguous display name"
        );
        tail.strip_suffix('>').context("invalid mail address")?
    } else {
        s
    };
    ensure!(mailbox(addr), "invalid mail address");
    Ok(addr)
}

fn plaintext(body: &str, settings: &Settings) -> Result<Payload> {
    let mut changes = Vec::new();
    let mut secrets = Zeroizing::new(Vec::new());
    let mut current = Zeroizing::new(String::new());
    let mut delete = false;
    for line in body.split('\n').chain([""]) {
        if line.trim().is_empty() {
            if current.is_empty() {
                ensure!(!delete, "orphan delete directive");
                continue;
            }
            ensure!(changes.len() < MAX_CHANGES, "too many mail objects");
            let object =
                rpsl::parse(&current).map_err(|_| anyhow::anyhow!("invalid RPSL mail object"))?;
            ensure!(
                object.source == settings.source
                    && !matches!(object.class.as_str(), "mntner" | "key-cert"),
                "unsupported mail source or class"
            );
            changes.push(if delete {
                Change::Delete(object)
            } else {
                Change::Upsert(object)
            });
            current.clear();
            delete = false;
            continue;
        }
        let trimmed = line.trim_start().trim_start_matches('+').trim_start();
        if let Some((name, value)) = trimmed.split_once(':') {
            match name.trim().to_ascii_lowercase().as_str() {
                "password" => {
                    let secret = value.trim();
                    ensure!(
                        trimmed == line
                            && !secret.is_empty()
                            && secret.len() <= 72
                            && secrets.len() < MAX_PASSWORDS,
                        "invalid mail credentials"
                    );
                    secrets.push(secret.to_owned());
                    continue;
                }
                "delete" => {
                    ensure!(
                        trimmed == line && !delete && !value.trim().is_empty(),
                        "invalid mail delete directive"
                    );
                    delete = true;
                    continue;
                }
                "override" | "api-key" | "suspension" | "auth" | "signature" => {
                    anyhow::bail!("unsupported mail directive")
                }
                _ => {}
            }
        }
        ensure!(
            !line.starts_with("-----BEGIN") && !line.starts_with("-----END"),
            "unsupported inline signature"
        );
        current.push_str(line);
        current.push('\n');
        ensure!(
            current.len() <= settings.max_object,
            "mail object exceeds limit"
        );
    }
    ensure!(
        !changes.is_empty() && !secrets.is_empty(),
        "empty or unauthenticated mail request"
    );
    Ok(Payload::Password { changes, secrets })
}

pub(super) fn message(raw: &[u8], settings: &Settings) -> Result<(Envelope, Payload)> {
    ensure!(raw.len() <= MAX_BYTES, "mail too large");
    let raw = std::str::from_utf8(raw)?;
    let normalized = Zeroizing::new(raw.replace("\r\n", "\n"));
    ensure!(
        !normalized.contains('\r')
            && normalized
                .split('\n')
                .all(|l| l.len() <= 998 && !l.chars().any(|c| c.is_control() && c != '\t')),
        "invalid mail lines"
    );
    let (head, body) = normalized.split_once("\n\n").context("missing mail body")?;
    let fields = headers(head)?;
    let recipient = settings
        .recipient
        .as_deref()
        .context("mail input disabled")?;
    ensure!(
        address(&fields["to"])? == recipient
            && !address(&fields["from"])?.eq_ignore_ascii_case(recipient),
        "mail recipient mismatch"
    );
    let id = fields["message-id"]
        .strip_prefix('<')
        .and_then(|v| v.strip_suffix('>'))
        .context("invalid mail id")?;
    ensure!(mailbox(id), "invalid mail id");
    let time = now()?;
    let deadline = time + 86_400;
    let content = fields
        .get("content-type")
        .map(String::as_str)
        .unwrap_or("text/plain");
    let mut parts = content.split(';').map(str::trim);
    let kind = parts.next().unwrap_or("").to_ascii_lowercase();
    // Route armored submissions before password processing. A malformed or
    // untrusted signature must never be retried via another credential.
    if kind == "multipart/signed"
        || body.contains("-----BEGIN PGP")
        || body.contains("-----END PGP")
    {
        if kind == "multipart/signed" {
            ensure!(
                !fields.contains_key("content-transfer-encoding"),
                "invalid outer encoding"
            );
        }
        // Reconstruct only the unsigned transport header block. The complete
        // signed entity is preserved, including inner headers and boundaries.
        let mut cleaned = Zeroizing::new(String::new());
        for (k, v) in &fields {
            cleaned.push_str(k);
            cleaned.push_str(": ");
            cleaned.push_str(v);
            cleaned.push_str("\r\n");
        }
        cleaned.push_str("\r\n");
        for (i, line) in body.split('\n').enumerate() {
            if i != 0 {
                cleaned.push_str("\r\n");
            }
            cleaned.push_str(line);
        }
        let message = crate::offline_mail::parse(cleaned.as_bytes())?;
        let envelope = Envelope {
            id: format!("s{}", digest(&message.document)),
            signed_sender: Some(message.from.clone()),
            deadline,
        };
        return Ok((envelope, Payload::Signed(Box::new(message))));
    }
    match kind.as_str() {
        "text/plain" => {
            ensure!(settings.allow_passwords, "mail passwords disabled");
            let stamp = OffsetDateTime::parse(&fields["date"], &Rfc2822)?.unix_timestamp();
            ensure!(
                (time as i64 - 86_400..=time as i64 + 300).contains(&stamp),
                "mail outside time window"
            );
            let ascii = if let Some(charset) = parts.next() {
                let (name, value) = charset.split_once('=').context("invalid mail charset")?;
                ensure!(
                    name.trim().eq_ignore_ascii_case("charset") && parts.next().is_none(),
                    "unsupported mail charset"
                );
                match value.trim().to_ascii_lowercase().as_str() {
                    "utf-8" | "\"utf-8\"" => false,
                    "us-ascii" | "\"us-ascii\"" => true,
                    _ => anyhow::bail!("unsupported mail charset"),
                }
            } else {
                false
            };
            if let Some(version) = fields.get("mime-version") {
                ensure!(version == "1.0", "unsupported MIME version");
            }
            let decoded = super::transfer::decode(
                body,
                fields.get("content-transfer-encoding").map(String::as_str),
                ascii,
            )?;
            ensure!(
                !decoded.contains("-----BEGIN PGP") && !decoded.contains("-----END PGP"),
                "encoded OpenPGP mail must not use password authentication"
            );
            let envelope = Envelope {
                id: format!("p{}", digest(id.as_bytes())),
                signed_sender: None,
                deadline,
            };
            Ok((envelope, plaintext(&decoded, settings)?))
        }
        _ => anyhow::bail!("unsupported mail media type"),
    }
}
