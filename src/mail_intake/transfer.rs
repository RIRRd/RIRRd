//! Bounded RFC 2045 transfer decoding for a single text/plain part.
//! No parser recovery, recursive decoding or signed entity normalization.
use anyhow::{Result, ensure};
use base64::{Engine, engine::general_purpose::STANDARD};
use zeroize::Zeroizing;

use crate::offline_mail::MAX_BYTES;

fn base64(input: &str, output: &mut Vec<u8>) -> Result<()> {
    let mut encoded = Zeroizing::new(Vec::with_capacity(input.len()));
    for line in input.split_terminator('\n') {
        ensure!(
            (1..=76).contains(&line.len())
                && line.len().is_multiple_of(4)
                && line
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'=')),
            "invalid Base64 mail line"
        );
        encoded.extend_from_slice(line.as_bytes());
    }
    // Standard alphabet with required padding and zero unused trailing bits.
    STANDARD
        .decode_vec(encoded.as_slice(), output)
        .map_err(|_| anyhow::anyhow!("invalid Base64 mail data"))?;
    Ok(())
}

fn hex(value: u8) -> Result<u8> {
    match value {
        b'0'..=b'9' => Ok(value - b'0'),
        b'A'..=b'F' => Ok(value - b'A' + 10),
        _ => anyhow::bail!("invalid quoted-printable escape"),
    }
}

fn quoted_printable(input: &str, output: &mut Vec<u8>) -> Result<()> {
    let mut lines = input.split_inclusive('\n').peekable();
    while let Some(raw) = lines.next() {
        let line = raw.strip_suffix('\n').unwrap_or(raw);
        ensure!(
            line.len() <= 76 && !line.ends_with([' ', '\t']),
            "invalid quoted-printable mail line"
        );
        let soft = line.ends_with('=');
        ensure!(
            !soft || lines.peek().is_some(),
            "unfinished quoted-printable continuation"
        );
        let mut bytes = line.strip_suffix('=').unwrap_or(line).as_bytes();
        while !bytes.is_empty() {
            match bytes {
                [b'=', hi, lo, rest @ ..] => {
                    let byte = (hex(*hi)? << 4) | hex(*lo)?;
                    // Text line boundaries must be hard MIME line breaks.
                    ensure!(
                        !matches!(byte, b'\n' | b'\r'),
                        "encoded line break in quoted-printable text"
                    );
                    output.push(byte);
                    bytes = rest;
                }
                [byte @ (b'\t' | b' '..=b'<' | b'>'..=b'~'), rest @ ..] => {
                    output.push(*byte);
                    bytes = rest;
                }
                _ => anyhow::bail!("invalid quoted-printable text"),
            }
        }
        if !soft && raw.ends_with('\n') {
            output.push(b'\n');
        }
    }
    Ok(())
}

pub(super) fn decode(
    input: &str,
    encoding: Option<&str>,
    ascii: bool,
) -> Result<Zeroizing<String>> {
    ensure!(
        !input.is_empty() && input.len() <= MAX_BYTES,
        "invalid mail encoding size"
    );
    let mut bytes = Zeroizing::new(Vec::with_capacity(input.len()));
    match encoding.map(str::to_ascii_lowercase).as_deref() {
        Some("base64") => base64(input, &mut bytes)?,
        Some("quoted-printable") => quoted_printable(input, &mut bytes)?,
        None | Some("8bit") => bytes.extend_from_slice(input.as_bytes()),
        Some("7bit") if input.is_ascii() => bytes.extend_from_slice(input.as_bytes()),
        _ => anyhow::bail!("unsupported mail encoding"),
    }
    ensure!(
        !bytes.is_empty() && bytes.len() <= MAX_BYTES && (!ascii || bytes.is_ascii()),
        "invalid decoded mail charset or size"
    );
    let text = std::str::from_utf8(&bytes).map_err(|_| anyhow::anyhow!("invalid decoded UTF-8"))?;
    let normalized = Zeroizing::new(text.replace("\r\n", "\n"));
    ensure!(
        normalized
            .split('\n')
            .all(|line| line.len() <= 998 && !line.chars().any(|c| c.is_control() && c != '\t')),
        "unsafe decoded mail text"
    );
    Ok(normalized)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strict_single_part_rejects_truncation_ambiguous_padding_and_control_bytes() -> Result<()> {
        for input in [
            "=\n",
            "=0",
            "=0G",
            "=af",
            "abc=\n",
            "=00",
            "=0D=0A",
            "a \n",
            "a\t\n",
            "a==\nb",
            "é",
            &"a".repeat(77),
        ] {
            assert!(decode(input, Some("quoted-printable"), false).is_err());
        }
        for input in [
            "YQ",
            "YR==",
            "YQ==YQ==",
            "Y Q=",
            "YQ==\n\n",
            "YQ-_",
            "\n",
            "AA==",
            "/w==",
            "DQ==",
            &"A".repeat(80),
        ] {
            assert!(decode(input, Some("base64"), false).is_err());
        }
        assert!(decode("=C3=A9", Some("quoted-printable"), true).is_err());
        assert!(decode("w6k=", Some("base64"), true).is_err());
        assert!(decode("é", Some("7bit"), false).is_err());
        assert!(decode(&"a".repeat(MAX_BYTES + 1), None, false).is_err());
        assert!(decode(&("a=\n".repeat(999) + "a"), Some("quoted-printable"), false).is_err());
        assert_eq!(
            &*decode("na=C3=\n=A9me=20=3D\n", Some("Quoted-Printable"), false)?,
            "naéme =\n"
        );
        assert_eq!(&*decode("YQ0K\nYg==\n", Some("BASE64"), true)?, "a\nb");
        Ok(())
    }
}
