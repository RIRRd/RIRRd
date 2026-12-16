//! Bounded RFC 7464 records and compact ES256 signatures.

use std::{
    fs::File,
    io::{BufWriter, Read, Seek, Write},
    path::Path,
};

use anyhow::{Context, Result, ensure};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use flate2::{Compression, write::GzEncoder};
use p256::{
    ecdsa::{Signature, SigningKey, signature::Signer},
    pkcs8::{DecodePrivateKey, EncodePublicKey, LineEnding},
};
use serde::Serialize;
use serde_json::json;
use zeroize::Zeroizing;

use super::files::{self, Repo};
use crate::{nrtm4::FileReference, storage::publication::Publication};

pub(super) fn signing_key(path: &Path, root: &Path) -> Result<SigningKey> {
    let meta = files::regular(path)?.context("missing NRTMv4 private key")?;
    ensure!(
        !path.canonicalize()?.starts_with(root.canonicalize()?),
        "keep signing keys outside the publication root"
    );
    ensure!(meta.len() <= 4096, "oversized NRTMv4 private key");
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        ensure!(
            meta.mode() & 0o077 == 0,
            "NRTMv4 private key must be owner-only"
        );
    }
    let mut pem = Zeroizing::new(String::with_capacity(4097));
    File::open(path)?.take(4097).read_to_string(&mut pem)?;
    ensure!(pem.len() <= 4096, "oversized NRTMv4 private key");
    SigningKey::from_pkcs8_pem(&pem)
        .map_err(|_| anyhow::anyhow!("expected an unencrypted P-256 PKCS#8 private key in PEM"))
}

pub(super) fn successor(path: &Path) -> Result<String> {
    files::regular(path)?.context("missing successor key")?;
    let pem = crate::nrtm4_local::read_small(path, crate::nrtm4::MAX_PUBLIC_KEY_BYTES)?;
    Ok(crate::nrtm4::parse_public_key(std::str::from_utf8(&pem)?)?
        .to_public_key_pem(LineEnding::LF)?)
}

pub(super) fn sign(signer: &SigningKey, payload: &impl Serialize) -> Result<String> {
    let header = URL_SAFE_NO_PAD.encode(br#"{"alg":"ES256"}"#);
    let body = URL_SAFE_NO_PAD.encode(serde_json::to_vec(payload)?);
    let input = format!("{header}.{body}");
    let signature: Signature = signer.try_sign(input.as_bytes())?;
    Ok(format!(
        "{input}.{}",
        URL_SAFE_NO_PAD.encode(signature.to_bytes())
    ))
}

pub(super) fn session_id() -> Result<String> {
    let mut value = [0; 16];
    getrandom::fill(&mut value).map_err(|_| anyhow::anyhow!("session randomness unavailable"))?;
    value[6] = (value[6] & 0x0f) | 0x40;
    value[8] = (value[8] & 0x3f) | 0x80;
    let hex = format!("{:032x}", u128::from_be_bytes(value));
    Ok(format!(
        "{}-{}-{}-{}-{}",
        &hex[..8],
        &hex[8..12],
        &hex[12..16],
        &hex[16..20],
        &hex[20..]
    ))
}

#[derive(Serialize)]
struct Object<'a> {
    #[serde(skip_serializing_if = "Option::is_none")]
    action: Option<&'a str>,
    object: &'a str,
}

struct Sequence<W> {
    output: W,
    remaining: u64,
    payload_limit: usize,
    buffer: Vec<u8>,
}

impl<W: Write> Sequence<W> {
    fn record(&mut self, record: &impl Serialize) -> Result<()> {
        self.buffer.clear();
        self.buffer.push(0x1e);
        serde_json::to_writer(&mut self.buffer, record)?;
        self.buffer.push(b'\n');
        ensure!(
            self.buffer.len() - 1 <= self.payload_limit,
            "encoded NRTMv4 record exceeds reader profile"
        );
        self.remaining = self
            .remaining
            .checked_sub(self.buffer.len() as u64)
            .context("decoded NRTMv4 file exceeds max_snapshot_bytes")?;
        self.output.write_all(&self.buffer)?;
        Ok(())
    }
}

pub(super) struct Output {
    pub(super) staged: tempfile::NamedTempFile,
    pub(super) reference: FileReference,
    pub(super) records: u64,
    pub(super) bytes: u64,
}

pub(super) struct Writer<'a> {
    pub(super) repo: &'a Repo,
    pub(super) view: &'a Publication<'a>,
    pub(super) source: &'a str,
    pub(super) session: &'a str,
    pub(super) version: u64,
    pub(super) limit: u64,
}

impl Writer<'_> {
    pub(super) fn write(&self, from: Option<u64>) -> Result<Output> {
        let kind = if from.is_some() { "delta" } else { "snapshot" };
        let mut temp = self.repo.stage()?;
        let mut records = 0;
        let decoded = {
            let mut seq = Sequence {
                output: GzEncoder::new(BufWriter::new(temp.as_file_mut()), Compression::fast()),
                remaining: self.limit,
                payload_limit: crate::nrtm4_records::payload_limit(self.source),
                buffer: Vec::new(),
            };
            seq.record(&json!({
                "nrtm_version": 4, "type": kind, "source": self.source,
                "session_id": self.session, "version": self.version,
            }))?;
            if let Some(start) = from {
                self.view.changes(start, |class, key, text| {
                    if let Some(object) = text {
                        seq.record(&Object {
                            action: Some("add_modify"),
                            object,
                        })?;
                    } else {
                        seq.record(
                            &json!({"action":"delete","object_class": class, "primary_key":key}),
                        )?;
                    }
                    records += 1;
                    Ok(())
                })?;
                ensure!(records != 0, "empty NRTMv4 delta");
            } else {
                self.view.snapshot(|object| {
                    seq.record(&Object {
                        action: None,
                        object,
                    })?;
                    records += 1;
                    Ok(())
                })?;
            }
            let decoded = self.limit - seq.remaining;
            seq.output.finish()?.flush()?;
            decoded
        };
        let bytes = temp.as_file().metadata()?.len().max(decoded);
        ensure!(
            bytes <= self.limit,
            "encoded NRTMv4 file exceeds max_snapshot_bytes"
        );
        temp.rewind()?;
        let hash = files::digest(&mut temp)?;
        let filename = files::filename(kind, self.session, self.version, hash);
        let reference = FileReference::new(self.version, filename, hash);
        Ok(Output {
            staged: temp,
            reference,
            records,
            bytes,
        })
    }
}
