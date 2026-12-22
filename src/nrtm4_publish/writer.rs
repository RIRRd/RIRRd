//! Bounded RFC 7464 records and compact ES256 signatures.

use std::{
    fs::File,
    io::{BufRead, BufReader, BufWriter, Read, Seek, Write},
    path::Path,
};

use anyhow::{Context, Result, ensure};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use flate2::{Compression, read::GzDecoder, write::GzEncoder};
use p256::{
    ecdsa::{Signature, SigningKey, signature::Signer},
    pkcs8::{DecodePrivateKey, EncodePublicKey, LineEnding},
};
use serde::{Deserialize, Serialize};
use serde_json::json;
use zeroize::Zeroizing;

use super::files::{self, Repo};
use crate::{
    nrtm4::FileReference,
    rpsl_export::{Metered, Space},
    storage::publication::{Discontinuity, Publication, Touched},
};

/// Read a private key. No error text contains any of the file.
pub(super) fn signing_key(path: &Path, root: &Path) -> Result<SigningKey> {
    let named = files::regular(path)?.context("missing NRTMv4 private key")?;
    let mut file = File::open(path)?;
    let meta = file.metadata()?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        ensure!(
            (named.dev(), named.ino()) == (meta.dev(), meta.ino()),
            "NRTMv4 private key was replaced while reading it"
        );
    }
    #[cfg(not(unix))]
    let _ = named;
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
    (&mut file).take(4097).read_to_string(&mut pem)?;
    ensure!(pem.len() <= 4096, "oversized NRTMv4 private key");
    SigningKey::from_pkcs8_pem(&pem)
        .map_err(|_| anyhow::anyhow!("expected an unencrypted P-256 PKCS#8 private key in PEM"))
}

/// A key someone else owns could be replaced or read by them. The directory
/// belongs to the account which publishes, whoever checks the configuration.
#[cfg(unix)]
pub(super) fn check_owner(path: &Path, root: &Path) -> Result<()> {
    use std::os::unix::fs::MetadataExt;
    let owner = path.symlink_metadata()?.uid();
    ensure!(
        owner == 0 || owner == root.metadata()?.uid(),
        "NRTMv4 private key must belong to root or to the owner of the publication directory"
    );
    Ok(())
}

#[cfg(not(unix))]
pub(super) fn check_owner(_: &Path, _: &Path) -> Result<()> {
    Ok(())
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
    pub(super) limit: u64,
    pub(super) space: Option<&'a Space<'a>>,
}

/// What one data file contains.
pub(super) enum Content<'a> {
    Snapshot,
    Journal(u64),
    /// The difference to what readers of a filtered source hold.
    Visible {
        start: u64,
        touched: &'a mut Touched,
        published: &'a mut KeyReader,
        keys: &'a mut KeyWriter,
    },
}

impl Writer<'_> {
    /// Write one file. A visible difference can turn out to be empty.
    pub(super) fn write(
        &self,
        session: &str,
        version: u64,
        content: Content<'_>,
    ) -> Result<Option<Output>> {
        let snapshot = matches!(content, Content::Snapshot);
        let required = matches!(content, Content::Journal(_));
        let kind = if snapshot { "snapshot" } else { "delta" };
        let mut temp = self.repo.stage()?;
        let mut records = 0;
        let decoded = {
            let file = BufWriter::with_capacity(256 * 1024, temp.as_file_mut());
            let output: Box<dyn Write + '_> = match self.space {
                Some(space) => Box::new(Metered::new(file, space)),
                None => Box::new(file),
            };
            let mut seq = Sequence {
                output: GzEncoder::new(output, Compression::fast()),
                remaining: self.limit,
                payload_limit: crate::nrtm4_records::payload_limit(self.source),
                buffer: Vec::new(),
            };
            seq.record(&json!({
                "nrtm_version": 4, "type": kind, "source": self.source,
                "session_id": session, "version": version,
            }))?;
            let mut change = |class: &str, key: &str, text: Option<&str>| {
                records += 1;
                match text {
                    Some(object) => seq.record(&Object {
                        action: Some("add_modify"),
                        object,
                    }),
                    None => seq.record(
                        &json!({"action":"delete","object_class": class, "primary_key":key}),
                    ),
                }
            };
            match content {
                Content::Snapshot => self.view.snapshot(|object| {
                    records += 1;
                    seq.record(&Object {
                        action: None,
                        object,
                    })
                })?,
                Content::Journal(start) => self.view.changes(start, change)?,
                Content::Visible {
                    start,
                    touched,
                    published,
                    keys,
                } => {
                    self.view.compare(
                        || published.next(),
                        touched,
                        |class, key| keys.push(class, key),
                        &mut change,
                    )?;
                    self.view.visible_changes(start, touched, change)?;
                }
            }
            let decoded = self.limit - seq.remaining;
            seq.output.finish()?.flush()?;
            decoded
        };
        if records == 0 && !snapshot {
            ensure!(!required, "empty NRTMv4 delta");
            return Ok(None);
        }
        let bytes = temp.as_file().metadata()?.len().max(decoded);
        ensure!(
            bytes <= self.limit,
            "encoded NRTMv4 file exceeds max_snapshot_bytes"
        );
        temp.rewind()?;
        let hash = files::digest(&mut temp)?;
        let filename = files::filename(kind, session, version, hash);
        let reference = FileReference::new(version, filename, hash);
        Ok(Some(Output {
            staged: temp,
            reference,
            records,
            bytes,
        }))
    }

    /// List the keys of a snapshot from the same view.
    pub(super) fn keys(&self) -> Result<KeyWriter> {
        let mut keys = KeyWriter::new(self.repo)?;
        self.view.compare(
            || Ok(None),
            &mut Touched::default(),
            |class, key| keys.push(class, key),
            |_, _, _| Ok(()),
        )?;
        Ok(keys)
    }
}

/// The published keys of the classes policy can hide, one per line in key
/// order. Readers of a filtered source hold exactly these.
#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct KeyList {
    pub(super) file: String,
    sha256: [u8; 32],
}

pub(super) struct KeyWriter {
    output: GzEncoder<BufWriter<tempfile::NamedTempFile>>,
}

impl KeyWriter {
    pub(super) fn new(repo: &Repo) -> Result<Self> {
        Ok(Self {
            output: GzEncoder::new(BufWriter::new(repo.stage()?), Compression::fast()),
        })
    }

    fn push(&mut self, class: &str, key: &str) -> Result<()> {
        ensure!(
            !key.contains(['\t', '\n']),
            "object key does not fit the list of published keys"
        );
        writeln!(self.output, "{class}\t{key}")?;
        Ok(())
    }

    pub(super) fn finish(self, name: String) -> Result<(tempfile::NamedTempFile, KeyList)> {
        let mut staged = self
            .output
            .finish()?
            .into_inner()
            .map_err(|error| error.into_error())?;
        staged.rewind()?;
        let sha256 = files::digest(&mut staged)?;
        Ok((staged, KeyList { file: name, sha256 }))
    }
}

pub(super) struct KeyReader {
    input: BufReader<GzDecoder<File>>,
    line: String,
}

impl KeyReader {
    pub(super) fn open(root: &Path, list: &KeyList) -> Result<Self> {
        let damaged = Discontinuity("the list of published keys is missing or damaged");
        let path = root.join(&list.file);
        if files::regular(&path)?.is_none() {
            return Err(damaged.into());
        }
        let mut file = File::open(path)?;
        ensure!(files::digest(&mut file)? == list.sha256, damaged);
        file.rewind()?;
        Ok(Self {
            input: BufReader::new(GzDecoder::new(file)),
            line: String::new(),
        })
    }

    fn next(&mut self) -> Result<Option<(String, String)>> {
        self.line.clear();
        if self.input.read_line(&mut self.line)? == 0 {
            return Ok(None);
        }
        let (class, key) = self
            .line
            .strip_suffix('\n')
            .and_then(|line| line.split_once('\t'))
            .context("malformed list of published keys")?;
        Ok(Some((class.to_owned(), key.to_owned())))
    }
}
