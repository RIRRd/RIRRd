//! Offline verification of signed metadata and an explicitly supplied mirror file.

use std::{
    cell::Cell,
    fs::File,
    io::{self, BufRead, BufReader, Read, Seek, Write},
    path::Path,
    rc::Rc,
    time::SystemTime,
};

use anyhow::{Context, Result, ensure};
use flate2::bufread::MultiGzDecoder;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tokio::sync::watch;

use crate::{
    nrtm4::{self, FileReference, MAX_NOTIFICATION_BYTES, MAX_PUBLIC_KEY_BYTES},
    nrtm4_records::{FileKind, Reader, Record},
};

pub enum SelectedFile<'a> {
    Snapshot(&'a Path),
    Delta(&'a Path, u64),
}

pub fn verify(
    source: &str,
    notification: &Path,
    public_key: &Path,
    file: Option<SelectedFile<'_>>,
    max_bytes: u64,
) -> Result<Value> {
    let compact = read_small(notification, MAX_NOTIFICATION_BYTES)?;
    let key = read_small(public_key, MAX_PUBLIC_KEY_BYTES)?;
    let key = std::str::from_utf8(&key).context("public key must be a PEM file")?;
    let notification = nrtm4::verify(&compact, key, source, SystemTime::now())?;
    let file = match file {
        Some(SelectedFile::Snapshot(path)) => {
            Some((path, FileKind::Snapshot, &notification.snapshot))
        }
        Some(SelectedFile::Delta(path, version)) => {
            let reference = notification
                .deltas
                .iter()
                .find(|reference| reference.version == version)
                .context("delta version is absent from the signed notification")?;
            Some((path, FileKind::Delta, reference))
        }
        None => None,
    };
    let records = file
        .map(|(path, kind, reference)| {
            verify_file(
                path,
                reference,
                kind,
                &notification.source,
                &notification.session_id,
                max_bytes,
            )
        })
        .transpose()?;
    Ok(json!({ "notification": notification, "file": records }))
}

pub fn read_small(path: &Path, limit: usize) -> Result<Vec<u8>> {
    let mut bytes = Vec::new();
    File::open(path)
        .with_context(|| format!("opening {}", path.display()))?
        .take(limit as u64 + 1)
        .read_to_end(&mut bytes)?;
    ensure!(
        bytes.len() <= limit,
        "verification input exceeds {limit} bytes"
    );
    Ok(bytes)
}

fn verify_file(
    path: &Path,
    reference: &FileReference,
    kind: FileKind,
    source: &str,
    session: &str,
    max_bytes: u64,
) -> Result<Value> {
    let (records, _) = open_verified_file(
        File::open(path).context("opening referenced NRTMv4 file")?,
        reference,
        kind,
        source,
        session,
        max_bytes,
        FileBudget::new(max_bytes, None),
    )?;
    let mut objects = 0_u64;
    let mut deletions = 0_u64;
    let mut excluded = 0_u64;
    let mut identity_bytes = 0_u64;
    for record in records {
        match record? {
            Record::ExcludedRipeExtension(_) => excluded += 1,
            Record::Snapshot(object) | Record::AddModify(object) => {
                objects += 1;
                identity_bytes += (object.class.len() + object.key.len()) as u64;
            }
            Record::Delete { class, key } => {
                deletions += 1;
                identity_bytes += (class.len() + key.len()) as u64;
            }
        }
    }
    Ok(
        json!({ "version": reference.version, "objects": objects, "deletions": deletions, "identity_bytes": identity_bytes, "excluded_ripe_extensions":excluded }),
    )
}

/// All readers in one signed plan share the same decoded-byte ceiling.
#[derive(Clone)]
pub(crate) struct FileBudget {
    remaining: Rc<Cell<u64>>,
    shutdown: Option<watch::Receiver<bool>>,
}

impl FileBudget {
    pub(crate) fn new(limit: u64, shutdown: Option<watch::Receiver<bool>>) -> Self {
        Self {
            remaining: Rc::new(Cell::new(limit)),
            shutdown,
        }
    }

    fn check(&self) -> io::Result<()> {
        if self
            .shutdown
            .as_ref()
            .is_some_and(crate::mirror_worker::stopped)
        {
            return Err(io::Error::other("NRTMv4 verification cancelled"));
        }
        Ok(())
    }
}

pub type VerifiedRecords = Reader<Box<dyn BufRead>>;

pub fn open_verified_file(
    mut input: impl Read,
    reference: &FileReference,
    kind: FileKind,
    source: &str,
    session: &str,
    max_bytes: u64,
    decoded_budget: FileBudget,
) -> Result<(VerifiedRecords, u64)> {
    let mut staged = tempfile::tempfile().context("creating private verification file")?;
    let mut hasher = Sha256::new();
    let mut remaining = max_bytes;
    let mut buffer = [0; 64 * 1024];
    loop {
        decoded_budget.check()?;
        let capacity = remaining.max(1).min(buffer.len() as u64) as usize;
        let count = input.read(&mut buffer[..capacity])?;
        if count == 0 {
            break;
        }
        ensure!(
            count as u64 <= remaining,
            "referenced NRTMv4 file exceeds the byte limit"
        );
        remaining -= count as u64;
        hasher.update(&buffer[..count]);
        staged.write_all(&buffer[..count])?;
    }
    let digest: [u8; 32] = hasher.finalize().into();
    ensure!(
        digest == reference.sha256(),
        "NRTMv4 file hash does not match the signed notification"
    );
    staged.rewind()?;

    let mut input = BufReader::new(staged);
    let gzip = input.fill_buf()?.starts_with(&[0x1f, 0x8b]);
    ensure!(
        gzip == reference.url.ends_with(".gz"),
        "NRTMv4 compression does not match the signed filename"
    );
    let input: Box<dyn Read> = if gzip {
        Box::new(MultiGzDecoder::new(input))
    } else {
        Box::new(input)
    };
    let max_decoded = decoded_budget.remaining.get();
    let reader: Box<dyn BufRead> = Box::new(BufReader::new(BudgetReader {
        input,
        budget: decoded_budget,
    }));
    let records = Reader::new(
        reader,
        kind,
        source,
        session,
        reference.version,
        max_decoded,
    )?;
    Ok((records, max_bytes - remaining))
}

struct BudgetReader {
    input: Box<dyn Read>,
    budget: FileBudget,
}

impl Read for BudgetReader {
    fn read(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
        self.budget.check()?;
        let remaining = self.budget.remaining.get();
        let probe = usize::try_from(remaining.saturating_add(1)).unwrap_or(usize::MAX);
        let capacity = bytes.len().min(probe);
        let count = self.input.read(&mut bytes[..capacity])?;
        if count as u64 > remaining {
            return Err(io::Error::other(
                "NRTMv4 aggregate decoded byte limit exceeded",
            ));
        }
        self.budget.remaining.set(remaining - count as u64);
        Ok(count)
    }
}
