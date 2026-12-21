//! Offline verification of signed metadata and an explicitly supplied mirror file.

use std::{
    cell::Cell,
    fs::File,
    io::{self, BufRead, BufReader, Read, Seek, SeekFrom, Write},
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
    input: impl Read,
    reference: &FileReference,
    kind: FileKind,
    source: &str,
    session: &str,
    max_bytes: u64,
    decoded_budget: FileBudget,
) -> Result<(VerifiedRecords, u64)> {
    let mut spool = Spool::new(source, session)?;
    let bytes = spool.append(input, reference, kind, max_bytes, &decoded_budget)?;
    Ok((spool.open(&spool.files[0], decoded_budget)?, bytes))
}

/// Every verified file of one signed plan, appended to a single private
/// file. A long delta chain then costs one descriptor and one decoder at a
/// time instead of one of each per file.
pub(crate) struct Spool {
    file: Rc<File>,
    end: u64,
    files: Vec<Segment>,
    source: String,
    session: String,
}

#[derive(Clone, Copy)]
struct Segment {
    start: u64,
    end: u64,
    kind: FileKind,
    version: u64,
    gzip: bool,
}

impl Spool {
    pub(crate) fn new(source: &str, session: &str) -> Result<Self> {
        Ok(Self {
            file: Rc::new(tempfile::tempfile().context("creating private verification file")?),
            end: 0,
            files: Vec::new(),
            source: source.to_owned(),
            session: session.to_owned(),
        })
    }

    /// Stage one file only if it matches its signed hash, filename and header.
    /// Returns its wire bytes. Records are decoded later, in plan order.
    pub(crate) fn append(
        &mut self,
        mut input: impl Read,
        reference: &FileReference,
        kind: FileKind,
        max_bytes: u64,
        decoded_budget: &FileBudget,
    ) -> Result<u64> {
        let mut staged = &*self.file;
        staged.seek(SeekFrom::Start(self.end))?;
        let mut hasher = Sha256::new();
        let mut remaining = max_bytes;
        let mut buffer = [0; 64 * 1024];
        let mut magic = [0; 2];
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
            for (seen, byte) in (max_bytes - remaining..2).zip(&buffer[..count]) {
                magic[seen as usize] = *byte;
            }
            remaining -= count as u64;
            hasher.update(&buffer[..count]);
            staged.write_all(&buffer[..count])?;
        }
        let digest: [u8; 32] = hasher.finalize().into();
        ensure!(
            digest == reference.sha256(),
            "NRTMv4 file hash does not match the signed notification"
        );
        let bytes = max_bytes - remaining;
        let gzip = bytes >= 2 && magic == [0x1f, 0x8b];
        ensure!(
            gzip == reference.url.ends_with(".gz"),
            "NRTMv4 compression does not match the signed filename"
        );
        let segment = Segment {
            start: self.end,
            end: self.end + bytes,
            kind,
            version: reference.version,
            gzip,
        };
        // Reject a wrong header before any later file is fetched. The probe
        // has its own allowance; decoded bytes are charged when applied.
        self.open(
            &segment,
            FileBudget::new(
                decoded_budget.remaining.get(),
                decoded_budget.shutdown.clone(),
            ),
        )?;
        self.end = segment.end;
        self.files.push(segment);
        Ok(bytes)
    }

    fn open(&self, segment: &Segment, decoded_budget: FileBudget) -> Result<VerifiedRecords> {
        let input = BufReader::new(SegmentReader {
            file: self.file.clone(),
            position: segment.start,
            end: segment.end,
        });
        let input: Box<dyn Read> = if segment.gzip {
            Box::new(MultiGzDecoder::new(input))
        } else {
            Box::new(input)
        };
        let max_decoded = decoded_budget.remaining.get();
        let reader: Box<dyn BufRead> = Box::new(BufReader::new(BudgetReader {
            input,
            budget: decoded_budget,
        }));
        Reader::new(
            reader,
            segment.kind,
            &self.source,
            &self.session,
            segment.version,
            max_decoded,
        )
    }

    /// Decode the staged files in order under one shared decoded-byte ceiling.
    pub(crate) fn records(self, decoded_budget: FileBudget) -> StagedRecords {
        StagedRecords {
            spool: self,
            next: 0,
            current: None,
            budget: decoded_budget,
        }
    }
}

/// Positioned reads, so sequential readers can share the one descriptor.
struct SegmentReader {
    file: Rc<File>,
    position: u64,
    end: u64,
}

impl Read for SegmentReader {
    fn read(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
        let capacity = bytes
            .len()
            .min(usize::try_from(self.end - self.position).unwrap_or(usize::MAX));
        if capacity == 0 {
            return Ok(0);
        }
        let mut file = &*self.file;
        file.seek(SeekFrom::Start(self.position))?;
        let count = file.read(&mut bytes[..capacity])?;
        self.position += count as u64;
        Ok(count)
    }
}

pub(crate) struct StagedRecords {
    spool: Spool,
    next: usize,
    current: Option<VerifiedRecords>,
    budget: FileBudget,
}

impl Iterator for StagedRecords {
    type Item = Result<Record>;

    fn next(&mut self) -> Option<Self::Item> {
        loop {
            if let Some(record) = self.current.as_mut().and_then(Iterator::next) {
                return Some(record);
            }
            let segment = self.spool.files.get(self.next)?;
            self.next += 1;
            match self.spool.open(segment, self.budget.clone()) {
                Ok(reader) => self.current = Some(reader),
                Err(error) => {
                    self.current = None;
                    self.next = self.spool.files.len();
                    return Some(Err(error));
                }
            }
        }
    }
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
