//! Apply a signed notification using locally supplied or fetched reference files.

use std::{
    fs::File,
    io::Read,
    path::{Path, PathBuf},
    time::SystemTime,
};

use anyhow::{Context, Result, ensure};
use serde_json::{Value, json};
use tokio::sync::watch;

use crate::{
    nrtm4::{FileReference, MAX_NOTIFICATION_BYTES, MAX_PUBLIC_KEY_BYTES},
    nrtm4_local::{FileBudget, Spool, StagedRecords, read_small},
    nrtm4_records::FileKind,
    nrtm4_state::{Apply, CommittedState, Trust, plan},
    storage::Store,
};

const MAX_LOCAL_FILES: usize = 512;
/// A day of one-minute deltas is 1440 files. Staging shares one spool, so the
/// count is bounded for sanity only; the byte budget bounds the work.
pub(crate) const DEFAULT_REMOTE_FILES: usize = 4096;

pub fn apply(
    store: &Store,
    source: &str,
    notification_path: &Path,
    public_key: Option<&Path>,
    paths: &[PathBuf],
    max_bytes: u64,
) -> Result<Value> {
    ensure!(
        paths.len() <= MAX_LOCAL_FILES,
        "too many NRTMv4 files for one application"
    );
    let key = public_key
        .map(|path| read_small(path, MAX_PUBLIC_KEY_BYTES))
        .transpose()?;
    let compact = read_small(notification_path, MAX_NOTIFICATION_BYTES)?;
    let mut local_paths = paths.iter();
    prepare_with_files(
        store,
        source,
        &compact,
        key.as_deref(),
        max_bytes,
        Mode::Local(paths.len()),
        |_, _| {
            let path = local_paths.next().context("missing local NRTMv4 file")?;
            File::open(path).context("opening referenced NRTMv4 file")
        },
    )?
    .apply(store, source)
}

/// Fetches authenticated references in snapshot-then-delta order, passing the
/// remaining wire budget. The reader must provide the raw response body.
pub fn apply_remote(
    store: &Store,
    source: &str,
    compact: &[u8],
    public_key: Option<&[u8]>,
    max_bytes: u64,
    fetch: impl FnMut(&FileReference, u64) -> Result<Box<dyn Read>>,
) -> Result<Value> {
    prepare_with_files(
        store,
        source,
        compact,
        public_key,
        max_bytes,
        Mode::Remote,
        fetch,
    )?
    .apply(store, source)
}

pub(crate) enum Mode {
    Local(usize),
    Remote,
    Scheduled {
        shutdown: watch::Receiver<bool>,
        max_files: usize,
    },
}

/// Verified files remain private to the staging thread. No database writer
/// is held while downloading, hashing or validating their headers.
pub(crate) struct Prepared {
    pub expected: Option<CommittedState>,
    pub next: CommittedState,
    pub replace: bool,
    pub staged: StagedRecords,
}

impl Prepared {
    fn apply(self, store: &Store, source: &str) -> Result<Value> {
        let records = store.apply_nrtm4(
            source,
            self.expected.as_ref(),
            &self.next,
            self.replace,
            self.staged,
        )?;
        Ok(json!({
            "source": source, "session_id": self.next.session_id,
            "version": self.next.version, "records": records,
            "replaced_snapshot": self.replace,
        }))
    }
}

pub(crate) fn prepare_with_files<R: Read>(
    store: &Store,
    source: &str,
    compact: &[u8],
    key: Option<&[u8]>,
    max_bytes: u64,
    mode: Mode,
    mut open: impl FnMut(&FileReference, u64) -> Result<R>,
) -> Result<Prepared> {
    ensure!(
        compact.len() <= MAX_NOTIFICATION_BYTES,
        "NRTMv4 notification exceeds the byte limit"
    );
    ensure!(
        key.is_none_or(|key| key.len() <= MAX_PUBLIC_KEY_BYTES),
        "NRTMv4 public key exceeds the byte limit"
    );
    let committed = store.nrtm4_state(source)?;
    let trust = if let Some(committed) = &committed {
        // Scheduled configuration may retain a bootstrap key across
        // rotations. It must never override or supplement committed trust.
        ensure!(
            key.is_none() || matches!(mode, Mode::Scheduled { .. }),
            "NRTMv4 source already has a trusted key"
        );
        Trust::Established(committed)
    } else {
        let key = key.context("first NRTMv4 apply requires --public-key")?;
        let key_pem = std::str::from_utf8(key).context("public key must be a PEM file")?;
        Trust::Initial { source, key_pem }
    };
    let transition = plan(trust, compact, SystemTime::now())?;
    let notification = &transition.notification;
    let file_limit = match &mode {
        Mode::Local(_) => MAX_LOCAL_FILES,
        Mode::Remote => DEFAULT_REMOTE_FILES,
        Mode::Scheduled { max_files, .. } => *max_files,
    };
    let trailing = |first| {
        let deltas = &notification.deltas;
        deltas.len() - deltas.partition_point(|file| file.version < first)
    };
    let mut action = transition.action;
    // A delta chain too long for one application restarts from the signed
    // snapshot when that needs fewer files, instead of failing every poll.
    if let Apply::Deltas { first } = action
        && trailing(first) > file_limit
        && notification.snapshot.version >= first
    {
        action = Apply::Snapshot {
            first_delta: (notification.snapshot.version < notification.version)
                .then(|| notification.snapshot.version + 1),
        };
    }
    let mut selected = Vec::new();
    let mut replace = false;
    let first_delta = match action {
        Apply::UpToDate => None,
        Apply::Deltas { first } => Some(first),
        Apply::Snapshot { first_delta } => {
            replace = true;
            selected.push((FileKind::Snapshot, &notification.snapshot));
            first_delta
        }
    };
    if let Some(first) = first_delta {
        selected.extend(
            notification
                .deltas
                .iter()
                .filter(|file| file.version >= first)
                .map(|file| (FileKind::Delta, file)),
        );
    }
    ensure!(
        selected.len() <= file_limit,
        "too many NRTMv4 files for one application"
    );
    if let Mode::Local(count) = mode {
        ensure!(
            selected.len() == count,
            "signed plan needs {} local files in snapshot-then-delta order, received {count}",
            selected.len()
        );
    }
    let mut remaining = max_bytes;
    let shutdown = match mode {
        Mode::Scheduled { shutdown, .. } => Some(shutdown),
        Mode::Local(_) | Mode::Remote => None,
    };
    let decoded = FileBudget::new(max_bytes, shutdown.clone());
    let mut spool = Spool::new(source, &notification.session_id)?;
    for (kind, reference) in selected {
        ensure!(
            !shutdown.as_ref().is_some_and(crate::mirror_worker::stopped),
            "NRTMv4 staging cancelled"
        );
        let input = open(reference, remaining)?;
        remaining -= spool.append(input, reference, kind, remaining, &decoded)?;
    }
    Ok(Prepared {
        expected: committed,
        next: transition.next_state,
        replace,
        staged: spool.records(decoded),
    })
}

#[cfg(test)]
mod tests {
    use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
    use p256::{
        ecdsa::{Signature, SigningKey, signature::Signer},
        pkcs8::{EncodePublicKey, LineEnding},
    };
    use sha2::{Digest, Sha256};

    use super::*;

    #[test]
    fn remote_does_not_fetch_for_an_unverified_notification() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let store = Store::open(&directory.path().join("test.redb"))?;
        let key = SigningKey::from_slice(&[7; 32])?
            .verifying_key()
            .to_public_key_pem(LineEnding::LF)?;

        let result = apply_remote(
            &store,
            "TEST",
            b"unverified notification",
            Some(key.as_bytes()),
            4096,
            |_, _| panic!("attempted a fetch before notification verification"),
        );

        assert!(result.is_err());
        assert!(store.nrtm4_state("TEST")?.is_none());
        Ok(())
    }

    #[test]
    fn remote_retries_snapshot_and_delta_after_second_hash_failure() -> Result<()> {
        const SOURCE: &str = "TEST";
        const SESSION: &str = "52bfd73d-3309-43ee-93c7-3d28698284f0";
        const BUDGET: u64 = 4096;

        let directory = tempfile::tempdir()?;
        let store = Store::open(&directory.path().join("test.redb"))?;
        let file = |kind, version, record: Value| {
            let header = json!({
                "nrtm_version": 4, "type": kind, "source": SOURCE,
                "session_id": SESSION, "version": version,
            });
            format!("\x1e{header}\n\x1e{record}\n")
        };
        let snapshot = file(
            "snapshot",
            1,
            json!({"object": "aut-num: AS64496\nsource: TEST\n"}),
        );
        let delta = file(
            "delta",
            2,
            json!({"action": "add_modify", "object": "aut-num: AS64497\nsource: TEST\n"}),
        );
        let reference = |url, version, file: &str| {
            let hash: String = Sha256::digest(file.as_bytes())
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect();
            json!({"version": version, "url": url, "hash": hash})
        };
        let now = time::OffsetDateTime::now_utc();
        let timestamp = format!(
            "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z",
            now.year(),
            u8::from(now.month()),
            now.day(),
            now.hour(),
            now.minute(),
            now.second(),
        );
        let notification = json!({
            "nrtm_version": 4, "type": "notification", "source": SOURCE,
            "session_id": SESSION, "version": 2, "timestamp": timestamp,
            "snapshot": reference("snapshot.json", 1, &snapshot),
            "deltas": [reference("delta.json", 2, &delta)],
        });
        let signing_key = SigningKey::from_slice(&[7; 32])?;
        let key = signing_key
            .verifying_key()
            .to_public_key_pem(LineEnding::LF)?;
        let body = format!(
            "{}.{}",
            URL_SAFE_NO_PAD.encode(br#"{"alg":"ES256"}"#),
            URL_SAFE_NO_PAD.encode(serde_json::to_vec(&notification)?),
        );
        let signature: Signature = signing_key.sign(body.as_bytes());
        let compact = format!("{body}.{}", URL_SAFE_NO_PAD.encode(signature.to_bytes()));

        let run = |delta_bytes: &[u8]| {
            let mut expected = [
                ("snapshot.json", BUDGET, snapshot.as_bytes()),
                ("delta.json", BUDGET - snapshot.len() as u64, delta_bytes),
            ]
            .into_iter();
            let result = apply_remote(
                &store,
                SOURCE,
                compact.as_bytes(),
                Some(key.as_bytes()),
                BUDGET,
                |reference, remaining| {
                    let (url, budget, raw) = expected.next().expect("unexpected reference");
                    assert_eq!(reference.url, url);
                    assert_eq!(remaining, budget);
                    Ok(Box::new(std::io::Cursor::new(raw.to_vec())))
                },
            );
            assert!(expected.next().is_none());
            result
        };

        let sources = [SOURCE.to_owned()];
        let limit = run(&[0; BUDGET as usize]).unwrap_err();
        assert!(limit.to_string().contains("exceeds the byte limit"));
        assert!(store.nrtm4_state(SOURCE)?.is_none());
        let error = run(b"corrupted delta").unwrap_err();
        assert!(error.to_string().contains("hash does not match"));
        assert!(store.nrtm4_state(SOURCE)?.is_none());
        assert!(store.exact("AS64496", &sources, 2)?.is_empty());
        assert!(store.exact("AS64497", &sources, 2)?.is_empty());

        let result = run(delta.as_bytes())?;
        assert_eq!(result["records"], 2);
        assert_eq!(store.nrtm4_state(SOURCE)?.unwrap().version, 2);
        assert_eq!(store.exact("AS64496", &sources, 2)?.len(), 1);
        assert_eq!(store.exact("AS64497", &sources, 2)?.len(), 1);
        Ok(())
    }
}
