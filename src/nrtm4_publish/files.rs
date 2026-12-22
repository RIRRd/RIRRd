//! One private, single-writer publication root. Only public/ may be served.

use std::{
    collections::{BTreeMap, HashMap, HashSet},
    fs::{self, File, OpenOptions},
    io::{ErrorKind, Read, Write},
    path::{Path, PathBuf},
};

use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tempfile::{Builder, NamedTempFile};

use crate::{
    nrtm4::{FileReference, Notification, is_uuid_v4},
    storage::publication::Discontinuity,
};

pub(super) const UNF: &str = "update-notification-file.jose";
const TEMP_PREFIX: &str = ".publishing-";
const STATE: &str = "publisher.json";
const KEYS_PREFIX: &str = "published-keys.";
/// Seconds from staging the state to renaming it, on a very busy disk.
const REPLACE_SECONDS: i64 = 300;
const MAX_STATE: usize = 32 * 1024 * 1024;

/// Marks the state as the file this publisher wrote. A copy, such as one
/// restored from a backup, has another inode or a later change time, and
/// readers may have seen publications the copy knows nothing about.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Identity {
    inode: u64,
    changed: i64,
}

impl Identity {
    #[cfg(unix)]
    fn of(meta: &fs::Metadata) -> Option<Self> {
        use std::os::unix::fs::MetadataExt;
        Some(Self {
            inode: meta.ino(),
            changed: meta.ctime(),
        })
    }

    #[cfg(not(unix))]
    fn of(_: &fs::Metadata) -> Option<Self> {
        None
    }

    /// Whether `now` can be the staged file after its rename.
    fn became(self, now: Self) -> bool {
        self.inode == now.inode
            && now
                .changed
                .checked_sub(self.changed)
                .is_some_and(|late| late.abs() <= REPLACE_SECONDS)
    }
}

/// Files known to have the published hash, by what changes when they do.
pub(super) type Verified = HashMap<String, Stamp>;

#[derive(Clone, Copy, Eq, PartialEq)]
pub(super) struct Stamp([i64; 6]);

impl Stamp {
    #[cfg(unix)]
    fn of(meta: &fs::Metadata) -> Option<Self> {
        use std::os::unix::fs::MetadataExt;
        Some(Self([
            meta.ino() as i64,
            meta.size() as i64,
            meta.mtime(),
            meta.mtime_nsec(),
            meta.ctime(),
            meta.ctime_nsec(),
        ]))
    }

    #[cfg(not(unix))]
    fn of(_: &fs::Metadata) -> Option<Self> {
        None
    }
}

pub(super) struct Repo {
    pub(super) root: PathBuf,
    pub(super) public: PathBuf,
    _lock: File,
}

pub(super) fn directory(path: &Path) -> Result<()> {
    let meta = path.symlink_metadata()?;
    ensure!(
        meta.is_dir(),
        "publisher directory must be a real directory"
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        ensure!(
            meta.mode() & 0o022 == 0,
            "publisher directory must not be writable by group or others"
        );
    }
    Ok(())
}

pub(super) fn regular(path: &Path) -> Result<Option<fs::Metadata>> {
    match path.symlink_metadata() {
        Ok(meta) => {
            ensure!(meta.is_file(), "publisher path must be a regular file");
            #[cfg(unix)]
            {
                use std::os::unix::fs::MetadataExt;
                ensure!(meta.nlink() == 1, "publisher files must not be hard linked");
            }
            Ok(Some(meta))
        }
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e.into()),
    }
}

fn sync_directory(path: &Path) -> Result<()> {
    #[cfg(unix)]
    File::open(path)?.sync_all()?;
    #[cfg(not(unix))]
    let _ = path;
    Ok(())
}

fn sync_file(file: &File, public: bool) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        file.set_permissions(fs::Permissions::from_mode(if public {
            0o644
        } else {
            0o600
        }))?;
    }
    #[cfg(not(unix))]
    let _ = public;
    file.sync_all()?;
    Ok(())
}

pub(super) fn digest(mut file: impl Read) -> Result<[u8; 32]> {
    let mut hash = Sha256::new();
    let mut buf = [0; 64 * 1024];
    loop {
        let count = file.read(&mut buf)?;
        if count == 0 {
            return Ok(hash.finalize().into());
        }
        hash.update(&buf[..count]);
    }
}

pub(super) fn filename(kind: &str, session: &str, version: u64, hash: [u8; 32]) -> String {
    let hash = hash
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<String>();
    format!("nrtm-{kind}.{session}.{version}.{hash}.json.gz")
}

fn managed(name: &str) -> bool {
    let mut parts = name.split('.');
    matches!(parts.next(), Some("nrtm-snapshot" | "nrtm-delta"))
        && parts.next().is_some_and(is_uuid_v4)
        && parts
            .next()
            .is_some_and(|s| s.parse::<u64>().is_ok_and(|v| v > 0 && v.to_string() == s))
        && parts
            .next()
            .is_some_and(|s| s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit()))
        && parts.eq(["json", "gz"])
}

pub(super) fn references(n: &Notification) -> impl Iterator<Item = &FileReference> {
    std::iter::once(&n.snapshot).chain(&n.deltas)
}

impl Repo {
    pub(super) fn open(root: &Path) -> Result<Self> {
        directory(root).context("use a dedicated, existing publication root")?;
        let root = root.canonicalize()?;
        let lock_path = root.join("publisher.lock");
        regular(&lock_path)?;
        let lock = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(false)
            .open(lock_path)?;
        fs2::FileExt::try_lock_exclusive(&lock).context("another NRTMv4 publisher is running")?;
        let public = root.join("public");
        if !public.try_exists()? {
            fs::create_dir(&public)?;
            // For the web server, whatever the umask. The root stays private.
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                fs::set_permissions(&public, fs::Permissions::from_mode(0o755))?;
            }
        }
        directory(&public)?;
        // Crash leftovers can only live in the private staging namespace.
        for entry in fs::read_dir(&root)? {
            let entry = entry?;
            let name = entry.file_name();
            if name.to_str().is_some_and(|n| {
                n.strip_prefix(TEMP_PREFIX)
                    .is_some_and(|s| s.len() == 16 && s.bytes().all(|b| b.is_ascii_alphanumeric()))
            }) {
                regular(&entry.path())?;
                fs::remove_file(entry.path())?;
            }
        }
        sync_directory(&root)?;
        Ok(Self {
            root,
            public,
            _lock: lock,
        })
    }

    pub(super) fn stage(&self) -> Result<NamedTempFile> {
        Ok(Builder::new()
            .prefix(TEMP_PREFIX)
            .rand_bytes(16)
            .tempfile_in(&self.root)?)
    }

    pub(super) fn read_state(&self) -> Result<Option<Vec<u8>>> {
        read_state(&self.root)
    }

    /// False if the state on disk is a copy of the one recorded here.
    pub(super) fn wrote(&self, recorded: Option<Identity>) -> Result<bool> {
        let meta = regular(&self.root.join(STATE))?.context("publisher state disappeared")?;
        Ok(match (recorded, Identity::of(&meta)) {
            (Some(recorded), Some(now)) => recorded.became(now),
            _ => true,
        })
    }

    pub(super) fn read_unf(&self) -> Result<Option<Vec<u8>>> {
        let path = self.public.join(UNF);
        regular(&path)?
            .map(|_| crate::nrtm4_local::read_small(&path, crate::nrtm4::MAX_NOTIFICATION_BYTES))
            .transpose()
    }

    fn replace(&self, dir: &Path, name: &str, data: &[u8]) -> Result<()> {
        let mut temp = self.stage()?;
        temp.write_all(data)?;
        sync_file(temp.as_file(), name == UNF)?;
        temp.persist(dir.join(name)).map_err(|e| e.error)?;
        sync_directory(dir)
    }

    /// Commit a state which records the identity of its own file.
    pub(super) fn commit(&self, state: &mut super::State) -> Result<()> {
        for identified in [true, false] {
            let mut temp = self.stage()?;
            state.file = Identity::of(&temp.as_file().metadata()?).filter(|_| identified);
            let bytes = state.encode()?;
            ensure!(
                bytes.len() <= MAX_STATE,
                "NRTMv4 publication state too large"
            );
            temp.write_all(&bytes)?;
            sync_file(temp.as_file(), false)?;
            temp.persist(self.root.join(STATE)).map_err(|e| e.error)?;
            sync_directory(&self.root)?;
            // Some file systems do not keep inode numbers.
            if self.wrote(state.file)? {
                break;
            }
        }
        Ok(())
    }

    /// Keep the list of published keys beside the state which will name it.
    pub(super) fn store_keys(
        &self,
        temp: NamedTempFile,
        name: &str,
        placed: &mut Vec<PathBuf>,
    ) -> Result<()> {
        let path = self.root.join(name);
        sync_file(temp.as_file(), false)?;
        temp.persist(&path).map_err(|e| e.error)?;
        placed.push(path);
        sync_directory(&self.root)
    }

    /// Remove what a failed publication placed. No later one would name these
    /// files if it needs a new session or finds other changes, and only a
    /// successful one notes when unknown files may be removed.
    pub(super) fn discard(&self, placed: &[PathBuf], compact: &str) {
        // The checkpoint can be in place although its directory did not sync.
        let committed = match self.read_state() {
            Ok(Some(bytes)) => match super::State::decode(&bytes) {
                Ok(state) => state.compact == compact,
                Err(_) => false,
            },
            Ok(None) => false,
            Err(_) => true,
        };
        if !committed {
            for path in placed {
                if let Err(error) = fs::remove_file(path) {
                    tracing::warn!(path = %path.display(), %error, "unused NRTMv4 file not removed");
                }
            }
        }
    }

    pub(super) fn prune_keys(&self, current: Option<&str>) -> Result<()> {
        for entry in fs::read_dir(&self.root)? {
            let entry = entry?;
            if let Some(name) = entry.file_name().to_str()
                && name.starts_with(KEYS_PREFIX)
                && Some(name) != current
            {
                fs::remove_file(entry.path())?;
            }
        }
        Ok(())
    }

    pub(super) fn expose(&self, jws: &str) -> Result<()> {
        self.replace(&self.public, UNF, jws.as_bytes())
    }

    /// Place an immutable data file. A path this call created goes to `placed`.
    pub(super) fn store(
        &self,
        temp: NamedTempFile,
        reference: &FileReference,
        placed: &mut Vec<PathBuf>,
    ) -> Result<()> {
        let path = self.public.join(&reference.url);
        if regular(&path)?.is_some() {
            // An interrupted attempt may have completed this same immutable file.
            check_hash(&path, reference)?;
        } else {
            sync_file(temp.as_file(), true)?;
            temp.persist_noclobber(&path).map_err(|e| e.error)?;
            placed.push(path);
        }
        sync_directory(&self.public)
    }

    /// Check every referenced file. Files in `verified` which have not been
    /// touched since are not read again.
    pub(super) fn verify(&self, current: &Notification, verified: &mut Verified) -> Result<()> {
        let mut known = Verified::new();
        for reference in references(current) {
            ensure!(managed(&reference.url), "unexpected publisher filename");
            let path = self.public.join(&reference.url);
            let meta = regular(&path)?.ok_or(Discontinuity("missing published NRTMv4 file"))?;
            let stamp = Stamp::of(&meta);
            if stamp.is_none() || verified.get(&reference.url) != stamp.as_ref() {
                check_hash(&path, reference)?;
            }
            if let Some(stamp) = stamp {
                known.insert(reference.url.clone(), stamp);
            }
        }
        *verified = known;
        Ok(())
    }

    // Measure grace from removal from the UNF, never from file creation.
    // Unknown crash orphans get the same grace on their first observation.
    pub(super) fn inventory(
        &self,
        current: &Notification,
        retired: &mut BTreeMap<String, u64>,
        now: u64,
    ) -> Result<Vec<PathBuf>> {
        let active: HashSet<_> = references(current).map(|r| r.url.as_str()).collect();
        let mut expires = Vec::new();
        let mut retained = BTreeMap::new();
        for entry in fs::read_dir(&self.public)? {
            let entry = entry?;
            let name = entry
                .file_name()
                .into_string()
                .map_err(|_| anyhow::anyhow!("unknown public file"))?;
            regular(&entry.path())?;
            if name == UNF || active.contains(name.as_str()) {
                continue;
            }
            ensure!(
                managed(&name),
                "unexpected file in dedicated public directory"
            );
            let since = retired.get(&name).copied().unwrap_or(now);
            if now.saturating_sub(since) > super::DAY {
                expires.push(entry.path());
            } else {
                retained.insert(name, since);
            }
        }
        *retired = retained;
        Ok(expires)
    }

    pub(super) fn prune(&self, paths: Vec<PathBuf>) -> Result<()> {
        if !paths.is_empty() {
            for path in paths {
                fs::remove_file(path)?;
            }
            sync_directory(&self.public)?;
        }
        Ok(())
    }
}

pub(super) fn read_state(root: &Path) -> Result<Option<Vec<u8>>> {
    let path = root.join(STATE);
    regular(&path)?
        .map(|_| crate::nrtm4_local::read_small(&path, MAX_STATE))
        .transpose()
}

pub(super) fn keys_name(session: &str, version: u64) -> String {
    format!("{KEYS_PREFIX}{session}.{version}.gz")
}

fn check_hash(path: &Path, reference: &FileReference) -> Result<()> {
    ensure!(
        digest(File::open(path)?)? == reference.sha256(),
        Discontinuity("published NRTMv4 file hash mismatch")
    );
    Ok(())
}
