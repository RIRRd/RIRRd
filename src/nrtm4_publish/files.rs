//! One private, single-writer publication root. Only public/ may be served.

use std::{
    collections::{BTreeMap, HashSet},
    fs::{self, File, OpenOptions},
    io::{ErrorKind, Read, Write},
    path::{Path, PathBuf},
};

use anyhow::{Context, Result, ensure};
use sha2::{Digest, Sha256};
use tempfile::{Builder, NamedTempFile};

use crate::nrtm4::{FileReference, Notification, is_uuid_v4};

pub(super) const UNF: &str = "update-notification-file.jose";
const TEMP_PREFIX: &str = ".publishing-";
const STATE: &str = "publisher.json";
const MAX_STATE: usize = 32 * 1024 * 1024;

pub(super) struct Repo {
    root: PathBuf,
    pub(super) public: PathBuf,
    _lock: File,
}

fn directory(path: &Path) -> Result<()> {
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
        let path = self.root.join(STATE);
        regular(&path)?
            .map(|_| crate::nrtm4_local::read_small(&path, MAX_STATE))
            .transpose()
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

    pub(super) fn commit(&self, bytes: &[u8]) -> Result<()> {
        ensure!(
            bytes.len() <= MAX_STATE,
            "NRTMv4 publication state too large"
        );
        self.replace(&self.root, STATE, bytes)
    }

    pub(super) fn expose(&self, jws: &str) -> Result<()> {
        self.replace(&self.public, UNF, jws.as_bytes())
    }

    pub(super) fn store(&self, temp: NamedTempFile, reference: &FileReference) -> Result<()> {
        let path = self.public.join(&reference.url);
        if regular(&path)?.is_some() {
            // An interrupted attempt may have completed this same immutable file.
            check_hash(&path, reference)?;
        } else {
            sync_file(temp.as_file(), true)?;
            temp.persist_noclobber(path).map_err(|e| e.error)?;
        }
        sync_directory(&self.public)
    }

    pub(super) fn verify(&self, current: &Notification) -> Result<()> {
        for reference in references(current) {
            ensure!(managed(&reference.url), "unexpected publisher filename");
            let path = self.public.join(&reference.url);
            regular(&path)?.context("missing published NRTMv4 file")?;
            check_hash(&path, reference)?;
        }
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

fn check_hash(path: &Path, reference: &FileReference) -> Result<()> {
    ensure!(
        digest(File::open(path)?)? == reference.sha256(),
        "published NRTMv4 file hash mismatch"
    );
    Ok(())
}
