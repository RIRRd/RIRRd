//! The local MTA exclusively owns tmp and delivers complete files to new.
//! RIRRd exclusively owns cur and holds a single-consumer lock across scans.
use super::{Envelope, Outcome, Payload, Settings, parse};
use crate::{offline_mail::MAX_BYTES, storage::Store};
use anyhow::{Context, Result, ensure};
use std::{
    fs::{self, File, OpenOptions},
    io::Read,
    path::{Path, PathBuf},
    sync::Arc,
};
use tokio::sync::watch;
use zeroize::Zeroizing;

fn directory(path: &Path) -> Result<()> {
    let meta = path.symlink_metadata()?;
    ensure!(meta.is_dir(), "expected a Maildir directory");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        ensure!(
            meta.permissions().mode() & 0o077 == 0,
            "Maildir directories must be private"
        );
    }
    Ok(())
}

pub(super) fn check(root: &Path, outbox: &Path) -> Result<()> {
    directory(root)?;
    for name in ["new", "cur", "tmp"] {
        directory(&root.join(name))?;
    }
    let root = root.canonicalize()?;
    let outbox = outbox.canonicalize()?;
    ensure!(
        !outbox.starts_with(&root) && !root.starts_with(&outbox),
        "Maildir and outbox must be disjoint"
    );
    Ok(())
}

fn open(path: &Path, lock: bool) -> Result<File> {
    let mut options = OpenOptions::new();
    options.read(true).write(lock).create(lock);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options
            .mode(0o600)
            .custom_flags(libc::O_NONBLOCK | libc::O_NOFOLLOW);
    }
    let file = options.open(path)?;
    let meta = file.metadata()?;
    ensure!(meta.is_file(), "mail entry must be regular");
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        ensure!(
            meta.mode() & 0o077 == 0 && meta.nlink() == 1,
            "insecure mail entry"
        );
    }
    Ok(file)
}

pub(super) fn lock(root: &Path) -> Result<File> {
    let file = open(&root.join(".rirrd-mail.lock"), true)?;
    fs2::FileExt::try_lock_exclusive(&file).context("Maildir already in use")?;
    Ok(file)
}

fn sync(path: &Path) -> Result<()> {
    #[cfg(unix)]
    File::open(path)?.sync_all()?;
    #[cfg(not(unix))]
    let _ = path;
    Ok(())
}

fn claim(settings: &Settings) -> Result<Vec<PathBuf>> {
    let root = settings.inbox.as_deref().context("missing Maildir")?;
    check(root, &settings.outbox)?;
    let cur = root.join("cur");
    let mut files = Vec::new();
    for name in ["cur", "new"] {
        let dir = root.join(name);
        let mut paths = Vec::new();
        for item in fs::read_dir(&dir)?.take(settings.limit * 4) {
            let item = item?;
            if item.file_type()?.is_file() {
                paths.push(item.path());
            }
        }
        paths.sort_unstable();
        for path in paths {
            if files.len() >= settings.limit {
                break;
            }
            if name == "new" {
                // Keep the MTA-generated basename so a crash between claims
                // does not shuffle a group of serial-bound signed messages.
                let dest = cur.join(path.file_name().context("invalid mail entry")?);
                match dest.symlink_metadata() {
                    Ok(_) => continue,
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                    Err(e) => return Err(e.into()),
                }
                fs::rename(&path, &dest)?;
                sync(&cur)?;
                sync(&dir)?;
                files.push(dest);
            } else {
                files.push(path);
            }
        }
    }
    Ok(files)
}

fn prepare(path: &Path, settings: &Settings) -> Result<Option<(Envelope, Payload)>> {
    let file = open(path, false)?;
    if file.metadata()?.len() > MAX_BYTES as u64 {
        return Ok(None);
    }
    let mut raw = Zeroizing::new(Vec::new());
    file.take(MAX_BYTES as u64 + 1).read_to_end(&mut raw)?;
    Ok(parse::message(&raw, settings).ok())
}

pub(super) async fn process(
    store: &Arc<Store>,
    settings: &Arc<Settings>,
    stopped: &watch::Receiver<bool>,
) -> Result<()> {
    let s = settings.clone();
    let paths = tokio::task::spawn_blocking(move || claim(&s)).await??;
    if paths.is_empty() {
        return Ok(());
    }
    let (mut accepted, mut rejected, mut replay, mut deferred) = (0, 0, 0, 0);
    for path in paths {
        if *stopped.borrow() {
            break;
        }
        let s = settings.clone();
        let p = path.clone();
        let ready = tokio::task::spawn_blocking(move || prepare(&p, &s)).await?;
        let outcome = match ready {
            Ok(Some((envelope, payload))) => {
                // Never occupy a blocking thread while waiting for the same
                // query gate a reader may hold while queuing its own work.
                let gate = store.query_gate().clone().write_owned().await;
                let db = store.clone();
                let s = settings.clone();
                tokio::task::spawn_blocking(move || db.apply_intake(&s, &envelope, payload, &gate))
                    .await??
            }
            Ok(None) => Outcome::Rejected,
            Err(_) => Outcome::Deferred,
        };
        match outcome {
            Outcome::Accepted => accepted += 1,
            Outcome::Rejected => rejected += 1,
            Outcome::Replay => replay += 1,
            Outcome::Deferred => {
                deferred += 1;
                continue;
            }
        }
        tokio::task::spawn_blocking(move || -> Result<()> {
            fs::remove_file(&path)?;
            sync(path.parent().context("missing processing directory")?)
        })
        .await??;
    }
    // Do not log raw paths, header values, passwords, object text, or parser errors.
    tracing::info!(accepted, rejected, replay, deferred, "Mail intake cycle");
    Ok(())
}
