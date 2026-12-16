//! A private, durable outbox. Only the explicitly started local-relay worker
//! opens SMTP sockets. An uncertain DATA acknowledgement requires review.
use anyhow::{Context, Result, bail, ensure};
use fs2::FileExt;
use serde::{Deserialize, Serialize};
use std::{
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    net::SocketAddr,
    path::{Path, PathBuf},
    thread,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

mod smtp;

#[derive(clap::Args)]
pub(crate) struct Options {
    /// Existing private directory shared with the mail or account worker.
    #[arg(long)]
    outbox: PathBuf,
    /// Explicit loopback-only SMTP relay. No MX lookup or external connection.
    #[arg(long)]
    relay: SocketAddr,
    /// Envelope and header sender for the trusted local relay.
    #[arg(long)]
    from: String,
    /// Perform one pass and report counts as JSON.
    #[arg(long)]
    once: bool,
    /// Retry an operator-reviewed message after checking the relay logs.
    #[arg(long, requires = "once")]
    release: Option<String>,
    #[arg(long,default_value_t = 60, value_parser = clap::value_parser!(u64).range(1..=3600))]
    interval: u64,
}

#[derive(Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct Envelope {
    version: u8,
    id: String,
    to: String,
    subject: String,
    text: String,
    expires: u64,
}

#[derive(Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Record {
    expires: u64,
    attempts: u32,
    next: u64,
    state: Status,
}

#[derive(Default, Serialize, Deserialize, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
enum Status {
    #[default]
    Pending,
    Uncertain,
    Accepted,
    Rejected,
}

#[derive(Default, Serialize)]
struct Counts {
    accepted: u32,
    expired: u32,
    deferred: u32,
    held: u32,
    unreadable: u32,
}

fn now() -> Result<u64> {
    Ok(SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs())
}

fn valid_id(id: &str) -> bool {
    (16..=80).contains(&id.len())
        && id
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_')
}

pub(crate) fn mailbox(s: &str) -> bool {
    s.len() <= 254
        && crate::offline_mail::mailbox(s)
        && s.split_once('@').is_some_and(|(a, d)| {
            !a.is_empty()
                && a.len() <= 64
                && !a.starts_with('.')
                && !a.ends_with('.')
                && !a.contains("..")
                && d.split('.').all(|p| {
                    !p.is_empty()
                        && p.len() <= 63
                        && !p.starts_with('-')
                        && !p.ends_with('-')
                        && p.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-')
                })
        })
}

impl Envelope {
    fn check(&self, id: &str) -> Result<()> {
        ensure!(
            self.version == 1 && valid_id(id) && id == self.id,
            "invalid outbox identity"
        );
        ensure!(mailbox(&self.to), "invalid notification recipient");
        ensure!(
            (1..=160).contains(&self.subject.len())
                && self
                    .subject
                    .bytes()
                    .all(|c| c == b' ' || c.is_ascii_graphic()),
            "invalid notification subject"
        );
        ensure!(
            (1..=32768).contains(&self.text.len()) && !self.text.contains('\0'),
            "invalid notification body"
        );
        Ok(())
    }
}

pub(crate) fn check_directory(dir: &Path) -> Result<()> {
    let m = dir
        .symlink_metadata()
        .context("outbox directory unavailable")?;
    ensure!(m.is_dir(), "outbox must be a private directory");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        ensure!(
            m.permissions().mode() & 0o077 == 0,
            "outbox permissions must be private"
        );
    }
    Ok(())
}

fn sync(dir: &Path) -> Result<()> {
    #[cfg(unix)]
    File::open(dir)?.sync_all()?;
    #[cfg(not(unix))]
    let _ = dir;
    Ok(())
}

fn store<T: Serialize>(dir: &Path, path: &Path, item: &T, replace: bool) -> Result<()> {
    let mut temp = tempfile::NamedTempFile::new_in(dir)?;
    serde_json::to_writer(&mut temp, item)?;
    temp.flush()?;
    temp.as_file().sync_all()?;
    if replace {
        temp.persist(path)?;
    } else {
        temp.persist_noclobber(path)?;
    }
    sync(dir)
}

fn read<T: serde::de::DeserializeOwned>(path: &Path) -> Result<Option<T>> {
    let meta = match path.symlink_metadata() {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e.into()),
    };
    ensure!(
        meta.is_file() && meta.len() <= 256 * 1024,
        "unexpected outbox file"
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        ensure!(
            meta.nlink() == 1 && meta.mode() & 0o077 == 0,
            "unsafe outbox permissions or links"
        );
    }
    let mut open = OpenOptions::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        open.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let file = open.read(true).open(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let opened = file.metadata()?;
        ensure!(
            opened.dev() == meta.dev()
                && opened.ino() == meta.ino()
                && opened.nlink() == 1
                && opened.mode() & 0o077 == 0,
            "outbox file changed"
        );
    }
    let mut data = zeroize::Zeroizing::new(Vec::new());
    file.take(256 * 1024 + 1).read_to_end(&mut data)?;
    ensure!(data.len() <= 256 * 1024, "outbox file too large");
    Ok(Some(serde_json::from_slice(&data)?))
}

/// Idempotent while the receipt is retained. Producers must use a unique ID
/// per recipient and event and an expiry no later than their replay window.
pub(crate) fn enqueue(
    dir: &Path,
    id: &str,
    to: &str,
    subject: &str,
    text: &str,
    expires: u64,
) -> Result<()> {
    check_directory(dir)?;
    let message = Envelope {
        version: 1,
        id: id.into(),
        to: to.into(),
        subject: subject.into(),
        text: text.into(),
        expires,
    };
    message.check(id)?;
    ensure!(expires > now()?, "notification expired");
    let path = dir.join(format!("{id}.json"));
    if let Some(existing) = read::<Envelope>(&path)? {
        ensure!(existing == message, "conflicting notification identifier");
        return Ok(());
    }
    if let Some(record) = read::<Record>(&dir.join(format!("{id}.delivery")))? {
        ensure!(
            record.state == Status::Accepted,
            "missing message with pending state"
        );
        return Ok(());
    }
    if let Err(e) = store(dir, &path, &message, false)
        && read::<Envelope>(&path)?.as_ref() != Some(&message)
    {
        return Err(e);
    }
    Ok(())
}

fn remove(path: &Path) -> Result<()> {
    match fs::remove_file(path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        other => Ok(other?),
    }
}

fn deliver(options: &Options, id: &str, totals: &mut Counts) -> Result<()> {
    let dir = &options.outbox;
    let path = dir.join(format!("{id}.json"));
    let state = dir.join(format!("{id}.delivery"));
    let mut r = read::<Record>(&state)?.unwrap_or_default();
    if r.state == Status::Accepted {
        remove(&path)?;
        if r.expires <= now()? {
            remove(&state)?;
        }
        return Ok(());
    }
    let m = read::<Envelope>(&path)?.context("missing queued message")?;
    m.check(id)?;
    let start = now()?;
    if m.expires <= start {
        remove(&path)?;
        remove(&state)?;
        totals.expired += 1;
        return sync(dir);
    }
    if options.release.as_deref() != Some(id) {
        if r.state != Status::Pending {
            totals.held += 1;
            return Ok(());
        }
        if r.next > start {
            totals.deferred += 1;
            return Ok(());
        }
    }
    r.expires = m.expires;
    r.attempts = r.attempts.saturating_add(1);
    r.state = Status::Pending;
    r.next = start.saturating_add((30u64 << r.attempts.min(7)).min(3600));
    store(dir, &state, &r, true)?;
    // Persist uncertainty *before* sending the message body. After a timeout
    // the receiving server may already have committed it.
    let result = smtp::submit(options, &m, || {
        ensure!(now()? < m.expires, "notification expired during handshake");
        r.state = Status::Uncertain;
        store(dir, &state, &r, true)
    });
    r.state = match result {
        Ok(s) => s,
        Err(_) => r.state,
    };
    store(dir, &state, &r, true)?;
    match r.state {
        Status::Pending => totals.deferred += 1,
        Status::Rejected | Status::Uncertain => totals.held += 1,
        Status::Accepted => {
            remove(&path)?;
            sync(dir)?;
            totals.accepted += 1;
        }
    }
    Ok(())
}

fn pass(options: &Options) -> Result<Counts> {
    let mut counts = Counts::default();
    if let Some(id) = options.release.as_deref() {
        ensure!(valid_id(id), "invalid review identifier");
        deliver(options, id, &mut counts)?;
        return Ok(counts);
    }
    // One writer owns the relay lock. Enumerate each envelope only once and
    // prune accepted receipts separately, without accumulating a list in RAM.
    for entry in fs::read_dir(&options.outbox)? {
        let entry = entry?;
        let name = entry.file_name();
        let Some(name) = name.to_str() else { continue };
        if let Some(id) = name.strip_suffix(".json").filter(|s| valid_id(s)) {
            if deliver(options, id, &mut counts).is_err() {
                counts.unreadable += 1;
            }
        } else if let Some(id) = name.strip_suffix(".delivery").filter(|s| valid_id(s))
            && let Ok(Some(r)) = read::<Record>(&entry.path())
            && r.state == Status::Accepted
            && r.expires <= now()?
        {
            remove(&options.outbox.join(format!("{id}.json")))?;
            remove(&entry.path())?;
        }
    }
    Ok(counts)
}

pub(crate) fn run(options: Options) -> Result<()> {
    ensure!(
        options.relay.ip().is_loopback() && options.relay.port() != 0,
        "SMTP relay must be an explicit loopback address"
    );
    ensure!(mailbox(&options.from), "invalid local relay sender");
    check_directory(&options.outbox)?;
    let mut open = OpenOptions::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        open.mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let lock = open
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(options.outbox.join(".relay.lock"))?;
    FileExt::try_lock_exclusive(&lock).context("mail worker already running")?;
    loop {
        let counts = pass(&options)?;
        println!("{}", serde_json::to_string(&counts)?);
        if options.once {
            if counts.held + counts.deferred + counts.unreadable > 0 {
                bail!("outbox requires retry or review");
            }
            return Ok(());
        }
        thread::sleep(Duration::from_secs(options.interval));
    }
}

#[cfg(test)]
mod tests;
