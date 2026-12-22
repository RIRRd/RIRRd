//! NRTMv4 publication on a timer from the running daemon, as IRRd's
//! `nrtm4_server_*` settings do. It only reads the registry.

use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
    sync::{Arc, Mutex, Weak},
    time::{Duration, Instant, SystemTime},
};

use anyhow::{Context, Result, ensure};
use p256::pkcs8::{EncodePublicKey, LineEnding};
use serde::Deserialize;
use tokio::{
    sync::{Semaphore, watch},
    time::MissedTickBehavior,
};

use super::{Daemon, Options, Pending, Publisher, SnapshotRequired, State, files, writer};
use crate::{
    mirror_worker::stopped,
    rpki::Snapshot,
    rpsl_export::{RPKI_POLL, SPACE_STEP, Space},
    storage::{Store, publication::Discontinuity},
};

/// A failed publication is repeated after this time, or its shorter interval.
const RETRY: Duration = Duration::from_secs(60);
/// A failed snapshot wrote up to a whole copy of the source, so the wait
/// doubles from the first value up to the second.
const SNAPSHOT_RETRY: Duration = Duration::from_secs(120);
const MAX_SNAPSHOT_RETRY: Duration = Duration::from_secs(3600);

fn default_interval_seconds() -> u64 {
    60
}

fn default_snapshot_interval_seconds() -> u64 {
    14_400
}

/// Publication of one source, keyed by its name under `[nrtm4_publish]`.
#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    /// Dedicated private directory. Only its `public` subdirectory, IRRd's
    /// `nrtm4_server_local_path`, is to be served.
    pub directory: PathBuf,
    /// File with the key in IRRd's `nrtm4_server_private_key`.
    pub private_key: PathBuf,
    /// File with IRRd's `nrtm4_server_private_key_next`. Its public key is
    /// announced while the file exists.
    pub next_private_key: Option<PathBuf>,
    #[serde(default = "default_interval_seconds")]
    pub interval_seconds: u64,
    /// IRRd `nrtm4_server_snapshot_frequency`.
    #[serde(default = "default_snapshot_interval_seconds")]
    pub snapshot_interval_seconds: u64,
    /// Free space a publication must leave on the file system.
    #[serde(default = "crate::rpsl_export::default_min_free_bytes")]
    pub min_free_bytes: u64,
}

/// Checks which need only the configuration file.
pub fn validate(config: &crate::config::Config) -> Result<()> {
    for (source, publish) in &config.nrtm4_publish {
        ensure!(
            config.sources.contains(source),
            "unknown NRTMv4 publication source {source}"
        );
        ensure!(
            !config.nrtm4_sync.contains_key(source)
                && config
                    .nrtm3_sync
                    .get(source)
                    .is_none_or(|mirror| mirror.object_class_filter.is_empty()),
            "nrtm4_publish.{source} requires a complete journal: an authoritative source, or an NRTMv3 mirror without object_class_filter or allow_serial_gaps"
        );
        ensure!(
            [
                Some(&publish.directory),
                Some(&publish.private_key),
                publish.next_private_key.as_ref()
            ]
            .into_iter()
            .flatten()
            .all(|path| path.is_absolute()),
            "nrtm4_publish.{source} requires absolute paths"
        );
        ensure!(
            publish.next_private_key.as_ref() != Some(&publish.private_key),
            "nrtm4_publish.{source}.next_private_key must be another file than private_key"
        );
        // A shorter interval would need more than a day's worth of files in
        // one notification, and readers refuse a notification after a day.
        ensure!(
            (60..=43_200).contains(&publish.interval_seconds),
            "nrtm4_publish.{source}.interval_seconds must be between 60 and 43200"
        );
        ensure!(
            (3600..=86_400).contains(&publish.snapshot_interval_seconds),
            "nrtm4_publish.{source}.snapshot_interval_seconds must be between 3600 and 86400"
        );
        ensure!(
            (1024 * 1024..=1 << 50).contains(&publish.min_free_bytes),
            "nrtm4_publish.{source}.min_free_bytes must be between 1 MiB and 1 PiB"
        );
    }
    Ok(())
}

/// Checks against the file system, for commands which start the publications
/// or vouch for the configuration. Directories and keys are never created.
pub fn check_files(config: &crate::config::Config) -> Result<()> {
    if config.nrtm4_publish.is_empty() {
        return Ok(());
    }
    let mut used = Vec::new();
    for (source, export) in &config.exports {
        for (path, _) in export.targets() {
            used.push((format!("exports.{source}"), path.canonicalize()?));
        }
    }
    let database = config
        .database
        .parent()
        .filter(|path| !path.as_os_str().is_empty())
        .unwrap_or(Path::new("."))
        .canonicalize()
        .context("database directory")?;
    for (source, publish) in &config.nrtm4_publish {
        let name = format!("nrtm4_publish.{source}");
        files::directory(&publish.directory)
            .and_then(|()| keys(publish))
            .with_context(|| format!("{name} in {}", publish.directory.display()))?;
        let real = publish.directory.canonicalize()?;
        ensure!(
            !database.starts_with(&real),
            "{name}: keep the database outside the publication directory"
        );
        for (other, path) in &used {
            ensure!(
                !path.starts_with(&real) && !real.starts_with(path),
                "{name} and {other} must not share or contain each other's directory"
            );
        }
        used.push((name, real));
    }
    Ok(())
}

/// Check the active key and return the announced one as a public key. The
/// next file is read first: moving it over the active file is a rotation.
fn keys(config: &Config) -> Result<Option<String>> {
    let next = match &config.next_private_key {
        Some(path) if files::regular(path)?.is_some() => {
            writer::check_owner(path, &config.directory)?;
            match writer::signing_key(path, &config.directory) {
                Ok(key) => Some(key.verifying_key().to_public_key_pem(LineEnding::LF)?),
                // Moved over the active key just now.
                Err(_) if files::regular(path)?.is_none() => None,
                Err(error) => return Err(error.context("next_private_key")),
            }
        }
        _ => None,
    };
    if files::regular(&config.private_key)?.is_some() {
        writer::check_owner(&config.private_key, &config.directory)?;
    }
    writer::signing_key(&config.private_key, &config.directory).context("private_key")?;
    Ok(next)
}

/// What the status interfaces report.
#[derive(Clone, Default)]
pub(crate) struct Status {
    pub(crate) publication: Option<Publication>,
    /// `starting`, `waiting`, `published` or `failing`.
    pub(crate) state: &'static str,
    pub(crate) consecutive_failures: u32,
    /// Snapshots which failed since the last one. Changes can still go out.
    pub(crate) snapshot_failures: u32,
    /// Fixed category of the latest failure; the log has the details.
    pub(crate) last_error: Option<&'static str>,
}

#[derive(Clone)]
pub(crate) struct Publication {
    pub(crate) session: String,
    pub(crate) version: u64,
    pub(crate) snapshot_version: u64,
    pub(crate) deltas: usize,
    /// NRTMv3 serial of the source which the version contains.
    pub(crate) serial: u64,
    /// Time of the current notification, in microseconds since the epoch.
    pub(crate) updated: u64,
    /// Sessions which ended in this directory.
    pub(crate) ended_sessions: usize,
}

impl Publication {
    fn of(state: &State) -> Option<Self> {
        let files = state.files.keys();
        // The names are ours: kind, session, version, hash.
        let snapshot = files
            .clone()
            .find_map(|name| name.strip_prefix("nrtm-snapshot."))?;
        Some(Self {
            session: state.trust.session_id.clone(),
            version: state.trust.version,
            snapshot_version: snapshot.split('.').nth(1)?.parse().ok()?,
            deltas: files.len() - 1,
            serial: state.serial,
            updated: state.nanos / 1000,
            ended_sessions: state.trust.retired_sessions.len(),
        })
    }

    /// As Python's `isoformat` in UTC, which IRRd reports.
    pub(crate) fn updated_text(&self) -> Option<String> {
        let text = crate::storage::events::utc_text(self.updated).ok()?;
        Some(text.replacen(' ', "T", 1))
    }
}

/// Report what was published before a restart.
pub fn restore(store: &Store, sources: &BTreeMap<String, Config>) {
    for (source, config) in sources {
        let state = files::read_state(&config.directory)
            .ok()
            .flatten()
            .and_then(|bytes| State::decode(&bytes).ok())
            .filter(|state| state.trust.source == *source);
        store.update_nrtm4_server(source, |status| {
            status.state = "starting";
            status.publication = state.as_ref().and_then(Publication::of);
        });
    }
}

/// Kept between two publications of one source.
#[derive(Default)]
struct Memory {
    verified: files::Verified,
    /// Serial and validator view of the last complete publication.
    seen: Option<(u64, Option<Weak<Snapshot>>)>,
}

pub struct Source {
    pub name: String,
    pub local: bool,
    pub config: Config,
    pub max_bytes: u64,
    #[cfg(test)]
    pub(crate) broken_snapshots: Arc<std::sync::atomic::AtomicBool>,
}

/// One publication of changes and one snapshot can run at a time, whatever
/// the number of sources. This bounds memory, and the space for staged files,
/// without holding up the changes of one source for the snapshot of another.
#[derive(Clone)]
pub struct Admission {
    changes: Arc<Semaphore>,
    snapshots: Arc<Semaphore>,
}

impl Admission {
    pub fn new() -> Self {
        Self {
            changes: Arc::new(Semaphore::new(1)),
            snapshots: Arc::new(Semaphore::new(1)),
        }
    }
}

/// What remains to be done once the changes are published.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Wanted {
    Nothing,
    /// A newer snapshot. Until then this many versions can follow.
    Snapshot(usize),
    /// Nothing can be published before a new snapshot.
    SnapshotFirst,
}

#[derive(Clone, Copy)]
enum Work {
    Changes,
    /// With the versions which can follow if it fails.
    Snapshot(Option<usize>),
}

/// The wait after failed snapshots.
#[derive(Default)]
struct Backoff {
    failures: u32,
    until: Option<tokio::time::Instant>,
}

impl Backoff {
    fn failed(&mut self) {
        let wait = SNAPSHOT_RETRY * 2_u32.pow(self.failures.min(5));
        self.failures = self.failures.saturating_add(1);
        self.until = Some(tokio::time::Instant::now() + wait.min(MAX_SNAPSHOT_RETRY));
    }
}

pub async fn run(
    store: Arc<Store>,
    source: Source,
    admission: Admission,
    mut shutdown: watch::Receiver<bool>,
) -> Result<()> {
    let source = Arc::new(source);
    let name = source.name.as_str();
    let interval = Duration::from_secs(source.config.interval_seconds);
    let memory = Arc::new(Mutex::new(Memory::default()));
    let mut timer = tokio::time::interval(interval);
    timer.set_missed_tick_behavior(MissedTickBehavior::Skip);
    let mut retry = false;
    let mut backoff = Backoff::default();
    let watching = shutdown.clone();
    // Minutes of reading for a large source; never on a query worker.
    let work = async |work: Work| {
        let job = {
            let (store, source) = (store.clone(), source.clone());
            let (memory, watching) = (memory.clone(), watching.clone());
            crate::runtime::dedicated("rirrd-nrtm4", move || {
                let mut memory = memory.lock().unwrap_or_else(|error| error.into_inner());
                perform(&store, &source, &mut memory, work, &|| stopped(&watching))
            })
        };
        job.await.unwrap_or_else(|_| {
            let error = anyhow::anyhow!("publication thread ended early");
            failure(&store, name, work, &error);
            None
        })
    };
    loop {
        let until = backoff.until.unwrap_or_else(tokio::time::Instant::now);
        tokio::select! {
            biased;
            _ = shutdown.wait_for(|stopped| *stopped) => return Ok(()),
            _ = timer.tick() => {}
            _ = tokio::time::sleep(RETRY.min(interval)), if retry => {}
            _ = tokio::time::sleep_until(until), if backoff.until.is_some() => {}
        }
        if until <= tokio::time::Instant::now() {
            backoff.until = None;
        }
        let mut waiting = None;
        let permit = loop {
            let missing = if !store.export_ready(name) {
                Some("current RPKI data")
            } else if !has_serial(&store, name) {
                Some("the source to be loaded")
            } else {
                None
            };
            if missing.is_none() {
                break tokio::select! {
                    biased;
                    _ = shutdown.wait_for(|stopped| *stopped) => return Ok(()),
                    permit = admission.changes.acquire() => permit.context("publication admission closed")?,
                };
            }
            if waiting != missing {
                waiting = missing;
                store.update_nrtm4_server(name, |status| status.state = "waiting");
                tracing::warn!(
                    source = name,
                    missing,
                    "NRTMv4 publication waiting; published files kept"
                );
            }
            tokio::select! {
                biased;
                _ = shutdown.wait_for(|stopped| *stopped) => return Ok(()),
                _ = tokio::time::sleep(RPKI_POLL) => {}
            }
        };
        let done = work(Work::Changes).await;
        drop(permit);
        retry = done.is_none();
        let (left, permit) = match done {
            None | Some(Wanted::Nothing) => continue,
            Some(_) if backoff.until.is_some() => continue,
            // The changes of this source must not wait for another source.
            Some(Wanted::Snapshot(left)) => match admission.snapshots.try_acquire() {
                Ok(permit) => (Some(left), permit),
                Err(_) => {
                    retry = true;
                    continue;
                }
            },
            Some(Wanted::SnapshotFirst) => tokio::select! {
                biased;
                _ = shutdown.wait_for(|stopped| *stopped) => return Ok(()),
                permit = admission.snapshots.acquire() => (None, permit.context("snapshot admission closed")?),
            },
        };
        if work(Work::Snapshot(left)).await.is_some() {
            backoff = Backoff::default();
        } else {
            backoff.failed();
        }
        drop(permit);
    }
}

/// Run one part of a publication and report it. `None` if it failed.
fn perform(
    store: &Store,
    source: &Source,
    memory: &mut Memory,
    work: Work,
    stopped: &dyn Fn() -> bool,
) -> Option<Wanted> {
    let now = SystemTime::now();
    let result = match work {
        Work::Changes => changes(store, source, memory, now, stopped),
        Work::Snapshot(_) => {
            snapshot(store, source, memory, now, stopped).map(|()| Wanted::Nothing)
        }
    };
    match result {
        Ok(wanted) => Some(wanted),
        Err(_) if stopped() => Some(Wanted::Nothing),
        Err(error) => {
            failure(store, &source.name, work, &error);
            None
        }
    }
}

/// An authority before its first load, and a mirror while it is reloaded,
/// have nothing to publish.
fn has_serial(store: &Store, source: &str) -> bool {
    let serial = store
        .source_serial(source)
        .and_then(|mirror| Ok(mirror.or(store.source_local_serial(source)?)));
    // Let the publication itself report a failing registry.
    serial.map_or(true, |serial| serial.is_some())
}

fn failure(store: &Store, source: &str, work: Work, error: &anyhow::Error) {
    let reason = format!("{error:#}");
    let left = match work {
        Work::Changes => {
            tracing::error!(source, error = %reason, "NRTMv4 publication failed; published files kept");
            None
        }
        Work::Snapshot(None) => {
            tracing::error!(source, error = %reason, "NRTMv4 snapshot failed; nothing is published until one succeeds");
            None
        }
        Work::Snapshot(Some(left)) => {
            tracing::error!(source, versions_left = left, error = %reason, "NRTMv4 snapshot failed; changes are published until versions_left is used up");
            Some(left)
        }
    };
    let full = error
        .chain()
        .filter_map(|cause| cause.downcast_ref::<std::io::Error>())
        .any(|cause| cause.kind() == std::io::ErrorKind::StorageFull);
    let text = format!("{error:#}");
    let category = if full {
        "insufficient disk space"
    } else if ["private key", "private_key", "signer", "signing key"]
        .iter()
        .any(|part| text.contains(part))
    {
        "signing key"
    } else if text.contains("clock") {
        "system clock"
    } else {
        "see the server log"
    };
    store.update_nrtm4_server(source, |status| {
        if left.is_none() {
            status.state = "failing";
            status.consecutive_failures = status.consecutive_failures.saturating_add(1);
        }
        if matches!(work, Work::Snapshot(_)) {
            status.snapshot_failures = status.snapshot_failures.saturating_add(1);
        }
        status.last_error = Some(category);
    });
}

/// Publish the changes since the last time. Readers get them before a new
/// snapshot, which can take long, or fail.
fn changes(
    store: &Store,
    source: &Source,
    memory: &mut Memory,
    now: SystemTime,
    stopped: &dyn Fn() -> bool,
) -> Result<Wanted> {
    let done = match step(store, source, memory, now, stopped, true) {
        Err(error) if error.is::<SnapshotRequired>() => return Ok(Wanted::SnapshotFirst),
        done => done?,
    };
    store.update_nrtm4_server(&source.name, |status| {
        status.state = "published";
        status.consecutive_failures = 0;
        if status.snapshot_failures == 0 {
            status.last_error = None;
        }
    });
    Ok(if done.snapshot_due {
        Wanted::Snapshot(done.versions_left)
    } else {
        Wanted::Nothing
    })
}

/// Publish a new snapshot, with a new session if one is needed.
fn snapshot(
    store: &Store,
    source: &Source,
    memory: &mut Memory,
    now: SystemTime,
    stopped: &dyn Fn() -> bool,
) -> Result<()> {
    #[cfg(test)]
    ensure!(
        !source
            .broken_snapshots
            .load(std::sync::atomic::Ordering::Relaxed),
        "snapshot broken by a test"
    );
    step(store, source, memory, now, stopped, false)?;
    store.update_nrtm4_server(&source.name, |status| {
        status.state = "published";
        status.consecutive_failures = 0;
        status.snapshot_failures = 0;
        status.last_error = None;
    });
    Ok(())
}

fn step(
    store: &Store,
    source: &Source,
    memory: &mut Memory,
    now: SystemTime,
    stopped: &dyn Fn() -> bool,
    defer_snapshot: bool,
) -> Result<Pending> {
    let started = Instant::now();
    let name = source.name.as_str();
    let next_key = keys(&source.config)?;
    let view = store.export_view(name)?;
    let check = || {
        ensure!(!stopped(), "publication cancelled");
        Ok(())
    };
    let publication = store.visible_publication(&view, name, source.local, &check)?;
    let rpki = view.rpki().filter(|_| publication.filtered());
    // Another source can suppress routes of this one at any time.
    let unchanged = !store.can_be_suppressed(name)
        && memory.seen.as_ref().is_some_and(|(serial, seen)| {
            *serial == publication.serial
                && match (seen, rpki) {
                    (Some(seen), Some(rpki)) => std::ptr::eq(seen.as_ptr(), Arc::as_ptr(rpki)),
                    (None, None) => true,
                    _ => false,
                }
        });
    memory.seen = None;
    let mut attempt = |new_session| {
        let options = Options {
            source: source.name.clone(),
            directory: source.config.directory.clone(),
            private_key: source.config.private_key.clone(),
            next_public_key: None,
            withdraw_next_key: false,
            refresh_snapshot: false,
            new_session,
            snapshot_interval_seconds: source.config.snapshot_interval_seconds,
        };
        let publisher = Publisher {
            options: &options,
            local: source.local,
            limit: source.max_bytes,
            daemon: Some(Daemon {
                space: Space {
                    directory: &source.config.directory,
                    reserve: source.config.min_free_bytes,
                    step: SPACE_STEP,
                    available: &|path| fs2::available_space(path),
                },
                next_key: next_key.clone(),
                defer_snapshot,
                unchanged,
                verified: (&mut memory.verified).into(),
            }),
        };
        publisher.publish_view(&publication, now)
    };
    let mut broken = None;
    let done = attempt(false).or_else(|error| {
        // The one repair which is always correct for readers.
        let Some(reason) = error.downcast_ref::<Discontinuity>() else {
            return Err(error);
        };
        broken = Some(reason.0);
        attempt(true)
    })?;
    memory.seen = Some((publication.serial, rpki.map(Arc::downgrade)));
    let state = Publication::of(&done.state);
    let deltas = state.as_ref().map(|state| state.deltas);
    store.update_nrtm4_server(name, |status| status.publication = state);
    if let Some(reason) = broken.or(done.reason) {
        tracing::warn!(
            source = name,
            reason,
            "NRTMv4 session could not continue; a new one was published"
        );
    }
    let changes = done.report["changes"].as_u64();
    let objects = done.report["snapshot_objects"].as_u64();
    let elapsed_seconds = started.elapsed().as_secs_f64();
    if changes != Some(0) || objects.is_some() {
        tracing::info!(source = name, session = %done.state.trust.session_id, version = done.state.trust.version, serial = done.state.serial, changes, snapshot_objects = objects, deltas, elapsed_seconds, "NRTMv4 publication updated");
    } else {
        tracing::debug!(
            source = name,
            elapsed_seconds,
            "NRTMv4 notification renewed"
        );
    }
    Ok(done)
}

#[cfg(test)]
#[path = "schedule_tests.rs"]
mod tests;
