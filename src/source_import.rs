//! Snapshots which the running daemon downloads and loads itself: on a timer
//! for a snapshot-only source, and for an NRTMv3 mirror when it has no data yet
//! or the upstream no longer holds the changes after its serial.

use std::{
    collections::HashSet,
    fs,
    path::{Path, PathBuf},
    sync::{Arc, Mutex, MutexGuard},
    time::Duration,
};

use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use tokio::sync::{Semaphore, watch};

use crate::{
    config::Reloadable,
    mirror_worker::{Status, stopped, timestamp},
    nrtm3::Encoding,
    source_fetch::{self, Failure, Limits},
    storage::{ImportCursor, ImportLimits, ReconcileReport, Store},
};

pub mod text_repair;

const MAX_FILE_BYTES: u64 = 1024 * 1024 * 1024;
const MAX_TOTAL_BYTES: u64 = 16 * MAX_FILE_BYTES;
const MAX_SERIAL_BYTES: u64 = 1024;
/// First delay after a failure; it doubles up to the interval.
const RETRY: Duration = Duration::from_secs(300);
const MAX_RETRY_AFTER: u64 = 86_400;
/// Objects compared between two looks at the free space.
const SPACE_CHECKS: u64 = 256;

fn default_timeout_seconds() -> u64 {
    1800
}

fn default_min_objects() -> u64 {
    1
}

fn default_max_shrink_percent() -> u8 {
    20
}

/// Snapshots of one source, keyed by its name under `[imports]`.
#[derive(Clone, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Config {
    /// IRRd `import_source`: `https://` or `file://` URLs, read in this order.
    pub urls: Vec<String>,
    /// Also accept `ftp://` and `http://`, where anyone on the path can change
    /// the data. Many registries publish in no other way.
    #[serde(default)]
    pub allow_plaintext: bool,
    /// IRRd `import_serial_source`, required for an NRTMv3 mirror.
    pub serial_url: Option<String>,
    /// Time between two imports of a snapshot-only source, by default an hour.
    /// Shortest time between two reloads of a mirror, by default six hours.
    pub interval_seconds: Option<u64>,
    /// For downloading all files, not for loading them.
    #[serde(default = "default_timeout_seconds")]
    pub timeout_seconds: u64,
    #[serde(default = "default_min_objects")]
    pub min_objects: u64,
    /// Refuse a snapshot which lacks more than this share of the present objects.
    #[serde(default = "default_max_shrink_percent")]
    pub max_shrink_percent: u8,
    /// For a snapshot-only source; a mirror has its own `encoding`.
    pub encoding: Option<Encoding>,
    /// For a snapshot-only source; a mirror has its own filter.
    #[serde(default)]
    pub object_class_filter: HashSet<String>,
}

impl Config {
    pub fn interval(&self, mirror: bool) -> Duration {
        let default = if mirror { 21_600 } else { 3600 };
        Duration::from_secs(self.interval_seconds.unwrap_or(default))
    }
}

fn local(url: &str) -> Option<&Path> {
    // `file:///C:/data` names a drive on Windows.
    let prefix = if cfg!(windows) { "file:///" } else { "file://" };
    url.strip_prefix(prefix).map(Path::new)
}

fn check_url(url: &str, plaintext: bool) -> Result<()> {
    match local(url) {
        Some(path) => ensure!(
            path.is_absolute() && !url.contains(['%', '?', '#']) && !url.contains(char::is_control),
            "file:// requires a plain absolute path"
        ),
        None => ensure!(
            source_fetch::check_url(url, plaintext).is_ok(),
            "only https:// URLs without credentials and file:// paths are supported, and with allow_plaintext = true also http:// and ftp://"
        ),
    }
    Ok(())
}

/// Checks which need only the configuration file.
pub fn validate(config: &crate::config::Config) -> Result<()> {
    for (source, import) in &config.imports {
        ensure!(
            config.sources.contains(source)
                && !config.authoritative_sources.contains(source)
                && !config.nrtm4_sync.contains_key(source),
            "imports.{source} must be a configured source without authority or an NRTMv4 mirror"
        );
        ensure!(
            (1..=64).contains(&import.urls.len()),
            "imports.{source}.urls requires 1 to 64 URLs"
        );
        for url in import.urls.iter().chain(&import.serial_url) {
            check_url(url, import.allow_plaintext).with_context(|| format!("imports.{source}"))?;
        }
        if config.nrtm3_sync.contains_key(source) {
            ensure!(
                import.serial_url.is_some(),
                "imports.{source} belongs to an NRTMv3 mirror and requires serial_url"
            );
            ensure!(
                import.encoding.is_none() && import.object_class_filter.is_empty(),
                "imports.{source} uses the encoding and object_class_filter of nrtm3_sync.{source}"
            );
        } else {
            ensure!(
                import.serial_url.is_none(),
                "imports.{source}.serial_url requires nrtm3_sync.{source}"
            );
        }
        ensure!(
            import
                .object_class_filter
                .iter()
                .all(|class| crate::rpsl::supported_class(class)),
            "invalid imports.{source}.object_class_filter"
        );
        ensure!(
            import
                .interval_seconds
                .is_none_or(|seconds| (1..=604_800).contains(&seconds)),
            "imports.{source}.interval_seconds must be between 1 and 604800"
        );
        ensure!(
            (1..=3600).contains(&import.timeout_seconds),
            "imports.{source}.timeout_seconds must be between 1 and 3600"
        );
        ensure!(
            import.min_objects > 0 && import.max_shrink_percent <= 100,
            "imports.{source} requires a positive min_objects and max_shrink_percent up to 100"
        );
    }
    Ok(())
}

/// The latest attempt. It is on disk before a download starts, so that neither
/// a restart nor a crash during an import repeats the download early.
#[derive(Clone, Copy, Default, Deserialize, Serialize)]
struct Attempts {
    at: u64,
    failures: u32,
    retry_after: u64,
}

impl Attempts {
    fn wait(&self, interval: Duration, needed: bool, now: u64) -> Duration {
        // A record from the future was written before the clock was corrected.
        if self.at > now || (self.failures == 0 && (needed || self.at == 0)) {
            return Duration::ZERO;
        }
        let wait = if self.failures == 0 {
            interval
        } else {
            let factor = 1 << (self.failures - 1).min(16);
            let base = RETRY.min(interval).saturating_mul(factor).min(interval);
            // Spread the retries of several sources and hosts.
            // Whole seconds, like the clock: a fraction would stay to the end and
            // be repeated as the delay between polls.
            let jitter = base.as_secs() * (self.at % 11) / 100;
            (base + Duration::from_secs(jitter))
                .max(Duration::from_secs(self.retry_after.min(MAX_RETRY_AFTER)))
        };
        wait.saturating_sub(Duration::from_secs(now - self.at))
    }
}

/// The published snapshot cannot help this mirror yet.
#[derive(Debug)]
struct Outdated(String);

impl std::fmt::Display for Outdated {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for Outdated {}

/// Reduce a failure to a fixed public category for the status endpoint.
fn failure_category(error: &anyhow::Error) -> &'static str {
    if error.is::<Failure>() {
        "snapshot-download"
    } else if error.is::<Outdated>() {
        "snapshot-outdated"
    } else {
        "snapshot-rejected"
    }
}

/// Private files of one import. A fixed name, so the next attempt reclaims the
/// space of a killed one.
struct Workspace(PathBuf);

impl Workspace {
    fn new(path: PathBuf) -> Result<Self> {
        if let Err(error) = fs::remove_dir_all(&path)
            && error.kind() != std::io::ErrorKind::NotFound
        {
            return Err(error).context("removing an interrupted snapshot import");
        }
        private_directory(&path)?;
        Ok(Self(path))
    }
}

impl Drop for Workspace {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn private_directory(path: &Path) -> Result<()> {
    let mut builder = fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder
        .create(path)
        .with_context(|| format!("creating {}", path.display()))
}

pub struct Importer {
    store: Arc<Store>,
    source: String,
    /// Of its files; a source has at most one job with the same name.
    name: String,
    config: Config,
    mirror: bool,
    encoding: Encoding,
    classes: HashSet<String>,
    /// Beside the database, which is on a real disk.
    directory: PathBuf,
    max_bytes: u64,
    reserve: u64,
    live: watch::Receiver<Arc<Reloadable>>,
    admission: Arc<Semaphore>,
    attempts: Mutex<Attempts>,
}

impl Importer {
    pub fn new(
        config: &crate::config::Config,
        source: &str,
        import: &Config,
        store: Arc<Store>,
        live: watch::Receiver<Arc<Reloadable>>,
        admission: Arc<Semaphore>,
    ) -> Arc<Self> {
        let name = source.to_owned();
        Arc::new(Self::named(
            config, source, name, import, store, live, admission,
        ))
    }

    fn named(
        config: &crate::config::Config,
        source: &str,
        name: String,
        import: &Config,
        store: Arc<Store>,
        live: watch::Receiver<Arc<Reloadable>>,
        admission: Arc<Semaphore>,
    ) -> Self {
        let mirror = config.nrtm3_sync.get(source);
        let mut directory = config.database.clone().into_os_string();
        directory.push(".imports");
        let mut importer = Self {
            store,
            source: source.to_owned(),
            name,
            config: import.clone(),
            mirror: mirror.is_some(),
            encoding: mirror.map_or(import.encoding.unwrap_or_default(), |mirror| {
                mirror.encoding
            }),
            classes: mirror
                .map_or(&import.object_class_filter, |mirror| {
                    &mirror.object_class_filter
                })
                .clone(),
            directory: directory.into(),
            max_bytes: config.max_snapshot_bytes,
            reserve: config.snapshot_control_reserve_bytes,
            live,
            admission,
            attempts: Default::default(),
        };
        let recorded = fs::read(importer.record_path()).ok();
        importer.attempts = Mutex::new(
            recorded
                .and_then(|bytes| serde_json::from_slice(&bytes).ok())
                .unwrap_or_default(),
        );
        importer
    }

    fn record_path(&self) -> PathBuf {
        self.directory.join(format!("{}.json", self.name))
    }

    fn attempts(&self) -> MutexGuard<'_, Attempts> {
        self.attempts
            .lock()
            .unwrap_or_else(|error| error.into_inner())
    }

    fn record(&self, attempts: Attempts) -> Result<()> {
        *self.attempts() = attempts;
        private_directory(&self.directory)?;
        fs::write(self.record_path(), serde_json::to_vec(&attempts)?)
            .context("recording the snapshot import")
    }

    /// Time until the next import may start. `needed` skips the interval, not
    /// the delay after a failure.
    pub fn wait(&self, needed: bool) -> Duration {
        let interval = self.config.interval(self.mirror);
        self.attempts().wait(interval, needed, timestamp())
    }

    pub fn failures(&self) -> u32 {
        self.attempts().failures
    }

    pub fn empty(&self) -> bool {
        self.store
            .class_counts()
            .is_ok_and(|counts| !counts.contains_key(&self.source))
    }

    /// Download and load one snapshot; `None` once the daemon stops. `restarted`
    /// says that the upstream counts below our serial, so a lower one is right.
    /// On failure the present data stays, and `status` gets the reason.
    pub async fn attempt(
        self: &Arc<Self>,
        restarted: bool,
        status: &mut Status,
        shutdown: &watch::Receiver<bool>,
    ) -> Option<Result<Option<u64>>> {
        let mut signal = shutdown.clone();
        let permit = tokio::select! {
            biased;
            _ = signal.wait_for(|stopped| *stopped) => return None,
            permit = self.admission.clone().acquire_owned() => permit.ok()?,
        };
        status.state = "importing";
        status.checked_at_unix_seconds = timestamp();
        status.next_retry_unix_seconds = None;
        self.store
            .set_mirror_status(self.source.clone(), status.clone());
        let before = *self.attempts();
        let result = match self.record(Attempts {
            at: timestamp(),
            failures: before.failures.saturating_add(1),
            retry_after: 0,
        }) {
            Ok(()) => {
                let (this, signal) = (self.clone(), shutdown.clone());
                // Minutes for a large source; never on a query worker.
                crate::runtime::dedicated("rirrd-import", move || {
                    let _permit = permit;
                    this.load(restarted, &|| stopped(&signal))
                })
                .await
                .unwrap_or_else(|_| Err(anyhow::anyhow!("snapshot import did not run")))
            }
            Err(error) => Err(error),
        };
        let mut attempts = *self.attempts();
        attempts.at = timestamp();
        let result = match result {
            Ok((report, serial)) => {
                attempts.failures = 0;
                status.last_success_unix_seconds = Some(attempts.at);
                status.last_error = None;
                tracing::info!(source = %self.source, serial, objects = report.objects,
                    inserted = report.inserted, modified = report.modified,
                    deleted = report.deleted, "snapshot imported");
                Ok(serial)
            }
            Err(_) if stopped(shutdown) => {
                let _ = self.record(before);
                return None;
            }
            Err(error) => {
                attempts.retry_after = error
                    .downcast_ref::<Failure>()
                    .and_then(|failure| failure.retry_after_seconds)
                    .unwrap_or(0);
                status.state = "error";
                status.last_error = Some(failure_category(&error));
                Err(error)
            }
        };
        if let Err(error) = self.record(attempts) {
            tracing::warn!(source = %self.source, error = %format!("{error:#}"), "snapshot import not recorded; a restart may repeat it");
        }
        status.checked_at_unix_seconds = attempts.at;
        status.consecutive_failures = attempts.failures;
        if let Err(error) = &result {
            tracing::warn!(source = %self.source, category = failure_category(error),
                reason = %format!("{error:#}"), failures = attempts.failures,
                retry_seconds = self.wait(true).as_secs(),
                "snapshot import failed; present data kept");
        }
        Some(result)
    }

    /// Downstream mirrors follow this source with our serials.
    fn served(&self) -> bool {
        let live = self.live.borrow();
        live.nrtm4_published.contains(&self.source) || live.nrtm3_serve.contains_key(&self.source)
    }

    fn space(&self) -> bool {
        fs2::available_space(&self.directory).is_ok_and(|free| free >= self.reserve)
    }

    fn load(
        &self,
        restarted: bool,
        stopped: &(dyn Fn() -> bool + Sync),
    ) -> Result<(ReconcileReport, Option<u64>)> {
        let workspace = Workspace::new(self.directory.join(&self.name))?;
        let previous = self.store.source_serial(&self.source)?;
        // Read before the data: a snapshot which is newer than its serial only
        // repeats changes, one which is older would lose some.
        let serial = self
            .config
            .serial_url
            .as_ref()
            .map(|url| self.serial(url, &workspace.0, stopped))
            .transpose()?;
        let lower = matches!((serial, previous), (Some(new), Some(old)) if new < old);
        if let (Some(new), Some(old)) = (serial, previous)
            && (new == old || (lower && !restarted))
        {
            return Err(anyhow::Error::new(Outdated(format!(
                "published snapshot has serial {new}, which cannot replace serial {old}"
            ))));
        }
        // A client which has the higher serial would miss changes once the new
        // numbers reach it, and nothing in NRTM tells it.
        ensure!(
            !lower || !self.served(),
            "upstream serials restarted below ours while this source is in nrtm3_serve or nrtm4_publish; reload it and its mirrors by hand"
        );
        let space = || {
            ensure!(self.space(), "snapshot free-space reserve unavailable");
            Ok(())
        };
        space()?;
        let files = self
            .files(
                &self.config.urls,
                &workspace.0.join("data"),
                self.max_bytes.min(MAX_TOTAL_BYTES),
                &|| stopped() || !self.space(),
            )
            .or_else(|error| space().and(Err(error)))?;
        let filtered = !self.classes.is_empty();
        let objects = crate::import::snapshots(files, self.max_bytes, self.encoding, filtered)?
            .filter(|object| {
                object.as_ref().map_or(true, |object| {
                    !filtered || self.classes.contains(&object.class)
                })
            });
        let cursor = serial.map(|serial| ImportCursor {
            serial,
            previous,
            classes: &self.classes,
        });
        let limits = ImportLimits {
            min_objects: self.config.min_objects,
            max_shrink_percent: self.config.max_shrink_percent,
            scratch: &workspace.0,
            reserve: self.reserve,
        };
        let mut checks = 0_u64;
        let report = self
            .store
            .import_snapshot(&self.source, objects, cursor, limits, || {
                checks += 1;
                !stopped()
                    && !(lower && self.served())
                    && (!checks.is_multiple_of(SPACE_CHECKS) || self.space())
            })
            .or_else(|error| space().and(Err(error)))?;
        Ok((report, serial))
    }

    fn serial(
        &self,
        url: &str,
        workspace: &Path,
        stopped: &(dyn Fn() -> bool + Sync),
    ) -> Result<u64> {
        let files = self.files(
            &[url.to_owned()],
            &workspace.join("serial"),
            MAX_SERIAL_BYTES,
            stopped,
        )?;
        let text = fs::read_to_string(&files[0]).context("reading the snapshot serial")?;
        text.trim()
            .parse()
            .ok()
            .filter(|serial| *serial > 0)
            .context("the serial file holds no serial")
    }

    /// Local paths of these files in order, after downloading the remote ones.
    fn files(
        &self,
        urls: &[String],
        directory: &Path,
        max_bytes: u64,
        stopped: &(dyn Fn() -> bool + Sync),
    ) -> Result<Vec<PathBuf>> {
        let remote: Vec<_> = urls
            .iter()
            .filter(|url| local(url).is_none())
            .cloned()
            .collect();
        let mut downloads = if remote.is_empty() {
            Vec::new()
        } else {
            let limits = Limits {
                max_file_bytes: max_bytes.min(MAX_FILE_BYTES),
                max_total_bytes: max_bytes,
                timeout: Duration::from_secs(self.config.timeout_seconds),
                parallel: 1,
            };
            source_fetch::fetch_while(
                &remote,
                directory,
                limits,
                self.config.allow_plaintext,
                stopped,
            )?
            .downloads
        }
        .into_iter();
        urls.iter()
            .map(|url| {
                let path = match local(url) {
                    Some(path) => path.to_owned(),
                    None => directory.join(downloads.next().context("missing download")?.file),
                };
                let file = fs::metadata(&path)
                    .with_context(|| format!("opening snapshot file {}", path.display()))?;
                ensure!(
                    file.is_file() && file.len() <= max_bytes,
                    "snapshot file {} is not a regular file within the byte limit",
                    path.display()
                );
                Ok(path)
            })
            .collect()
    }
}

/// Refresh one snapshot-only source until shutdown.
pub async fn run(importer: Arc<Importer>, mut shutdown: watch::Receiver<bool>) -> Result<()> {
    let recorded = *importer.attempts();
    let mut classes: Vec<_> = importer.classes.iter().cloned().collect();
    classes.sort_unstable();
    let mut status = Status {
        state: match recorded {
            Attempts { at: 0, .. } => "starting",
            Attempts { failures: 0, .. } => "snapshot",
            _ => "error",
        },
        checked_at_unix_seconds: Some(recorded.at)
            .filter(|at| *at > 0)
            .unwrap_or_else(timestamp),
        last_success_unix_seconds: (recorded.at > 0 && recorded.failures == 0)
            .then_some(recorded.at),
        serial: None,
        interval_seconds: importer.config.interval(false).as_secs(),
        object_class_filter: classes,
        transport_authenticated: importer
            .config
            .urls
            .iter()
            .all(|url| source_fetch::check_url(url, false).is_ok()),
        nrtm4_session_id: None,
        consecutive_failures: recorded.failures,
        next_retry_unix_seconds: None,
        last_error: None,
    };
    loop {
        let wait = importer.wait(importer.empty());
        status.next_retry_unix_seconds = Some(timestamp().saturating_add(wait.as_secs()));
        importer
            .store
            .set_mirror_status(importer.source.clone(), status.clone());
        tokio::select! {
            biased;
            _ = shutdown.wait_for(|stopped| *stopped) => return Ok(()),
            _ = tokio::time::sleep(wait) => {}
        }
        match importer.attempt(false, &mut status, &shutdown).await {
            None => return Ok(()),
            Some(Ok(_)) => status.state = "snapshot",
            Some(Err(_)) => {}
        }
    }
}

#[cfg(test)]
#[path = "source_import_tests.rs"]
mod tests;
