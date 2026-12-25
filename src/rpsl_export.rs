//! Scheduled RPSL exports from the running daemon, laid out as IRRd does:
//! `source.db.gz` and, when a serial is known, `SOURCE.CURRENTSERIAL`.
//!
//! The serial file is itself the durable record of the last export. It is
//! read back at startup, so exports never write to the registry database.

use std::{
    collections::BTreeMap,
    fs::{self, File},
    io::{self, BufWriter, ErrorKind, Read, Write},
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};

use anyhow::{Context, Result, ensure};
use flate2::{Compression, write::GzEncoder};
use serde::Deserialize;
use tempfile::NamedTempFile;
use tokio::{
    sync::{Semaphore, watch},
    time::Instant,
};

use crate::{
    mirror_worker::stopped,
    storage::{QueryView, Store, VisibleExport},
};

/// How soon an export notices that RPKI data has arrived.
pub(crate) const RPKI_POLL: Duration = Duration::from_secs(5);

fn default_interval_seconds() -> u64 {
    3600
}

pub(crate) fn default_min_free_bytes() -> u64 {
    2 * 1024 * 1024 * 1024
}

/// Exports of one source, keyed by its name under `[exports]`.
#[derive(Clone, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Config {
    /// IRRd `export_destination`: credentials are removed, files are 0644.
    pub destination: Option<PathBuf>,
    /// IRRd `export_destination_unfiltered`: stored text including password
    /// hashes, files are 0640.
    pub destination_unfiltered: Option<PathBuf>,
    /// IRRd `export_timer`.
    #[serde(default = "default_interval_seconds")]
    pub interval_seconds: u64,
    /// Free space an export must leave on the file system of each directory.
    #[serde(default = "default_min_free_bytes")]
    pub min_free_bytes: u64,
}

impl Config {
    /// Directories with whether each receives redacted text. The first one
    /// supplies the reported export serial, at run time and after a restart.
    pub(crate) fn targets(&self) -> impl Iterator<Item = (&Path, bool)> {
        let public = self.destination.as_deref().map(|path| (path, true));
        let private = self.destination_unfiltered.as_deref();
        public.into_iter().chain(private.map(|path| (path, false)))
    }
}

/// Checks which need only the configuration file.
pub fn validate(exports: &BTreeMap<String, Config>, sources: &[String]) -> Result<()> {
    for (source, config) in exports {
        ensure!(sources.contains(source), "unknown export source {source}");
        ensure!(
            config.targets().next().is_some(),
            "exports.{source} requires destination or destination_unfiltered"
        );
        ensure!(
            config.targets().all(|(path, _)| path.is_absolute()),
            "exports.{source} destinations must be absolute paths"
        );
        ensure!(
            (1..=604_800).contains(&config.interval_seconds),
            "exports.{source}.interval_seconds must be between 1 and 604800"
        );
        ensure!(
            (1024 * 1024..=1 << 50).contains(&config.min_free_bytes),
            "exports.{source}.min_free_bytes must be between 1 MiB and 1 PiB"
        );
    }
    Ok(())
}

/// Checks against the file system, for commands which start the exports or
/// vouch for the configuration. Directories are never created.
pub fn check_directories(exports: &BTreeMap<String, Config>) -> Result<()> {
    let (mut public, mut private) = (Vec::new(), Vec::new());
    for (source, config) in exports {
        for (path, redacted) in config.targets() {
            let real = path
                .canonicalize()
                .with_context(|| format!("exports.{source} directory {}", path.display()))?;
            ensure!(
                real.is_dir(),
                "exports.{source} destination {} is not a directory",
                path.display()
            );
            if redacted {
                public.push(real);
            } else {
                private.push(real);
            }
        }
    }
    // Both variants share file names, and a public tree is usually served
    // with everything below it.
    for path in &private {
        ensure!(
            !public.iter().any(|served| path.starts_with(served)),
            "unfiltered export directory {} must be outside every filtered export directory",
            path.display()
        );
    }
    Ok(())
}

/// Report the serial published before a restart or a change of `config`.
pub fn restore(store: &Store, source: &str, config: &Config) {
    let serial = config.targets().next().and_then(|(directory, _)| {
        match published(&directory.join(serial_name(source))) {
            Published::Serial(serial) => Some(serial),
            _ => None,
        }
    });
    store.set_export_serial(source, serial);
}

/// Keep the original cadence, skipping every expiry spent waiting for
/// admission, validation data or the export itself.
fn next_export(previous: Instant, now: Instant, interval_seconds: u64) -> Instant {
    let elapsed = now.duration_since(previous).as_secs();
    previous + Duration::from_secs((elapsed / interval_seconds + 1) * interval_seconds)
}

pub async fn run(
    store: Arc<Store>,
    source: String,
    config: Config,
    admission: Arc<Semaphore>,
    mut shutdown: watch::Receiver<bool>,
) -> Result<()> {
    let mut next = Instant::now();
    loop {
        tokio::select! {
            biased;
            _ = shutdown.wait_for(|stopped| *stopped) => return Ok(()),
            _ = tokio::time::sleep_until(next) => {}
        }
        // One scan and compression at a time, whatever the number of sources.
        let mut warned = false;
        let _permit = loop {
            if store.export_ready(&source) {
                let permit = tokio::select! {
                    biased;
                    _ = shutdown.wait_for(|stopped| *stopped) => return Ok(()),
                    permit = admission.acquire() => permit.context("export admission closed")?,
                };
                // The view may have expired behind another source's export.
                if store.export_ready(&source) {
                    break permit;
                }
            }
            if !warned {
                tracing::warn!(%source, "RPSL export waiting for current RPKI data; previous files kept");
                warned = true;
            }
            tokio::select! {
                biased;
                _ = shutdown.wait_for(|stopped| *stopped) => return Ok(()),
                _ = tokio::time::sleep(RPKI_POLL) => {}
            }
        };
        // Minutes of reading for a large source; never on a query worker.
        let job = {
            let (store, source) = (store.clone(), source.clone());
            let (config, shutdown) = (config.clone(), shutdown.clone());
            crate::runtime::dedicated("rirrd-export", move || {
                export(&store, &source, &config, &|| stopped(&shutdown))
            })
        };
        if job.await.is_err() {
            tracing::warn!(%source, "RPSL export thread ended early; retrying at the next interval");
        }
        next = next_export(next, Instant::now(), config.interval_seconds);
    }
}

/// Write every variant of one source from the same registry and RPKI view.
fn export(store: &Store, source: &str, config: &Config, stopped: &dyn Fn() -> bool) {
    let view = match store.export_view(source) {
        Ok(view) => view,
        Err(error) => {
            tracing::warn!(%source, error = %format!("{error:#}"), "RPSL export failed; retrying at the next interval");
            return;
        }
    };
    for (index, (directory, redacted)) in config.targets().enumerate() {
        let started = Instant::now();
        let space = Space {
            directory,
            reserve: config.min_free_bytes,
            step: SPACE_STEP,
            available: &|path| fs2::available_space(path),
        };
        let outcome = publish(store, &view, source, redacted, &space, stopped);
        let directory = directory.display();
        match outcome {
            Ok(Some(report)) => {
                if index == 0 {
                    store.set_export_serial(source, report.serial);
                }
                tracing::info!(%source, %directory, redacted, objects = report.objects, hidden = report.hidden, serial = report.serial, elapsed_seconds = started.elapsed().as_secs_f64(), "RPSL export published");
            }
            Ok(None) => {
                tracing::info!(%source, %directory, "RPSL export skipped; source has no objects yet")
            }
            Err(_) if stopped() => return,
            Err(error) => {
                tracing::warn!(%source, %directory, error = %format!("{error:#}"), "RPSL export failed; retrying at the next interval")
            }
        }
    }
}

fn data_name(source: &str) -> String {
    format!("{}.db.gz", source.to_ascii_lowercase())
}

fn serial_name(source: &str) -> String {
    format!("{source}.CURRENTSERIAL")
}

/// What an existing serial file claims about the data beside it.
enum Published {
    Missing,
    Serial(u64),
    Unreadable,
}

fn published(path: &Path) -> Published {
    let mut text = String::new();
    match File::open(path).and_then(|file| file.take(64).read_to_string(&mut text)) {
        Ok(_) => text
            .trim()
            .parse()
            .map_or(Published::Unreadable, Published::Serial),
        Err(error) if error.kind() == ErrorKind::NotFound => Published::Missing,
        Err(_) => Published::Unreadable,
    }
}

pub(crate) const SPACE_STEP: u64 = 16 * 1024 * 1024;

pub(crate) struct Space<'a> {
    pub(crate) directory: &'a Path,
    pub(crate) reserve: u64,
    /// Output written between two looks at the free space.
    pub(crate) step: u64,
    pub(crate) available: &'a dyn Fn(&Path) -> io::Result<u64>,
}

impl Space<'_> {
    /// Refuse the next `bytes` when they would cut into the reserve.
    pub(crate) fn require(&self, bytes: u64) -> io::Result<()> {
        let free = (self.available)(self.directory)?;
        if free < self.reserve.saturating_add(bytes) {
            return Err(io::Error::new(
                ErrorKind::StorageFull,
                format!(
                    "{free} bytes free; the next {bytes} would cut into min_free_bytes = {}",
                    self.reserve
                ),
            ));
        }
        Ok(())
    }
}

/// Checks the free space again for every step of output.
pub(crate) struct Metered<'a, W> {
    output: W,
    space: &'a Space<'a>,
    allowed: u64,
}

impl<'a, W: Write> Metered<'a, W> {
    pub(crate) fn new(output: W, space: &'a Space<'a>) -> Self {
        Self {
            output,
            space,
            allowed: 0,
        }
    }
}

impl<W: Write> Write for Metered<'_, W> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if self.allowed == 0 {
            self.space.require(self.space.step)?;
            self.allowed = self.space.step;
        }
        let end = usize::try_from(self.allowed).map_or(bytes.len(), |left| left.min(bytes.len()));
        let written = self.output.write(&bytes[..end])?;
        self.allowed -= written as u64;
        Ok(written)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.output.flush()
    }
}

/// Export the visible objects of a pinned view with the serial of that view.
/// `None` when the source has neither objects nor a serial.
fn publish(
    store: &Store,
    view: &QueryView,
    source: &str,
    redacted: bool,
    space: &Space<'_>,
    stopped: &dyn Fn() -> bool,
) -> Result<Option<VisibleExport>> {
    let directory = space.directory;
    let name = data_name(source);
    let data = stage(directory, &name)?;
    // The new copy exists beside the old one, and is likely as large.
    let previous = fs::metadata(directory.join(&name)).map_or(0, |file| file.len());
    space
        .require(previous.max(space.step))
        .context("not enough free space to start")?;
    let check = || {
        ensure!(!stopped(), "export cancelled");
        Ok(())
    };
    let report = {
        let mut gzip = GzEncoder::new(
            BufWriter::with_capacity(256 * 1024, Metered::new(data.as_file(), space)),
            Compression::default(),
        );
        let report = store.export_visible(view, source, redacted, &mut gzip, &check)?;
        if report.objects + report.hidden == 0 && report.serial.is_none() {
            return Ok(None);
        }
        gzip.write_all(b"# EOF\n")?;
        gzip.finish()
            .and_then(|mut file| file.flush())
            .context("writing export")?;
        report
    };
    seal(data.as_file(), redacted)?;
    check()?;
    install(directory, source, data, report.serial, redacted, |_| Ok(()))?;
    Ok(Some(report))
}

/// A fixed name, so the next attempt reclaims the space of a killed one. The
/// database lock already limits a registry to one exporting process.
fn stage(directory: &Path, name: &str) -> Result<NamedTempFile> {
    let name = format!(".{name}.partial");
    if let Err(error) = fs::remove_file(directory.join(&name))
        && error.kind() != ErrorKind::NotFound
    {
        return Err(error).context("removing an interrupted export");
    }
    tempfile::Builder::new()
        .prefix(&name)
        .rand_bytes(0)
        .tempfile_in(directory)
        .context("creating export temporary file")
}

fn seal(file: &File, redacted: bool) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = if redacted { 0o644 } else { 0o640 };
        file.set_permissions(fs::Permissions::from_mode(mode))?;
    }
    #[cfg(not(unix))]
    let _ = redacted;
    file.sync_all().context("syncing export")
}

fn sync_directory(path: &Path) -> Result<()> {
    #[cfg(unix)]
    File::open(path)?
        .sync_all()
        .context("syncing export directory")?;
    #[cfg(not(unix))]
    let _ = path;
    Ok(())
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum Step {
    SerialWithdrawn,
    DataReplaced,
    SerialReplaced,
}

/// Replace both files so that an interruption at any point leaves a serial no
/// newer than the data. A mirror then replays changes it already has, instead
/// of missing some. Each step is durable before the next one starts.
fn install(
    directory: &Path,
    source: &str,
    data: NamedTempFile,
    serial: Option<u64>,
    redacted: bool,
    mut done: impl FnMut(Step) -> Result<()>,
) -> Result<()> {
    let name = serial_name(source);
    let path = directory.join(&name);
    // Written first: a full disk must not leave only half of the pair updated.
    let staged = serial
        .map(|serial| -> Result<_> {
            let mut file = stage(directory, &name)?;
            writeln!(file, "{serial}")?;
            seal(file.as_file(), redacted)?;
            Ok(file)
        })
        .transpose()?;
    let keep = match published(&path) {
        Published::Missing => true,
        Published::Serial(old) => serial.is_some_and(|new| old <= new),
        Published::Unreadable => false,
    };
    if !keep {
        // The source was reloaded at a lower serial or lost its serial.
        fs::remove_file(&path).context("withdrawing the previous export serial")?;
        sync_directory(directory)?;
        done(Step::SerialWithdrawn)?;
    }
    data.persist(directory.join(data_name(source)))
        .context("publishing export")?;
    sync_directory(directory)?;
    done(Step::DataReplaced)?;
    if let Some(file) = staged {
        file.persist(path).context("publishing export serial")?;
        sync_directory(directory)?;
        done(Step::SerialReplaced)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;

    use flate2::read::GzDecoder;

    use super::*;

    const HASH: &str = "BCRYPT-PW $2b$04$abcdefghijklmnopqrstuuABCDEFGHIJKLMNOPQRSTUVWXYZ01234";

    fn unpack(path: &Path) -> String {
        let mut text = String::new();
        GzDecoder::new(File::open(path).unwrap())
            .read_to_string(&mut text)
            .unwrap();
        text
    }

    fn names(directory: &Path) -> Vec<String> {
        let mut names: Vec<_> = fs::read_dir(directory)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().into_string().unwrap())
            .collect();
        names.sort_unstable();
        names
    }

    fn authority(directory: &Path) -> Result<Store> {
        let store = Store::open(&directory.join("registry.redb"))?;
        load(&store, "AS64496", 40)?;
        Ok(store)
    }

    fn run_once(
        store: &Store,
        source: &str,
        directory: &Path,
        redacted: bool,
        stopped: &dyn Fn() -> bool,
    ) -> Result<Option<VisibleExport>> {
        let space = Space {
            directory,
            reserve: 0,
            step: SPACE_STEP,
            available: &|_| Ok(u64::MAX),
        };
        let view = store.export_view(source)?;
        publish(store, &view, source, redacted, &space, stopped)
    }

    fn load(store: &Store, asn: &str, floor: u64) -> Result<()> {
        let objects = [
            format!("mntner: TEST-MNT\nauth: {HASH}\nmnt-by: TEST-MNT\nsource: TEST\n"),
            format!("aut-num: {asn}\nsource: TEST\n"),
        ];
        let objects = objects.map(|text| crate::rpsl::parse(&text).map_err(anyhow::Error::msg));
        store.replace_authoritative_source("TEST", objects, Some(floor))?;
        Ok(())
    }

    fn config(text: &str) -> Result<BTreeMap<String, Config>> {
        let exports = toml::from_str(text)?;
        validate(&exports, &["TEST".into(), "OTHER".into()])?;
        Ok(exports)
    }

    #[test]
    fn settings_are_explicit_and_keep_private_files_out_of_public_trees() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let public = dir.path().join("public");
        let private = dir.path().join("private");
        fs::create_dir_all(public.join("inner"))?;
        fs::create_dir(&private)?;
        let exports = config(&format!("[TEST]\ndestination = {public:?}\n"))?;
        assert_eq!(exports["TEST"].interval_seconds, 3600);
        assert!(exports["TEST"].destination_unfiltered.is_none());
        check_directories(&exports)?;
        for text in [
            "[TEST]\n",
            "[TEST]\ndestination = \"relative\"\n",
            "[MISSING]\ndestination = \"/tmp\"\n",
            "[TEST]\ndestination = \"/tmp\"\ninterval_seconds = 0\n",
            "[TEST]\ndestination = \"/tmp\"\nmin_free_bytes = 0\n",
            "[TEST]\ndestination = \"/tmp\"\nexport_timer = 60\n",
        ] {
            assert!(config(text).is_err(), "accepted {text}");
        }
        let pair = |filtered: &Path, unfiltered: &Path| {
            let text = format!(
                "[TEST]\ndestination = {filtered:?}\n[OTHER]\ndestination_unfiltered = {unfiltered:?}\n"
            );
            check_directories(&config(&text).unwrap())
        };
        pair(&public, &private)?;
        assert!(pair(&public, &public).is_err());
        assert!(pair(&public, &public.join("inner")).is_err());
        assert!(pair(&public, &dir.path().join("absent")).is_err());
        fs::write(dir.path().join("file"), "")?;
        assert!(pair(&public, &dir.path().join("file")).is_err());
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(&public, dir.path().join("link"))?;
            assert!(pair(&public, &dir.path().join("link")).is_err());
        }
        Ok(())
    }

    #[test]
    fn variants_differ_only_in_credentials_and_carry_the_snapshot_serial() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let store = authority(dir.path())?;
        let public = tempfile::tempdir()?;
        let private = tempfile::tempdir()?;
        for (directory, redacted) in [(&public, true), (&private, false)] {
            // Left behind by a killed process.
            fs::write(directory.path().join(".test.db.gz.partial"), "junk")?;
            let report = run_once(&store, "TEST", directory.path(), redacted, &|| false)?.unwrap();
            assert_eq!(report.objects, 2);
            assert_eq!(report.serial, store.source_local_serial("TEST")?);
            assert_eq!(
                names(directory.path()),
                ["TEST.CURRENTSERIAL", "test.db.gz"]
            );
            let text = unpack(&directory.path().join("test.db.gz"));
            assert_eq!(text.contains(HASH), !redacted);
            assert_eq!(text.contains("auth:"), !redacted);
            assert!(text.contains("aut-num: AS64496\n"));
            assert!(text.ends_with("\n\n# EOF\n"));
            assert_eq!(
                fs::read_to_string(directory.path().join("TEST.CURRENTSERIAL"))?,
                format!("{}\n", report.serial.unwrap())
            );
            #[cfg(unix)]
            for name in names(directory.path()) {
                use std::os::unix::fs::PermissionsExt;
                let mode = fs::metadata(directory.path().join(name))?
                    .permissions()
                    .mode();
                assert_eq!(mode & 0o777, if redacted { 0o644 } else { 0o640 });
            }
        }
        // The published file loads through the ordinary importer.
        let objects: Vec<_> = crate::import::snapshot(&private.path().join("test.db.gz"), 1 << 20)?
            .collect::<Result<_>>()?;
        assert_eq!(objects.len(), 2);

        let restarted = Store::open(&dir.path().join("restarted.redb"))?;
        assert_eq!(restarted.export_serial("TEST"), None);
        let exports = config(&format!("[TEST]\ndestination = {:?}\n", public.path()))?;
        restore(&restarted, "TEST", &exports["TEST"]);
        assert_eq!(
            restarted.export_serial("TEST"),
            store.source_local_serial("TEST")?
        );
        Ok(())
    }

    #[test]
    fn an_interruption_never_leaves_a_serial_newer_than_the_data() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let store = authority(dir.path())?;
        let output = tempfile::tempdir()?;
        let path = output.path();
        let staged = |asn: &str| -> Result<NamedTempFile> {
            let data = stage(path, "test.db.gz")?;
            let mut gzip = GzEncoder::new(data.as_file(), Compression::fast());
            gzip.write_all(asn.as_bytes())?;
            gzip.finish()?;
            Ok(data)
        };
        let serial = || match published(&path.join("TEST.CURRENTSERIAL")) {
            Published::Serial(serial) => Some(serial),
            _ => None,
        };
        // The data names the serial it was taken at.
        let data = || unpack(&path.join("test.db.gz")).parse::<u64>().unwrap();
        for (old, new, stop, left) in [
            (5, Some(9), Step::DataReplaced, (Some(5), 9)),
            (5, Some(9), Step::SerialReplaced, (Some(9), 9)),
            (5, Some(5), Step::DataReplaced, (Some(5), 5)),
            // A restored registry can continue at a lower serial.
            (9, Some(5), Step::SerialWithdrawn, (None, 9)),
            (9, Some(5), Step::DataReplaced, (None, 5)),
            (9, Some(5), Step::SerialReplaced, (Some(5), 5)),
            (9, None, Step::SerialWithdrawn, (None, 9)),
            (9, None, Step::DataReplaced, (None, 0)),
        ] {
            install(
                path,
                "TEST",
                staged(&old.to_string())?,
                Some(old),
                true,
                |_| Ok(()),
            )?;
            let next = staged(&new.unwrap_or(0).to_string())?;
            let result = install(path, "TEST", next, new, true, |step| {
                ensure!(step != stop, "interrupted");
                Ok(())
            });
            assert!(result.is_err(), "{stop:?} was not reached");
            assert_eq!((serial(), data()), left, "{old} to {new:?} at {stop:?}");
            assert!(serial().is_none_or(|serial| serial <= data()));
        }
        // The next complete export repairs whatever was left.
        run_once(&store, "TEST", path, true, &|| false)?;
        assert_eq!(serial(), store.source_local_serial("TEST")?);
        Ok(())
    }

    #[test]
    fn a_write_during_an_export_stays_out_of_its_data_and_serial() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let store = authority(dir.path())?;
        let before = store.source_local_serial("TEST")?;
        let output = tempfile::tempdir()?;
        let written = Cell::new(false);
        // Polled before every object, so this commits in the middle of the scan.
        let report = run_once(&store, "TEST", output.path(), true, &|| {
            if !written.replace(true) {
                load(&store, "AS64497", 80).unwrap();
            }
            false
        })?
        .unwrap();
        assert!(store.source_local_serial("TEST")? > before);
        assert_eq!(report.serial, before);
        let text = unpack(&output.path().join("test.db.gz"));
        assert!(text.contains("AS64496") && !text.contains("AS64497"));
        Ok(())
    }

    #[test]
    fn cancelled_and_empty_exports_leave_the_directory_alone() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let store = authority(dir.path())?;
        let output = tempfile::tempdir()?;
        let polls = Cell::new(0);
        let cancelled = run_once(&store, "TEST", output.path(), true, &|| {
            polls.set(polls.get() + 1);
            polls.get() > 2
        });
        assert!(cancelled.is_err());
        assert_eq!(polls.get(), 3);
        assert!(run_once(&store, "OTHER", output.path(), true, &|| false)?.is_none());
        assert!(names(output.path()).is_empty());
        Ok(())
    }

    /// Bodies no two of which compress into each other.
    fn bulky(store: &Store, seed: u64) -> Result<()> {
        let mut state = seed;
        let objects = (0..500).map(|index| {
            let mut text = format!("aut-num: AS{}\nremarks: ", 100_000 + index);
            for _ in 0..200 {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                text.push_str(&format!("{state:016x}"));
            }
            text.push_str("\nsource: TEST\n");
            crate::rpsl::parse_snapshot(&text).map_err(anyhow::Error::msg)
        });
        store.replace_source("TEST", objects)?;
        Ok(())
    }

    #[test]
    fn low_space_stops_an_export_before_the_reserve_and_keeps_the_previous_files() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let store = Store::open(&dir.path().join("registry.redb"))?;
        bulky(&store, 1)?;
        let output = tempfile::tempdir()?;
        let data = output.path().join("test.db.gz");
        // The output takes more than one step and less than two.
        const STEP: u64 = 600_000;
        let looks = Cell::new(0);
        let attempt = |start: u64, taken: u64| {
            looks.set(0);
            // Another process fills the disk between two looks.
            let available = |_: &Path| {
                looks.set(looks.get() + 1);
                Ok(start.saturating_sub(taken * (looks.get() - 1)))
            };
            let space = Space {
                directory: output.path(),
                reserve: 1000,
                step: STEP,
                available: &available,
            };
            let view = store.export_view("TEST")?;
            publish(&store, &view, "TEST", true, &space, &|| false)
        };
        // The first export has nothing to compare with and needs one step.
        assert!(attempt(1000 + STEP - 1, 0).is_err());
        assert_eq!(looks.get(), 1);
        assert!(names(output.path()).is_empty());
        assert_eq!(attempt(1000 + STEP, 0)?.unwrap().objects, 500);
        // More than one step of output, so the space was looked at again.
        let size = fs::metadata(&data)?.len();
        assert!(size > STEP && looks.get() == 3, "{size}");
        let kept = fs::read(&data)?;

        bulky(&store, 2)?;
        // Room for a step, but not for another copy of this size.
        assert!(attempt(1000 + size - 1, 0).is_err());
        assert_eq!(looks.get(), 1);
        // Enough at the start, and gone while writing.
        let error = attempt(1000 + size, (size - STEP) / 2 + 1).err().unwrap();
        // Dropping the buffered writer may look once more.
        assert!(looks.get() >= 3);
        assert!(format!("{error:#}").contains("min_free_bytes"), "{error:#}");
        assert_eq!(names(output.path()), ["test.db.gz"]);
        assert!(fs::read(&data)? == kept);
        attempt(1000 + size, 0)?.unwrap();
        assert!(fs::read(&data)? != kept);
        Ok(())
    }

    fn validator(directory: &Path, origin: u32) -> Result<Arc<crate::rpki::Snapshot>> {
        let path = directory.join("roas.json");
        let built = time::OffsetDateTime::now_utc()
            .format(&time::format_description::well_known::Rfc3339)?;
        fs::write(
            &path,
            serde_json::to_vec(&serde_json::json!({
                "metadata":{"buildtime":built},
                "roas":[{"asn":origin,"prefix":"192.0.2.0/24","maxLength":24,"ta":"test"}]
            }))?,
        )?;
        let config = toml::from_str(&format!("export = {path:?}"))?;
        Ok(Arc::new(crate::rpki::read_snapshot(&config)?))
    }

    #[tokio::test]
    async fn exports_hide_what_queries_hide_and_wait_for_validation() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let settings = format!(
            "database = {:?}\nsources = [\"HIGH\", \"TEST\", \"RAW\"]\nlisten = \"127.0.0.1:0\"\nmax_connections = 4\nio_timeout_seconds = 5\nmax_snapshot_bytes = 4096\nrpki_excluded_sources = [\"RAW\"]\n[route_object_preference]\nHIGH = 10\nTEST = 0\n[query_scope]\nasns = [\"64500\"]\nexempt_sources = [\"RAW\"]\n",
            dir.path().join("registry.redb")
        );
        let path = dir.path().join("irrd.toml");
        fs::write(&path, settings)?;
        let policy = crate::storage::policy::Policy::load(&crate::config::Config::load(&path)?)?;
        let open = |name: &str, filter| -> Result<Store> {
            let store = Store::open(&dir.path().join(name))?
                .with_rpki(true)
                .with_rpki_filter(filter)
                .with_rpki_excluded(["RAW".to_owned()].into())
                .with_query_policy(policy.clone());
            let load = |source: &str, texts: &[&str]| {
                let objects = texts.iter().map(|text| {
                    crate::rpsl::parse(&format!("{text}\nsource: {source}\n"))
                        .map_err(anyhow::Error::msg)
                });
                store.replace_source(source, objects.collect::<Vec<_>>())
            };
            let objects = [
                "route: 192.0.2.0/24\norigin: AS64496",
                "route: 192.0.2.0/24\norigin: AS64497",
                "route: 198.51.100.0/25\norigin: AS64496",
                "route: 203.0.113.0/24\norigin: AS64496",
                "aut-num: AS64500",
                "mntner: ANY-MNT\nauth: CRYPT-PW secret",
            ];
            load("TEST", &objects)?;
            load("RAW", &objects)?;
            load("HIGH", &["route: 198.51.100.0/24\norigin: AS64498"])?;
            Ok(store)
        };
        let hidden = |text: &str| {
            [
                "192.0.2.0/24\norigin: AS64496",
                "192.0.2.0/24\norigin: AS64497",
                "198.51.100.0/25",
                "203.0.113.0/24",
                "AS64500",
                "ANY-MNT",
            ]
            .map(|item| !text.contains(item))
        };
        let output = tempfile::tempdir()?;
        let check = |store: &Store, source: &str, expected: [bool; 6]| -> Result<()> {
            for redacted in [true, false] {
                let report = run_once(store, source, output.path(), redacted, &|| false)?.unwrap();
                let name = data_name(source);
                let text = unpack(&output.path().join(name));
                assert_eq!(hidden(&text), expected, "{source} {redacted}");
                assert_eq!(text.contains("secret"), !redacted);
                let count = expected.iter().filter(|hidden| **hidden).count() as u64;
                assert_eq!((report.objects, report.hidden), (6 - count, count));
            }
            Ok(())
        };

        // Report-only validation hides nothing, with or without a view.
        let store = open("report.redb", false)?;
        assert!(store.export_ready("TEST"));
        check(&store, "TEST", [false, false, true, false, true, false])?;
        store.publish_rpki(Some(validator(dir.path(), 64497)?));
        check(&store, "TEST", [false, false, true, false, true, false])?;

        let store = Arc::new(open("filter.redb", true)?);
        assert!(!store.export_ready("TEST") && store.export_ready("RAW"));
        check(&store, "RAW", [false; 6])?;
        let kept = fs::read(output.path().join("test.db.gz"))?;
        assert!(run_once(&store, "TEST", output.path(), true, &|| false).is_err());
        // The offline command still copies everything.
        assert_eq!(store.export_source("TEST", io::sink())?, 6);

        let exports = config(&format!(
            "[TEST]\ndestination = {:?}\nmin_free_bytes = 1048576\n",
            output.path()
        ))?;
        let (stop, stopped) = watch::channel(false);
        let worker = tokio::spawn(run(
            store.clone(),
            "TEST".into(),
            exports["TEST"].clone(),
            Arc::new(Semaphore::new(1)),
            stopped,
        ));
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert!(fs::read(output.path().join("test.db.gz"))? == kept);
        // Well before the hourly interval ends.
        store.publish_rpki(Some(validator(dir.path(), 64497)?));
        tokio::time::timeout(Duration::from_secs(60), async {
            while fs::read(output.path().join("test.db.gz")).unwrap() == kept {
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        })
        .await?;
        stop.send(true)?;
        tokio::time::timeout(Duration::from_secs(10), worker).await???;
        let expected = [true, false, true, false, true, false];
        assert_eq!(hidden(&unpack(&output.path().join("test.db.gz"))), expected);
        check(&store, "TEST", expected)?;

        // A pinned view decides the whole export, whatever is loaded meanwhile.
        let view = store.export_view("TEST")?;
        store.publish_rpki(None);
        let space = Space {
            directory: output.path(),
            reserve: 0,
            step: SPACE_STEP,
            available: &|_| Ok(u64::MAX),
        };
        let report = publish(&store, &view, "TEST", true, &space, &|| false)?.unwrap();
        assert_eq!((report.objects, report.hidden), (3, 3));
        Ok(())
    }

    #[test]
    fn slow_exports_skip_missed_ticks_without_drifting() {
        let start = Instant::now();
        for (elapsed_ms, next_seconds) in [(4999, 5), (5000, 10), (17_200, 20)] {
            let end = start + Duration::from_millis(elapsed_ms);
            assert_eq!(
                next_export(start, end, 5),
                start + Duration::from_secs(next_seconds)
            );
        }
    }

    #[tokio::test]
    async fn a_failed_export_is_retried_and_shutdown_ends_the_worker() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let store = Arc::new(authority(dir.path())?);
        let output = dir.path().join("exports");
        let exports = config(&format!(
            "[TEST]\ndestination = {output:?}\ninterval_seconds = 1\nmin_free_bytes = 1048576\n"
        ))?;
        let (stop, stopped) = watch::channel(false);
        // The directory is missing, as with an unmounted disk.
        let worker = tokio::spawn(run(
            store.clone(),
            "TEST".into(),
            exports["TEST"].clone(),
            Arc::new(Semaphore::new(1)),
            stopped,
        ));
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert!(!worker.is_finished());
        assert_eq!(store.export_serial("TEST"), None);
        fs::create_dir(&output)?;
        tokio::time::timeout(Duration::from_secs(30), async {
            while store.export_serial("TEST").is_none() {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await?;
        stop.send(true)?;
        tokio::time::timeout(Duration::from_secs(10), worker).await???;
        assert_eq!(names(&output), ["TEST.CURRENTSERIAL", "test.db.gz"]);
        Ok(())
    }
}
