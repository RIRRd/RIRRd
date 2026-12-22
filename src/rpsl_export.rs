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
    time::{Duration, Instant},
};

use anyhow::{Context, Result, ensure};
use flate2::{Compression, write::GzEncoder};
use serde::Deserialize;
use tempfile::NamedTempFile;
use tokio::{
    sync::{Semaphore, watch},
    time::MissedTickBehavior,
};

use crate::{mirror_worker::stopped, storage::Store};

fn default_interval_seconds() -> u64 {
    3600
}

/// Exports of one source, keyed by its name under `[exports]`.
#[derive(Clone, Deserialize)]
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
}

impl Config {
    /// Directories with whether each receives redacted text. The first one
    /// supplies the reported export serial, at run time and after a restart.
    fn targets(&self) -> impl Iterator<Item = (&Path, bool)> {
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

/// Report the serials published before a restart.
pub fn restore(store: &Store, exports: &BTreeMap<String, Config>) {
    for (source, config) in exports {
        if let Some((directory, _)) = config.targets().next()
            && let Published::Serial(serial) = published(&directory.join(serial_name(source)))
        {
            store.set_export_serial(source, Some(serial));
        }
    }
}

pub async fn run(
    store: Arc<Store>,
    source: String,
    config: Config,
    admission: Arc<Semaphore>,
    mut shutdown: watch::Receiver<bool>,
) -> Result<()> {
    let mut timer = tokio::time::interval(Duration::from_secs(config.interval_seconds));
    // An export which outlasts its interval waits for the next expiry.
    timer.set_missed_tick_behavior(MissedTickBehavior::Skip);
    loop {
        tokio::select! {
            biased;
            _ = shutdown.wait_for(|stopped| *stopped) => return Ok(()),
            _ = timer.tick() => {}
        }
        // One scan and compression at a time, whatever the number of sources.
        let _permit = tokio::select! {
            biased;
            _ = shutdown.wait_for(|stopped| *stopped) => return Ok(()),
            permit = admission.acquire() => permit.context("export admission closed")?,
        };
        for (index, (directory, redacted)) in config.targets().enumerate() {
            let started = Instant::now();
            // Minutes of reading for a large source; never on a query worker.
            let job = {
                let (store, source) = (store.clone(), source.clone());
                let (directory, shutdown) = (directory.to_owned(), shutdown.clone());
                crate::runtime::dedicated("rirrd-export", move || {
                    publish(&store, &source, &directory, redacted, &|| {
                        stopped(&shutdown)
                    })
                })
            };
            let outcome = job
                .await
                .unwrap_or_else(|_| Err(anyhow::anyhow!("export thread ended without a result")));
            let directory = directory.display();
            match outcome {
                Ok(Some(report)) => {
                    if index == 0 {
                        store.set_export_serial(&source, report.serial);
                    }
                    tracing::info!(%source, %directory, redacted, objects = report.objects, serial = report.serial, elapsed_seconds = started.elapsed().as_secs_f64(), "RPSL export published");
                }
                Ok(None) => {
                    tracing::info!(%source, %directory, "RPSL export skipped; source has no objects yet")
                }
                Err(_) if stopped(&shutdown) => return Ok(()),
                Err(error) => {
                    tracing::warn!(%source, %directory, error = %format!("{error:#}"), "RPSL export failed; retrying at the next interval")
                }
            }
        }
    }
}

struct Report {
    objects: u64,
    serial: Option<u64>,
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

/// Stops a snapshot scan at its next object.
struct Cancellable<'a, W> {
    output: W,
    stopped: &'a dyn Fn() -> bool,
}

impl<W: Write> Write for Cancellable<'_, W> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if (self.stopped)() {
            return Err(io::Error::other("export cancelled"));
        }
        self.output.write(bytes)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.output.flush()
    }
}

/// Export one committed snapshot with the serial read from that snapshot.
/// `None` when the source has neither objects nor a serial.
fn publish(
    store: &Store,
    source: &str,
    directory: &Path,
    redacted: bool,
    stopped: &dyn Fn() -> bool,
) -> Result<Option<Report>> {
    let data = stage(directory, &data_name(source))?;
    let (objects, serial) = {
        let gzip = GzEncoder::new(
            BufWriter::with_capacity(256 * 1024, data.as_file()),
            Compression::default(),
        );
        let mut output = Cancellable {
            output: gzip,
            stopped,
        };
        let (objects, serial) = store.export_snapshot(source, redacted, &mut output)?;
        if objects == 0 && serial.is_none() {
            return Ok(None);
        }
        output.write_all(b"# EOF\n")?;
        let Cancellable { output: gzip, .. } = output;
        gzip.finish()
            .and_then(|mut file| file.flush())
            .context("writing export")?;
        (objects, serial)
    };
    seal(data.as_file(), redacted)?;
    ensure!(!stopped(), "export cancelled");
    install(directory, source, data, serial, redacted, |_| Ok(()))?;
    Ok(Some(Report { objects, serial }))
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
            let report = publish(&store, "TEST", directory.path(), redacted, &|| false)?.unwrap();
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
        restore(&restarted, &exports);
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
        publish(&store, "TEST", path, true, &|| false)?;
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
        // Polled before every write, so this commits in the middle of the scan.
        let report = publish(&store, "TEST", output.path(), true, &|| {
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
        let cancelled = publish(&store, "TEST", output.path(), true, &|| {
            polls.set(polls.get() + 1);
            polls.get() > 2
        });
        assert!(cancelled.is_err());
        assert_eq!(polls.get(), 3);
        assert!(publish(&store, "OTHER", output.path(), true, &|| false)?.is_none());
        assert!(names(output.path()).is_empty());
        Ok(())
    }

    #[tokio::test]
    async fn a_failed_export_is_retried_and_shutdown_ends_the_worker() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let store = Arc::new(authority(dir.path())?);
        let output = dir.path().join("exports");
        let exports = config(&format!(
            "[TEST]\ndestination = {output:?}\ninterval_seconds = 1\n"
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
