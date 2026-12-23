//! Scheduled, authenticated NRTMv4. A single admitted pull owns a dedicated
//! thread through verification and publication. Slow HTTPS or a large snapshot
//! therefore cannot occupy the blocking pool used by short registry queries.

use std::{sync::Arc, time::Duration};

use anyhow::{Context, Result, ensure};
use tokio::{
    runtime::Handle,
    sync::{Semaphore, oneshot, watch},
};

use super::{RetryBackoff, Status, stopped, timestamp};
use crate::{
    config::Mirror4Config,
    nrtm4::FileReference,
    nrtm4_apply::{self, Mode, Prepared},
    nrtm4_remote::Fetcher,
    storage::Store,
};

pub(crate) fn validate_start(store: &Store, source: &str, config: &Mirror4Config) -> Result<()> {
    ensure!(
        store.source_serial(source)?.is_none() && store.source_local_serial(source)?.is_none(),
        "scheduled NRTMv4 source {source} has a conflicting NRTMv3 or authoritative serial"
    );
    ensure!(
        store.nrtm4_state(source)?.is_some() || config.bootstrap.is_some(),
        "scheduled NRTMv4 source {source} needs an independently trusted public_key for the first sync"
    );
    Ok(())
}

pub(crate) async fn run(
    store: Arc<Store>,
    source: String,
    config: Mirror4Config,
    max_bytes: u64,
    request_timeout: Duration,
    admission: Arc<Semaphore>,
    shutdown: watch::Receiver<bool>,
) -> Result<()> {
    let worker = Worker {
        source,
        config,
        max_bytes,
    };
    worker
        .schedule(
            store,
            admission,
            shutdown,
            move |worker, store, shutdown| {
                // Create a fresh overall deadline after admission, not while queued.
                let fetcher = Fetcher::new(
                    &worker.config.notification_url,
                    request_timeout,
                    Duration::from_secs(worker.config.timeout_seconds),
                )?
                .with_shutdown(shutdown.clone());
                #[cfg(test)]
                let fetcher = {
                    let mut fetcher = fetcher;
                    fetcher.loopback_tls_fixture = worker.config.loopback_tls_fixture;
                    fetcher
                };
                let compact = fetcher
                    .notification()
                    .context("fetching signed notification")?;
                worker.prepare(store, shutdown, &compact, |reference, remaining| {
                    fetcher.file(reference, remaining)
                })
            },
        )
        .await
}

struct Worker {
    source: String,
    config: Mirror4Config,
    max_bytes: u64,
}

impl Worker {
    fn prepare(
        &self,
        store: &Store,
        shutdown: &watch::Receiver<bool>,
        compact: &[u8],
        fetch: impl FnMut(&FileReference, u64) -> Result<Box<dyn std::io::Read>>,
    ) -> Result<Prepared> {
        ensure!(!stopped(shutdown), "NRTMv4 pull cancelled");
        nrtm4_apply::prepare_with_files(
            store,
            &self.source,
            compact,
            self.config.bootstrap.as_deref(),
            self.max_bytes,
            Mode::Scheduled {
                shutdown: shutdown.clone(),
                max_files: self.config.max_files,
            },
            fetch,
        )
    }

    fn publish(
        &self,
        store: &Store,
        staged: Prepared,
        mut shutdown: watch::Receiver<bool>,
        runtime: &Handle,
    ) -> Result<(u64, String)> {
        let Prepared {
            expected,
            next,
            replace,
            staged,
        } = staged;
        ensure!(next.source == self.source, "NRTMv4 source mismatch");
        ensure!(!stopped(&shutdown), "NRTMv4 pull cancelled");
        // A bit-for-bit unchanged signed plan needs neither the writer lock
        // nor a new database generation. A new timestamp or key still commits.
        if expected.as_ref() != Some(&next) {
            let guard = runtime
                .block_on(async {
                    tokio::select! {
                        biased;
                        _ = shutdown.wait_for(|stop| *stop) => None,
                        guard = store.query_gate().clone().write_owned() => Some(guard),
                    }
                })
                .context("NRTMv4 writer admission cancelled")?;
            store.apply_nrtm4_with_guard(
                expected.as_ref(),
                &next,
                replace,
                staged,
                &guard,
                || !stopped(&shutdown),
            )?;
        }
        Ok((next.version, next.session_id))
    }

    async fn schedule<F>(
        self,
        store: Arc<Store>,
        admission: Arc<Semaphore>,
        mut shutdown: watch::Receiver<bool>,
        fetch: F,
    ) -> Result<()>
    where
        F: Fn(&Self, &Store, &watch::Receiver<bool>) -> Result<Prepared> + Send + Sync + 'static,
    {
        let interval = Duration::from_secs(self.config.interval_seconds);
        let source = self.source.clone();
        let mut backoff = RetryBackoff::for_peer(&source, &self.config.notification_url);
        let committed = store.nrtm4_state(&source)?;
        let mut status = Status {
            state: "starting",
            checked_at_unix_seconds: timestamp(),
            last_success_unix_seconds: None,
            serial: committed.as_ref().map(|state| state.version),
            nrtm4_session_id: committed.map(|state| state.session_id),
            interval_seconds: self.config.interval_seconds,
            object_class_filter: Vec::new(),
            transport_authenticated: true,
            consecutive_failures: 0,
            next_retry_unix_seconds: None,
            last_error: None,
        };
        store.set_mirror_status(source.clone(), status.clone());
        let worker = Arc::new(self);
        let fetch = Arc::new(fetch);
        while !stopped(&shutdown) {
            let permit = tokio::select! {
                biased;
                _ = shutdown.wait_for(|stop| *stop) => break,
                permit = admission.clone().acquire_owned() => permit.context("NRTMv4 admission closed")?,
            };
            let (done, result) = oneshot::channel();
            let runtime = Handle::current();
            let poll = {
                let worker = worker.clone();
                let store = store.clone();
                let signal = shutdown.clone();
                let fetch = fetch.clone();
                std::thread::Builder::new()
                    .name("rirrd-nrtm4".into())
                    .spawn(move || {
                        let result = fetch(&worker, &store, &signal)
                            .context("download or signed plan rejected")
                            .and_then(|plan| {
                                worker
                                    .publish(&store, plan, signal, &runtime)
                                    .context("atomic publication rejected")
                            });
                        let _ = done.send(result);
                        drop(permit);
                    })
            };
            let result = match poll {
                Ok(thread) => {
                    // Await even on shutdown: the synchronous worker owns
                    // staged files and may be finishing a durable commit.
                    let outcome = result.await;
                    thread
                        .join()
                        .map_err(|_| anyhow::anyhow!("NRTMv4 worker panicked"))?;
                    outcome.context("NRTMv4 worker stopped unexpectedly")?
                }
                Err(error) => Err(anyhow::Error::new(error).context("starting NRTMv4 worker")),
            };
            if stopped(&shutdown) {
                break;
            }
            let wait = backoff.delay(result.is_err(), interval);
            status.checked_at_unix_seconds = timestamp();
            status.next_retry_unix_seconds = Some(
                status
                    .checked_at_unix_seconds
                    .saturating_add(wait.as_secs()),
            );
            status.consecutive_failures = backoff.failures;
            match result {
                Ok((version, session)) => {
                    if status.serial != Some(version)
                        || status.nrtm4_session_id.as_ref() != Some(&session)
                    {
                        tracing::info!(%source, version, "scheduled NRTMv4 mirror advanced");
                    }
                    status.serial = Some(version);
                    status.nrtm4_session_id = Some(session);
                    status.state = "following";
                    status.last_success_unix_seconds = Some(status.checked_at_unix_seconds);
                }
                Err(error) => {
                    // Only our fixed outer context is logged. Do not disclose
                    // endpoint URLs, key contents or untrusted record text.
                    tracing::warn!(%source, reason=%error, failures=backoff.failures,
                        retry_seconds=wait.as_secs_f64(), "scheduled NRTMv4 mirror failed; backing off");
                    status.state = "error";
                }
            }
            store.set_mirror_status(source.clone(), status.clone());
            tokio::select! {
                biased;
                _ = shutdown.wait_for(|stop| *stop) => break,
                _ = tokio::time::sleep(wait) => {}
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
    use p256::{
        ecdsa::{Signature, SigningKey, signature::Signer},
        pkcs8::{EncodePublicKey, LineEnding},
    };
    use serde_json::json;
    use sha2::{Digest, Sha256};
    use std::{
        fs,
        io::{BufRead, BufReader, Write},
        net::{TcpListener, TcpStream},
        sync::atomic::{AtomicUsize, Ordering},
    };
    use tokio::time::{sleep, timeout};

    const SESSION: &str = "52bfd73d-3309-43ee-93c7-3d28698284f0";
    const SOURCE: &str = "TEST";
    const BUDGET: u64 = 4096;

    fn key(seed: u8) -> SigningKey {
        SigningKey::from_slice(&[seed; 32]).unwrap()
    }

    fn public(seed: u8) -> String {
        key(seed)
            .verifying_key()
            .to_public_key_pem(LineEnding::LF)
            .unwrap()
    }

    fn worker(bootstrap: Option<u8>) -> Worker {
        Worker {
            source: SOURCE.to_owned(),
            max_bytes: BUDGET,
            config: Mirror4Config {
                notification_url: "https://peer.example.invalid/notification.jose".to_owned(),
                public_key: None,
                loopback_tls_fixture: false,
                bootstrap: bootstrap.map(|seed| public(seed).into_bytes()),
                interval_seconds: 1,
                timeout_seconds: 60,
                max_files: crate::nrtm4_apply::DEFAULT_REMOTE_FILES,
            },
        }
    }

    /// Only the wire transport is substituted. Verification, staging, writer
    /// admission, retry logic, status and the registry transaction are real.
    struct Fixture {
        compact: Vec<u8>,
        files: Vec<Vec<u8>>,
    }

    impl Fixture {
        fn signed(version: u64, signer: u8) -> Self {
            Self::signed_with_encoding(version, signer, false)
        }

        fn signed_with_encoding(version: u64, signer: u8, gzip: bool) -> Self {
            Self::build(1, version, signer, gzip)
        }

        /// Deltas always start at version 2. A later `snapshot` version takes
        /// the first file slot, as a publisher that refreshed its snapshot.
        fn build(snapshot: u64, version: u64, signer: u8, gzip: bool) -> Self {
            Self::build_with(snapshot, version, signer, gzip, None)
        }

        /// As `build`. The delta at `malformed` carries a record that is not
        /// RPSL, under a hash and signature that are both valid.
        fn build_with(
            snapshot: u64,
            version: u64,
            signer: u8,
            gzip: bool,
            malformed: Option<u64>,
        ) -> Self {
            let mut files = Vec::new();
            let mut refs = Vec::new();
            for serial in 1..=version {
                let kind = if serial == 1 { "snapshot" } else { "delta" };
                let serial = if serial == 1 { snapshot } else { serial };
                let header = json!({"nrtm_version":4,"source":SOURCE,"type":kind,
                    "session_id":SESSION,"version":serial});
                let mut record =
                    json!({"object":format!("aut-num: AS{}\nsource: TEST\n", 64495+serial)});
                if kind != "snapshot" {
                    record["action"] = json!("add_modify");
                }
                if malformed == Some(serial) {
                    record["object"] = json!("not an RPSL object\n");
                }
                let bytes = format!("\x1e{header}\n\x1e{record}\n").into_bytes();
                let mut url = format!("{kind}-{serial}.json");
                let bytes = if gzip {
                    use flate2::{Compression, write::GzEncoder};
                    let mut encoder = GzEncoder::new(Vec::new(), Compression::fast());
                    encoder.write_all(&bytes).unwrap();
                    url.push_str(".gz");
                    encoder.finish().unwrap()
                } else {
                    bytes
                };
                let digest = Sha256::digest(&bytes)
                    .iter()
                    .map(|n| format!("{n:02x}"))
                    .collect::<String>();
                refs.push(json!({"version":serial, "url":url, "hash":digest}));
                files.push(bytes);
            }
            let now = time::OffsetDateTime::now_utc() - time::Duration::seconds(60);
            let timestamp = format!(
                "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z",
                now.year(),
                u8::from(now.month()),
                now.day(),
                now.hour(),
                now.minute(),
                now.second()
            );
            let mut notification = json!({"nrtm_version":4,"source":SOURCE,"type":"notification",
                "session_id":SESSION,"version":version,"timestamp":timestamp,
                "snapshot":refs[0], "deltas":refs[1..]});
            if version == 1 {
                notification["next_signing_key"] = json!(public(2));
            }
            let body = format!(
                "{}.{}",
                URL_SAFE_NO_PAD.encode(br#"{"alg":"ES256"}"#),
                URL_SAFE_NO_PAD.encode(serde_json::to_vec(&notification).unwrap())
            );
            let signature: Signature = key(signer).sign(body.as_bytes());
            let compact =
                format!("{body}.{}", URL_SAFE_NO_PAD.encode(signature.to_bytes())).into_bytes();
            Self { compact, files }
        }

        fn fetch(
            &self,
            worker: &Worker,
            store: &Store,
            stop: &watch::Receiver<bool>,
            expected: &[u64],
            corrupt: bool,
        ) -> Result<Prepared> {
            self.fetch_damaged(worker, store, stop, expected, |_| corrupt)
        }

        /// As `fetch`, appending bytes to the files whose version `damaged` selects.
        fn fetch_damaged(
            &self,
            worker: &Worker,
            store: &Store,
            stop: &watch::Receiver<bool>,
            expected: &[u64],
            damaged: impl Fn(u64) -> bool,
        ) -> Result<Prepared> {
            let mut received = Vec::new();
            let result = worker.prepare(store, stop, &self.compact, |reference, remaining| {
                received.push(reference.version);
                let slot = if reference.url.starts_with("snapshot") {
                    0
                } else {
                    reference.version as usize - 1
                };
                let mut bytes = self.files[slot].clone();
                ensure!(
                    bytes.len() as u64 <= remaining,
                    "file exceeds remaining budget"
                );
                if damaged(reference.version) {
                    bytes.extend_from_slice(b"corrupt");
                }
                Ok(Box::new(std::io::Cursor::new(bytes)))
            });
            assert_eq!(received, expected);
            result
        }
    }

    fn apply(worker: &Worker, store: &Store, fixture: &Fixture, expected: &[u64]) -> Result<u64> {
        let (_stop, shutdown) = watch::channel(false);
        let prepared = fixture.fetch(worker, store, &shutdown, expected, false)?;
        let replaced = prepared.replace;
        let records = store.apply_nrtm4(
            SOURCE,
            prepared.expected.as_ref(),
            &prepared.next,
            replaced,
            prepared.staged,
        )?;
        assert_eq!(
            store.nrtm4_state(SOURCE)?.unwrap().version,
            prepared.next.version
        );
        Ok(records)
    }

    #[test]
    fn long_delta_chains_bootstrap_and_catch_up_through_one_spool() -> Result<()> {
        let sources = [SOURCE.to_owned()];
        let mut worker = worker(Some(1));
        worker.max_bytes = 1024 * 1024;
        // Signed first: a later plan may not carry an older timestamp.
        let first = Fixture::signed(1, 1);
        let long = Fixture::signed(601, 1);
        let all: Vec<u64> = (1..=601).collect();

        // Bootstrap from a snapshot that is 600 deltas old.
        let dir = tempfile::tempdir()?;
        let store = Store::open(&dir.path().join("registry.redb"))?;
        assert_eq!(apply(&worker, &store, &long, &all)?, 601);
        assert_eq!(store.exact("AS65096", &sources, 1)?.len(), 1);
        assert_eq!(store.verify()?, 601);

        // Catch up 600 deltas after a long outage, without a new snapshot.
        let dir = tempfile::tempdir()?;
        let store = Store::open(&dir.path().join("registry.redb"))?;
        apply(&worker, &store, &first, &[1])?;
        assert_eq!(apply(&worker, &store, &long, &all[1..])?, 600);
        assert_eq!(store.verify()?, 601);

        // The signed chain is still refused beyond the configured count.
        worker.config.max_files = 600;
        let dir = tempfile::tempdir()?;
        let store = Store::open(&dir.path().join("registry.redb"))?;
        let (_stop, shutdown) = watch::channel(false);
        let refused = long.fetch(&worker, &store, &shutdown, &[], false);
        assert!(
            refused
                .err()
                .unwrap()
                .to_string()
                .contains("too many NRTMv4 files")
        );
        Ok(())
    }

    #[test]
    fn a_damaged_file_late_in_a_long_chain_commits_nothing() -> Result<()> {
        let sources = [SOURCE.to_owned()];
        let mut worker = worker(Some(1));
        worker.max_bytes = 1024 * 1024;
        let first = Fixture::signed(1, 1);
        let long = Fixture::signed(601, 1);
        let all: Vec<u64> = (1..=601).collect();
        let (_stop, shutdown) = watch::channel(false);

        // Delta 400 fails its hash after 399 files are already in the spool:
        // the fetch stops there and nothing of the plan is committed.
        let dir = tempfile::tempdir()?;
        let store = Store::open(&dir.path().join("registry.redb"))?;
        let damaged =
            long.fetch_damaged(&worker, &store, &shutdown, &all[..400], |file| file == 400);
        assert!(
            damaged
                .err()
                .unwrap()
                .to_string()
                .contains("hash does not match")
        );
        assert!(store.nrtm4_state(SOURCE)?.is_none());
        assert!(store.exact("AS64496", &sources, 1)?.is_empty());

        // The same during catch-up leaves the committed version in place.
        apply(&worker, &store, &first, &[1])?;
        let damaged =
            long.fetch_damaged(&worker, &store, &shutdown, &all[1..400], |file| file == 400);
        assert!(damaged.is_err());
        assert_eq!(store.nrtm4_state(SOURCE)?.unwrap().version, 1);
        assert!(store.exact("AS64497", &sources, 1)?.is_empty());

        // A record that cannot be parsed, in a late delta whose hash and
        // signature are valid, is met only while the spool is applied. The
        // transaction rolls back the 398 deltas applied before it.
        let malformed = Fixture::build_with(1, 601, 1, false, Some(400));
        let prepared = malformed.fetch(&worker, &store, &shutdown, &all[1..], false)?;
        let replace = prepared.replace;
        let applied = store.apply_nrtm4(
            SOURCE,
            prepared.expected.as_ref(),
            &prepared.next,
            replace,
            prepared.staged,
        );
        let error = format!("{:#}", applied.unwrap_err());
        assert!(error.contains("expected an attribute"), "{error}");
        assert_eq!(store.nrtm4_state(SOURCE)?.unwrap().version, 1);
        assert!(store.exact("AS64497", &sources, 1)?.is_empty());
        assert_eq!(store.exact("AS64496", &sources, 1)?.len(), 1);
        assert_eq!(store.verify()?, 1);
        Ok(())
    }

    #[test]
    fn overlong_delta_plan_restarts_from_the_newer_signed_snapshot() -> Result<()> {
        let sources = [SOURCE.to_owned()];
        let mut worker = worker(Some(1));
        worker.config.max_files = 3;
        let dir = tempfile::tempdir()?;
        let store = Store::open(&dir.path().join("registry.redb"))?;
        apply(&worker, &store, &Fixture::signed(1, 1), &[1])?;
        // Deltas 2..=8 are seven files; snapshot 6 plus deltas 7 and 8 are three.
        let refreshed = Fixture::build(6, 8, 1, false);
        assert_eq!(apply(&worker, &store, &refreshed, &[6, 7, 8])?, 3);
        assert!(store.exact("AS64496", &sources, 1)?.is_empty());
        assert_eq!(store.exact("AS64503", &sources, 1)?.len(), 1);
        assert_eq!(store.verify()?, 3);
        // An older snapshot cannot shorten the plan, so the cap still holds.
        let dir = tempfile::tempdir()?;
        let store = Store::open(&dir.path().join("registry.redb"))?;
        apply(&worker, &store, &Fixture::signed(1, 1), &[1])?;
        let (_stop, shutdown) = watch::channel(false);
        let stale = Fixture::build(3, 8, 1, false).fetch(&worker, &store, &shutdown, &[], false);
        assert!(
            stale
                .err()
                .unwrap()
                .to_string()
                .contains("too many NRTMv4 files")
        );
        Ok(())
    }

    async fn wait_status(store: &Store, state: &str, version: Option<u64>) -> Result<Status> {
        Ok(timeout(Duration::from_secs(8), async {
            loop {
                if let Some(status) = store.mirror_status().remove(SOURCE)
                    && status.state == state
                    && status.serial == version
                {
                    return status;
                }
                sleep(Duration::from_millis(10)).await;
            }
        })
        .await?)
    }

    #[test]
    fn v4_config_requires_exclusive_source_valid_https_and_bounded_options() -> Result<()> {
        let dir = tempfile::tempdir()?;
        fs::write(dir.path().join("peer.pem"), public(1))?;
        fs::write(dir.path().join("invalid.pem"), "not a key")?;
        let config_file = dir.path().join("registry.toml");
        let base = "database='registry.redb'\nsources=['TEST','SNAPSHOT']\nlisten='127.0.0.1:0'\nmax_connections=4\nio_timeout_seconds=2\nmax_snapshot_bytes=4096\n";
        let valid = "[nrtm4_sync.TEST]\nnotification_url='https://peer.example.invalid/update.jose'\npublic_key='peer.pem'\ninterval_seconds=60\n";
        let load = |prefix: &str, mirror: &str| {
            fs::write(&config_file, format!("{base}{prefix}{mirror}"))?;
            crate::config::Config::load(&config_file)
        };
        let config = load("", valid)?;
        let mirror = &config.nrtm4_sync[SOURCE];
        assert_eq!(mirror.timeout_seconds, 1800);
        assert_eq!(mirror.max_files, 4096);
        assert_eq!(
            load("", &format!("{valid}max_files=1500"))?.nrtm4_sync[SOURCE].max_files,
            1500
        );
        assert_eq!(mirror.bootstrap.as_deref(), Some(public(1).as_bytes()));
        assert!(!config.snapshot_only(SOURCE));
        assert!(config.snapshot_only("SNAPSHOT"));
        assert!(load("", "")?.nrtm4_sync.is_empty());
        for prefix in [
            "authoritative_sources=['TEST']\n",
            "[nrtm3_serve]\nTEST=['127.0.0.1']\n",
            "[nrtm3_sync.TEST]\nendpoint='127.0.0.1:43'\ninterval_seconds=30\n",
        ] {
            assert!(load(prefix, valid).is_err(), "{prefix}");
        }
        for invalid in [
            valid.replace("TEST", "UNKNOWN"),
            valid.replace("https://", "http://"),
            valid.replace("https://", "https://user@"),
            valid.replace(".jose", ".jose?secret"),
            valid.replace("peer.pem", "missing.pem"),
            valid.replace("peer.pem", "invalid.pem"),
            valid.replace("=60", "=0"),
            valid.replace("=60", "=86401"),
            format!("{valid}timeout_seconds=0"),
            format!("{valid}timeout_seconds=3601"),
            format!("{valid}max_files=0"),
            format!("{valid}max_files=65537"),
            format!("{valid}ignore_signature=true"),
            format!("{valid}loopback_tls_fixture=true"),
        ] {
            assert!(load("", &invalid).is_err(), "{invalid}");
        }
        let store = Store::open(&config.database)?;
        assert!(validate_start(&store, SOURCE, &worker(None).config).is_err());
        validate_start(&store, SOURCE, mirror)?;
        store.replace_source(
            SOURCE,
            [crate::rpsl::parse("aut-num: AS64496\nsource: TEST\n").map_err(anyhow::Error::msg)],
        )?;
        store.confirm_mirror_base(SOURCE, 10, &["aut-num".to_owned()].into())?;
        assert!(validate_start(&store, SOURCE, mirror).is_err());
        Ok(())
    }

    #[tokio::test]
    async fn scheduled_v4_recovers_after_bad_delta_and_persists_rotated_trust() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("registry.redb");
        let store = Arc::new(Store::open(&path)?);
        let initial = Fixture::signed(1, 1);
        let next = Fixture::signed(2, 2);
        let attempts = AtomicUsize::new(0);
        let (stop, shutdown) = watch::channel(false);
        let slots = Arc::new(Semaphore::new(1));
        let task = tokio::spawn(worker(Some(1)).schedule(
            store.clone(),
            slots.clone(),
            shutdown,
            move |worker, store, stop| match attempts.fetch_add(1, Ordering::Relaxed) {
                0 => initial.fetch(worker, store, stop, &[1], false),
                1 => next.fetch(worker, store, stop, &[2], true),
                2 => next.fetch(worker, store, stop, &[2], false),
                _ => next.fetch(worker, store, stop, &[], false),
            },
        ));
        let first = wait_status(&store, "following", Some(1)).await?;
        assert!(first.transport_authenticated);
        assert_eq!(first.nrtm4_session_id.as_deref(), Some(SESSION));
        let before = store.nrtm4_state(SOURCE)?.unwrap();
        let failed = wait_status(&store, "error", Some(1)).await?;
        assert_eq!(failed.consecutive_failures, 1);
        assert_eq!(
            failed.last_success_unix_seconds,
            first.last_success_unix_seconds
        );
        assert!(failed.next_retry_unix_seconds.unwrap() > failed.checked_at_unix_seconds);
        assert_eq!(store.nrtm4_state(SOURCE)?.unwrap(), before);
        assert_eq!(store.object_count()?, 1);
        assert_eq!(slots.available_permits(), 1);
        let recovered = wait_status(&store, "following", Some(2)).await?;
        assert_eq!(recovered.consecutive_failures, 0);
        assert_eq!(store.source_serial(SOURCE)?, None);
        assert_eq!(store.object_count()?, 2);
        stop.send(true)?;
        timeout(Duration::from_secs(2), task).await???;
        drop(store);

        let store = Arc::new(Store::open(&path)?);
        assert_eq!(store.nrtm4_state(SOURCE)?.unwrap().version, 2);
        validate_start(&store, SOURCE, &worker(None).config)?;
        let (stop, shutdown) = watch::channel(false);
        // A stale bootstrap key cannot override the new committed signer.
        let revoked = Fixture::signed(3, 1);
        assert!(
            revoked
                .fetch(&worker(Some(1)), &store, &shutdown, &[], false)
                .is_err()
        );
        let third = Fixture::signed(3, 2);
        let task = tokio::spawn(worker(None).schedule(
            store.clone(),
            slots,
            shutdown,
            move |worker, store, stop| third.fetch(worker, store, stop, &[3], false),
        ));
        wait_status(&store, "following", Some(3)).await?;
        stop.send(true)?;
        timeout(Duration::from_secs(2), task).await???;
        assert_eq!(store.verify()?, 3);
        assert_eq!(store.nrtm4_state(SOURCE)?.unwrap().version, 3);
        Ok(())
    }

    #[tokio::test]
    async fn shutdown_cancels_both_admission_and_writer_waits() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let store = Arc::new(Store::open(&dir.path().join("registry.redb"))?);
        let slots = Arc::new(Semaphore::new(0));
        let (stop, shutdown) = watch::channel(false);
        let queued = tokio::spawn(worker(Some(1)).schedule(
            store.clone(),
            slots.clone(),
            shutdown,
            |_, _, _| panic!("fetch without admission"),
        ));
        wait_status(&store, "starting", None).await?;
        stop.send(true)?;
        timeout(Duration::from_secs(2), queued).await???;

        let held = store.query_gate().clone().write_owned().await;
        slots.add_permits(1);
        let fixture = Fixture::signed(1, 1);
        let (stop, shutdown) = watch::channel(false);
        let ready = Arc::new(tokio::sync::Notify::new());
        let staged = ready.clone();
        let task = tokio::spawn(worker(Some(1)).schedule(
            store.clone(),
            slots.clone(),
            shutdown,
            move |worker, store, stop| {
                let prepared = fixture.fetch(worker, store, stop, &[1], false)?;
                staged.notify_one();
                Ok(prepared)
            },
        ));
        timeout(Duration::from_secs(4), ready.notified()).await?;
        assert_eq!(slots.available_permits(), 0);
        // The staged snapshot is still invisible. Even a current-thread
        // runtime can accept new reads while the admitted writer waits.
        assert_eq!(store.object_count()?, 0);
        stop.send(true)?;
        timeout(Duration::from_secs(2), task).await???;
        assert_eq!(slots.available_permits(), 1);
        assert!(store.nrtm4_state(SOURCE)?.is_none());
        assert_eq!(store.object_count()?, 0);
        drop(held);
        Ok(())
    }

    #[tokio::test]
    async fn cancelled_publication_rolls_back_objects_indexes_and_trust() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let store = Store::open(&dir.path().join("registry.redb"))?;
        let source_rows = [SOURCE.to_owned()];
        store.replace_source(
            SOURCE,
            [crate::rpsl::parse("aut-num: AS64499\nsource: TEST\n").map_err(anyhow::Error::msg)],
        )?;
        let guard = store.query_gate().clone().write_owned().await;
        let fixture = Fixture::signed(2, 1);
        let (stop, shutdown) = watch::channel(false);
        let prepared = fixture.fetch(&worker(Some(1)), &store, &shutdown, &[1, 2], false)?;
        let mut received = 0;
        let records = prepared.staged.inspect(|row| {
            assert!(row.is_ok());
            received += 1;
            if received == 2 {
                stop.send(true).unwrap();
            }
        });
        let failure = store
            .apply_nrtm4_with_guard(None, &prepared.next, true, records, &guard, || {
                !stopped(&shutdown)
            })
            .unwrap_err();
        assert!(failure.to_string().contains("cancelled"));
        assert_eq!(received, 2);
        assert!(store.nrtm4_state(SOURCE)?.is_none());
        assert_eq!(store.verify()?, 1);
        assert_eq!(store.exact("AS64499", &source_rows, 1)?.len(), 1);
        assert!(store.exact("AS64496", &source_rows, 1)?.is_empty());
        Ok(())
    }

    #[tokio::test]
    async fn unchanged_notification_skips_writer_admission_and_signed_file_fetches() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let store = Arc::new(Store::open(&dir.path().join("registry.redb"))?);
        let fixture = Fixture::signed(1, 1);
        let (stop, shutdown) = watch::channel(false);
        let slots = Arc::new(Semaphore::new(1));
        let guard = store.query_gate().clone().write_owned().await;
        let prepared = fixture.fetch(&worker(Some(1)), &store, &shutdown, &[1], false)?;
        store.apply_nrtm4_with_guard(
            None,
            &prepared.next,
            true,
            prepared.staged,
            &guard,
            || true,
        )?;
        let task = tokio::spawn(worker(None).schedule(
            store.clone(),
            slots,
            shutdown,
            move |worker, store, stop| fixture.fetch(worker, store, stop, &[], false),
        ));
        wait_status(&store, "following", Some(1)).await?;
        stop.send(true)?;
        timeout(Duration::from_secs(2), task).await???;
        assert_eq!(store.verify()?, 1);
        drop(guard);
        Ok(())
    }

    // The test root's private key was discarded. The test leaf has only
    // IP:127.0.0.1 in its SAN and uses this public, synthetic P-256 seed.
    // TLS authentication is separate from both notification signing keys.
    fn serve_signed_peer(listener: TcpListener) -> Result<()> {
        use p256::pkcs8::EncodePrivateKey;
        use rustls::{
            ServerConfig, ServerConnection, StreamOwned,
            pki_types::{CertificateDer, PrivatePkcs8KeyDer},
        };
        let certificate = ureq::tls::Certificate::from_pem(include_bytes!(
            "../tests/fixtures/nrtm4-loopback-leaf.pem"
        ))?;
        let key = key(11).to_pkcs8_der()?;
        let tls = Arc::new(
            ServerConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
                .with_safe_default_protocol_versions()?
                .with_no_client_auth()
                .with_single_cert(
                    vec![CertificateDer::from(certificate.der().to_vec())],
                    PrivatePkcs8KeyDer::from(key.as_bytes().to_vec()).into(),
                )?,
        );
        let host = listener.local_addr()?;
        listener.set_nonblocking(true)?;
        let accept = || -> Result<TcpStream> {
            let deadline = std::time::Instant::now() + Duration::from_secs(8);
            loop {
                match listener.accept() {
                    Ok((socket, peer)) => {
                        ensure!(peer.ip().is_loopback(), "expected loopback client");
                        socket.set_nonblocking(false)?;
                        socket.set_read_timeout(Some(Duration::from_secs(4)))?;
                        socket.set_write_timeout(Some(Duration::from_secs(4)))?;
                        return Ok(socket);
                    }
                    Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                        ensure!(
                            std::time::Instant::now() < deadline,
                            "missing scheduled request"
                        );
                        std::thread::sleep(Duration::from_millis(5));
                    }
                    Err(err) => return Err(err.into()),
                }
            }
        };

        // First attempt has normal WebPKI roots. The test CA must be
        // rejected before any authenticated HTTP download is possible.
        let mut socket = accept()?;
        let mut untrusted = ServerConnection::new(tls.clone())?;
        ensure!(
            untrusted.complete_io(&mut socket).is_err(),
            "unexpectedly trusted fixture"
        );
        drop(socket);

        let first = Fixture::signed_with_encoding(1, 1, true);
        let catch_up = Fixture::signed_with_encoding(3, 2, true);
        let resumed = Fixture::signed_with_encoding(4, 2, true);
        let mut damaged = catch_up.files[2].clone();
        damaged[0] ^= 1;

        // Every GET is checked in order. Retrying a rejected multi-delta
        // poll must start at delta 2. Restart must fetch only delta 4.
        for (path, bytes) in [
            ("update.jose", &first.compact),
            ("snapshot-1.json.gz", &first.files[0]),
            ("update.jose", &catch_up.compact),
            ("delta-2.json.gz", &catch_up.files[1]),
            ("delta-3.json.gz", &damaged),
            ("update.jose", &catch_up.compact),
            ("delta-2.json.gz", &catch_up.files[1]),
            ("delta-3.json.gz", &catch_up.files[2]),
            ("update.jose", &resumed.compact),
            ("delta-4.json.gz", &resumed.files[3]),
        ] {
            let mut stream = StreamOwned::new(ServerConnection::new(tls.clone())?, accept()?);
            let mut input = BufReader::new(std::io::Read::take(&mut stream, 16 * 1024));
            let mut line = String::new();
            input.read_line(&mut line)?;
            assert_eq!(line, format!("GET /mirror/test/{path} HTTP/1.1\r\n"));
            let mut headers = Vec::new();
            loop {
                line.clear();
                ensure!(
                    input.read_line(&mut line)? > 0,
                    "incomplete request headers"
                );
                if line == "\r\n" {
                    break;
                }
                headers.push(line.trim().to_ascii_lowercase());
            }
            assert!(headers.contains(&format!("host: {host}")));
            assert!(headers.contains(&"accept-encoding: identity".to_owned()));
            write!(
                stream,
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                bytes.len()
            )?;
            stream.write_all(bytes)?;
            stream.flush()?;
        }
        Ok(())
    }

    #[tokio::test]
    async fn scheduled_https_bootstraps_retries_rotates_and_resumes() -> Result<()> {
        let listener = TcpListener::bind("127.0.0.1:0")?;
        let endpoint = listener.local_addr()?;
        let url = format!("https://{endpoint}/mirror/test/update.jose");
        let peer = tokio::task::spawn_blocking(move || serve_signed_peer(listener));
        let request_timeout = Duration::from_secs(4);
        let ordinary = Fetcher::new(&url, request_timeout, Duration::from_secs(10))?;
        let rejected = tokio::task::spawn_blocking(move || ordinary.notification()).await?;
        ensure!(rejected.is_err(), "WebPKI accepted test CA");

        let dir = tempfile::tempdir()?;
        let config_path = dir.path().join("registry.toml");
        fs::write(dir.path().join("peer.pem"), public(1))?;
        let configure = |key_setting: &str| -> Result<Mirror4Config> {
            fs::write(
                &config_path,
                format!(
                    r#"database = "registry.redb"
sources = ["TEST"]
listen = "127.0.0.1:0"
max_connections = 4
io_timeout_seconds = 4
max_snapshot_bytes = 4096
[nrtm4_sync.TEST]
notification_url = "{url}"
interval_seconds = 1
timeout_seconds = 10
{key_setting}
"#
                ),
            )?;
            let mut config = crate::config::Config::load(&config_path)?;
            let mut mirror = config.nrtm4_sync.remove(SOURCE).unwrap();
            assert!(!mirror.loopback_tls_fixture);
            mirror.loopback_tls_fixture = true;
            Ok(mirror)
        };
        let path = dir.path().join("registry.redb");
        let store = Arc::new(Store::open(&path)?);
        let mirror = configure(r#"public_key = "peer.pem""#)?;
        validate_start(&store, SOURCE, &mirror)?;
        let (stop, shutdown) = watch::channel(false);
        let slots = Arc::new(Semaphore::new(1));
        let task = tokio::spawn(run(
            store.clone(),
            SOURCE.to_owned(),
            mirror,
            BUDGET,
            request_timeout,
            slots.clone(),
            shutdown,
        ));
        let accepted = wait_status(&store, "following", Some(1)).await?;
        assert_eq!(accepted.nrtm4_session_id.as_deref(), Some(SESSION));
        let original = store.nrtm4_state(SOURCE)?.unwrap();
        let rejected = wait_status(&store, "error", Some(1)).await?;
        assert_eq!(rejected.consecutive_failures, 1);
        assert_eq!(store.nrtm4_state(SOURCE)?.unwrap(), original);
        assert_eq!(store.verify()?, 1);
        let sources = [SOURCE.to_owned()];
        assert!(store.exact("AS64497", &sources, 1)?.is_empty());
        let recovered = wait_status(&store, "following", Some(3)).await?;
        assert_eq!(recovered.consecutive_failures, 0);
        stop.send(true)?;
        timeout(Duration::from_secs(3), task).await???;
        assert_eq!(store.verify()?, 3);
        let rotated = store.nrtm4_state(SOURCE)?.unwrap();
        assert_eq!(rotated.version, 3);
        drop(store);

        // Restart with no bootstrap file or setting. A new update signed by
        // the authenticated successor must continue from committed state.
        fs::remove_file(dir.path().join("peer.pem"))?;
        let store = Arc::new(Store::open(&path)?);
        let mirror = configure("")?;
        validate_start(&store, SOURCE, &mirror)?;
        assert_eq!(store.nrtm4_state(SOURCE)?.unwrap(), rotated);
        let (stop, shutdown) = watch::channel(false);
        let task = tokio::spawn(run(
            store.clone(),
            SOURCE.to_owned(),
            mirror,
            BUDGET,
            request_timeout,
            slots,
            shutdown,
        ));
        wait_status(&store, "following", Some(4)).await?;
        stop.send(true)?;
        timeout(Duration::from_secs(3), task).await???;
        timeout(Duration::from_secs(3), peer).await???;
        assert_eq!(store.verify()?, 4);
        assert_eq!(store.exact("AS64499", &sources, 1)?.len(), 1);
        assert_eq!(store.nrtm4_state(SOURCE)?.unwrap().version, 4);
        Ok(())
    }
}
