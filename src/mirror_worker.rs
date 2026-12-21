//! Bounded scheduled pulls for configured NRTMv3 and NRTMv4 peers.

#[path = "mirror_v4.rs"]
pub(crate) mod v4;

use std::{
    io::{BufReader, Read, Seek, SeekFrom, Write},
    sync::Arc,
    time::{Duration, Instant},
};

use anyhow::{Context, Result, ensure};
use tokio::sync::{Semaphore, watch};

use crate::{config::MirrorConfig, nrtm_client, nrtm3::Reader, storage::Store};

const MAX_STAGED_BYTES: u64 = 64 * 1024 * 1024;
const MAX_FETCH_TIMEOUT: Duration = Duration::from_secs(15);
const MAX_CATCHUP_SERIALS: u64 = 1024;
const MAX_CATCHUP_RETRIES: usize = 11;

#[derive(Clone, serde::Serialize)]
pub struct Status {
    pub state: &'static str,
    pub checked_at_unix_seconds: u64,
    pub last_success_unix_seconds: Option<u64>,
    pub serial: Option<u64>,
    pub interval_seconds: u64,
    pub object_class_filter: Vec<String>,
    pub transport_authenticated: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub nrtm4_session_id: Option<String>,
    pub consecutive_failures: u32,
    pub next_retry_unix_seconds: Option<u64>,
}

/// Failure delays are independent of peer admission and writer ownership.
struct RetryBackoff {
    failures: u32,
    entropy: u64,
}

impl RetryBackoff {
    fn for_peer(source: &str, endpoint: impl std::hash::Hash) -> Self {
        use std::hash::{Hash, Hasher};
        let mut seed = std::collections::hash_map::DefaultHasher::new();
        source.hash(&mut seed);
        endpoint.hash(&mut seed);
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos()
            .hash(&mut seed);
        Self::new(seed.finish())
    }

    fn new(entropy: u64) -> Self {
        Self {
            failures: 0,
            entropy: entropy | 1,
        }
    }

    fn delay(&mut self, failed: bool, interval: Duration) -> Duration {
        if !failed {
            self.failures = 0;
            return interval;
        }
        self.failures = self.failures.saturating_add(1);
        let ceiling = interval.max(Duration::from_secs(3600));
        let factor = 1u32 << self.failures.saturating_sub(1).min(16);
        let base = interval.saturating_mul(factor).min(ceiling);
        // A private non-cryptographic sequence spreads failed source polls.
        self.entropy ^= self.entropy << 13;
        self.entropy ^= self.entropy >> 7;
        self.entropy ^= self.entropy << 17;
        let extra_ms = base.as_millis() * u128::from(self.entropy % 101) / 1000;
        base.saturating_add(Duration::from_millis(extra_ms as u64))
            .min(ceiling)
    }
}

fn timestamp() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

pub async fn run(
    store: Arc<Store>,
    source: String,
    config: MirrorConfig,
    max_bytes: u64,
    timeout: Duration,
    peer_slots: Arc<Semaphore>,
    mut shutdown: watch::Receiver<bool>,
) -> Result<()> {
    ensure!(
        (1..=86400).contains(&config.interval_seconds),
        "invalid NRTMv3 mirror interval"
    );
    let interval = Duration::from_secs(config.interval_seconds);
    let max_bytes = max_bytes.min(MAX_STAGED_BYTES);
    let timeout = timeout.min(MAX_FETCH_TIMEOUT);
    ensure!(
        max_bytes > 0 && !timeout.is_zero(),
        "invalid NRTMv3 mirror limits"
    );

    let mut backoff = RetryBackoff::for_peer(&source, config.endpoint);
    let mut status = Status {
        state: "starting",
        checked_at_unix_seconds: timestamp(),
        last_success_unix_seconds: None,
        serial: store.source_serial(&source)?,
        interval_seconds: config.interval_seconds,
        object_class_filter: config.object_class_filter.iter().cloned().collect(),
        transport_authenticated: false,
        nrtm4_session_id: None,
        consecutive_failures: 0,
        next_retry_unix_seconds: None,
    };
    status.object_class_filter.sort_unstable();
    store.set_mirror_status(source.clone(), status.clone());
    while !stopped(&shutdown) {
        // Several sources can share one upstream server. Queue before taking
        // a blocking worker so peer connection limits do not starve queries.
        let permit = tokio::select! {
            biased;
            _ = shutdown.wait_for(|stopped| *stopped) => break,
            permit = peer_slots.clone().acquire_owned() => permit.context("NRTMv3 peer admission closed")?,
        };
        let attempt = {
            let store = store.clone();
            let source = source.clone();
            let shutdown = shutdown.clone();
            let config = config.clone();
            tokio::task::spawn_blocking(move || {
                let result = fetch_once(&store, &source, &config, max_bytes, timeout, &shutdown);
                (result, permit)
            })
        };
        // Network fetching never holds the query gate. Keep the peer permit
        // through commit so a delayed writer cannot accumulate staged batches.
        let (prepared, peer_permit) = attempt.await.context("scheduled NRTMv3 fetch failed")?;
        if stopped(&shutdown) {
            break;
        }
        let result = match prepared {
            Ok(Prepared::Idle) => Ok(None),
            Ok(prepared) => {
                // A blocking writer must never wait for a read view owned by a
                // query queued in the same blocking pool. Acquire asynchronously.
                let gate = tokio::select! {
                    biased;
                    _ = shutdown.wait_for(|stopped| *stopped) => break,
                    gate = store.query_gate().clone().write_owned() => gate,
                };
                let store = store.clone();
                let source = source.clone();
                let config = config.clone();
                let shutdown = shutdown.clone();
                // Once applying starts, wait for commit/rollback on shutdown.
                tokio::task::spawn_blocking(move || {
                    if stopped(&shutdown) {
                        return Ok(None);
                    }
                    match prepared {
                        Prepared::Idle => Ok(None),
                        Prepared::ConfirmBase(base) => {
                            store.confirm_mirror_base_with_guard(
                                &source,
                                base,
                                &config.object_class_filter,
                                &gate,
                            )?;
                            Ok(None)
                        }
                        Prepared::Updates {
                            transcript,
                            initial_base,
                        } => store
                            .apply_nrtm3_filtered_with_guard(
                                &source,
                                transcript.range(),
                                initial_base,
                                transcript,
                                (!config.object_class_filter.is_empty())
                                    .then_some(&config.object_class_filter),
                                &gate,
                            )
                            .map(Some),
                    }
                })
                .await
                .context("scheduled NRTMv3 apply failed")?
            }
            Err(error) => Err(error),
        };
        drop(peer_permit);
        if stopped(&shutdown) {
            break;
        }
        let failed = match result {
            Ok(serial) => {
                status.state = "following";
                status.last_success_unix_seconds = Some(timestamp());
                status.serial = serial
                    .or(store.source_serial(&source)?)
                    .or(config.base_serial);
                if let Some(serial) = serial {
                    tracing::info!(%source, serial, "scheduled NRTMv3 mirror advanced");
                }
                false
            }
            Err(_) => {
                status.state = "error";
                true
            }
        };
        let wait = backoff.delay(failed, interval);
        status.consecutive_failures = backoff.failures;
        status.checked_at_unix_seconds = timestamp();
        status.next_retry_unix_seconds = Some(
            status
                .checked_at_unix_seconds
                .saturating_add(wait.as_secs()),
        );
        if failed {
            tracing::warn!(%source, failures=backoff.failures, retry_seconds=wait.as_secs_f64(),
                "scheduled NRTMv3 mirror failed; backing off");
        }
        store.set_mirror_status(source.clone(), status.clone());
        tokio::select! {
            biased;
            _ = shutdown.wait_for(|stopped| *stopped) => break,
            _ = tokio::time::sleep(wait) => {}
        }
    }
    Ok(())
}

enum Prepared {
    Idle,
    ConfirmBase(u64),
    Updates {
        transcript: Reader<BufReader<std::fs::File>>,
        initial_base: Option<u64>,
    },
}

fn fetch_once(
    store: &Store,
    source: &str,
    config: &MirrorConfig,
    max_bytes: u64,
    timeout: Duration,
    shutdown: &watch::Receiver<bool>,
) -> Result<Prepared> {
    if stopped(shutdown) {
        return Ok(Prepared::Idle);
    }
    ensure!(
        store.nrtm4_state(source)?.is_none(),
        "source has committed NRTMv4 state"
    );
    let (base, initial_base) = match store.source_serial(source)? {
        Some(serial) => (serial, None),
        None => {
            let serial = config
                .base_serial
                .context("initial NRTMv3 mirror requires snapshot serial")?;
            (serial, Some(serial))
        }
    };
    let start = base.checked_add(1).context("NRTMv3 serial exhausted")?;
    let deadline = Instant::now()
        .checked_add(timeout)
        .context("NRTMv3 fetch deadline overflow")?;
    let mut requested_end = None;
    let mut retries = 0;
    loop {
        let remaining_time = deadline.saturating_duration_since(Instant::now());
        ensure!(!remaining_time.is_zero(), "NRTMv3 fetch deadline exceeded");
        let Some(mut response) = nrtm_client::fetch_until(
            config.endpoint,
            source,
            start,
            requested_end,
            remaining_time,
            max_bytes,
        )?
        else {
            ensure!(
                requested_end.is_none(),
                "NRTMv3 catch-up range became unavailable"
            );
            return Ok(
                if !config.object_class_filter.is_empty() && !stopped(shutdown) {
                    Prepared::ConfirmBase(base)
                } else {
                    Prepared::Idle
                },
            );
        };
        let mut stage = tempfile::tempfile().context("creating private NRTMv3 staging file")?;
        let mut remaining = max_bytes;
        let mut buffer = [0; 16 * 1024];
        let oversized = loop {
            if stopped(shutdown) {
                return Ok(Prepared::Idle);
            }
            if remaining == 0 {
                break response.read(&mut buffer[..1])? != 0;
            }
            let capacity = buffer
                .len()
                .min(usize::try_from(remaining).unwrap_or(usize::MAX));
            let bytes = response
                .read(&mut buffer[..capacity])
                .context("reading NRTMv3 mirror response")?;
            if bytes == 0 {
                break false;
            }
            stage
                .write_all(&buffer[..bytes])
                .context("staging NRTMv3 mirror response")?;
            remaining -= bytes as u64;
        };
        if stopped(shutdown) {
            return Ok(Prepared::Idle);
        }
        stage.seek(SeekFrom::Start(0))?;
        let transcript = Reader::with_encoding(
            BufReader::new(stage),
            source,
            max_bytes,
            config.encoding,
            !config.object_class_filter.is_empty(),
        )
        .map_err(anyhow::Error::msg)?;
        let range = transcript.range();
        ensure!(
            range.0 == start,
            "NRTMv3 mirror response starts at an unexpected serial"
        );
        ensure!(
            requested_end.is_none_or(|end| range.1 <= end),
            "NRTMv3 mirror response exceeds the requested serial range"
        );
        if !oversized {
            return Ok(Prepared::Updates {
                transcript,
                initial_base,
            });
        }
        // The oversized body is never applied. Its validated header supplies an
        // available upper bound, then each retry reduces the same starting range.
        // Every attempt shares one network deadline and one staged-file byte cap.
        ensure!(
            retries < MAX_CATCHUP_RETRIES && range.1 > start,
            "NRTMv3 mirror response exceeds staging byte limit"
        );
        let serials = (range.1 - start).div_ceil(2);
        let serials = serials.min(MAX_CATCHUP_SERIALS);
        requested_end = Some(start + serials - 1);
        retries += 1;
    }
}

#[cfg(test)]
fn sync_once(
    store: &Store,
    source: &str,
    config: &MirrorConfig,
    max_bytes: u64,
    timeout: Duration,
    shutdown: &watch::Receiver<bool>,
) -> Result<Option<u64>> {
    match fetch_once(store, source, config, max_bytes, timeout, shutdown)? {
        Prepared::Idle => Ok(None),
        Prepared::ConfirmBase(base) => {
            if !stopped(shutdown) {
                store.confirm_mirror_base(source, base, &config.object_class_filter)?;
            }
            Ok(None)
        }
        Prepared::Updates {
            transcript,
            initial_base,
        } => store
            .apply_nrtm3_filtered_if(
                source,
                transcript.range(),
                initial_base,
                transcript,
                (!config.object_class_filter.is_empty()).then_some(&config.object_class_filter),
                || !stopped(shutdown),
            )
            .map(Some),
    }
}

pub(crate) fn stopped(shutdown: &watch::Receiver<bool>) -> bool {
    *shutdown.borrow() || shutdown.has_changed().is_err()
}

#[cfg(test)]
mod tests {
    use std::{
        io::{self, BufRead},
        net::{TcpListener, TcpStream},
        thread,
        time::Instant,
    };

    use super::*;

    const VALID: &[u8] =
        b"%START Version: 3 TEST 10-10\n\nADD 10\n\naut-num: AS64497\nsource: TEST\n\n%END TEST\n";
    const MALFORMED: &[u8] =
        b"%START Version: 3 TEST 10-10\n\nADD 10\n\naut-num: AS64498\nsource: TEST\n\n%END OTHER\n";

    fn registry(path: &std::path::Path) -> Result<Arc<Store>> {
        let store = Store::open(&path.join("registry.redb"))?;
        let object =
            crate::rpsl::parse("aut-num: AS64496\nsource: TEST\n").map_err(anyhow::Error::msg)?;
        store.replace_source("TEST", [Ok(object)])?;
        Ok(Arc::new(store))
    }

    fn listener() -> io::Result<TcpListener> {
        let listener = TcpListener::bind("127.0.0.1:0")?;
        listener.set_nonblocking(true)?;
        Ok(listener)
    }

    fn request(listener: &TcpListener, expected: &str) -> Result<TcpStream> {
        let deadline = Instant::now() + Duration::from_secs(5);
        let stream = loop {
            match listener.accept() {
                Ok((stream, _)) => break stream,
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                    ensure!(
                        Instant::now() < deadline,
                        "test peer timed out accepting a request"
                    );
                    thread::sleep(Duration::from_millis(10));
                }
                Err(error) => return Err(error.into()),
            }
        };
        stream.set_nonblocking(false)?;
        stream.set_read_timeout(Some(Duration::from_secs(3)))?;
        stream.set_write_timeout(Some(Duration::from_secs(3)))?;
        let mut stream = BufReader::new(stream);
        let mut line = String::new();
        stream.read_line(&mut line)?;
        assert_eq!(line, expected);
        Ok(stream.into_inner())
    }

    fn catchup_transcript(first: u64, last: u64, padding: usize) -> Vec<u8> {
        let mut text = format!("%START Version: 3 TEST {first}-{last}\n\n");
        for serial in first..=last {
            text.push_str(&format!(
                "ADD {serial}\n\naut-num: AS{}\nremarks: {}\nsource: TEST\n\n",
                64487 + serial,
                "x".repeat(padding)
            ));
        }
        text.push_str("%END TEST\n");
        text.into_bytes()
    }

    #[test]
    fn failure_backoff_is_bounded_jittered_and_resets_on_success() {
        let interval = Duration::from_secs(60);
        let mut retry = RetryBackoff::new(47);
        assert_eq!(retry.delay(false, interval), interval);
        for failure in 1u32..=100 {
            let delay = retry.delay(true, interval);
            let base = interval
                .saturating_mul(1 << (failure - 1).min(16))
                .min(Duration::from_secs(3600));
            assert!(delay >= base);
            assert!(delay <= base.mul_f64(1.1));
            assert!(delay <= Duration::from_secs(3600));
        }
        assert_eq!(retry.failures, 100);
        assert_eq!(retry.delay(false, interval), interval);
        assert_eq!(retry.failures, 0);
        assert!(retry.delay(true, interval) < Duration::from_secs(67));
        let samples: std::collections::HashSet<_> = (1..32)
            .map(|seed| RetryBackoff::new(seed).delay(true, interval))
            .collect();
        assert!(samples.len() > 1);
    }

    #[test]
    fn backoff_preserves_long_configured_intervals_and_saturates_counters() {
        let interval = Duration::from_secs(86400);
        let mut retry = RetryBackoff::new(0);
        retry.failures = u32::MAX;
        assert_eq!(retry.delay(true, interval), interval);
        assert_eq!(retry.failures, u32::MAX);
        assert_eq!(retry.delay(false, interval), interval);
        assert_eq!(retry.failures, 0);
    }

    #[test]
    fn oversized_last_recovers_in_finite_ranges_without_skipping_serials() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let store = registry(dir.path())?;
        let listener = listener()?;
        let endpoint = listener.local_addr()?;
        let peer = thread::spawn(move || -> Result<()> {
            request(&listener, "-g TEST:3:10-LAST\n")?
                .write_all(&catchup_transcript(10, 13, 40))?;
            request(&listener, "-g TEST:3:10-11\n")?.write_all(&catchup_transcript(10, 11, 40))?;
            request(&listener, "-g TEST:3:12-LAST\n")?
                .write_all(&catchup_transcript(12, 13, 40))?;
            Ok(())
        });
        let config = MirrorConfig {
            endpoint,
            interval_seconds: 60,
            base_serial: Some(9),
            encoding: Default::default(),
            object_class_filter: Default::default(),
            allow_serial_gaps: false,
        };
        let (_stop, shutdown) = watch::channel(false);
        assert_eq!(
            sync_once(
                &store,
                "TEST",
                &config,
                320,
                Duration::from_secs(3),
                &shutdown
            )?,
            Some(11)
        );
        assert_eq!(store.source_serial("TEST")?, Some(11));
        assert!(
            store
                .first("aut-num", "AS64499", &["TEST".into()])?
                .is_none()
        );
        assert_eq!(
            sync_once(
                &store,
                "TEST",
                &config,
                320,
                Duration::from_secs(3),
                &shutdown
            )?,
            Some(13)
        );
        assert_eq!(store.source_serial("TEST")?, Some(13));
        assert_eq!(store.verify()?, 5);
        peer.join().unwrap()?;
        Ok(())
    }

    #[test]
    fn oversized_retry_rejects_a_peer_that_exceeds_the_finite_range() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let store = registry(dir.path())?;
        let listener = listener()?;
        let endpoint = listener.local_addr()?;
        let peer = thread::spawn(move || -> Result<()> {
            request(&listener, "-g TEST:3:10-LAST\n")?
                .write_all(&catchup_transcript(10, 13, 40))?;
            request(&listener, "-g TEST:3:10-11\n")?.write_all(&catchup_transcript(10, 12, 0))?;
            Ok(())
        });
        let config = MirrorConfig {
            endpoint,
            interval_seconds: 60,
            base_serial: Some(9),
            encoding: Default::default(),
            object_class_filter: Default::default(),
            allow_serial_gaps: false,
        };
        let (_stop, shutdown) = watch::channel(false);
        let error = sync_once(
            &store,
            "TEST",
            &config,
            320,
            Duration::from_secs(3),
            &shutdown,
        )
        .unwrap_err();
        assert!(error.to_string().contains("requested serial range"));
        assert_eq!(store.source_serial("TEST")?, None);
        assert_eq!(store.verify()?, 1);
        peer.join().unwrap()?;
        Ok(())
    }

    #[test]
    fn finite_catchup_preserves_filtered_serial_gaps() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let store = registry(dir.path())?;
        let listener = listener()?;
        let endpoint = listener.local_addr()?;
        let peer = thread::spawn(move || -> Result<()> {
            let oversized = format!(
                "%START Version: 3 TEST 10-30\n\nADD 11\n\naut-num: AS64497\nremarks: {}\nsource: TEST\n\n%END TEST\n",
                "x".repeat(400)
            );
            request(&listener, "-g TEST:3:10-LAST\n")?.write_all(oversized.as_bytes())?;
            request(&listener, "-g TEST:3:10-19\n")?.write_all(
                b"%START Version: 3 TEST 10-19\n\nADD 11\n\naut-num: AS64497\nsource: TEST\n\n%END TEST\n"
            )?;
            Ok(())
        });
        let config = MirrorConfig {
            endpoint,
            interval_seconds: 60,
            base_serial: Some(9),
            encoding: Default::default(),
            object_class_filter: ["aut-num".into()].into(),
            allow_serial_gaps: false,
        };
        let (_stop, shutdown) = watch::channel(false);
        assert_eq!(
            sync_once(
                &store,
                "TEST",
                &config,
                320,
                Duration::from_secs(3),
                &shutdown
            )?,
            Some(19)
        );
        assert_eq!(store.source_serial("TEST")?, Some(19));
        assert_eq!(store.verify()?, 2);
        peer.join().unwrap()?;
        Ok(())
    }

    #[test]
    fn serial_gaps_stall_the_strict_profile_and_apply_under_the_opt_in() -> Result<()> {
        // IRRd upstreams with synchronised serials omit numbers; all classes arrive.
        const GAPPED: &[u8] = b"%START Version: 3 TEST 10-15\n\nADD 10\n\naut-num: AS64497\nsource: TEST\n\nADD 13\n\nmntner: GAP-MNT\nauth: BCRYPT-PW secret-proof\nsource: TEST\n\nDEL 15\n\naut-num: AS64496\nsource: TEST\n\n%END TEST\n";
        let dir = tempfile::tempdir()?;
        let store = registry(dir.path())?;
        let listener = listener()?;
        let endpoint = listener.local_addr()?;
        let peer = thread::spawn(move || -> Result<()> {
            for _ in 0..2 {
                request(&listener, "-g TEST:3:10-LAST\n")?.write_all(GAPPED)?;
            }
            request(&listener, "-g TEST:3:16-LAST\n")?
                .write_all(b"% Warning: there are no newer updates available\n")?;
            Ok(())
        });
        let mut config = MirrorConfig {
            endpoint,
            interval_seconds: 60,
            base_serial: Some(9),
            encoding: Default::default(),
            object_class_filter: Default::default(),
            allow_serial_gaps: false,
        };
        let (_stop, shutdown) = watch::channel(false);
        let poll = |config: &MirrorConfig| {
            sync_once(
                &store,
                "TEST",
                config,
                4096,
                Duration::from_secs(3),
                &shutdown,
            )
        };
        let error = poll(&config).unwrap_err();
        assert!(error.to_string().contains("is not the expected serial"));
        assert_eq!(store.source_serial("TEST")?, None);

        // Configuration loading expands the opt-in to every supported class.
        config.allow_serial_gaps = true;
        config.object_class_filter = crate::rpsl::SUPPORTED_CLASSES
            .iter()
            .map(|class| (*class).to_owned())
            .collect();
        assert_eq!(poll(&config)?, Some(15));
        assert_eq!(poll(&config)?, None);
        let sources = [String::from("TEST")];
        assert_eq!(store.exact("AS64497", &sources, 1)?.len(), 1);
        assert_eq!(store.exact("GAP-MNT", &sources, 1)?.len(), 1);
        assert!(store.exact("AS64496", &sources, 1)?.is_empty());
        // A gapped journal is never retained, so it cannot be re-served.
        assert!(store.nrtm3_journal("TEST", 10, None, 8, 4096).is_err());
        assert_eq!(store.verify()?, 2);
        peer.join().unwrap()?;
        Ok(())
    }

    #[test]
    fn finite_catchup_uses_the_original_total_network_deadline() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let store = registry(dir.path())?;
        let listener = listener()?;
        let endpoint = listener.local_addr()?;
        // Each reply fits a fresh two-second deadline, but the pair cannot fit
        // a shared one. Allow ample time for a loaded runner to stage the
        // oversized first reply and issue the finite retry before expiry.
        let reply_delay = Duration::from_millis(1200);
        let peer = thread::spawn(move || -> Result<()> {
            let mut first = request(&listener, "-g TEST:3:10-LAST\n")?;
            thread::sleep(reply_delay);
            first.write_all(&catchup_transcript(10, 13, 40))?;
            drop(first);
            let mut second = request(&listener, "-g TEST:3:10-11\n")?;
            thread::sleep(reply_delay);
            let _ = second.write_all(&catchup_transcript(10, 11, 40));
            Ok(())
        });
        let config = MirrorConfig {
            endpoint,
            interval_seconds: 60,
            base_serial: Some(9),
            encoding: Default::default(),
            object_class_filter: Default::default(),
            allow_serial_gaps: false,
        };
        let (_stop, shutdown) = watch::channel(false);
        assert!(
            sync_once(
                &store,
                "TEST",
                &config,
                320,
                Duration::from_secs(2),
                &shutdown
            )
            .is_err()
        );
        assert_eq!(store.source_serial("TEST")?, None);
        assert_eq!(store.verify()?, 1);
        peer.join().unwrap()?;
        Ok(())
    }

    #[test]
    fn mirror_fetch_yields_the_only_blocking_worker_before_waiting_for_a_query_view() -> Result<()>
    {
        let dir = tempfile::tempdir()?;
        let store = registry(dir.path())?;
        let listener = listener()?;
        let endpoint = listener.local_addr()?;
        let (started, observed) = tokio::sync::oneshot::channel();
        let (send_reply, continue_reply) = std::sync::mpsc::channel();
        let peer = thread::spawn(move || -> Result<()> {
            let mut socket = request(&listener, "-g TEST:3:10-LAST\n")?;
            let _ = started.send(());
            continue_reply.recv_timeout(Duration::from_secs(5))?;
            socket.write_all(VALID)?;
            Ok(())
        });
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .max_blocking_threads(1)
            .build()?;
        runtime.block_on(async {
            let (stop, shutdown) = watch::channel(false);
            let worker = tokio::spawn(run(
                store.clone(),
                "TEST".into(),
                MirrorConfig {
                    encoding: Default::default(),
                    endpoint,
                    interval_seconds: 60,
                    base_serial: Some(9),
                    object_class_filter: Default::default(),
                    allow_serial_gaps: false,
                },
                4096,
                Duration::from_secs(3),
                Arc::new(Semaphore::new(1)),
                shutdown,
            ));
            tokio::time::timeout(Duration::from_secs(3), observed).await??;
            // The only blocking thread is fetching. Queue a reader that already
            // owns its view, exactly like WHOIS/GraphQL admission. The fetch must
            // release its thread before waiting for the writer gate.
            let view = store.query_gate().clone().read_owned().await;
            let held = Arc::new(std::sync::Mutex::new(Some(view)));
            let queued = held.clone();
            let query = tokio::task::spawn_blocking(move || {
                let _view = queued.lock().unwrap().take();
                42
            });
            send_reply.send(())?;
            let progress = tokio::time::timeout(Duration::from_secs(3), query).await;
            if progress.is_err() {
                // Release the test-owned view on regression so runtime teardown
                // cannot itself hang behind the blocked writer under test.
                held.lock().unwrap().take();
            }
            let applied = if progress.is_ok() {
                tokio::time::timeout(Duration::from_secs(3), async {
                    while store.source_serial("TEST")? != Some(10) {
                        tokio::task::yield_now().await;
                    }
                    Ok::<_, anyhow::Error>(())
                })
                .await
            } else {
                Ok(Ok(()))
            };
            stop.send(true)?;
            tokio::time::timeout(Duration::from_secs(3), worker).await???;
            assert_eq!(progress??, 42);
            applied??;
            Ok::<_, anyhow::Error>(())
        })?;
        peer.join().expect("peer thread")?;
        assert_eq!(store.source_serial("TEST")?, Some(10));
        assert_eq!(store.verify()?, 2);
        Ok(())
    }

    #[tokio::test]
    async fn shutdown_cancels_peer_admission_without_connecting_or_changing_state() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let store = registry(dir.path())?;
        let listener = listener()?;
        let (stop, shutdown) = watch::channel(false);
        let worker = tokio::spawn(run(
            store.clone(),
            "TEST".into(),
            MirrorConfig {
                encoding: Default::default(),
                endpoint: listener.local_addr()?,
                interval_seconds: 1,
                base_serial: Some(9),
                object_class_filter: Default::default(),
                allow_serial_gaps: false,
            },
            4096,
            Duration::from_secs(3),
            Arc::new(Semaphore::new(0)),
            shutdown,
        ));
        tokio::time::timeout(Duration::from_secs(2), async {
            while !store.mirror_status().contains_key("TEST") {
                tokio::task::yield_now().await;
            }
        })
        .await?;
        stop.send(true)?;
        tokio::time::timeout(Duration::from_secs(2), worker).await???;
        assert_eq!(
            listener.accept().unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
        assert_eq!(store.source_serial("TEST")?, None);
        assert_eq!(store.verify()?, 1);
        Ok(())
    }

    #[tokio::test]
    async fn shutdown_interrupts_backoff_after_releasing_peer_and_query_admission() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let store = registry(dir.path())?;
        let listener = listener()?;
        let endpoint = listener.local_addr()?;
        let peer = thread::spawn(move || -> Result<()> {
            request(&listener, "-g TEST:3:10-LAST\n")?.write_all(b"%ERROR denied\n")?;
            Ok(())
        });
        let slots = Arc::new(Semaphore::new(1));
        let (stop, shutdown) = watch::channel(false);
        let worker = tokio::spawn(run(
            store.clone(),
            "TEST".into(),
            MirrorConfig {
                endpoint,
                interval_seconds: 86400,
                base_serial: Some(9),
                encoding: Default::default(),
                object_class_filter: Default::default(),
                allow_serial_gaps: false,
            },
            4096,
            Duration::from_secs(3),
            slots.clone(),
            shutdown,
        ));
        tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                if store
                    .mirror_status()
                    .get("TEST")
                    .is_some_and(|s| s.consecutive_failures == 1)
                {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await?;
        let status = store.mirror_status();
        assert_eq!(status["TEST"].state, "error");
        assert!(status["TEST"].next_retry_unix_seconds.is_some());
        assert_eq!(slots.available_permits(), 1);
        let gate = store.query_gate().clone().try_write_owned()?;
        drop(gate);
        assert_eq!(store.source_serial("TEST")?, None);
        stop.send(true)?;
        tokio::time::timeout(Duration::from_secs(2), worker).await???;
        peer.join().unwrap()?;
        assert_eq!(store.verify()?, 1);
        Ok(())
    }

    #[tokio::test]
    async fn worker_retries_failed_batch_and_uses_the_committed_cursor() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let store = registry(dir.path())?;
        let listener = listener()?;
        let endpoint = listener.local_addr()?;
        let (observed, completed) = tokio::sync::oneshot::channel();
        let peer = thread::spawn(move || -> Result<()> {
            request(&listener, "-g TEST:3:10-LAST\n")?.write_all(MALFORMED)?;
            request(&listener, "-g TEST:3:10-LAST\n")?.write_all(VALID)?;
            request(&listener, "-g TEST:3:11-LAST\n")?
                .write_all(b"% Warning: there are no newer updates available\n")?;
            let _ = observed.send(());
            Ok(())
        });
        let (stop, shutdown) = watch::channel(false);
        let worker = tokio::spawn(run(
            store.clone(),
            String::from("TEST"),
            MirrorConfig {
                encoding: Default::default(),
                endpoint,
                interval_seconds: 1,
                base_serial: Some(9),
                object_class_filter: Default::default(),
                allow_serial_gaps: false,
            },
            4096,
            Duration::from_secs(3),
            Arc::new(Semaphore::new(2)),
            shutdown,
        ));
        tokio::time::timeout(Duration::from_secs(8), completed).await??;
        stop.send(true)?;
        tokio::time::timeout(Duration::from_secs(5), worker).await???;
        peer.join().expect("peer thread")?;
        let sources = [String::from("TEST")];
        assert_eq!(store.source_serial("TEST")?, Some(10));
        assert!(store.exact("AS64498", &sources, 1)?.is_empty());
        assert_eq!(store.exact("AS64497", &sources, 1)?.len(), 1);
        assert_eq!(
            store
                .nrtm3_journal("TEST", 10, None, 1, 4096)?
                .unwrap()
                .1
                .len(),
            1
        );
        Ok(())
    }

    #[tokio::test]
    async fn filtered_mirror_follows_serials_without_retaining_credentials_or_partial_journals()
    -> Result<()> {
        let dir = tempfile::tempdir()?;
        let store = registry(dir.path())?;
        let listener = listener()?;
        let endpoint = listener.local_addr()?;
        let (observed, completed) = tokio::sync::oneshot::channel();
        let peer =
            thread::spawn(move || -> Result<()> {
                request(&listener, "-g TEST:3:10-LAST\n")?.write_all(concat!(
                "%START Version: 3 TEST 10-12\n\n",
                "ADD 10\n\nmntner: PRIVATE-MNT\nauth: BCRYPT-PW secret-proof\nsource: TEST\n\n",
                "ADD 11\n\naut-num: AS64497\nsource: TEST\n\n",
                "DEL 12\n\naut-num: AS64496\nsource: TEST\n\n%END TEST\n"
            ).as_bytes())?;
                request(&listener, "-g TEST:3:13-LAST\n")?
                    .write_all(b"% Warning: there are no newer updates available\n")?;
                let _ = observed.send(());
                Ok(())
            });
        let config = MirrorConfig {
            encoding: Default::default(),
            endpoint,
            interval_seconds: 1,
            base_serial: Some(9),
            object_class_filter: [String::from("aut-num")].into(),
            allow_serial_gaps: false,
        };
        let (stop, shutdown) = watch::channel(false);
        let worker = tokio::spawn(run(
            store.clone(),
            "TEST".into(),
            config.clone(),
            4096,
            Duration::from_secs(3),
            Arc::new(Semaphore::new(2)),
            shutdown,
        ));
        tokio::time::timeout(Duration::from_secs(8), completed).await??;
        stop.send(true)?;
        tokio::time::timeout(Duration::from_secs(5), worker).await???;
        peer.join().expect("peer thread")?;
        assert_eq!(store.source_serial("TEST")?, Some(12));
        assert_eq!(store.verify()?, 1);
        assert!(store.nrtm3_journal("TEST", 10, None, 3, 4096).is_err());
        let sources = [String::from("TEST")];
        assert!(store.exact("PRIVATE-MNT", &sources, 1)?.is_empty());
        assert!(store.exact("AS64496", &sources, 1)?.is_empty());
        assert_eq!(store.exact("AS64497", &sources, 1)?.len(), 1);
        let status = store.mirror_status();
        assert_eq!(status["TEST"].state, "following");
        assert_eq!(status["TEST"].serial, Some(12));
        assert!(status["TEST"].last_success_unix_seconds.is_some());
        drop(store);
        tokio::task::spawn_blocking(move || -> Result<()> {
        let store = Store::open_for_service(&dir.path().join("registry.redb"))?;
        let transcript = b"%START Version: 3 TEST 13-13\n\nADD 13\n\naut-num: AS64498\nsource: TEST\n\n%END TEST\n";
        // A restart must retain the filter policy; changing it requires a fresh snapshot.
        assert!(
            store
                .apply_nrtm3(
                    "TEST",
                    (13, 13),
                    None,
                    Reader::new(&transcript[..], "TEST", 4096).unwrap()
                )
                .is_err()
        );
        let bad = b"%START Version: 3 TEST 13-14\n\nADD 13\n\naut-num: AS64498\nsource: TEST\n\nADD 14\n\nmntner: WRONG\nsource: OTHER\n\n%END TEST\n";
        assert!(
            store
                .apply_nrtm3_filtered_if(
                    "TEST",
                    (13, 14),
                    None,
                    Reader::new(&bad[..], "TEST", 4096).unwrap(),
                    Some(&config.object_class_filter),
                    || true
                )
                .is_err()
        );
        assert_eq!(store.source_serial("TEST")?, Some(12));
        assert!(store.exact("AS64498", &sources, 1)?.is_empty());
        assert_eq!(store.verify()?, 1);
        Ok(())
        }).await??;
        Ok(())
    }

    #[test]
    fn oversized_response_never_starts_an_apply() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let store = registry(dir.path())?;
        let listener = listener()?;
        let endpoint = listener.local_addr()?;
        let peer = thread::spawn(move || -> Result<()> {
            let mut response = VALID.to_vec();
            response.extend([b'\n'; 256]);
            request(&listener, "-g TEST:3:10-LAST\n")?.write_all(&response)?;
            Ok(())
        });
        let (_stop, shutdown) = watch::channel(false);
        let error = sync_once(
            &store,
            "TEST",
            &MirrorConfig {
                encoding: Default::default(),
                endpoint,
                base_serial: Some(9),
                interval_seconds: 1,
                object_class_filter: Default::default(),
                allow_serial_gaps: false,
            },
            128,
            Duration::from_secs(3),
            &shutdown,
        )
        .unwrap_err();
        peer.join().expect("peer thread")?;
        assert!(error.to_string().contains("staging byte limit"));
        assert_eq!(store.source_serial("TEST")?, None);
        assert_eq!(store.verify()?, 1);
        Ok(())
    }

    #[test]
    fn quiet_filtered_source_persists_its_cursor_and_rejects_policy_changes() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let store = registry(dir.path())?;
        let listener = listener()?;
        let endpoint = listener.local_addr()?;
        let peer = thread::spawn(move || -> Result<()> {
            for _ in 0..2 {
                request(&listener, "-g TEST:3:10-LAST\n")?
                    .write_all(b"% Warning: there are no newer updates available\n")?;
            }
            Ok(())
        });
        let (_stop, shutdown) = watch::channel(false);
        let mut config = MirrorConfig {
            encoding: Default::default(),
            endpoint,
            base_serial: Some(9),
            interval_seconds: 60,
            object_class_filter: [String::from("aut-num")].into(),
            allow_serial_gaps: false,
        };
        assert_eq!(
            sync_once(
                &store,
                "TEST",
                &config,
                4096,
                Duration::from_secs(3),
                &shutdown
            )?,
            None
        );
        assert_eq!(store.source_serial("TEST")?, Some(9));
        assert_eq!(store.verify()?, 1);
        drop(store);
        let store = Store::open_for_service(&dir.path().join("registry.redb"))?;
        config.object_class_filter = [String::from("route")].into();
        assert!(
            sync_once(
                &store,
                "TEST",
                &config,
                4096,
                Duration::from_secs(3),
                &shutdown
            )
            .is_err()
        );
        peer.join().expect("peer thread")?;
        assert_eq!(store.source_serial("TEST")?, Some(9));
        assert_eq!(store.verify()?, 1);
        Ok(())
    }

    #[tokio::test]
    async fn shutdown_prevents_a_staged_apply_waiting_for_queries() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let store = registry(dir.path())?;
        let view = store.query_gate().read().await;
        let listener = listener()?;
        let endpoint = listener.local_addr()?;
        let peer = thread::spawn(move || -> Result<()> {
            request(&listener, "-g TEST:3:10-LAST\n")?.write_all(VALID)?;
            Ok(())
        });
        let (stop, shutdown) = watch::channel(false);
        let worker = tokio::spawn(run(
            store.clone(),
            String::from("TEST"),
            MirrorConfig {
                encoding: Default::default(),
                endpoint,
                interval_seconds: 1,
                base_serial: Some(9),
                object_class_filter: Default::default(),
                allow_serial_gaps: false,
            },
            4096,
            Duration::from_secs(3),
            Arc::new(Semaphore::new(2)),
            shutdown,
        ));
        tokio::time::timeout(Duration::from_secs(5), async {
            // The fair lock refuses another reader once the writer is queued.
            while store.query_gate().try_read().is_ok() {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await?;
        stop.send(true)?;
        drop(view);
        tokio::time::timeout(Duration::from_secs(5), worker).await???;
        peer.join().expect("peer thread")?;
        assert_eq!(store.source_serial("TEST")?, None);
        assert_eq!(store.verify()?, 1);
        Ok(())
    }
}
