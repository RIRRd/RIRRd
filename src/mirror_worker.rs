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

use crate::{
    config::MirrorConfig, nrtm_client, nrtm3::Reader, source_import::Importer, storage::Store,
};

const MAX_STAGED_BYTES: u64 = 64 * 1024 * 1024;
const MAX_FETCH_TIMEOUT: Duration = Duration::from_secs(15);
const MAX_CATCHUP_SERIALS: u64 = 1024;
const MAX_CATCHUP_RETRIES: usize = 11;
/// A learned window may grow past the first guess, never past this.
const MAX_CATCHUP_WINDOW: u64 = 1 << 20;
/// Each request gets the configured timeout; one cycle gets this many.
const MAX_CYCLE_TIMEOUTS: u32 = 4;
/// Batches fetched back to back before the configured interval applies again.
const MAX_FOLLOWUPS: u32 = 256;
/// A reply this large was probably clamped by the server; ask again at once.
const FOLLOWUP_BYTES: u64 = 2 * 1024 * 1024;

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
    /// Fixed category of the latest failure. The detailed reason, which can
    /// name a peer or quote its reply, stays in the private log.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_error: Option<&'static str>,
}

/// Reduce a failure to a fixed public category for the status endpoint.
pub(crate) fn failure_category(error: &anyhow::Error) -> &'static str {
    let io = error
        .chain()
        .find_map(|cause| cause.downcast_ref::<std::io::Error>());
    let text = format!("{error:#}");
    let has = |needles: &[&str]| needles.iter().any(|needle| text.contains(needle));
    // Checked first: the quoted peer text must not select another category.
    if has(&["server error", "range became unavailable"]) {
        "server-error"
    } else if has(&["deadline exceeded"])
        || io.is_some_and(|error| {
            matches!(
                error.kind(),
                std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock
            )
        })
    {
        "deadline"
    } else if has(&["byte limit"]) {
        "oversized"
    } else if has(&["class filter changed", "outside the mirror class filter"]) {
        "filter-changed"
    } else if has(&[
        "is not the expected serial",
        "non-contiguous",
        "unexpected serial",
        "range starts at",
        "stream ended at serial",
        "requested serial range",
    ]) {
        "serial-gap"
    } else if has(&["did not run"]) {
        "not-started"
    } else if io.is_some() {
        "transport"
    } else {
        "invalid-response"
    }
}

/// What an oversized or slow reply taught about the upstream backlog.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Catchup {
    /// Highest serial the peer advertised as available.
    upper: u64,
    /// Serials per finite request that last fitted the byte cap.
    window: u64,
}

/// One name can lead to several servers, and some of them can lag. Only this
/// many polls in a row, over this time, prove that the serials restarted.
const RESTART_POLLS: u32 = 3;
const RESTART_TIME: Duration = Duration::from_secs(if cfg!(test) { 2 } else { 3600 });

/// The upstream cannot continue from our serial.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum OutOfRange {
    /// Its journal starts after the changes we need.
    Expired,
    /// Its newest serial is below ours.
    Restarted,
}

impl std::fmt::Display for OutOfRange {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Expired => "upstream journal no longer covers our serial",
            Self::Restarted => "our serial is ahead of the upstream",
        })
    }
}

impl std::error::Error for OutOfRange {}

/// Read the known range errors for a request `start-LAST`. Anything else, such
/// as a refusal, must never cause a download.
fn out_of_range(error: &str, start: u64) -> Option<OutOfRange> {
    let text = error.strip_prefix("NRTMv3 response contains a server error: ")?;
    if text.contains("Requesting serials older than ") {
        return Some(OutOfRange::Expired);
    }
    let numbers = |range: &str, separator| {
        let (first, last) = range.split_once(separator)?;
        Some((first.parse::<u64>().ok()?, last.parse::<u64>().ok()?))
    };
    // RIPE names the range it has, IRRd and RIRRd the one that is missing.
    if let Some((_, range)) = text.split_once("invalid range: Not within ") {
        let (first, last) = numbers(range.trim(), "-")?;
        return if first > last {
            None
        } else if start < first {
            Some(OutOfRange::Expired)
        } else {
            (last.checked_add(1)? < start).then_some(OutOfRange::Restarted)
        };
    }
    let range = text
        .strip_prefix("Serials ")?
        .strip_suffix(" do not exist")?;
    match numbers(range, " - ")? {
        (from, to) if from == start && to > start => Some(OutOfRange::Expired),
        (from, to) if to == start && from < start => Some(OutOfRange::Restarted),
        _ => None,
    }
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

pub(crate) fn timestamp() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

#[allow(clippy::too_many_arguments)]
pub async fn run(
    store: Arc<Store>,
    source: String,
    config: MirrorConfig,
    max_bytes: u64,
    timeout: Duration,
    peer_slots: Arc<Semaphore>,
    import: Option<Arc<Importer>>,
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

    let mut backoff = RetryBackoff::for_peer(&source, &config.endpoint);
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
        last_error: None,
    };
    status.object_class_filter.sort_unstable();
    store.set_mirror_status(source.clone(), status.clone());
    let mut catchup = None;
    let mut followups = 0;
    let mut reload = false;
    let mut restarted: Option<(Instant, u32)> = None;
    // Why the latest reload failed; polls meanwhile only repeat the range error.
    let mut reload_error = None;
    while !stopped(&shutdown) {
        if let Some(import) = &import {
            let missing = store.source_serial(&source)?.is_none()
                && (config.base_serial.is_none() || import.empty());
            let mut wait = import.wait(missing);
            if (missing || reload) && wait.is_zero() {
                match import
                    .attempt(restarted.is_some(), &mut status, &shutdown)
                    .await
                {
                    None => break,
                    Some(Ok(serial)) => {
                        // Continue from the new serial at once.
                        status.serial = serial;
                        catchup = None;
                        reload = false;
                        restarted = None;
                        reload_error = None;
                    }
                    Some(Err(_)) => {
                        wait = import.wait(missing);
                        reload_error = status.last_error;
                    }
                }
            }
            // Without a serial there is nothing to ask the upstream for.
            if missing && !wait.is_zero() {
                status.next_retry_unix_seconds = Some(timestamp().saturating_add(wait.as_secs()));
                status.consecutive_failures = import.failures();
                store.set_mirror_status(source.clone(), status.clone());
                tokio::select! {
                    biased;
                    _ = shutdown.wait_for(|stopped| *stopped) => break,
                    _ = tokio::time::sleep(wait) => {}
                }
                continue;
            }
        }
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
            crate::runtime::dedicated("rirrd-nrtm3", move || {
                let mut catchup = catchup;
                let result = fetch_once(
                    &store,
                    &source,
                    &config,
                    max_bytes,
                    timeout,
                    &mut catchup,
                    &shutdown,
                );
                (result, catchup, permit)
            })
        };
        // Network fetching never holds the query gate. Keep the peer permit
        // through commit so a delayed writer cannot accumulate staged batches.
        // A thread that could not start is a failed poll like any other.
        let (prepared, learned, peer_permit) = match attempt.await {
            Ok((prepared, learned, permit)) => (prepared, learned, Some(permit)),
            Err(_) => (
                Err(anyhow::anyhow!("scheduled NRTMv3 fetch did not run")),
                None,
                None,
            ),
        };
        catchup = learned;
        if stopped(&shutdown) {
            break;
        }
        // More is known or likely to be waiting upstream after this batch.
        let more = matches!(&prepared, Ok(Prepared::Updates { more: true, .. }));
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
                // Once applying starts, shutdown waits for commit/rollback:
                // through this task while it drains, then `runtime::settled`.
                let applied = crate::runtime::dedicated("rirrd-nrtm3", move || {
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
                            ..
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
                .unwrap_or_else(|_| Err(anyhow::anyhow!("scheduled NRTMv3 apply did not run")));
                // A reply's body is validated only while it is applied, after
                // the window that fetched it was remembered. A batch that
                // fails here may be gone or damaged upstream: probe with LAST.
                if applied.is_err() {
                    catchup = None;
                }
                applied
            }
            Err(error) => Err(error),
        };
        drop(peer_permit);
        if stopped(&shutdown) {
            break;
        }
        let failure = match result {
            Ok(serial) => {
                status.state = "following";
                status.last_error = None;
                status.last_success_unix_seconds = Some(timestamp());
                status.serial = if let Some(serial) = serial {
                    tracing::info!(%source, serial, "scheduled NRTMv3 mirror advanced");
                    Some(serial)
                } else {
                    store.source_serial(&source)?.or(config.base_serial)
                };
                None
            }
            Err(error) => {
                status.state = "error";
                status.last_error = Some(failure_category(&error));
                Some(error)
            }
        };
        let failed = failure.is_some();
        let mut wait = backoff.delay(failed, interval);
        let range = failure
            .as_ref()
            .and_then(|error| error.downcast_ref::<OutOfRange>().copied());
        restarted = (range == Some(OutOfRange::Restarted)).then(|| {
            let (since, polls) = restarted.unwrap_or((Instant::now(), 0));
            (since, polls + 1)
        });
        reload = range == Some(OutOfRange::Expired)
            || restarted.is_some_and(|(since, polls)| {
                polls >= RESTART_POLLS && since.elapsed() >= RESTART_TIME
            });
        if let Some(import) = &import
            && reload
        {
            // Reload as soon as the limit on reloads permits; until then the
            // stream is polled as usual, in case the upstream recovers.
            wait = wait.min(import.wait(false));
            status.last_error = reload_error.or(status.last_error);
        }
        if !failed {
            reload_error = None;
        }
        // A finite or clamped batch leaves a known backlog: fetch the next one
        // now. The peer permit is already released and shutdown is rechecked.
        followups = if more && !failed && followups < MAX_FOLLOWUPS {
            wait = Duration::ZERO;
            followups + 1
        } else {
            0
        };
        status.consecutive_failures = backoff.failures;
        status.checked_at_unix_seconds = timestamp();
        status.next_retry_unix_seconds = Some(
            status
                .checked_at_unix_seconds
                .saturating_add(wait.as_secs()),
        );
        if let Some(error) = failure {
            // The chain can name the peer and quote its error line, so it goes
            // to the private log only; the status keeps the fixed category.
            tracing::warn!(%source, category = failure_category(&error),
                reason = %format!("{error:#}"), failures = backoff.failures,
                retry_seconds = wait.as_secs_f64(),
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
        more: bool,
    },
}

fn fetch_once(
    store: &Store,
    source: &str,
    config: &MirrorConfig,
    max_bytes: u64,
    timeout: Duration,
    catchup: &mut Option<Catchup>,
    shutdown: &watch::Receiver<bool>,
) -> Result<Prepared> {
    let result = fetch_cycle(store, source, config, max_bytes, timeout, catchup, shutdown);
    // Only a slow or oversized reply says the window was too wide. Any other
    // failure may mean the range is gone: probe with LAST again next time.
    if let Err(error) = &result
        && !matches!(failure_category(error), "deadline" | "oversized")
    {
        *catchup = None;
    }
    result
}

fn fetch_cycle(
    store: &Store,
    source: &str,
    config: &MirrorConfig,
    max_bytes: u64,
    timeout: Duration,
    catchup: &mut Option<Catchup>,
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
    // Each request has its own deadline, so a slow first reply cannot starve
    // the narrower retry. The whole cycle stays bounded as well.
    let deadline = Instant::now()
        .checked_add(timeout.saturating_mul(MAX_CYCLE_TIMEOUTS))
        .context("NRTMv3 fetch deadline overflow")?;
    // After an oversized reply go straight to a finite range that fitted,
    // instead of downloading and discarding the same LAST reply every poll.
    let mut window = catchup.map(|state| state.window);
    let mut upper = catchup.map_or(0, |state| state.upper);
    let mut requested_end = window
        .and_then(|window| start.checked_add(window - 1))
        .filter(|end| *end < upper);
    if requested_end.is_none() {
        *catchup = None;
    }
    let mut retries = 0;
    loop {
        let remaining_time = deadline
            .saturating_duration_since(Instant::now())
            .min(timeout);
        ensure!(!remaining_time.is_zero(), "NRTMv3 fetch deadline exceeded");
        let requested = Instant::now();
        let Some(mut response) = nrtm_client::fetch_until(
            &config.endpoint,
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
            if stopped(shutdown) {
                return Ok(Prepared::Idle);
            }
            if initial_base.is_none() {
                store.check_idle_mirror(source, base, &config.object_class_filter)?;
            } else if !config.object_class_filter.is_empty() {
                return Ok(Prepared::ConfirmBase(base));
            }
            return Ok(Prepared::Idle);
        };
        let mut stage = tempfile::tempfile().context("creating private NRTMv3 staging file")?;
        let mut remaining = max_bytes;
        let mut buffer = [0; 16 * 1024];
        let mut slow = false;
        let oversized = loop {
            if stopped(shutdown) {
                return Ok(Prepared::Idle);
            }
            let capacity = buffer
                .len()
                .min(usize::try_from(remaining).unwrap_or(usize::MAX))
                .max(1);
            let bytes = match response.read(&mut buffer[..capacity]) {
                Ok(bytes) => bytes,
                // A reply too slow for one request is narrowed like one too
                // large, provided its header arrived to bound the retry.
                Err(error)
                    if matches!(
                        error.kind(),
                        std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock
                    ) && remaining < max_bytes =>
                {
                    slow = true;
                    break true;
                }
                Err(error) => return Err(error).context("reading NRTMv3 mirror response"),
            };
            if bytes == 0 {
                break false;
            }
            if remaining == 0 {
                break true;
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
        .map_err(|error| {
            if slow {
                return anyhow::anyhow!("NRTMv3 fetch deadline exceeded");
            }
            // A finite range can also end past the upstream's newest serial.
            let range = out_of_range(&error, start).filter(|_| requested_end.is_none());
            let error = anyhow::Error::msg(error);
            match range {
                Some(range) => error.context(range),
                None => error,
            }
        })?;
        let range = transcript.range();
        if range.0 != start {
            let error = anyhow::anyhow!("NRTMv3 mirror response starts at an unexpected serial");
            return Err(if range.0 > start && requested_end.is_none() {
                error.context(OutOfRange::Expired)
            } else {
                error
            });
        }
        ensure!(
            requested_end.is_none_or(|end| range.1 <= end),
            "NRTMv3 mirror response exceeds the requested serial range"
        );
        upper = upper.max(range.1);
        if !oversized {
            let staged = max_bytes - remaining;
            if let Some(serials) = window.filter(|_| range.1 < upper) {
                // Widen only when the reply left room for twice as much, in
                // bytes and in time, and never in the cycle that narrowed the
                // window: the wider request is the one that just failed.
                let roomy = staged <= max_bytes / 2 && requested.elapsed() <= remaining_time / 2;
                let window = if requested_end.is_some() && retries == 0 && roomy {
                    serials.saturating_mul(2).min(MAX_CATCHUP_WINDOW)
                } else {
                    serials
                };
                *catchup = Some(Catchup { upper, window });
            } else {
                *catchup = None;
            }
            return Ok(Prepared::Updates {
                transcript,
                initial_base,
                more: range.1 < upper
                    || range.1 - range.0 >= MAX_CATCHUP_SERIALS - 1
                    || staged >= FOLLOWUP_BYTES,
            });
        }
        // The oversized body is never applied. Its validated header supplies an
        // available upper bound, then each retry reduces the same starting range.
        // Every attempt shares one staged-file byte cap and the cycle deadline.
        if retries >= MAX_CATCHUP_RETRIES || range.1 == start {
            anyhow::bail!(if slow {
                "NRTMv3 fetch deadline exceeded"
            } else {
                "NRTMv3 mirror response exceeds staging byte limit"
            });
        }
        let serials = (range.1 - start)
            .div_ceil(2)
            .min(window.unwrap_or(MAX_CATCHUP_SERIALS));
        window = Some(serials);
        *catchup = Some(Catchup {
            upper,
            window: serials,
        });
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
    sync_with(
        store, source, config, max_bytes, timeout, &mut None, shutdown,
    )
}

#[cfg(test)]
fn sync_with(
    store: &Store,
    source: &str,
    config: &MirrorConfig,
    max_bytes: u64,
    timeout: Duration,
    catchup: &mut Option<Catchup>,
    shutdown: &watch::Receiver<bool>,
) -> Result<Option<u64>> {
    match fetch_once(store, source, config, max_bytes, timeout, catchup, shutdown)? {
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
            ..
        } => store
            .apply_nrtm3_filtered_if(
                source,
                transcript.range(),
                initial_base,
                transcript,
                (!config.object_class_filter.is_empty()).then_some(&config.object_class_filter),
                || !stopped(shutdown),
            )
            .map(Some)
            // As in `run`: a failed apply forgets the learned window.
            .inspect_err(|_| *catchup = None),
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
    fn only_known_range_errors_mean_that_the_serial_is_out_of_range() {
        use OutOfRange::{Expired, Restarted};
        for (text, expected) in [
            ("401: invalid range: Not within 101-200", Some(Expired)),
            ("401: invalid range: Not within 10-49", None),
            ("401: invalid range: Not within 10-48", Some(Restarted)),
            ("401: invalid range: Not within 10-200", None),
            ("401: invalid range: Not within 200-101", None),
            ("401: invalid range: Not within x-y", None),
            (
                "401: Requesting serials older than 14 days will be rejected",
                Some(Expired),
            ),
            ("Serials 50 - 101 do not exist", Some(Expired)),
            ("Serials 20 - 50 do not exist", Some(Restarted)),
            ("Serials 20 - 101 do not exist", None),
            ("Access denied", None),
            ("Requested NRTMv3 range is unavailable", None),
            ("unknown source", None),
        ] {
            let error = format!("NRTMv3 response contains a server error: {text}");
            assert_eq!(out_of_range(&error, 50), expected, "{text}");
        }
        assert_eq!(out_of_range("Serials 50 - 101 do not exist", 50), None);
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
            endpoint: endpoint.into(),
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
            endpoint: endpoint.into(),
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
            endpoint: endpoint.into(),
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
    fn finite_catchup_gives_each_request_its_own_deadline() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let store = registry(dir.path())?;
        let listener = listener()?;
        let endpoint = listener.local_addr()?;
        // Each reply fits a fresh two-second deadline; the pair would not fit
        // a shared one, which used to fail every catch-up over a slow link.
        let reply_delay = Duration::from_millis(1200);
        let peer = thread::spawn(move || -> Result<()> {
            let mut first = request(&listener, "-g TEST:3:10-LAST\n")?;
            thread::sleep(reply_delay);
            first.write_all(&catchup_transcript(10, 13, 40))?;
            drop(first);
            let mut second = request(&listener, "-g TEST:3:10-11\n")?;
            thread::sleep(reply_delay);
            second.write_all(&catchup_transcript(10, 11, 40))?;
            Ok(())
        });
        let config = MirrorConfig {
            endpoint: endpoint.into(),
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
                Duration::from_secs(2),
                &shutdown
            )?,
            Some(11)
        );
        assert_eq!(store.verify()?, 3);
        peer.join().unwrap()?;
        Ok(())
    }

    #[test]
    fn slow_last_reply_is_narrowed_from_its_header_instead_of_failing_forever() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let store = registry(dir.path())?;
        let listener = listener()?;
        let endpoint = listener.local_addr()?;
        let (done, wait) = std::sync::mpsc::channel::<()>();
        let peer = thread::spawn(move || -> Result<()> {
            // The header arrives, then the body stalls past the request deadline.
            let mut first = request(&listener, "-g TEST:3:10-LAST\n")?;
            first.write_all(b"%START Version: 3 TEST 10-13\n\nADD 10\n\n")?;
            request(&listener, "-g TEST:3:10-11\n")?.write_all(&catchup_transcript(10, 11, 40))?;
            let _ = wait.recv_timeout(Duration::from_secs(5));
            drop(first);
            Ok(())
        });
        let config = MirrorConfig {
            endpoint: endpoint.into(),
            interval_seconds: 60,
            base_serial: Some(9),
            encoding: Default::default(),
            object_class_filter: Default::default(),
            allow_serial_gaps: false,
        };
        let (_stop, shutdown) = watch::channel(false);
        let mut catchup = None;
        let result = sync_with(
            &store,
            "TEST",
            &config,
            4096,
            Duration::from_millis(700),
            &mut catchup,
            &shutdown,
        );
        let _ = done.send(());
        assert_eq!(result?, Some(11));
        // The window that fitted, not the one that was too slow.
        assert_eq!(
            catchup,
            Some(Catchup {
                upper: 13,
                window: 2
            })
        );
        peer.join().unwrap()?;
        Ok(())
    }

    #[test]
    fn a_window_narrowed_for_time_is_not_widened_until_a_reply_is_quick() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let store = registry(dir.path())?;
        let listener = listener()?;
        let endpoint = listener.local_addr()?;
        let (done, wait) = std::sync::mpsc::channel::<()>();
        let peer = thread::spawn(move || -> Result<()> {
            // The LAST reply and the first finite range stall after their
            // header. The second finite range is small and arrives at once.
            let mut stalled = Vec::new();
            for (query, last) in [("10-LAST", 49), ("10-29", 29)] {
                let mut reply = request(&listener, &format!("-g TEST:3:{query}\n"))?;
                reply.write_all(
                    format!("%START Version: 3 TEST 10-{last}\n\nADD 10\n\n").as_bytes(),
                )?;
                stalled.push(reply);
            }
            request(&listener, "-g TEST:3:10-19\n")?.write_all(&catchup_transcript(10, 19, 1))?;
            // Ten serials fitted. Twenty were too slow and are not asked for
            // again, and a reply that takes most of its deadline widens nothing.
            let mut slow = request(&listener, "-g TEST:3:20-29\n")?;
            thread::sleep(Duration::from_millis(800));
            slow.write_all(&catchup_transcript(20, 29, 1))?;
            drop(slow);
            // A quick reply does.
            request(&listener, "-g TEST:3:30-39\n")?.write_all(&catchup_transcript(30, 39, 1))?;
            request(&listener, "-g TEST:3:40-LAST\n")?.write_all(&catchup_transcript(40, 49, 1))?;
            let _ = wait.recv_timeout(Duration::from_secs(5));
            drop(stalled);
            Ok(())
        });
        let config = MirrorConfig {
            endpoint: endpoint.into(),
            interval_seconds: 60,
            base_serial: Some(9),
            encoding: Default::default(),
            object_class_filter: Default::default(),
            allow_serial_gaps: false,
        };
        let (_stop, shutdown) = watch::channel(false);
        let mut catchup = None;
        let mut poll = || {
            let result = sync_with(
                &store,
                "TEST",
                &config,
                4096,
                Duration::from_millis(1200),
                &mut catchup,
                &shutdown,
            );
            result.map(|serial| (serial, catchup.map(|state| state.window)))
        };
        let polls = [poll(), poll(), poll(), poll()];
        let _ = done.send(());
        let [narrowed, slow, quick, last] = polls;
        assert_eq!(narrowed?, (Some(19), Some(10)));
        assert_eq!(slow?, (Some(29), Some(10)));
        assert_eq!(quick?, (Some(39), Some(20)));
        assert_eq!(last?, (Some(49), None));
        peer.join().unwrap()?;
        Ok(())
    }

    #[test]
    fn remembered_window_skips_the_oversized_last_probe_and_resets_on_other_errors() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let store = registry(dir.path())?;
        let listener = listener()?;
        let endpoint = listener.local_addr()?;
        let peer = thread::spawn(move || -> Result<()> {
            for (query, last) in [("10-LAST", 29), ("10-19", 19), ("10-14", 14), ("10-11", 11)] {
                request(&listener, &format!("-g TEST:3:{query}\n"))?
                    .write_all(&catchup_transcript(10, last, 40))?;
            }
            // No second LAST download: the learned window is requested directly.
            request(&listener, "-g TEST:3:12-13\n")?.write_all(&catchup_transcript(12, 13, 40))?;
            // Small replies leave room, so the window widens.
            request(&listener, "-g TEST:3:14-15\n")?.write_all(&catchup_transcript(14, 15, 1))?;
            request(&listener, "-g TEST:3:16-19\n")?.write_all(b"%ERROR:401: invalid range\n")?;
            request(&listener, "-g TEST:3:16-LAST\n")?.write_all(&catchup_transcript(16, 16, 1))?;
            Ok(())
        });
        let config = MirrorConfig {
            endpoint: endpoint.into(),
            interval_seconds: 60,
            base_serial: Some(9),
            encoding: Default::default(),
            object_class_filter: Default::default(),
            allow_serial_gaps: false,
        };
        let (_stop, shutdown) = watch::channel(false);
        let mut catchup = None;
        let poll = |catchup: &mut Option<Catchup>| {
            sync_with(
                &store,
                "TEST",
                &config,
                320,
                Duration::from_secs(3),
                catchup,
                &shutdown,
            )
        };
        assert_eq!(poll(&mut catchup)?, Some(11));
        assert_eq!(
            catchup,
            Some(Catchup {
                upper: 29,
                window: 2
            })
        );
        assert_eq!(poll(&mut catchup)?, Some(13));
        assert_eq!(poll(&mut catchup)?, Some(15));
        assert_eq!(
            catchup,
            Some(Catchup {
                upper: 29,
                window: 4
            })
        );
        let error = poll(&mut catchup).unwrap_err();
        assert_eq!(failure_category(&error), "server-error");
        assert!(format!("{error:#}").contains("invalid range"));
        assert_eq!(catchup, None);
        assert_eq!(poll(&mut catchup)?, Some(16));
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
            endpoint: endpoint.into(),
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
    fn failures_reduce_to_fixed_public_categories() {
        let io = |kind| anyhow::Error::new(io::Error::new(kind, "peer 192.0.2.1:43"));
        for (error, category) in [
            (io(io::ErrorKind::TimedOut), "deadline"),
            (io(io::ErrorKind::ConnectionRefused), "transport"),
            (
                anyhow::anyhow!("NRTMv3 fetch deadline exceeded"),
                "deadline",
            ),
            (
                anyhow::anyhow!("NRTMv3 mirror response exceeds staging byte limit"),
                "oversized",
            ),
            (
                anyhow::anyhow!("NRTMv3 serial 12 is not the expected serial 11"),
                "serial-gap",
            ),
            (
                anyhow::anyhow!("NRTMv3 class filter changed; explicit snapshot reset required"),
                "filter-changed",
            ),
            (
                anyhow::anyhow!("NRTMv3 response contains a server error: byte limit"),
                "server-error",
            ),
            (
                anyhow::anyhow!("missing NRTMv3 END trailer"),
                "invalid-response",
            ),
        ] {
            assert_eq!(failure_category(&error), category);
        }
    }

    #[tokio::test]
    async fn finite_batch_is_followed_at_once_without_waiting_an_interval() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let store = registry(dir.path())?;
        let listener = listener()?;
        let endpoint = listener.local_addr()?;
        let peer = thread::spawn(move || -> Result<()> {
            request(&listener, "-g TEST:3:10-LAST\n")?
                .write_all(&catchup_transcript(10, 13, 40))?;
            request(&listener, "-g TEST:3:10-11\n")?.write_all(&catchup_transcript(10, 11, 40))?;
            // The interval is a day: only an immediate follow-up reaches here.
            request(&listener, "-g TEST:3:12-LAST\n")?
                .write_all(&catchup_transcript(12, 13, 40))?;
            Ok(())
        });
        let (stop, shutdown) = watch::channel(false);
        let worker = tokio::spawn(run(
            store.clone(),
            "TEST".into(),
            MirrorConfig {
                endpoint: endpoint.into(),
                interval_seconds: 86400,
                base_serial: Some(9),
                encoding: Default::default(),
                object_class_filter: Default::default(),
                allow_serial_gaps: false,
            },
            320,
            Duration::from_secs(3),
            Arc::new(Semaphore::new(1)),
            None,
            shutdown,
        ));
        tokio::time::timeout(Duration::from_secs(8), async {
            while store.source_serial("TEST")? != Some(13) {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            Ok::<_, anyhow::Error>(())
        })
        .await??;
        let status = store.mirror_status();
        assert_ne!(status["TEST"].state, "error");
        assert_eq!(status["TEST"].last_error, None);
        stop.send(true)?;
        tokio::time::timeout(Duration::from_secs(3), worker).await???;
        peer.join().unwrap()?;
        assert_eq!(store.verify()?, 5);
        Ok(())
    }

    #[tokio::test]
    async fn a_batch_that_fails_while_applied_resets_the_window_to_a_last_probe() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let store = registry(dir.path())?;
        let listener = listener()?;
        let endpoint = listener.local_addr()?;
        let peer = thread::spawn(move || -> Result<()> {
            for (query, last) in [("10-LAST", 29), ("10-19", 19), ("10-14", 14), ("10-11", 11)] {
                request(&listener, &format!("-g TEST:3:{query}\n"))?
                    .write_all(&catchup_transcript(10, last, 40))?;
            }
            // The learned window is requested at once. Its header is valid,
            // so the fetch succeeds; the body ends before serial 13 and %END.
            request(&listener, "-g TEST:3:12-13\n")?.write_all(
                b"%START Version: 3 TEST 12-13\n\nADD 12\n\naut-num: AS64499\nsource: TEST\n\n",
            )?;
            // Not 12-13 again, and not the widened 12-15.
            request(&listener, "-g TEST:3:12-LAST\n")?.write_all(&catchup_transcript(12, 13, 1))?;
            Ok(())
        });
        let (stop, shutdown) = watch::channel(false);
        let worker = tokio::spawn(run(
            store.clone(),
            "TEST".into(),
            MirrorConfig {
                endpoint: endpoint.into(),
                interval_seconds: 1,
                base_serial: Some(9),
                encoding: Default::default(),
                object_class_filter: Default::default(),
                allow_serial_gaps: false,
            },
            320,
            Duration::from_secs(3),
            Arc::new(Semaphore::new(1)),
            None,
            shutdown,
        ));
        let mut failed = false;
        tokio::time::timeout(Duration::from_secs(10), async {
            while store.source_serial("TEST")? != Some(13) {
                failed |= store
                    .mirror_status()
                    .get("TEST")
                    .is_some_and(|status| status.last_error == Some("invalid-response"));
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            Ok::<_, anyhow::Error>(())
        })
        .await??;
        assert!(failed, "the truncated batch was not reported");
        stop.send(true)?;
        tokio::time::timeout(Duration::from_secs(3), worker).await???;
        peer.join().unwrap()?;
        // Nothing of the truncated batch was kept.
        assert_eq!(store.verify()?, 5);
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
                    endpoint: endpoint.into(),
                    interval_seconds: 60,
                    base_serial: Some(9),
                    object_class_filter: Default::default(),
                    allow_serial_gaps: false,
                },
                4096,
                Duration::from_secs(3),
                Arc::new(Semaphore::new(1)),
                None,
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
                endpoint: listener.local_addr()?.into(),
                interval_seconds: 1,
                base_serial: Some(9),
                object_class_filter: Default::default(),
                allow_serial_gaps: false,
            },
            4096,
            Duration::from_secs(3),
            Arc::new(Semaphore::new(0)),
            None,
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
    async fn a_refused_worker_thread_is_a_failed_poll_and_not_the_end() -> Result<()> {
        use crate::runtime::REFUSED_STARTS;
        let dir = tempfile::tempdir()?;
        let store = registry(dir.path())?;
        let listener = listener()?;
        let endpoint = listener.local_addr()?;
        let (asked, mut requested) = tokio::sync::mpsc::unbounded_channel();
        let (send_reply, reply) = std::sync::mpsc::channel::<()>();
        let peer = thread::spawn(move || -> Result<()> {
            for _ in 0..2 {
                let mut socket = request(&listener, "-g TEST:3:10-LAST\n")?;
                asked.send(())?;
                reply.recv_timeout(Duration::from_secs(10))?;
                socket.write_all(VALID)?;
            }
            Ok(())
        });
        let (stop, shutdown) = watch::channel(false);
        // The tests' runtime has one thread, so the counter reaches the worker.
        REFUSED_STARTS.set(1);
        let worker = tokio::spawn(run(
            store.clone(),
            "TEST".into(),
            MirrorConfig {
                encoding: Default::default(),
                endpoint: endpoint.into(),
                interval_seconds: 1,
                base_serial: Some(9),
                object_class_filter: Default::default(),
                allow_serial_gaps: false,
            },
            4096,
            Duration::from_secs(3),
            Arc::new(Semaphore::new(1)),
            None,
            shutdown,
        ));
        tokio::time::timeout(Duration::from_secs(30), async {
            // The fetch thread did not start, and the next poll asks upstream.
            requested.recv().await.context("no retry")?;
            let status = store.mirror_status();
            assert_eq!(status["TEST"].consecutive_failures, 1);
            assert_eq!(status["TEST"].last_error, Some("not-started"));
            // Now the thread that applies the reply does not start.
            REFUSED_STARTS.set(1);
            send_reply.send(())?;
            requested.recv().await.context("no retry")?;
            assert_eq!(store.mirror_status()["TEST"].consecutive_failures, 2);
            assert_eq!(store.source_serial("TEST")?, None);
            send_reply.send(())?;
            while store.source_serial("TEST")? != Some(10) {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            Ok::<_, anyhow::Error>(())
        })
        .await??;
        stop.send(true)?;
        tokio::time::timeout(Duration::from_secs(3), worker).await???;
        peer.join().unwrap()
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
                endpoint: endpoint.into(),
                interval_seconds: 86400,
                base_serial: Some(9),
                encoding: Default::default(),
                object_class_filter: Default::default(),
                allow_serial_gaps: false,
            },
            4096,
            Duration::from_secs(3),
            slots.clone(),
            None,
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
        assert_eq!(status["TEST"].last_error, Some("server-error"));
        assert!(
            !serde_json::to_string(&status["TEST"])?.contains("denied"),
            "the peer's error text stays out of the public status"
        );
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
                endpoint: endpoint.into(),
                interval_seconds: 1,
                base_serial: Some(9),
                object_class_filter: Default::default(),
                allow_serial_gaps: false,
            },
            4096,
            Duration::from_secs(3),
            Arc::new(Semaphore::new(2)),
            None,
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
            endpoint: endpoint.into(),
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
            None,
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
                endpoint: endpoint.into(),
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
            for _ in 0..4 {
                request(&listener, "-g TEST:3:10-LAST\n")?
                    .write_all(b"% Warning: there are no newer updates available\n")?;
            }
            Ok(())
        });
        let (_stop, shutdown) = watch::channel(false);
        let mut config = MirrorConfig {
            encoding: Default::default(),
            endpoint: endpoint.into(),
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
        let poll = |config: &MirrorConfig| {
            fetch_once(
                &store,
                "TEST",
                config,
                4096,
                Duration::from_secs(3),
                &mut None,
                &shutdown,
            )
        };
        // A confirmed cursor requires neither a writer nor another thread.
        assert!(matches!(poll(&config)?, Prepared::Idle));
        // Both changing and dropping the filter require a fresh snapshot.
        for changed in [["route".to_owned()].into(), Default::default()] {
            config.object_class_filter = changed;
            let Err(error) = poll(&config) else {
                anyhow::bail!("changed policy accepted on a quiet poll")
            };
            assert_eq!(failure_category(&error), "filter-changed");
        }
        peer.join().expect("peer thread")?;
        assert_eq!(store.source_serial("TEST")?, Some(9));
        assert_eq!(store.verify()?, 1);
        Ok(())
    }

    #[test]
    fn quiet_poll_cannot_repin_a_cursor_cleared_during_the_fetch() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let store = registry(dir.path())?;
        let listener = listener()?;
        let config = MirrorConfig {
            encoding: Default::default(),
            endpoint: listener.local_addr()?.into(),
            base_serial: None,
            interval_seconds: 60,
            object_class_filter: ["aut-num".to_owned()].into(),
            allow_serial_gaps: false,
        };
        store.confirm_mirror_base("TEST", 9, &config.object_class_filter)?;
        let concurrent = store.clone();
        let peer = thread::spawn(move || -> Result<()> {
            let mut stream = request(&listener, "-g TEST:3:10-LAST\n")?;
            let new = crate::rpsl::parse("aut-num: AS64499\nsource: TEST\n")
                .map_err(anyhow::Error::msg)?;
            concurrent.replace_source("TEST", [Ok(new)])?;
            stream.write_all(b"% Warning: there are no newer updates available\n")?;
            Ok(())
        });
        let (_stop, shutdown) = watch::channel(false);
        let result = sync_once(
            &store,
            "TEST",
            &config,
            4096,
            Duration::from_secs(3),
            &shutdown,
        );
        peer.join().expect("peer thread")?;
        assert!(result.unwrap_err().to_string().contains("cursor"));
        assert_eq!(store.source_serial("TEST")?, None);
        assert_eq!(store.mirror_class_filter("TEST")?, None);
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
                endpoint: endpoint.into(),
                interval_seconds: 1,
                base_serial: Some(9),
                object_class_filter: Default::default(),
                allow_serial_gaps: false,
            },
            4096,
            Duration::from_secs(3),
            Arc::new(Semaphore::new(2)),
            None,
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
