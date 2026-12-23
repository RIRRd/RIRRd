//! Bounded snapshot acquisition over HTTPS or, where the operator allows it for a
//! source, over HTTP and FTP. Publishing this batch never opens a database.
mod ftp;

use serde::Serialize;
use sha2::{Digest, Sha256};
use std::{
    fmt,
    fs::{self, File},
    io::{Read, Write},
    path::Path,
    sync::{
        Mutex,
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
    },
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use ureq::{
    Agent,
    http::{Uri, header},
    tls::{RootCerts, TlsConfig, TlsProvider},
};

const MAX_FILES: usize = 64;
const MAX_URL: usize = 4096;
const MAX_HEADERS: usize = 16 * 1024;
const MAX_ATTEMPTS: u32 = 3;
const MAX_REDIRECTS: usize = 5;

#[derive(Clone, Copy)]
pub struct Limits {
    pub max_file_bytes: u64,
    pub max_total_bytes: u64,
    pub timeout: Duration,
    pub parallel: usize,
}

#[derive(Clone, Debug, Serialize)]
pub struct Failure {
    pub schema_version: u8,
    pub kind: &'static str,
    pub code: &'static str,
    pub retryable: bool,
    pub refused: bool,
    pub retry_after_seconds: Option<u64>,
}
impl Failure {
    fn new(code: &'static str, retryable: bool) -> Self {
        Self {
            schema_version: 1,
            kind: "snapshot-fetch-error",
            code,
            retryable,
            refused: false,
            retry_after_seconds: None,
        }
    }
}
impl fmt::Display for Failure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "snapshot acquisition failed ({})", self.code)
    }
}
impl std::error::Error for Failure {}
type Result<T> = std::result::Result<T, Failure>;

#[derive(Clone, Debug, Serialize)]
pub struct Download {
    pub url: String,
    pub final_url: String,
    pub file: String,
    pub bytes: u64,
    pub sha256: String,
    pub transport: &'static str,
    pub transport_authenticated: bool,
    pub last_modified: Option<String>,
    pub fetched_at_unix_seconds: u64,
    pub attempts: u32,
}
#[derive(Debug, Serialize)]
pub struct Report {
    pub schema_version: u8,
    pub kind: &'static str,
    pub downloads: Vec<Download>,
    /// Response body bytes delivered to us, including unsuccessful attempts.
    pub network_bytes: u64,
}

#[derive(Clone, Copy)]
enum Policy {
    Https,
    /// Also `http://` and `ftp://`, which authenticate neither server nor data.
    Plaintext,
    #[cfg(test)]
    LoopbackHttp,
}
fn parse_uri(url: &str, policy: Policy) -> Result<Uri> {
    if url.len() > MAX_URL
        || url
            .bytes()
            .any(|b| b.is_ascii_control() || b.is_ascii_whitespace() || matches!(b, b'#' | b'\\'))
    {
        return Err(Failure::new("invalid_argument", false));
    }
    let uri: Uri = url
        .parse()
        .map_err(|_| Failure::new("invalid_argument", false))?;
    let host = uri
        .authority()
        .ok_or_else(|| Failure::new("invalid_argument", false))?;
    if host.as_str().contains('@')
        || host.host().is_empty()
        || host.host().contains('%')
        || (host.as_str() != host.host() && host.port_u16().is_none_or(|p| p == 0))
    {
        return Err(Failure::new("invalid_argument", false));
    }
    let permitted = match policy {
        Policy::Https => uri.scheme_str() == Some("https"),
        Policy::Plaintext => match uri.scheme_str() {
            Some("https" | "http") => true,
            Some("ftp") => ftp::valid(&uri),
            _ => false,
        },
        #[cfg(test)]
        Policy::LoopbackHttp => {
            uri.scheme_str() == Some("http")
                && host
                    .host()
                    .trim_matches(['[', ']'])
                    .parse::<std::net::IpAddr>()
                    .is_ok_and(|ip| ip.is_loopback())
        }
    };
    if !permitted {
        return Err(Failure::new("invalid_argument", false));
    }
    Ok(uri)
}

fn agent(policy: Policy) -> Agent {
    let https_only = match policy {
        Policy::Https => true,
        Policy::Plaintext => false,
        #[cfg(test)]
        Policy::LoopbackHttp => false,
    };
    Agent::config_builder()
        .https_only(https_only)
        .proxy(None)
        .http_status_as_error(false)
        .max_redirects(0)
        .max_response_header_size(MAX_HEADERS)
        .max_idle_connections(2)
        .max_idle_connections_per_host(2)
        .input_buffer_size(64 * 1024)
        .output_buffer_size(8 * 1024)
        .tls_config(
            TlsConfig::builder()
                .provider(TlsProvider::Rustls)
                .root_certs(RootCerts::WebPki)
                .build(),
        )
        .build()
        .into()
}
fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

struct Budget<'a> {
    stopped: &'a (dyn Fn() -> bool + Sync),
    bytes: AtomicU64,
    cancelled: AtomicBool,
    limit: u64,
    deadline: Instant,
}
impl Budget<'_> {
    fn remaining(&self) -> Result<Duration> {
        if self.cancelled.load(Ordering::Acquire) || (self.stopped)() {
            return Err(Failure::new("cancelled", false));
        }
        let remaining = self.deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(Failure::new("deadline", true));
        }
        Ok(remaining)
    }
    fn charge(&self, bytes: u64) -> Result<()> {
        let mut previous = self.bytes.load(Ordering::Acquire);
        loop {
            let next = previous
                .checked_add(bytes)
                .filter(|total| *total <= self.limit)
                .ok_or_else(|| Failure::new("total_byte_limit", false))?;
            match self.bytes.compare_exchange_weak(
                previous,
                next,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => break,
                Err(current) => previous = current,
            }
        }
        Ok(())
    }
    fn wait(&self, delay: Duration) -> Result<()> {
        if delay >= self.remaining()? {
            return Err(Failure::new("deadline", true));
        }
        let until = Instant::now() + delay;
        while Instant::now() < until {
            self.remaining()?;
            std::thread::sleep(
                until
                    .saturating_duration_since(Instant::now())
                    .min(Duration::from_millis(50)),
            );
        }
        Ok(())
    }
}

fn transport_error(error: ureq::Error) -> Failure {
    match error {
        ureq::Error::Tls(_) | ureq::Error::Rustls(_) | ureq::Error::TlsRequired => {
            Failure::new("tls", false)
        }
        ureq::Error::Io(_)
        | ureq::Error::HostNotFound
        | ureq::Error::ConnectionFailed
        | ureq::Error::Timeout(_) => Failure::new("transport", true),
        _ => Failure::new("protocol", false),
    }
}

/// HTTP-date and decimal delay-seconds (RFC 9110 section 10.2.3).
fn retry_after(value: &str, current: i64) -> Option<u64> {
    let value = value.trim();
    if value.is_empty() || value.len() > 128 {
        return None;
    }
    if value.bytes().all(|b| b.is_ascii_digit()) {
        return Some(value.parse().unwrap_or(u64::MAX));
    }
    use time::{OffsetDateTime, format_description::well_known::Rfc2822};
    let parsed = OffsetDateTime::parse(value, &Rfc2822).ok().or_else(|| {
        if let Some((weekday, rest)) = value.split_once(", ") {
            let (date, clock) = rest.split_once(' ')?;
            let fields: Vec<_> = date.split('-').collect();
            if fields.len() != 3 || fields[2].len() != 2 {
                return None;
            }
            let short = weekday.get(..3)?;
            let yy: i32 = fields[2].parse().ok()?;
            let current_year = OffsetDateTime::from_unix_timestamp(current).ok()?.year();
            let mut year = current_year / 100 * 100 + yy;
            if year > current_year + 50 {
                year -= 100;
            }
            let expanded = format!("{short}, {} {} {year} {clock}", fields[0], fields[1]);
            OffsetDateTime::parse(&expanded, &Rfc2822).ok()
        } else {
            let parts: Vec<_> = value.split_ascii_whitespace().collect();
            if parts.len() != 5 {
                return None;
            }
            let expanded = format!(
                "{}, {} {} {} {} GMT",
                parts[0], parts[2], parts[1], parts[4], parts[3]
            );
            OffsetDateTime::parse(&expanded, &Rfc2822).ok()
        }
    })?;
    Some(parsed.unix_timestamp().saturating_sub(current).max(0) as u64)
}

fn redirect_uri(base: &Uri, location: &str, policy: Policy) -> Result<Uri> {
    let fail = || Failure::new("redirect", false);
    // Never from HTTPS to less, and from HTTP only to HTTPS or the same server.
    let policy = match policy {
        Policy::Plaintext if base.scheme_str() == Some("https") => Policy::Https,
        policy => policy,
    };
    if location.is_empty()
        || location.len() > MAX_URL
        || location
            .bytes()
            .any(|b| b.is_ascii_control() || b.is_ascii_whitespace() || matches!(b, b'#' | b'\\'))
    {
        return Err(fail());
    }
    let scheme = base.scheme_str().ok_or_else(fail)?;
    let authority = base.authority().ok_or_else(fail)?;
    let resolved = if location.starts_with("//") {
        format!("{scheme}:{location}")
    } else if location
        .parse::<Uri>()
        .ok()
        .is_some_and(|uri| uri.scheme().is_some())
    {
        location.to_owned()
    } else {
        let path = if location.starts_with('?') {
            format!("{}{location}", base.path())
        } else if location.starts_with('/') {
            location.to_owned()
        } else {
            format!(
                "{}/{}",
                base.path()
                    .rsplit_once('/')
                    .map_or("", |(directory, _)| directory),
                location
            )
        };
        let (path, query) = path
            .split_once('?')
            .map_or((path.as_str(), None), |(p, q)| (p, Some(q)));
        let mut parts = Vec::new();
        for part in path.split('/') {
            match part {
                "." => {}
                ".." => {
                    parts.pop();
                }
                _ => parts.push(part),
            }
        }
        let mut path = parts.join("/");
        if !path.starts_with('/') {
            path.insert(0, '/');
        }
        if let Some(query) = query {
            path.push('?');
            path.push_str(query);
        }
        format!("{scheme}://{authority}{path}")
    };
    let target = parse_uri(&resolved, policy).map_err(|_| fail())?;
    if matches!(policy, Policy::Plaintext)
        && target.scheme_str() != Some("https")
        && (target.scheme() != base.scheme() || target.authority() != base.authority())
    {
        return Err(fail());
    }
    Ok(target)
}

/// Write one body to a new private file, within every limit.
fn save(
    path: &Path,
    limits: Limits,
    budget: &Budget,
    mut read: impl FnMut(&mut [u8]) -> Result<usize>,
) -> Result<(u64, String)> {
    let mut options = File::options();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut output = options
        .open(path)
        .map_err(|_| Failure::new("disk_io", false))?;
    let mut digest = Sha256::new();
    let mut bytes = 0u64;
    let mut buffer = [0; 64 * 1024];
    loop {
        budget.remaining()?;
        let capacity = (limits.max_file_bytes - bytes).min(buffer.len() as u64) as usize;
        let read = read(&mut buffer[..capacity.max(1)])?;
        budget.remaining()?;
        if read == 0 {
            break;
        }
        budget.charge(read as u64)?;
        if bytes + read as u64 > limits.max_file_bytes {
            return Err(Failure::new("file_byte_limit", false));
        }
        output
            .write_all(&buffer[..read])
            .map_err(|_| Failure::new("disk_io", false))?;
        digest.update(&buffer[..read]);
        bytes += read as u64;
    }
    output
        .sync_all()
        .map_err(|_| Failure::new("disk_io", false))?;
    budget.remaining()?;
    let mut hash = String::with_capacity(64);
    use fmt::Write as _;
    for byte in digest.finalize() {
        write!(&mut hash, "{byte:02x}").expect("writing to String");
    }
    Ok((bytes, hash))
}

fn attempt(
    original: &str,
    path: &Path,
    limits: Limits,
    agent: &Agent,
    budget: &Budget,
    policy: Policy,
) -> Result<(String, u64, String, Option<String>)> {
    let mut uri = parse_uri(original, policy)?;
    if uri.scheme_str() == Some("ftp") {
        let mut transfer = ftp::Transfer::start(&uri, budget)?;
        if transfer.size.is_some_and(|n| n > limits.max_file_bytes) {
            return Err(Failure::new("file_byte_limit", false));
        }
        let (bytes, hash) = save(path, limits, budget, |buffer| transfer.read(buffer, budget))?;
        transfer.finish(bytes, budget)?;
        return Ok((uri.to_string(), bytes, hash, None));
    }
    for redirects in 0..=MAX_REDIRECTS {
        let remaining = budget.remaining()?;
        let mut response = agent
            .get(uri.clone())
            .header(header::ACCEPT_ENCODING, "identity")
            .header(
                header::USER_AGENT,
                concat!("RIRRd/", env!("CARGO_PKG_VERSION"), " snapshot-fetch"),
            )
            .config()
            .timeout_global(Some(remaining))
            .timeout_per_read(Some(remaining.min(Duration::from_secs(30))))
            .timeout_per_write(Some(remaining.min(Duration::from_secs(30))))
            .timeout_resolve(Some(remaining.min(Duration::from_secs(30))))
            .timeout_connect(Some(remaining.min(Duration::from_secs(30))))
            .build()
            .call()
            .map_err(transport_error)?;
        budget.remaining()?;
        let status = response.status().as_u16();
        let advised = response
            .headers()
            .get_all(header::RETRY_AFTER)
            .iter()
            .filter_map(|value| {
                value
                    .to_str()
                    .ok()
                    .and_then(|value| retry_after(value, now() as i64))
            })
            .max();
        if matches!(status, 301 | 302 | 303 | 307 | 308) {
            if redirects == MAX_REDIRECTS {
                return Err(Failure::new("redirect", false));
            }
            let location = response
                .headers()
                .get(header::LOCATION)
                .and_then(|v| v.to_str().ok())
                .ok_or_else(|| Failure::new("redirect", false))?;
            let target = redirect_uri(&uri, location, policy)?;
            if let Some(delay) = advised {
                if Duration::from_secs(delay) >= budget.remaining()? {
                    let mut failure = Failure::new("refused", true);
                    failure.refused = true;
                    failure.retry_after_seconds = Some(delay);
                    return Err(failure);
                }
                budget.wait(Duration::from_secs(delay))?;
            }
            uri = target;
            continue;
        }
        if status != 200 {
            let refused = matches!(status, 403 | 429 | 503);
            let mut failure = Failure::new(
                if refused { "refused" } else { "http_status" },
                matches!(status, 408 | 429 | 500 | 502 | 503 | 504),
            );
            failure.refused = refused;
            failure.retry_after_seconds = advised.or(refused.then_some(60));
            return Err(failure);
        }
        // Without a length, a connection cut short looks like the end.
        if uri.scheme_str() == Some("http")
            && matches!(policy, Policy::Plaintext)
            && !response.headers().contains_key(header::CONTENT_LENGTH)
            && !(response.version() == ureq::http::Version::HTTP_11
                && response.headers().contains_key(header::TRANSFER_ENCODING))
        {
            return Err(Failure::new("protocol", false));
        }
        if response.headers().contains_key(header::CONTENT_RANGE) {
            return Err(Failure::new("protocol", false));
        }
        if !response
            .headers()
            .get_all(header::CONTENT_ENCODING)
            .iter()
            .all(|value| value.as_bytes().eq_ignore_ascii_case(b"identity"))
        {
            return Err(Failure::new("content_encoding", false));
        }
        if response
            .body()
            .content_length()
            .is_some_and(|n| n > limits.max_file_bytes)
        {
            return Err(Failure::new("file_byte_limit", false));
        }
        let modified = response
            .headers()
            .get(header::LAST_MODIFIED)
            .and_then(|v| v.to_str().ok())
            .filter(|value| value.len() <= 2048)
            .map(str::to_owned);
        let mut reader = response.body_mut().as_reader();
        let (bytes, hash) = save(path, limits, budget, |buffer| {
            reader
                .read(buffer)
                .map_err(|_| Failure::new("transport", true))
        })?;
        return Ok((uri.to_string(), bytes, hash, modified));
    }
    Err(Failure::new("redirect", false))
}

fn download(
    index: usize,
    url: &str,
    directory: &Path,
    limits: Limits,
    agent: &Agent,
    budget: &Budget,
    policy: Policy,
) -> Result<Download> {
    let file = format!("{index}.gz");
    let path = directory.join(&file);
    for number in 1..=MAX_ATTEMPTS {
        budget.remaining()?;
        match fs::remove_file(&path) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(_) => return Err(Failure::new("disk_io", false)),
        }
        match attempt(url, &path, limits, agent, budget, policy) {
            Ok((final_url, bytes, sha256, last_modified)) => {
                let transport = match final_url.split_once(':') {
                    Some((scheme, _)) if scheme.eq_ignore_ascii_case("ftp") => "ftp",
                    Some((scheme, _)) if scheme.eq_ignore_ascii_case("http") => "http",
                    _ => "https",
                };
                // One hop without TLS could have chosen every later one.
                let authenticated = parse_uri(url, Policy::Https).is_ok() && transport == "https";
                return Ok(Download {
                    url: url.into(),
                    final_url,
                    file,
                    bytes,
                    sha256,
                    transport,
                    transport_authenticated: authenticated,
                    last_modified,
                    fetched_at_unix_seconds: now(),
                    attempts: number,
                });
            }
            Err(error) => {
                if !error.retryable || number == MAX_ATTEMPTS {
                    return Err(error);
                }
                let delay = error
                    .retry_after_seconds
                    .map(Duration::from_secs)
                    .unwrap_or_else(|| Duration::from_secs(1 << (number - 1)));
                if delay >= budget.remaining()? {
                    return Err(error);
                }
                budget.wait(delay)?;
            }
        }
    }
    Err(Failure::new("internal", false))
}

pub fn fetch(urls: &[String], output: &Path, limits: Limits) -> Result<Report> {
    fetch_while(urls, output, limits, false, &|| false)
}

/// As `fetch`, with `plaintext` also over HTTP and FTP, ending with `cancelled` soon after `stopped` turns true.
pub(crate) fn fetch_while(
    urls: &[String],
    output: &Path,
    limits: Limits,
    plaintext: bool,
    stopped: &(dyn Fn() -> bool + Sync),
) -> Result<Report> {
    let policy = policy(plaintext);
    #[cfg(test)]
    let policy = if urls.iter().all(|url| url.starts_with("http://127.0.0.1:")) {
        Policy::LoopbackHttp
    } else {
        policy
    };
    fetch_inner(urls, output, limits, policy, stopped)
}

fn policy(plaintext: bool) -> Policy {
    if plaintext {
        Policy::Plaintext
    } else {
        Policy::Https
    }
}

pub(crate) fn check_url(url: &str, plaintext: bool) -> Result<()> {
    parse_uri(url, policy(plaintext)).map(|_| ())
}

fn fetch_inner(
    urls: &[String],
    output: &Path,
    limits: Limits,
    policy: Policy,
    stopped: &(dyn Fn() -> bool + Sync),
) -> Result<Report> {
    if urls.is_empty()
        || urls.len() > MAX_FILES
        || !(1..=2).contains(&limits.parallel)
        || !(1..=1024 * 1024 * 1024).contains(&limits.max_file_bytes)
        || !(1..=16 * 1024 * 1024 * 1024).contains(&limits.max_total_bytes)
        || limits.timeout.is_zero()
        || limits.timeout > Duration::from_secs(3600)
    {
        return Err(Failure::new("invalid_argument", false));
    }
    for url in urls {
        parse_uri(url, policy)?;
    }
    let name = output
        .file_name()
        .ok_or_else(|| Failure::new("invalid_argument", false))?;
    let parent = output
        .parent()
        .filter(|path| !path.as_os_str().is_empty())
        .unwrap_or(Path::new("."))
        .canonicalize()
        .map_err(|_| Failure::new("disk_io", false))?;
    let target = parent.join(name);
    match fs::symlink_metadata(&target) {
        Ok(_) => return Err(Failure::new("invalid_argument", false)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(_) => return Err(Failure::new("disk_io", false)),
    }
    let parent_metadata = fs::metadata(&parent).map_err(|_| Failure::new("disk_io", false))?;
    if !parent_metadata.is_dir() {
        return Err(Failure::new("invalid_argument", false));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if parent_metadata.mode() & 0o077 != 0 {
            return Err(Failure::new("invalid_argument", false));
        }
    }
    let mut builder = tempfile::Builder::new();
    builder.prefix(".snapshot-fetch-");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        builder.permissions(fs::Permissions::from_mode(0o700));
    }
    let stage = builder
        .tempdir_in(&parent)
        .map_err(|_| Failure::new("disk_io", false))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if stage
            .path()
            .metadata()
            .map_err(|_| Failure::new("disk_io", false))?
            .uid()
            != parent_metadata.uid()
        {
            return Err(Failure::new("invalid_argument", false));
        }
    }
    let budget = Budget {
        stopped,
        bytes: AtomicU64::new(0),
        cancelled: AtomicBool::new(false),
        limit: limits.max_total_bytes,
        deadline: Instant::now()
            .checked_add(limits.timeout)
            .ok_or_else(|| Failure::new("invalid_argument", false))?,
    };
    let next = AtomicUsize::new(0);
    let results: Mutex<Vec<Option<Result<Download>>>> =
        Mutex::new(std::iter::repeat_with(|| None).take(urls.len()).collect());
    let agent = agent(policy);
    std::thread::scope(|scope| {
        let mut handles = Vec::new();
        for _ in 0..limits.parallel.min(urls.len()) {
            let handle = std::thread::Builder::new()
                .name("snapshot-fetch".into())
                .spawn_scoped(scope, || {
                    loop {
                        if budget.cancelled.load(Ordering::Acquire) {
                            break;
                        }
                        let index = next.fetch_add(1, Ordering::Relaxed);
                        if index >= urls.len() {
                            break;
                        }
                        let result = download(
                            index,
                            &urls[index],
                            stage.path(),
                            limits,
                            &agent,
                            &budget,
                            policy,
                        );
                        if result.is_err() {
                            budget.cancelled.store(true, Ordering::Release);
                        }
                        match results.lock() {
                            Ok(mut rows) => rows[index] = Some(result),
                            Err(_) => {
                                budget.cancelled.store(true, Ordering::Release);
                                break;
                            }
                        }
                    }
                })
                .map_err(|_| {
                    budget.cancelled.store(true, Ordering::Release);
                    Failure::new("internal", false)
                })?;
            handles.push(handle);
        }
        for handle in handles {
            if handle.join().is_err() {
                budget.cancelled.store(true, Ordering::Release);
                return Err(Failure::new("internal", false));
            }
        }
        Ok(())
    })?;
    let rows = results
        .into_inner()
        .map_err(|_| Failure::new("internal", false))?;
    if let Some(error) = rows
        .iter()
        .filter_map(|row| row.as_ref().and_then(|row| row.as_ref().err()))
        .find(|error| error.code != "cancelled")
    {
        return Err(error.clone());
    }
    let downloads = rows
        .into_iter()
        .map(|row| row.ok_or_else(|| Failure::new("cancelled", false))?)
        .collect::<Result<Vec<_>>>()?;
    budget.remaining()?;
    #[cfg(unix)]
    File::open(stage.path())
        .and_then(|file| file.sync_all())
        .map_err(|_| Failure::new("disk_io", false))?;
    if fs::symlink_metadata(&target).is_ok() {
        return Err(Failure::new("invalid_argument", false));
    }
    fs::rename(stage.path(), &target).map_err(|_| Failure::new("disk_io", false))?;
    let _ = stage.keep();
    #[cfg(unix)]
    File::open(&parent)
        .and_then(|file| file.sync_all())
        .map_err(|_| Failure::new("disk_io", false))?;
    Ok(Report {
        schema_version: 1,
        kind: "snapshot-downloads",
        downloads,
        network_bytes: budget.bytes.load(Ordering::Acquire),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        io::{BufRead, BufReader},
        net::TcpListener,
    };

    fn private_root() -> tempfile::TempDir {
        let mut builder = tempfile::Builder::new();
        builder.prefix("snapshot-test-");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            builder.permissions(fs::Permissions::from_mode(0o700));
        }
        builder.tempdir().unwrap()
    }

    // The fixture exercises byte limits and retry policy, not filesystem
    // speed. Leave room for cold Windows temp-directory and TLS initialization.
    fn limits() -> Limits {
        Limits {
            max_file_bytes: 1024,
            max_total_bytes: 4096,
            timeout: Duration::from_secs(20),
            parallel: 2,
        }
    }

    // Every fixture owns its loopback socket, has finite reads/accepts, and is joined.
    fn server(responses: Vec<&'static str>) -> (String, std::thread::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let endpoint = format!("http://{}", listener.local_addr().unwrap());
        listener.set_nonblocking(true).unwrap();
        let handle = std::thread::spawn(move || {
            let end = Instant::now() + Duration::from_secs(22);
            for response in responses {
                let mut stream = loop {
                    match listener.accept() {
                        Ok((stream, _)) => break stream,
                        Err(e)
                            if e.kind() == std::io::ErrorKind::WouldBlock
                                && Instant::now() < end =>
                        {
                            std::thread::sleep(Duration::from_millis(2))
                        }
                        Err(_) => return,
                    }
                };
                // Accepted sockets can inherit the nonblocking listener on Windows.
                stream.set_nonblocking(false).unwrap();
                stream
                    .set_read_timeout(Some(Duration::from_secs(10)))
                    .unwrap();
                let mut reader = BufReader::new(&stream);
                loop {
                    let mut line = String::new();
                    if reader.read_line(&mut line).unwrap() == 0 || line == "\r\n" {
                        break;
                    }
                }
                stream.write_all(response.as_bytes()).unwrap();
            }
        });
        (endpoint, handle)
    }

    #[test]
    fn strict_https_and_redirect_hops() {
        for url in [
            "http://example.test/a",
            "ftp://example.test/a",
            "https://user:secret@example.test/a",
            "https://example.test/a#b",
            "https://example.test:0/a",
            "https://example.test/a\r\nHeader: injected",
        ] {
            assert!(parse_uri(url, Policy::Https).is_err());
        }
        let base = parse_uri("https://example.test/a/b/file.gz?q=old", Policy::Https).unwrap();
        for (relative, expected) in [
            ("../other.gz", "https://example.test/a/other.gz"),
            ("/snap/latest.gz", "https://example.test/snap/latest.gz"),
            ("?q=new", "https://example.test/a/b/file.gz?q=new"),
            (
                "https://cdn.example.test/x.gz",
                "https://cdn.example.test/x.gz",
            ),
        ] {
            assert_eq!(
                redirect_uri(&base, relative, Policy::Https)
                    .unwrap()
                    .to_string(),
                expected
            );
        }
        assert!(redirect_uri(&base, "http://example.test/a", Policy::Https).is_err());
        assert!(
            redirect_uri(
                &base,
                "https://user:secret@cdn.example.test/x",
                Policy::Https
            )
            .is_err()
        );
    }

    #[test]
    fn retry_after_accepts_seconds_and_all_http_date_forms() {
        let current = time::Date::from_calendar_date(1994, time::Month::November, 6)
            .unwrap()
            .with_hms(8, 49, 37)
            .unwrap()
            .assume_utc()
            .unix_timestamp();
        for value in [
            "120",
            "Sun, 06 Nov 1994 08:51:37 GMT",
            "Sunday, 06-Nov-94 08:51:37 GMT",
            "Sun Nov  6 08:51:37 1994",
        ] {
            assert_eq!(retry_after(value, current), Some(120), "{value}");
        }
        assert_eq!(
            retry_after("Sun, 06 Nov 1994 08:48:37 GMT", current),
            Some(0)
        );
        assert_eq!(retry_after("-1", current), None);
        assert_eq!(retry_after("bogus", current), None);
        assert_eq!(
            retry_after("999999999999999999999999999", current),
            Some(u64::MAX)
        );
    }

    #[test]
    fn successful_batch_hashes_exact_bodies_and_publishes_ordered_files() {
        let (endpoint, task) = server(vec![
            "HTTP/1.1 200 OK\r\nContent-Length: 3\r\nConnection: close\r\n\r\none",
            "HTTP/1.1 200 OK\r\nContent-Length: 3\r\nConnection: close\r\n\r\ntwo",
        ]);
        let root = private_root();
        let output = root.path().join("batch");
        let urls = vec![format!("{endpoint}/first"), format!("{endpoint}/second")];
        // The server is ordered by accepted connection; force one worker here.
        let report = fetch_inner(
            &urls,
            &output,
            Limits {
                parallel: 1,
                ..limits()
            },
            Policy::LoopbackHttp,
            &|| false,
        )
        .unwrap();
        task.join().unwrap();
        assert_eq!(report.network_bytes, 6);
        assert_eq!(
            report
                .downloads
                .iter()
                .map(|r| r.url.clone())
                .collect::<Vec<_>>(),
            urls
        );
        assert_eq!(fs::read(output.join("0.gz")).unwrap(), b"one");
        assert_eq!(fs::read(output.join("1.gz")).unwrap(), b"two");
        assert_eq!(report.downloads[0].sha256.len(), 64);
        assert_eq!(report.downloads[0].attempts, 1);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                fs::metadata(&output).unwrap().permissions().mode() & 0o777,
                0o700
            );
            assert_eq!(
                fs::metadata(output.join("0.gz"))
                    .unwrap()
                    .permissions()
                    .mode()
                    & 0o777,
                0o600
            );
        }
    }

    #[test]
    fn two_workers_pull_concurrently_without_reordering_receipts() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let endpoint = format!("http://{}", listener.local_addr().unwrap());
        let task = std::thread::spawn(move || {
            let deadline = Instant::now() + Duration::from_secs(20);
            let mut streams = Vec::new();
            while streams.len() < 2 && Instant::now() < deadline {
                match listener.accept() {
                    Ok((stream, _)) => {
                        // Accepted sockets can inherit the nonblocking listener on Windows.
                        stream.set_nonblocking(false).unwrap();
                        stream
                            .set_read_timeout(Some(Duration::from_secs(10)))
                            .unwrap();
                        let body = {
                            let mut reader = BufReader::new(&stream);
                            let mut first = String::new();
                            reader.read_line(&mut first).unwrap();
                            loop {
                                let mut line = String::new();
                                if reader.read_line(&mut line).unwrap() == 0 || line == "\r\n" {
                                    break;
                                }
                            }
                            if first.contains("/one ") {
                                "one"
                            } else {
                                "two"
                            }
                        };
                        streams.push((stream, body));
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(2))
                    }
                    Err(e) => panic!("loopback fixture failed: {e}"),
                }
            }
            assert_eq!(
                streams.len(),
                2,
                "first response waits for the second connection"
            );
            for (mut stream, body) in streams.into_iter().rev() {
                let _ = write!(
                    stream,
                    "HTTP/1.1 200 OK\r\nContent-Length: 3\r\nConnection: close\r\n\r\n{body}"
                );
            }
        });
        let root = private_root();
        let output = root.path().join("batch");
        let urls = vec![format!("{endpoint}/one"), format!("{endpoint}/two")];
        let report =
            fetch_inner(&urls, &output, limits(), Policy::LoopbackHttp, &|| false).unwrap();
        task.join().unwrap();
        assert_eq!(
            report
                .downloads
                .iter()
                .map(|r| r.url.clone())
                .collect::<Vec<_>>(),
            urls
        );
        assert_eq!(fs::read(output.join("0.gz")).unwrap(), b"one");
        assert_eq!(fs::read(output.join("1.gz")).unwrap(), b"two");
    }

    #[test]
    fn failed_second_piece_cleans_the_entire_private_batch() {
        let (endpoint, task) = server(vec![
            "HTTP/1.1 200 OK\r\nContent-Length: 3\r\nConnection: close\r\n\r\none",
            "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        ]);
        let root = private_root();
        let output = root.path().join("batch");
        let error = fetch_inner(
            &[format!("{endpoint}/first"), format!("{endpoint}/bad")],
            &output,
            Limits {
                parallel: 1,
                ..limits()
            },
            Policy::LoopbackHttp,
            &|| false,
        )
        .unwrap_err();
        task.join().unwrap();
        assert_eq!(error.code, "http_status");
        assert!(!error.retryable);
        assert!(!output.exists());
        assert_eq!(fs::read_dir(root.path()).unwrap().count(), 0);
    }

    #[test]
    fn refused_retry_after_beyond_deadline_never_retries_early() {
        let (endpoint, task) = server(vec![
            "HTTP/1.1 429 Too Many Requests\r\nRetry-After: 120\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        ]);
        let root = private_root();
        let error = fetch_inner(
            &[endpoint],
            &root.path().join("batch"),
            limits(),
            Policy::LoopbackHttp,
            &|| false,
        )
        .unwrap_err();
        task.join().unwrap();
        assert!(error.refused);
        assert_eq!(error.retry_after_seconds, Some(120));
        assert_eq!(fs::read_dir(root.path()).unwrap().count(), 0);
    }

    #[test]
    fn zero_retry_after_allows_bounded_transient_retry() {
        let (endpoint, task) = server(vec![
            "HTTP/1.1 503 Service Unavailable\r\nRetry-After: 0\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            "HTTP/1.1 200 OK\r\nContent-Length: 3\r\nConnection: close\r\n\r\none",
        ]);
        let root = private_root();
        let report = fetch_inner(
            &[endpoint],
            &root.path().join("batch"),
            limits(),
            Policy::LoopbackHttp,
            &|| false,
        )
        .unwrap();
        task.join().unwrap();
        assert_eq!(report.downloads[0].attempts, 2);
        assert_eq!(report.network_bytes, 3);
    }

    #[test]
    fn byte_caps_and_existing_outputs_are_never_overwritten() {
        let (endpoint, task) = server(vec![
            "HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\nlong",
        ]);
        let root = private_root();
        let output = root.path().join("batch");
        let error = fetch_inner(
            &[endpoint],
            &output,
            Limits {
                max_file_bytes: 3,
                ..limits()
            },
            Policy::LoopbackHttp,
            &|| false,
        )
        .unwrap_err();
        task.join().unwrap();
        assert_eq!(error.code, "file_byte_limit");
        assert!(!output.exists());
        fs::create_dir(&output).unwrap();
        fs::write(output.join("keep"), b"untouched").unwrap();
        assert!(fetch(&["https://example.invalid/file".into()], &output, limits()).is_err());
        assert_eq!(fs::read(output.join("keep")).unwrap(), b"untouched");
    }

    #[test]
    fn chunked_response_must_obey_the_same_file_limit_without_a_length_header() {
        let (endpoint, task) = server(vec![
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n3\r\none\r\n1\r\nx\r\n0\r\n\r\n",
        ]);
        let root = private_root();
        let output = root.path().join("batch");
        let error = fetch_inner(
            &[endpoint],
            &output,
            Limits {
                max_file_bytes: 3,
                ..limits()
            },
            Policy::LoopbackHttp,
            &|| false,
        )
        .unwrap_err();
        task.join().unwrap();
        assert_eq!(error.code, "file_byte_limit");
        assert!(!error.retryable);
        assert!(!output.exists());
    }

    #[test]
    fn tls_diagnostics_cannot_escape_the_machine_error() {
        let error = transport_error(ureq::Error::Tls("private diagnostic"));
        assert_eq!(error.code, "tls");
        assert!(!error.retryable);
        assert!(
            !serde_json::to_string(&error)
                .unwrap()
                .contains("private diagnostic")
        );
    }
}
