//! Bounded HTTPS retrieval from an operator-selected NRTMv4 origin.

use std::{
    io::{self, Read, Write},
    sync::atomic::{AtomicU64, Ordering},
    time::{Duration, Instant, SystemTime},
};

use anyhow::{Context, Result, ensure};
use tokio::sync::watch;
use ureq::{
    Agent, Body,
    http::{Response, StatusCode, Uri, header},
    tls::{RootCerts, TlsConfig, TlsProvider},
};

use crate::nrtm4::{FileReference, MAX_NOTIFICATION_BYTES, valid_relative_path};

const MAX_ENDPOINT_BYTES: usize = 4096;
const MAX_HEADER_BYTES: usize = 16 * 1024;

pub struct Fetcher {
    agent: Agent,
    /// Pause before each request, once the server asked for fewer.
    pace_ms: AtomicU64,
    notification_uri: Uri,
    shutdown: Option<watch::Receiver<bool>>,
    #[cfg(test)]
    pub(crate) loopback_tls_fixture: bool,
    idle_timeout: Duration,
    deadline: Instant,
}

impl Fetcher {
    pub fn new(
        notification_url: &str,
        idle_timeout: Duration,
        overall_timeout: Duration,
    ) -> Result<Self> {
        ensure!(
            !idle_timeout.is_zero() && !overall_timeout.is_zero(),
            "NRTMv4 fetch timeouts must be positive"
        );
        let notification_uri = parse_notification_uri(notification_url)?;
        let deadline = Instant::now()
            .checked_add(overall_timeout)
            .context("NRTMv4 fetch deadline is out of range")?;
        let agent = Agent::config_builder()
            .https_only(true)
            .http_status_as_error(false)
            .proxy(None)
            .max_redirects(0)
            .max_response_header_size(MAX_HEADER_BYTES)
            .tls_config(
                TlsConfig::builder()
                    .provider(TlsProvider::Rustls)
                    .root_certs(RootCerts::WebPki)
                    .build(),
            )
            .build()
            .into();
        Ok(Self {
            agent,
            pace_ms: AtomicU64::new(0),
            notification_uri,
            shutdown: None,
            #[cfg(test)]
            loopback_tls_fixture: false,
            idle_timeout,
            deadline,
        })
    }

    pub(crate) fn with_shutdown(mut self, shutdown: watch::Receiver<bool>) -> Self {
        self.shutdown = Some(shutdown);
        self
    }

    pub fn notification(&self) -> Result<Vec<u8>> {
        let limit = MAX_NOTIFICATION_BYTES as u64;
        let mut response = self.get(&self.notification_uri, limit)?;
        let mut bytes = Vec::new();
        copy_bounded(
            response.body_mut().as_reader(),
            &mut bytes,
            limit,
            self.deadline,
            self.shutdown.as_ref(),
        )
        .context("reading NRTMv4 notification")?;
        Ok(bytes)
    }

    /// Stream straight into the same private file the verifier hashes and
    /// parses. An additional named copy of a large snapshot is unnecessary.
    pub fn file(&self, reference: &FileReference, remaining: u64) -> Result<Box<dyn Read>> {
        ensure!(remaining > 0, "NRTMv4 compressed byte budget exhausted");
        let uri = reference_uri(&self.notification_uri, &reference.url)?;
        let response = self.get(&uri, remaining)?;
        Ok(Box::new(BoundedBody {
            input: response.into_body().into_reader(),
            remaining,
            deadline: self.deadline,
            shutdown: self.shutdown.clone(),
        }))
    }

    fn get(&self, uri: &Uri, limit: u64) -> Result<Response<Body>> {
        // One chain can contain hundreds of deltas. A burst limit on the
        // origin must not restart the complete snapshot download. A whole
        // second between the 1,440 deltas of a day would use up the deadline,
        // so slow down only as far as the server insists.
        let pace = self.pace_ms.load(Ordering::Relaxed);
        if pace > 0 {
            self.pause(Duration::from_millis(pace))?;
        }
        for attempt in 0..=3 {
            let response = self.request(uri)?;
            if matches!(
                response.status(),
                StatusCode::TOO_MANY_REQUESTS | StatusCode::SERVICE_UNAVAILABLE
            ) && attempt < 3
            {
                let delay = retry_delay(
                    response
                        .headers()
                        .get(header::RETRY_AFTER)
                        .map(|v| v.to_str())
                        .transpose()?,
                    attempt,
                    SystemTime::now(),
                )?;
                drop(response);
                let pace = self.pace_ms.load(Ordering::Relaxed);
                self.pace_ms.store(slower(pace), Ordering::Relaxed);
                self.pause(delay)?;
                continue;
            }
            ensure!(
                response.status() == StatusCode::OK,
                "unexpected NRTMv4 HTTPS status {}",
                response.status()
            );
            ensure!(
                response
                    .headers()
                    .get_all(header::CONTENT_ENCODING)
                    .iter()
                    .all(|value| value.as_bytes().eq_ignore_ascii_case(b"identity")),
                "NRTMv4 response must use identity HTTP content encoding"
            );
            ensure!(
                response
                    .body()
                    .content_length()
                    .is_none_or(|length| length <= limit),
                "NRTMv4 response exceeds byte limit"
            );
            return Ok(response);
        }
        anyhow::bail!("NRTMv4 retry budget exhausted")
    }

    fn pause(&self, delay: Duration) -> Result<()> {
        ensure!(
            delay < require_time(self.deadline)?,
            "NRTMv4 retry exceeds remaining fetch deadline"
        );
        let start = Instant::now();
        loop {
            check_active(self.shutdown.as_ref())?;
            let remaining = delay.saturating_sub(start.elapsed());
            if remaining.is_zero() {
                return Ok(());
            }
            std::thread::sleep(remaining.min(Duration::from_millis(100)));
        }
    }

    fn request(&self, uri: &Uri) -> Result<Response<Body>> {
        check_active(self.shutdown.as_ref())?;
        let remaining = require_time(self.deadline)?;
        let timeout = remaining.min(self.idle_timeout);
        let request = self
            .agent
            .get(uri.clone())
            .header(header::ACCEPT_ENCODING, "identity")
            .config()
            // A large snapshot takes longer than any single wait may.
            .timeout_global(Some(remaining))
            .timeout_per_read(Some(timeout))
            .timeout_per_write(Some(timeout))
            .timeout_connect(Some(timeout))
            .timeout_resolve(Some(timeout));
        // Never change the process or machine trust store. Even in tests this
        // CA is scoped to an explicit request to an IPv4 loopback listener.
        #[cfg(test)]
        let request = if self.loopback_tls_fixture {
            ensure!(
                uri.host() == Some("127.0.0.1"),
                "fixture CA requires the 127.0.0.1 test listener"
            );
            let ca = ureq::tls::Certificate::from_pem(include_bytes!(
                "../tests/fixtures/nrtm4-loopback-ca.pem"
            ))?;
            request.tls_config(
                TlsConfig::builder()
                    .provider(TlsProvider::Rustls)
                    .root_certs(RootCerts::new_with_certs(&[ca]))
                    .build(),
            )
        } else {
            request
        };
        let response = request
            .build()
            .call()
            .context("NRTMv4 HTTPS request failed")?;
        Ok(response)
    }
}

fn slower(pace_ms: u64) -> u64 {
    (pace_ms * 2).clamp(125, 1000)
}

fn retry_delay(value: Option<&str>, attempt: u32, now: SystemTime) -> Result<Duration> {
    let fallback = Duration::from_secs(2 << attempt);
    let delay = match value {
        Some(v) if !v.is_empty() && v.bytes().all(|b| b.is_ascii_digit()) => {
            Duration::from_secs(v.parse().context("invalid NRTMv4 retry delay")?)
        }
        Some(v) => httpdate::parse_http_date(v)
            .context("invalid NRTMv4 Retry-After")?
            .duration_since(now)
            .unwrap_or_default(),
        None => Duration::ZERO,
    };
    Ok(delay.max(fallback))
}

pub(crate) fn parse_notification_uri(url: &str) -> Result<Uri> {
    ensure!(
        url.len() <= MAX_ENDPOINT_BYTES
            && !url.bytes().any(|byte| byte.is_ascii_whitespace()
                || byte.is_ascii_control()
                || matches!(byte, b'#' | b'\\' | b'?')),
        "invalid NRTMv4 notification URL"
    );
    let uri: Uri = url.parse().context("invalid NRTMv4 notification URL")?;
    ensure!(
        uri.scheme_str() == Some("https"),
        "NRTMv4 notification URL must use HTTPS"
    );
    let authority = uri
        .authority()
        .context("missing NRTMv4 notification host")?;
    ensure!(
        !authority.as_str().contains('@'),
        "NRTMv4 notification URL cannot contain credentials"
    );
    let host = authority.host();
    ensure!(
        !host.is_empty() && !host.contains('%'),
        "invalid NRTMv4 notification host"
    );
    if authority.as_str() != host {
        ensure!(
            authority.port_u16().is_some_and(|port| port > 0),
            "invalid NRTMv4 notification port"
        );
    }
    Ok(uri)
}

fn reference_uri(notification: &Uri, relative: &str) -> Result<Uri> {
    ensure!(
        valid_relative_path(relative),
        "unsafe NRTMv4 file reference URL"
    );
    let directory = notification
        .path()
        .rsplit_once('/')
        .map_or("", |(directory, _)| directory);
    Uri::builder()
        .scheme("https")
        .authority(
            notification
                .authority()
                .context("missing NRTMv4 notification host")?
                .clone(),
        )
        .path_and_query(format!("{directory}/{relative}"))
        .build()
        .context("invalid resolved NRTMv4 reference URL")
}

fn require_time(deadline: Instant) -> Result<Duration> {
    let remaining = deadline.saturating_duration_since(Instant::now());
    ensure!(
        !remaining.is_zero(),
        "NRTMv4 overall fetch deadline exceeded"
    );
    Ok(remaining)
}

fn check_active(shutdown: Option<&watch::Receiver<bool>>) -> Result<()> {
    ensure!(
        !shutdown.is_some_and(crate::mirror_worker::stopped),
        "NRTMv4 download cancelled"
    );
    Ok(())
}

/// The notification and each referenced file share these wire checks.
/// Read one extra byte at the limit so a longer response cannot masquerade
/// as a valid signed prefix. Never pass that byte on to the verifier.
struct BoundedBody<R> {
    input: R,
    remaining: u64,
    deadline: Instant,
    shutdown: Option<watch::Receiver<bool>>,
}

impl<R: Read> Read for BoundedBody<R> {
    fn read(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
        if bytes.is_empty() {
            return Ok(0);
        }
        let check = || {
            check_active(self.shutdown.as_ref()).map_err(io::Error::other)?;
            require_time(self.deadline).map_err(io::Error::other)
        };
        check()?;
        let capacity = self.remaining.max(1).min(bytes.len() as u64) as usize;
        let read = self.input.read(&mut bytes[..capacity])?;
        check()?;
        self.remaining = self
            .remaining
            .checked_sub(read as u64)
            .ok_or_else(|| io::Error::other("NRTMv4 response exceeds byte limit"))?;
        Ok(read)
    }
}

fn copy_bounded(
    input: impl Read,
    mut output: impl Write,
    limit: u64,
    deadline: Instant,
    shutdown: Option<&watch::Receiver<bool>>,
) -> Result<u64> {
    let mut body = BoundedBody {
        input,
        remaining: limit,
        deadline,
        shutdown: shutdown.cloned(),
    };
    Ok(io::copy(&mut body, &mut output)?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn retry_respects_publisher_deadlines_and_shutdown() -> Result<()> {
        let now = SystemTime::UNIX_EPOCH;
        assert_eq!(retry_delay(None, 1, now)?.as_secs(), 4);
        assert_eq!(retry_delay(Some("0"), 2, now)?.as_secs(), 8);
        assert_eq!(retry_delay(Some("36"), 0, now)?.as_secs(), 36);
        assert_eq!(
            retry_delay(Some("Thu, 01 Jan 1970 00:01:00 GMT"), 0, now)?.as_secs(),
            60
        );
        assert!(retry_delay(Some("-1"), 0, now).is_err());
        let f = Fetcher::new(
            "https://example.net/manifest",
            Duration::from_secs(1),
            Duration::from_secs(3),
        )?;
        assert!(f.pause(Duration::from_secs(u64::MAX)).is_err());
        let (_tx, rx) = watch::channel(true);
        assert!(f.with_shutdown(rx).pause(Duration::from_millis(1)).is_err());
        Ok(())
    }

    #[test]
    fn references_stay_under_the_configured_https_origin_and_directory() -> Result<()> {
        for (endpoint, expected) in [
            (
                "https://mirror.example:8443/irr/notification.jws",
                "https://mirror.example:8443/irr/session/delta-5.json.gz",
            ),
            (
                "https://[2001:db8::1]:8443/notification.jws",
                "https://[2001:db8::1]:8443/session/delta-5.json.gz",
            ),
            (
                "https://mirror.example",
                "https://mirror.example/session/delta-5.json.gz",
            ),
        ] {
            let notification = parse_notification_uri(endpoint)?;
            let resolved = reference_uri(&notification, "session/delta-5.json.gz")?;
            assert_eq!(resolved.authority(), notification.authority());
            assert_eq!(resolved.to_string(), expected);
            for invalid in [
                "",
                "/snapshot",
                "//other.example/file",
                "https://other.example/file",
                "../snapshot",
                "./snapshot",
                "session/../snapshot",
                "session//snapshot",
                "session/%2e%2e/snapshot",
                "session\\snapshot",
                "snapshot?version=1",
                "snapshot#hash",
            ] {
                assert!(
                    reference_uri(&notification, invalid).is_err(),
                    "accepted {invalid}"
                );
            }
        }
        Ok(())
    }

    #[test]
    fn configured_notification_rejects_unsafe_uri_components() {
        for invalid in [
            "http://mirror.example/notification",
            "//mirror.example/notification",
            "https://user:password@mirror.example/notification",
            "https://user@/notification",
            "https://mirror.example/notification?key=secret",
            "https://mirror.example/notification#fragment",
            "https://mirror.example:0/notification",
            "https://mirror.example:65536/notification",
            "https://mirror.example:no-port/notification",
            "https://mirror.example\\attacker/notification",
            "https://mirror.example/notification\n",
            "https://:443/notification",
        ] {
            assert!(
                parse_notification_uri(invalid).is_err(),
                "accepted {invalid}"
            );
        }
    }

    #[test]
    fn copy_rejects_overflow_and_expired_deadlines_before_more_bytes_are_written() -> Result<()> {
        let future = Instant::now() + Duration::from_secs(10);
        let mut bytes = Vec::new();
        assert_eq!(copy_bounded(&b"abc"[..], &mut bytes, 3, future, None)?, 3);
        assert_eq!(bytes, b"abc");
        bytes.clear();
        let error = copy_bounded(&b"abcd"[..], &mut bytes, 3, future, None).unwrap_err();
        assert!(error.to_string().contains("exceeds byte limit"));
        assert_eq!(bytes, b"abc");
        bytes.clear();
        assert_eq!(copy_bounded(&b"ab"[..], &mut bytes, 3, future, None)?, 2);
        assert_eq!(bytes, b"ab");
        bytes.clear();
        assert!(copy_bounded(&b"a"[..], &mut bytes, 1, Instant::now(), None).is_err());
        assert!(bytes.is_empty());
        Ok(())
    }

    #[test]
    fn cancelled_download_discards_in_flight_bytes_and_never_opens_another_request() -> Result<()> {
        struct StopsAfterRead(watch::Sender<bool>);
        impl Read for StopsAfterRead {
            fn read(&mut self, bytes: &mut [u8]) -> std::io::Result<usize> {
                bytes[0] = b'x';
                self.0.send(true).unwrap();
                Ok(1)
            }
        }
        let (stop, shutdown) = watch::channel(false);
        let mut bytes = Vec::new();
        let error = copy_bounded(
            StopsAfterRead(stop),
            &mut bytes,
            64,
            Instant::now() + Duration::from_secs(10),
            Some(&shutdown),
        )
        .unwrap_err();
        assert!(error.to_string().contains("cancelled"));
        assert!(bytes.is_empty());
        let fetcher = Fetcher::new(
            "https://peer.example.invalid/update.jose",
            Duration::from_secs(1),
            Duration::from_secs(5),
        )?
        .with_shutdown(shutdown);
        assert!(
            fetcher
                .notification()
                .unwrap_err()
                .to_string()
                .contains("cancelled")
        );
        Ok(())
    }

    #[test]
    fn fixture_ca_cannot_be_used_for_another_address() -> Result<()> {
        let mut fetcher = Fetcher::new(
            "https://[::1]/update.jose",
            Duration::from_secs(1),
            Duration::from_secs(2),
        )?;
        fetcher.loopback_tls_fixture = true;
        let error = fetcher.notification().unwrap_err();
        assert!(error.to_string().contains("fixture CA requires"));
        Ok(())
    }

    #[test]
    fn fetcher_pins_https_and_disables_proxies_and_redirects() -> Result<()> {
        let fetcher = Fetcher::new(
            "https://mirror.example/notification.jws",
            Duration::from_secs(1),
            Duration::from_secs(2),
        )?;
        let config = fetcher.agent.config();
        assert!(config.https_only());
        assert!(config.proxy().is_none());
        assert_eq!(config.max_redirects(), 0);
        assert_eq!(config.max_response_header_size(), MAX_HEADER_BYTES);
        assert!(matches!(
            config.tls_config().provider(),
            TlsProvider::Rustls
        ));
        assert!(matches!(
            config.tls_config().root_certs(),
            RootCerts::WebPki
        ));
        assert!(!config.tls_config().disable_verification());
        Ok(())
    }

    type Answer = Box<dyn Fn(&mut dyn Write) -> io::Result<()> + Send>;

    /// Answers one request per connection on loopback, with the test leaf.
    fn serve(listener: std::net::TcpListener, answers: Vec<Answer>) -> std::thread::JoinHandle<()> {
        use p256::pkcs8::EncodePrivateKey;
        use rustls::{ServerConfig, ServerConnection, StreamOwned, pki_types};
        let leaf = ureq::tls::Certificate::from_pem(include_bytes!(
            "../tests/fixtures/nrtm4-loopback-leaf.pem"
        ))
        .unwrap();
        let key = p256::ecdsa::SigningKey::from_slice(&[11; 32])
            .unwrap()
            .to_pkcs8_der()
            .unwrap();
        let provider = std::sync::Arc::new(rustls::crypto::ring::default_provider());
        let tls = std::sync::Arc::new(
            ServerConfig::builder_with_provider(provider)
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_no_client_auth()
                .with_single_cert(
                    vec![pki_types::CertificateDer::from(leaf.der().to_vec())],
                    pki_types::PrivatePkcs8KeyDer::from(key.as_bytes().to_vec()).into(),
                )
                .unwrap(),
        );
        std::thread::spawn(move || {
            for answer in answers {
                let (socket, _) = listener.accept().unwrap();
                socket
                    .set_read_timeout(Some(Duration::from_secs(10)))
                    .unwrap();
                let connection = ServerConnection::new(tls.clone()).unwrap();
                let mut stream = StreamOwned::new(connection, socket);
                let mut request = Vec::new();
                while !request.ends_with(b"\r\n\r\n") {
                    let mut byte = [0];
                    stream.read_exact(&mut byte).unwrap();
                    request.push(byte[0]);
                }
                // The client may have given up on the answer.
                let _ = answer(&mut stream);
            }
        })
    }

    fn loopback(idle: Duration, listener: &std::net::TcpListener) -> Fetcher {
        let url = format!("https://{}/update.jose", listener.local_addr().unwrap());
        let mut fetcher = Fetcher::new(&url, idle, Duration::from_secs(30)).unwrap();
        fetcher.loopback_tls_fixture = true;
        fetcher
    }

    #[test]
    fn a_long_download_may_outlast_the_idle_limit_but_a_silent_one_may_not() {
        const HEAD: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Length: 6\r\nConnection: close\r\n\r\n";
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let fetcher = loopback(Duration::from_millis(1500), &listener);
        let (release, held) = std::sync::mpsc::channel::<()>();
        let held = std::sync::Mutex::new(held);
        let server = serve(
            listener,
            vec![
                Box::new(|out| {
                    out.write_all(HEAD)?;
                    for byte in b"signed" {
                        std::thread::sleep(Duration::from_millis(400));
                        out.write_all(&[*byte])?;
                        out.flush()?;
                    }
                    Ok(())
                }),
                Box::new(move |out| {
                    out.write_all(HEAD)?;
                    out.write_all(b"sig")?;
                    out.flush()?;
                    let _ = held.lock().unwrap().recv();
                    Ok(())
                }),
            ],
        );
        let start = Instant::now();
        assert_eq!(fetcher.notification().unwrap(), b"signed");
        assert!(start.elapsed() > fetcher.idle_timeout);
        let start = Instant::now();
        assert!(fetcher.notification().is_err());
        assert!(start.elapsed() < Duration::from_secs(10));
        drop(release);
        server.join().unwrap();
    }

    #[test]
    fn a_throttled_client_slows_down_step_by_step() {
        assert_eq!(slower(0), 125);
        assert_eq!(slower(125), 250);
        assert_eq!(slower(1000), 1000);
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let fetcher = loopback(Duration::from_secs(10), &listener);
        let server = serve(
            listener,
            vec![
                Box::new(|out| {
                    out.write_all(
                        b"HTTP/1.1 429 Too Many Requests\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                    )
                }),
                Box::new(|out| {
                    out.write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                    )
                }),
            ],
        );
        let start = Instant::now();
        assert_eq!(fetcher.notification().unwrap(), b"ok");
        // The backoff of the refused request itself is unchanged.
        assert!(start.elapsed() >= Duration::from_secs(2));
        assert_eq!(fetcher.pace_ms.load(Ordering::Relaxed), 125);
        server.join().unwrap();
    }
}
