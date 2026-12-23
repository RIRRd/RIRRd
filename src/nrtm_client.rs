//! One-shot NRTMv3 client transport for an explicitly configured peer.

use std::{
    fmt,
    io::{self, BufRead, BufReader, Cursor, Read, Seek, SeekFrom, Write},
    net::{SocketAddr, TcpStream, ToSocketAddrs},
    str::FromStr,
    sync::{
        atomic::{AtomicUsize, Ordering},
        mpsc,
    },
    time::{Duration, Instant},
};

use anyhow::{Context, Result, ensure};

const MAX_PREAMBLE_BYTES: u64 = 8 * 1024;
const NO_UPDATES: &[u8] = b"% Warning: there are no newer updates available";
const NO_UPDATES_LEGACY: &[u8] = b"% Warning: there are no updates available";
const NO_UPDATES_NUMBERED: &[u8] = b"% Warning (1): there are no newer updates available";

/// Longest wait for a name; a slow resolver must leave time for the request.
const MAX_LOOKUP: Duration = Duration::from_secs(5);
/// Addresses of one name tried in one attempt.
const MAX_ADDRESSES: usize = 8;
/// The system resolver cannot be interrupted, so abandoned lookups are counted.
const MAX_LOOKUPS: usize = 32;
static LOOKUPS: AtomicUsize = AtomicUsize::new(0);

/// A peer as configured: `address:port`, or a host name resolved for every
/// connection.
#[derive(Clone, Debug, PartialEq, Eq, Hash, serde::Deserialize)]
#[serde(try_from = "String")]
pub enum Endpoint {
    Address(SocketAddr),
    Name(String, u16),
}

impl Endpoint {
    pub fn host(&self) -> String {
        match self {
            Self::Address(address) => address.ip().to_string(),
            Self::Name(name, _) => name.clone(),
        }
    }

    pub fn port(&self) -> u16 {
        match self {
            Self::Address(address) => address.port(),
            Self::Name(_, port) => *port,
        }
    }

    pub fn usable(&self) -> bool {
        self.port() != 0 && !matches!(self, Self::Address(address) if address.ip().is_unspecified())
    }
}

impl From<SocketAddr> for Endpoint {
    fn from(address: SocketAddr) -> Self {
        Self::Address(address)
    }
}

impl fmt::Display for Endpoint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Address(address) => address.fmt(f),
            Self::Name(name, port) => write!(f, "{name}:{port}"),
        }
    }
}

impl FromStr for Endpoint {
    type Err = String;

    fn from_str(text: &str) -> Result<Self, String> {
        if let Ok(address) = text.parse() {
            return Ok(Self::Address(address));
        }
        let error = || format!("expected ADDRESS:PORT or HOSTNAME:PORT, not {text:?}");
        let (name, port) = text.rsplit_once(':').ok_or_else(error)?;
        let labels = name.strip_suffix('.').unwrap_or(name);
        let valid = labels.len() <= 253
            && labels.split('.').all(|label| {
                (1..=63).contains(&label.len())
                    && !label.starts_with('-')
                    && !label.ends_with('-')
                    && label
                        .bytes()
                        .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
            })
            // Resolvers read a numeric last label, as in `127.1`, as an address.
            && labels
                .rsplit('.')
                .next()
                .is_some_and(|label| label.starts_with(|first: char| first.is_ascii_alphabetic()));
        match port.parse() {
            Ok(port) if valid => Ok(Self::Name(name.to_ascii_lowercase(), port)),
            _ => Err(error()),
        }
    }
}

impl TryFrom<String> for Endpoint {
    type Error = String;

    fn try_from(text: String) -> Result<Self, String> {
        text.parse()
    }
}

/// Run a blocking lookup on its own thread and stop waiting at the timeout.
fn resolve<I: Iterator<Item = SocketAddr>>(
    lookup: impl FnOnce() -> io::Result<I> + Send + 'static,
    timeout: Duration,
) -> io::Result<Vec<SocketAddr>> {
    struct Active;
    impl Drop for Active {
        fn drop(&mut self) {
            LOOKUPS.fetch_sub(1, Ordering::Relaxed);
        }
    }
    let running = LOOKUPS.fetch_add(1, Ordering::Relaxed);
    let active = Active;
    if running >= MAX_LOOKUPS {
        return Err(io::Error::other("too many unanswered host name lookups"));
    }
    let (done, result) = mpsc::sync_channel(1);
    std::thread::Builder::new()
        .name("rirrd-resolve".into())
        .spawn(move || {
            let _active = active;
            let _ = done.send(lookup().map(|found| {
                found
                    .filter(|address| !address.ip().is_unspecified())
                    .take(MAX_ADDRESSES)
                    .collect::<Vec<_>>()
            }));
        })?;
    let found = result
        .recv_timeout(timeout)
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "host name lookup timed out"))??;
    if found.is_empty() {
        return Err(io::Error::other("host name has no usable address"));
    }
    Ok(found)
}

/// Connect to the first address that accepts, in the resolver's order. Every
/// address gets an equal share of the time that is left.
fn connect(addresses: &[SocketAddr], deadline: Instant) -> Result<TcpStream> {
    let mut last = None;
    for (index, address) in addresses.iter().enumerate() {
        let share = remaining(deadline)? / (addresses.len() - index) as u32;
        match TcpStream::connect_timeout(address, share) {
            Ok(socket) => return Ok(socket),
            Err(error) => {
                last = Some(
                    anyhow::Error::new(error)
                        .context(format!("connecting to NRTMv3 peer {address}")),
                );
            }
        }
    }
    Err(last.context("no NRTMv3 peer address")?)
}

/// Finish the bounded network transfer before taking a database write lock.
/// The transport deadline must not expire while a valid batch is being indexed.
pub fn fetch_staged(
    endpoint: &Endpoint,
    source: &str,
    start: u64,
    timeout: Duration,
    max_bytes: u64,
) -> Result<Option<BufReader<std::fs::File>>> {
    fetch_staged_until(endpoint, source, start, None, timeout, max_bytes)
}

/// A finite requested range keeps bootstrap batches within the normal byte cap.
pub fn fetch_staged_until(
    endpoint: &Endpoint,
    source: &str,
    start: u64,
    end: Option<u64>,
    timeout: Duration,
    max_bytes: u64,
) -> Result<Option<BufReader<std::fs::File>>> {
    let max_bytes = max_bytes.min(64 * 1024 * 1024);
    let Some(response) = fetch_until(endpoint, source, start, end, timeout, max_bytes)? else {
        return Ok(None);
    };
    let mut stage = tempfile::tempfile().context("creating private NRTMv3 staging file")?;
    let bytes = io::copy(&mut response.take(max_bytes + 1), &mut stage)
        .context("staging complete NRTMv3 response")?;
    ensure!(
        bytes <= max_bytes,
        "NRTMv3 response exceeds staging byte limit"
    );
    stage.seek(SeekFrom::Start(0))?;
    Ok(Some(BufReader::new(stage)))
}

/// Fetch the finite stream beginning at `start` from the exact TCP endpoint.
/// Returns `None` for a complete, recognized no-updates response. The transport
/// has no peer authentication or encryption. The caller must independently
/// enforce its byte limit when parsing the returned stream.
#[cfg(test)]
pub fn fetch(
    endpoint: &Endpoint,
    source: &str,
    start: u64,
    timeout: Duration,
    max_bytes: u64,
) -> Result<Option<impl BufRead + use<>>> {
    fetch_until(endpoint, source, start, None, timeout, max_bytes)
}

pub(crate) fn fetch_until(
    endpoint: &Endpoint,
    source: &str,
    start: u64,
    end: Option<u64>,
    timeout: Duration,
    max_bytes: u64,
) -> Result<Option<impl BufRead + use<>>> {
    ensure!(
        endpoint.usable(),
        "NRTMv3 endpoint must specify a peer address or host name and a port"
    );
    ensure!(start != 0, "NRTMv3 start serial must be positive");
    ensure!(
        end.is_none_or(|end| end >= start),
        "NRTMv3 end serial precedes start serial"
    );
    ensure!(
        source.len() <= 32 && crate::rpsl::generic_name(source),
        "invalid NRTMv3 source name"
    );
    ensure!(max_bytes != 0, "NRTMv3 byte limit must be positive");
    let deadline = Instant::now()
        .checked_add(timeout)
        .context("NRTMv3 timeout is out of range")?;
    let socket = match endpoint {
        Endpoint::Address(address) => connect(&[*address], deadline)?,
        Endpoint::Name(name, port) => {
            let query = (name.clone(), *port);
            let timeout = (remaining(deadline)? / 2).min(MAX_LOOKUP);
            let addresses = resolve(move || query.to_socket_addrs(), timeout)
                .with_context(|| format!("resolving NRTMv3 peer {name}"))?;
            connect(&addresses, deadline)?
        }
    };
    let end = end.map_or_else(|| "LAST".to_owned(), |value| value.to_string());
    let query = format!("-g {}:3:{start}-{end}\n", source.to_ascii_uppercase());
    write_query(&socket, query.as_bytes(), deadline).context("sending NRTMv3 request")?;

    let mut reader = TimedReader {
        inner: BufReader::new(socket),
        deadline,
    };
    let limit = max_bytes.min(MAX_PREAMBLE_BYTES);
    let mut prefix = Vec::new();
    let no_updates = loop {
        let line_start = prefix.len();
        ensure!(
            read_preamble_line(&mut reader, &mut prefix, limit)?,
            "NRTMv3 peer returned an empty response"
        );
        match complete_line(&prefix[line_start..]) {
            Some(b"") => continue,
            Some(line)
                if line.eq_ignore_ascii_case(NO_UPDATES)
                    || line.eq_ignore_ascii_case(NO_UPDATES_NUMBERED)
                    || line.eq_ignore_ascii_case(NO_UPDATES_LEGACY) =>
            {
                break true;
            }
            Some(line) if next_serial_is_idle_range(line, start) => break true,
            Some(line) if preamble_comment(line) => continue,
            _ => break false,
        }
    };

    if no_updates {
        loop {
            let line_start = prefix.len();
            if !read_preamble_line(&mut reader, &mut prefix, limit)? {
                return Ok(None);
            }
            ensure!(
                complete_line(&prefix[line_start..]) == Some(b""),
                "unexpected data after NRTMv3 no-updates warning"
            );
        }
    }

    Ok(Some(Cursor::new(prefix).chain(reader)))
}

fn next_serial_is_idle_range(line: &[u8], start: u64) -> bool {
    // RIPE returns this range error for a quiet poll of exactly last + 1.
    // An expired cursor, a larger gap or any other error must remain an error.
    let Some(range) = line.strip_prefix(b"%ERROR:401: invalid range: Not within ") else {
        return false;
    };
    let Some((first, last)) = std::str::from_utf8(range)
        .ok()
        .and_then(|range| range.split_once('-'))
    else {
        return false;
    };
    let number = |value: &str| {
        (!value.is_empty() && value.bytes().all(|byte| byte.is_ascii_digit()))
            .then(|| value.parse::<u64>().ok())
            .flatten()
    };
    match (number(first), number(last)) {
        (Some(first), Some(last)) => first <= last && last.checked_add(1) == Some(start),
        _ => false,
    }
}

fn preamble_comment(line: &[u8]) -> bool {
    if line.starts_with(b"#") {
        return true;
    }
    let Some(body) = line.strip_prefix(b"%") else {
        return false;
    };
    let mut body = body;
    while let Some(rest) = body.strip_prefix(b"%") {
        body = rest;
    }
    let body = body.trim_ascii_start();
    let keyword = body
        .split(|byte| byte.is_ascii_whitespace() || *byte == b':')
        .next()
        .unwrap_or_default();
    ![b"START".as_slice(), b"END", b"ERROR"]
        .iter()
        .any(|directive| keyword.eq_ignore_ascii_case(directive))
}

fn complete_line(line: &[u8]) -> Option<&[u8]> {
    line.strip_suffix(b"\n")
        .map(|line| line.strip_suffix(b"\r").unwrap_or(line))
}

fn read_preamble_line(reader: &mut impl BufRead, bytes: &mut Vec<u8>, limit: u64) -> Result<bool> {
    let count = reader
        .take(limit - bytes.len() as u64 + 1)
        .read_until(b'\n', bytes)
        .context("reading NRTMv3 response preamble")?;
    ensure!(
        bytes.len() as u64 <= limit,
        "NRTMv3 response preamble exceeds byte limit"
    );
    Ok(count != 0)
}

fn remaining(deadline: Instant) -> io::Result<Duration> {
    let remaining = deadline.saturating_duration_since(Instant::now());
    if remaining.is_zero() {
        Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "NRTMv3 transport deadline exceeded",
        ))
    } else {
        Ok(remaining)
    }
}

fn write_query(mut socket: &TcpStream, mut query: &[u8], deadline: Instant) -> io::Result<()> {
    while !query.is_empty() {
        socket.set_write_timeout(Some(remaining(deadline)?))?;
        match socket.write(query) {
            Ok(0) => return Err(io::ErrorKind::WriteZero.into()),
            Ok(count) => query = &query[count..],
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(error),
        }
    }
    remaining(deadline).map(|_| ())
}

struct TimedReader {
    inner: BufReader<TcpStream>,
    deadline: Instant,
}

impl Read for TimedReader {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        if buffer.is_empty() {
            return Ok(0);
        }
        let timeout = remaining(self.deadline)?;
        if self.inner.buffer().is_empty() {
            self.inner.get_ref().set_read_timeout(Some(timeout))?;
        }
        let count = self.inner.read(buffer)?;
        remaining(self.deadline)?;
        Ok(count)
    }
}

impl BufRead for TimedReader {
    fn fill_buf(&mut self) -> io::Result<&[u8]> {
        let timeout = remaining(self.deadline)?;
        if self.inner.buffer().is_empty() {
            self.inner.get_ref().set_read_timeout(Some(timeout))?;
        }
        let bytes = self.inner.fill_buf()?;
        remaining(self.deadline)?;
        Ok(bytes)
    }

    fn consume(&mut self, amount: usize) {
        self.inner.consume(amount);
    }
}

#[cfg(test)]
mod tests {
    use std::{net::TcpListener, thread};

    use super::*;

    fn peer(
        write_response: impl FnOnce(TcpStream) -> io::Result<()> + Send + 'static,
    ) -> io::Result<(SocketAddr, thread::JoinHandle<io::Result<()>>)> {
        let listener = TcpListener::bind("127.0.0.1:0")?;
        let address = listener.local_addr()?;
        let worker = thread::spawn(move || {
            let (stream, _) = listener.accept()?;
            stream.set_read_timeout(Some(Duration::from_secs(2)))?;
            stream.set_write_timeout(Some(Duration::from_secs(2)))?;
            let mut stream = BufReader::new(stream);
            let mut request = String::new();
            stream.read_line(&mut request)?;
            assert_eq!(request, "-g TEST:3:10-LAST\n");
            write_response(stream.into_inner())
        });
        Ok((address, worker))
    }

    #[test]
    fn sends_upstream_wire_and_preserves_first_lines() -> Result<()> {
        let response = b"\r\n% Copyright banner\n%START Version: 3 TEST 10-10\n\n%END TEST\n";
        let (address, worker) = peer(move |mut stream| stream.write_all(response))?;
        let mut reader = fetch(&address.into(), "test", 10, Duration::from_secs(2), 4096)?
            .context("expected updates")?;
        let mut received = Vec::new();
        reader.read_to_end(&mut received)?;
        assert_eq!(received, response);
        worker.join().unwrap()?;
        Ok(())
    }

    #[test]
    fn idle_range_error_requires_the_exact_next_serial_and_complete_framing() -> Result<()> {
        for (response, idle) in [
            ("%ERROR:401: invalid range: Not within 1-9\n\n", true),
            (
                "% Copyright banner\r\n%ERROR:401: invalid range: Not within 0-9\r\n",
                true,
            ),
            ("%ERROR:401: invalid range: Not within 1-8\n", false),
            ("%ERROR:401: invalid range: Not within 11-20\n", false),
            ("%ERROR:401: invalid range: Not within 10-9\n", false),
            ("%ERROR:401: invalid range: Not within +1-9\n", false),
            (
                "%ERROR:401: invalid range: Not within 1-18446744073709551615\n",
                false,
            ),
            ("%ERROR:401: invalid range: Not within 1-9", false),
            (
                "%ERROR:401: invalid range: Not within 1-9\n%START Version: 3 TEST 10-10\n",
                false,
            ),
            (
                "%ERROR:401: invalid range: Not within 1-9\n% ERROR: access denied\n",
                false,
            ),
            (
                "%ERROR:401: access denied\n% Warning: there are no newer updates available\n",
                false,
            ),
        ] {
            let (address, worker) = peer(move |mut stream| stream.write_all(response.as_bytes()))?;
            match fetch_staged(&address.into(), "TEST", 10, Duration::from_secs(2), 4096) {
                Ok(None) => ensure!(idle, "invalid error became an idle poll"),
                Ok(Some(input)) => {
                    ensure!(!idle, "valid idle range was not recognized");
                    ensure!(crate::nrtm3::Reader::new(input, "TEST", 4096).is_err());
                }
                Err(_) => ensure!(!idle, "valid idle reply failed"),
            }
            worker.join().unwrap()?;
        }
        Ok(())
    }

    #[test]
    fn a_server_error_cannot_be_hidden_before_a_no_update_warning() -> Result<()> {
        for prefix in ["%ERROR: unavailable", "%% ERROR: unavailable"] {
            let response = format!("{prefix}\n% Warning: there are no newer updates available\n");
            let (address, worker) = peer(move |mut stream| stream.write_all(response.as_bytes()))?;
            let received = fetch_staged(&address.into(), "TEST", 10, Duration::from_secs(2), 4096)?
                .context("server errors must not become an up-to-date result")?;
            assert!(crate::nrtm3::Reader::new(received, "TEST", 4096).is_err());
            worker.join().unwrap()?;
        }
        Ok(())
    }

    #[test]
    fn staged_transfer_keeps_its_budget_and_has_no_network_deadline_during_local_apply()
    -> Result<()> {
        let response = b"%START Version: 3 TEST 10-10\n\nADD 10\n\naut-num: AS64496\nsource: TEST\n\n%END TEST\n";
        let (address, worker) = peer(move |mut stream| stream.write_all(response))?;
        let mut staged = fetch_staged(&address.into(), "TEST", 10, Duration::from_secs(1), 4096)?
            .context("expected a staged response")?;
        worker.join().unwrap()?;
        // Indexing starts after the download deadline and must still read every byte.
        thread::sleep(Duration::from_millis(1050));
        let mut bytes = Vec::new();
        staged.read_to_end(&mut bytes)?;
        assert_eq!(bytes, response);
        let (address, worker) = peer(move |mut stream| {
            stream.write_all(response)?;
            stream.write_all(&[b' '; 256])
        })?;
        assert!(fetch_staged(&address.into(), "TEST", 10, Duration::from_secs(2), 128).is_err());
        worker.join().unwrap()?;
        Ok(())
    }

    #[test]
    fn recognizes_only_complete_bounded_no_update_replies() -> Result<()> {
        for (response, max_bytes, no_updates) in [
            (
                &b"% Warning: there are no updates available\n\n\n"[..],
                4096,
                true,
            ),
            (
                &b"% Copyright banner\n% WARNING: there are no updates available\r\n"[..],
                4096,
                true,
            ),
            (
                &b"% Warning: there are no updates available\n% ERROR\n"[..],
                4096,
                false,
            ),
            (
                &b"\n% Warning: there are no newer updates available\n\n"[..],
                4096,
                true,
            ),
            (
                &b"% Warning (1): there are no newer updates available\r\n"[..],
                4096,
                true,
            ),
            (
                &b"% Published database banner\n% See publisher documentation\n\n% WARNING: there are no newer updates available\n\n"[..],
                4096,
                true,
            ),
            (
                &b"# Database banner\n% Warning (1): there are no newer updates available\n"[..],
                4096,
                true,
            ),
            (
                &b"% Warning: there are no newer updates available\n% ERROR\n"[..],
                4096,
                false,
            ),
            (
                &b"% Warning: there are no newer updates available\n\n"[..],
                10,
                false,
            ),
            (&b"\r\n"[..], 4096, false),
            (&b"% Copyright banner only\n"[..], 4096, false),
            (&b"% Unrecognised warning\n"[..], 4096, false),
            (&b""[..], 4096, false),
        ] {
            let (address, worker) = peer(move |mut stream| stream.write_all(response))?;
            let outcome = fetch(&address.into(), "TEST", 10, Duration::from_secs(2), max_bytes);
            assert_eq!(matches!(outcome, Ok(None)), no_updates);
            if !no_updates {
                assert!(outcome.is_err());
            }
            worker.join().unwrap()?;
        }
        Ok(())
    }

    #[test]
    fn continuous_trickle_does_not_reset_deadline() -> Result<()> {
        let (address, worker) = peer(|mut stream| {
            stream.write_all(b"%START Version: 3 TEST 10-10\n")?;
            for _ in 0..30 {
                thread::sleep(Duration::from_millis(20));
                if stream.write_all(b" ").is_err() {
                    break;
                }
            }
            Ok(())
        })?;
        let mut reader = fetch(
            &address.into(),
            "TEST",
            10,
            Duration::from_millis(250),
            4096,
        )?
        .context("expected updates")?;
        let mut response = Vec::new();
        let error = reader.read_to_end(&mut response).unwrap_err();
        assert!(matches!(
            error.kind(),
            io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
        ));
        drop(reader);
        worker.join().unwrap()?;
        Ok(())
    }

    #[test]
    fn rejects_bad_input_before_connecting() -> Result<()> {
        let address: SocketAddr = "127.0.0.1:1".parse()?;
        let error = fetch(
            &address.into(),
            "TEST\n-g OTHER",
            10,
            Duration::from_secs(2),
            4096,
        )
        .err()
        .context("invalid source unexpectedly accepted")?;
        assert_eq!(error.to_string(), "invalid NRTMv3 source name");
        assert!(fetch(&address.into(), "TEST", 10, Duration::ZERO, 4096).is_err());
        Ok(())
    }

    #[test]
    fn endpoints_are_addresses_or_plain_host_names() {
        let name = |host: &str, port| Ok(Endpoint::Name(host.into(), port));
        assert_eq!("NRTM.Example.net:43".parse(), name("nrtm.example.net", 43));
        assert_eq!("localhost:4343".parse(), name("localhost", 4343));
        for address in ["192.0.2.1:43", "[2001:db8::1]:43"] {
            let endpoint: Endpoint = address.parse().unwrap();
            assert_eq!(endpoint, Endpoint::Address(address.parse().unwrap()));
            assert_eq!(endpoint.to_string(), address);
        }
        for invalid in [
            "example.net",
            "example.net:",
            "example.net:65536",
            "http://example.net:43",
            "user@example.net:43",
            "-a.example.net:43",
            "a..example.net:43",
            "127.1:43",
            "0x7f000001:43",
            "example.0x7f:43",
            "2001:db8::1:43",
            ":43",
        ] {
            assert!(invalid.parse::<Endpoint>().is_err(), "{invalid}");
        }
        assert!(!"example.net:0".parse::<Endpoint>().unwrap().usable());
        assert!(!"0.0.0.0:43".parse::<Endpoint>().unwrap().usable());
    }

    #[test]
    fn a_name_is_resolved_for_each_fetch_and_later_addresses_are_tried() -> Result<()> {
        let (address, worker) = peer(|mut stream| {
            stream.write_all(b"% Warning: there are no newer updates available\n")
        })?;
        let name = Endpoint::Name("localhost".into(), address.port());
        assert!(fetch(&name, "test", 10, Duration::from_secs(4), 4096)?.is_none());
        worker.join().unwrap()?;

        // Bound and closed again, so nothing listens there.
        let closed = TcpListener::bind("127.0.0.1:0")?.local_addr()?;
        let open = TcpListener::bind("127.0.0.1:0")?;
        let deadline = Instant::now() + Duration::from_secs(4);
        let socket = connect(&[closed, open.local_addr()?], deadline)?;
        assert_eq!(socket.peer_addr()?, open.local_addr()?);
        assert!(connect(&[closed], deadline).is_err());
        Ok(())
    }

    #[test]
    fn a_lookup_is_bounded_in_time_and_drops_unusable_addresses() {
        let (release, blocked) = mpsc::channel::<()>();
        let started = Instant::now();
        let error = resolve(
            move || {
                let _ = blocked.recv_timeout(Duration::from_secs(20));
                Ok(std::iter::empty())
            },
            Duration::from_millis(50),
        )
        .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        assert!(started.elapsed() < Duration::from_secs(5));
        drop(release);
        let found = |text: &'static str| {
            resolve(
                move || Ok(text.split(' ').map(|item| item.parse().unwrap())),
                Duration::from_secs(5),
            )
        };
        assert_eq!(found("0.0.0.0:43 192.0.2.1:43").unwrap().len(), 1);
        assert!(found("0.0.0.0:43").is_err());
    }
}
