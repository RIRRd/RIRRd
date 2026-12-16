use super::{
    Cache, Intervals, Views,
    wire::{self, Response, Transfer},
};
use std::{
    collections::HashMap,
    io,
    net::{IpAddr, SocketAddr},
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite},
    net::TcpListener,
    sync::Semaphore,
    time::{Instant, sleep, sleep_until, timeout},
};
use tokio_util::sync::CancellationToken;

const MAX_VERSION: u8 = 2;
const FRAME_LIMIT: Duration = Duration::from_secs(10);
const NOTIFY_INTERVAL: Duration = Duration::from_secs(60);
const PARALLEL_TRANSFERS: usize = 4;

// Share admission across all listeners, including IPv4-mapped IPv6 peers.
#[derive(Default)]
struct Counts {
    total: usize,
    per_ip: HashMap<IpAddr, usize>,
}

struct Admission {
    max_clients: usize,
    max_per_ip: usize,
    counts: Mutex<Counts>,
    transfers: Semaphore,
}

struct Client(Arc<Admission>, IpAddr);

impl Drop for Client {
    fn drop(&mut self) {
        let mut counts = self.0.counts.lock().unwrap_or_else(|e| e.into_inner());
        counts.total -= 1;
        if let Some(n) = counts.per_ip.get_mut(&self.1) {
            *n -= 1;
            if *n == 0 {
                counts.per_ip.remove(&self.1);
            }
        }
    }
}

impl Admission {
    fn new(max_clients: usize, max_per_ip: usize) -> Arc<Self> {
        Arc::new(Self {
            max_clients,
            max_per_ip,
            counts: Mutex::default(),
            transfers: Semaphore::new(PARALLEL_TRANSFERS),
        })
    }

    fn acquire(self: &Arc<Self>, ip: IpAddr) -> Option<Client> {
        let ip = ip.to_canonical();
        let mut counts = self.counts.lock().unwrap_or_else(|e| e.into_inner());
        if counts.total >= self.max_clients
            || counts.per_ip.get(&ip).copied().unwrap_or_default() >= self.max_per_ip
        {
            return None;
        }
        counts.total += 1;
        *counts.per_ip.entry(ip).or_default() += 1;
        Some(Client(self.clone(), ip))
    }
}

pub(in crate::rpki) async fn serve(
    cache: Arc<Cache>,
    addresses: &[String],
    max_clients: usize,
    per_host: usize,
    cancel: CancellationToken,
) -> anyhow::Result<()> {
    anyhow::ensure!(
        max_clients > 0 && per_host > 0 && !addresses.is_empty(),
        "invalid RTR listener configuration"
    );
    let mut listeners = Vec::new();
    for address in addresses {
        listeners.push(TcpListener::bind(address.parse::<SocketAddr>()?).await?);
    }
    let admission = Admission::new(max_clients, per_host);
    for listener in listeners {
        let cache = cache.clone();
        let cancel = cancel.clone();
        let admission = admission.clone();
        tokio::spawn(async move {
            loop {
                let (socket, peer) = tokio::select! {
                    biased;
                    _ = cancel.cancelled() => return,
                    result = listener.accept() => match result {
                        Ok(conn) => conn,
                        Err(error) => {
                            tracing::warn!(%error, "RTR accept failed");
                            sleep(Duration::from_millis(250)).await;
                            continue;
                        }
                    },
                };
                let Some(client) = admission.acquire(peer.ip()) else {
                    continue;
                };
                let _ = socket.set_nodelay(true);
                let views = cache.current.subscribe();
                let intervals = cache.intervals;
                let token = cancel.clone();
                tokio::spawn(async move {
                    let (read, write) = socket.into_split();
                    if let Err(error) =
                        connection(read, write, views, intervals, client, token).await
                    {
                        tracing::debug!(%error, "RTR client closed");
                    }
                });
            }
        });
    }
    Ok(())
}

// Never allocate or perform a variable-length read based on an untrusted
// length. The only accepted router requests are 8 and 12 bytes long.
struct Frame {
    bytes: [u8; 12],
    size: usize,
}

impl Frame {
    fn received(&self) -> &[u8] {
        &self.bytes[..self.size]
    }

    async fn read(input: &mut (impl AsyncRead + Unpin), idle: Duration) -> io::Result<Self> {
        let mut bytes = [0; 12];
        bytes[0] = timeout(idle, input.read_u8()).await??;
        timeout(FRAME_LIMIT, async {
            input.read_exact(&mut bytes[1..8]).await?;
            let mut size = 8;
            if bytes[1] == 1 && bytes[4..8] == 12u32.to_be_bytes() {
                input.read_exact(&mut bytes[8..12]).await?;
                size = 12;
            }
            Ok(Self { bytes, size })
        })
        .await?
    }
}

#[derive(Default)]
struct Session {
    version: Option<u8>,
    downgrade: bool,
    seen: Option<(u16, u32)>,
    next_notify: Option<Instant>,
}

impl Session {
    // Pin the read across notifications. Losing a partial query when a
    // publication changes would shift all subsequent PDU boundaries.
    async fn next(
        &mut self,
        input: &mut (impl AsyncRead + Unpin),
        output: &mut (impl AsyncWrite + Unpin),
        views: &mut Views,
        intervals: Intervals,
    ) -> io::Result<Frame> {
        let idle = if self.version.is_some() {
            Duration::from_secs(u64::from(intervals.expire))
        } else {
            FRAME_LIMIT
        };
        let read = Frame::read(input, idle);
        tokio::pin!(read);
        loop {
            let when = self.next_notify.unwrap_or_else(Instant::now);
            tokio::select! {
                frame = &mut read => return frame,
                changed = views.changed() => {
                    changed.map_err(|_|io::Error::other("RTR publisher closed"))?;
                }
                _ = sleep_until(when), if self.next_notify.is_some() => {}
            }
            let (Some(version), Some((session, serial))) = (self.version, self.seen) else {
                continue;
            };
            if self.next_notify.is_some_and(|at| at > Instant::now()) {
                continue;
            }
            self.next_notify = None;
            let latest = views
                .borrow()
                .as_ref()
                .filter(|v| v.current())
                .map(|v| (v.session(version), v.serial));
            if let Some((current, latest_serial)) = latest
                && (session, serial) != (current, latest_serial)
            {
                if session != current {
                    return Err(io::Error::other("RTR session replaced"));
                }
                wire::write(output, &wire::notify(version, current, latest_serial)).await?;
                self.seen = latest;
                self.next_notify = Some(Instant::now() + NOTIFY_INTERVAL);
            }
        }
    }

    async fn handle(
        &mut self,
        frame: Frame,
        output: &mut (impl AsyncWrite + Unpin),
        views: &mut Views,
        intervals: Intervals,
        admission: &Admission,
    ) -> io::Result<bool> {
        let [version, kind, hi, lo, ..] = frame.bytes;
        if kind == 10 {
            // Never reply to an Error Report with another Error Report.
            return Ok(false);
        }
        if let Some(negotiated) = self.version
            && negotiated != version
        {
            let code = if negotiated == 0 { 0 } else { 8 };
            wire::write(
                output,
                &wire::error(
                    negotiated,
                    code,
                    frame.received(),
                    "Unexpected protocol version",
                ),
            )
            .await?;
            return Ok(false);
        }
        if version > MAX_VERSION {
            wire::write(
                output,
                &wire::error(
                    MAX_VERSION,
                    4,
                    frame.received(),
                    "Unsupported protocol version",
                ),
            )
            .await?;
            return Ok(!std::mem::replace(&mut self.downgrade, true));
        }
        let length = &frame.bytes[4..8];
        let invalid = match kind {
            1 if length == 12u32.to_be_bytes() => None,
            2 if length == 8u32.to_be_bytes() => None,
            1 | 2 => Some((0, "Invalid PDU length")),
            0 | 3 | 4 | 6 | 7 | 8 => Some((3, "Invalid request")),
            9 if version >= 1 => Some((3, "Invalid request")),
            11 if version == 2 => Some((3, "Invalid request")),
            _ => Some((5, "Unsupported PDU type")),
        };
        if let Some((code, message)) = invalid {
            wire::write(
                output,
                &wire::error(version, code, frame.received(), message),
            )
            .await?;
            return Ok(false);
        }
        self.version = Some(version);
        let session = u16::from_be_bytes([hi, lo]);
        if kind == 1 && self.seen.is_some_and(|(prior, _)| prior != session) {
            wire::write(
                output,
                &wire::error(version, 0, frame.received(), "Unexpected session ID"),
            )
            .await?;
            return Ok(false);
        }

        // The API can switch to a prepared post-expiry view just before
        // the blocking publisher has built its RTR delta. Allow that
        // handoff to finish, holding neither a transfer slot nor stale data.
        // A missing publication (startup or explicit withdrawal) is final.
        let rotating = views
            .borrow_and_update()
            .as_ref()
            .is_some_and(|v| !v.current());
        if rotating {
            let _ = timeout(Duration::from_secs(1), views.changed()).await;
        }

        // Acquire a slot before pinning a publication. Slow clients cannot
        // retain arbitrarily many generations of a large validation set.
        let _slot = timeout(FRAME_LIMIT, admission.transfers.acquire())
            .await?
            .map_err(|_| io::Error::other("RTR server stopping"))?;
        let snapshot = views.borrow_and_update().clone();
        let Some(view) = snapshot.filter(|v| v.current()) else {
            wire::write(output, &wire::error(version, 2, &[], "No data available")).await?;
            return Ok(true);
        };
        let current = view.session(version);
        if self.seen.is_some_and(|(prior, _)| prior != current) {
            return Ok(false);
        }
        let response = if kind == 2 {
            Response::Full
        } else {
            let [.., a, b, c, d] = frame.bytes;
            let serial = u32::from_be_bytes([a, b, c, d]);
            let distance = view.serial.wrapping_sub(serial) as usize;
            if session != current || distance > view.history.len() {
                wire::write(output, &[version, 8, 0, 0, 0, 0, 0, 8]).await?;
                return Ok(true);
            }
            if distance == 0 {
                Response::Unchanged
            } else {
                Response::Delta(&view.history[distance - 1])
            }
        };
        Transfer {
            version,
            intervals,
            view: &view,
            views,
        }
        .send(output, response)
        .await?;
        self.seen = Some((current, view.serial));
        Ok(true)
    }
}

async fn connection(
    mut input: impl AsyncRead + Unpin,
    mut output: impl AsyncWrite + Unpin,
    mut views: Views,
    intervals: Intervals,
    client: Client,
    cancel: CancellationToken,
) -> io::Result<()> {
    let mut session = Session::default();
    loop {
        let frame = tokio::select! {
            biased;
            _ = cancel.cancelled() => {
                if session.version == Some(2) {
                    let bytes = wire::error(2, 13, &[], "Cache shutdown");
                    let _ = timeout(Duration::from_millis(100), wire::write(&mut output, &bytes)).await;
                }
                return Ok(());
            }
            result = session.next(&mut input, &mut output, &mut views, intervals) => result?,
        };
        tokio::select! {
            biased;
            _ = cancel.cancelled() => return Ok(()),
            result = session.handle(frame, &mut output, &mut views, intervals, &client.0) => {
                if !result? {
                    return Ok(());
                }
            }
        };
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{duplex, split};

    #[test]
    fn limits_are_global_and_normalize_ipv4_mapped_clients() {
        let admission = Admission::new(2, 1);
        let first = admission.acquire("192.0.2.1".parse().unwrap()).unwrap();
        assert!(
            admission
                .acquire("::ffff:192.0.2.1".parse().unwrap())
                .is_none()
        );
        let second = admission.acquire("2001:db8::1".parse().unwrap()).unwrap();
        assert!(admission.acquire("192.0.2.2".parse().unwrap()).is_none());
        drop(first);
        assert!(admission.acquire("192.0.2.2".parse().unwrap()).is_some());
        drop(second);
        assert!(admission.counts.lock().unwrap().per_ip.is_empty());
    }

    #[tokio::test]
    async fn cancellation_releases_a_stalled_client_and_transfer_slot() {
        let admission = Admission::new(1, 1);
        let token = CancellationToken::new();
        let client = admission.acquire("192.0.2.1".parse().unwrap()).unwrap();
        let cache = Cache::new(Intervals::default());
        cache.update(
            vec![super::super::Vrp {
                prefix: crate::network_prefix::Prefix::parse("192.0.2.0/24").unwrap(),
                asn: 1,
                max_len: 24,
            }],
            Default::default(),
            i64::MAX,
        );
        let (mut peer, socket) = duplex(8);
        let (input, output) = split(socket);
        let task = tokio::spawn(connection(
            input,
            output,
            cache.current.subscribe(),
            cache.intervals,
            client,
            token.clone(),
        ));
        use tokio::io::AsyncWriteExt;
        peer.write_all(&[2, 2, 0, 0, 0, 0, 0, 8]).await.unwrap();
        let mut head = [0; 8];
        peer.read_exact(&mut head).await.unwrap();
        assert_eq!(head[1], 3);
        assert_eq!(
            admission.transfers.available_permits(),
            PARALLEL_TRANSFERS - 1
        );
        token.cancel();
        timeout(Duration::from_secs(2), task)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(admission.transfers.available_permits(), PARALLEL_TRANSFERS);
        assert_eq!(admission.counts.lock().unwrap().total, 0);
    }
}
