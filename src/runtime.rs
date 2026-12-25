//! Process-level admission shared by the listeners and maintenance jobs.
use std::{
    collections::BTreeMap,
    io,
    net::SocketAddr,
    pin::Pin,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    task::{Context, Poll},
    time::Duration,
};

use axum::{
    body::{Body, Bytes, HttpBody},
    extract::{ConnectInfo, Request},
    middleware::Next,
    response::Response,
};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    net::{TcpListener, TcpStream},
    sync::{OwnedSemaphorePermit, Semaphore, oneshot},
    time::{Instant, Sleep},
};

use crate::storage::{Delivery, QueryControl};

#[cfg(test)]
thread_local! {
    /// How many of the next dedicated jobs asked for on this thread do not start.
    pub(crate) static REFUSED_STARTS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// Dedicated jobs which have not returned. No task or runtime shutdown waits
/// for their threads, so `settled` does before the process exits.
static RUNNING: AtomicUsize = AtomicUsize::new(0);

struct Running;

impl Drop for Running {
    fn drop(&mut self) {
        RUNNING.fetch_sub(1, Ordering::Relaxed);
    }
}

/// Wait for every dedicated job to return, so that a mirror apply or snapshot
/// reconcile commits or rolls back. False if some still run at `by`.
pub async fn settled(by: Instant) -> bool {
    while RUNNING.load(Ordering::Relaxed) > 0 {
        if Instant::now() >= by {
            return false;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    true
}

/// Run a long job on its own named thread. The blocking pool sizes query
/// concurrency; a repack, reconcile or mirror poll must not take its workers.
/// A panic or a failed thread start closes the channel. Thread shortages pass,
/// so a service that repeats its job must retry instead of returning.
pub fn dedicated<T: Send + 'static>(
    name: &str,
    job: impl FnOnce() -> T + Send + 'static,
) -> oneshot::Receiver<T> {
    let (done, result) = oneshot::channel();
    let runtime = tokio::runtime::Handle::try_current().ok();
    RUNNING.fetch_add(1, Ordering::Relaxed);
    // Released when the job returns, panics or its thread fails to start.
    let running = Running;
    let thread = std::thread::Builder::new().name(name.into());
    #[cfg(test)]
    let thread = if REFUSED_STARTS.with(|left| left.replace(left.get().saturating_sub(1))) > 0 {
        // More address space than there is: the start fails as in production.
        thread.stack_size(1 << 60)
    } else {
        thread
    };
    let started = thread.spawn(move || {
        let _running = running;
        // Same context as a blocking-pool worker for code that needs a handle.
        let _context = runtime.as_ref().map(|runtime| runtime.enter());
        let _ = done.send(job());
    });
    if let Err(error) = started {
        tracing::error!(%error, thread = name, "starting maintenance thread failed");
    }
    result
}

/// Longest delivery of a reply which holds capacity shared with other clients,
/// besides the pause its client may take.
const SCARCE_REPLY_SECONDS: usize = 300;
/// Slowest reader of such a reply over HTTP, as `min_write_bytes_per_second`.
const SCARCE_READER_RATE: u32 = 64 * 1024;

/// Bytes a second that deliver a reply of `len` bytes within that time.
pub fn scarce_reply_rate(len: usize) -> u32 {
    len.div_ceil(SCARCE_REPLY_SECONDS)
        .try_into()
        .unwrap_or(u32::MAX)
}

/// What the request handler of a connection tells its I/O deadline.
#[derive(Default)]
struct Gate {
    /// A complete request is with its handler, which has its own deadline or
    /// must not be cut off (a submission waiting for the writer).
    busy: AtomicBool,
    /// Handlers returned; each gives the response a fresh deadline.
    served: AtomicUsize,
    /// The last response which held shared capacity, the connection deadline
    /// not included. Hyper starts no pipelined request before it is written.
    delivery: Mutex<Option<Delivery>>,
}

impl Gate {
    fn delivery(&self) -> std::sync::MutexGuard<'_, Option<Delivery>> {
        self.delivery.lock().unwrap_or_else(|e| e.into_inner())
    }
}

// By peer address, which is what a request knows of its connection. Bounded
// by the listener's connection cap.
static GATES: Mutex<BTreeMap<SocketAddr, Arc<Gate>>> = Mutex::new(BTreeMap::new());

fn gates() -> std::sync::MutexGuard<'static, BTreeMap<SocketAddr, Arc<Gate>>> {
    GATES.lock().unwrap_or_else(|e| e.into_inner())
}

struct Handling(Arc<Gate>);

impl Drop for Handling {
    fn drop(&mut self) {
        self.0.busy.store(false, Ordering::Relaxed);
        self.0.served.fetch_add(1, Ordering::Relaxed);
    }
}

/// Suspends the deadline of a connection which left HTTP. Its new protocol
/// must time every read and write itself.
pub struct Upgraded(Option<Arc<Gate>>);

impl Upgraded {
    /// Call when the upgrade has completed, after its handler returned.
    pub fn new(peer: SocketAddr) -> Self {
        let gate = gates().get(&peer).cloned();
        if let Some(gate) = &gate {
            gate.busy.store(true, Ordering::Relaxed);
        }
        Self(gate)
    }
}

impl Drop for Upgraded {
    fn drop(&mut self) {
        if let Some(gate) = &self.0 {
            gate.busy.store(false, Ordering::Relaxed);
        }
    }
}

/// Marks the connection busy once the request body has been received.
struct Received {
    body: Body,
    gate: Arc<Gate>,
}

impl HttpBody for Received {
    type Data = Bytes;
    type Error = axum::Error;
    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<http_body::Frame<Bytes>, axum::Error>>> {
        let frame = Pin::new(&mut self.body).poll_frame(cx);
        if matches!(frame, Poll::Ready(None)) || (frame.is_ready() && self.body.is_end_stream()) {
            self.gate.busy.store(true, Ordering::Relaxed);
        }
        frame
    }
    fn is_end_stream(&self) -> bool {
        self.body.is_end_stream()
    }
    fn size_hint(&self) -> http_body::SizeHint {
        self.body.size_hint()
    }
}

/// Outermost HTTP layer for a `Listener`: the connection deadline covers
/// receiving a request and writing its response, not the handler in between.
/// Hyper polls the socket while a handler runs, so an expired deadline would
/// drop the handler and reset the client, even after a submission was queued.
pub async fn in_flight(request: Request, next: Next) -> Response {
    let gate = request
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .and_then(|ConnectInfo(peer)| gates().get(peer).cloned());
    // Not accepted by a `Listener`: nothing to pause.
    let Some(gate) = gate else {
        return next.run(request).await;
    };
    let handling = Handling(gate);
    // Most reads are complete at the headers. Only allocate a body observer
    // when there are still bytes to receive under the connection deadline.
    let request = if request.body().is_end_stream() {
        handling.0.busy.store(true, Ordering::Relaxed);
        request
    } else {
        request.map(|body| {
            Body::new(Received {
                body,
                gate: handling.0.clone(),
            })
        })
    };
    let response = next.run(request).await;
    if let Some(control) = response.extensions().get::<QueryControl>()
        && control.holds_capacity()
    {
        // Rendered in full, so only the client decides how long this takes.
        let len = response.body().size_hint().lower() as usize;
        let rate = SCARCE_READER_RATE.max(scarce_reply_rate(len));
        *handling.0.delivery() = Some(control.delivery(Instant::now().into(), len, rate));
    }
    response
}

/// Loopback HTTP listener with a connection cap and a request deadline.
/// Hyper has no timer under `axum::serve`, so a peer holding a partial request
/// would otherwise pin a task forever and stall graceful shutdown.
pub struct Listener {
    tcp: TcpListener,
    limit: Arc<Semaphore>,
    deadline: Duration,
}

impl Listener {
    pub fn new(tcp: TcpListener, connections: usize, deadline: Duration) -> Self {
        Self {
            tcp,
            limit: Arc::new(Semaphore::new(connections)),
            deadline,
        }
    }
}

pub struct Connection {
    tcp: TcpStream,
    _permit: OwnedSemaphorePermit,
    deadline: Duration,
    timer: Pin<Box<Sleep>>,
    // Armed from the first request byte (or a stalled write) until response
    // bytes move. Idle keep-alive connections of the proxy are not timed.
    armed: bool,
    peer: SocketAddr,
    gate: Arc<Gate>,
    served: usize,
}

impl Drop for Connection {
    fn drop(&mut self) {
        let mut gates = gates();
        if gates
            .get(&self.peer)
            .is_some_and(|gate| Arc::ptr_eq(gate, &self.gate))
        {
            gates.remove(&self.peer);
        }
    }
}

impl Connection {
    fn arm(&mut self) {
        let deadline = Instant::now() + self.deadline;
        self.timer.as_mut().reset(deadline);
        self.armed = true;
    }
    fn expired(&mut self, cx: &mut Context<'_>) -> bool {
        if self.gate.busy.load(Ordering::Relaxed) {
            return false;
        }
        let served = self.gate.served.load(Ordering::Relaxed);
        if served != self.served {
            // The handler may have outlasted the timer; time the response anew.
            self.served = served;
            self.arm();
        }
        self.armed && self.timer.as_mut().poll(cx).is_ready()
    }
}

impl axum::serve::Listener for Listener {
    type Io = Connection;
    type Addr = SocketAddr;
    async fn accept(&mut self) -> (Self::Io, Self::Addr) {
        let permit = self
            .limit
            .clone()
            .acquire_owned()
            .await
            .expect("HTTP admission semaphore remains open");
        let (tcp, address) = axum::serve::Listener::accept(&mut self.tcp).await;
        let gate = Arc::<Gate>::default();
        gates().insert(address, gate.clone());
        (
            Connection {
                tcp,
                _permit: permit,
                deadline: self.deadline,
                timer: Box::pin(tokio::time::sleep(self.deadline)),
                armed: true,
                peer: address,
                gate,
                served: 0,
            },
            address,
        )
    }
    fn local_addr(&self) -> io::Result<Self::Addr> {
        self.tcp.local_addr()
    }
}

impl AsyncRead for Connection {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.expired(cx) {
            return Poll::Ready(Err(io::ErrorKind::TimedOut.into()));
        }
        let before = buf.filled().len();
        let read = Pin::new(&mut self.tcp).poll_read(cx, buf);
        if !self.armed && read.is_ready() && buf.filled().len() > before {
            self.arm();
        }
        read
    }
}

impl AsyncWrite for Connection {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.poll_write_vectored(cx, &[io::IoSlice::new(buf)])
    }
    // Without this Hyper copies a whole response into its own buffer, and the
    // response gives back shared capacity before it is delivered.
    fn is_write_vectored(&self) -> bool {
        true
    }
    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        // A client which reads a little now and then never stalls.
        let late = self
            .gate
            .delivery()
            .as_ref()
            .is_some_and(|delivery| delivery.late(self.deadline));
        if late || self.expired(cx) {
            return Poll::Ready(Err(io::ErrorKind::TimedOut.into()));
        }
        let written = Pin::new(&mut self.tcp).poll_write_vectored(cx, bufs);
        match written {
            Poll::Ready(Ok(n)) if n > 0 => self.armed = false,
            Poll::Pending if !self.armed => {
                // A consumer which stops reading gets one deadline to resume.
                self.arm();
                let _ = self.timer.as_mut().poll(cx);
            }
            _ => {}
        }
        written
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.tcp).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.tcp).poll_shutdown(cx)
    }
}

/// How long a request may wait for a busy slot. Most queries take less than a
/// millisecond, so a short burst passes instead of being refused. A lasting
/// overload is still refused, a quarter of a second later.
const SLOT_WAIT: Duration = Duration::from_millis(250);

/// One of a bounded number of work slots, or `None` when all stay busy. The
/// connection limit of the listener bounds how many requests wait.
pub(crate) async fn slot(
    slots: &std::sync::Arc<tokio::sync::Semaphore>,
) -> Option<tokio::sync::OwnedSemaphorePermit> {
    if let Ok(permit) = slots.clone().try_acquire_owned() {
        return Some(permit);
    }
    tokio::time::timeout(SLOT_WAIT, slots.clone().acquire_owned())
        .await
        .ok()?
        .ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[test]
    fn dedicated_jobs_do_not_need_a_blocking_pool_worker() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .max_blocking_threads(1)
            .build()
            .unwrap();
        runtime.block_on(async {
            // The only pool worker is busy, as during a long query.
            let (release, held) = std::sync::mpsc::channel::<()>();
            let busy = tokio::task::spawn_blocking(move || held.recv());
            let name = dedicated("rirrd-test", || {
                // The runtime context is available as on a pool worker.
                tokio::runtime::Handle::current();
                std::thread::current().name().map(str::to_owned)
            });
            assert_eq!(name.await.unwrap().as_deref(), Some("rirrd-test"));
            assert!(dedicated("rirrd-test", || panic!("lost")).await.is_err());
            release.send(()).unwrap();
            busy.await.unwrap().unwrap();
        });
    }

    #[tokio::test]
    async fn shutdown_can_wait_for_a_dedicated_job_whose_waiter_is_gone() {
        let (finished, done) = std::sync::mpsc::channel();
        // As after the drain aborts a mirror worker in the middle of an apply.
        drop(dedicated("rirrd-test", move || {
            std::thread::sleep(Duration::from_millis(300));
            finished.send(()).unwrap();
        }));
        assert!(!settled(Instant::now() + Duration::from_millis(50)).await);
        assert!(done.try_recv().is_err());
        assert!(settled(Instant::now() + Duration::from_secs(30)).await);
        done.try_recv().unwrap();
    }

    #[tokio::test]
    async fn a_running_handler_is_not_cut_off_but_a_stalled_body_is() {
        let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = tcp.local_addr().unwrap();
        let listener = Listener::new(tcp, 4, Duration::from_millis(200));
        // Longer than the connection deadline, as a submission waiting for
        // the database writer.
        let slow = |_body: Bytes| async {
            tokio::time::sleep(Duration::from_millis(700)).await;
            "done"
        };
        let app = axum::Router::new()
            .route("/", axum::routing::any(slow))
            .layer(axum::middleware::from_fn(in_flight));
        let server = tokio::spawn(async move {
            axum::serve(
                axum::serve::ListenerExt::tap_io(listener, |_| ()),
                app.into_make_service_with_connect_info::<SocketAddr>(),
            )
            .await
        });
        let get = request(address, b"GET / HTTP/1.1\r\nhost: x\r\n\r\n");
        let post = request(
            address,
            b"POST / HTTP/1.1\r\nhost: x\r\ncontent-length: 4\r\n\r\nbody",
        );
        // The handler is not reached while the body is incomplete.
        let stalled = request(
            address,
            b"POST / HTTP/1.1\r\nhost: x\r\ncontent-length: 4\r\n\r\nbo",
        );
        let started = Instant::now();
        let ((_get, get), (_post, post), (_stalled, stalled)) =
            tokio::time::timeout(Duration::from_secs(10), async {
                tokio::join!(get, post, stalled)
            })
            .await
            .unwrap();
        assert!(started.elapsed() >= Duration::from_millis(700));
        assert!(
            get.starts_with("HTTP/1.1 200") && get.ends_with("done"),
            "{get}"
        );
        assert!(
            post.starts_with("HTTP/1.1 200") && post.ends_with("done"),
            "{post}"
        );
        // Closed, or refused once the body read failed at the deadline.
        assert!(
            stalled.is_empty() || stalled.starts_with("HTTP/1.1 400"),
            "{stalled}"
        );
        let peer = _get.local_addr().unwrap();
        assert!(gates().contains_key(&peer));
        drop((_get, _post, _stalled));
        while gates().contains_key(&peer) {
            assert!(started.elapsed() < Duration::from_secs(10));
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        server.abort();
    }

    async fn request(address: SocketAddr, text: &[u8]) -> (TcpStream, String) {
        let mut client = TcpStream::connect(address).await.unwrap();
        client.write_all(text).await.unwrap();
        let mut reply = vec![0; 512];
        // A connection closed by its deadline reads as empty.
        let n = client.read(&mut reply).await.unwrap_or(0);
        (client, String::from_utf8_lossy(&reply[..n]).into_owned())
    }

    // Windows takes a whole reply over loopback at once, whatever the reader does.
    #[cfg(unix)]
    #[tokio::test]
    async fn a_trickling_reader_cannot_keep_shared_capacity() {
        use crate::storage::{QueryControl, settle_reply};
        const LEN: usize = 16 * 1024 * 1024;
        let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = tcp.local_addr().unwrap();
        let listener = Listener::new(tcp, 4, Duration::from_millis(200));
        // The second answer is as long but holds nothing.
        let answer = |request: Request| async move {
            let control = QueryControl::with_objects(
                Duration::from_secs(60),
                crate::config::WhoisConfig::default().max_object_bytes,
                &Default::default(),
                std::net::Ipv4Addr::LOCALHOST.into(),
            );
            let held = if request.uri() == "/held" { LEN } else { 0 };
            control.run(|| settle_reply(held)).unwrap();
            // Like a lookup, so that the request is read before the response.
            tokio::task::spawn_blocking(|| ()).await.unwrap();
            let mut response = Response::new(Body::from(vec![b'x'; LEN]));
            response.extensions_mut().insert(control);
            crate::public_http::retain_query_control(response)
        };
        let app = axum::Router::new()
            .route("/{name}", axum::routing::get(answer))
            .layer(axum::middleware::from_fn(in_flight));
        let server = tokio::spawn(async move {
            axum::serve(
                axum::serve::ListenerExt::tap_io(listener, |_| ()),
                app.into_make_service_with_connect_info::<SocketAddr>(),
            )
            .await
        });
        // The third client pipelines a request, which Hyper could read before
        // the first response is written as the request body was left unread.
        for (path, body, whole) in [
            ("held", "connection: close\r\n\r\n", false),
            ("free", "connection: close\r\n\r\n", true),
            (
                "held",
                "content-length: 4\r\n\r\nbodyGET /free HTTP/1.1\r\nhost: x\r\nconnection: close\r\n\r\n",
                false,
            ),
        ] {
            let get = format!("GET /{path} HTTP/1.1\r\nhost: x\r\n{body}");
            let started = Instant::now();
            let (mut client, _) = request(address, get.as_bytes()).await;
            let gate = gates()[&client.local_addr().unwrap()].clone();
            // 256 seconds at the slowest rate; pretend that they have passed.
            assert_eq!(gate.delivery().is_some(), !whole);
            if let Some(delivery) = gate.delivery().as_mut() {
                assert!((250..260).contains(&(delivery.by - started.into_std()).as_secs()));
                delivery.by = started.into_std() - Duration::from_secs(1);
            }
            // Never pauses for as long as the connection deadline.
            let (mut chunk, mut total) = (vec![0; 512 * 1024], 0);
            while let Ok(read @ 1..) = client.read(&mut chunk).await {
                total += read;
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            assert_eq!(total > LEN - 512, whole, "{path}: {total}");
        }
        server.abort();
        assert_eq!(scarce_reply_rate(300), 1);
        assert_eq!(scarce_reply_rate(96 * 1024 * 1024), 335_545);
    }

    #[tokio::test]
    async fn partial_requests_expire_and_idle_keep_alive_survives() {
        let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = tcp.local_addr().unwrap();
        let listener = Listener::new(tcp, 2, Duration::from_millis(200));
        let app = axum::Router::new().route("/", axum::routing::get(|| async { "ok" }));
        let (stop, stopped) = oneshot::channel::<()>();
        let server = tokio::spawn(async move {
            axum::serve(listener, app)
                .with_graceful_shutdown(async move {
                    let _ = stopped.await;
                })
                .await
        });
        const GET: &[u8] = b"GET / HTTP/1.1\r\nhost: x\r\n\r\n";
        // Neither a silent peer nor a partial request line keeps its slot.
        let mut silent = TcpStream::connect(address).await.unwrap();
        let mut stalled = TcpStream::connect(address).await.unwrap();
        stalled.write_all(b"GET / HTTP/1.1\r\nhost").await.unwrap();
        let mut end = [0; 1];
        let closed = tokio::time::timeout(Duration::from_secs(5), async {
            (silent.read(&mut end).await, stalled.read(&mut end).await)
        })
        .await
        .unwrap();
        assert!(matches!(closed, (Ok(0) | Err(_), Ok(0) | Err(_))));
        // A served connection may idle beyond the deadline and be reused.
        let (mut client, reply) = request(address, GET).await;
        assert!(reply.starts_with("HTTP/1.1 200"), "{reply}");
        tokio::time::sleep(Duration::from_millis(500)).await;
        client.write_all(GET).await.unwrap();
        let mut reply = vec![0; 512];
        let n = client.read(&mut reply).await.unwrap();
        assert!(reply[..n].starts_with(b"HTTP/1.1 200"));
        // The cap queues a third connection until a slot is released.
        let (second, _) = request(address, GET).await;
        let mut third = TcpStream::connect(address).await.unwrap();
        third.write_all(GET).await.unwrap();
        let waiting = tokio::time::timeout(Duration::from_millis(100), third.read(&mut end)).await;
        assert!(waiting.is_err());
        drop(second);
        let n = tokio::time::timeout(Duration::from_secs(5), third.read(&mut end))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(n, 1);
        drop((client, third));
        stop.send(()).unwrap();
        tokio::time::timeout(Duration::from_secs(5), server)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
    }
}
