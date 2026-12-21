//! Process-level admission shared by the listeners and maintenance jobs.
use std::{
    io,
    net::SocketAddr,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
    time::Duration,
};

use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    net::{TcpListener, TcpStream},
    sync::{OwnedSemaphorePermit, Semaphore, oneshot},
    time::{Instant, Sleep},
};

/// Run a long job on its own named thread. The blocking pool sizes query
/// concurrency; a repack, reconcile or mirror poll must not take its workers.
/// A panic or a failed thread start closes the channel.
pub fn dedicated<T: Send + 'static>(
    name: &str,
    job: impl FnOnce() -> T + Send + 'static,
) -> oneshot::Receiver<T> {
    let (done, result) = oneshot::channel();
    let runtime = tokio::runtime::Handle::try_current().ok();
    let started = std::thread::Builder::new()
        .name(name.into())
        .spawn(move || {
            // Same context as a blocking-pool worker for code that needs a handle.
            let _context = runtime.as_ref().map(|runtime| runtime.enter());
            let _ = done.send(job());
        });
    if let Err(error) = started {
        tracing::error!(%error, thread = name, "starting maintenance thread failed");
    }
    result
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
}

impl Connection {
    fn arm(&mut self) {
        let deadline = Instant::now() + self.deadline;
        self.timer.as_mut().reset(deadline);
        self.armed = true;
    }
    fn expired(&mut self, cx: &mut Context<'_>) -> bool {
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
        (
            Connection {
                tcp,
                _permit: permit,
                deadline: self.deadline,
                timer: Box::pin(tokio::time::sleep(self.deadline)),
                armed: true,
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
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if self.expired(cx) {
            return Poll::Ready(Err(io::ErrorKind::TimedOut.into()));
        }
        let written = Pin::new(&mut self.tcp).poll_write(cx, buf);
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

    async fn request(address: SocketAddr, text: &[u8]) -> (TcpStream, String) {
        let mut client = TcpStream::connect(address).await.unwrap();
        client.write_all(text).await.unwrap();
        let mut reply = vec![0; 512];
        let n = client.read(&mut reply).await.unwrap();
        (client, String::from_utf8_lossy(&reply[..n]).into_owned())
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
