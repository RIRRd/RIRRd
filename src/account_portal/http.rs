use super::{Arc, Portal, SocketAddr, Value, watch};
use anyhow::{Context, Result};
use axum::{
    Json, Router,
    body::to_bytes,
    extract::{Request, State},
    http::{HeaderMap, HeaderValue, Method, StatusCode},
    response::{IntoResponse, Response},
};
use std::{
    io,
    pin::Pin,
    task::{Context as TaskContext, Poll},
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    net::{TcpListener, TcpStream},
    sync::{Mutex, OwnedSemaphorePermit, Semaphore},
    time::Sleep,
};

pub(super) struct Reply {
    pub data: Value,
    /// None keeps the existing cookie. An empty cookie clears it.
    pub cookie: Option<String>,
}

impl Reply {
    pub(super) fn close(data: Value) -> Self {
        Self {
            data,
            cookie: Some(String::new()),
        }
    }
}

#[derive(Clone)]
struct Service {
    host: String,
    origin: String,
    cookie: String,
    portal: Arc<Mutex<Portal>>,
}

pub(super) async fn serve(
    portal: Portal,
    address: SocketAddr,
    mut stop: watch::Receiver<bool>,
) -> Result<()> {
    let tcp = TcpListener::bind(address)
        .await
        .context("binding account portal")?;
    let address = tcp.local_addr()?;
    let service = Service {
        host: address.to_string(),
        origin: format!("http://{address}"),
        cookie: format!("rirrd_operator_{}", address.port()),
        portal: Arc::new(Mutex::new(portal)),
    };
    let app = Router::new().fallback(respond).with_state(service);
    tracing::info!(%address, "Private account portal listening");
    axum::serve(
        Listener {
            tcp,
            limit: Arc::new(Semaphore::new(16)),
        },
        app,
    )
    .with_graceful_shutdown(async move {
        let _ = stop.wait_for(|value| *value).await;
    })
    .await
    .context("serving account portal")
}

fn one<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    let mut values = headers.get_all(name).iter();
    let first = values.next()?.to_str().ok()?;
    values.next().is_none().then_some(first)
}

fn safe_post(headers: &HeaderMap, origin: &str) -> bool {
    one(headers, "origin") == Some(origin)
        && one(headers, "content-type") == Some("application/json")
        && one(headers, "x-rirrd-portal") == Some("1")
        && (!headers.contains_key("sec-fetch-site")
            || one(headers, "sec-fetch-site") == Some("same-origin"))
}

async fn respond(State(service): State<Service>, request: Request) -> Response {
    let mut reply = dispatch(&service, request)
        .await
        .unwrap_or_else(IntoResponse::into_response);
    let headers = reply.headers_mut();
    for (name, value) in [
        (
            "content-security-policy",
            "default-src 'none'; style-src 'self'; script-src 'self'; connect-src 'self'; img-src 'self'; frame-ancestors 'none'; form-action 'none'; base-uri 'none'; object-src 'none'",
        ),
        ("cache-control", "no-store"),
        ("referrer-policy", "no-referrer"),
        ("x-content-type-options", "nosniff"),
        ("x-frame-options", "DENY"),
        ("cross-origin-resource-policy", "same-origin"),
        ("cross-origin-opener-policy", "same-origin"),
        ("connection", "close"),
    ] {
        headers.insert(name, HeaderValue::from_static(value));
    }
    reply
}

async fn dispatch(
    service: &Service,
    request: Request,
) -> std::result::Result<Response, StatusCode> {
    let headers = request.headers();
    if one(headers, "host") != Some(&service.host)
        || request.uri().scheme().is_some()
        || request.uri().query().is_some()
        || [
            "forwarded",
            "x-forwarded-host",
            "x-forwarded-for",
            "x-forwarded-proto",
        ]
        .iter()
        .any(|h| headers.contains_key(*h))
    {
        return Err(StatusCode::FORBIDDEN);
    }
    let path = request.uri().path();
    if request.method() == Method::GET {
        let (mime, body) = match path {
            "/" => ("text/html; charset=utf-8", include_str!("index.html")),
            "/portal.css" => ("text/css; charset=utf-8", include_str!("portal.css")),
            "/portal.js" => ("text/javascript; charset=utf-8", include_str!("portal.js")),
            _ => return Err(StatusCode::NOT_FOUND),
        };
        return Ok(([("content-type", mime)], body).into_response());
    }
    if request.method() != Method::POST || !safe_post(headers, &service.origin) {
        return Err(StatusCode::FORBIDDEN);
    }
    if !matches!(
        path,
        "/api/open" | "/api/view" | "/api/object" | "/api/start" | "/api/finish" | "/api/logout"
    ) {
        return Err(StatusCode::NOT_FOUND);
    }
    let path = path.to_owned();
    let cookie = one(headers, "cookie")
        .unwrap_or_default()
        .split(';')
        .filter_map(|item| item.trim().split_once('='))
        .find(|(name, _)| *name == service.cookie)
        .map_or("", |(_, id)| id)
        .to_owned();
    let csrf = one(headers, "x-rirrd-csrf").unwrap_or_default().to_owned();
    if path != "/api/open"
        && (!super::super::check_component(&cookie, 43)
            || !super::super::check_component(&csrf, 43))
    {
        return Err(StatusCode::UNAUTHORIZED);
    }
    let body = to_bytes(request.into_body(), 16 * 1024)
        .await
        .map_err(|_| StatusCode::PAYLOAD_TOO_LARGE)?;
    // Single bounded blocking slot. A busy key check cannot build an unbounded
    // queue of password hashes, even if the HTTP peer disconnects.
    let mut portal = service
        .portal
        .clone()
        .try_lock_owned()
        .map_err(|_| StatusCode::TOO_MANY_REQUESTS)?;
    let reply = tokio::task::spawn_blocking(move || {
        let bytes = zeroize::Zeroizing::new(body.to_vec());
        portal.handle(&path, &cookie, &csrf, &bytes)
    })
    .await
    .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?
    .map_err(|_| StatusCode::FORBIDDEN)?;
    let mut response = Json(reply.data).into_response();
    if let Some(value) = reply.cookie {
        let age = if value.is_empty() { 0 } else { super::ABSOLUTE };
        let header = format!(
            "{}={value}; Path=/api/; HttpOnly; SameSite=Strict; Max-Age={age}",
            service.cookie
        );
        response.headers_mut().insert(
            "set-cookie",
            HeaderValue::from_str(&header).map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?,
        );
    }
    Ok(response)
}

// Bound idle sockets before headers reach any application middleware.
struct Listener {
    tcp: TcpListener,
    limit: Arc<Semaphore>,
}
struct Connection {
    tcp: TcpStream,
    _permit: OwnedSemaphorePermit,
    deadline: Pin<Box<Sleep>>,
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
            .expect("portal admission semaphore remains open");
        let (tcp, addr) = axum::serve::Listener::accept(&mut self.tcp).await;
        let deadline = Box::pin(tokio::time::sleep(Duration::from_secs(15)));
        (
            Connection {
                tcp,
                _permit: permit,
                deadline,
            },
            addr,
        )
    }
    fn local_addr(&self) -> io::Result<Self::Addr> {
        self.tcp.local_addr()
    }
}
impl AsyncRead for Connection {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.deadline.as_mut().poll(cx).is_ready() {
            return Poll::Ready(Err(io::ErrorKind::TimedOut.into()));
        }
        Pin::new(&mut self.tcp).poll_read(cx, buf)
    }
}
impl AsyncWrite for Connection {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if self.deadline.as_mut().poll(cx).is_ready() {
            return Poll::Ready(Err(io::ErrorKind::TimedOut.into()));
        }
        Pin::new(&mut self.tcp).poll_write(cx, buf)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.tcp).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.tcp).poll_shutdown(cx)
    }
}
