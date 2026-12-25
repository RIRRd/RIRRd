//! IRRd 4.5 event stream: `GET /v1/event-stream/initial/` streams the current
//! objects as JSONL, and the WebSocket `/v1/event-stream/` follows changes from
//! the serial which that download reports. `storage::events` defines the order.
//!
//! Closed to everyone unless `event_stream_access_list` admits the client.
//! Database reads and rendering run on their own threads, never on query
//! workers or I/O threads, and every client holds at most one unsent batch.
use std::{
    collections::{HashMap, HashSet},
    io,
    net::{IpAddr, SocketAddr},
    sync::{Arc, Mutex},
    time::Duration,
};

use anyhow::{Context, Result, ensure};
use axum::{
    Router,
    body::{Body, Bytes},
    extract::{
        ConnectInfo, Query, State,
        rejection::QueryRejection,
        ws::{
            CloseFrame, Message, WebSocket, WebSocketUpgrade, rejection::WebSocketUpgradeRejection,
        },
    },
    http::{HeaderMap, StatusCode, Version, header},
    response::{IntoResponse, Response},
    routing::get,
};
use serde::Deserialize;
use serde_json::{Value, json};
use tokio::{
    sync::{OwnedSemaphorePermit, Semaphore, mpsc, oneshot, watch},
    time::{Instant, sleep_until, timeout, timeout_at},
};

use crate::{
    config::Reloadable,
    mirror_worker::stopped,
    public_http::Client,
    rpsl::parsed_data,
    runtime,
    storage::{
        Store,
        events::{Batch, Event, NotReady, Row, Scope, now_micros, utc_text},
    },
};

pub(crate) const STREAM_PATH: &str = "/v1/event-stream/";
pub(crate) const INITIAL_PATH: &str = "/v1/event-stream/initial/";

/// The client must reload from the initial download. In the private range:
/// IRRd has no code for this because it does not detect the condition.
const RELOAD_REQUIRED: u16 = 4000;
const UNSUPPORTED_DATA: u16 = 1003;
const POLICY_VIOLATION: u16 = 1008;
const GOING_AWAY: u16 = 1001;
const TRY_AGAIN: u16 = 1013;

/// A subscription is a few dozen bytes.
const MAX_CLIENT_MESSAGE: usize = 4096;
/// Messages answered after the subscription, which none are needed.
const MAX_EXTRA_MESSAGES: u32 = 16;
/// Threads which read and render batches, for all clients together.
const READERS: usize = 2;
const CHUNK: usize = 64 * 1024;
const CHUNKS: usize = 4;
/// Validator data is compared, and waited for, at this interval.
const RPKI_POLL: Duration = Duration::from_secs(1);
const CLOSE_TIMEOUT: Duration = Duration::from_secs(1);

#[derive(Clone, Copy, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Config {
    /// WebSocket clients at a time.
    pub max_connections: usize,
    /// Streams and downloads together, for one IPv4 address or IPv6 /64.
    pub max_connections_per_client: usize,
    /// Initial downloads at a time.
    pub max_downloads: usize,
    /// Lifetime of one initial download. The database file grows with every
    /// change made while its snapshot is held.
    pub download_seconds: u64,
    /// How long one message may take to send before the client is dropped.
    pub send_timeout_seconds: u64,
    /// Wait for the subscription, and for any sign of life after it.
    pub idle_timeout_seconds: u64,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            max_connections: 32,
            max_connections_per_client: 4,
            max_downloads: 2,
            download_seconds: 1800,
            send_timeout_seconds: 30,
            idle_timeout_seconds: 90,
        }
    }
}

impl Config {
    pub fn validate(self) -> Result<()> {
        for (name, value, range) in [
            ("max_connections", self.max_connections as u64, 1..=1024),
            (
                "max_connections_per_client",
                self.max_connections_per_client as u64,
                1..=1024,
            ),
            ("max_downloads", self.max_downloads as u64, 1..=16),
            ("download_seconds", self.download_seconds, 1..=86_400),
            ("send_timeout_seconds", self.send_timeout_seconds, 1..=600),
            ("idle_timeout_seconds", self.idle_timeout_seconds, 1..=3600),
        ] {
            ensure!(
                range.contains(&value),
                "event_stream.{name} must be between {} and {}",
                range.start(),
                range.end()
            );
        }
        Ok(())
    }
}

/// What the endpoints need from the running daemon.
pub struct Settings {
    pub config: Config,
    pub live: watch::Receiver<Arc<Reloadable>>,
    pub shutdown: watch::Receiver<bool>,
    pub authoritative: HashSet<String>,
    /// IRRd reports its host name here.
    pub generated_on: String,
}

pub(crate) struct Hub {
    store: Arc<Store>,
    settings: Settings,
    public_queries: bool,
    streams: Arc<Semaphore>,
    downloads: Arc<Semaphore>,
    readers: Arc<Semaphore>,
    clients: Mutex<HashMap<Client, usize>>,
}

/// One connection counted against its client.
struct Slot(Arc<Hub>, Client);

impl Drop for Slot {
    fn drop(&mut self) {
        let mut clients = self.0.clients.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(count) = clients.get_mut(&self.1) {
            *count -= 1;
            if *count == 0 {
                clients.remove(&self.1);
            }
        }
    }
}

pub(crate) fn router(
    store: Arc<Store>,
    settings: Settings,
    public_queries: bool,
) -> (Router, Arc<Hub>) {
    let hub = Arc::new(Hub {
        store,
        public_queries,
        streams: Arc::new(Semaphore::new(settings.config.max_connections)),
        downloads: Arc::new(Semaphore::new(settings.config.max_downloads)),
        readers: Arc::new(Semaphore::new(READERS)),
        clients: Default::default(),
        settings,
    });
    let router = Router::new()
        .route(INITIAL_PATH, get(initial))
        .route(STREAM_PATH, get(stream))
        .with_state(hub.clone());
    (router, hub)
}

fn text(code: StatusCode, body: impl Into<String>) -> Response {
    let mut response = (
        code,
        [
            (header::CONTENT_TYPE, "text/plain; charset=utf-8"),
            (header::CACHE_CONTROL, "no-store"),
        ],
        body.into(),
    )
        .into_response();
    if code == StatusCode::SERVICE_UNAVAILABLE {
        response
            .headers_mut()
            .insert(header::RETRY_AFTER, header::HeaderValue::from_static("5"));
    }
    response
}

fn busy() -> Response {
    text(
        StatusCode::SERVICE_UNAVAILABLE,
        "Too many event stream clients",
    )
}

/// A page of another site must not use a browser next to this server, or one
/// with access through a proxy. Other clients send no `Origin`.
fn same_origin(headers: &HeaderMap) -> bool {
    let mut origins = headers.get_all(header::ORIGIN).iter();
    let Some(origin) = origins.next() else {
        return true;
    };
    let origin = origin.to_str().ok().and_then(|origin| {
        origin
            .strip_prefix("http://")
            .or_else(|| origin.strip_prefix("https://"))
    });
    let host = headers
        .get(header::HOST)
        .and_then(|host| host.to_str().ok());
    origins.next().is_none()
        && origin
            .zip(host)
            .is_some_and(|(origin, host)| origin.eq_ignore_ascii_case(host))
}

impl Hub {
    fn permits(&self, client: IpAddr) -> bool {
        self.settings.live.borrow().permits_event_stream(client)
    }

    /// The admitted client, or the refusal. Nothing else is said to others.
    fn admit(&self, peer: SocketAddr, headers: &HeaderMap) -> Result<IpAddr, Box<Response>> {
        crate::public_http::client_address(peer.ip(), headers, self.public_queries)
            .filter(|client| self.permits(*client) && same_origin(headers))
            .ok_or_else(|| Box::new(text(StatusCode::FORBIDDEN, "Access denied")))
    }

    fn slot(self: &Arc<Self>, client: IpAddr) -> Option<Slot> {
        let client = Client::from(client);
        let mut clients = self.clients.lock().unwrap_or_else(|e| e.into_inner());
        let count = clients.entry(client).or_default();
        // A new entry is always below the limit, so refusal leaves none behind.
        if *count >= self.settings.config.max_connections_per_client {
            return None;
        }
        *count += 1;
        Some(Slot(self.clone(), client))
    }

    /// Start the global order for the first client. Nothing is kept for an
    /// event stream which nobody uses.
    async fn start(self: &Arc<Self>) -> Result<()> {
        if self.store.events().is_some() {
            return Ok(());
        }
        let scope = Scope {
            sources: self.settings.live.borrow().http_sources().to_vec(),
            authoritative: self.settings.authoritative.clone(),
        };
        let (hub, runtime) = (self.clone(), tokio::runtime::Handle::current());
        // The thread also starts the follower: this request may be cancelled
        // when its client disconnects, but the order stays.
        runtime::dedicated("rirrd-events", move || {
            if hub.store.start_events(scope)? {
                tracing::info!("event stream started");
                runtime.spawn(hub.follow_rpki());
            }
            Ok(())
        })
        .await
        .context("event stream did not start")?
    }

    /// Record routes which validator data hides or reveals.
    async fn follow_rpki(self: Arc<Self>) {
        let mut shutdown = self.settings.shutdown.clone();
        if !self.store.rpki_rov_filter {
            return;
        }
        loop {
            tokio::select! {
                biased;
                _ = shutdown.wait_for(|stop| *stop) => return,
                _ = tokio::time::sleep(RPKI_POLL) => {}
            }
            if !self.store.events_rpki_pending() {
                continue;
            }
            let (store, stop) = (self.store.clone(), shutdown.clone());
            let job = runtime::dedicated("rirrd-events", move || {
                store.follow_rpki(&|| stopped(&stop))
            });
            // Until it succeeds readers keep the previous view.
            if let Ok(Err(error)) = job.await
                && !stopped(&shutdown)
            {
                tracing::warn!(error = %format!("{error:#}"), "event stream could not apply RPKI changes; retrying");
            }
        }
    }

    /// Wait until every client has been told of the shutdown.
    pub(crate) async fn drained(&self) {
        let all = self.settings.config.max_connections as u32;
        let _ = timeout(CLOSE_TIMEOUT * 2, self.streams.acquire_many(all)).await;
    }
}

fn unavailable(error: &anyhow::Error) -> Response {
    if !error.is::<NotReady>() {
        tracing::warn!(error = %format!("{error:#}"), "event stream unavailable");
    }
    text(StatusCode::SERVICE_UNAVAILABLE, "Event stream unavailable")
}

fn iso(micros: u64) -> Result<String> {
    Ok(utc_text(micros)?.replacen(' ', "T", 1))
}

// Initial download

struct Selection {
    sources: Vec<String>,
    classes: Vec<String>,
}

impl Selection {
    fn new(parameters: Vec<(String, String)>) -> Result<Self, String> {
        let mut selection = Self {
            sources: Vec::new(),
            classes: Vec::new(),
        };
        let split = |value: String| {
            if value.is_empty() {
                Vec::new()
            } else {
                value.split(',').map(str::to_owned).collect()
            }
        };
        let mut unknown = Vec::new();
        for (name, value) in parameters {
            match name.as_str() {
                "sources" => selection.sources = split(value),
                "object_classes" => selection.classes = split(value),
                _ => unknown.push(name),
            }
        }
        if unknown.is_empty() {
            Ok(selection)
        } else {
            Err(format!("Unknown GET parameters: {}", unknown.join(", ")))
        }
    }
}

/// Sends the download from its own thread, which waits for the client.
struct Output {
    _held: (OwnedSemaphorePermit, Arc<Slot>),
    sender: mpsc::Sender<Bytes>,
    runtime: tokio::runtime::Handle,
    shutdown: watch::Receiver<bool>,
    live: watch::Receiver<Arc<Reloadable>>,
    client: IpAddr,
    deadline: Instant,
    buffer: Vec<u8>,
}

impl Output {
    fn check(&self) -> Result<()> {
        ensure!(!stopped(&self.shutdown), "server is stopping");
        ensure!(
            self.live.borrow().permits_event_stream(self.client),
            "access denied"
        );
        ensure!(!self.sender.is_closed(), "client disconnected");
        ensure!(
            Instant::now() < self.deadline,
            "download exceeded event_stream.download_seconds"
        );
        Ok(())
    }

    fn flush(&mut self) -> Result<()> {
        self.check()?;
        if self.buffer.is_empty() {
            return Ok(());
        }
        let chunk = std::mem::replace(&mut self.buffer, Vec::with_capacity(CHUNK + CHUNK / 4));
        let (mut shutdown, mut live) = (self.shutdown.clone(), self.live.clone());
        let client = self.client;
        self.runtime.block_on(async {
            tokio::select! {
                biased;
                _ = shutdown.wait_for(|stop| *stop) => anyhow::bail!("server is stopping"),
                Ok(_) = live.wait_for(|live| !live.permits_event_stream(client)) => {
                    anyhow::bail!("access denied")
                }
                sent = timeout_at(self.deadline, self.sender.send(chunk.into())) => {
                    sent.context("download exceeded event_stream.download_seconds")?
                        .ok().context("client disconnected")
                }
            }
        })
    }

    fn line(&mut self, value: &Value) -> Result<()> {
        serde_json::to_writer(&mut self.buffer, value)?;
        self.buffer.push(b'\n');
        if self.buffer.len() >= CHUNK {
            self.flush()?;
        }
        Ok(())
    }
}

fn row(row: &Row<'_>) -> Result<Value> {
    // IRRd passes on PostgreSQL's text form, with a two-digit offset.
    let updated = row
        .updated
        .map(|at| utc_text(at).map(|text| text.trim_end_matches(":00").to_owned()))
        .transpose()?;
    Ok(json!({
        "pk": row.key,
        "object_class": row.class,
        "object_text": row.text,
        "source": row.source,
        "updated": updated,
        "parsed_data": parsed_data(row.class, &row.text),
    }))
}

fn download(hub: &Hub, selection: &Selection, output: &mut Output) -> Result<(u64, u64)> {
    let pin = hub.store.pin_events()?;
    output.line(&json!({
        "data_type": "irrd_event_stream_initial_download",
        "sources_filter": selection.sources,
        "object_classes_filter": selection.classes,
        "max_serial_global": pin.serial,
        "last_change_timestamp": pin.changed.map(iso).transpose()?,
        "generated_at": iso(now_micros()?)?.trim_end_matches("+00:00"),
        "generated_on": hub.settings.generated_on,
    }))?;
    output.flush()?;
    let sources: Vec<_> = selection
        .sources
        .iter()
        .map(|source| source.trim().to_uppercase())
        .collect();
    let mut objects = 0u64;
    let mut seen = 0u64;
    hub.store.visit_events_snapshot(
        &pin,
        (!sources.is_empty()).then_some(&sources[..]),
        (!selection.classes.is_empty()).then_some(&selection.classes[..]),
        &mut |object| {
            seen += 1;
            if seen.is_multiple_of(1024) {
                output.check()?;
            }
            if let Some(object) = object {
                objects += 1;
                output.line(&row(&object)?)?;
            }
            Ok(())
        },
    )?;
    let serial = pin.serial;
    drop(pin);
    output.flush()?;
    Ok((serial, objects))
}

// A full data queue must never keep the worker waiting to send an EOF marker.
// Only a successful worker result lets the HTTP response end normally.
async fn next_chunk(
    receiver: &mut mpsc::Receiver<Bytes>,
    job: &mut oneshot::Receiver<Result<()>>,
) -> io::Result<Option<Bytes>> {
    if let Some(data) = receiver.recv().await {
        return Ok(Some(data));
    }
    match job.await {
        Ok(Ok(())) => Ok(None),
        _ => Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "event stream download ended early",
        )),
    }
}

async fn initial(
    State(hub): State<Arc<Hub>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    version: Version,
    headers: HeaderMap,
    parameters: Result<Query<Vec<(String, String)>>, QueryRejection>,
) -> Response {
    let client = match hub.admit(peer, &headers) {
        Ok(client) => client,
        Err(refusal) => return *refusal,
    };
    if version < Version::HTTP_11 {
        // Without chunks an interrupted body looks complete.
        return text(
            StatusCode::HTTP_VERSION_NOT_SUPPORTED,
            "HTTP/1.1 is required",
        );
    }
    let selection = match parameters {
        Ok(Query(parameters)) => match Selection::new(parameters) {
            Ok(selection) => selection,
            Err(message) => return text(StatusCode::BAD_REQUEST, message),
        },
        Err(_) => return text(StatusCode::BAD_REQUEST, "Invalid GET parameters"),
    };
    let Ok(permit) = hub.downloads.clone().try_acquire_owned() else {
        return busy();
    };
    let Some(slot) = hub.slot(client).map(Arc::new) else {
        return busy();
    };
    if let Err(error) = hub.start().await {
        return unavailable(&error);
    }
    let (sender, mut receiver) = mpsc::channel(CHUNKS);
    let mut output = Output {
        _held: (permit, slot.clone()),
        sender,
        runtime: tokio::runtime::Handle::current(),
        shutdown: hub.settings.shutdown.clone(),
        live: hub.settings.live.clone(),
        client,
        deadline: Instant::now() + Duration::from_secs(hub.settings.config.download_seconds),
        buffer: Vec::with_capacity(CHUNK + CHUNK / 4),
    };
    let job_hub = hub.clone();
    let job = runtime::dedicated("rirrd-events", move || {
        let started = Instant::now();
        let outcome = download(&job_hub, &selection, &mut output);
        match &outcome {
            Ok((serial, objects)) => {
                tracing::info!(%client, serial, objects, elapsed_seconds = started.elapsed().as_secs_f64(), "event stream download completed")
            }
            Err(error) if !error.is::<NotReady>() => {
                tracing::warn!(%client, error = %format!("{error:#}"), "event stream download ended early")
            }
            Err(_) => {}
        }
        outcome.map(|_| ())
    });
    // The header line decides the status. The rest follows on the same body.
    let Some(first) = receiver.recv().await else {
        return match job.await {
            Ok(Err(error)) => unavailable(&error),
            _ => text(StatusCode::SERVICE_UNAVAILABLE, "Event stream unavailable"),
        };
    };
    let rest = futures::stream::try_unfold(
        (receiver, job, slot),
        |(mut receiver, mut job, slot)| async move {
            let data = next_chunk(&mut receiver, &mut job).await?;
            Ok::<_, io::Error>(data.map(|data| (data, (receiver, job, slot))))
        },
    );
    let first = futures::stream::iter([Ok(first)]);
    (
        [
            (header::CONTENT_TYPE, "application/jsonl+json"),
            (header::CACHE_CONTROL, "no-store"),
        ],
        Body::from_stream(futures::StreamExt::chain(first, rest)),
    )
        .into_response()
}

// WebSocket stream

fn message(event: Event) -> Result<String> {
    let notice = |serial: u64, at: u64, data: Value| json!({"message_type": "event", "event_id": format!("{}-{serial}", at / 1000), "event_data": data});
    Ok(match event {
        Event::Change {
            serial,
            journal_serial,
            add,
            origin,
            at,
            object,
        } => {
            let text = Some(object.text.as_str()).filter(|text| !text.is_empty());
            json!({
                "message_type": "rpsl_journal",
                "event_data": {
                    "pk": object.key,
                    "source": object.source,
                    "operation": if add { "add_or_update" } else { "delete" },
                    "object_class": object.class,
                    "serial_global": serial,
                    "serial_nrtm": journal_serial,
                    "origin": origin,
                    "timestamp": iso(at)?,
                    "parsed_data": text.map(|text| parsed_data(&object.class, text)),
                    "object_text": text,
                },
            })
        }
        Event::Extended { serial, at, source } => notice(
            serial,
            at,
            json!({"source": &*source, "operation": "journal_extended"}),
        ),
        Event::Reload { serial, at, source } => notice(
            serial,
            at,
            json!({
                "source": &*source,
                "operation": "full_reload",
                "serial_global": serial,
                "msg": format!("Delete all objects of {source} and reload them from {INITIAL_PATH}?sources={source}"),
            }),
        ),
    }
    .to_string())
}

fn invalid_request(text: &str) -> String {
    json!({"message_type": "invalid_request", "errors": [{"msg": text}]}).to_string()
}

#[derive(Deserialize)]
struct Subscription {
    message_type: String,
    after_global_serial: Option<u64>,
}

fn subscription(text: &str) -> Result<Option<u64>, String> {
    let request: Subscription = serde_json::from_str(text).map_err(|error| error.to_string())?;
    if request.message_type != "subscribe" {
        return Err("message_type must be subscribe".into());
    }
    Ok(request.after_global_serial)
}

/// Why the server ends a stream.
struct End(u16, &'static str);

/// `None`: the connection is already lost, or too slow to be told anything.
type Ending = Option<End>;

struct Session {
    hub: Arc<Hub>,
    socket: WebSocket,
    client: IpAddr,
    send_timeout: Duration,
    idle: Duration,
}

enum Incoming {
    Text(String),
    Alive,
}

fn incoming(received: Option<Result<Message, axum::Error>>) -> Result<Incoming, Ending> {
    match received {
        Some(Ok(Message::Text(text))) => Ok(Incoming::Text(text.as_str().to_owned())),
        Some(Ok(Message::Ping(_) | Message::Pong(_))) => Ok(Incoming::Alive),
        Some(Ok(Message::Binary(_))) => Err(Some(End(UNSUPPORTED_DATA, "text expected"))),
        Some(Ok(Message::Close(_)) | Err(_)) | None => Err(None),
    }
}

impl Session {
    /// One message in full, or the client is too slow.
    async fn send(&mut self, message: Message) -> Result<(), Ending> {
        match timeout(self.send_timeout, self.socket.send(message)).await {
            Ok(Ok(())) => Ok(()),
            Ok(Err(_)) => Err(None),
            Err(_) => {
                tracing::info!(client = %self.client, "event stream client too slow; disconnected");
                Err(None)
            }
        }
    }

    async fn refuse(&mut self, error: &str) -> Result<(), Ending> {
        self.send(Message::Text(invalid_request(error).into()))
            .await
    }

    async fn run(&mut self) -> Result<std::convert::Infallible, Ending> {
        let failed = |error: anyhow::Error| {
            tracing::warn!(error = %format!("{error:#}"), "event stream failed");
            Some(End(TRY_AGAIN, "event stream unavailable"))
        };
        let status = || -> Result<Value> {
            let sources = self.hub.store.streamed_sources()?;
            let mut times = serde_json::Map::new();
            for (source, at) in &sources {
                times.insert(source.clone(), iso(*at)?.into());
            }
            let names: Vec<_> = sources.into_iter().map(|(source, _)| source).collect();
            Ok(
                json!({"message_type": "stream_status", "streamed_sources": names,
                    "last_reload_times": times}),
            )
        };
        let status = status().map_err(failed)?;
        self.send(Message::Text(status.to_string().into())).await?;

        let deadline = Instant::now() + self.idle;
        let text = loop {
            match timeout_at(deadline, self.socket.recv()).await {
                Err(_) => return Err(Some(End(POLICY_VIOLATION, "no subscription"))),
                Ok(received) => {
                    if let Incoming::Text(text) = incoming(received)? {
                        break text;
                    }
                }
            }
        };
        let after = match subscription(&text) {
            Ok(after) => after,
            Err(error) => {
                self.refuse(&error).await?;
                return Err(Some(End(UNSUPPORTED_DATA, "invalid request")));
            }
        };
        let mut head = {
            let log = self.hub.store.events().ok_or(None)?;
            log.subscribe()
        };
        let live = *head.borrow();
        let mut position = after.unwrap_or(live);
        tracing::info!(client = %self.client, after = position, "event stream subscribed");
        // Check the serial at once, even when nothing follows it.
        let mut check = true;
        let mut not_before = Instant::now();
        // Only what the client sends shows that it is there: the system can
        // accept data for a client which is gone.
        let mut unanswered = None;
        let mut ping = Instant::now() + self.idle / 3;
        let mut extra = 0;
        loop {
            let ready = check || *head.borrow_and_update() > position;
            tokio::select! {
                biased;
                received = self.socket.recv() => {
                    unanswered = None;
                    if let Incoming::Text(text) = incoming(received)? {
                        if let Err(error) = subscription(&text) {
                            self.refuse(&error).await?;
                            return Err(Some(End(UNSUPPORTED_DATA, "invalid request")));
                        }
                        extra += 1;
                        if extra > MAX_EXTRA_MESSAGES {
                            return Err(Some(End(POLICY_VIOLATION, "too many messages")));
                        }
                        self.refuse("The stream is already running, request ignored.").await?;
                    }
                }
                _ = sleep_until(ping) => {
                    // Counted from the first ping, because none is sent while
                    // a batch goes out to a slow reader.
                    let since = *unanswered.get_or_insert_with(Instant::now);
                    if since.elapsed() >= self.idle * 2 / 3 {
                        return Err(Some(End(POLICY_VIOLATION, "ping timeout")));
                    }
                    self.send(Message::Ping(Bytes::new())).await?;
                    ping = Instant::now() + self.idle / 3;
                }
                _ = head.changed(), if !ready => {}
                _ = sleep_until(not_before), if ready => {
                    match Self::batch(self.hub.clone(), position, live).await.map_err(failed)? {
                        Batch::Waiting => not_before = Instant::now() + RPKI_POLL,
                        Batch::Lost { oldest, newest } => {
                            self.refuse(&format!(
                                "Changes after global serial {position} are not available, only those after {oldest} up to {newest}. \
                                 Delete all local data and reload it from {INITIAL_PATH}"
                            )).await?;
                            return Err(Some(End(RELOAD_REQUIRED, "reload required")));
                        }
                        Batch::Events { events, next } => {
                            check = false;
                            for text in events {
                                self.send(Message::Text(text.into())).await?;
                            }
                            position = next;
                        }
                    }
                }
            }
        }
    }

    // By value: a borrowed socket could not move between threads.
    async fn batch(hub: Arc<Hub>, after: u64, live: u64) -> Result<Batch<String>> {
        let permit = hub.readers.clone().acquire_owned().await?;
        let store = hub.store.clone();
        runtime::dedicated("rirrd-events", move || {
            let _permit = permit;
            Ok(match store.events_after(after, live)? {
                Batch::Events { events, next } => Batch::Events {
                    events: events.into_iter().map(message).collect::<Result<_>>()?,
                    next,
                },
                Batch::Waiting => Batch::Waiting,
                Batch::Lost { oldest, newest } => Batch::Lost { oldest, newest },
            })
        })
        .await
        .context("event stream reader stopped")?
    }
}

async fn follow(hub: Arc<Hub>, socket: WebSocket, client: IpAddr) {
    let config = hub.settings.config;
    let mut shutdown = hub.settings.shutdown.clone();
    let mut live = hub.settings.live.clone();
    let mut session = Session {
        hub,
        socket,
        client,
        send_timeout: Duration::from_secs(config.send_timeout_seconds),
        idle: Duration::from_secs(config.idle_timeout_seconds),
    };
    let ending = tokio::select! {
        biased;
        _ = shutdown.wait_for(|stop| *stop) => Some(End(GOING_AWAY, "server is stopping")),
        _ = live.wait_for(|live| !live.permits_event_stream(client)) => {
            Some(End(POLICY_VIOLATION, "access denied"))
        }
        Err(ending) = session.run() => ending,
    };
    if let Some(End(code, reason)) = ending {
        let close = Message::Close(Some(CloseFrame {
            code,
            reason: reason.into(),
        }));
        let _ = timeout(CLOSE_TIMEOUT, async {
            if session.socket.send(close).await.is_ok() {
                // Let the client answer, so that it reads the reason first.
                while let Some(Ok(_)) = session.socket.recv().await {}
            }
        })
        .await;
        tracing::info!(%client, code, reason, "event stream closed");
    }
}

async fn stream(
    State(hub): State<Arc<Hub>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    upgrade: Result<WebSocketUpgrade, WebSocketUpgradeRejection>,
) -> Response {
    let client = match hub.admit(peer, &headers) {
        Ok(client) => client,
        Err(refusal) => return *refusal,
    };
    let upgrade = match upgrade {
        Ok(upgrade) => upgrade,
        Err(rejection) => return rejection.into_response(),
    };
    let Ok(permit) = hub.streams.clone().try_acquire_owned() else {
        return busy();
    };
    let Some(slot) = hub.slot(client) else {
        return busy();
    };
    if let Err(error) = hub.start().await {
        return unavailable(&error);
    }
    let held: (OwnedSemaphorePermit, Slot) = (permit, slot);
    upgrade
        .max_message_size(MAX_CLIENT_MESSAGE)
        .max_frame_size(MAX_CLIENT_MESSAGE)
        .on_upgrade(move |socket| async move {
            let _held = held;
            let _untimed = runtime::Upgraded::new(peer);
            follow(hub, socket, client).await;
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{rpsl::Object, storage::events::tests::validator};

    #[tokio::test]
    async fn full_download_queue_needs_no_end_marker_and_detects_interruption() -> Result<()> {
        for outcome in [Some(Ok(())), Some(Err(anyhow::anyhow!("failed"))), None] {
            let success = matches!(outcome, Some(Ok(())));
            let (sender, mut receiver) = mpsc::channel(1);
            let (done, mut job) = oneshot::channel();
            let last = Bytes::from_static(b"last\n");
            sender.try_send(last.clone())?;
            drop(sender);
            if let Some(result) = outcome {
                done.send(result).unwrap();
            } else {
                drop(done);
            }
            assert_eq!(next_chunk(&mut receiver, &mut job).await?, Some(last));
            let end = next_chunk(&mut receiver, &mut job).await;
            if success {
                assert_eq!(end?, None);
            } else {
                assert_eq!(end.unwrap_err().kind(), io::ErrorKind::UnexpectedEof);
            }
        }
        Ok(())
    }

    #[test]
    fn a_change_without_text_has_only_its_identity() -> Result<()> {
        let change = |text: &str| -> Result<Value> {
            let object = Object {
                source: "TEST".into(),
                class: "route".into(),
                key: "192.0.2.0/24AS1".into(),
                text: text.into(),
            };
            let event = Event::Change {
                serial: 5,
                journal_serial: None,
                add: false,
                origin: "rpki_status",
                at: 0,
                object,
            };
            Ok(serde_json::from_str::<Value>(&message(event)?)?["event_data"].take())
        };
        let data = change("")?;
        assert_eq!(data["pk"], "192.0.2.0/24AS1");
        assert_eq!(data["object_class"], "route");
        let data = data.as_object().unwrap();
        assert!(data["object_text"].is_null() && data["parsed_data"].is_null());
        let data = change("route: 192.0.2.0/24\norigin: AS1\nsource: TEST\n")?;
        assert_eq!(data["parsed_data"]["origin"], "AS1");
        Ok(())
    }

    #[tokio::test]
    async fn validator_changes_are_followed_although_the_first_client_left() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let store = Store::open(&dir.path().join("follow.redb"))?
            .with_rpki(true)
            .with_rpki_filter(true);
        let store = Arc::new(store);
        let config = dir.path().join("irrd.toml");
        std::fs::write(
            &config,
            "database='x'\nsources=['TEST']\nlisten='127.0.0.1:0'\nmax_connections=4\nio_timeout_seconds=2\nmax_snapshot_bytes=4096\n",
        )?;
        let live = crate::config::Config::load(&config)?.reloadable();
        let (_live, live) = watch::channel(Arc::new(live));
        let (_shutdown, shutdown) = watch::channel(false);
        let settings = Settings {
            config: Config::default(),
            live,
            shutdown,
            authoritative: HashSet::new(),
            generated_on: String::new(),
        };
        let (_, hub) = router(store.clone(), settings, false);
        // The request is dropped while the order starts.
        let mut request = Box::pin(hub.start());
        let _ = futures::poll!(&mut request);
        drop(request);
        while store.events().is_none() {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
        store.publish_rpki(Some(validator(dir.path(), &[("192.0.2.0/24", 1)])?));
        assert!(store.events_rpki_pending());
        timeout(Duration::from_secs(60), async {
            while store.events_rpki_pending() {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .context("nobody follows the validator")
    }
}
