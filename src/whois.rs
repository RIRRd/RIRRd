use std::{
    borrow::Cow,
    collections::{HashMap, HashSet},
    fmt::Write as _,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::{
        Arc, Weak,
        atomic::{AtomicU64, AtomicUsize, Ordering},
    },
    time::Duration,
};

use anyhow::{Context, Result, ensure};
use axum::{
    Router,
    extract::{Query as HttpQuery, Request, State},
    http::StatusCode,
    response::{IntoResponse, Response},
    routing::get,
};
use serde::{Deserialize, Serialize};
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader},
    net::{TcpListener, TcpSocket, TcpStream},
    sync::{OwnedSemaphorePermit, Semaphore, watch},
    task::JoinSet,
    time::{Instant, sleep, timeout, timeout_at},
};

use crate::{
    config::{Compatibility, Config, WhoisConfig},
    graphql::QueryDefaults,
    query_sources::{self, SourceAliases},
    storage::{
        PrefixMatch, Store,
        graphql::{Filters, TextSearch},
    },
};

const MAX_QUERY_BYTES: u64 = 512;
const MAX_ENCODED_HTTP_QUERY_BYTES: usize = MAX_QUERY_BYTES as usize * 3 + 32;
const MAX_HTTP_LOOKUPS: usize = 8;
/// Let a worker that notices its own deadline answer before the waiter gives up.
const DEADLINE_GRACE: Duration = Duration::from_millis(250);
const WRITE_CHUNK_BYTES: usize = 64 * 1024;
pub(crate) const ACCEPT_BACKOFF: Duration = Duration::from_millis(250);
pub(crate) const ACCEPT_WARNING_INTERVAL: Duration = Duration::from_secs(30);
const INTERNAL_ERROR: &str = "An internal error occurred while processing this query.";
const QUERY_TIMED_OUT: &str = "Query timed out";
const CAPACITY_BUSY: &str = "Large query capacity busy; retry later";
/// A RIPE comment ahead of exact key results whose name search was refused.
const NAMES_OMITTED: &str =
    "%  Name search results are omitted: the search exceeds this server's limits.\n\n";
const NO_ENTRIES: &str = "%  No entries found for the selected source(s).\n\n\n";
const MAX_NRTM_OPERATIONS: usize = 1024;
const MAX_NRTM_TEXT_BYTES: usize = 4 * 1024 * 1024;
/// Characters of a client name (`!n`, `-V`) written to the debug log.
const MAX_LOGGED_AGENT: usize = 128;
/// A reply which grows past the first size moves to a buffer of at least the
/// second. The C library takes blocks above 32 MiB straight from the system and
/// returns them there at once, while it keeps smaller ones for later. Only the
/// pages in use count as memory.
const LARGE_REPLY_BYTES: usize = 1024 * 1024;
const LARGE_BUFFER_BYTES: usize = 33 * 1024 * 1024;
/// Longest pause of a client reading a reply once the session lifetime has passed.
const SESSION_WRITE_GRACE: Duration = Duration::from_secs(5);
/// Kernel send buffer of a session. A full buffer accepts more only after a
/// large part of it has drained, so an unbounded one, which grows to several
/// megabytes, makes a slow but steady reader look stalled for many seconds.
const SEND_BUFFER_BYTES: u32 = 256 * 1024;
const LISTEN_BACKLOG: u32 = 1024;

struct ConnectionPermit {
    _global: OwnedSemaphorePermit,
    _peer: Option<PeerSlot>,
}

/// One open session of a client. The count outlives a reload, so a changed
/// limit is compared with the sessions the client already holds.
struct PeerSlot(Arc<AtomicUsize>);

impl Drop for PeerSlot {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
    }
}

struct Access {
    sources: Arc<[String]>,
    aliases: SourceAliases,
    defaults: Arc<[String]>,
    nrtm3: HashMap<String, HashSet<crate::config::PeerNet>>,
    settings: Settings,
}

/// Configuration shared by the TCP and HTTP query paths.
#[derive(Clone, Default)]
pub struct Settings {
    limits: WhoisConfig,
    authoritative: Arc<HashSet<String>>,
    class_filters: Arc<HashMap<String, Vec<String>>>,
    compatibility: Compatibility,
    /// Name the missing serials to an NRTMv3 client which has to reload.
    nrtm_ranges: bool,
    sources_default: Arc<[String]>,
}

impl Settings {
    pub fn new(config: &Config) -> Self {
        let class_filters = config
            .nrtm3_sync
            .iter()
            // A gap-tolerant mirror without a filter of its own is recorded
            // with every class, which filters nothing and is not reported.
            .filter(|(_, mirror)| {
                !mirror.object_class_filter.is_empty()
                    && mirror.object_class_filter.len() < crate::rpsl::SUPPORTED_CLASSES.len()
            })
            .map(|(source, mirror)| {
                let mut classes: Vec<_> = mirror.object_class_filter.iter().cloned().collect();
                classes.sort_unstable();
                (source.clone(), classes)
            })
            .collect::<HashMap<_, _>>();
        Self {
            limits: config.whois,
            authoritative: Arc::new(config.authoritative_sources.clone()),
            class_filters: Arc::new(class_filters),
            compatibility: config.compatibility,
            nrtm_ranges: !config.imports.is_empty(),
            sources_default: config.sources_default.clone().into(),
        }
    }

    /// The selection of a client which has not used `!s` or `-s`. A listener
    /// limited to some sources keeps only the defaults it serves, and falls
    /// back to everything it serves when it serves none of them.
    fn default_selection(&self, sources: &[String], aliases: &SourceAliases) -> Arc<[String]> {
        let preferred: Vec<_> = self
            .sources_default
            .iter()
            .filter(|name| query_sources::known(name, sources, aliases))
            .cloned()
            .collect();
        if preferred.is_empty() {
            query_sources::available(sources, aliases).into()
        } else {
            preferred.into()
        }
    }

    /// What GraphQL shares with WHOIS. `aliases` are those `sources` can show.
    pub(crate) fn query_defaults(
        &self,
        sources: &[String],
        aliases: &SourceAliases,
    ) -> QueryDefaults {
        let selected = (!self.sources_default.is_empty())
            .then(|| self.default_selection(sources, aliases))
            .and_then(|names| query_sources::expand(&names, sources, aliases));
        QueryDefaults {
            sources: selected.map(Into::into),
            ipv4_only_route_set_members: self.compatibility.ipv4_only_route_set_members,
        }
    }
}

#[derive(Clone)]
struct Client {
    access: Arc<Access>,
    peer: IpAddr,
    include_invalid: bool,
    include_scope: bool,
    include_suppressed: bool,
}

impl Client {
    fn permits_nrtm3(&self, source: &str) -> bool {
        self.access
            .nrtm3
            .get(source)
            .is_some_and(|peers| peers.iter().any(|net| net.contains(self.peer)))
    }
}

/// Connections refused at accept, by reason; exported on `/metrics`.
pub(crate) static REJECTED_GLOBAL: AtomicU64 = AtomicU64::new(0);
pub(crate) static REJECTED_PER_IP: AtomicU64 = AtomicU64::new(0);
pub(crate) static REJECTED_ACCESS: AtomicU64 = AtomicU64::new(0);

// One IPv6 /64 is one client, as for the HTTP limiter. Only limits use
// this key; NRTMv3 access lists are matched against the peer's own address.
pub(crate) fn limit_key(ip: IpAddr) -> IpAddr {
    match ip.to_canonical() {
        IpAddr::V6(ip) => IpAddr::V6((u128::from(ip) & !u128::from(u64::MAX)).into()),
        ip => ip,
    }
}

fn admit(
    slots: &Arc<Semaphore>,
    peers: &mut HashMap<IpAddr, Weak<AtomicUsize>>,
    ip: IpAddr,
    per_ip: Option<usize>,
    capacity: usize,
) -> Option<ConnectionPermit> {
    let Ok(global) = slots.clone().try_acquire_owned() else {
        REJECTED_GLOBAL.fetch_add(1, Ordering::Relaxed);
        return None;
    };
    let mut peer = None;
    if let Some(limit) = per_ip {
        let ip = limit_key(ip);
        let open = peers.get(&ip).and_then(Weak::upgrade).unwrap_or_else(|| {
            if peers.len() >= capacity {
                peers.retain(|_, open| open.strong_count() > 0);
            }
            let open = Arc::new(AtomicUsize::new(0));
            peers.insert(ip, Arc::downgrade(&open));
            open
        });
        // Only the accept loop adds, so the check cannot race another admit.
        if open.load(Ordering::Relaxed) >= limit {
            REJECTED_PER_IP.fetch_add(1, Ordering::Relaxed);
            return None;
        }
        open.fetch_add(1, Ordering::Relaxed);
        peer = Some(PeerSlot(open));
    }
    Some(ConnectionPermit {
        _global: global,
        _peer: peer,
    })
}

/// RIPE flags that shape one reply. A new line starts without any.
#[derive(Debug, Default, PartialEq, Eq)]
struct LineFlags {
    classes: Vec<String>,
    key_fields: bool,
}

#[derive(Debug, PartialEq, Eq)]
enum Query {
    Text {
        value: String,
        flags: LineFlags,
    },
    Object {
        class: String,
        key: String,
    },
    Origin {
        class: &'static str,
        origin: String,
    },
    Route {
        class: &'static str,
        prefix: String,
        origins_only: bool,
        mode: PrefixMatch,
        flags: LineFlags,
        irrd: bool,
    },
    Inverse {
        field: &'static str,
        value: String,
        flags: LineFlags,
        irrd: bool,
    },
    Set {
        name: String,
        recursive: bool,
    },
    SetRoutes {
        name: String,
        family: Option<bool>,
    },
    Nrtm3 {
        source: String,
        version: u32,
        start: u64,
        end: Option<u64>,
    },
    Nrtm3Sources,
    SerialRange(Option<Vec<String>>),
    Status(Option<Vec<String>>),
    Template(String),
    Version,
}

impl Query {
    fn uses_irrd_framing(&self) -> bool {
        match self {
            Self::Text { .. } | Self::Nrtm3 { .. } | Self::Nrtm3Sources | Self::Template(_) => {
                false
            }
            Self::Route { irrd, .. } | Self::Inverse { irrd, .. } => *irrd,
            _ => true,
        }
    }

    /// Replies with whole objects, or their key fields.
    fn returns_objects(&self) -> bool {
        match self {
            Self::Route { origins_only, .. } => !origins_only,
            Self::Text { .. } | Self::Object { .. } | Self::Inverse { .. } => true,
            _ => false,
        }
    }
}

#[derive(Clone)]
struct HttpWhois {
    client: Client,
    store: Arc<Store>,
    slots: Arc<Semaphore>,
    deadline: Duration,
}

#[derive(Deserialize)]
struct HttpParameters {
    q: Option<String>,
    sources: Option<String>,
}

/// Serve unframed WHOIS results on the optional HTTP listener. NRTM transfer
/// privileges belong only to the separate TCP listener and its peer ACL.
#[cfg(test)]
pub fn http_router(store: Arc<Store>, sources: Vec<String>, deadline: Duration) -> Router {
    http_router_with_aliases(
        store,
        sources,
        SourceAliases::new(),
        Default::default(),
        deadline,
        http_slots(),
    )
}

pub(crate) fn http_slots() -> Arc<Semaphore> {
    Arc::new(Semaphore::new(MAX_HTTP_LOOKUPS))
}

pub fn http_router_with_aliases(
    store: Arc<Store>,
    sources: Vec<String>,
    aliases: SourceAliases,
    settings: Settings,
    deadline: Duration,
    slots: Arc<Semaphore>,
) -> Router {
    let aliases = query_sources::visible(&sources, &aliases);
    let defaults = settings.default_selection(&sources, &aliases);
    let state = HttpWhois {
        client: Client {
            access: Arc::new(Access {
                sources: sources.into(),
                aliases,
                defaults,
                nrtm3: HashMap::new(),
                settings,
            }),
            include_invalid: false,
            include_scope: false,
            include_suppressed: false,
            peer: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
        },
        store,
        slots,
        deadline,
    };
    Router::new()
        .route("/v1/whois/", get(http_query))
        .with_state(state)
}

async fn http_query(State(state): State<HttpWhois>, request: Request) -> Response {
    let invalid_query = (StatusCode::BAD_REQUEST, "Invalid or unsupported query");
    if request
        .uri()
        .query()
        .is_some_and(|query| query.len() > MAX_ENCODED_HTTP_QUERY_BYTES)
    {
        return invalid_query.into_response();
    }
    let Ok(HttpQuery(params)) = HttpQuery::<HttpParameters>::try_from_uri(request.uri()) else {
        return invalid_query.into_response();
    };
    let Some(query) = params.q else {
        return (
            StatusCode::BAD_REQUEST,
            "Missing required query parameter \"q\"",
        )
            .into_response();
    };
    if query.contains('\0') {
        return (
            StatusCode::BAD_REQUEST,
            "Queries may not contain null bytes",
        )
            .into_response();
    }
    if query.len() > MAX_QUERY_BYTES as usize || query.chars().any(char::is_control) {
        return invalid_query.into_response();
    }
    // Stateless HTTP source selection also works with ! commands. TCP uses
    // !s in a persistent session; mixing RIPE flags with ! commands is invalid.
    let client = if let Some(names) = params.sources {
        if names.len() > 1024 || names.chars().any(char::is_control) {
            return invalid_query.into_response();
        }
        let Some(selected) = select_sources(
            &names,
            &state.client.access.sources,
            &state.client.access.aliases,
        ) else {
            return invalid_query.into_response();
        };
        let sources = query_sources::expand(
            &selected,
            &state.client.access.sources,
            &state.client.access.aliases,
        )
        .expect("validated source selection");
        let aliases = query_sources::visible(&sources, &state.client.access.aliases);
        Client {
            access: Arc::new(Access {
                sources: sources.into(),
                aliases,
                defaults: selected.into(),
                nrtm3: HashMap::new(),
                settings: state.client.access.settings.clone(),
            }),
            include_invalid: false,
            include_scope: false,
            include_suppressed: false,
            peer: state.client.peer,
        }
    } else {
        state.client.clone()
    };
    let Some(permit) = crate::runtime::slot(&state.slots).await else {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    };
    let control = crate::storage::QueryControl::with_objects(
        state.deadline,
        client.access.settings.limits.max_object_bytes,
        &state.store.replies,
        client.peer,
    );
    let _cancel = control.cancel_on_drop();
    let response_control = control.clone();
    let worker = with_query_view(state.store, false, move |store| {
        let _permit = permit;
        control.run(|| execute_http(query.trim(), store, &client))
    });
    match timeout(state.deadline, worker).await {
        Ok(Ok(Ok((StatusCode::NO_CONTENT, _)))) => StatusCode::NO_CONTENT.into_response(),
        Ok(Ok(Ok((status, body)))) => {
            let mut response = (status, body).into_response();
            response.extensions_mut().insert(response_control);
            crate::public_http::retain_query_control(response)
        }
        Ok(Ok(Err(error))) if error.is::<crate::storage::QueryDeadlineExceeded>() => {
            StatusCode::GATEWAY_TIMEOUT.into_response()
        }
        Ok(Ok(Err(error))) => {
            tracing::error!(%error, "HTTP WHOIS lookup failed");
            (StatusCode::INTERNAL_SERVER_ERROR, INTERNAL_ERROR).into_response()
        }
        Ok(Err(_)) => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
        Err(_) => StatusCode::GATEWAY_TIMEOUT.into_response(),
    }
}

fn execute_http(query: &str, store: &Store, client: &Client) -> Result<(StatusCode, String)> {
    let configured = &client.access.sources;
    let asdot = client.access.settings.compatibility.asdot_queries;
    let mut sources = client.access.defaults.clone();
    let mut persistent = false;
    let mut flags = LineFlags::default();
    let invalid = || {
        (
            StatusCode::BAD_REQUEST,
            "Invalid or unsupported query".into(),
        )
    };
    let no_content = || (StatusCode::NO_CONTENT, String::new());
    let Some(prepared) = ripe_modifiers(query, client, &mut sources, &mut persistent, &mut flags)
    else {
        return Ok(invalid());
    };
    if let Some(command) = session_command(prepared) {
        if let SessionCommand::Identify(agent) = command {
            log_agent(client.peer, agent);
        }
        return Ok(match command {
            SessionCommand::MissingParameter(message) => (StatusCode::BAD_REQUEST, message),
            SessionCommand::ListSources => (StatusCode::OK, sources.join(",")),
            SessionCommand::Persistent
            | SessionCommand::ListExclusions
            | SessionCommand::Identify(_)
            | SessionCommand::Noop => no_content(),
            SessionCommand::SelectSources(names)
                if select_sources(names, configured, &client.access.aliases).is_some() =>
            {
                no_content()
            }
            SessionCommand::Exclude(names) if parse_exclusions(names).is_some() => no_content(),
            SessionCommand::Timeout(value) if parse_timeout(value).is_some() => no_content(),
            _ => invalid(),
        });
    }
    if prepared.is_empty() && query.starts_with('-') {
        return Ok(no_content());
    }
    let Some(query) = parse_query_text(prepared, flags, asdot) else {
        return Ok(invalid());
    };
    if matches!(&query, Query::Nrtm3 { .. }) {
        return Ok((StatusCode::BAD_REQUEST, "Access denied".into()));
    }
    let irrd = query.uses_irrd_framing();
    let response = execute(query, store, &sources, &[], client)?;
    unframe_http(response, irrd)
}

fn unframe_http(mut response: String, irrd: bool) -> Result<(StatusCode, String)> {
    // The shared resolver generates these exact transport envelopes. Retain
    // its payload while applying the HTTP endpoint's status and body rules.
    if irrd {
        if let Some(error) = response.strip_prefix("F ") {
            return Ok((
                if matches!(
                    error,
                    "Large query capacity busy; retry later\n" | "RPKI validation unavailable\n"
                ) {
                    StatusCode::SERVICE_UNAVAILABLE
                } else if error == "Query timed out\n" {
                    StatusCode::GATEWAY_TIMEOUT
                } else {
                    StatusCode::BAD_REQUEST
                },
                error.trim_end_matches('\n').to_owned(),
            ));
        }
        return match response.as_str() {
            "C\n" | "D\n" => Ok((StatusCode::NO_CONTENT, String::new())),
            _ => {
                let (length, framed_body) = response
                    .strip_prefix('A')
                    .and_then(|response| response.split_once('\n'))
                    .context("invalid internal WHOIS success header")?;
                let body = framed_body
                    .strip_suffix("\nC\n")
                    .context("invalid internal WHOIS success trailer")?;
                ensure!(
                    length.parse::<usize>()? == body.len() + 1,
                    "invalid internal WHOIS byte count"
                );
                let start = response.len() - framed_body.len();
                let end = start + body.len();
                response.truncate(end);
                response.drain(..start);
                Ok((StatusCode::OK, response))
            }
        };
    }
    if let Some(error) = response.strip_prefix("%% ERROR: ") {
        return Ok((
            if matches!(
                error.trim(),
                "Large query capacity busy; retry later" | "RPKI validation unavailable"
            ) {
                StatusCode::SERVICE_UNAVAILABLE
            } else if error.trim() == "Query timed out" {
                StatusCode::GATEWAY_TIMEOUT
            } else {
                StatusCode::BAD_REQUEST
            },
            error.trim_end_matches('\n').to_owned(),
        ));
    }
    if response == NO_ENTRIES {
        return Ok((StatusCode::NO_CONTENT, String::new()));
    }
    ensure!(
        response.ends_with("\n\n\n"),
        "invalid internal WHOIS response terminator"
    );
    response.truncate(response.len() - 3);
    Ok((StatusCode::OK, response))
}

/// These errors end one incoming connection and leave the listener healthy.
pub(crate) fn lost_connection(error: &std::io::Error) -> bool {
    use std::io::ErrorKind::{ConnectionAborted, ConnectionReset, Interrupted};
    matches!(
        error.kind(),
        ConnectionAborted | ConnectionReset | Interrupted
    )
}

/// Bind the WHOIS listener. Accepted sessions inherit its bounded send
/// buffer, which `write_response` relies on to tell a slow reader from a
/// stopped one.
pub fn listen(address: SocketAddr) -> std::io::Result<TcpListener> {
    let socket = if address.is_ipv4() {
        TcpSocket::new_v4()?
    } else {
        TcpSocket::new_v6()?
    };
    #[cfg(unix)]
    socket.set_reuseaddr(true)?;
    socket.set_send_buffer_size(SEND_BUFFER_BYTES)?;
    socket.bind(address)?;
    socket.listen(LISTEN_BACKLOG)
}

#[cfg(test)]
pub async fn serve(
    listener: TcpListener,
    config: &Config,
    store: Arc<Store>,
    stopped: watch::Receiver<bool>,
) -> Result<()> {
    // No reload source: the limits of `config` hold for the listener's life.
    let (_fixed, live) = watch::channel(Arc::new(config.reloadable()));
    serve_reloadable(listener, config, store, stopped, live).await
}

/// As `serve`, following the limits, access lists and sources published by a
/// configuration reload. Open sessions keep the settings they started with.
pub async fn serve_reloadable(
    listener: TcpListener,
    config: &Config,
    store: Arc<Store>,
    mut stopped: watch::Receiver<bool>,
    mut live: watch::Receiver<Arc<crate::config::Reloadable>>,
) -> Result<()> {
    let slots = Arc::new(Semaphore::new(config.max_connections));
    let mut peers = HashMap::new();
    let deadline = Duration::from_secs(config.io_timeout_seconds);
    let session = Duration::from_secs(config.whois.session_seconds);
    let mut clients = JoinSet::new();
    let mut limits = live.borrow_and_update().clone();
    let access = |live: &crate::config::Reloadable| {
        Arc::new(Access {
            sources: live.sources.clone().into(),
            aliases: live.source_aliases.clone(),
            defaults: live
                .whois
                .default_selection(&live.sources, &live.source_aliases),
            nrtm3: live.nrtm3_serve.clone(),
            settings: live.whois.clone(),
        })
    };
    let mut current = access(&limits);
    let mut reported = None::<Instant>;
    let mut warned: Option<Instant> = None;

    loop {
        tokio::select! {
            biased;
            _ = stopped.changed() => break,
            Some(result) = clients.join_next(), if !clients.is_empty() => {
                if let Err(error) = result {
                    tracing::error!(%error, "WHOIS connection task failed");
                }
            }
            accepted = listener.accept() => {
                let (socket, address) = match accepted {
                    Ok(accepted) => accepted,
                    Err(error) if lost_connection(&error) => continue,
                    // Descriptor or memory shortages pass once clients leave.
                    // Returning here would stop every service in the daemon.
                    Err(error) => {
                        if warned.is_none_or(|last| last.elapsed() >= ACCEPT_WARNING_INTERVAL) {
                            tracing::warn!(%error, "WHOIS accept failed; retrying");
                            warned = Some(Instant::now());
                        }
                        tokio::select! {
                            _ = stopped.changed() => break,
                            _ = sleep(ACCEPT_BACKOFF) => continue,
                        }
                    }
                };
                if live.has_changed().unwrap_or(false) {
                    limits = live.borrow_and_update().clone();
                    current = access(&limits);
                }
                let ip = address.ip().to_canonical();
                // Before the connection limits, so a refused client holds no slot.
                if !limits.permits_whois(ip) {
                    REJECTED_ACCESS.fetch_add(1, Ordering::Relaxed);
                    // IRRd's reply, sent before any query is read.
                    let _ = socket.try_write(b"%% Access denied");
                    tracing::debug!("WHOIS client refused by whois_access_list");
                    continue;
                }
                // The derived default must not throttle a local proxy or monitor.
                let peer_limit = (!limits.connection_limit_exempt_ips.contains(&ip)
                    && (limits.per_ip_explicit || !ip.is_loopback()))
                    .then_some(limits.connections_per_ip);
                if let Some(permit) = admit(
                    &slots, &mut peers, ip, peer_limit, config.max_connections,
                ) {
                    let client = Client { access: current.clone(), peer: ip, include_invalid:false,include_scope:false,include_suppressed:false };
                    clients.spawn(handle(socket, store.clone(), client, deadline, session, permit, stopped.clone()));
                } else {
                    // Tell the client why, without waiting on it or a task.
                    let _ = socket.try_write(b"%% ERROR: Too many connections\n\n\n");
                    if reported.is_none_or(|at| at.elapsed() >= Duration::from_secs(10)) {
                        reported = Some(Instant::now());
                        tracing::warn!(
                            global = REJECTED_GLOBAL.load(Ordering::Relaxed),
                            per_ip = REJECTED_PER_IP.load(Ordering::Relaxed),
                            "WHOIS connection limit reached; rejecting connections"
                        );
                    }
                }
            }
        }
    }
    drop(listener);
    while clients.join_next().await.is_some() {}
    Ok(())
}

async fn handle(
    socket: TcpStream,
    store: Arc<Store>,
    mut client: Client,
    deadline: Duration,
    session: Duration,
    mut permit: ConnectionPermit,
    mut stopped: watch::Receiver<bool>,
) {
    // Persistent sessions exchange small command/reply frames. Do not hold a
    // complete reply waiting for a preceding segment's acknowledgement.
    if socket.set_nodelay(true).is_err() {
        return;
    }
    let access = &client.access;
    let limits = access.settings.limits;
    let asdot = access.settings.compatibility.asdot_queries;
    let (read, mut write) = socket.into_split();
    let mut input = BufReader::new(read);
    let mut selected = access.defaults.clone();
    let mut expanded_selection = selected.clone();
    let mut physical_sources = if access.settings.sources_default.is_empty() {
        access.sources.clone()
    } else {
        match query_sources::expand(&selected, &access.sources, &access.aliases) {
            Some(sources) => sources.into(),
            None => return,
        }
    };
    let mut excluded: Arc<[String]> = Arc::new([]);
    let mut persistent = false;
    let mut idle = Duration::from_secs(limits.idle_timeout_seconds);
    let max_idle = Duration::from_secs(limits.max_idle_timeout_seconds);
    let min_rate = limits.min_write_bytes_per_second;
    let mut remaining = limits.max_session_queries;
    let mut line = Vec::new();
    // Absolute: no query is read after it. A reply already under way may
    // finish while the client keeps reading; see `write_response`.
    let session_end = Instant::now() + session;
    // Restarted by a written reply. Reply-less commands such as `!!` cannot
    // hold the slot by resetting the idle clock.
    let mut read_by = Instant::now() + idle;
    loop {
        // The timeout below polls the read first, so a pipelined line which
        // is already buffered would otherwise be served after the lifetime.
        if Instant::now() >= session_end {
            return;
        }
        line.clear();
        let mut flags = LineFlags::default();
        let mut bounded = (&mut input).take(MAX_QUERY_BYTES + 1);
        let read = tokio::select! {
            biased;
            _ = stopped.changed() => return,
            read = timeout_at(read_by.min(session_end), bounded.read_until(b'\n', &mut line)) => read,
        };
        if !matches!(read, Ok(Ok(n)) if n > 0) {
            return;
        }
        if remaining == 0 {
            let error = error_frame(
                line.trim_ascii_start().starts_with(b"!"),
                "Session query limit reached; reconnect to continue",
            );
            write_response(
                &mut write,
                error.as_bytes(),
                deadline,
                min_rate,
                session_end,
                &mut stopped,
            )
            .await;
            return;
        }
        remaining -= 1;
        let text = query_line(&line);
        let prepared = text.and_then(|query| {
            ripe_modifiers(query, &client, &mut selected, &mut persistent, &mut flags)
        });
        let mut response_control = None;
        let response = match prepared.and_then(session_command) {
            Some(SessionCommand::Quit) => return,
            Some(SessionCommand::MissingParameter(message)) => error_frame(true, &message),
            Some(SessionCommand::IncludeScope) => {
                client.include_scope = true;
                frame_irrd(
                    "Filtering out out-of-scope objects is disabled for !r and \
                     RIPE style queries for the rest of this connection.",
                )
            }
            Some(SessionCommand::IncludeSuppressed) => {
                client.include_suppressed = true;
                frame_irrd(
                    "Filtering out objects suppressed due to route preference is \
                     disabled for !r and RIPE style queries for the rest of this \
                     connection.",
                )
            }
            Some(SessionCommand::IncludeInvalid) => {
                client.include_invalid = true;
                frame_irrd(
                    "Filtering out RPKI invalids is disabled for !r and RIPE \
                     style queries for the rest of this connection.",
                )
            }
            Some(SessionCommand::Persistent) => {
                persistent = true;
                continue;
            }
            Some(SessionCommand::ListSources) => frame_irrd(&selected.join(",")),
            Some(SessionCommand::ListExclusions) => frame_irrd(&excluded.join(",")),
            Some(SessionCommand::Exclude(requested)) => match parse_exclusions(requested) {
                Some(names) => {
                    excluded = names.into();
                    "C\n".to_owned()
                }
                None => "F Invalid set exclusion\n".to_owned(),
            },
            Some(SessionCommand::Identify(agent)) => {
                log_agent(client.peer, agent);
                "C\n".to_owned()
            }
            Some(SessionCommand::Noop) => "C\n".to_owned(),
            Some(SessionCommand::Timeout(value)) => match parse_timeout(value) {
                Some(requested) => {
                    idle = requested.min(max_idle);
                    "C\n".to_owned()
                }
                None => format!("F Invalid value for timeout: {value}\n"),
            },
            Some(SessionCommand::SelectSources(requested)) => {
                match select_sources(requested, &access.sources, &access.aliases) {
                    Some(requested) => {
                        selected = requested.into();
                        "C\n".to_owned()
                    }
                    None => error_frame(true, "One or more selected sources are unavailable."),
                }
            }
            None => {
                if prepared == Some("") && text.is_some_and(|query| query.starts_with('-')) {
                    NO_ENTRIES.to_owned()
                } else if let Some(query) =
                    prepared.and_then(|line| parse_query_text(line, flags, asdot))
                {
                    if matches!(&query, Query::Nrtm3 { source, .. }
                        if !client.permits_nrtm3(source))
                    {
                        "%% ERROR: Access denied\n\n\n".to_owned()
                    } else {
                        if !Arc::ptr_eq(&selected, &expanded_selection) {
                            let Some(sources) =
                                query_sources::expand(&selected, &access.sources, &access.aliases)
                            else {
                                return;
                            };
                            physical_sources = sources.into();
                            expanded_selection = selected.clone();
                        }
                        match lookup(
                            query,
                            store.clone(),
                            physical_sources.clone(),
                            excluded.clone(),
                            client.clone(),
                            deadline,
                            permit,
                        )
                        .await
                        {
                            Ok((response, returned_permit, control)) => {
                                permit = returned_permit;
                                response_control = Some(control);
                                response
                            }
                            // The worker kept the permit, so the session ends.
                            Err(error) => {
                                write_response(
                                    &mut write,
                                    error.as_bytes(),
                                    deadline,
                                    min_rate,
                                    session_end,
                                    &mut stopped,
                                )
                                .await;
                                return;
                            }
                        }
                    }
                } else {
                    let irrd = prepared.is_some_and(|query| query.starts_with('!'))
                        || line.trim_ascii_start().starts_with(b"!");
                    error_frame(irrd, "Invalid or unsupported query")
                }
            }
        };
        let mut rate = min_rate;
        let mut delivery = None;
        if let Some(control) = &response_control
            && control.holds_capacity()
        {
            rate = rate.max(crate::runtime::scarce_reply_rate(response.len()));
            delivery = Some(control.delivery(Instant::now().into(), response.len(), rate));
        }
        let missed = async {
            match &delivery {
                Some(delivery) => delivery.missed(deadline).await,
                None => std::future::pending().await,
            }
        };
        let complete = tokio::select! {
            biased;
            complete = write_response(
                &mut write,
                response.as_bytes(),
                deadline,
                rate,
                session_end,
                &mut stopped,
            ) => complete,
            () = missed => false,
        };
        if !complete || !persistent || line.len() as u64 > MAX_QUERY_BYTES {
            return;
        }
        drop(response_control);
        read_by = Instant::now() + idle;
    }
}

/// Bound each pause by the stall timeout and the whole reply by a minimum rate.
/// The rate matters because a slow reply can hold shared reply memory; such a
/// reply comes with the higher of the configured and the scarce rate.
/// A pause is the time in which the socket accepts nothing. The kernel takes
/// more only once part of its send buffer has drained, so the allowance adds
/// the time a reader at the minimum rate needs to drain that buffer; without
/// it a steady reader would be taken for a stopped one.
/// Once the session lifetime has passed, the short grace replaces the stall
/// timeout: a client that stopped reading gives up its slot, while a reply
/// that is still being read completes.
/// Returns false when the session must end.
async fn write_response(
    output: &mut (impl AsyncWrite + Unpin),
    response: &[u8],
    stall: Duration,
    min_rate: u32,
    session_end: Instant,
    stopped: &mut watch::Receiver<bool>,
) -> bool {
    let drain = Duration::from_secs_f64(f64::from(SEND_BUFFER_BYTES) / f64::from(min_rate));
    let write = async {
        let mut rest = response;
        while !rest.is_empty() {
            // Restarted by every byte accepted, not by a completed chunk.
            let now = Instant::now();
            let by = (now + stall).min(session_end.max(now) + SESSION_WRITE_GRACE) + drain;
            let chunk = &rest[..rest.len().min(WRITE_CHUNK_BYTES)];
            match timeout_at(by, output.write(chunk)).await {
                Ok(Ok(sent)) if sent > 0 => rest = &rest[sent..],
                _ => return false,
            }
        }
        true
    };
    let ceiling = stall + Duration::from_secs_f64(response.len() as f64 / f64::from(min_rate));
    tokio::pin!(write);
    tokio::select! {
        biased;
        complete = &mut write => complete,
        _ = sleep(ceiling) => false,
        _ = stopped.changed() => {
            // Shutdown waits one stall interval, not for the whole ceiling.
            let _ = timeout(stall, write).await;
            false
        }
    }
}

enum SessionCommand<'a> {
    Quit,
    IncludeInvalid,
    IncludeScope,
    IncludeSuppressed,
    Persistent,
    ListSources,
    SelectSources(&'a str),
    ListExclusions,
    Exclude(&'a str),
    Timeout(&'a str),
    Identify(&'a str),
    Noop,
    MissingParameter(String),
}

fn session_command(command: &str) -> Option<SessionCommand<'_>> {
    // bgpq4 compares the bare !a reply with this exact text to decide whether
    // the server can expand sets. IRRd words the other commands differently.
    let missing = match command.as_bytes() {
        b"!a" | b"!a4" | b"!a6" => Some("Missing required set name for A query".to_owned()),
        [b'!', name] if b"tg6ijmnors".contains(name) => {
            Some(format!("Missing parameter for {} query", char::from(*name)))
        }
        _ => None,
    };
    if let Some(message) = missing {
        return Some(SessionCommand::MissingParameter(message));
    }
    match command {
        "!!" => Some(SessionCommand::Persistent),
        "!fno-rpki-filter" | "!fno-rpki-mode-filter" => Some(SessionCommand::IncludeInvalid),
        "!fno-scope-filter" => Some(SessionCommand::IncludeScope),
        "!fno-route-preference-filter" => Some(SessionCommand::IncludeSuppressed),
        "!q" | "!Q" => Some(SessionCommand::Quit),
        "!s-lc" => Some(SessionCommand::ListSources),
        // IRRd accepts this for old IRRToolSet clients and keeps the selection.
        "!s-*" => Some(SessionCommand::Noop),
        "!e-lc" => Some(SessionCommand::ListExclusions),
        _ if command.starts_with("!e") => command.strip_prefix("!e").map(SessionCommand::Exclude),
        _ if command.starts_with("!t") => command.strip_prefix("!t").map(SessionCommand::Timeout),
        _ if command.starts_with("!n") && command.len() > 2 => {
            command.strip_prefix("!n").map(SessionCommand::Identify)
        }
        _ => command
            .strip_prefix("!s")
            .map(SessionCommand::SelectSources),
    }
}

/// A client name is untrusted text: bound it and escape anything which could
/// forge or restyle a log line.
fn logged_agent(agent: &str) -> String {
    agent
        .chars()
        .take(MAX_LOGGED_AGENT)
        .flat_map(char::escape_default)
        .collect()
}

fn log_agent(peer: IpAddr, agent: &str) {
    tracing::debug!(%peer, agent = %logged_agent(agent), "WHOIS client name");
}

fn parse_timeout(value: &str) -> Option<Duration> {
    let seconds = value.trim().parse::<u64>().ok()?;
    (1..=1000)
        .contains(&seconds)
        .then(|| Duration::from_secs(seconds))
}

fn ripe_modifiers<'a>(
    mut query: &'a str,
    client: &Client,
    selected: &mut Arc<[String]>,
    persistent: &mut bool,
    flags: &mut LineFlags,
) -> Option<&'a str> {
    if !query.starts_with('-') {
        return Some(query);
    }
    let Access {
        sources: allowed,
        aliases,
        defaults,
        ..
    } = client.access.as_ref();
    let mut next_sources = None;
    let mut keep_alive = false;
    let mut ripe_only = false;
    loop {
        let (flag, argument) = word(query);
        match flag {
            "-s" => {
                let (names, rest) = word(argument);
                next_sources = Some(select_sources(names, allowed, aliases)?.into());
                query = rest;
            }
            "-T" => {
                let (names, rest) = word(argument);
                let mut filter = Vec::new();
                for name in names.split(',') {
                    if !name.as_bytes().first()?.is_ascii_alphabetic()
                        || !name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
                    {
                        return None;
                    }
                    let name = name.to_ascii_lowercase();
                    if !filter.contains(&name) {
                        filter.push(name);
                    }
                }
                flags.classes = filter;
                query = rest;
            }
            "-a" => {
                next_sources = Some(defaults.clone());
                query = argument;
            }
            "-k" => {
                keep_alive = true;
                query = argument;
            }
            "-K" => {
                flags.key_fields = true;
                query = argument;
            }
            "-F" | "-r" => query = argument,
            "-V" => {
                let (agent, rest) = word(argument);
                if agent.is_empty() {
                    return None;
                }
                log_agent(client.peer, agent);
                query = rest;
                continue;
            }
            _ => break,
        }
        ripe_only = true;
    }
    if ripe_only && query.starts_with('!') {
        return None;
    }
    if let Some(next_sources) = next_sources {
        *selected = next_sources;
    }
    *persistent |= keep_alive;
    Some(query)
}

fn word(line: &str) -> (&str, &str) {
    line.split_once(' ')
        .map_or((line, ""), |(head, rest)| (head, rest.trim_start()))
}

fn select_sources(
    requested: &str,
    allowed: &[String],
    aliases: &SourceAliases,
) -> Option<Vec<String>> {
    // !s-lc reports selected logical names, including repetitions; resolution
    // separately removes duplicate physical sources like the pinned upstream.
    requested
        .split(',')
        .map(|source| {
            let name = source.to_ascii_uppercase();
            query_sources::known(&name, allowed, aliases).then_some(name)
        })
        .collect()
}

fn parse_exclusions(value: &str) -> Option<Vec<String>> {
    if value.is_empty() {
        return Some(Vec::new());
    }
    value.split(',').map(parse_set_name).collect()
}

fn parse_set_name(value: &str) -> Option<String> {
    (!value.is_empty()
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"-_:".contains(&byte)))
    .then(|| value.to_ascii_uppercase())
}

/// Pin one committed database snapshot for the complete synchronous lookup.
/// Mirroring may commit while this worker reads, without mixing generations or
/// occupying the service writer gate. An abandoned async waiter does not release
/// the worker's snapshot early; it is dropped before response delivery begins.
async fn with_query_view<T: Send + 'static>(
    store: Arc<Store>,
    include_invalid: bool,
    work: impl FnOnce(&Store) -> T + Send + 'static,
) -> Result<T> {
    with_selected_view(store, (include_invalid, false, false), work).await
}

async fn with_selected_view<T: Send + 'static>(
    store: Arc<Store>,
    flags: (bool, bool, bool),
    work: impl FnOnce(&Store) -> T + Send + 'static,
) -> Result<T> {
    tokio::task::spawn_blocking(move || {
        let view = store.selected_query_view(flags.0, flags.1, flags.2)?;
        Ok(view.run(|| work(&store)))
    })
    .await?
}

/// An error carries the final reply for a session whose worker still owns the
/// connection permit; the caller closes the connection after sending it.
async fn lookup(
    query: Query,
    store: Arc<Store>,
    sources: Arc<[String]>,
    excluded: Arc<[String]>,
    client: Client,
    deadline: Duration,
    permit: ConnectionPermit,
) -> Result<(String, ConnectionPermit, crate::storage::QueryControl), String> {
    let nrtm = matches!(&query, Query::Nrtm3 { .. });
    let nrtm_ranges = client.access.settings.nrtm_ranges;
    let irrd = query.uses_irrd_framing();
    let control = crate::storage::QueryControl::with_objects(
        deadline,
        client.access.settings.limits.max_object_bytes,
        &store.replies,
        client.peer,
    );
    let _cancel = control.cancel_on_drop();
    let in_time = |response: String| {
        let kept = control.run(|| crate::storage::settle_reply(response.len()));
        match kept {
            Ok(()) => response,
            Err(error) if error.is::<crate::storage::QueryDeadlineExceeded>() => {
                error_frame(irrd, QUERY_TIMED_OUT)
            }
            Err(_) => error_frame(irrd, CAPACITY_BUSY),
        }
    };
    if let Query::Object { class, key } = &query
        && let Some(object) = store.try_cached_first(class, key, &sources)
    {
        let response = in_time(frame_exact_object(&object, &store));
        return Ok((response, permit, control));
    }
    if let Query::Origin { class, origin } = &query
        && let Some(prefixes) = store.try_cached_origin_prefixes(class, origin, &sources)
    {
        let response = in_time(frame_bounded_values(prefixes));
        return Ok((response, permit, control));
    }
    // The packed reply cannot be filtered in place, so it is skipped when
    // `!i` leaves IPv6 members out.
    if let Query::Set { name, recursive } = &query
        && !client
            .access
            .settings
            .compatibility
            .ipv4_only_route_set_members
    {
        let response = control.run(|| {
            let packed = crate::sets::cache::try_public_members(
                &store, &sources, name, *recursive, &excluded,
            );
            let framed =
                packed.map(|members| frame_nonempty_values(members.len() + 1, members.split('\0')));
            crate::storage::check_query_deadline()?;
            Ok(framed)
        });
        match response {
            Ok(Some(response)) => return Ok((response, permit, control)),
            Err(_) => return Ok((error_frame(irrd, QUERY_TIMED_OUT), permit, control)),
            Ok(None) => {}
        }
    }
    let worker_control = control.clone();
    // Database diagnostics are scoped to this connection. IRRd's origin,
    // set and prefix expansion commands always retain suppression.
    let diagnostic = matches!(
        query,
        Query::Text { .. } | Query::Object { .. } | Query::Route { .. } | Query::Inverse { .. }
    );
    let flags = (
        diagnostic && client.include_invalid,
        diagnostic && client.include_scope,
        diagnostic && client.include_suppressed,
    );
    let lookup = with_selected_view(store, flags, move |store| {
        let result =
            worker_control.run(|| execute_resolved(query, store, &sources, &excluded, &client));
        (result, permit)
    });
    let (response, permit) = match timeout(deadline + DEADLINE_GRACE, lookup).await {
        Ok(Ok((Ok(response), permit))) => (response, permit),
        Ok(Ok((Err(error), permit))) => {
            // A queued worker can start after its deadline has already passed.
            let message = if error.is::<crate::storage::QueryDeadlineExceeded>() {
                tracing::debug!("WHOIS query timed out");
                QUERY_TIMED_OUT.into()
            } else if let Some(range) = error
                .downcast_ref::<crate::storage::SerialsUnavailable>()
                .filter(|_| nrtm_ranges)
            {
                tracing::info!(%range, "NRTMv3 client must reload");
                range.to_string()
            } else {
                tracing::error!(%error, "WHOIS lookup failed");
                if nrtm {
                    "Requested NRTMv3 range is unavailable".into()
                } else {
                    INTERNAL_ERROR.to_owned()
                }
            };
            (error_frame(irrd, &message), permit)
        }
        Ok(Err(error)) => {
            tracing::error!(%error, "WHOIS worker failed");
            return Err(error_frame(irrd, INTERNAL_ERROR));
        }
        Err(_) => return Err(error_frame(irrd, QUERY_TIMED_OUT)),
    };
    Ok((response, permit, control))
}

fn execute(
    query: Query,
    store: &Store,
    sources: &[String],
    excluded: &[String],
    client: &Client,
) -> Result<String> {
    let sources = query_sources::expand(sources, &client.access.sources, &client.access.aliases)
        .context("invalid query source selection")?;
    execute_resolved(query, store, &sources, excluded, client)
}

// TCP resolves only immutable source configuration when a session changes its
// selection. Database reads still acquire a fresh query view for every query.
fn execute_resolved(
    query: Query,
    store: &Store,
    sources: &[String],
    excluded: &[String],
    client: &Client,
) -> Result<String> {
    let irrd = query.uses_irrd_framing();
    // Mirrors are admitted by an access list, and their batches are small.
    let mirror = matches!(&query, Query::Nrtm3 { .. });
    if query.returns_objects() {
        crate::storage::reply_with_objects();
    }
    let result = execute_inner(query, store, sources, excluded, client).and_then(|response| {
        crate::storage::settle_reply(if mirror { 0 } else { response.len() })?;
        Ok(response)
    });
    if result.is_err() {
        crate::storage::settle_reply(0)?;
    }
    match result {
        Err(error) if error.is::<crate::rov_filter::Unavailable>() => {
            Ok(error_frame(irrd, "RPKI validation unavailable"))
        }
        Err(error) if error.is::<crate::storage::HeavyQueryBusy>() => {
            Ok(error_frame(irrd, CAPACITY_BUSY))
        }
        Err(error) if error.is::<crate::storage::QueryDeadlineExceeded>() => {
            Ok(error_frame(irrd, QUERY_TIMED_OUT))
        }
        Err(error)
            if error.is::<crate::sets::LimitExceeded>()
                || error.is::<crate::storage::QueryMaterializationLimit>()
                || error.is::<crate::storage::QueryScanLimit>() =>
        {
            Ok(error_frame(irrd, "Too many results"))
        }
        result => result,
    }
}

fn execute_inner(
    query: Query,
    store: &Store,
    sources: &[String],
    excluded: &[String],
    client: &Client,
) -> Result<String> {
    // Ask for one more than the budget, so an oversized reply fails whole.
    let max_objects = client.access.settings.limits.max_objects;
    let limit = max_objects + 1;
    // Route searches, inverse lookups and free text.
    let reply = |key_fields: bool| {
        let max_bytes = client.access.settings.limits.max_object_bytes;
        Reply::new(Some(store), max_objects, key_fields.then_some(max_bytes))
    };
    let frame = |objects: Vec<crate::rpsl::Object>, key_fields| {
        let mut reply = reply(key_fields);
        objects
            .into_iter()
            .try_for_each(|object| reply.push(object))?;
        reply.finish(false)
    };
    match query {
        Query::Version => Ok(frame_irrd(&format!(
            "rust-irrd {}",
            env!("CARGO_PKG_VERSION")
        ))),
        Query::Object { class, key } => {
            let Some(object) = store.first(&class, &key, sources)? else {
                return Ok("D\n".to_owned());
            };
            Ok(frame_exact_object(&object, store))
        }
        Query::Origin { class, origin } => frame_origin(store, sources, class, &origin),
        Query::Route {
            class,
            prefix,
            origins_only,
            mode,
            flags,
            irrd,
        } => {
            if !flags.classes.is_empty() && !flags.classes.iter().any(|c| c == class) {
                return reply(false).finish(irrd);
            }
            if origins_only {
                debug_assert!(irrd && mode == PrefixMatch::Exact);
                return Ok(frame_bounded_values(store.origins_at_prefix(
                    class,
                    &prefix,
                    sources,
                    crate::sets::MAX_RESULTS + 1,
                )?));
            }
            let mut reply = reply(flags.key_fields);
            let mut push = |route| reply.push(route);
            store.visit_routes_matching_prefix(class, &prefix, mode, sources, limit, &mut push)?;
            reply.finish(irrd)
        }
        Query::Inverse {
            field,
            value,
            flags,
            irrd,
        } => {
            let mut reply = reply(flags.key_fields);
            let mut push = |object| reply.push(object);
            store.visit_inverse(field, &value, sources, &flags.classes, limit, &mut push)?;
            reply.finish(irrd)
        }
        Query::Set { name, recursive } => {
            let mut members = crate::sets::members(store, sources, &name, recursive, excluded)?;
            if client
                .access
                .settings
                .compatibility
                .ipv4_only_route_set_members
            {
                members.retain(|member| !ipv6_member(member));
            }
            Ok(frame_values(members))
        }
        Query::SetRoutes { name, family } => Ok(frame_values(crate::sets::routes_for_as_set(
            store, sources, &name, family, excluded,
        )?)),
        Query::Nrtm3Sources => nrtm3_sources(store, client),
        Query::SerialRange(requested) => source_serial_ranges(store, client, requested.as_deref()),
        Query::Status(requested) => source_status(store, client, requested.as_deref()),
        Query::Template(class) => Ok(crate::rpsl::template(&class).map_or_else(
            || error_frame(false, &format!("Unknown object class: {class}")),
            // IRRd ends the last template line before adding the RIPE terminator.
            |template| format!("{template}\n\n\n\n"),
        )),
        Query::Nrtm3 {
            source,
            version,
            start,
            end,
        } => {
            // IRRd serves versions 1 and 3 and names any other in its error.
            if !matches!(version, 1 | 3) {
                return Ok(format!("%% ERROR: Invalid NRTM version: {version}\n\n\n"));
            }
            // `N-LAST` is clamped to these caps; the header names the last
            // serial served and the mirror resumes after it on its next poll.
            let Some((end, operations)) = store.nrtm3_journal(
                &source,
                start,
                end,
                MAX_NRTM_OPERATIONS,
                MAX_NRTM_TEXT_BYTES,
            )?
            else {
                return Ok("% Warning: there are no newer updates available\n\n\n".to_owned());
            };
            let mut reply = format!("%START Version: {version} {source} {start}-{end}\n\n");
            for operation in operations {
                let command = match operation.kind {
                    crate::nrtm3::Kind::Add => "ADD",
                    crate::nrtm3::Kind::Delete => "DEL",
                };
                if version == 1 {
                    // Version 1 operations are implicitly numbered from the header.
                    writeln!(reply, "{command}\n")?;
                } else {
                    writeln!(reply, "{command} {}\n", operation.serial)?;
                }
                for line in operation.object.public_text().lines() {
                    writeln!(reply, "{line}")?;
                }
                reply.push('\n');
            }
            writeln!(reply, "%END {source}\n\n")?;
            Ok(reply)
        }
        Query::Text { value, flags } => {
            if value.contains(['.', ':'])
                && let Some((class, prefix)) = address_prefix(&value)
            {
                let objects =
                    store.covering_resources(class, &prefix, sources, &flags.classes, limit)?;
                return frame(objects, flags.key_fields);
            }
            let asdot = client.access.settings.compatibility.asdot_queries;
            let found = text_search(store, value, sources, &flags.classes, asdot, max_objects)?;
            let mut reply = frame(found.objects, flags.key_fields)?;
            if found.names_omitted {
                reply.insert_str(0, NAMES_OMITTED);
            }
            Ok(reply)
        }
    }
}

/// An IPv6 address or prefix without a range operator, which is what IRRd's
/// `ipv4_only_route_set_members` removes.
pub(crate) fn ipv6_member(member: &str) -> bool {
    let (address, length) = member
        .split_once('/')
        .map_or((member, None), |(address, length)| (address, Some(length)));
    address.parse::<Ipv6Addr>().is_ok()
        && length.is_none_or(|length| length.parse::<u8>().is_ok_and(|bits| bits <= 128))
}

/// What RIPE free text which is not an address found.
struct TextMatches {
    objects: Vec<crate::rpsl::Object>,
    /// Exact keys matched, but their name search went over a limit.
    names_omitted: bool,
}

/// An AS number finds its aut-num and every containing as-block, and other
/// text finds primary keys and person or role names, as GraphQL `textSearch`
/// does. An exact key answers even when the name search cannot.
fn text_search(
    store: &Store,
    value: String,
    sources: &[String],
    classes: &[String],
    asdot: bool,
    max_objects: usize,
) -> Result<TextMatches> {
    let selected = |name: &str| classes.is_empty() || classes.iter().any(|class| class == name);
    let limit = max_objects + 1;
    let complete = |objects| TextMatches {
        objects,
        names_omitted: false,
    };
    if let Some(asn) = parse_asn(&value, asdot) {
        let permitted: Vec<_> = ["as-block", "aut-num"]
            .into_iter()
            .filter(|class| selected(class))
            .map(str::to_owned)
            .collect();
        // An empty class list would mean every class.
        if permitted.is_empty() {
            return Ok(complete(Vec::new()));
        }
        let options = Filters {
            text: Some(TextSearch::Asn(asn)),
            ..Default::default()
        };
        return store
            .graphql_objects(None, sources, &permitted, &[], &options, limit)
            .map(complete);
    }
    let mut objects = store.exact_objects(std::slice::from_ref(&value), sources, classes, limit)?;
    if !selected("person") && !selected("role") {
        return Ok(complete(objects));
    }
    let names = store
        .contacts_named(&value, sources, classes, limit)
        .and_then(|names| {
            ensure!(
                objects.len() + names.len() <= max_objects,
                crate::storage::QueryMaterializationLimit
            );
            Ok(names)
        });
    let names_omitted = match names {
        Ok(names) => {
            objects.extend(names);
            false
        }
        Err(error)
            if !objects.is_empty()
                && (error.is::<crate::storage::QueryScanLimit>()
                    || error.is::<crate::storage::QueryMaterializationLimit>()
                    || error.is::<crate::storage::HeavyQueryBusy>()) =>
        {
            true
        }
        Err(error) => return Err(error),
    };
    Ok(TextMatches {
        objects,
        names_omitted,
    })
}

/// Legacy `!j`: report the upstream cursor and whether a local journal exists.
/// Journal existence does not grant replication permission; `-g` still checks
/// the peer ACL. The last field is present only after a scheduled export.
fn source_serial_ranges(
    store: &Store,
    client: &Client,
    requested: Option<&[String]>,
) -> Result<String> {
    let requested = requested.unwrap_or(&client.access.sources);
    let mut body = String::new();
    let mut seen = HashSet::new();
    for source in requested {
        if !client.access.sources.contains(source) || !seen.insert(source) {
            continue;
        }
        let journal = store.nrtm3_journal_bounds(source)?;
        let kept = if journal.is_some() || store.source_local_serial(source)?.is_some() {
            "Y"
        } else {
            "N"
        };
        if let Some(serial) = store.source_serial(source)? {
            write!(body, "{source}:{kept}:0-{serial}")?;
        } else {
            write!(body, "{source}:{kept}:-")?;
        }
        if let Some(serial) = store.export_serial(source) {
            write!(body, ":{serial}")?;
        }
        body.push('\n');
    }
    for source in requested {
        if !client.access.sources.contains(source) {
            writeln!(body, "{source}:X:Database unknown")?;
        }
    }
    Ok(frame_irrd(body.trim_end_matches('\n')))
}

/// Field names and order follow IRRd's `!J`. Values the registry does not
/// record, such as update times, are null.
#[derive(Serialize)]
#[serde(untagged)]
// At most a few hundred exist, only while one reply is rendered.
#[allow(clippy::large_enum_variant)]
enum SourceStatus<'a> {
    Regular {
        source_type: &'static str,
        authoritative: bool,
        object_class_filter: Option<Vec<&'a str>>,
        rpki_rov_filter: bool,
        scopefilter_enabled: bool,
        route_preference: Option<i32>,
        local_journal_kept: bool,
        serial_oldest_journal: Option<u64>,
        serial_newest_journal: Option<u64>,
        serial_last_export: Option<u64>,
        serial_newest_mirror: Option<u64>,
        nrtm4_client_session_id: Option<String>,
        nrtm4_client_version: Option<u64>,
        nrtm4_server_session_id: Option<String>,
        nrtm4_server_version: Option<u64>,
        nrtm4_server_last_update_notification_file_update: Option<String>,
        nrtm4_server_last_snapshot_version: Option<u64>,
        rpsl_data_updated: Option<String>,
        last_update: Option<String>,
        synchronised_serials: bool,
    },
    Alias {
        source_type: &'static str,
        aliased_sources: &'a [String],
    },
    Unknown {
        error: &'static str,
    },
}

/// IRRd's `!J`: one indented JSON object keyed by source. Registries come
/// first, then aliases, then unknown names.
fn source_status(store: &Store, client: &Client, requested: Option<&[String]>) -> Result<String> {
    let Access {
        sources,
        aliases,
        settings,
        ..
    } = client.access.as_ref();
    let available = query_sources::available(sources, aliases);
    let mut seen = HashSet::new();
    let (mut statuses, mut groups, mut unknown) = (Vec::new(), Vec::new(), Vec::new());
    for source in requested.unwrap_or(&available) {
        if !seen.insert(source) {
            continue;
        }
        if sources.contains(source) {
            let journal = store.nrtm3_journal_bounds(source)?;
            let mirror = store.source_serial(source)?;
            let nrtm4 = store.nrtm4_state(source)?;
            let policy = store.query_policy.as_ref();
            let server = store
                .nrtm4_server(source)
                .and_then(|server| server.publication);
            let status = SourceStatus::Regular {
                source_type: "regular",
                authoritative: settings.authoritative.contains(source),
                object_class_filter: settings
                    .class_filters
                    .get(source)
                    .map(|classes| classes.iter().map(String::as_str).collect()),
                rpki_rov_filter: store.rpki_rov_filter && !store.rpki_excluded.contains(source),
                scopefilter_enabled: policy.is_some_and(|policy| policy.scope_enabled(source)),
                route_preference: policy.and_then(|policy| policy.priority(source)),
                local_journal_kept: journal.is_some()
                    || store.source_local_serial(source)?.is_some(),
                serial_oldest_journal: journal.map(|(oldest, _)| oldest),
                serial_newest_journal: journal.map(|(_, newest)| newest),
                serial_last_export: store.export_serial(source),
                serial_newest_mirror: mirror,
                nrtm4_client_session_id: nrtm4.as_ref().map(|state| state.session_id.clone()),
                nrtm4_client_version: nrtm4.as_ref().map(|state| state.version),
                nrtm4_server_session_id: server.as_ref().map(|server| server.session.clone()),
                nrtm4_server_version: server.as_ref().map(|server| server.version),
                nrtm4_server_last_update_notification_file_update: server
                    .as_ref()
                    .and_then(|server| server.updated_text()),
                nrtm4_server_last_snapshot_version: server
                    .as_ref()
                    .map(|server| server.snapshot_version),
                rpsl_data_updated: None,
                last_update: None,
                synchronised_serials: journal.is_some_and(|(_, newest)| Some(newest) == mirror),
            };
            statuses.push((source, status));
        } else if let Some(members) = aliases.get(source) {
            let status = SourceStatus::Alias {
                source_type: "alias",
                aliased_sources: members,
            };
            groups.push((source, status));
        } else {
            let status = SourceStatus::Unknown {
                error: "Unknown source",
            };
            unknown.push((source, status));
        }
    }
    statuses.append(&mut groups);
    statuses.append(&mut unknown);
    let mut body = Vec::new();
    let format = serde_json::ser::PrettyFormatter::with_indent(b"    ");
    let mut output = serde_json::Serializer::with_formatter(&mut body, format);
    // Stream the pairs; a JSON map would sort the sources by name.
    serde::Serializer::collect_map(&mut output, statuses)?;
    Ok(frame_irrd(std::str::from_utf8(&body)?))
}

fn nrtm3_sources(store: &Store, client: &Client) -> Result<String> {
    let mut response = String::new();
    for source in client.access.sources.iter() {
        let permission = if client.permits_nrtm3(source) {
            "X"
        } else {
            "N"
        };
        if let Some((oldest, newest)) = store.nrtm3_journal_bounds(source)? {
            writeln!(response, "{source}:3:{permission}:{oldest}-{newest}")?;
        } else {
            writeln!(response, "{source}:3:{permission}:Unknown")?;
        }
    }
    response.push_str("\n\n");
    Ok(response)
}

/// Where a rendered object belongs in a reply. IRRd 4.5 lists what a search
/// finds by address, then AS number, then primary key, whatever the source
/// order. Absent values sort last. Equal keys keep the selected source order,
/// which IRRd leaves unspecified.
struct Place {
    /// IPv4, IPv6 and then no address.
    address: (u8, u128),
    asn: u64,
    /// In `Reply::keys`.
    key: std::ops::Range<usize>,
    /// In `Reply::text`, and so in the order of arrival.
    text: std::ops::Range<usize>,
}

impl Place {
    fn sort_key(class: &str, key: &str) -> ((u8, u128), u64) {
        let number = |text: &str| Some(text.strip_prefix("AS")?.parse::<u32>().ok()?.into());
        let first = key.split(['/', ' ', '-']).next().unwrap_or(key);
        let (address, asn) = match class {
            "route" | "route6" => (
                first.parse().ok(),
                key.rfind("AS").and_then(|at| number(&key[at..])),
            ),
            "inetnum" | "inet6num" => (first.parse().ok(), None),
            "aut-num" | "as-block" => (None, number(first)),
            _ => (None, None),
        };
        let address = match address {
            Some(IpAddr::V4(address)) => (0, u32::from(address).into()),
            Some(IpAddr::V6(address)) => (1, address.into()),
            None => (2, 0),
        };
        (address, asn.unwrap_or(u64::MAX))
    }

    fn order(&self, other: &Self, keys: &str) -> std::cmp::Ordering {
        (self.address, self.asn)
            .cmp(&(other.address, other.asn))
            .then_with(|| keys[self.key.clone()].cmp(&keys[other.key.clone()]))
            .then(self.text.start.cmp(&other.text.start))
    }
}

/// An object reply, rendered while the lookup runs, so that it never holds
/// all objects besides their text. The text is put in order at the end.
struct Reply<'a> {
    store: Option<&'a Store>,
    text: String,
    places: Vec<Place>,
    keys: String,
    charged: usize,
    objects: usize,
    max_objects: usize,
    /// `-K`: primary key attributes plus set members, without repeated
    /// results. Text annotations never apply, and members count towards the
    /// byte budget.
    key_fields: Option<(HashSet<String>, usize)>,
}

impl<'a> Reply<'a> {
    fn new(store: Option<&'a Store>, max_objects: usize, key_field_bytes: Option<usize>) -> Self {
        Self {
            store,
            text: String::new(),
            places: Vec::new(),
            keys: String::new(),
            charged: 0,
            objects: 0,
            max_objects,
            key_fields: key_field_bytes.map(|bytes| (HashSet::new(), bytes)),
        }
    }

    fn push(&mut self, object: crate::rpsl::Object) -> Result<()> {
        crate::storage::check_query_deadline()?;
        ensure!(
            self.objects < self.max_objects,
            crate::storage::QueryMaterializationLimit
        );
        self.objects += 1;
        if let Some((seen, max_bytes)) = &mut self.key_fields {
            let fields = key_fields(&object, *max_bytes - self.text.len())?;
            if !seen.contains(&fields) {
                let separator = if self.text.is_empty() { "" } else { "\n" };
                ensure!(
                    self.text.len() + separator.len() + fields.len() <= *max_bytes,
                    crate::storage::QueryMaterializationLimit
                );
                crate::storage::charge_reply(0, fields.len() + 64)?;
                append(&mut self.text, separator, &fields);
                let len = fields.len();
                seen.insert(fields);
                // Repeated fields belong to one key, so any of them will do.
                self.place(&object, len)?;
            }
        } else {
            let separator = if self.objects == 1 { "" } else { "\n\n" };
            let text = normalized_text(self.store.map_or_else(
                || object.public_text(),
                |store| query_public_text(&object, store),
            ));
            append(&mut self.text, separator, &text);
            let len = text.len();
            self.place(&object, len)?;
        }
        crate::storage::refund_query_object(&object);
        crate::storage::charge_reply(0, self.text.len() - self.charged)?;
        self.charged = self.text.len();
        Ok(())
    }

    /// Remember where the `len` bytes just appended belong.
    fn place(&mut self, object: &crate::rpsl::Object, len: usize) -> Result<()> {
        let bytes = size_of::<Place>() + object.key.len();
        crate::storage::charge_reply(0, bytes)?;
        let (address, asn) = Place::sort_key(&object.class, &object.key);
        let start = self.keys.len();
        self.keys.push_str(&object.key);
        self.places.push(Place {
            address,
            asn,
            key: start..self.keys.len(),
            text: self.text.len() - len..self.text.len(),
        });
        Ok(())
    }

    fn sorted(&mut self) -> Result<String> {
        let keys = &self.keys;
        if self
            .places
            .is_sorted_by(|a, b| a.order(b, keys) != std::cmp::Ordering::Greater)
        {
            return Ok(std::mem::take(&mut self.text));
        }
        // Until the other copy is dropped, the reply takes twice its size.
        crate::storage::charge_reply(0, self.text.len())?;
        self.places.sort_unstable_by(|a, b| a.order(b, keys));
        let separator = if self.key_fields.is_some() {
            "\n"
        } else {
            "\n\n"
        };
        let mut text = String::new();
        if self.text.len() + 32 > LARGE_REPLY_BYTES {
            text.reserve_exact((self.text.len() + 32).max(LARGE_BUFFER_BYTES));
        } else {
            text.reserve_exact(self.text.len() + 32);
        }
        for (index, place) in self.places.iter().enumerate() {
            crate::storage::check_query_deadline()?;
            let separator = if index == 0 { "" } else { separator };
            text.push_str(separator);
            text.push_str(&self.text[place.text.clone()]);
        }
        Ok(text)
    }

    fn finish(mut self, irrd: bool) -> Result<String> {
        crate::storage::check_query_deadline()?;
        let mut response = self.sorted()?;
        if self.key_fields.is_some() {
            if response.is_empty() {
                return Ok(NO_ENTRIES.to_owned());
            }
            response.push_str("\n\n");
        } else if self.objects == 0 {
            return Ok(if irrd { "D\n" } else { NO_ENTRIES }.to_owned());
        } else if irrd {
            // Redaction and annotations settle the length only after framing.
            frame_in_place(&mut response);
        } else {
            response.push_str("\n\n\n");
        }
        Ok(response)
    }
}

fn append(response: &mut String, separator: &str, text: &str) {
    // The frame around the reply needs no further growth.
    let needed = response.len() + separator.len() + text.len() + 32;
    if needed > response.capacity() && needed > LARGE_REPLY_BYTES {
        let size = needed.max(LARGE_BUFFER_BYTES).max(response.len() / 2 * 3);
        response.reserve_exact(size - response.len());
    }
    response.push_str(separator);
    response.push_str(text);
}

fn key_fields(object: &crate::rpsl::Object, max_bytes: usize) -> Result<String> {
    let class = object.class.as_str();
    let key = object.key.as_str();
    let mut fields = match class {
        "route" | "route6" => {
            let (prefix, asn) = key.rsplit_once("AS").context("invalid stored route key")?;
            format!(
                "{class}: {}\norigin: AS{asn}\n",
                prefix.to_ascii_lowercase()
            )
        }
        "inet6num" => format!("{class}: {}\n", key.to_ascii_lowercase()),
        "person" | "role" => format!("nic-hdl: {key}\n"),
        // Domain names keep their registered case; the stored key does not.
        "domain" => {
            let text = object.public_text();
            let name = text
                .lines()
                .find_map(|line| line.split_once(':'))
                .map(|(_, value)| value.split('#').next().unwrap_or_default().trim())
                .filter(|name| name.to_uppercase() == key);
            format!("domain: {}\n", name.unwrap_or(key))
        }
        _ => format!("{class}: {key}\n"),
    };
    if matches!(class, "as-set" | "route-set" | "rtr-set") {
        let text = object.public_text();
        crate::storage::bound_set_lookup_values(&text)?;
        let lookup = crate::rpsl::lookup_attributes(class, &text).map_err(anyhow::Error::msg)?;
        for (name, members) in [
            ("members", &lookup.members),
            ("mp-members", &lookup.mp_members),
        ] {
            for member in members {
                writeln!(fields, "{name}: {member}")?;
            }
        }
    }
    ensure!(
        fields.len() <= max_bytes,
        crate::storage::QueryMaterializationLimit
    );
    Ok(fields)
}

fn error_frame(irrd: bool, message: &str) -> String {
    if irrd {
        format!("F {message}\n")
    } else {
        format!("%% ERROR: {message}\n\n\n")
    }
}

fn frame_irrd(body: &str) -> String {
    if body.is_empty() {
        return "C\n".to_owned();
    }
    use std::fmt::Write as _;
    let bytes = body.len() + 1;
    let mut frame = String::with_capacity(body.len() + bytes.ilog10() as usize + 6);
    writeln!(frame, "A{bytes}").expect("writing to a String");
    frame.push_str(body);
    frame.push_str("\nC\n");
    frame
}

fn frame_in_place(response: &mut String) {
    response.insert_str(0, &format!("A{}\n", response.len() + 1));
    response.push_str("\nC\n");
}

fn frame_origin(store: &Store, sources: &[String], class: &str, origin: &str) -> Result<String> {
    use crate::sets::{MAX_RESULT_BYTES, MAX_RESULTS};
    crate::sets::cache::origin_reply(store, sources, origin, class == "route6", || {
        let mut body = String::new();
        let mut count = 0;
        let mut pending = 0;
        store.distinct_origin_prefixes(class, origin, sources, MAX_RESULTS + 1, |prefix| {
            count += 1;
            // Include the final line feed in the wire budget.
            let separator = if body.is_empty() { "" } else { " " };
            if count > MAX_RESULTS
                || body.len() + separator.len() + prefix.len() >= MAX_RESULT_BYTES
            {
                return Err(crate::storage::QueryMaterializationLimit.into());
            }
            // Charge the wire bytes and allow for deduplication keys and
            // spare hash buckets. Expansions do not take broad object slots.
            pending += prefix.len() + 1;
            if sources.len() > 1 {
                pending += prefix.len() + 2 * size_of::<Box<str>>();
            }
            if pending >= 64 * 1024 {
                crate::storage::charge_reply(0, pending)?;
                pending = 0;
            }
            body.push_str(separator);
            body.push_str(prefix);
            Ok(())
        })?;
        crate::storage::charge_reply(0, pending)?;
        if body.is_empty() {
            body.push_str("D\n");
        } else {
            body.make_ascii_lowercase();
            frame_in_place(&mut body);
        }
        Ok((body, count))
    })
}

fn frame_bounded_values(prefixes: Vec<String>) -> String {
    if prefixes.len() > crate::sets::MAX_RESULTS
        || prefixes
            .iter()
            .map(|prefix| prefix.len() + 1)
            .sum::<usize>()
            > crate::sets::MAX_RESULT_BYTES
    {
        return "F Too many results\n".to_owned();
    }
    frame_values(prefixes)
}

fn frame_values(values: Vec<String>) -> String {
    if values.is_empty() {
        return "D\n".to_owned();
    }
    // Consume each owned value while framing, avoiding a second full joined
    // payload alongside the final TCP response for multi-million-prefix sets.
    let bytes = values.iter().map(|value| value.len() + 1).sum::<usize>();
    frame_nonempty_values(bytes, values)
}

fn frame_nonempty_values(
    bytes: usize,
    values: impl IntoIterator<Item = impl AsRef<str>>,
) -> String {
    let mut response = String::with_capacity(bytes + 32);
    writeln!(response, "A{bytes}").expect("writing to a String");
    for (index, value) in values.into_iter().enumerate() {
        if index != 0 {
            response.push(' ');
        }
        response.push_str(value.as_ref());
    }
    response.push_str("\nC\n");
    response
}

/// Match `str::lines().join("\n")` without a line vector or copying ordinary
/// LF-terminated public records. Keep the shared credential filter on every path.
#[cfg(test)]
fn normalized_public_text(object: &crate::rpsl::Object) -> Cow<'_, str> {
    normalized_text(object.public_text())
}

fn frame_exact_object(object: &crate::rpsl::Object, store: &Store) -> String {
    frame_irrd(&normalized_text(query_public_text(object, store)))
}

fn query_public_text<'a>(object: &'a crate::rpsl::Object, store: &Store) -> Cow<'a, str> {
    let text = object.public_text();
    let Some(status) = store.rpki_status(&object.source, &object.class, &object.key) else {
        return text;
    };
    let mut text = text.into_owned();
    if !text.ends_with('\n') {
        text.push('\n');
    }
    text.push_str("rpki-ov-state:  ");
    text.push_str(status);
    if status == "not_found" {
        text.push_str(" # No ROAs found, or RPKI validation not enabled for source");
    }
    text.push('\n');
    Cow::Owned(text)
}

fn normalized_text(text: Cow<'_, str>) -> Cow<'_, str> {
    if !text.contains('\r') {
        return match text {
            Cow::Borrowed(text) => Cow::Borrowed(text.strip_suffix('\n').unwrap_or(text)),
            Cow::Owned(mut text) => {
                if text.ends_with('\n') {
                    text.pop();
                }
                Cow::Owned(text)
            }
        };
    }
    let mut normalized = String::with_capacity(text.len());
    for (index, line) in text.lines().enumerate() {
        if index != 0 {
            normalized.push('\n');
        }
        normalized.push_str(line);
    }
    Cow::Owned(normalized)
}

#[cfg(test)]
fn frame_objects(
    objects: Vec<crate::rpsl::Object>,
    irrd: bool,
    store: Option<&Store>,
) -> Result<String> {
    let mut reply = Reply::new(store, usize::MAX, None);
    for object in objects {
        // As the lookup which read it.
        crate::storage::charge_reply(1, object.text.len() + 200)?;
        reply.push(object)?;
    }
    reply.finish(irrd)
}

#[cfg(test)]
fn frame_key_fields(objects: &[crate::rpsl::Object], max_bytes: usize) -> Result<String> {
    let mut reply = Reply::new(None, usize::MAX, Some(max_bytes));
    for object in objects {
        crate::storage::charge_reply(1, object.text.len() + 200)?;
        reply.push(object.clone())?;
    }
    reply.finish(false)
}

#[cfg(test)]
fn parse_query(line: &[u8]) -> Option<Query> {
    parse_query_text(query_line(line)?, LineFlags::default(), true)
}

fn parse_query_text(line: &str, flags: LineFlags, asdot: bool) -> Option<Query> {
    if line == "!v" {
        return Some(Query::Version);
    }
    if let Some(requested) = line.strip_prefix("!j").or_else(|| line.strip_prefix("!J")) {
        let sources = if requested == "-*" {
            None
        } else {
            let sources = requested
                .split(',')
                .map(|source| {
                    // IRRd reports the empty name in a bare !J as unknown.
                    let empty = source.is_empty() && line.starts_with("!J");
                    (empty || source.len() <= 32 && crate::rpsl::generic_name(source))
                        .then(|| source.to_ascii_uppercase())
                })
                .collect::<Option<Vec<_>>>()?;
            Some(sources)
        };
        return Some(if line.starts_with("!J") {
            Query::Status(sources)
        } else {
            Query::SerialRange(sources)
        });
    }
    if let Some(origin) = line.strip_prefix("!g") {
        return Some(Query::Origin {
            class: "route",
            origin: parse_origin(origin, asdot)?,
        });
    }
    if let Some(origin) = line.strip_prefix("!6") {
        return Some(Query::Origin {
            class: "route6",
            origin: parse_origin(origin, asdot)?,
        });
    }
    if let Some(argument) = line.strip_prefix("!r") {
        let (prefix, option) = argument.split_once(',').unwrap_or((argument, ""));
        let (mode, origins_only) = match option {
            "" if !argument.ends_with(',') => (PrefixMatch::Exact, false),
            "o" => (PrefixMatch::Exact, true),
            "l" => (PrefixMatch::ClosestCovering, false),
            "L" => (PrefixMatch::AllCovering, false),
            "M" => (PrefixMatch::MoreSpecific, false),
            _ => return None,
        };
        return route_query(prefix, mode, origins_only, true, flags);
    }
    if let Some(value) = line.strip_prefix("!o") {
        return inverse_query("mnt-by", value, true, asdot, flags);
    }
    if let Some(argument) = line.strip_prefix("!i") {
        let (name, recursive) = argument
            .strip_suffix(",1")
            .map_or((argument, false), |name| (name, true));
        return Some(Query::Set {
            name: parse_set_name(name)?,
            recursive,
        });
    }
    if let Some(argument) = line.strip_prefix("!a") {
        let (name, family) = match argument.as_bytes().first() {
            Some(b'4') => (&argument[1..], Some(false)),
            Some(b'6') => (&argument[1..], Some(true)),
            _ => (argument, None),
        };
        return Some(Query::SetRoutes {
            name: parse_set_name(name)?,
            family,
        });
    }
    if let Some(search) = line.strip_prefix('-') {
        let (flag, argument) = search.split_once(' ')?;
        let argument = argument.trim();
        if flag == "g" {
            return parse_journal_query(argument);
        }
        if flag == "q" && argument == "sources" {
            return Some(Query::Nrtm3Sources);
        }
        if flag == "t" {
            return (!argument.is_empty()).then(|| Query::Template(argument.to_owned()));
        }
        if flag == "i" {
            let (field, value) = argument.split_once(' ')?;
            return inverse_query(field, value, false, asdot, flags);
        }
        let mode = match flag {
            "x" => PrefixMatch::Exact,
            "l" => PrefixMatch::ClosestCovering,
            "L" => PrefixMatch::AllCovering,
            "M" => PrefixMatch::MoreSpecific,
            _ => return None,
        };
        return route_query(argument, mode, false, false, flags);
    }
    if let Some(argument) = line.strip_prefix("!m") {
        let (class, key) = argument.split_once(',')?;
        let key = key.trim();
        if class.is_empty()
            || !class
                .bytes()
                .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
            || key.is_empty()
        {
            return None;
        }
        let key = if matches!(class, "route" | "route6") {
            key.replace([' ', '-'], "").to_ascii_uppercase()
        } else {
            key.to_uppercase()
        };
        return Some(Query::Object {
            class: class.to_owned(),
            key,
        });
    }
    (!line.is_empty() && !line.starts_with(['!', '-'])).then(|| Query::Text {
        value: line.to_uppercase(),
        flags,
    })
}

fn parse_journal_query(argument: &str) -> Option<Query> {
    let (source, rest) = argument.split_once(':')?;
    let (version, range) = rest.split_once(':')?;
    if source.len() > 32 || !crate::rpsl::generic_name(source) {
        return None;
    }
    // Any numeric version parses, so an unsupported one gets IRRd's NRTM error.
    if version.is_empty() || version.len() > 4 || !version.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let version = version.parse().ok()?;
    let (start, end) = range.split_once('-')?;
    let serial = |value: &str| {
        value
            .bytes()
            .all(|byte| byte.is_ascii_digit())
            .then(|| value.parse::<u64>().ok())
            .flatten()
            .filter(|number| *number > 0)
    };
    let start = serial(start)?;
    let end = if end == "LAST" {
        None
    } else {
        Some(serial(end)?)
    };
    if end.is_some_and(|end| end < start) {
        return None;
    }
    Some(Query::Nrtm3 {
        source: source.to_ascii_uppercase(),
        version,
        start,
        end,
    })
}

fn address_prefix(prefix: &str) -> Option<(&'static str, String)> {
    let ipv6 = prefix.contains(':');
    let prefix = if prefix.contains('/') {
        prefix.to_owned()
    } else if ipv6 {
        format!("{prefix}/128")
    } else {
        format!("{prefix}/32")
    };
    let class = if ipv6 { "route6" } else { "route" };
    let prefix = crate::rpsl::canonical_prefix(&prefix, ipv6)
        .ok()?
        .to_ascii_uppercase();
    Some((class, prefix))
}

fn route_query(
    prefix: &str,
    mode: PrefixMatch,
    origins_only: bool,
    irrd: bool,
    flags: LineFlags,
) -> Option<Query> {
    let (class, prefix) = address_prefix(prefix)?;
    Some(Query::Route {
        class,
        prefix,
        flags,
        origins_only,
        mode,
        irrd,
    })
}

fn inverse_query(
    field: &str,
    value: &str,
    irrd: bool,
    asdot: bool,
    flags: LineFlags,
) -> Option<Query> {
    let value = value.trim();
    if value.is_empty() {
        return None;
    }
    let (field, value) = if field == "origin" {
        match parse_origin(value, asdot) {
            Some(origin) => ("origin", origin),
            // With ASDOT off, IRRd compares the text as written and finds nothing.
            None => {
                parse_origin(value, true)?;
                ("origin", value.to_uppercase())
            }
        }
    } else {
        (
            crate::rpsl::inverse_field_name(field)?,
            value.to_uppercase(),
        )
    };
    Some(Query::Inverse {
        field,
        flags,
        value,
        irrd,
    })
}

fn query_line(line: &[u8]) -> Option<&str> {
    if line.len() as u64 > MAX_QUERY_BYTES {
        return None;
    }
    let line = std::str::from_utf8(line.strip_suffix(b"\n")?).ok()?;
    let line = line.strip_suffix('\r').unwrap_or(line);
    if line.chars().any(char::is_control) {
        return None;
    }
    Some(line.trim())
}

fn parse_origin(value: &str, asdot: bool) -> Option<String> {
    parse_asn(&value.to_ascii_uppercase(), asdot).map(|number| format!("AS{number}"))
}

/// An uppercase `AS` number, in ASDOT form only when permitted.
fn parse_asn(value: &str, asdot: bool) -> Option<u32> {
    let digits = value.strip_prefix("AS")?;
    if !digits
        .bytes()
        .all(|byte| byte.is_ascii_digit() || (asdot && byte == b'.'))
    {
        return None;
    }
    if let Some((high, low)) = digits.split_once('.') {
        let high: u16 = high.parse().ok()?;
        let low: u16 = low.parse().ok()?;
        Some((u32::from(high) << 16) | u32::from(low))
    } else {
        digits.parse::<u32>().ok()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn origin_frames_respect_order_filters_and_commit_boundaries() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let store = Store::open_compact(&dir.path().join("origin.redb"))?;
        let route = |s: &str, p: &str, class: &str| {
            crate::rpsl::parse(&format!("{class}: {p}\norigin: AS64496\nsource: {s}\n"))
                .map_err(anyhow::Error::msg)
        };
        let prefixes = (0..350)
            .map(|i| format!("192.0.{}.{}/32", i / 256, i % 256))
            .collect::<Vec<_>>();
        store.replace_source("FIRST", prefixes.iter().map(|p| route("FIRST", p, "route")))?;
        store.replace_source(
            "NEXT",
            [
                route("NEXT", &prefixes[0], "route"),
                route("NEXT", "198.51.100.0/24", "route"),
                route("NEXT", "2001:DB8::/32", "route6"),
            ],
        )?;
        let order = ["FIRST".into(), "NEXT".into()];
        let reverse = ["NEXT".into(), "FIRST".into()];
        let lookup = |s: &Store| frame_origin(s, &order, "route", "AS64496");
        let view = store.public_query_view()?;
        let mut expected = prefixes;
        expected.sort_unstable();
        expected.push("198.51.100.0/24".into());
        let expected = frame_values(expected);
        assert!(expected.len() > 4096);
        for _ in 0..2 {
            assert_eq!(view.run(|| lookup(&store))?, expected);
        }
        assert_eq!(store.set_cache.statistics().hits, 1);
        let reversed = view.run(|| frame_origin(&store, &reverse, "route", "AS64496"))?;
        assert!(reversed.contains("\n192.0.0.0/32 198.51.100.0/24 "));
        assert_eq!(
            view.run(|| frame_origin(&store, &order, "route6", "AS64496"))?,
            frame_irrd("2001:db8::/32")
        );
        assert_eq!(
            view.run(|| frame_origin(&store, &order, "route", "AS64497"))?,
            "D\n"
        );
        let store = store.with_rpki_filter(true);
        let filtered = store
            .public_query_view()?
            .run(|| lookup(&store))
            .unwrap_err();
        assert!(filtered.is::<crate::rov_filter::Unavailable>());
        let store = store.with_rpki_filter(false);
        store.replace_source("FIRST", [route("FIRST", "203.0.113.0/24", "route")])?;
        let new = store.public_query_view()?;
        assert_eq!(view.run(|| lookup(&store))?, expected);
        assert_eq!(
            new.run(|| lookup(&store))?,
            frame_irrd("203.0.113.0/24 192.0.0.0/32 198.51.100.0/24")
        );
        Ok(())
    }

    #[test]
    fn warm_exact_lookup_finishes_in_one_poll_and_redacts_the_worker_frame() -> Result<()> {
        use std::task::{Context, Poll, Waker};
        let dir = tempfile::tempdir()?;
        let store = Arc::new(Store::open_compact(&dir.path().join("test.redb"))?);
        let input =
            "mntner: TEST-MNT\nauth: BCRYPT-PW private\n+ secret\nremarks: café\nsource: TEST\n";
        store.replace_source(
            "TEST",
            [crate::rpsl::parse(input).map_err(anyhow::Error::msg)],
        )?;
        let sources: Arc<[String]> = vec!["TEST".into()].into();
        let client = Client {
            access: Arc::new(Access {
                sources: sources.clone(),
                aliases: Default::default(),
                defaults: sources.clone(),
                nrtm3: HashMap::new(),
                settings: Default::default(),
            }),
            peer: "127.0.0.1".parse()?,
            include_invalid: false,
            include_scope: false,
            include_suppressed: false,
        };
        let query = || parse_query(b"!mmntner,test-mnt\n").unwrap();
        let view = store.public_query_view()?;
        let expected = view.run(|| execute_resolved(query(), &store, &sources, &[], &client))?;
        let _guard = view.pin_exact_for_test(("TEST", "mntner", "TEST-MNT"))?;
        assert_eq!(
            expected,
            frame_irrd("mntner: TEST-MNT\nremarks: café\nsource: TEST")
        );
        let slots = Arc::new(Semaphore::new(1));
        let mut peers = HashMap::new();
        let permit = admit(&slots, &mut peers, client.peer, Some(1), 1).unwrap();
        let mut future = std::pin::pin!(lookup(
            query(),
            store,
            sources,
            Arc::from([]),
            client,
            Duration::from_secs(5),
            permit,
        ));
        // There is no Tokio runtime here. Dispatch to a worker would fail.
        let mut cx = Context::from_waker(Waker::noop());
        let Poll::Ready(Ok((response, permit, _control))) = future.as_mut().poll(&mut cx) else {
            panic!("warm exact lookup suspended")
        };
        assert_eq!(response, expected);
        assert_eq!(slots.available_permits(), 0);
        drop(permit);
        assert_eq!(slots.available_permits(), 1);
        Ok(())
    }

    #[test]
    fn warm_set_lookup_finishes_in_one_poll_and_keeps_connection_permits() -> Result<()> {
        use std::task::{Context, Poll, Waker};
        let dir = tempfile::tempdir()?;
        let store = Arc::new(Store::open(&dir.path().join("test.redb"))?);
        let input = "as-set: AS-FOO\nmembers: AS64496, AS64497\nsource: TEST\n";
        store.replace_source(
            "TEST",
            [crate::rpsl::parse(input).map_err(anyhow::Error::msg)],
        )?;
        let sources: Arc<[String]> = vec!["TEST".into()].into();
        let client = Client {
            access: Arc::new(Access {
                sources: sources.clone(),
                aliases: Default::default(),
                defaults: sources.clone(),
                nrtm3: HashMap::new(),
                settings: Default::default(),
            }),
            peer: "127.0.0.1".parse()?,
            include_invalid: true,
            include_scope: true,
            include_suppressed: true,
        };
        let query = || parse_query(b"!ias-foo,1\n").unwrap();
        let expected = store
            .public_query_view()?
            .run(|| execute_resolved(query(), &store, &sources, &[], &client))?;
        let slots = Arc::new(Semaphore::new(1));
        let mut peers = HashMap::new();
        let permit = admit(&slots, &mut peers, client.peer, Some(1), 1).unwrap();
        let mut future = std::pin::pin!(lookup(
            query(),
            store.clone(),
            sources,
            Arc::from([]),
            client,
            Duration::from_secs(5),
            permit,
        ));
        // No runtime is installed. A blocking-pool dispatch would fail here.
        let mut cx = Context::from_waker(Waker::noop());
        let Poll::Ready(Ok((response, permit, _control))) = future.as_mut().poll(&mut cx) else {
            panic!("warm lookup suspended")
        };
        assert_eq!(response, expected);
        assert_eq!(response, "A16\nAS64496 AS64497\nC\n");
        assert_eq!(slots.available_permits(), 0);
        assert!(permit._peer.is_some());
        drop(permit);
        assert_eq!(slots.available_permits(), 1);
        let stats = store.set_cache.statistics();
        assert_eq!((stats.hits, stats.misses), (1, 1));
        Ok(())
    }

    #[test]
    fn cancelled_lookup_keeps_its_snapshot_until_worker_exit_not_body_delivery() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let store = Arc::new(Store::open(&directory.path().join("registry.redb"))?);
        let record = |marker| {
            crate::rpsl::parse(&format!(
                "aut-num: AS64496\nremarks: {marker}\nsource: TEST\n"
            ))
            .map_err(anyhow::Error::msg)
        };
        store.replace_source("TEST", [record("before")])?;
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .max_blocking_threads(2)
            .build()?;
        runtime.block_on(async {
            let (started_tx, started_rx) = tokio::sync::oneshot::channel();
            let (finish_tx, finish_rx) = std::sync::mpsc::channel();
            let (done_tx, done_rx) = tokio::sync::oneshot::channel();
            let pending = tokio::spawn(with_query_view(
                store.clone(),
                false,
                move |store| -> Result<()> {
                    let before = store.first("aut-num", "AS64496", &["TEST".into()])?;
                    let lifetime = store
                        .active_query_view_lifetime()
                        .context("missing snapshot")?;
                    let _ = started_tx.send(lifetime);
                    finish_rx.recv_timeout(Duration::from_secs(10))?;
                    let after = store.first("aut-num", "AS64496", &["TEST".into()])?;
                    let _ = done_tx.send((before, after));
                    Ok(())
                },
            ));
            let lifetime = timeout(Duration::from_secs(3), started_rx).await??;
            pending.abort();
            assert!(pending.await.unwrap_err().is_cancelled());
            assert!(lifetime.upgrade().is_some());

            // The cancelled waiter leaves its worker's snapshot alive, but
            // that snapshot does not prevent a writer publishing a new state.
            let writer = store.clone();
            timeout(
                Duration::from_secs(3),
                tokio::task::spawn_blocking(move || {
                    writer.replace_source("TEST", [record("after")])
                }),
            )
            .await???;
            finish_tx.send(())?;
            let (before, after) = timeout(Duration::from_secs(3), done_rx).await??;
            assert_eq!(before, after);
            assert!(
                after
                    .context("missing original object")?
                    .text
                    .contains("before")
            );
            timeout(Duration::from_secs(3), async {
                while lifetime.upgrade().is_some() {
                    tokio::task::yield_now().await;
                }
            })
            .await?;

            let (text, lifetime) = with_query_view(store.clone(), false, |store| -> Result<_> {
                let object = store
                    .first("aut-num", "AS64496", &["TEST".into()])?
                    .context("missing updated object")?;
                Ok((
                    object.text,
                    store
                        .active_query_view_lifetime()
                        .context("missing snapshot")?,
                ))
            })
            .await??;
            assert!(text.contains("after"));
            // The serialized response can wait for a slow consumer without
            // pinning an obsolete database generation or its freed pages.
            let response = axum::body::Body::from(text);
            assert!(lifetime.upgrade().is_none());
            drop(response);
            Ok::<_, anyhow::Error>(())
        })?;
        Ok(())
    }

    #[tokio::test]
    async fn tcp_and_http_queries_read_committed_snapshots_during_mirror_writes() -> Result<()> {
        use crate::nrtm3::{Kind, Operation};

        let directory = tempfile::tempdir()?;
        let config_file = directory.path().join("irrd.toml");
        std::fs::write(
            &config_file,
            "database = \"registry.redb\"\nsources = [\"TEST\"]\nlisten = \"127.0.0.1:0\"\nmax_connections = 32\nio_timeout_seconds = 5\nmax_snapshot_bytes = 4096\n",
        )?;
        let config = Config::load(&config_file)?;
        let store = Arc::new(Store::open(&config.database)?);
        let object = |text| crate::rpsl::parse(text).map_err(anyhow::Error::msg);
        let old_v4 = object("route: 192.0.2.0/24\norigin: AS64496\nsource: TEST\n")?;
        let new_v4 = object("route: 198.51.100.0/24\norigin: AS64496\nsource: TEST\n")?;
        let old_v6 = object("route6: 2001:db8:1::/48\norigin: AS64496\nsource: TEST\n")?;
        let new_v6 = object("route6: 2001:db8:2::/48\norigin: AS64496\nsource: TEST\n")?;
        let old_asn = object("aut-num: AS64496\nremarks: before\nsource: TEST\n")?;
        let new_asn = object("aut-num: AS64496\nremarks: after\nsource: TEST\n")?;
        let seed = store.clone();
        let initial = vec![
            old_v4.clone(),
            old_v6.clone(),
            old_asn.clone(),
            object("as-set: AS-TEST\nmembers: AS64496\nsource: TEST\n")?,
        ];
        tokio::task::spawn_blocking(move || -> Result<()> {
            seed.replace_source("TEST", initial.into_iter().map(Ok))?;
            seed.apply_nrtm3(
                "TEST",
                (10, 10),
                Some(9),
                [Ok(Operation {
                    kind: Kind::Add,
                    serial: 10,
                    object: old_asn,
                })],
            )?;
            Ok(())
        })
        .await??;

        let tcp = TcpListener::bind("127.0.0.1:0").await?;
        let tcp_address = tcp.local_addr()?;
        let http = TcpListener::bind("127.0.0.1:0").await?;
        let http_address = http.local_addr()?;
        let (tcp_stop, stopped) = watch::channel(false);
        let tcp_store = store.clone();
        let tcp_server = tokio::spawn(async move { serve(tcp, &config, tcp_store, stopped).await });
        let (http_stop, stopped) = tokio::sync::oneshot::channel();
        let http_store = store.clone();
        let http_server = tokio::spawn(async move {
            axum::serve(
                http,
                http_router(http_store, vec!["TEST".into()], Duration::from_secs(5)),
            )
            .with_graceful_shutdown(async {
                let _ = stopped.await;
            })
            .await
        });

        let (entered, ready) = tokio::sync::oneshot::channel();
        let (release, released) = std::sync::mpsc::channel();
        let writer_store = store.clone();
        let writer = tokio::task::spawn_blocking(move || {
            let operations = [
                (Kind::Delete, old_v4),
                (Kind::Add, new_v4),
                (Kind::Delete, old_v6),
                (Kind::Add, new_v6),
                (Kind::Add, new_asn),
            ];
            let mut entered = Some(entered);
            writer_store.apply_nrtm3(
                "TEST",
                (11, 15),
                None,
                operations
                    .into_iter()
                    .enumerate()
                    .map(|(index, (kind, object))| {
                        if index == 1 {
                            // The first deletion is already applied inside the
                            // uncommitted transaction and the service write gate is held.
                            let _ = entered.take().expect("single barrier").send(());
                            released
                                .recv_timeout(Duration::from_secs(15))
                                .map_err(|error| error.to_string())?;
                        }
                        Ok(Operation {
                            kind,
                            serial: 11 + index as u64,
                            object,
                        })
                    }),
            )
        });
        timeout(Duration::from_secs(3), ready).await??;
        assert!(store.query_gate().try_write().is_err());

        async fn check_queries(
            tcp: std::net::SocketAddr,
            http: std::net::SocketAddr,
            updated: bool,
        ) -> Result<()> {
            let v4 = if updated {
                "198.51.100.0/24"
            } else {
                "192.0.2.0/24"
            };
            let v6 = if updated {
                "2001:db8:2::/48"
            } else {
                "2001:db8:1::/48"
            };
            let marker = if updated { "after" } else { "before" };
            let serial = if updated { 15 } else { 10 };
            let cases = [
                ("!gAS64496", v4.to_owned()),
                ("!6AS64496", v6.to_owned()),
                ("!aAS-TEST", format!("{v4} {v6}")),
                ("!iAS-TEST,1", "AS64496".into()),
                (
                    "!maut-num,AS64496",
                    format!("aut-num: AS64496\nremarks: {marker}\nsource: TEST"),
                ),
                ("!jTEST", format!("TEST:Y:0-{serial}")),
            ];
            let mut requests = JoinSet::new();
            for (query, expected) in cases {
                for http_mode in [false, true] {
                    let expected = expected.clone();
                    requests.spawn(async move {
                        let mut socket = TcpStream::connect(if http_mode { http } else { tcp }).await?;
                        let request = if http_mode {
                            let encoded = query.bytes().map(|byte| format!("%{byte:02X}")).collect::<String>();
                            format!("GET /v1/whois/?q={encoded} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
                        } else { format!("{query}\n") };
                        socket.write_all(request.as_bytes()).await?;
                        let mut response = String::new();
                        timeout(Duration::from_secs(3), socket.read_to_string(&mut response)).await??;
                        if http_mode {
                            let (headers, body) = response.split_once("\r\n\r\n").context("malformed HTTP response")?;
                            ensure!(headers.starts_with("HTTP/1.1 200 "), "{query}: {headers}");
                            ensure!(body == expected, "{query}: unexpected HTTP body {body:?}");
                        } else {
                            ensure!(response == frame_irrd(&expected), "{query}: unexpected TCP frame {response:?}");
                        }
                        Ok::<_, anyhow::Error>(())
                    });
                }
            }
            while let Some(result) = requests.join_next().await {
                result??;
            }
            Ok(())
        }

        let during_write = check_queries(tcp_address, http_address, false).await;
        // Always release the barrier before propagating a failed request.
        let _ = release.send(());
        let committed = timeout(Duration::from_secs(3), writer).await??;
        let after_commit = check_queries(tcp_address, http_address, true).await;
        let _ = tcp_stop.send(true);
        let _ = http_stop.send(());
        timeout(Duration::from_secs(3), tcp_server).await???;
        timeout(Duration::from_secs(3), http_server).await???;
        during_write?;
        assert_eq!(committed?, 15);
        after_commit?;
        Ok(())
    }

    #[tokio::test]
    async fn set_limits_fail_without_partial_answers_on_tcp_and_http() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let config_file = directory.path().join("irrd.toml");
        std::fs::write(
            &config_file,
            "database = \"registry.redb\"\nsources = [\"TEST\"]\nlisten = \"127.0.0.1:0\"\nmax_connections = 4\nio_timeout_seconds = 30\nmax_snapshot_bytes = 8388608\n",
        )?;
        let config = Config::load(&config_file)?;
        let store = Arc::new(Store::open(&config.database)?);
        let writer = Arc::clone(&store);
        tokio::task::spawn_blocking(move || -> Result<()> {
            writer.replace_source(
                "TEST",
                [
                    ("AS-LIMIT", crate::sets::MAX_RESULTS),
                    ("AS-OVER", crate::sets::MAX_RESULTS + 1),
                ]
                .into_iter()
                .map(|(name, size)| {
                    let members = (0..size)
                        .map(|n| format!("AS{}", 64512 + n))
                        .collect::<Vec<_>>()
                        .join(",");
                    crate::rpsl::parse_snapshot(&format!(
                        "as-set: {name}\nmembers: {members}\nsource: TEST\n"
                    ))
                    .map_err(anyhow::Error::msg)
                }),
            )?;
            Ok(())
        })
        .await??;
        let tcp = TcpListener::bind("127.0.0.1:0").await?;
        let tcp_address = tcp.local_addr()?;
        let http = TcpListener::bind("127.0.0.1:0").await?;
        let http_address = http.local_addr()?;
        let (tcp_stop, stopped) = watch::channel(false);
        let tcp_store = store.clone();
        let tcp_server = tokio::spawn(async move { serve(tcp, &config, tcp_store, stopped).await });
        let (http_stop, stopped) = tokio::sync::oneshot::channel();
        let http_server = tokio::spawn(async move {
            axum::serve(
                http,
                http_router(store, vec!["TEST".into()], Duration::from_secs(30)),
            )
            .with_graceful_shutdown(async {
                let _ = stopped.await;
            })
            .await
        });
        for (query, encoded, exceeds) in [
            ("!iAS-LIMIT", "%21iAS-LIMIT", false),
            ("!iAS-OVER", "%21iAS-OVER", true),
            ("!iAS-OVER,1", "%21iAS-OVER%2C1", true),
            ("!iAS-LIMIT", "%21iAS-LIMIT", false),
        ] {
            let mut socket = TcpStream::connect(tcp_address).await?;
            socket.write_all(format!("{query}\n").as_bytes()).await?;
            let mut response = String::new();
            timeout(
                Duration::from_secs(40),
                socket.read_to_string(&mut response),
            )
            .await??;
            if exceeds {
                assert_eq!(response, "F Too many results\n", "{query}");
            } else {
                let (status, values) = unframe_http(response, true)?;
                assert_eq!(status, StatusCode::OK);
                assert_eq!(values.split_whitespace().count(), crate::sets::MAX_RESULTS);
            }
            let mut socket = TcpStream::connect(http_address).await?;
            socket.write_all(format!(
                "GET /v1/whois/?q={encoded} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"
            ).as_bytes()).await?;
            let mut response = String::new();
            timeout(
                Duration::from_secs(40),
                socket.read_to_string(&mut response),
            )
            .await??;
            let (headers, body) = response
                .split_once("\r\n\r\n")
                .context("invalid HTTP response")?;
            if exceeds {
                assert!(headers.starts_with("HTTP/1.1 400 "), "{headers}");
                assert_eq!(body, "Too many results");
            } else {
                assert!(headers.starts_with("HTTP/1.1 200 "), "{headers}");
                assert_eq!(body.split_whitespace().count(), crate::sets::MAX_RESULTS);
            }
        }
        tcp_stop.send(true)?;
        let _ = http_stop.send(());
        timeout(Duration::from_secs(3), tcp_server).await???;
        timeout(Duration::from_secs(3), http_server).await???;
        Ok(())
    }

    #[test]
    fn ripe_ip_lookups_require_full_containment_and_apply_class_filters_before_limits() -> Result<()>
    {
        let directory = tempfile::tempdir()?;
        let store = Store::open(&directory.path().join("addresses.redb"))?;
        const MAX_RESULTS: usize = 16;
        let record = |text: &str| crate::rpsl::parse(text).map_err(anyhow::Error::msg);
        let mut records = vec![
            record("inetnum: 192.0.1.254 - 192.0.3.1\nsource: TEST")?,
            record("inetnum: 192.0.2.0 - 192.0.2.254\nsource: TEST")?,
            record("inetnum: 192.0.2.0/24\nsource: TEST")?,
            record("route: 192.0.2.0/24\norigin: AS64496\nsource: TEST")?,
            record("route: 192.0.2.0/25\norigin: AS64496\nsource: TEST")?,
            record("route: 0.0.0.0/0\norigin: AS64496\nsource: TEST")?,
            record("inet6num: 2001:db8::/32\nsource: TEST")?,
            record("inet6num: 2001:db8:1::/48\nsource: TEST")?,
            record("route6: ::/0\norigin: AS64496\nsource: TEST")?,
            record("route6: 2001:db8::1/128\norigin: AS64496\nsource: TEST")?,
            record("route6: 2001:db8::/32\norigin: AS64497\nmnt-by: TEST-MNT\nsource: TEST")?,
            record("inetnum: 198.51.100.0/24\nsource: TEST")?,
        ];
        for offset in 0..=MAX_RESULTS {
            records.push(record(&format!(
                "route: 198.51.100.0/24\norigin: AS{}\nmnt-by: TEST-MNT\nsource: TEST",
                64500 + offset
            ))?);
            records.push(record(&format!(
                "route: 203.0.113.{offset}/32\norigin: AS64497\nsource: TEST"
            ))?);
        }
        store.replace_source("TEST", records.into_iter().map(Ok))?;
        store.replace_source(
            "OTHER",
            [record(
                "route: 192.0.2.0/24\norigin: AS64498\nsource: OTHER",
            )],
        )?;
        let client = Client {
            access: Arc::new(Access {
                sources: vec!["TEST".into(), "OTHER".into()].into(),
                aliases: SourceAliases::from([(
                    "GROUP".into(),
                    vec!["OTHER".into(), "TEST".into()],
                )]),
                defaults: vec!["TEST".into()].into(),
                nrtm3: HashMap::new(),
                settings: Settings {
                    limits: WhoisConfig {
                        max_objects: MAX_RESULTS,
                        ..Default::default()
                    },
                    ..Default::default()
                },
            }),
            include_invalid: false,
            include_scope: false,
            include_suppressed: false,
            peer: "127.0.0.1".parse()?,
        };
        let query = |q| execute_http(q, &store, &client);
        let (status, covering) = query("192.0.2.0/24")?;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(covering.matches("inetnum:").count(), 2);
        assert!(covering.contains("192.0.1.254 - 192.0.3.1"));
        assert!(!covering.contains("192.0.2.254"));
        assert_eq!(covering.matches("route:").count(), 2);
        assert!(covering.contains("0.0.0.0/0"));
        assert!(!covering.contains("/25"));
        assert!(!covering.contains("OTHER"));
        let (_, host) = query("192.0.2.1")?;
        assert_eq!(host.matches("inetnum:").count(), 3);
        assert_eq!(host.matches("route:").count(), 3);
        let (_, group) = query("-s GROUP,TEST -T ROUTE,route6,route 192.0.2.0/24")?;
        assert_eq!(group.matches("route:").count(), 3);
        // Address, then AS number, before the source order.
        assert!(group.find("0.0.0.0/0").unwrap() < group.find("OTHER").unwrap());
        assert!(!group.contains("inetnum:"));

        let (_, v6) = query("2001:0DB8:0::1")?;
        assert_eq!(v6.matches("route6:").count(), 3);
        assert!(v6.contains("2001:db8::1/128"));
        assert!(v6.contains("::/0"));
        assert_eq!(v6.matches("inet6num:").count(), 1);
        assert_eq!(
            query("-T inet6num 2001:db8:1::/48")?
                .1
                .matches("inet6num:")
                .count(),
            2
        );
        assert_eq!(query("-T route6 ::/0")?.1.matches("route6:").count(), 1);
        assert_eq!(
            query("-T route -L 192.0.2.1")?.1.matches("route:").count(),
            3
        );
        for miss in [
            "-T inetnum -L 192.0.2.1",
            "-T route6 -x 192.0.2.0/24",
            "-T inetnum 2001:db8::1",
            "-T unknown 192.0.2.1",
            "-T role TEST-MNT",
        ] {
            assert_eq!(query(miss)?.0, StatusCode::NO_CONTENT, "{miss}");
        }
        for invalid in [
            "-T",
            "-T ,route 192.0.2.1",
            "-T route, 192.0.2.1",
            "-T route !v",
        ] {
            assert_eq!(query(invalid)?.0, StatusCode::BAD_REQUEST, "{invalid}");
        }
        for broad in ["198.51.100.1", "-i origin AS64497", "-i mnt-by TEST-MNT"] {
            assert_eq!(
                query(broad)?,
                (StatusCode::BAD_REQUEST, "Too many results".into())
            );
        }
        // Origin lists carry only ASNs and keep the larger set-member bound.
        assert_eq!(
            query("!r198.51.100.0/24,o")?.1.split(' ').count(),
            MAX_RESULTS + 1
        );
        assert_eq!(
            query("-T inetnum 198.51.100.1")?.1,
            "inetnum: 198.51.100.0/24\nsource: TEST"
        );
        for narrow in [
            "-T route6 -i origin AS64497",
            "-T route6 -i MNT-BY test-mnt",
        ] {
            assert_eq!(
                query(narrow)?.1,
                "route6: 2001:db8::/32\norigin: AS64497\nmnt-by: TEST-MNT\nsource: TEST"
            );
        }
        Ok(())
    }

    #[test]
    fn default_limits_return_thousands_of_objects_for_every_search_form() -> Result<()> {
        const ROUTES: usize = 5000; // Above the fixed GraphQL candidate limit.
        let directory = tempfile::tempdir()?;
        let store = Store::open(&directory.path().join("many.redb"))?;
        store.replace_source(
            "TEST",
            (0..ROUTES).map(|index| {
                crate::rpsl::parse(&format!(
                    "route: 10.{}.{}.0/24\norigin: AS64496\nmnt-by: MANY-MNT\nremarks: {}\nsource: TEST\n",
                    index / 256,
                    index % 256,
                    "x".repeat(500)
                ))
                .map_err(anyhow::Error::msg)
            }),
        )?;
        let access = |max_objects| Client {
            access: Arc::new(Access {
                sources: vec!["TEST".into()].into(),
                aliases: SourceAliases::new(),
                defaults: vec!["TEST".into()].into(),
                nrtm3: HashMap::new(),
                settings: Settings {
                    limits: WhoisConfig {
                        max_objects,
                        ..Default::default()
                    },
                    ..Default::default()
                },
            }),
            include_invalid: false,
            include_scope: false,
            include_suppressed: false,
            peer: IpAddr::V4(Ipv4Addr::LOCALHOST),
        };
        let run = |query, client: &Client| {
            crate::storage::QueryControl::with_objects(
                Duration::from_secs(60),
                client.access.settings.limits.max_object_bytes,
                &store.replies,
                client.peer,
            )
            .run(|| execute_http(query, &store, client))
        };
        let default = access(WhoisConfig::default().max_objects);
        let exact = access(ROUTES);
        let short = access(ROUTES - 1);
        for query in [
            "!oMANY-MNT",
            "!r10.0.0.0/8,M",
            "-M 10.0.0.0/8",
            "-i origin AS64496",
            "-T route -i mnt-by MANY-MNT",
            "-T route,route6 -i origin AS64496",
        ] {
            for client in [&default, &exact] {
                let (status, body) = run(query, client)?;
                assert_eq!(status, StatusCode::OK, "{query}");
                assert_eq!(body.matches("route: ").count(), ROUTES, "{query}");
            }
            // One object over the budget fails whole, never truncated.
            assert_eq!(
                run(query, &short)?,
                (StatusCode::BAD_REQUEST, "Too many results".into()),
                "{query}"
            );
        }
        Ok(())
    }

    /// 2,000 routes in a reply of about 2 MiB, and room for one such lookup.
    fn crowded_store(directory: &std::path::Path) -> Result<Arc<Store>> {
        let store = Store::open(&directory.join("registry.redb"))?
            .with_replies(crate::storage::Replies::new(4 * 1024 * 1024, None));
        store.replace_source(
            "TEST",
            (0..2000).map(|index| {
                crate::rpsl::parse(&format!(
                    "route: 10.{}.{}.0/24\norigin: AS64496\nremarks: {}\nsource: TEST\n",
                    index / 256,
                    index % 256,
                    "x".repeat(1000)
                ))
                .map_err(anyhow::Error::msg)
            }),
        )?;
        Ok(Arc::new(store))
    }

    #[tokio::test]
    async fn only_replies_with_objects_count_against_their_share() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let store = Arc::new(Store::open_compact(
            &directory.path().join("registry.redb"),
        )?);
        let members: Vec<_> = (0..30_000).map(|n| format!("AS{}", 100_000 + n)).collect();
        let set = format!(
            "as-set: AS-LONG\nmembers: {}\nsource: TEST\n",
            members.join(",")
        );
        store.replace_source(
            "TEST",
            [crate::rpsl::parse_snapshot(&set).map_err(anyhow::Error::msg)],
        )?;
        let sources: Arc<[String]> = vec!["TEST".into()].into();
        let client = Client {
            access: Arc::new(Access {
                sources: sources.clone(),
                aliases: Default::default(),
                defaults: sources.clone(),
                nrtm3: HashMap::new(),
                settings: Default::default(),
            }),
            peer: IpAddr::V4(Ipv4Addr::LOCALHOST),
            include_invalid: false,
            include_scope: false,
            include_suppressed: false,
        };
        let slots = Arc::new(Semaphore::new(1));
        for (line, objects) in [
            ("!iAS-LONG", false),
            ("AS-LONG", true),
            ("!mas-set,AS-LONG", true),
        ] {
            let query = parse_query(format!("{line}\n").as_bytes()).unwrap();
            let permit = admit(&slots, &mut HashMap::new(), client.peer, None, 1).unwrap();
            let time = Duration::from_secs(60);
            let (reply, _permit, _control) = lookup(
                query,
                store.clone(),
                sources.clone(),
                Arc::from([]),
                client.clone(),
                time,
                permit,
            )
            .await
            .unwrap();
            let held = if objects { reply.len() } else { 0 };
            assert!(reply.len() > 256 * 1024, "{line}: {}", reply.len());
            assert_eq!(store.replies.used(), reply.len(), "{line}");
            assert_eq!(store.replies.objects(), held, "{line}");
        }
        Ok(())
    }

    #[tokio::test]
    async fn an_unread_reply_holds_its_memory_and_small_queries_still_run() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let store = crowded_store(directory.path())?;
        let file = directory.path().join("irrd.toml");
        std::fs::write(
            &file,
            "database=\"registry.redb\"\nsources=[\"TEST\"]\nlisten=\"127.0.0.1:0\"\nmax_connections=8\nio_timeout_seconds=20\nmax_snapshot_bytes=4096\n",
        )?;
        let config = Config::load(&file)?;
        let listener = listen(config.listen)?;
        let address = listener.local_addr()?;
        let (stop, stopped) = watch::channel(false);
        let served = store.clone();
        let server = tokio::spawn(async move { serve(listener, &config, served, stopped).await });
        let ask = |query: &'static [u8]| async move {
            let mut socket = TcpStream::connect(address).await?;
            socket.write_all(query).await?;
            Ok::<_, anyhow::Error>(socket)
        };
        let read = |mut socket: TcpStream| async move {
            let mut reply = String::new();
            timeout(Duration::from_secs(10), socket.read_to_string(&mut reply)).await??;
            Ok::<_, anyhow::Error>(reply)
        };
        let unread = ask(b"!r10.0.0.0/8,M\n").await?;
        // Its first byte shows that collecting is over.
        unread.readable().await?;
        let held = store.replies.used();
        assert!((2_000_000..2_200_000).contains(&held), "{held}");
        assert_eq!(
            read(ask(b"!r10.0.0.0/8,M\n").await?).await?,
            "F Large query capacity busy; retry later\n"
        );
        assert_eq!(
            read(ask(b"-M 10.0.0.0/8\n").await?).await?,
            "%% ERROR: Large query capacity busy; retry later\n\n\n"
        );
        assert!(
            read(ask(b"!r10.0.0.0/24,o\n").await?)
                .await?
                .contains("AS64496")
        );
        let complete = read(unread).await?;
        assert_eq!(complete.matches("route: ").count(), 2000);
        assert_eq!(complete.len(), held);
        timeout(Duration::from_secs(5), async {
            while store.replies.used() != 0 {
                sleep(Duration::from_millis(5)).await;
            }
        })
        .await?;
        assert_eq!(read(ask(b"!r10.0.0.0/8,M\n").await?).await?, complete);
        stop.send(true)?;
        timeout(Duration::from_secs(5), server).await??
    }

    #[tokio::test]
    async fn an_http_reply_is_reserved_until_its_body_is_gone() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let store = crowded_store(directory.path())?;
        let state = HttpWhois {
            client: Client {
                access: Arc::new(Access {
                    sources: vec!["TEST".into()].into(),
                    aliases: SourceAliases::new(),
                    defaults: vec!["TEST".into()].into(),
                    nrtm3: HashMap::new(),
                    settings: Settings::default(),
                }),
                include_invalid: false,
                include_scope: false,
                include_suppressed: false,
                peer: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            },
            store: store.clone(),
            slots: Arc::new(Semaphore::new(MAX_HTTP_LOOKUPS)),
            deadline: Duration::from_secs(20),
        };
        let get = || {
            let request = Request::builder()
                .uri("/v1/whois/?q=-M%2010.0.0.0/8")
                .body(axum::body::Body::empty())
                .unwrap();
            http_query(State(state.clone()), request)
        };
        let response = get().await;
        assert_eq!(response.status(), StatusCode::OK);
        assert!(store.replies.used() > 2_000_000);
        assert_eq!(get().await.status(), StatusCode::SERVICE_UNAVAILABLE);
        let body = axum::body::to_bytes(response.into_body(), usize::MAX).await?;
        assert!(store.replies.used() > 2_000_000);
        drop(body);
        assert_eq!(store.replies.used(), 0);
        assert_eq!(get().await.status(), StatusCode::OK);
        Ok(())
    }

    #[test]
    fn sorting_reserves_a_second_copy_and_minds_the_deadline() {
        let route = |index: usize| {
            crate::rpsl::parse(&format!(
                "route: 10.0.{index}.0/24\norigin: AS1\nremarks: {}\nsource: TEST\n",
                "x".repeat(6000)
            ))
            .unwrap()
        };
        let objects: Vec<_> = (0..250).map(route).collect();
        let reversed: Vec<_> = objects.iter().rev().cloned().collect();
        // Room for one copy of these 1.5 MB with their keys, but not for two.
        let pool = Arc::new(crate::storage::Replies::new(2 * 1024 * 1024, None));
        let control = || {
            crate::storage::QueryControl::with_objects(
                Duration::from_secs(60),
                WhoisConfig::default().max_object_bytes,
                &pool,
                IpAddr::V4(Ipv4Addr::LOCALHOST),
            )
        };
        let sorted = frame_objects(objects.clone(), false, None).unwrap();
        let frame = |objects: Vec<_>| control().run(|| frame_objects(objects, false, None));
        assert!(frame(objects).unwrap() == sorted);
        assert!(
            frame(reversed.clone())
                .map(|reply| reply.len())
                .unwrap_err()
                .is::<crate::storage::QueryMaterializationLimit>()
        );
        assert!(frame_objects(reversed.clone(), false, None).unwrap() == sorted);
        let mut reply = Reply::new(None, usize::MAX, None);
        reversed
            .into_iter()
            .try_for_each(|object| reply.push(object))
            .unwrap();
        // The deadline passes between the last object and the sorting.
        let late = control();
        let cancel = late.cancel_on_drop();
        let result = late.run(|| {
            drop(cancel);
            reply.finish(false).map(|reply| reply.len())
        });
        assert!(
            result
                .unwrap_err()
                .is::<crate::storage::QueryDeadlineExceeded>()
        );
    }

    #[test]
    fn rendered_bytes_are_reserved_besides_the_objects() {
        let objects: Vec<_> = (0..3000)
            .map(|index| {
                crate::rpsl::parse(&format!(
                    "aut-num: AS{index}\nremarks: {}\nsource: TEST\n",
                    "x".repeat(400)
                ))
                .unwrap()
            })
            .collect();
        let sets = [crate::rpsl::parse_snapshot(&format!(
            "as-set: AS-LONG\nmembers: {}AS1\nsource: TEST\n",
            "AS4200000000,".repeat(30_000)
        ))
        .unwrap()];
        let pool = Arc::new(crate::storage::Replies::new(1024 * 1024, None));
        let refused = |work: &dyn Fn() -> Result<String>| {
            crate::storage::QueryControl::with_objects(
                Duration::from_secs(60),
                WhoisConfig::default().max_object_bytes,
                &pool,
                IpAddr::V4(Ipv4Addr::LOCALHOST),
            )
            .run(work)
            .map(|reply| reply.len())
            .unwrap_err()
            .is::<crate::storage::QueryMaterializationLimit>()
        };
        assert!(refused(&|| frame_objects(objects.clone(), true, None)));
        assert!(refused(&|| frame_key_fields(&sets, usize::MAX)));
    }

    #[test]
    fn ripe_allocations_and_routes_share_a_materialization_budget() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let store = Store::open(&directory.path().join("bounds.redb"))?;
        let notes = "x".repeat(crate::storage::MAX_QUERY_OBJECT_BYTES / 2);
        let records = [
            "route: 192.0.2.0/24\norigin: AS64496",
            "inetnum: 192.0.2.0/24",
        ]
        .map(|prefix| {
            let text = format!("{prefix}\nremarks: {notes}\nsource: TEST\n");
            crate::rpsl::parse_snapshot(&text).map_err(anyhow::Error::msg)
        });
        store.replace_source("TEST", records)?;
        let search = |classes: &[String]| {
            store.covering_resources("route", "192.0.2.1/32", &["TEST".into()], classes, 17)
        };
        assert!(
            search(&[])
                .unwrap_err()
                .is::<crate::storage::QueryMaterializationLimit>()
        );
        assert_eq!(search(&["route".into()])?.len(), 1);
        assert_eq!(search(&["inetnum".into()])?.len(), 1);
        Ok(())
    }

    #[tokio::test]
    async fn ripe_class_selection_applies_once_on_persistent_tcp_and_preserves_acl() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let file = directory.path().join("session.toml");
        std::fs::write(
            &file,
            "database=\"registry.redb\"\nsources=[\"TEST\"]\nlisten=\"127.0.0.1:0\"\nmax_connections=8\nio_timeout_seconds=2\nmax_snapshot_bytes=4096\n",
        )?;
        let config = Config::load(&file)?;
        let store = Arc::new(Store::open(&config.database)?);
        let route = "route: 192.0.2.0/24\norigin: AS64496\nsource: TEST";
        let allocation = "inetnum: 192.0.2.0/24\nsource: TEST";
        let maintainer = "mntner: TEST-MNT\nauth: BCRYPT-PW private\n+ secret\nsource: TEST";
        store.replace_source(
            "TEST",
            [route, allocation, maintainer]
                .map(|text| crate::rpsl::parse(text).map_err(anyhow::Error::msg)),
        )?;
        let listener = TcpListener::bind(config.listen).await?;
        let address = listener.local_addr()?;
        let (stop, stopped) = watch::channel(false);
        let server = tokio::spawn(async move { serve(listener, &config, store, stopped).await });
        let mut socket = TcpStream::connect(address).await?;
        socket.write_all(
            b"-k -T route 192.0.2.1\n192.0.2.1\n-T inetnum\n192.0.2.0/24\n-T mntner TEST-MNT\n-T route -g TEST:3:1-LAST\n!q\n"
        ).await?;
        let mut body = String::new();
        timeout(Duration::from_secs(3), socket.read_to_string(&mut body)).await??;
        assert_eq!(
            body,
            format!(
                "{route}\n\n\n{route}\n\n{allocation}\n\n\n{NO_ENTRIES}{route}\n\n{allocation}\n\n\nmntner: TEST-MNT\nsource: TEST\n\n\n%% ERROR: Access denied\n\n\n"
            )
        );
        stop.send(true)?;
        timeout(Duration::from_secs(3), server).await???;
        Ok(())
    }

    #[test]
    fn whois_rpki_annotations_are_fresh_report_only_and_never_replicated() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let store = Store::open(&directory.path().join("rpki.redb"))?.with_rpki(true);
        let route = crate::rpsl::parse(
            "route: 192.0.2.0/25\norigin: AS64497\nrpki-ov-state: forged-valid\nsource: TEST\n",
        )
        .map_err(anyhow::Error::msg)?;
        store.replace_source(
            "TEST",
            [
                Ok(route.clone()),
                crate::rpsl::parse("route6: 2001:db8::/32\norigin: AS64496\nsource: TEST\n")
                    .map_err(anyhow::Error::msg),
            ],
        )?;
        let file = directory.path().join("roas.json");
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)?
            .as_secs();
        std::fs::write(
            &file,
            serde_json::to_vec(&serde_json::json!({"metadata":{"generated":now},"roas":[
                {"prefix":"192.0.2.0/24","asn":64496,"maxLength":24,"ta":"test"},
                {"prefix":"2001:db8::/32","asn":64496,"maxLength":48,"ta":"test"}
            ]}))?,
        )?;
        let cfg: crate::rpki::Config =
            toml::from_str(&format!("export = {:?}", file.to_str().unwrap()))?;
        store.publish_rpki(Some(Arc::new(crate::rpki::read_snapshot(&cfg)?)));
        let client = Client {
            access: Arc::new(Access {
                sources: vec!["TEST".into()].into(),
                aliases: SourceAliases::new(),
                defaults: vec!["TEST".into()].into(),
                nrtm3: HashMap::new(),
                settings: Default::default(),
            }),
            include_invalid: false,
            include_scope: false,
            include_suppressed: false,
            peer: "127.0.0.1".parse()?,
        };
        for query in [
            "!mroute,192.0.2.0/25AS64497",
            "!r192.0.2.0/25",
            "-x 192.0.2.0/25",
            "192.0.2.1",
            "-T route 192.0.2.0/25",
            "-T route -i origin AS64497",
            "192.0.2.0/25AS64497",
        ] {
            let (_, body) = execute_http(query, &store, &client)?;
            assert!(body.contains("rpki-ov-state:  invalid"), "{query}: {body}");
            assert!(!body.contains("forged-valid"));
            assert_eq!(body.matches("rpki-ov-state:").count(), 1);
        }
        let (_, body) = execute_http("!mroute6,2001:DB8::/32AS64496", &store, &client)?;
        assert!(body.contains("rpki-ov-state:  valid"));
        let (_, prefixes) = execute_http("!gAS64497", &store, &client)?;
        assert_eq!(prefixes, "192.0.2.0/25"); // Report-only: invalid routes still participate.
        let store = store.with_rpki_excluded(["TEST".into()].into());
        let (_, body) = execute_http("!r192.0.2.0/25", &store, &client)?;
        assert!(body.contains("rpki-ov-state:  not_found # No ROAs found"));
        let store = store.with_rpki_excluded(HashSet::new());
        store.apply_nrtm3(
            "TEST",
            (1, 1),
            Some(0),
            [Ok(crate::nrtm3::Operation {
                kind: crate::nrtm3::Kind::Add,
                serial: 1,
                object: route,
            })],
        )?;
        let replication = execute(
            Query::Nrtm3 {
                source: "TEST".into(),
                version: 3,
                start: 1,
                end: Some(1),
            },
            &store,
            &["TEST".into()],
            &[],
            &client,
        )?;
        assert!(!replication.contains("rpki-ov-state"));
        store.publish_rpki(None);
        let (_, body) = execute_http("!mroute,192.0.2.0/25AS64497", &store, &client)?;
        assert!(!body.contains("rpki-ov-state"));
        assert!(body.contains("192.0.2.0/25"));
        // An exemption needs no validator snapshot.
        let store = store.with_rpki_excluded(["TEST".into()].into());
        let (_, body) = execute_http("!r192.0.2.0/25", &store, &client)?;
        assert!(body.contains("rpki-ov-state:  not_found"));
        Ok(())
    }

    #[test]
    fn http_unframing_reuses_the_payload_and_rejects_bad_byte_envelopes() -> Result<()> {
        for (frame, irrd, expected) in [
            ("A6\ncafé\nC\n", true, "café"),
            (
                "aut-num: AS64496\nsource: TEST\n\n\n",
                false,
                "aut-num: AS64496\nsource: TEST",
            ),
        ] {
            let frame = frame.to_owned();
            let allocation = frame.as_ptr();
            let (status, body) = unframe_http(frame, irrd)?;
            assert_eq!(status, StatusCode::OK);
            assert_eq!(body, expected);
            assert_eq!(body.as_ptr(), allocation);
        }
        for malformed in [
            "A5\ncafé\nC\n",
            "A6\ncafé\nD\n",
            "A6\ncafé\nC",
            "Ax\ncafé\nC\n",
        ] {
            assert!(unframe_http(malformed.into(), true).is_err());
        }
        for (frame, irrd) in [
            ("D\n", true),
            (
                "%  No entries found for the selected source(s).\n\n\n",
                false,
            ),
        ] {
            assert_eq!(
                unframe_http(frame.into(), irrd)?,
                (StatusCode::NO_CONTENT, String::new())
            );
        }
        Ok(())
    }

    #[test]
    fn public_record_framing_preserves_line_endings_bytes_and_redaction() {
        for ending in ["", "\n", "\n\n", "\r\n", "\r\n\r\n"] {
            let object = crate::rpsl::Object {
                source: "TEST".into(),
                class: "mntner".into(),
                key: "TEST-MNT".into(),
                text: format!(
                    "mntner: TEST-MNT\nremarks: café\rinside\nauth: BCRYPT-PW private\n+ private fold\nremarks: public\nsource: TEST{ending}"
                ),
            };
            let body = "mntner: TEST-MNT\nremarks: café\rinside\nremarks: public\nsource: TEST";
            // `lines()` removes one final newline, retaining additional blank lines.
            let suffix = if matches!(ending, "\n\n" | "\r\n\r\n") {
                "\n"
            } else {
                ""
            };
            let expected = format!("{body}{suffix}");
            assert_eq!(normalized_public_text(&object), expected);
            for objects in [vec![object.clone()], vec![object.clone(), object]] {
                let expected = vec![expected.as_str(); objects.len()].join("\n\n");
                assert_eq!(
                    frame_objects(objects.clone(), true, None).unwrap(),
                    format!("A{}\n{expected}\nC\n", expected.len() + 1)
                );
                assert_eq!(
                    frame_objects(objects, false, None).unwrap(),
                    format!("{expected}\n\n\n")
                );
            }
        }
        let object = crate::rpsl::parse("aut-num: AS64496\nsource: TEST\n").unwrap();
        assert_eq!(
            frame_objects(vec![object], true, None).unwrap(),
            "A30\naut-num: AS64496\nsource: TEST\nC\n"
        );
    }

    #[test]
    fn key_fields_templates_and_json_status_follow_the_reference_layout() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let store = Store::open(&directory.path().join("fields.redb"))?;
        let record = |text: &str| crate::rpsl::parse(text).map_err(anyhow::Error::msg);
        let route = "route: 192.0.2.0/24\ndescr: Long\norigin: AS64496\nmnt-by: DEMO-MNT\n";
        store.replace_source(
            "TEST",
            [
                record(&format!("{route}source: TEST"))?,
                record("route6: 2001:DB8::/32\norigin: as64496\nmnt-by: DEMO-MNT\nsource: TEST")?,
                record("route-set: RS-DEMO\nmembers: 192.0.2.0/24, # comment\n+ rs-other\nmp-members: 2001:db8::/32\ndescr: members: hidden\nsource: TEST")?,
                record("person: Demo Name\nnic-hdl: DEMO-TEST\nsource: TEST")?,
                record("domain: 2.0.192.in-addr.arpa\nsource: TEST")?,
                record("mntner: DEMO-MNT\nauth: BCRYPT-PW private\nsource: TEST")?,
                record("mntner: Example-MNT\nauth: BCRYPT-PW private\nsource: TEST")?,
                record("role: Demo Role\nnic-hdl: Role-Test\nsource: TEST")?,
                record("inet-rtr: rtr1.example.net\nsource: TEST")?,
                record("as-set: AS64496:as-Demo\nsource: TEST")?,
            ]
            .map(Ok),
        )?;
        store.replace_source("OTHER", [record(&format!("{route}source: OTHER"))])?;
        store.apply_nrtm3(
            "OTHER",
            (7, 7),
            Some(6),
            [Ok(crate::nrtm3::Operation {
                kind: crate::nrtm3::Kind::Add,
                serial: 7,
                object: record(&format!("{route}source: OTHER"))?,
            })],
        )?;
        let sources = vec!["TEST".to_owned(), "OTHER".to_owned()];
        let aliases = SourceAliases::from([("GROUP".into(), vec!["OTHER".into()])]);
        let client = Client {
            access: Arc::new(Access {
                defaults: sources.clone().into(),
                sources: sources.into(),
                aliases,
                nrtm3: HashMap::new(),
                settings: Settings {
                    authoritative: Arc::new(["TEST".to_owned()].into()),
                    class_filters: Arc::new([("OTHER".to_owned(), vec!["route".into()])].into()),
                    ..Default::default()
                },
            }),
            include_invalid: false,
            include_scope: false,
            include_suppressed: false,
            peer: IpAddr::V4(Ipv4Addr::LOCALHOST),
        };
        let query = |q| execute_http(q, &store, &client);
        let v4 = "route: 192.0.2.0/24\norigin: AS64496";
        let v6 = "route6: 2001:db8::/32\norigin: AS64496";
        for (line, expected) in [
            // The same route in a second source adds nothing.
            ("-K -x 192.0.2.0/24", v4.to_owned()),
            ("-K 192.0.2.1", v4.to_owned()),
            ("-K -i origin AS64496", format!("{v4}\n\n{v6}")),
            ("-K -T route6 -i mnt-by DEMO-MNT", v6.to_owned()),
            (
                "-K RS-DEMO",
                "route-set: RS-DEMO\nmembers: 192.0.2.0/24\nmembers: RS-OTHER\nmp-members: 2001:db8::/32".to_owned(),
            ),
            ("-s TEST -K DEMO-TEST", "nic-hdl: DEMO-TEST".to_owned()),
            ("-K -T mntner DEMO-MNT", "mntner: DEMO-MNT".to_owned()),
            // IRRd uppercases these names in parsed_data, which -K prints.
            ("-K -T mntner example-mnt", "mntner: EXAMPLE-MNT".to_owned()),
            ("-K role-test", "nic-hdl: ROLE-TEST".to_owned()),
            (
                "-K -T inet-rtr rtr1.example.net",
                "inet-rtr: RTR1.EXAMPLE.NET".to_owned(),
            ),
            ("-K as64496:as-demo", "as-set: AS64496:AS-DEMO".to_owned()),
            (
                "-K -T domain 2.0.192.in-addr.arpa",
                "domain: 2.0.192.in-addr.arpa".to_owned(),
            ),
        ] {
            assert_eq!(query(line)?, (StatusCode::OK, expected), "{line}");
        }
        assert_eq!(query("-K AS-MISSING")?.0, StatusCode::NO_CONTENT);
        assert_eq!(query("-K !gAS64496")?.0, StatusCode::BAD_REQUEST);
        assert!(
            frame_key_fields(&store.exact("RS-DEMO", &["TEST".into()], 2)?, 60)
                .unwrap_err()
                .is::<crate::storage::QueryMaterializationLimit>()
        );

        let template = [
            "route:          [mandatory]  [single]    [primary/look-up key]",
            "descr:          [optional]   [multiple]  []",
            "origin:         [mandatory]  [single]    [primary key]",
            "holes:          [optional]   [multiple]  []",
            "member-of:      [optional]   [multiple]  [look-up key, weak references route-set]",
            "inject:         [optional]   [multiple]  []",
            "aggr-bndry:     [optional]   [single]    []",
            "aggr-mtd:       [optional]   [single]    []",
            "export-comps:   [optional]   [single]    []",
            "components:     [optional]   [single]    []",
            "admin-c:        [optional]   [multiple]  [look-up key, strong references role/person]",
            "tech-c:         [optional]   [multiple]  [look-up key, strong references role/person]",
            "geoidx:         [optional]   [multiple]  []",
            "roa-uri:        [optional]   [single]    []",
            "remarks:        [optional]   [multiple]  []",
            "notify:         [optional]   [multiple]  []",
            "mnt-by:         [mandatory]  [multiple]  [look-up key, strong references mntner]",
            "changed:        [optional]   [multiple]  []",
            "source:         [mandatory]  [single]    []",
        ]
        .join("\n");
        assert_eq!(
            query("-t route")?,
            (StatusCode::OK, format!("{template}\n"))
        );
        assert_eq!(
            execute(
                Query::Template("route".into()),
                &store,
                &["TEST".into()],
                &[],
                &client
            )?,
            format!("{template}\n\n\n\n")
        );
        assert_eq!(
            query("-t poem")?,
            (StatusCode::BAD_REQUEST, "Unknown object class: poem".into())
        );

        let (_, status) = query("!Jgroup,other,TEST,missing,other")?;
        assert!(
            status.starts_with("{\n    \"OTHER\": {\n        \"source_type\": \"regular\",\n"),
            "{status}"
        );
        let positions = ["OTHER", "TEST", "GROUP", "MISSING"]
            .map(|name| status.find(&format!("\n    \"{name}\": {{")).unwrap());
        assert!(positions.is_sorted());
        let status: serde_json::Value = serde_json::from_str(&status)?;
        assert_eq!(
            status["GROUP"]["aliased_sources"],
            serde_json::json!(["OTHER"])
        );
        assert_eq!(
            status["MISSING"],
            serde_json::json!({"error": "Unknown source"})
        );
        assert_eq!(status["TEST"]["authoritative"], true);
        assert_eq!(
            status["TEST"]["object_class_filter"],
            serde_json::Value::Null
        );
        let other = &status["OTHER"];
        assert_eq!(other["object_class_filter"], serde_json::json!(["route"]));
        assert_eq!(other["serial_newest_mirror"], 7);
        assert_eq!(other["serial_oldest_journal"], 7);
        assert_eq!(other["synchronised_serials"], true);
        assert!(other["last_update"].is_null());
        let all: serde_json::Value = serde_json::from_str(&query("!J-*")?.1)?;
        assert_eq!(all.as_object().unwrap().len(), 3);
        let unnamed = "{\n    \"\": {\n        \"error\": \"Unknown source\"\n    }\n}";
        assert_eq!(query("!J")?, (StatusCode::OK, unnamed.into()));
        assert_eq!(query("!jTEST,")?.0, StatusCode::BAD_REQUEST);
        Ok(())
    }

    #[test]
    fn json_status_reports_no_rov_filter_for_an_excluded_source() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let store = Store::open(&directory.path().join("excluded.redb"))?
            .with_rpki_filter(true)
            .with_rpki_excluded(["LAB".into()].into());
        let sources = vec!["TEST".to_owned(), "LAB".to_owned()];
        let client = Client {
            access: Arc::new(Access {
                defaults: sources.clone().into(),
                sources: sources.into(),
                aliases: SourceAliases::new(),
                nrtm3: HashMap::new(),
                settings: Default::default(),
            }),
            include_invalid: false,
            include_scope: false,
            include_suppressed: false,
            peer: IpAddr::V4(Ipv4Addr::LOCALHOST),
        };
        let (_, status) = execute_http("!JTEST,LAB", &store, &client)?;
        let status: serde_json::Value = serde_json::from_str(&status)?;
        assert_eq!(status["TEST"]["rpki_rov_filter"], true);
        assert_eq!(status["LAB"]["rpki_rov_filter"], false);
        Ok(())
    }

    #[test]
    fn missing_parameters_use_the_reference_error_text() {
        let message = |command: &str| match session_command(command) {
            Some(SessionCommand::MissingParameter(message)) => Some(message),
            _ => None,
        };
        for command in ["!a", "!a4", "!a6"] {
            assert_eq!(
                message(command).unwrap(),
                "Missing required set name for A query"
            );
        }
        for name in "tg6ijmnors".chars() {
            assert_eq!(
                message(&format!("!{name}")).unwrap(),
                format!("Missing parameter for {name} query")
            );
        }
        for command in ["!e", "!v", "!!", "!aAS-DEMO", "!gAS1", "!z", "a"] {
            assert_eq!(message(command), None, "{command}");
        }
    }

    #[test]
    fn accept_errors_distinguish_lost_connections_from_resource_shortages() {
        use std::io::{Error, ErrorKind};
        for kind in [
            ErrorKind::ConnectionAborted,
            ErrorKind::ConnectionReset,
            ErrorKind::Interrupted,
        ] {
            assert!(lost_connection(&kind.into()));
        }
        // EMFILE, ENFILE, ENOBUFS and ENOMEM need a pause before retrying.
        for code in [24, 23, 105, 12] {
            assert!(!lost_connection(&Error::from_raw_os_error(code)));
        }
    }

    #[test]
    fn peer_limit_groups_an_ipv6_subnet_and_counts_rejections() {
        let slots = Arc::new(Semaphore::new(4));
        let mut peers = HashMap::new();
        let ip = |text: &str| text.parse::<IpAddr>().unwrap();
        assert_eq!(limit_key(ip("2001:db8:1:2:3::4")), ip("2001:db8:1:2::"));
        assert_eq!(limit_key(ip("::ffff:192.0.2.1")), ip("192.0.2.1"));
        let per_ip = REJECTED_PER_IP.load(Ordering::Relaxed);
        let _held = admit(&slots, &mut peers, ip("2001:db8:1:2::1"), Some(1), 4).unwrap();
        // Rotating within the /64 does not obtain another slot.
        assert!(admit(&slots, &mut peers, ip("2001:db8:1:2:ffff::9"), Some(1), 4).is_none());
        assert!(REJECTED_PER_IP.load(Ordering::Relaxed) > per_ip);
        assert!(admit(&slots, &mut peers, ip("2001:db8:1:3::1"), Some(1), 4).is_some());
    }

    #[test]
    fn peer_limit_counts_mapped_addresses_and_releases_after_lookup() {
        let slots = Arc::new(Semaphore::new(2));
        let mut peers = HashMap::new();
        let localhost = "127.0.0.1".parse().unwrap();
        let mapped = "::ffff:127.0.0.1".parse().unwrap();
        let other = "127.0.0.2".parse().unwrap();
        let first = admit(&slots, &mut peers, localhost, Some(1), 2).unwrap();
        assert!(admit(&slots, &mut peers, mapped, Some(1), 2).is_none());
        let second = admit(&slots, &mut peers, other, Some(1), 2).unwrap();
        assert!(admit(&slots, &mut peers, localhost, None, 2).is_none());
        assert!(admit(&slots, &mut peers, "127.0.0.3".parse().unwrap(), Some(1), 2).is_none());
        drop((first, second));
        assert!(admit(&slots, &mut peers, mapped, Some(1), 2).is_some());
        assert!(admit(&slots, &mut peers, "127.0.0.3".parse().unwrap(), Some(1), 2).is_some());
        assert!(peers.len() <= 2);
    }

    #[test]
    fn a_changed_peer_limit_counts_the_sessions_already_open() {
        let slots = Arc::new(Semaphore::new(8));
        let mut peers = HashMap::new();
        let ip: IpAddr = "192.0.2.1".parse().unwrap();
        let mut admit = |limit| admit(&slots, &mut peers, ip, Some(limit), 8);
        let held = [admit(2).unwrap(), admit(2).unwrap()];
        // As after a reload: the same, a raised and a lowered limit.
        assert!(admit(2).is_none());
        let third = admit(3).unwrap();
        assert!(admit(3).is_none());
        drop(third);
        assert!(admit(1).is_none());
        drop(held);
        assert!(admit(1).is_some());
    }

    #[test]
    fn parses_one_bounded_line_and_normalises_legacy_route_keys() {
        assert_eq!(
            parse_query(b"as64496\r\n"),
            Some(Query::Text {
                value: "AS64496".into(),
                flags: LineFlags::default()
            })
        );
        assert_eq!(
            parse_query(b"!mroute6,::/0-as64496\n"),
            Some(Query::Object {
                class: "route6".into(),
                key: "::/0AS64496".into(),
            })
        );
        assert_eq!(parse_query(b"!v\n"), Some(Query::Version));
        assert_eq!(
            parse_query("!mperson,nóć@example.net\r\n".as_bytes()),
            Some(Query::Object {
                class: "person".into(),
                key: "NÓĆ@EXAMPLE.NET".into()
            })
        );
        assert_eq!(
            parse_query(b"!6as1.0\n"),
            Some(Query::Origin {
                class: "route6",
                origin: "AS65536".into(),
            })
        );
        assert_eq!(frame_irrd("é"), "A3\né\nC\n");
        for invalid in [
            b"-i origin\r\n".as_slice(),
            b"as1",
            b"\r\n",
            b"as1\0\r\n",
            b"!m,AS1\n",
        ] {
            assert_eq!(parse_query(invalid), None);
        }
        assert_eq!(parse_query(&[b'A'; 513]), None);
    }

    #[tokio::test]
    async fn persistent_source_expansion_tracks_session_changes_but_not_database_results()
    -> Result<()> {
        let directory = tempfile::tempdir()?;
        let file = directory.path().join("session.toml");
        std::fs::write(
            &file,
            "database=\"registry.redb\"\nsources=[\"FIRST\",\"SECOND\"]\nlisten=\"127.0.0.1:0\"\nmax_connections=8\nio_timeout_seconds=2\nmax_snapshot_bytes=4096\n[source_aliases]\nGROUP=[\"SECOND\",\"FIRST\"]\nEMPTY=[]\n",
        )?;
        let config = Config::load(&file)?;
        let store = Arc::new(Store::open(&config.database)?);
        for source in ["FIRST", "SECOND", "HIDDEN"] {
            let text = format!("aut-num: AS64496\nremarks: {source}\nsource: {source}\n");
            store.replace_source(
                source,
                [crate::rpsl::parse(&text).map_err(anyhow::Error::msg)],
            )?;
        }
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let address = listener.local_addr()?;
        let (stop, stopped) = watch::channel(false);
        let read_store = store.clone();
        let server =
            tokio::spawn(async move { serve(listener, &config, read_store, stopped).await });
        let mut client = BufReader::new(TcpStream::connect(address).await?);
        async fn response(client: &mut BufReader<TcpStream>) -> Result<String> {
            let mut header = String::new();
            timeout(Duration::from_secs(3), client.read_line(&mut header)).await??;
            if let Some(length) = header.strip_prefix('A') {
                let mut body = vec![0; length.trim().parse::<usize>()?];
                timeout(Duration::from_secs(3), client.read_exact(&mut body)).await??;
                let mut end = String::new();
                client.read_line(&mut end).await?;
                ensure!(end == "C\n", "invalid response trailer");
                return Ok(String::from_utf8(body)?);
            }
            Ok(header)
        }
        client
            .get_mut()
            .write_all(b"!!\n!maut-num,AS64496\n")
            .await?;
        assert!(response(&mut client).await?.contains("source: FIRST"));
        client
            .get_mut()
            .write_all(b"!sGROUP\n!maut-num,AS64496\n")
            .await?;
        assert_eq!(response(&mut client).await?, "C\n");
        assert!(response(&mut client).await?.contains("source: SECOND"));
        let writer = store.clone();
        tokio::task::spawn_blocking(move || {
            writer.replace_source(
                "SECOND",
                [
                    crate::rpsl::parse("aut-num: AS64496\nremarks: after commit\nsource: SECOND\n")
                        .map_err(anyhow::Error::msg),
                ],
            )
        })
        .await??;
        client.get_mut().write_all(b"!maut-num,AS64496\n").await?;
        assert!(response(&mut client).await?.contains("after commit"));
        client
            .get_mut()
            .write_all(
                b"!sEMPTY\n!maut-num,AS64496\n!sHIDDEN\n!s-*\n!maut-num,AS64496\n!s-lc\n!q\n",
            )
            .await?;
        for expected in [
            "C\n",
            "D\n",
            "F One or more selected sources are unavailable.\n",
            "C\n",
            "D\n",
            "EMPTY\n",
        ] {
            assert_eq!(response(&mut client).await?, expected);
        }
        drop(client);
        stop.send(true)?;
        timeout(Duration::from_secs(3), server).await???;
        Ok(())
    }

    #[tokio::test]
    async fn tcp_timeout_command_is_separate_from_the_query_deadline_and_other_sessions()
    -> Result<()> {
        let directory = tempfile::tempdir()?;
        let config_file = directory.path().join("irrd.toml");
        std::fs::write(
            &config_file,
            r#"
database = "registry.redb"
sources = ["TEST"]
listen = "127.0.0.1:0"
max_connections = 4
io_timeout_seconds = 1
max_snapshot_bytes = 4096

[whois]
idle_timeout_seconds = 3
max_idle_timeout_seconds = 4
"#,
        )?;
        let config = Config::load(&config_file)?;
        let store = Arc::new(Store::open(&config.database)?);
        let listener = TcpListener::bind(config.listen).await?;
        let address = listener.local_addr()?;
        let (stop, stopped) = watch::channel(false);
        let server = tokio::spawn(async move { serve(listener, &config, store, stopped).await });

        let mut short = BufReader::new(TcpStream::connect(address).await?);
        short
            .get_mut()
            .write_all(b"!!\r\n!t1\r\n!t0\r\n!t1001\r\n!t\r\n")
            .await?;
        let mut line = String::new();
        for expected in [
            "C\n",
            "F Invalid value for timeout: 0\n",
            "F Invalid value for timeout: 1001\n",
            "F Missing parameter for t query\n",
        ] {
            line.clear();
            timeout(Duration::from_secs(2), short.read_line(&mut line)).await??;
            assert_eq!(line, expected);
        }

        let mut capped = BufReader::new(TcpStream::connect(address).await?);
        capped.get_mut().write_all(b"!!\n!t1000\n").await?;
        line.clear();
        timeout(Duration::from_secs(2), capped.read_line(&mut line)).await??;
        assert_eq!(line, "C\n");

        let mut standalone = TcpStream::connect(address).await?;
        standalone.write_all(b"!t1\n").await?;
        line.clear();
        timeout(Duration::from_secs(2), standalone.read_to_string(&mut line)).await??;
        assert_eq!(line, "C\n");

        line.clear();
        assert_eq!(
            timeout(Duration::from_millis(2500), short.read_line(&mut line)).await??,
            0
        );
        // Idle for longer than io_timeout_seconds, but within the !t request.
        sleep(Duration::from_millis(1500)).await;
        capped.get_mut().write_all(b"!s-lc\n").await?;
        let mut frame = [0; 10];
        timeout(Duration::from_secs(2), capped.read_exact(&mut frame)).await??;
        assert_eq!(&frame, b"A5\nTEST\nC\n");
        assert_eq!(
            timeout(Duration::from_secs(5), capped.read_line(&mut line)).await??,
            0
        );

        let _ = stop.send(true);
        timeout(Duration::from_secs(3), server).await???;
        Ok(())
    }

    #[test]
    fn nrtm3_last_is_clamped_so_a_mirror_far_behind_resumes_in_batches() -> Result<()> {
        use crate::nrtm3::{Kind, Operation};

        let directory = tempfile::tempdir()?;
        let store = Store::open(&directory.path().join("registry.redb"))?;
        let object = |serial: u64, padding: usize| {
            crate::rpsl::parse(&format!(
                "aut-num: AS{serial}\nremarks: {}\nsource: TEST\n",
                "x".repeat(padding)
            ))
            .map_err(anyhow::Error::msg)
        };
        store.replace_source("TEST", [object(1, 1)])?;
        // 80 operations of about 60 KiB exceed the 4 MiB reply cap, and the
        // 1030 small ones after them exceed the 1024-operation cap.
        let last = 1111;
        store.apply_nrtm3(
            "TEST",
            (2, last),
            Some(1),
            (2..=last).map(|serial| {
                Ok(Operation {
                    kind: Kind::Add,
                    serial,
                    object: object(serial, if serial < 82 { 60_000 } else { 1 })
                        .map_err(|error| error.to_string())?,
                })
            }),
        )?;
        let client = Client {
            access: Arc::new(Access {
                sources: vec!["TEST".into()].into(),
                aliases: SourceAliases::new(),
                defaults: vec!["TEST".into()].into(),
                nrtm3: HashMap::new(),
                settings: Default::default(),
            }),
            include_invalid: false,
            include_scope: false,
            include_suppressed: false,
            peer: IpAddr::V4(Ipv4Addr::LOCALHOST),
        };
        let poll = |start, end| {
            execute(
                Query::Nrtm3 {
                    source: "TEST".into(),
                    version: 3,
                    start,
                    end,
                },
                &store,
                &["TEST".into()],
                &[],
                &client,
            )
        };
        let mut next = 2;
        let mut batches = Vec::new();
        loop {
            let reply = poll(next, None)?;
            if reply.starts_with("% Warning: there are no newer updates") {
                break;
            }
            // The header range is exactly what the body holds, as RIRRd's own
            // strict client and IRRd's cursor both require.
            let transcript =
                crate::nrtm3::Reader::new(reply.trim_end().as_bytes(), "TEST", u64::MAX)
                    .map_err(anyhow::Error::msg)?;
            let (first, end) = transcript.range();
            assert_eq!(first, next);
            let operations = transcript
                .collect::<Result<Vec<_>, _>>()
                .map_err(anyhow::Error::msg)?;
            assert_eq!(operations.len() as u64, end - first + 1);
            assert!(reply.len() <= MAX_NRTM_TEXT_BYTES + 64 * 1024);
            batches.push(operations.len());
            next = end + 1;
        }
        assert_eq!(next, last + 1);
        assert!(batches.len() > 2 && batches[0] < 80, "{batches:?}");
        assert!(batches.contains(&MAX_NRTM_OPERATIONS), "{batches:?}");
        assert_eq!(batches.iter().sum::<usize>() as u64, last - 1);
        // An explicit range over a cap is still refused rather than truncated.
        assert!(poll(2, Some(last)).is_err());
        assert!(poll(2, Some(81)).is_err());
        Ok(())
    }

    #[test]
    fn source_status_reports_only_class_filters_that_remove_a_class() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let file = directory.path().join("irrd.toml");
        let mirror = |source: &str, extra: &str| {
            format!(
                "[nrtm3_sync.{source}]\nendpoint=\"192.0.2.1:43\"\ninterval_seconds=60\n{extra}"
            )
        };
        std::fs::write(
            &file,
            format!(
                "database=\"registry.redb\"\nsources=[\"GAPS\",\"ROUTES\"]\nlisten=\"127.0.0.1:0\"\nmax_connections=4\nio_timeout_seconds=2\nmax_snapshot_bytes=4096\n{}{}",
                mirror("GAPS", "allow_serial_gaps=true\n"),
                mirror(
                    "ROUTES",
                    "allow_serial_gaps=true\nobject_class_filter=[\"route\"]\n"
                ),
            ),
        )?;
        let settings = Settings::new(&Config::load(&file)?);
        assert_eq!(
            *settings.class_filters,
            HashMap::from([("ROUTES".to_owned(), vec!["route".to_owned()])])
        );
        Ok(())
    }

    #[test]
    fn journal_queries_carry_their_nrtm_version() {
        for (argument, expected) in [
            ("TEST:3:1-LAST", Some((3, 1, None))),
            ("test:1:2-5", Some((1, 2, Some(5)))),
            ("TEST:2:1-LAST", Some((2, 1, None))),
            ("TEST:x:1-LAST", None),
            ("TEST::1-LAST", None),
            ("TEST:3:5-2", None),
            ("TEST:3:0-LAST", None),
            ("TEST:3", None),
        ] {
            let parsed = parse_journal_query(argument).map(|query| match query {
                Query::Nrtm3 {
                    source,
                    version,
                    start,
                    end,
                } => {
                    assert_eq!(source, "TEST");
                    (version, start, end)
                }
                _ => unreachable!(),
            });
            assert_eq!(parsed, expected, "{argument}");
        }
    }

    #[tokio::test]
    async fn session_query_limit_ends_with_an_explicit_error() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let file = directory.path().join("irrd.toml");
        std::fs::write(
            &file,
            "database=\"registry.redb\"\nsources=[\"TEST\"]\nlisten=\"127.0.0.1:0\"\nmax_connections=4\nio_timeout_seconds=2\nmax_snapshot_bytes=4096\n[whois]\nmax_session_queries=1500\n",
        )?;
        let config = Config::load(&file)?;
        let store = Arc::new(Store::open(&config.database)?);
        let listener = TcpListener::bind(config.listen).await?;
        let address = listener.local_addr()?;
        let (stop, stopped) = watch::channel(false);
        let server = tokio::spawn(async move { serve(listener, &config, store, stopped).await });
        let mut socket = TcpStream::connect(address).await?;
        let mut queries = "!!\n".to_owned();
        queries.push_str(&"!nclient\n".repeat(1500));
        socket.write_all(queries.as_bytes()).await?;
        let mut body = String::new();
        timeout(Duration::from_secs(10), socket.read_to_string(&mut body)).await??;
        assert_eq!(
            body,
            format!(
                "{}F Session query limit reached; reconnect to continue\n",
                "C\n".repeat(1499)
            )
        );
        stop.send(true)?;
        timeout(Duration::from_secs(3), server).await???;
        Ok(())
    }

    #[tokio::test]
    async fn replies_outlast_the_stall_timeout_only_while_the_reader_makes_progress() {
        let stall = Duration::from_millis(400);
        let later = Instant::now() + Duration::from_secs(3600);
        let (_stop, stopped) = watch::channel(false);
        let body = vec![b'x'; 40 * WRITE_CHUNK_BYTES];
        let (mut writer, mut reader) = tokio::io::duplex(WRITE_CHUNK_BYTES);
        let slow = tokio::spawn(async move {
            let mut chunk = vec![0; WRITE_CHUNK_BYTES];
            for _ in 0..40 {
                sleep(Duration::from_millis(20)).await;
                reader.read_exact(&mut chunk).await.unwrap();
            }
        });
        // Forty chunks take at least 800 ms, longer than one stall interval.
        assert!(
            write_response(
                &mut writer,
                &body,
                stall,
                64 * 1024,
                later,
                &mut stopped.clone()
            )
            .await
        );
        slow.await.unwrap();
        let (mut writer, _reader) = tokio::io::duplex(WRITE_CHUNK_BYTES);
        let started = Instant::now();
        assert!(
            !write_response(
                &mut writer,
                &body,
                stall,
                64 * 1024,
                later,
                &mut stopped.clone()
            )
            .await
        );
        // The stall plus the time to drain the send buffer, not the ceiling.
        assert!(started.elapsed() < Duration::from_secs(10));
    }

    #[tokio::test]
    async fn a_reply_past_the_session_lifetime_ends_at_the_first_long_pause() {
        let stall = Duration::from_secs(60);
        let (_stop, stopped) = watch::channel(false);
        let body = vec![b'x'; 8 * WRITE_CHUNK_BYTES];
        // A client that keeps reading receives the reply it was promised.
        let (mut writer, mut reader) = tokio::io::duplex(WRITE_CHUNK_BYTES);
        let reading = tokio::spawn(async move {
            let mut chunk = vec![0; WRITE_CHUNK_BYTES];
            for _ in 0..8 {
                sleep(Duration::from_millis(50)).await;
                reader.read_exact(&mut chunk).await.unwrap();
            }
        });
        let ended = Instant::now();
        let mut stop = stopped.clone();
        assert!(write_response(&mut writer, &body, stall, 64 * 1024, ended, &mut stop).await);
        reading.await.unwrap();
        // One that reads nothing is dropped after the grace and the time to
        // drain the send buffer, not after the stall.
        let (mut writer, _reader) = tokio::io::duplex(WRITE_CHUNK_BYTES);
        let started = Instant::now();
        let ended = started - Duration::from_secs(1);
        assert!(!write_response(&mut writer, &body, stall, 64 * 1024, ended, &mut stop).await);
        let waited = started.elapsed();
        assert!(
            (SESSION_WRITE_GRACE..SESSION_WRITE_GRACE * 3).contains(&waited),
            "{waited:?}"
        );
    }

    /// Send `len` bytes over loopback to a client reading at a steady `rate`.
    async fn send_to_steady_reader(
        len: usize,
        rate: usize,
        min_rate: u32,
        stall: Duration,
        session_end: Instant,
    ) -> Result<(bool, usize)> {
        let listener = listen("127.0.0.1:0".parse()?)?;
        let mut client = TcpStream::connect(listener.local_addr()?).await?;
        let (mut server, _) = listener.accept().await?;
        let reader = tokio::spawn(async move {
            let started = Instant::now();
            let mut buffer = vec![0; rate / 100];
            let mut total = 0;
            loop {
                // Paced by the clock, so a late wake-up does not lower the rate.
                let due = started.elapsed().as_secs_f64() * rate as f64;
                if total as f64 >= due {
                    sleep(Duration::from_millis(10)).await;
                    continue;
                }
                match client.read(&mut buffer).await {
                    Ok(0) | Err(_) => return total,
                    Ok(read) => total += read,
                }
            }
        });
        let (_stop, mut stopped) = watch::channel(false);
        let body = vec![b'x'; len];
        let sent = write_response(
            &mut server,
            &body,
            stall,
            min_rate,
            session_end,
            &mut stopped,
        )
        .await;
        drop(server);
        Ok((sent, reader.await?))
    }

    #[tokio::test]
    async fn a_steady_tcp_reader_above_the_minimum_rate_receives_the_whole_reply() -> Result<()> {
        // The reply is larger than an unbounded kernel buffer and takes many
        // stall intervals. The reader never pauses, at 1.5 times the minimum
        // rate.
        let len = 6 * 1024 * 1024;
        let later = Instant::now() + Duration::from_secs(3600);
        let (sent, received) =
            send_to_steady_reader(len, 384 * 1024, 256 * 1024, Duration::from_secs(1), later)
                .await?;
        assert!(sent, "cut after {received} bytes");
        assert_eq!(received, len);
        Ok(())
    }

    #[tokio::test]
    #[ignore = "takes a minute: the default rate limit against a 100 KiB/s reader"]
    async fn a_steady_reader_at_the_default_rate_outlasts_the_session_lifetime() -> Result<()> {
        let len = 6 * 1024 * 1024;
        for session in [Duration::from_secs(2), Duration::from_secs(3600)] {
            let (sent, received) = send_to_steady_reader(
                len,
                100 * 1024,
                64 * 1024,
                Duration::from_secs(5),
                Instant::now() + session,
            )
            .await?;
            assert!(sent, "cut after {received} bytes");
            assert_eq!(received, len);
        }
        Ok(())
    }

    #[tokio::test]
    async fn readers_below_the_minimum_rate_are_cut_without_ever_stalling() -> Result<()> {
        let stall = Duration::from_millis(400);
        let later = Instant::now() + Duration::from_secs(3600);
        let (_stop, stopped) = watch::channel(false);
        let body = vec![b'x'; 40 * WRITE_CHUNK_BYTES];
        // Reading takes at least two seconds, in steps far below the stall.
        for (min_rate, complete) in [(4 * 1024 * 1024, false), (64 * 1024, true)] {
            let (mut writer, mut reader) = tokio::io::duplex(WRITE_CHUNK_BYTES);
            let slow = tokio::spawn(async move {
                let mut chunk = vec![0; WRITE_CHUNK_BYTES];
                loop {
                    sleep(Duration::from_millis(50)).await;
                    if reader.read_exact(&mut chunk).await.is_err() {
                        return;
                    }
                }
            });
            let started = Instant::now();
            let sent = write_response(
                &mut writer,
                &body,
                stall,
                min_rate,
                later,
                &mut stopped.clone(),
            )
            .await;
            assert_eq!(sent, complete);
            // The ceiling is the stall plus 625 ms at 4 MiB/s, past one stall.
            assert!(started.elapsed() >= Duration::from_secs(1));
            drop(writer);
            slow.await?;
        }
        let directory = tempfile::tempdir()?;
        let file = directory.path().join("irrd.toml");
        for (rate, valid) in [(1023, false), (1024, true)] {
            std::fs::write(
                &file,
                format!(
                    "database=\"registry.redb\"\nsources=[\"TEST\"]\nlisten=\"127.0.0.1:0\"\nmax_connections=4\nio_timeout_seconds=2\nmax_snapshot_bytes=4096\n[whois]\nmin_write_bytes_per_second={rate}\n"
                ),
            )?;
            assert_eq!(Config::load(&file).is_ok(), valid);
        }
        Ok(())
    }

    #[test]
    fn abandoned_workers_still_send_the_timeout_error_without_a_permit() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let store = Arc::new(Store::open(&directory.path().join("timeout.redb"))?);
        let sources: Arc<[String]> = vec!["TEST".into()].into();
        let slots = Arc::new(Semaphore::new(1));
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .max_blocking_threads(1)
            .build()?;
        runtime.block_on(async {
            for (line, expected) in [
                (
                    b"!iAS-DEMO
"
                    .as_slice(),
                    "F Query timed out
",
                ),
                (
                    b"AS-DEMO
",
                    "%% ERROR: Query timed out


",
                ),
            ] {
                // Occupy the only worker, so the lookup cannot see its deadline.
                let (release, released) = std::sync::mpsc::channel::<()>();
                let busy = tokio::task::spawn_blocking(move || released.recv());
                let client = Client {
                    access: Arc::new(Access {
                        sources: sources.clone(),
                        aliases: Default::default(),
                        defaults: sources.clone(),
                        nrtm3: HashMap::new(),
                        settings: Default::default(),
                    }),
                    peer: "127.0.0.1".parse()?,
                    include_invalid: false,
                    include_scope: false,
                    include_suppressed: false,
                };
                let permit = admit(&slots, &mut HashMap::new(), client.peer, None, 1).unwrap();
                let reply = lookup(
                    parse_query(line).unwrap(),
                    store.clone(),
                    sources.clone(),
                    Arc::from([]),
                    client,
                    Duration::from_millis(50),
                    permit,
                )
                .await;
                assert_eq!(reply.err().as_deref(), Some(expected));
                assert_eq!(slots.available_permits(), 0);
                release.send(())?;
                busy.await??;
                // The queued worker still runs, then returns the slot.
                timeout(Duration::from_secs(3), async {
                    while slots.available_permits() == 0 {
                        sleep(Duration::from_millis(5)).await;
                    }
                })
                .await?;
            }
            Ok::<_, anyhow::Error>(())
        })
    }

    // The paused timer cannot fire while the worker runs, so however late a
    // loaded machine starts it, it is the worker which reports the expiry.
    #[tokio::test(start_paused = true)]
    async fn expired_queued_queries_are_not_logged_as_failures() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let store = Arc::new(Store::open(&directory.path().join("late.redb"))?);
        let log = directory.path().join("log");
        let subscriber = tracing_subscriber::fmt()
            .with_max_level(tracing::Level::DEBUG)
            .with_writer(Arc::new(std::fs::File::create(&log)?))
            .finish();
        let _guard = tracing::subscriber::set_default(subscriber);
        let sources: Arc<[String]> = vec!["TEST".into()].into();
        let client = Client {
            access: Arc::new(Access {
                sources: sources.clone(),
                aliases: Default::default(),
                defaults: sources.clone(),
                nrtm3: HashMap::new(),
                settings: Default::default(),
            }),
            peer: IpAddr::V4(Ipv4Addr::LOCALHOST),
            include_invalid: false,
            include_scope: false,
            include_suppressed: false,
        };
        let slots = Arc::new(Semaphore::new(1));
        let permit = admit(&slots, &mut HashMap::new(), client.peer, None, 1).unwrap();
        // The deadline has passed before the worker starts.
        let reply = lookup(
            parse_query(b"AS-DEMO\n").unwrap(),
            store,
            sources,
            Arc::from([]),
            client,
            Duration::ZERO,
            permit,
        )
        .await;
        assert_eq!(
            reply.ok().map(|(reply, ..)| reply).as_deref(),
            Some("%% ERROR: Query timed out\n\n\n")
        );
        let log = std::fs::read_to_string(log)?;
        assert!(log.contains("WHOIS query timed out"), "{log}");
        assert!(!log.contains("ERROR"), "{log}");
        Ok(())
    }

    #[tokio::test]
    async fn an_nrtm3_client_learns_the_missing_serials_only_with_imports() -> Result<()> {
        use crate::nrtm3::{Kind, Operation};

        let directory = tempfile::tempdir()?;
        let file = directory.path().join("irrd.toml");
        let store = Arc::new(Store::open(&directory.path().join("registry.redb"))?);
        let object = crate::rpsl::parse("aut-num: AS64496\nsource: TEST").unwrap();
        let writer = store.clone();
        tokio::task::spawn_blocking(move || {
            let operations = [41, 42].map(|serial| {
                Ok(Operation {
                    kind: Kind::Add,
                    serial,
                    object: object.clone(),
                })
            });
            writer.replace_source("TEST", [Ok(object.clone())])?;
            writer.apply_nrtm3("TEST", (41, 42), Some(40), operations)
        })
        .await??;
        for imports in [false, true] {
            let mut text = String::from(
                "database='registry.redb'\nsources=['TEST','COPY']\nlisten='127.0.0.1:0'\n\
                 max_connections=4\nio_timeout_seconds=2\nmax_snapshot_bytes=4096\n\
                 [nrtm3_serve]\nTEST=['127.0.0.1']\n",
            );
            if imports {
                text.push_str("[imports.COPY]\nurls=['file:///C:/copy']\n");
            }
            std::fs::write(&file, text)?;
            let config = Config::load(&file)?;
            let listener = TcpListener::bind(config.listen).await?;
            let address = listener.local_addr()?;
            let (stop, stopped) = watch::channel(false);
            let registry = store.clone();
            let server =
                tokio::spawn(async move { serve(listener, &config, registry, stopped).await });
            for (range, missing) in [
                ("40-LAST", "40 - 41"),
                ("44-LAST", "42 - 44"),
                ("41-43", "42 - 43"),
            ] {
                let mut socket = TcpStream::connect(address).await?;
                let query = format!("-g TEST:3:{range}\n");
                socket.write_all(query.as_bytes()).await?;
                let mut reply = String::new();
                timeout(Duration::from_secs(3), socket.read_to_string(&mut reply)).await??;
                let expected = if imports {
                    format!("%% ERROR: Serials {missing} do not exist\n\n\n")
                } else {
                    "%% ERROR: Requested NRTMv3 range is unavailable\n\n\n".into()
                };
                assert_eq!(reply, expected, "{range}");
            }
            let _ = stop.send(true);
            timeout(Duration::from_secs(3), server).await???;
        }
        Ok(())
    }

    #[tokio::test]
    async fn advertises_nrtm3_ranges_with_per_peer_acl_and_ripe_framing() -> Result<()> {
        use crate::nrtm3::{Kind, Operation};

        let directory = tempfile::tempdir()?;
        let config_file = directory.path().join("irrd.toml");
        std::fs::write(
            &config_file,
            r#"
database = "registry.redb"
sources = ["OTHER", "EMPTY", "TEST"]
listen = "127.0.0.1:0"
max_connections = 4
io_timeout_seconds = 2
max_snapshot_bytes = 4096

[nrtm3_serve]
OTHER = ["192.0.2.1", "2001:db8::/32"]
TEST = ["127.0.0.0/8"]
"#,
        )?;
        let config = Config::load(&config_file)?;
        let store = Arc::new(Store::open(&config.database)?);
        let writer = Arc::clone(&store);
        tokio::task::spawn_blocking(move || -> Result<()> {
            for (source, first, last) in [("OTHER", 31, 31), ("TEST", 41, 42)] {
                let object = crate::rpsl::parse(&format!("aut-num: AS64496\nsource: {source}"))
                    .map_err(anyhow::Error::msg)?;
                writer.replace_source(source, [Ok(object.clone())])?;
                writer.apply_nrtm3(
                    source,
                    (first, last),
                    Some(first - 1),
                    (first..=last).map(|serial| {
                        Ok(Operation {
                            kind: Kind::Add,
                            serial,
                            object: object.clone(),
                        })
                    }),
                )?;
            }
            Ok(())
        })
        .await??;

        let listener = TcpListener::bind(config.listen).await?;
        let address = listener.local_addr()?;
        let (stop, stopped) = watch::channel(false);
        let server = tokio::spawn(async move { serve(listener, &config, store, stopped).await });
        for (query, expected) in [
            (
                "-q sources\r\n",
                "OTHER:3:N:31-31\nEMPTY:3:N:Unknown\nTEST:3:X:41-42\n\n\n",
            ),
            (
                "-s TEST -q sources\r\n",
                "OTHER:3:N:31-31\nEMPTY:3:N:Unknown\nTEST:3:X:41-42\n\n\n",
            ),
            ("-g OTHER:3:31-LAST\r\n", "%% ERROR: Access denied\n\n\n"),
            ("-g OTHER:1:31-LAST\r\n", "%% ERROR: Access denied\n\n\n"),
            (
                "-g TEST:3:42-LAST\r\n",
                "%START Version: 3 TEST 42-42\n\nADD 42\n\naut-num: AS64496\nsource: TEST\n\n%END TEST\n\n\n",
            ),
            (
                "-g TEST:1:41-42\r\n",
                "%START Version: 1 TEST 41-42\n\nADD\n\naut-num: AS64496\nsource: TEST\n\nADD\n\naut-num: AS64496\nsource: TEST\n\n%END TEST\n\n\n",
            ),
            (
                "-g TEST:2:41-LAST\r\n",
                "%% ERROR: Invalid NRTM version: 2\n\n\n",
            ),
            (
                "-g TEST:x:41-LAST\r\n",
                "%% ERROR: Invalid or unsupported query\n\n\n",
            ),
            (
                "!jtest,other,missing\n",
                "A52\nTEST:Y:0-42\nOTHER:Y:0-31\nMISSING:X:Database unknown\nC\n",
            ),
            ("!j-*\n", "A35\nOTHER:Y:0-31\nEMPTY:N:-\nTEST:Y:0-42\nC\n"),
            (
                "-g TEST:3:43-LAST\r\n",
                "% Warning: there are no newer updates available\n\n\n",
            ),
        ] {
            let mut socket = TcpStream::connect(address).await?;
            socket.write_all(query.as_bytes()).await?;
            let mut response = String::new();
            timeout(Duration::from_secs(3), socket.read_to_string(&mut response)).await??;
            assert_eq!(response, expected);
        }
        let _ = stop.send(true);
        timeout(Duration::from_secs(3), server).await???;
        Ok(())
    }

    #[tokio::test]
    async fn http_whois_returns_unframed_results_without_mirror_privileges() -> Result<()> {
        use crate::nrtm3::{Kind, Operation};

        let directory = tempfile::tempdir()?;
        let store = Arc::new(Store::open(&directory.path().join("http-whois.redb"))?);
        let writer = Arc::clone(&store);
        tokio::task::spawn_blocking(move || -> Result<()> {
            let record = |text| crate::rpsl::parse(text).map_err(anyhow::Error::msg);
            writer.replace_source(
                "TEST",
                [
                    record("aut-num: AS64496\r\nsource: TEST\r\n"),
                    record("mntner: TEST-MNT\nauth: BCRYPT-PW hidden-value\n+ hidden-fold\nsource: TEST"),
                ],
            )?;
            writer.apply_nrtm3(
                "TEST",
                (11, 11),
                Some(10),
                [Ok(Operation {
                    kind: Kind::Add,
                    serial: 11,
                    object: record("aut-num: AS64497\nsource: TEST")?,
                })],
            )?;
            writer.replace_source(
                "OTHER",
                [record("route: 192.0.2.0/24\norigin: AS64496\nsource: OTHER")],
            )?;
            Ok(())
        })
        .await??;

        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let address = listener.local_addr()?;
        let (stop, stopped) = tokio::sync::oneshot::channel();
        let server = tokio::spawn(async move {
            axum::serve(
                listener,
                http_router(
                    store,
                    vec!["TEST".into(), "OTHER".into()],
                    Duration::from_secs(2),
                ),
            )
            .with_graceful_shutdown(async {
                let _ = stopped.await;
            })
            .await
        });

        for (query, status, expected) in [
            ("", 400, "Missing required query parameter \"q\""),
            (
                "?q=%21maut-num%2Cas64496",
                200,
                "aut-num: AS64496\nsource: TEST",
            ),
            ("?q=AS64496", 200, "aut-num: AS64496\nsource: TEST"),
            (
                "?q=%21mmntner%2CTEST-MNT",
                200,
                "mntner: TEST-MNT\nsource: TEST",
            ),
            (
                "?q=-s+OTHER+-x+192.0.2.0%2F24",
                200,
                "route: 192.0.2.0/24\norigin: AS64496\nsource: OTHER",
            ),
            (
                "?q=-T+mntner+TEST-MNT",
                200,
                "mntner: TEST-MNT\nsource: TEST",
            ),
            (
                "?q=-T+route%2Croute6+192.0.2.1&sources=OTHER",
                200,
                "route: 192.0.2.0/24\norigin: AS64496\nsource: OTHER",
            ),
            ("?q=-T+route+192.0.2.1&sources=TEST", 204, ""),
            ("?q=-T+route+-g+TEST%3A3%3A11-LAST", 400, "Access denied"),
            ("?q=%21maut-num%2CAS64500", 204, ""),
            ("?q=AS64500", 204, ""),
            ("?q=%21t10", 204, ""),
            ("?q=%21t1001", 400, "Invalid or unsupported query"),
            ("?q=%21%21", 204, ""),
            ("?q=%21s-lc", 200, "TEST,OTHER"),
            (
                "?q=%21jtest,other,missing",
                200,
                "TEST:Y:0-11\nOTHER:N:-\nMISSING:X:Database unknown",
            ),
            ("?q=%21j-*", 200, "TEST:Y:0-11\nOTHER:N:-"),
            ("?q=%21j", 400, "Missing parameter for j query"),
            ("?q=%21a", 400, "Missing required set name for A query"),
            ("?q=%21jTEST%2C", 400, "Invalid or unsupported query"),
            ("?q=%21v%00", 400, "Queries may not contain null bytes"),
            ("?q=%21v%0A%21v", 400, "Invalid or unsupported query"),
            ("?q=-g+TEST%3A3%3A11-LAST", 400, "Access denied"),
            ("?q=-q+sources", 200, "TEST:3:N:11-11\nOTHER:3:N:Unknown"),
        ] {
            let mut socket = TcpStream::connect(address).await?;
            let request = format!(
                "GET /v1/whois/{query} HTTP/1.1\r\nHost: localhost\r\nX-Forwarded-For: 127.0.0.1\r\nConnection: close\r\n\r\n"
            );
            socket.write_all(request.as_bytes()).await?;
            let mut response = String::new();
            timeout(Duration::from_secs(3), socket.read_to_string(&mut response)).await??;
            let (headers, body) = response
                .split_once("\r\n\r\n")
                .context("malformed HTTP response")?;
            assert!(
                headers.starts_with(&format!("HTTP/1.1 {status} ")),
                "{headers}"
            );
            assert_eq!(body, expected, "{query}");
        }
        let _ = stop.send(());
        timeout(Duration::from_secs(3), server).await???;
        Ok(())
    }

    /// Serve `objects` under `settings` and return everything one connection
    /// receives for `input`, which must end the session.
    async fn converse(settings: &str, objects: &[(&str, &[&str])], input: &str) -> Result<String> {
        let directory = tempfile::tempdir()?;
        let file = directory.path().join("session.toml");
        std::fs::write(
            &file,
            format!(
                "database=\"registry.redb\"\nlisten=\"127.0.0.1:0\"\nmax_connections=8\n\
                 io_timeout_seconds=2\nmax_snapshot_bytes=4096\n{settings}"
            ),
        )?;
        let config = Config::load(&file)?;
        let store = Arc::new(
            Store::open(&config.database)?
                .with_query_policy(crate::storage::policy::Policy::load(&config)?),
        );
        for (source, texts) in objects {
            store.replace_source(
                source,
                texts.iter().map(|text| {
                    crate::rpsl::parse(&format!("{text}\nsource: {source}\n"))
                        .map_err(anyhow::Error::msg)
                }),
            )?;
        }
        let listener = TcpListener::bind(config.listen).await?;
        let address = listener.local_addr()?;
        let (stop, stopped) = watch::channel(false);
        let server = tokio::spawn(async move { serve(listener, &config, store, stopped).await });
        let mut socket = TcpStream::connect(address).await?;
        socket.write_all(input.as_bytes()).await?;
        let mut body = String::new();
        timeout(Duration::from_secs(3), socket.read_to_string(&mut body)).await??;
        stop.send(true)?;
        timeout(Duration::from_secs(3), server).await???;
        Ok(body)
    }

    fn found(objects: &[&str]) -> String {
        format!("{}\n\n\n", objects.join("\n\n"))
    }

    fn answer(body: &str) -> String {
        frame_irrd(body)
    }

    #[tokio::test]
    async fn searches_list_by_address_then_as_number_then_key_across_sources() -> Result<()> {
        let objects: &[(&str, &[&str])] = &[
            (
                "FIRST",
                &[
                    "as-set: AS-DEMO\nmnt-by: DEMO-MNT",
                    "aut-num: AS64500\nmnt-by: DEMO-MNT",
                    "route: 10.0.0.10/32\norigin: AS64496\nmnt-by: DEMO-MNT",
                    "route6: 2001:db8::/32\norigin: AS64496\nmnt-by: DEMO-MNT",
                ],
            ),
            (
                "SECOND",
                &[
                    "aut-num: AS9999\nmnt-by: DEMO-MNT",
                    "route: 10.0.0.2/32\norigin: AS64496\nmnt-by: DEMO-MNT",
                    "route: 10.0.0.10/32\norigin: AS9999\nmnt-by: DEMO-MNT",
                    "route: 10.0.0.10/32\norigin: AS64496\nmnt-by: DEMO-MNT",
                ],
            ),
        ];
        let reply = converse(
            "sources=[\"FIRST\",\"SECOND\"]\n",
            objects,
            "!!\n-i mnt-by DEMO-MNT\n!q\n",
        )
        .await?;
        let found: Vec<_> = reply
            .trim()
            .split("\n\n")
            .map(|object| {
                let value = |line: &str| line.split_once(": ").map(|pair| pair.1.to_owned());
                let lines: Vec<_> = object.lines().filter_map(value).collect();
                (lines[0].clone(), lines.last().cloned().unwrap_or_default())
            })
            .collect();
        let found: Vec<_> = found
            .iter()
            .map(|(key, source)| (key.as_str(), source.as_str()))
            .collect();
        assert_eq!(
            found,
            [
                ("10.0.0.2/32", "SECOND"),
                ("10.0.0.10/32", "SECOND"),
                // The same key in both sources keeps the source order.
                ("10.0.0.10/32", "FIRST"),
                ("10.0.0.10/32", "SECOND"),
                ("2001:db8::/32", "FIRST"),
                ("AS9999", "SECOND"),
                ("AS64500", "FIRST"),
                ("AS-DEMO", "FIRST"),
            ],
            "{reply}"
        );
        Ok(())
    }

    #[tokio::test]
    async fn exclusions_and_ripe_route_flags_over_tcp() -> Result<()> {
        let outer = "route: 192.0.0.0/16\norigin: AS64496";
        let exact = "route: 192.0.2.0/24\norigin: AS64496";
        let inner = "route: 192.0.2.128/25\norigin: AS64496";
        let reply = converse(
            "sources=[\"TEST\"]\n",
            &[("TEST", &[outer, exact, inner])],
            "!!\n!e-lc\n!eas-b,AS-A\n!e-lc\n!e\n!e-lc\n\
             -l 192.0.2.0/24\n-M 192.0.2.0/24\n-r -x 192.0.2.0/24\n-F -x 192.0.2.0/24\n\
             -r -F 192.0.2.128/25\n-F !v\n!q\n",
        )
        .await?;
        let expected = [
            "C\n".to_owned(),
            "C\n".to_owned(),
            answer("AS-B,AS-A"),
            "C\n".to_owned(),
            "C\n".to_owned(),
            found(&[&format!("{outer}\nsource: TEST")]),
            found(&[&format!("{inner}\nsource: TEST")]),
            found(&[&format!("{exact}\nsource: TEST")]),
            found(&[&format!("{exact}\nsource: TEST")]),
            // Free text for a prefix returns every covering route.
            found(&[
                &format!("{outer}\nsource: TEST"),
                &format!("{exact}\nsource: TEST"),
                &format!("{inner}\nsource: TEST"),
            ]),
            "%% ERROR: Invalid or unsupported query\n\n\n".to_owned(),
        ];
        assert_eq!(reply, expected.concat());
        Ok(())
    }

    #[tokio::test]
    async fn scope_and_route_preference_filters_can_be_disabled_per_session() -> Result<()> {
        let settings = "sources=[\"HIGH\",\"LOW\"]\n\
            [query_scope]\nprefixes=[\"203.0.113.0/24\"]\n\
            [route_object_preference]\nHIGH=100\nLOW=10\n";
        let high = "route: 192.0.2.0/24\norigin: AS64497";
        let suppressed = "route: 192.0.2.0/24\norigin: AS64496";
        let outside = "route: 203.0.113.0/24\norigin: AS64496";
        let objects: &[(&str, &[&str])] = &[("HIGH", &[high]), ("LOW", &[suppressed, outside])];
        let input = "!!\n!sLOW\n!r192.0.2.0/24,o\n!r203.0.113.0/24,o\n\
            !fno-scope-filter\n!r192.0.2.0/24,o\n!r203.0.113.0/24,o\n\
            !fno-route-preference-filter\n!r192.0.2.0/24,o\n\
            -x 192.0.2.0/24\n!gAS64496\n!q\n";
        let reply = converse(settings, objects, input).await?;
        let expected = [
            "C\n".to_owned(),
            "D\n".to_owned(),
            "D\n".to_owned(),
            answer(
                "Filtering out out-of-scope objects is disabled for !r and RIPE style \
                 queries for the rest of this connection.",
            ),
            "D\n".to_owned(),
            answer("AS64496"),
            answer(
                "Filtering out objects suppressed due to route preference is disabled for \
                 !r and RIPE style queries for the rest of this connection.",
            ),
            answer("AS64496"),
            found(&[&format!("{suppressed}\nsource: LOW")]),
            // Origin expansion always keeps suppression.
            "D\n".to_owned(),
        ];
        assert_eq!(reply, expected.concat());
        Ok(())
    }

    #[tokio::test]
    async fn ripe_free_text_finds_containing_as_blocks_and_contact_names() -> Result<()> {
        let block = "as-block: AS64496 - AS64511";
        let autnum = "aut-num: AS64500\nas-name: TEST";
        let person = "person: Example Operator\nnic-hdl: EO1-TEST";
        let role = "role: Example NOC\nnic-hdl: NOC1-TEST";
        let maintainer = "mntner: EXAMPLE\nauth: BCRYPT-PW secret";
        let objects: &[(&str, &[&str])] = &[
            ("FIRST", &[block, autnum, person, role, maintainer]),
            ("SECOND", &[person]),
        ];
        let input = "-k AS64500\nas64505\n-T aut-num AS64500\n-T as-set AS64500\nAS65000\n\
            example\nExample Operator\n-T role example\n-T mntner example\n\
            -s SECOND,FIRST operator\n-K noc\n!q\n";
        let reply = converse("sources=[\"FIRST\",\"SECOND\"]\n", objects, input).await?;
        let first = |text: &str| format!("{text}\nsource: FIRST");
        let second = |text: &str| format!("{text}\nsource: SECOND");
        let maintainer = first("mntner: EXAMPLE");
        let expected = [
            found(&[&first(block), &first(autnum)]),
            found(&[&first(block)]),
            found(&[&first(autnum)]),
            NO_ENTRIES.to_owned(),
            NO_ENTRIES.to_owned(),
            // By primary key, then in source order.
            found(&[&first(person), &second(person), &maintainer, &first(role)]),
            found(&[&first(person), &second(person)]),
            found(&[&first(role)]),
            found(&[&maintainer]),
            // The explicit selection sets the source order.
            found(&[&second(person), &first(person)]),
            "nic-hdl: NOC1-TEST\n\n\n".to_owned(),
        ];
        assert_eq!(reply, expected.concat());
        Ok(())
    }

    #[tokio::test]
    async fn ripe_text_search_keeps_the_object_budget() -> Result<()> {
        let objects: &[(&str, &[&str])] = &[(
            "TEST",
            &[
                "person: Example One\nnic-hdl: E1-TEST",
                "person: Example Two\nnic-hdl: E2-TEST",
            ],
        )];
        let reply = converse(
            "sources=[\"TEST\"]\n[whois]\nmax_objects=1\n",
            objects,
            "example\n",
        )
        .await?;
        assert_eq!(reply, "%% ERROR: Too many results\n\n\n");
        Ok(())
    }

    #[tokio::test]
    async fn an_exact_key_answers_when_the_name_search_is_over_its_limit() -> Result<()> {
        let mut objects = vec!["mntner: EXAMPLE\nauth: BCRYPT-PW secret".to_owned()];
        objects.extend((0..=4096).map(|n| format!("person: Example {n}\nnic-hdl: E{n}-TEST")));
        let objects: Vec<_> = objects.iter().map(String::as_str).collect();
        let reply = converse(
            "sources=[\"TEST\"]\n",
            &[("TEST", &objects)],
            "!!\nexample\nexampl\nexample 4096\n!q\n",
        )
        .await?;
        let expected = [
            format!(
                "{NAMES_OMITTED}{}",
                found(&["mntner: EXAMPLE\nsource: TEST"])
            ),
            "%% ERROR: Too many results\n\n\n".to_owned(),
            found(&["person: Example 4096\nnic-hdl: E4096-TEST\nsource: TEST"]),
        ];
        assert_eq!(reply, expected.concat());
        Ok(())
    }

    #[tokio::test]
    async fn sources_default_orders_unselected_sessions_and_survives_dash_a() -> Result<()> {
        let autnum = "aut-num: AS64496";
        let objects: &[(&str, &[&str])] = &[
            ("FIRST", &[autnum]),
            ("SECOND", &[autnum]),
            ("OTHER", &[autnum]),
        ];
        let settings = "sources=[\"FIRST\",\"SECOND\",\"OTHER\"]\n\
            sources_default=[\"SECOND\",\"FIRST\"]\n";
        let input = "!!\n!s-lc\n!maut-num,AS64496\n-s OTHER AS64496\n!s-lc\n\
            -a AS64496\n!s-lc\n!sOTHER\n!s-lc\n!q\n";
        let reply = converse(settings, objects, input).await?;
        let from = |source: &str| format!("{autnum}\nsource: {source}");
        let expected = [
            answer("SECOND,FIRST"),
            answer(&from("SECOND")),
            found(&[&from("OTHER")]),
            answer("OTHER"),
            found(&[&from("SECOND"), &from("FIRST")]),
            answer("SECOND,FIRST"),
            "C\n".to_owned(),
            answer("OTHER"),
        ];
        assert_eq!(reply, expected.concat());
        Ok(())
    }

    #[test]
    fn sources_default_is_limited_to_what_a_listener_serves() {
        let settings = Settings {
            sources_default: vec!["SECOND".into()].into(),
            ..Settings::default()
        };
        let aliases = SourceAliases::new();
        let both = ["FIRST".to_owned(), "SECOND".to_owned()];
        assert_eq!(*settings.default_selection(&both, &aliases), ["SECOND"]);
        assert_eq!(*settings.default_selection(&both[..1], &aliases), ["FIRST"]);
    }

    #[tokio::test]
    async fn compatibility_settings_change_set_members_and_asdot_numbers() -> Result<()> {
        let objects: &[(&str, &[&str])] = &[(
            "TEST",
            &[
                "route-set: RS-TEST\nmembers: 192.0.2.0/24, RS-CHILD\nmp-members: 2001:db8::/32",
                "route-set: RS-CHILD\nmp-members: 2001:db8:1::/48, 2001:db8:2::/48^+",
                "route: 198.51.100.0/24\norigin: AS65546",
            ],
        )];
        let input = "!!\n!iRS-TEST\n!iRS-TEST,1\n!iRS-TEST,1\n!gAS1.10\n-i origin AS1.10\n\
            AS1.10\n!q\n";
        let origin = "route: 198.51.100.0/24\norigin: AS65546\nsource: TEST";
        let reply = converse("sources=[\"TEST\"]\n", objects, input).await?;
        let all = "192.0.2.0/24 2001:db8:1::/48 2001:db8:2::/48^+ 2001:db8::/32";
        let expected = [
            answer("192.0.2.0/24 2001:db8::/32 RS-CHILD"),
            answer(all),
            answer(all),
            answer("198.51.100.0/24"),
            found(&[origin]),
            NO_ENTRIES.to_owned(),
        ];
        assert_eq!(reply, expected.concat());

        let reply = converse(
            "sources=[\"TEST\"]\n[compatibility]\n\
             ipv4_only_route_set_members=true\nasdot_queries=false\n",
            objects,
            input,
        )
        .await?;
        let ipv4 = "192.0.2.0/24 2001:db8:2::/48^+";
        let expected = [
            answer("192.0.2.0/24 RS-CHILD"),
            answer(ipv4),
            answer(ipv4),
            "F Invalid or unsupported query\n".to_owned(),
            NO_ENTRIES.to_owned(),
            NO_ENTRIES.to_owned(),
        ];
        assert_eq!(reply, expected.concat());
        Ok(())
    }

    #[test]
    fn logged_client_names_are_bounded_and_cannot_forge_lines() {
        assert_eq!(logged_agent("bgpq4 1.11"), "bgpq4 1.11");
        assert_eq!(
            logged_agent("a\r\nFAKE\u{1b}[31m\u{202e}"),
            "a\\r\\nFAKE\\u{1b}[31m\\u{202e}"
        );
        assert_eq!(logged_agent(&"x".repeat(500)).len(), MAX_LOGGED_AGENT);
    }
}
