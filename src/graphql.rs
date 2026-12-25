//! Bounded read-only GraphQL queries over the shared store.

use std::{
    borrow::Cow,
    cell::Cell,
    collections::{HashMap, HashSet, VecDeque},
    future::Future,
    net::IpAddr,
    sync::{
        Arc, Mutex, OnceLock, RwLock,
        atomic::{AtomicUsize, Ordering},
    },
    task::Poll,
    time::Duration,
};

#[path = "graphql_journal.rs"]
pub(crate) mod journal;

#[path = "graphql_filters.rs"]
mod filters;

#[path = "graphql_limits.rs"]
mod limits;

#[path = "graphql_references.rs"]
mod references;

use anyhow::{Context, Result};
use async_graphql::{
    Error, ErrorExtensions, Name, Request, Value,
    dynamic::{
        Enum, EnumItem, Field, FieldFuture, FieldValue, InputValue, Interface, InterfaceField,
        Object as GraphqlObject, ResolverContext, Scalar, Schema, SchemaBuilder, TypeRef, Union,
    },
    indexmap::IndexSet,
};
use axum::{
    Extension, Json, Router,
    extract::{DefaultBodyLimit, Request as HttpRequest, State},
    http::{StatusCode, header::HOST, uri::Authority},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::{MethodRouter, any_service, post},
};
#[cfg(test)]
use tokio::net::TcpListener;
use tokio::{
    sync::{Semaphore, watch},
    task::spawn_blocking,
};
use zeroize::Zeroize;

use crate::{
    query_sources::{self, SourceAliases},
    rpsl::Object,
    sets::{self, recursive_members_at_root, routes_for_as_set_with_budget},
    storage::{ExactFields, InverseFilter, QueryView, Store},
};

// Where this thread is polling a GraphQL operation. By default one blocking
// worker runs a whole HTTP operation, from parsing to encoding. With
// `graphql_resident_lookups` a small operation is first polled in place on its
// I/O task and may only use resident data there. Any other work suspends it, and one blocking worker then runs the rest:
// snapshot, indexed reads, scalar materialization and encoding. Direct Schema
// users retain the ordinary async-to-blocking handoff for each stage, so cold
// reads never block Tokio workers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Stage {
    Detached,
    Resident,
    Worker,
}
thread_local! {
    static STAGE: Cell<Stage> = const { Cell::new(Stage::Detached) };
}

struct StageScope(Stage);
impl StageScope {
    fn enter(stage: Stage) -> Self {
        Self(STAGE.replace(stage))
    }
}
impl Drop for StageScope {
    fn drop(&mut self) {
        STAGE.set(self.0);
    }
}

/// Suspend an operation until it leaves the I/O task. Take permits only after
/// this, or sibling aliases would hold one each while waiting for the worker.
async fn leave_io_task() {
    std::future::poll_fn(|context| {
        if STAGE.get() == Stage::Resident {
            // Joined siblings are polled again only after a wake.
            context.waker().wake_by_ref();
            Poll::Pending
        } else {
            Poll::Ready(())
        }
    })
    .await
}

async fn query_work<T: Send + 'static>(
    work: impl FnOnce() -> T + Send + 'static,
) -> std::result::Result<T, tokio::task::JoinError> {
    leave_io_task().await;
    if STAGE.get() == Stage::Worker {
        Ok(work())
    } else {
        spawn_blocking(work).await
    }
}

/// Present on HTTP requests only if `graphql_resident_lookups` is set.
#[derive(Clone, Copy)]
struct ResidentLookups;

/// Whether this is the first request its connection's task would answer in
/// place since the runtime last polled it. Such an answer never suspends, so a
/// client that pipelines could otherwise keep the thread for every request it
/// has already sent. Tokio lets a task take 128 steps per poll. The first
/// request takes 100 of them, and one that finds too few left uses a worker.
async fn first_of_poll() -> bool {
    std::future::poll_fn(|context| {
        let first = (0..100).all(|_| {
            let step = std::pin::pin!(tokio::task::consume_budget());
            step.poll(context).is_ready()
        });
        Poll::Ready(first)
    })
    .await
}

/// Bound the parsing and validation done on an I/O task. Named fragments can
/// repeat a selection many times and introspection can visit the whole schema.
/// Validation copies a variable's whole value at each use, so the cost of any
/// variable is not bounded by the length of the query text.
fn starts_on_io_task(request: &Request) -> bool {
    let query = request.query.as_str();
    let name = |byte: &u8| byte.is_ascii_alphanumeric() || *byte == b'_';
    let bytes = query.as_bytes();
    request.variables.is_empty()
        && query.len() <= MAX_IO_TASK_QUERY_BYTES
        && bytes
            .split(|byte| !name(byte))
            .filter(|word| !word.is_empty())
            .count()
            <= MAX_IO_TASK_QUERY_WORDS
        && query.match_indices("...").all(|(at, dots)| {
            // Inline fragments appear once, where they are written.
            let next = query[at + dots.len()..].trim_ascii_start();
            next.starts_with('{') || next.starts_with("on ")
        })
        && query
            .match_indices("__")
            .all(|(at, _)| query[at..].starts_with("__typename"))
}

const MAX_HTTP_BYTES: usize = 16 * 1024;
const MAX_IO_TASK_QUERY_BYTES: usize = 1024;
// Parsing cost follows the names, not the bytes. Words in strings count too.
const MAX_IO_TASK_QUERY_WORDS: usize = 96;
// Row bytes one request may render on an I/O task, counted once for each
// selected field that reads them. Every alias of a list attribute splits and
// encodes the row again, so the size of the rows alone bounds nothing.
const MAX_IO_TASK_RENDER_BYTES: usize = 16 * 1024;
// Values of selected lists one request may render there. Each one is a separate
// allocation and future, so short values cost far more than their bytes.
const MAX_IO_TASK_RENDER_ITEMS: usize = 512;
const MAX_HTTP_REQUESTS: usize = 8;
const MAX_LOOKUPS: usize = 8;
const MAX_RECORDS: usize = 8;
const MAX_SET_NAMES: usize = 8;
const MAX_PREFIXES: usize = sets::MAX_RESULTS;
const MAX_SET_ROOTS: usize = 32;
const MAX_SET_MEMBERS: usize = sets::MAX_RESULTS;
const MAX_SET_MEMBER_BYTES: usize = sets::MAX_RESULT_BYTES;
const MAX_FILTER_VALUES: usize = 32;
const MAX_FILTER_BYTES: usize = 512;
const MAX_COMPLEXITY: usize = 24;
const MAX_DEPTH: usize = 8;
const MAX_RECURSION: usize = MAX_DEPTH + 4;

const INVERSE_FILTERS: &[(&str, &str)] = &[
    ("mntBy", "mnt-by"),
    ("memberOf", "member-of"),
    ("mbrsByRef", "mbrs-by-ref"),
    ("adminC", "admin-c"),
    ("techC", "tech-c"),
    ("zoneC", "zone-c"),
    ("members", "members"),
    ("mpMembers", "mp-members"),
    ("person", "person"),
    ("role", "role"),
    ("origin", "origin"),
];

const OBJECT_INTERFACE: &str = "RPSLObject";
const OBJECT_TYPES: &[(&str, &str)] = &[
    ("as-block", "RPSLAsBlock"),
    ("as-set", "RPSLAsSet"),
    ("aut-num", "RPSLAutNum"),
    ("domain", "RPSLDomain"),
    ("filter-set", "RPSLFilterSet"),
    ("inet-rtr", "RPSLInetRtr"),
    ("inet6num", "RPSLInet6Num"),
    ("inetnum", "RPSLInetnum"),
    ("irt", "RPSLIrt"),
    ("key-cert", "RPSLKeyCert"),
    ("mntner", "RPSLMntner"),
    ("organisation", "RPSLOrganisation"),
    ("peering-set", "RPSLPeeringSet"),
    ("person", "RPSLPerson"),
    ("role", "RPSLRole"),
    ("route", "RPSLRoute"),
    ("route-set", "RPSLRouteSet"),
    ("route6", "RPSLRoute6"),
    ("rtr-set", "RPSLRtrSet"),
];

// Keep syntax reuse local to one schema: never cache variables, validation,
// query views or resolved values. Both admission and schema limits run on hits.
const MAX_PARSED_QUERIES: usize = 64;
const MAX_PARSED_QUERY_BYTES: usize = 4 * 1024;
const MAX_PARSED_CACHE_BYTES: usize = 128 * 1024;

type QueryDocument = async_graphql::parser::types::ExecutableDocument;

// Reuse syntax for common argument lists without keeping their literal values.
// This deliberately handles only ordinary, non-empty printable ASCII strings.
// Each quoted value keeps its width in the key, so all parser line and column
// numbers stay exact. Comments, escapes, block strings and Unicode go through
// the ordinary parser. A miss always parses the unmodified source text first.
struct QueryShape<'a> {
    key: Cow<'a, str>,
    literals: Vec<&'a str>,
}

impl<'a> QueryShape<'a> {
    fn new(query: &'a str) -> Option<Self> {
        if query.len() > MAX_PARSED_QUERY_BYTES || query.contains('#') {
            return None;
        }
        if !query.contains('"') {
            return Some(Self {
                key: Cow::Borrowed(query),
                literals: Vec::new(),
            });
        }
        if !query.is_ascii() || query.contains('\\') {
            return None;
        }
        let mut key = String::with_capacity(query.len());
        let mut literals = Vec::new();
        let mut pieces = query.split('"');
        key.push_str(pieces.next()?);
        while let Some(literal) = pieces.next() {
            if literal.is_empty() || literal.bytes().any(|b| b.is_ascii_control()) {
                return None;
            }
            key.push('"');
            key.extend(std::iter::repeat_n('*', literal.len()));
            key.push('"');
            key.push_str(pieces.next()?);
            literals.push(literal);
        }
        Some(Self {
            key: Cow::Owned(key),
            literals,
        })
    }
}

struct ParsedTemplate {
    document: QueryDocument,
}

impl ParsedTemplate {
    fn new(document: &QueryDocument, literals: &[&str]) -> Option<Self> {
        let document = Self::map_strings(document, literals, |value, literal| {
            if value != literal {
                return None;
            }
            // Drop the allocation containing the original text.
            *value = String::new();
            Some(())
        })?;
        Some(Self { document })
    }

    fn bind(&self, literals: &[&str]) -> Option<QueryDocument> {
        Self::map_strings(&self.document, literals, |value, literal| {
            *value = literal.to_owned();
            Some(())
        })
    }

    // Only cache a template if every quoted value pairs with a whole
    // root argument or list of strings, in source order. Any other string
    // (default, directive, nested input or fragment) prevents a match.
    fn map_strings(
        document: &QueryDocument,
        literals: &[&str],
        mut map: impl FnMut(&mut String, &str) -> Option<()>,
    ) -> Option<QueryDocument> {
        use async_graphql::parser::types::{DocumentOperations, Selection};
        use async_graphql_value::Value as Input;
        let mut document = document.clone();
        if literals.is_empty() {
            return Some(document);
        }
        let operation = match &mut document.operations {
            DocumentOperations::Single(operation) => operation,
            DocumentOperations::Multiple(operations) if operations.len() == 1 => {
                operations.values_mut().next()?
            }
            _ => return None,
        };
        let mut pending = literals.iter().copied();
        for selection in &mut operation.node.selection_set.node.items {
            let Selection::Field(root) = &mut selection.node else {
                continue;
            };
            for (_, argument) in &mut root.node.arguments {
                match &mut argument.node {
                    Input::String(value) => map(value, pending.next()?)?,
                    Input::List(values) if matches!(values.first(), Some(Input::String(_))) => {
                        for item in values {
                            let Input::String(value) = item else {
                                return None;
                            };
                            map(value, pending.next()?)?;
                        }
                    }
                    _ => {}
                }
            }
        }
        pending.next().is_none().then_some(document)
    }
}

#[derive(Default)]
struct ParsedDocuments {
    documents: HashMap<Arc<str>, Arc<ParsedTemplate>>,
    order: VecDeque<Arc<str>>,
    bytes: usize,
}

impl ParsedDocuments {
    fn insert(&mut self, query: &str, template: ParsedTemplate) {
        if query.len() > MAX_PARSED_QUERY_BYTES || self.documents.contains_key(query) {
            return;
        }
        while self.documents.len() >= MAX_PARSED_QUERIES
            || self.bytes + query.len() > MAX_PARSED_CACHE_BYTES
        {
            let Some(oldest) = self.order.pop_front() else {
                break;
            };
            self.bytes -= oldest.len();
            self.documents.remove(&oldest);
        }
        let query: Arc<str> = Arc::from(query);
        self.bytes += query.len();
        self.order.push_back(query.clone());
        self.documents.insert(query, Arc::new(template));
    }
}

#[derive(Default, Clone)]
struct ParsedQueries(Arc<RwLock<ParsedDocuments>>);

#[derive(Clone, Copy)]
enum Output {
    Key,
    Class,
    Source,
    Text,
    RoutePrefix,
    RouteOrigin,
    RpkiStatus,
    RpkiMaxLength,
    RoutePreference,
    Asn,
    FirstAsn,
    LastAsn,
    FirstIp,
    LastIp,
    Prefix,
    PrefixLength,
    Updated,
    Auth,
    Reference(references::Reference),
    Unresolved(&'static str),
    First(&'static str),
    AsnText(&'static str),
    Repeated(&'static str),
    CommaList(&'static str),
}

use references::Reference;

const COMMON_FIELDS: &[(&str, Output)] = &[
    ("rpslPk", Output::Key),
    ("objectClass", Output::Class),
    ("source", Output::Source),
    ("objectText", Output::Text),
    ("updated", Output::Updated),
    ("changed", Output::Repeated("changed")),
    ("mntBy", Output::CommaList("mnt-by")),
    (
        "mntByObjs",
        Output::Reference(Reference::maintainer("mnt-by")),
    ),
    ("notify", Output::Repeated("notify")),
    ("remarks", Output::Repeated("remarks")),
];

const CONTACT_FIELDS: &[(&str, Output)] = &[
    ("nicHdl", Output::Key),
    ("address", Output::Repeated("address")),
    ("eMail", Output::Repeated("e-mail")),
    ("phone", Output::Repeated("phone")),
    ("faxNo", Output::Repeated("fax-no")),
];

fn class_fields(class: &str) -> Vec<(&'static str, Output)> {
    use Output::{CommaList, First, Repeated, Unresolved};
    let mut fields = Vec::new();
    if class != "person" {
        fields.extend([
            ("adminC", CommaList("admin-c")),
            ("techC", CommaList("tech-c")),
            (
                "adminCObjs",
                Output::Reference(Reference::contact("admin-c")),
            ),
            ("techCObjs", Output::Reference(Reference::contact("tech-c"))),
        ]);
    }
    if !matches!(
        class,
        "irt" | "key-cert" | "person" | "role" | "organisation"
    ) {
        fields.push(("descr", Repeated("descr")));
    }
    match class {
        "person" | "role" => {
            fields.extend_from_slice(CONTACT_FIELDS);
            if class == "role" {
                fields.push(("trouble", Repeated("trouble")));
            }
        }
        "as-block" => fields.extend([("asnFirst", Output::FirstAsn), ("asnLast", Output::LastAsn)]),
        "aut-num" => fields.extend([
            ("autNum", Output::Key),
            ("asn", Output::Asn),
            ("asName", First("as-name")),
            ("import", Repeated("import")),
            ("export", Repeated("export")),
            ("importVia", Repeated("import-via")),
            ("exportVia", Repeated("export-via")),
            ("default", Repeated("default")),
            ("mpDefault", Repeated("mp-default")),
            ("mpImport", Repeated("mp-import")),
            ("mpExport", Repeated("mp-export")),
        ]),
        "as-set" | "route-set" | "rtr-set" => {
            fields.extend([
                ("members", CommaList("members")),
                ("mbrsByRef", CommaList("mbrs-by-ref")),
                (
                    "mbrsByRefObjs",
                    Output::Reference(Reference::maintainer("mbrs-by-ref")),
                ),
            ]);
            if class != "as-set" {
                fields.push(("mpMembers", CommaList("mp-members")));
            }
            // Route-set entries are expressions. Only real set references
            // resolve. Weak ASN and router names stay in the scalar lists.
            if class != "route-set" {
                let target = if class == "as-set" {
                    "as-set"
                } else {
                    "rtr-set"
                };
                fields.push((
                    "membersObjs",
                    Output::Reference(Reference::set("members", target)),
                ));
                if class == "rtr-set" {
                    // IRRd declares mpMembersObjs but registers no resolver.
                    fields.push(("mpMembersObjs", Unresolved("RPSLRtrSet")));
                    fields.push((
                        "resolvedMpMembersObjs",
                        Output::Reference(Reference::set("mp-members", target)),
                    ));
                }
            }
        }
        "domain" => fields.extend([
            ("domNet", Repeated("dom-net")),
            ("nserver", Repeated("nserver")),
            ("refer", First("refer")),
            ("subDom", Repeated("sub-dom")),
            ("zoneC", CommaList("zone-c")),
            // Preserve IRRd's nullable result and offer explicit traversal.
            ("zoneCObjs", Unresolved("RPSLContactUnion")),
            (
                "resolvedZoneCObjs",
                Output::Reference(Reference::contact("zone-c")),
            ),
        ]),
        "filter-set" => fields.extend([
            ("filter", First("filter")),
            ("mpFilter", First("mp-filter")),
        ]),
        "peering-set" => fields.extend([
            ("peering", Repeated("peering")),
            ("mpPeering", Repeated("mp-peering")),
        ]),
        "inet-rtr" => fields.extend([
            ("localAs", Output::AsnText("local-as")),
            ("alias", CommaList("alias")),
            ("ifaddr", Repeated("ifaddr")),
            ("interface", Repeated("interface")),
            ("peer", Repeated("peer")),
            ("mpPeer", Repeated("mp-peer")),
            ("rsIn", First("rs-in")),
            ("rsOut", First("rs-out")),
        ]),
        "inetnum" | "inet6num" => fields.extend([
            ("country", Repeated("country")),
            ("geofeed", First("geofeed")),
            ("netname", First("netname")),
            ("revSrv", Repeated("rev-srv")),
            ("status", First("status")),
        ]),
        "route" | "route6" => fields.extend([
            ("origin", Output::RouteOrigin),
            ("asn", Output::Asn),
            ("aggrBndry", First("aggr-bndry")),
            ("aggrMtd", First("aggr-mtd")),
            ("components", First("components")),
            ("exportComps", First("export-comps")),
            ("geoidx", Repeated("geoidx")),
            ("holes", Repeated("holes")),
            ("inject", Repeated("inject")),
            ("roaUri", First("roa-uri")),
            ("rpkiStatus", Output::RpkiStatus),
            ("rpkiMaxLength", Output::RpkiMaxLength),
            ("routePreferenceStatus", Output::RoutePreference),
        ]),
        "organisation" | "irt" => {
            fields.extend_from_slice(&CONTACT_FIELDS[1..]);
            if class == "irt" {
                fields.push(("abuseMailbox", Repeated("abuse-mailbox")));
            } else {
                fields.extend([
                    ("orgName", First("org-name")),
                    ("country", Repeated("country")),
                ]);
            }
        }
        "mntner" => fields.extend([
            ("auth", Output::Auth),
            ("mntNfy", Repeated("mnt-nfy")),
            ("updTo", Repeated("upd-to")),
        ]),
        "key-cert" => fields.extend([
            ("certif", Repeated("certif")),
            ("fingerpr", First("fingerpr")),
            ("method", First("method")),
            ("owner", Repeated("owner")),
        ]),
        _ => {}
    }
    if matches!(class, "route" | "route6" | "inetnum" | "inet6num") {
        fields.extend([("ipFirst", Output::FirstIp), ("ipLast", Output::LastIp)]);
        if class != "inetnum" {
            fields.extend([
                ("prefix", Output::Prefix),
                ("prefixLength", Output::PrefixLength),
            ]);
        }
    }
    let membership = match class {
        "route" | "route6" => Some("route-set"),
        "aut-num" => Some("as-set"),
        "inet-rtr" => Some("rtr-set"),
        _ => None,
    };
    if let Some(target) = membership {
        fields.extend([
            ("memberOf", CommaList("member-of")),
            (
                "memberOfObjs",
                Output::Reference(Reference::set("member-of", target)),
            ),
        ]);
    }
    fields
}

fn camel_case(attribute: &str) -> String {
    let mut words = attribute.split('-');
    let mut result = words.next().unwrap_or_default().to_owned();
    for word in words {
        let (head, tail) = word.split_at(1);
        result.push_str(&head.to_ascii_uppercase());
        result.push_str(tail);
    }
    result
}

#[derive(Clone)]
struct Lookup {
    store: Arc<Store>,
    sources: Arc<[String]>,
    authoritative_sources: Arc<HashSet<String>>,
    slots: Arc<Semaphore>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum QueryFailure {
    Journal,
    RpkiUnavailable,
    Limit,
    Capacity,
    Deadline,
}
impl QueryFailure {
    fn code(self) -> &'static str {
        match self {
            Self::Journal => "RIRRD_JOURNAL_DENIED",
            Self::RpkiUnavailable => "RIRRD_RPKI_UNAVAILABLE",
            Self::Limit => "RIRRD_RESOURCE_LIMIT",
            Self::Capacity => "RIRRD_CAPACITY",
            Self::Deadline => "RIRRD_QUERY_TIMEOUT",
        }
    }
}
fn query_error(kind: QueryFailure, message: impl Into<String>) -> Error {
    Error::new(message).extend_with(|_, extensions| extensions.set("code", kind.code()))
}
fn server_query_error(kind: QueryFailure, message: &str) -> async_graphql::ServerError {
    let mut error = async_graphql::ServerError::new(message, None);
    let mut extensions = async_graphql::ErrorExtensionValues::default();
    extensions.set("code", kind.code());
    error.extensions = Some(extensions);
    error
}
fn query_failure(error: &async_graphql::ServerError) -> Option<QueryFailure> {
    match error.extensions.as_ref()?.get("code")? {
        Value::String(code) if code == QueryFailure::Journal.code() => Some(QueryFailure::Journal),
        Value::String(code) if code == QueryFailure::RpkiUnavailable.code() => {
            Some(QueryFailure::RpkiUnavailable)
        }
        Value::String(code) if code == QueryFailure::Limit.code() => Some(QueryFailure::Limit),
        Value::String(code) if code == QueryFailure::Capacity.code() => {
            Some(QueryFailure::Capacity)
        }
        Value::String(code) if code == QueryFailure::Deadline.code() => {
            Some(QueryFailure::Deadline)
        }
        _ => None,
    }
}

impl Lookup {
    async fn run<T: Send + 'static>(
        &self,
        view: QueryView,
        control: Option<crate::storage::QueryControl>,
        work: impl FnOnce(&Store) -> Result<T> + Send + 'static,
    ) -> async_graphql::Result<T> {
        leave_io_task().await;
        self.run_from(false, view, control, work).await
    }

    /// `resident` promises that `work` neither reads the database nor blocks.
    async fn run_from<T: Send + 'static>(
        &self,
        resident: bool,
        view: QueryView,
        control: Option<crate::storage::QueryControl>,
        work: impl FnOnce(&Store) -> Result<T> + Send + 'static,
    ) -> async_graphql::Result<T> {
        let permit = Arc::clone(&self.slots)
            .try_acquire_owned()
            .map_err(|_| query_error(QueryFailure::Capacity, "Too many concurrent lookups."))?;
        let store = Arc::clone(&self.store);
        let control =
            control.unwrap_or_else(|| crate::storage::QueryControl::new(Duration::from_secs(30)));
        let work = move || {
            let _permit = permit;
            // Keep the same MVCC snapshot through nested store reads, including
            // when an HTTP deadline drops the future before its worker exits.
            view.run(|| control.run(|| work(&store)))
        };
        if resident {
            Ok(work())
        } else {
            query_work(work).await
        }
        .context("GraphQL lookup worker failed")
        .and_then(|result| result)
        .map_err(|error| {
            if error.is::<crate::rov_filter::Unavailable>() {
                return query_error(QueryFailure::RpkiUnavailable, "RPKI validation unavailable.");
            }
            if error.is::<crate::storage::HeavyQueryBusy>() {
                return query_error(QueryFailure::Capacity, "Large query capacity busy; retry later.");
            }
            if error.is::<crate::storage::QueryDeadlineExceeded>() {
                return query_error(QueryFailure::Deadline, "Query timed out.");
            }
            if error.is::<crate::storage::QueryScanLimit>() {
                return query_error(QueryFailure::Limit, "Query exceeds the indexed scan limit; narrow the keys, sources or object classes.");
            }
            if error.is::<sets::LimitExceeded>() || error.is::<crate::storage::QueryMaterializationLimit>() {
                return query_error(QueryFailure::Limit, "Query result exceeds resource limits.");
            }
            tracing::error!(%error, "GraphQL lookup failed");
            Error::new("Lookup failed.")
        })
    }
}

#[derive(Clone)]
struct HttpLimits {
    journal_sources: Arc<HashSet<String>>,
    slots: Arc<Semaphore>,
    timeout: Duration,
}

struct VisibleObject {
    updated: Option<String>,
    journal: Option<Box<[crate::storage::graphql_journal::Entry]>>,
    object: Object,
    rpki_status: Option<&'static str>,
    route_preference: Option<&'static str>,
    auth: Vec<&'static str>,
    text: String,
    attributes: OnceLock<HashMap<String, Vec<String>>>,
}

impl VisibleObject {
    fn new(mut object: Object) -> Self {
        // Never place an authentication value, comment or continuation in a
        // resolver. Only emit fixed placeholders for known password schemes.
        let auth = if object.class == "mntner" {
            object
                .text
                .lines()
                .filter_map(|line| {
                    let (name, value) = line.split_once(':')?;
                    if !name.eq_ignore_ascii_case("auth") {
                        return None;
                    }
                    match value
                        .split_whitespace()
                        .next()?
                        .to_ascii_uppercase()
                        .as_str()
                    {
                        "BCRYPT-PW" => Some("BCRYPT-PW DummyValue  # Filtered for security"),
                        "MD5-PW" => Some("MD5-PW DummyValue  # Filtered for security"),
                        "CRYPT-PW" => Some("CRYPT-PW DummyValue  # Filtered for security"),
                        _ => None,
                    }
                })
                .collect()
        } else {
            Vec::new()
        };
        let text = match object.public_text() {
            Cow::Borrowed(_) => std::mem::take(&mut object.text),
            Cow::Owned(public) => {
                // Keep only public text in the resolver parent. The unused raw
                // buffer can contain maintainer credentials.
                let mut raw = std::mem::take(&mut object.text);
                raw.zeroize();
                public
            }
        };
        Self {
            object,
            updated: None,
            rpki_status: None,
            route_preference: None,
            auth,
            journal: None,
            text,
            attributes: OnceLock::new(),
        }
    }

    fn attributes(&self) -> &HashMap<String, Vec<String>> {
        self.attributes.get_or_init(|| {
            let mut attributes = HashMap::<String, Vec<String>>::new();
            let mut current: Option<(String, String)> = None;
            for line in self.text.lines() {
                if line.starts_with([' ', '\t', '+']) {
                    if let Some((_, value)) = &mut current {
                        value.push(' ');
                        value.push_str(line[1..].split('#').next().unwrap_or_default().trim());
                    }
                    continue;
                }
                if let Some((name, value)) = current.take() {
                    attributes.entry(name).or_default().push(value);
                }
                current = line.split_once(':').map(|(name, value)| {
                    (
                        name.to_ascii_lowercase(),
                        value
                            .split('#')
                            .next()
                            .unwrap_or_default()
                            .trim()
                            .to_owned(),
                    )
                });
            }
            if let Some((name, value)) = current {
                attributes.entry(name).or_default().push(value);
            }
            attributes
        })
    }

    fn comma_values(&self, attribute: &str) -> impl Iterator<Item = &str> {
        self.values(attribute)
            .flat_map(|value| value.split(','))
            .map(str::trim)
            .filter(|value| !value.is_empty())
    }

    fn values(&self, attribute: &str) -> impl Iterator<Item = &str> {
        self.attributes()
            .get(attribute)
            .into_iter()
            .flatten()
            .map(String::as_str)
    }
}

impl Output {
    fn graphql_type(self) -> TypeRef {
        match self {
            Self::Repeated(_) | Self::CommaList(_) => TypeRef::named_nn_list(TypeRef::STRING),
            Self::RpkiStatus => TypeRef::named("RPKIStatus"),
            Self::RoutePreference => TypeRef::named("RoutePreferenceStatus"),
            Self::Asn | Self::FirstAsn | Self::LastAsn => TypeRef::named("ASN"),
            Self::Prefix => TypeRef::named("IP"),
            Self::PrefixLength | Self::RpkiMaxLength => TypeRef::named(TypeRef::INT),
            Self::Auth => TypeRef::named_nn_list(TypeRef::STRING),
            Self::Reference(reference) => TypeRef::named_nn_list(reference.target),
            Self::Unresolved(target) => TypeRef::named_nn_list(target),
            _ => TypeRef::named(TypeRef::STRING),
        }
    }

    fn value(self, parent: &VisibleObject) -> Option<FieldValue<'_>> {
        match self {
            Self::Key => Some(FieldValue::value(parent.object.key.clone())),
            Self::Updated => parent.updated.clone().map(FieldValue::value),
            Self::Unresolved(_) => None,
            Self::Auth => (!parent.auth.is_empty()).then(|| {
                FieldValue::value(Value::List(
                    parent.auth.iter().copied().map(Value::from).collect(),
                ))
            }),
            Self::Reference(_) => unreachable!("references have a dedicated resolver"),
            Self::RoutePreference => parent
                .route_preference
                .map(|value| FieldValue::value(Value::Enum(Name::new(value)))),
            Self::RpkiMaxLength => {
                let span = crate::storage::graphql::IpSpan::for_key(
                    &parent.object.class,
                    &parent.object.key,
                )?;
                let length = parent
                    .values("rpki-max-length")
                    .next()
                    .or_else(|| {
                        // Only synthetic validated routes use the generic attribute.
                        if parent.object.source == "RPKI" {
                            parent.values("max-length").next()
                        } else {
                            None
                        }
                    })?
                    .parse::<u8>()
                    .ok()?;
                let prefix_length = span.length?;
                (prefix_length..=if span.v6 { 128 } else { 32 })
                    .contains(&length)
                    .then(|| FieldValue::value(length))
            }
            Self::Asn | Self::FirstAsn | Self::LastAsn => {
                let (first, last) =
                    crate::storage::graphql::asn_range(&parent.object.class, &parent.object.key)?;
                Some(FieldValue::value(if matches!(self, Self::LastAsn) {
                    last
                } else {
                    first
                }))
            }
            Self::FirstIp | Self::LastIp | Self::Prefix | Self::PrefixLength => {
                let ip = crate::storage::graphql::IpSpan::for_key(
                    &parent.object.class,
                    &parent.object.key,
                )?;
                match self {
                    Self::FirstIp => Some(FieldValue::value(ip.address(ip.first))),
                    Self::LastIp => Some(FieldValue::value(ip.address(ip.last))),
                    Self::Prefix => Some(FieldValue::value(format!(
                        "{}/{}",
                        ip.address(ip.first),
                        ip.length?
                    ))),
                    Self::PrefixLength => Some(FieldValue::value(ip.length?)),
                    _ => unreachable!(),
                }
            }
            Self::Class => Some(FieldValue::value(parent.object.class.clone())),
            Self::Source => Some(FieldValue::value(parent.object.source.clone())),
            Self::Text => Some(FieldValue::value(parent.text.clone())),
            Self::RpkiStatus => parent
                .rpki_status
                .map(|status| FieldValue::value(Value::Enum(Name::new(status)))),
            Self::RoutePrefix => parent
                .object
                .key
                .rsplit_once("AS")
                .map(|(prefix, _)| FieldValue::value(prefix.to_ascii_lowercase())),
            Self::RouteOrigin => parent
                .object
                .key
                .rsplit_once("AS")
                .map(|(_, asn)| FieldValue::value(format!("AS{asn}"))),
            Self::First(attribute) => parent.values(attribute).next().map(FieldValue::value),
            Self::AsnText(attribute) => parent.values(attribute).next().and_then(|value| {
                let prefix = value.get(..2)?;
                if !prefix.eq_ignore_ascii_case("AS") {
                    return None;
                }
                let number = value.get(2..)?.parse::<u32>().ok()?;
                Some(FieldValue::value(format!("AS{number}")))
            }),
            Self::Repeated(attribute) => parent.attributes().get(attribute).map(|values| {
                FieldValue::value(Value::List(
                    values.iter().cloned().map(Value::String).collect(),
                ))
            }),
            Self::CommaList(attribute) => parent.attributes().get(attribute).map(|_| {
                FieldValue::value(Value::List(
                    parent
                        .comma_values(attribute)
                        .map(|value| {
                            Value::String(
                                if parent.object.class == "route-set" && value.contains('/') {
                                    value.to_ascii_lowercase()
                                } else {
                                    value.to_ascii_uppercase()
                                },
                            )
                        })
                        .collect(),
                ))
            }),
        }
    }

    fn validate_size(
        self,
        parent: &VisibleObject,
        ctx: &ResolverContext<'_>,
    ) -> async_graphql::Result<()> {
        let budget = || &ctx.data_unchecked::<Arc<RequestState>>().objects;
        match self {
            Self::First(field) | Self::AsnText(field) => {
                budget().charge_values(parent.values(field).take(1))
            }
            Self::Repeated(field) => budget().charge_values(parent.values(field)),
            Self::CommaList(field) => budget().charge_values(parent.comma_values(field)),
            Self::Auth => budget().charge_values(parent.auth.iter().copied()),
            _ => Ok(()),
        }
    }

    fn field(self, name: impl Into<String>) -> Field {
        if let Self::Reference(reference) = self {
            return reference.field(name);
        }
        Field::new(name, self.graphql_type(), move |ctx| {
            match ctx
                .parent_value
                .try_downcast_ref::<VisibleObject>()
                .and_then(|parent| {
                    self.validate_size(parent, &ctx)?;
                    Ok(parent)
                }) {
                Ok(parent) => FieldFuture::Value(self.value(parent)),
                Err(error) => {
                    FieldFuture::new(async move { Err::<Option<FieldValue<'_>>, _>(error) })
                }
            }
        })
    }
}

fn type_name(class: &str) -> Option<&'static str> {
    OBJECT_TYPES
        .iter()
        .find_map(|&(name, type_name)| (class == name).then_some(type_name))
}

// GraphQL coerces an individual value into a singleton list. Dynamic
// resolvers also receive unwrapped scalar literals and variables.
fn input_sequence(value: &Value) -> &[Value] {
    match value {
        Value::List(items) => items,
        one => std::slice::from_ref(one),
    }
}

fn list_filter(
    ctx: &ResolverContext<'_>,
    name: &str,
) -> async_graphql::Result<Option<Vec<String>>> {
    let Some(value) = ctx.args.get(name).filter(|value| !value.is_null()) else {
        return Ok(None);
    };
    let list = input_sequence(value.as_value());
    if list.len() > MAX_FILTER_VALUES {
        return Err(query_error(
            QueryFailure::Limit,
            format!("Too many values for {name}."),
        ));
    }
    let mut values = Vec::with_capacity(list.len());
    for entry in list.iter() {
        let Value::String(value) = entry else {
            return Err(Error::new(format!("Invalid value for {name}.")));
        };
        let value = value.trim();
        if value.is_empty() || value.len() > MAX_FILTER_BYTES || value.chars().any(char::is_control)
        {
            return Err(Error::new(format!("Invalid value for {name}.")));
        }
        values.push(value.to_owned());
    }
    Ok(Some(values))
}

/// IRRd settings which shape GraphQL answers as well as WHOIS ones. The
/// default changes nothing.
#[derive(Clone, Default)]
pub(crate) struct QueryDefaults {
    /// `sources_default` as physical sources, for a query without `sources`.
    pub(crate) sources: Option<Arc<[String]>>,
    pub(crate) ipv4_only_route_set_members: bool,
}

/// Physical sources in priority order. Configuration enforces uniqueness,
/// and both named defaults and explicit lists deduplicate on alias expansion.
/// Share the configured slices with the worker instead of cloning each name.
fn source_filter(
    ctx: &ResolverContext<'_>,
    configured: &Arc<[String]>,
) -> async_graphql::Result<Arc<[String]>> {
    if ctx.args.get("sources").is_none_or(|value| value.is_null()) {
        let defaults = ctx.data_unchecked::<QueryDefaults>().sources.as_ref();
        return Ok(defaults.unwrap_or(configured).clone());
    }
    let names = source_names(ctx, configured)?;
    if names.as_slice() == configured.as_ref() {
        return Ok(configured.clone());
    }
    if let [source] = names.as_slice()
        && configured.contains(source)
    {
        return Ok(names.into());
    }
    query_sources::expand(&names, configured, ctx.data_unchecked::<SourceAliases>())
        .map(Into::into)
        .ok_or_else(|| Error::new("Unknown source."))
}

fn source_names(
    ctx: &ResolverContext<'_>,
    configured: &[String],
) -> async_graphql::Result<Vec<String>> {
    let aliases = ctx.data_unchecked::<SourceAliases>();
    let sources = list_filter(ctx, "sources")?.map_or_else(
        || query_sources::available(configured, aliases),
        |mut sources| {
            sources
                .iter_mut()
                .for_each(|source| source.make_ascii_uppercase());
            sources
        },
    );
    if sources
        .iter()
        .any(|source| !query_sources::known(source, configured, aliases))
    {
        return Err(Error::new("Unknown source."));
    }
    Ok(sources)
}

async fn objects(ctx: ResolverContext<'_>) -> async_graphql::Result<Option<FieldValue<'_>>> {
    let lookup = ctx.data::<Lookup>()?;
    let keys = list_filter(&ctx, "rpslPk")?;
    // The exact-key path has no inverse or extended filters to decode.
    // An explicit limit, trace flag or any other argument (even null)
    // still goes through the full parser. Both paths share the resolver.
    let key_only = keys.is_some()
        && ctx
            .args
            .keys()
            .all(|arg| matches!(arg.as_str(), "rpslPk" | "sources" | "objectClass"));
    let (filters, options, limit) = if key_only {
        (Vec::new(), Default::default(), MAX_RECORDS)
    } else {
        let mut filters = Vec::new();
        for &(argument, field) in INVERSE_FILTERS {
            if let Some(values) = list_filter(&ctx, argument)? {
                let mut seen = HashSet::new();
                let values = values
                    .into_iter()
                    .map(|value| value.to_uppercase())
                    .filter(|value| seen.insert(value.clone()))
                    .collect();
                filters.push(InverseFilter { field, values });
            }
        }
        let (options, limit) = filters::parse(&ctx, keys.is_some() || !filters.is_empty())?;
        (filters, options, limit)
    };
    let extended = options.active() || (keys.is_none() && filters.is_empty());
    let classes = list_filter(&ctx, "objectClass")?;
    let sources = source_filter(&ctx, &lookup.sources)?;

    // Derive the projection from validated field names, including fragment
    // selections. Aliases do not change the underlying name. Every other
    // field keeps the normal materialization and public text redaction.
    let mut updated = false;
    let mut needs_journal = false;
    // Count each selection, including aliases and fields in fragments.
    let (mut selected, mut text_copies, mut lists) = (0_usize, 0_usize, 0_usize);
    for field in ctx.field().selection_set() {
        selected += 1;
        match field.name() {
            "rpslPk" | "objectClass" | "source" | "__typename" => {}
            "updated" => updated = true,
            "objectText" => text_copies += 1,
            name => {
                needs_journal |= name == "journal";
                lists += 1;
            }
        }
    }
    let rendered = text_copies + lists;
    let fields = if rendered == 0 && filters.is_empty() && !extended {
        ExactFields::Identity
    } else {
        ExactFields::Complete
    };
    let journal = if needs_journal {
        journal::request(&ctx, &sources, options.explicit_status())?
    } else {
        None
    };

    if keys.as_ref().is_some_and(Vec::is_empty)
        || sources.is_empty()
        || classes.as_ref().is_some_and(Vec::is_empty)
        || options.empty()
    {
        return Ok(Some(FieldValue::list(Vec::<FieldValue<'_>>::new())));
    }

    let request = ctx.data_unchecked::<Arc<RequestState>>().clone();
    let copies = text_copies.max(1);
    let view = ctx.data::<QueryView>()?.clone();
    let classes = classes.unwrap_or_default();
    // Everything else the closure below does for these rows is in memory:
    // no timestamps, journal, inverse index or visibility policy.
    let resident = if STAGE.get() == Stage::Resident
        && filters.is_empty()
        && !extended
        && !updated
        && journal.is_none()
    {
        lookup
            .store
            .resident_objects(
                &view,
                keys.as_deref().unwrap_or_default(),
                &sources,
                &classes,
                limit,
                fields,
            )
            .filter(|rows| {
                // The fields of these rows resolve and encode where the rows
                // were found. All root aliases share one allowance; past it
                // the worker repeats the lookup and renders there.
                let bytes: usize = rows
                    .iter()
                    .map(|row| {
                        let name = row.source.len() + row.class.len() + row.key.len();
                        selected * name + rendered * row.text.len()
                    })
                    .sum();
                // Commas and lines bound the values of any one list.
                if request.render_bytes.fetch_add(bytes, Ordering::Relaxed) + bytes
                    > MAX_IO_TASK_RENDER_BYTES
                {
                    return false;
                }
                if lists == 0 {
                    return true;
                }
                let items: usize = rows
                    .iter()
                    .map(|row| {
                        let values = row.text.bytes().filter(|b| matches!(b, b',' | b'\n'));
                        lists * (values.count() + 1)
                    })
                    .sum();
                request.render_items.fetch_add(items, Ordering::Relaxed) + items
                    <= MAX_IO_TASK_RENDER_ITEMS
            })
    } else {
        None
    };
    if resident.is_none() {
        leave_io_task().await;
    }
    let (records, histories) = lookup
        .run_from(
            resident.is_some(),
            view,
            ctx.data_opt::<crate::storage::QueryControl>().cloned(),
            move |store| {
                let records = if let Some(records) = resident {
                    records
                } else if extended {
                    store.graphql_objects(
                        keys.as_deref(),
                        &sources,
                        &classes,
                        &filters,
                        &options,
                        limit,
                    )?
                } else if filters.is_empty() {
                    store.exact_object_fields(
                        &keys.unwrap_or_default(),
                        &sources,
                        &classes,
                        limit,
                        fields,
                    )?
                } else {
                    store.filtered_objects(keys.as_deref(), &sources, &classes, &filters, limit)?
                };
                request.objects.charge_roots(&records, copies)?;
                let times = store.graphql_times(updated)?;
                let histories = journal
                    .map(|(budget, copies)| store.graphql_journal(&records, &budget, copies))
                    .transpose()?
                    .unwrap_or_default();
                // Capture status beside each record under the same pinned
                // database/validator view, never during later field rendering.
                let records = records
                    .into_iter()
                    .map(|record| {
                        let status = match fields {
                            ExactFields::Complete => store.graphql_rpki_status(
                                &record.source,
                                &record.class,
                                &record.key,
                            ),
                            ExactFields::Identity => None,
                        };
                        let preference = if fields == ExactFields::Complete
                            && matches!(record.class.as_str(), "route" | "route6")
                        {
                            Some(store.route_preference_status(
                                &record.source,
                                &record.class,
                                &record.key,
                            )?)
                        } else {
                            None
                        };
                        let stamp = times.updated(&record)?;
                        Ok((record, status, preference, stamp))
                    })
                    .collect::<Result<Vec<_>>>()?;
                Ok((records, histories))
            },
        )
        .await?;

    let mut histories = histories.into_iter();
    let objects = records
        .into_iter()
        .map(|(record, status, preference, stamp)| {
            let class = type_name(&record.class)
                .ok_or_else(|| Error::new("Unknown stored object class."))?;
            let mut object = VisibleObject::new(record);
            object.updated = stamp;
            object.rpki_status = status;
            object.route_preference = preference;
            object.journal = histories.next();
            Ok(FieldValue::owned_any(object).with_type(class))
        })
        .collect::<async_graphql::Result<Vec<_>>>()?;
    Ok(Some(FieldValue::list(objects)))
}

struct Prefixes {
    key: Value,
    prefixes: Arc<Vec<String>>,
}

// Dynamic GraphQL's generic list resolver allocates one future/context per
// scalar. Millions of already-validated IP strings need only a value list.
// This per-request extension runs after normal document/schema validation and
// only intercepts our indexed prefix fields; aliases/directives keep their
// normal execution and introspection behavior.
struct PrefixListEntry {
    values: Arc<Vec<String>>,
    budget: Arc<sets::ResultBudget>,
    routes: bool,
    renders: AtomicUsize,
}
#[derive(Default)]
struct RequestState {
    prefixes: Mutex<HashMap<String, Arc<PrefixListEntry>>>,
    // Prefix workers share a separate Arc only when a query requests them.
    prefix_budget: OnceLock<Arc<sets::ResultBudget>>,
    objects: references::Budget,
    // Row bytes and list values already rendered on an I/O task; see
    // MAX_IO_TASK_RENDER_BYTES and MAX_IO_TASK_RENDER_ITEMS.
    render_bytes: AtomicUsize,
    render_items: AtomicUsize,
}
struct PrefixListExtension(Arc<RequestState>);
struct PrefixLists;
impl async_graphql::extensions::ExtensionFactory for PrefixLists {
    fn create(&self) -> Arc<dyn async_graphql::extensions::Extension> {
        Arc::new(PrefixListExtension(Arc::new(RequestState::default())))
    }
}
#[async_graphql::async_trait::async_trait]
impl async_graphql::extensions::Extension for PrefixListExtension {
    async fn parse_query(
        &self,
        ctx: &async_graphql::extensions::ExtensionContext<'_>,
        query: &str,
        variables: &async_graphql::Variables,
        next: async_graphql::extensions::NextParseQuery<'_>,
    ) -> async_graphql::ServerResult<QueryDocument> {
        let uses = limits::check_text(query)?;
        let is_type = |name: &str| ctx.schema_env.registry.types.contains_key(name);
        // Every document passes the limits before validation. One that is not
        // small also leaves its I/O task first. A cached template has the shape
        // of a document that passed all limits but those on variables.
        let parse = async || {
            if query.contains("fragment")
                && let Ok(document) = async_graphql::parser::parse_query(query)
            {
                limits::check_expansion(&document)?;
            }
            let document = next.run(ctx, query, variables).await?;
            limits::leave_unless_small(&document).await;
            limits::check_variables(&document, uses, variables, is_type)?;
            limits::check_document(&document)?;
            Ok(document)
        };
        let Some(shape) = QueryShape::new(query) else {
            return parse().await;
        };
        // Clone only the Arc under the lock. Parsing and binding never
        // serialize clients, and contention just skips this optimization.
        let cache = &ctx.data_unchecked::<ParsedQueries>().0;
        let cached = cache
            .try_read()
            .ok()
            .and_then(|cache| cache.documents.get(shape.key.as_ref()).cloned());
        if let Some(document) = cached.and_then(|template| template.bind(&shape.literals)) {
            limits::leave_unless_small(&document).await;
            limits::check_variables(&document, uses, variables, is_type)?;
            return Ok(document);
        }
        let document = parse().await?;
        if let Some(template) = ParsedTemplate::new(&document, &shape.literals)
            && let Ok(mut cache) = cache.try_write()
        {
            cache.insert(&shape.key, template);
        }
        Ok(document)
    }

    async fn execute(
        &self,
        ctx: &async_graphql::extensions::ExtensionContext<'_>,
        operation_name: Option<&str>,
        next: async_graphql::extensions::NextExecute<'_>,
    ) -> async_graphql::Response {
        let mut response = next.run(ctx, operation_name).await;
        journal::bound_response(ctx.data_opt::<journal::Access>(), &mut response);
        // Never expose another alias's completed prefixes alongside a failed
        // bounded routing result. Clients must receive a complete answer or an
        // explicit error, not a plausible partial configuration.
        if response
            .errors
            .iter()
            .any(|error| query_failure(error).is_some())
        {
            response.data = Value::Null;
        }
        response
    }

    async fn prepare_request(
        &self,
        ctx: &async_graphql::extensions::ExtensionContext<'_>,
        request: Request,
        next: async_graphql::extensions::NextPrepareRequest<'_>,
    ) -> async_graphql::ServerResult<Request> {
        // Pin one committed database generation for every alias and result row.
        // The snapshot is request data, never a response/body extension: slow
        // downloads retain their output lease without pinning old database pages.
        let lookup = request
            .data
            .get(&std::any::TypeId::of::<Lookup>())
            .and_then(|value| value.downcast_ref::<Lookup>())
            .unwrap_or_else(|| ctx.data_unchecked::<Lookup>());
        let resident = if STAGE.get() == Stage::Resident {
            lookup.store.resident_query_view()
        } else {
            None
        };
        let view = match resident {
            Some(view) => view,
            None => {
                let store = lookup.store.clone();
                query_work(move || store.public_query_view())
                    .await
                    .context("GraphQL snapshot worker failed")
                    .and_then(|result| result)
                    .map_err(|error| {
                        tracing::error!(%error, "GraphQL snapshot failed");
                        async_graphql::ServerError::new("Lookup failed.", None)
                    })?
            }
        };
        next.run(ctx, request.data(self.0.clone()).data(view)).await
    }

    async fn resolve(
        &self,
        ctx: &async_graphql::extensions::ExtensionContext<'_>,
        info: async_graphql::extensions::ResolveInfo<'_>,
        next: async_graphql::extensions::NextResolve<'_>,
    ) -> async_graphql::ServerResult<Option<Value>> {
        if !info.is_for_introspection
            && info.name == "prefixes"
            && matches!(info.parent_type, "ASNPrefixes" | "AsSetPrefixes")
        {
            let entry = info.path_node.parent.and_then(|parent| {
                self.0
                    .prefixes
                    .lock()
                    .expect("prefix list cache")
                    .get(&parent.to_string())
                    .cloned()
            });
            if let Some(entry) = entry {
                let additional = entry.renders.fetch_add(1, Ordering::Relaxed) != 0;
                let control = ctx
                    .data_opt::<crate::storage::QueryControl>()
                    .cloned()
                    .unwrap_or_else(|| crate::storage::QueryControl::new(Duration::from_secs(30)));
                let result = query_work(move || {
                    control.run(|| {
                        entry
                            .values
                            .iter()
                            .map(|value| {
                                crate::storage::check_query_deadline()?;
                                if additional {
                                    if entry.routes {
                                        entry.budget.charge_route(value.len() + 1)?;
                                    } else {
                                        entry.budget.charge(value.len() + 1)?;
                                    }
                                }
                                Ok(Value::String(value.clone()))
                            })
                            .collect::<Result<Vec<_>>>()
                            .map(Value::List)
                    })
                })
                .await;
                return match result {
                    Ok(Ok(value)) => Ok(Some(value)),
                    Ok(Err(error)) => {
                        let (kind, message) = if error.is::<crate::storage::HeavyQueryBusy>() {
                            (
                                QueryFailure::Capacity,
                                "Large query capacity busy; retry later.",
                            )
                        } else if error.is::<crate::storage::QueryDeadlineExceeded>() {
                            (QueryFailure::Deadline, "Query timed out.")
                        } else {
                            (QueryFailure::Limit, "Query result exceeds resource limits.")
                        };
                        Err(server_query_error(kind, message))
                    }
                    Err(_) => Err(async_graphql::ServerError::new("Lookup failed.", None)),
                };
            }
        }
        next.run(ctx, info).await
    }
}

fn prefix_type(name: &str, key: &str, key_type: &str) -> GraphqlObject {
    GraphqlObject::new(name)
        .field(Field::new(key, TypeRef::named_nn(key_type), |ctx| {
            FieldFuture::new(async move {
                let row = ctx.parent_value.try_downcast_ref::<Prefixes>()?;
                Ok(Some(FieldValue::value(row.key.clone())))
            })
        }))
        .field(Field::new(
            "prefixes",
            TypeRef::named_nn_list("IP"),
            |ctx| {
                FieldFuture::new(async move {
                    let row = ctx.parent_value.try_downcast_ref::<Prefixes>()?;
                    Ok(Some(FieldValue::list(
                        row.prefixes.iter().map(FieldValue::value),
                    )))
                })
            },
        ))
}

fn asn_value(value: &Value) -> Option<u32> {
    match value {
        Value::Number(number) => u32::try_from(number.as_u64()?).ok(),
        Value::String(number) if number.bytes().all(|byte| byte.is_ascii_digit()) => {
            number.parse().ok()
        }
        _ => None,
    }
}

fn ip_family(ctx: &ResolverContext<'_>) -> async_graphql::Result<Option<bool>> {
    match ctx
        .args
        .get("ipVersion")
        .filter(|value| !value.is_null())
        .map(|value| value.i64())
        .transpose()?
    {
        None | Some(0) => Ok(None),
        Some(4) => Ok(Some(false)),
        Some(6) => Ok(Some(true)),
        Some(_) => Err(Error::new("ipVersion must be 4 or 6.")),
    }
}

fn prefix_values(
    ctx: &ResolverContext<'_>,
    routes: bool,
    rows: Option<Vec<Prefixes>>,
) -> async_graphql::Result<Option<FieldValue<'static>>> {
    let rows = rows.ok_or_else(|| {
        query_error(
            QueryFailure::Limit,
            "Query exceeds the prefix result budget.",
        )
    })?;
    if let Some(cache) = ctx.data_opt::<Arc<RequestState>>() {
        let prefix = ctx
            .path_node
            .as_ref()
            .map(ToString::to_string)
            .unwrap_or_default();
        let budget = result_budget(ctx);
        let mut cache = cache.prefixes.lock().expect("prefix list cache");
        for (index, row) in rows.iter().enumerate() {
            cache.insert(
                format!("{prefix}.{index}"),
                Arc::new(PrefixListEntry {
                    values: row.prefixes.clone(),
                    budget: budget.clone(),
                    routes,
                    renders: AtomicUsize::new(0),
                }),
            );
        }
    }
    Ok(Some(FieldValue::list(
        rows.into_iter().map(FieldValue::owned_any),
    )))
}

fn result_budget(ctx: &ResolverContext<'_>) -> Arc<sets::ResultBudget> {
    ctx.data_opt::<Arc<sets::ResultBudget>>()
        .cloned()
        .or_else(|| {
            ctx.data_opt::<Arc<RequestState>>()
                .map(|state| state.prefix_budget.get_or_init(Default::default).clone())
        })
        .unwrap_or_default()
}

async fn asn_prefixes(ctx: ResolverContext<'_>) -> async_graphql::Result<Option<FieldValue<'_>>> {
    let lookup = ctx.data::<Lookup>()?;
    let asns = input_sequence(ctx.args.try_get("asns")?.as_value());
    if asns.len() > MAX_FILTER_VALUES {
        return Err(query_error(
            QueryFailure::Limit,
            "Too many values for asns.",
        ));
    }
    let asns = asns
        .iter()
        .map(|asn| asn_value(asn).ok_or_else(|| Error::new("Invalid ASN.")))
        .collect::<async_graphql::Result<Vec<_>>>()?;
    let sources = source_filter(&ctx, &lookup.sources)?;
    let family = ip_family(&ctx)?;
    let budget = result_budget(&ctx);
    let rows = lookup
        .run(
            ctx.data::<QueryView>()?.clone(),
            ctx.data_opt::<crate::storage::QueryControl>().cloned(),
            move |store| {
                let mut remaining = MAX_PREFIXES;
                let mut remaining_scans = 2_000_000usize;
                let mut rows = Vec::with_capacity(asns.len());
                for asn in asns {
                    let origin = format!("AS{asn}");
                    let mut prefixes = Vec::new();
                    // Keep just one owned string per distinct prefix while
                    // deduplicating in source order. A single source already
                    // guarantees uniqueness and needs no index.
                    let mut distinct = (sources.len() > 1).then(IndexSet::<String>::new);
                    for (class, ipv6) in [("route", false), ("route6", true)] {
                        if family.is_none_or(|requested| requested == ipv6) {
                            store.visit_origin_prefixes(class, &origin, &sources, |prefix| {
                                remaining_scans = remaining_scans
                                    .checked_sub(1)
                                    .ok_or(crate::storage::QueryScanLimit)?;
                                let prefix = prefix.to_ascii_lowercase();
                                // Charge every scan, but only unique outputs.
                                if distinct.as_ref().is_some_and(|set| set.contains(&prefix)) {
                                    return Ok(());
                                }
                                budget.charge(prefix.len() + 1)?;
                                remaining = remaining
                                    .checked_sub(1)
                                    .ok_or(crate::storage::QueryMaterializationLimit)?;
                                if let Some(set) = &mut distinct {
                                    set.insert(prefix);
                                } else {
                                    prefixes.push(prefix);
                                }
                                Ok(())
                            })?;
                        }
                    }
                    if let Some(set) = distinct {
                        prefixes = set.into_iter().collect();
                    }
                    rows.push(Prefixes {
                        key: Value::from(asn),
                        prefixes: Arc::new(prefixes),
                    });
                }
                Ok(Some(rows))
            },
        )
        .await?;
    prefix_values(&ctx, false, rows)
}

fn set_names(ctx: &ResolverContext<'_>) -> async_graphql::Result<Vec<String>> {
    let mut names = list_filter(ctx, "setNames")?.ok_or_else(|| Error::new("Missing setNames."))?;
    if names.len() > MAX_SET_NAMES {
        return Err(query_error(
            QueryFailure::Limit,
            "Too many values for setNames.",
        ));
    }
    filters::reject_trace(ctx)?;
    let mut seen = HashSet::new();
    names.retain_mut(|name| {
        name.make_ascii_uppercase();
        seen.insert(name.clone())
    });
    Ok(names)
}

async fn as_set_prefixes(
    ctx: ResolverContext<'_>,
) -> async_graphql::Result<Option<FieldValue<'_>>> {
    let lookup = ctx.data::<Lookup>()?;
    let names = set_names(&ctx)?;
    let sources = source_filter(&ctx, &lookup.sources)?;
    let family = ip_family(&ctx)?;
    let excluded = list_filter(&ctx, "excludeSets")?.unwrap_or_default();
    let budget = result_budget(&ctx);
    let rows = lookup
        .run(
            ctx.data::<QueryView>()?.clone(),
            ctx.data_opt::<crate::storage::QueryControl>().cloned(),
            move |store| {
                let mut remaining = sets::MAX_ROUTE_RESULTS;
                let mut rows = Vec::with_capacity(names.len());
                for name in names {
                    let prefixes = routes_for_as_set_with_budget(
                        store,
                        &sources,
                        &name,
                        family,
                        &excluded,
                        Some(budget.clone()),
                    )?;
                    if prefixes.len() > remaining {
                        return Ok(None);
                    }
                    remaining -= prefixes.len();
                    rows.push(Prefixes {
                        key: Value::from(name),
                        prefixes: Arc::new(prefixes),
                    });
                }
                Ok(Some(rows))
            },
        )
        .await?;
    prefix_values(&ctx, true, rows)
}

struct SetMembers {
    rpsl_pk: String,
    root_source: String,
    members: Vec<String>,
}

fn set_members_type() -> GraphqlObject {
    GraphqlObject::new("SetMembers")
        .field(Field::new(
            "rpslPk",
            TypeRef::named_nn(TypeRef::STRING),
            |ctx| {
                FieldFuture::new(async move {
                    let row = ctx.parent_value.try_downcast_ref::<SetMembers>()?;
                    Ok(Some(FieldValue::value(row.rpsl_pk.clone())))
                })
            },
        ))
        .field(Field::new(
            "rootSource",
            TypeRef::named_nn(TypeRef::STRING),
            |ctx| {
                FieldFuture::new(async move {
                    let row = ctx.parent_value.try_downcast_ref::<SetMembers>()?;
                    Ok(Some(FieldValue::value(row.root_source.clone())))
                })
            },
        ))
        .field(Field::new(
            "members",
            TypeRef::named_nn_list(TypeRef::STRING),
            |ctx| {
                FieldFuture::new(async move {
                    let row = ctx.parent_value.try_downcast_ref::<SetMembers>()?;
                    Ok(Some(FieldValue::list(
                        row.members.iter().map(FieldValue::value),
                    )))
                })
            },
        ))
}

async fn recursive_set_members(
    ctx: ResolverContext<'_>,
) -> async_graphql::Result<Option<FieldValue<'_>>> {
    let lookup = ctx.data::<Lookup>()?;
    let names = set_names(&ctx)?;
    let sources = source_filter(&ctx, &lookup.sources)?;
    let root_source = ctx
        .args
        .get("rootSource")
        .filter(|value| !value.is_null())
        .map(|value| value.string().map(|name| name.trim().to_ascii_uppercase()))
        .transpose()?;
    if root_source
        .as_ref()
        .is_some_and(|source| !lookup.sources.contains(source))
    {
        return Err(Error::new("Unknown rootSource."));
    }
    let depth = ctx
        .args
        .get("depth")
        .filter(|value| !value.is_null())
        .map(|value| value.i64())
        .transpose()?
        .unwrap_or(0);
    let depth = usize::try_from(depth)
        .ok()
        .filter(|&depth| depth <= sets::MAX_DEPTH)
        .ok_or_else(|| {
            query_error(
                QueryFailure::Limit,
                format!("depth must be between 0 and {}.", sets::MAX_DEPTH),
            )
        })?;
    let depth = (depth != 0).then_some(depth);
    let excluded = list_filter(&ctx, "excludeSets")?.unwrap_or_default();
    let ipv4_only = ctx
        .data_unchecked::<QueryDefaults>()
        .ipv4_only_route_set_members;
    let budget = result_budget(&ctx);
    let rows = lookup
        .run(
            ctx.data::<QueryView>()?.clone(),
            ctx.data_opt::<crate::storage::QueryControl>().cloned(),
            move |store| {
                let root_sources = root_source
                    .as_ref()
                    .map_or(sources.as_ref(), std::slice::from_ref);
                let mut rows = Vec::new();
                let mut members_remaining = MAX_SET_MEMBERS;
                let mut bytes_remaining = MAX_SET_MEMBER_BYTES;
                for name in names {
                    for source in root_sources {
                        let members = recursive_members_at_root(
                            store,
                            &sources,
                            source,
                            &name,
                            depth,
                            &excluded,
                            Some(budget.clone()),
                        )?;
                        if members.is_none() && root_source.is_none() {
                            continue;
                        }
                        let mut members = members.unwrap_or_default();
                        if ipv4_only {
                            members.retain(|member| !crate::whois::ipv6_member(member));
                        }
                        let bytes = members.iter().map(|member| member.len() + 1).sum::<usize>();
                        if rows.len() == MAX_SET_ROOTS
                            || members.len() > members_remaining
                            || bytes > bytes_remaining
                        {
                            return Ok(None);
                        }
                        members_remaining -= members.len();
                        bytes_remaining -= bytes;
                        rows.push(SetMembers {
                            rpsl_pk: name.clone(),
                            root_source: source.clone(),
                            members,
                        });
                    }
                }
                Ok(Some(rows))
            },
        )
        .await?
        .ok_or_else(|| {
            query_error(
                QueryFailure::Limit,
                "Set expansion result exceeds GraphQL limits.",
            )
        })?;
    Ok(Some(FieldValue::list(
        rows.into_iter().map(FieldValue::owned_any),
    )))
}

struct OriginValidation {
    prefix: String,
    asn: u32,
    enabled: bool,
    status: Option<&'static str>,
}

fn origin_validation_type() -> GraphqlObject {
    GraphqlObject::new("OriginValidation")
        .field(Field::new("prefix", TypeRef::named_nn("IP"), |ctx| {
            FieldFuture::new(async move {
                let row = ctx.parent_value.try_downcast_ref::<OriginValidation>()?;
                Ok(Some(FieldValue::value(row.prefix.clone())))
            })
        }))
        .field(Field::new("asn", TypeRef::named_nn("ASN"), |ctx| {
            FieldFuture::new(async move {
                let row = ctx.parent_value.try_downcast_ref::<OriginValidation>()?;
                Ok(Some(FieldValue::value(row.asn)))
            })
        }))
        .field(Field::new(
            "enabled",
            TypeRef::named_nn(TypeRef::BOOLEAN),
            |ctx| {
                FieldFuture::new(async move {
                    let row = ctx.parent_value.try_downcast_ref::<OriginValidation>()?;
                    Ok(Some(FieldValue::value(row.enabled)))
                })
            },
        ))
        .field(Field::new("status", TypeRef::named("RPKIStatus"), |ctx| {
            FieldFuture::new(async move {
                let row = ctx.parent_value.try_downcast_ref::<OriginValidation>()?;
                Ok(row
                    .status
                    .map(|status| FieldValue::value(Value::Enum(Name::new(status)))))
            })
        }))
}

async fn validate_origin(
    ctx: ResolverContext<'_>,
) -> async_graphql::Result<Option<FieldValue<'_>>> {
    let value = ctx.args.try_get("prefix")?.string()?;
    if value.len() > MAX_FILTER_BYTES {
        return Err(Error::new("Invalid origin validation prefix."));
    }
    let prefix = crate::rpsl::canonical_prefix(value, value.contains(':'))
        .map_err(|_| Error::new("Invalid origin validation prefix."))?;
    let asn = asn_value(ctx.args.try_get("asn")?.as_value())
        .ok_or_else(|| Error::new("Invalid origin validation ASN."))?;
    let lookup = ctx.data::<Lookup>()?;
    let value = lookup
        .run(
            ctx.data::<QueryView>()?.clone(),
            ctx.data_opt::<crate::storage::QueryControl>().cloned(),
            move |store| {
                Ok(OriginValidation {
                    status: store.validate_origin(&prefix, asn),
                    enabled: store.rpki_enabled(),
                    prefix,
                    asn,
                })
            },
        )
        .await?;
    Ok(Some(FieldValue::owned_any(value)))
}

/// One source's state, shared by GraphQL and the `/v1/status/` page.
pub(crate) struct DatabaseStatus {
    pub(crate) scope: bool,
    pub(crate) preference: Option<i32>,
    pub(crate) source: String,
    pub(crate) rpki_rov_filter: bool,
    alias: Option<Vec<String>>,
    pub(crate) authoritative: bool,
    pub(crate) serial: Option<u64>,
    pub(crate) local_serial: Option<u64>,
    pub(crate) journal: Option<(u64, u64)>,
    pub(crate) nrtm4: Option<(String, u64)>,
    pub(crate) class_filter: Option<Vec<String>>,
    pub(crate) last_export: Option<u64>,
    pub(crate) nrtm4_server: Option<crate::nrtm4_publish::schedule::Status>,
}

impl DatabaseStatus {
    /// The files last published by the running daemon.
    pub(crate) fn published(&self) -> Option<&crate::nrtm4_publish::schedule::Publication> {
        self.nrtm4_server.as_ref()?.publication.as_ref()
    }

    /// Committed state of one physical source.
    pub(crate) fn read(store: &Store, source: String, authoritative: bool) -> Result<Self> {
        let serial = store.source_serial(&source)?;
        let local_serial = store.source_local_serial(&source)?;
        let journal = store.nrtm3_journal_bounds(&source)?;
        let nrtm4 = store
            .nrtm4_state(&source)?
            .map(|state| (state.session_id, state.version));
        let class_filter = store.mirror_class_filter(&source)?;
        let last_export = store.export_serial(&source);
        let nrtm4_server = store.nrtm4_server(&source);
        Ok(Self {
            scope: store
                .query_policy
                .as_ref()
                .is_some_and(|p| p.scope_enabled(&source)),
            preference: store
                .query_policy
                .as_ref()
                .and_then(|p| p.priority(&source)),
            rpki_rov_filter: store.rpki_rov_filter && !store.rpki_excluded.contains(&source),
            source,
            alias: None,
            authoritative,
            serial,
            local_serial,
            journal,
            nrtm4,
            class_filter,
            last_export,
            nrtm4_server,
        })
    }
}

fn status_int(serial: Option<u64>) -> Option<Value> {
    // The upstream fields use GraphQL's signed 32-bit Int. Preserve the
    // original cursor in storage and omit values the wire type cannot carry.
    serial
        .and_then(|serial| i32::try_from(serial).ok())
        .map(Value::from)
}

fn database_status_type() -> GraphqlObject {
    let string = TypeRef::named_nn(TypeRef::STRING);
    // IRRd 4.5.6 permits null flags for aliases. A physical source
    // still returns a Boolean, including explicit false.
    let boolean = TypeRef::named(TypeRef::BOOLEAN);
    let int = TypeRef::named(TypeRef::INT);
    type StatusValue = fn(&DatabaseStatus) -> Option<Value>;
    let fields: [(&str, TypeRef, StatusValue); 18] = [
        ("source_type", string.clone(), |status| {
            Some(Value::from(if status.alias.is_some() {
                "alias"
            } else {
                "regular"
            }))
        }),
        ("source", string, |status| {
            Some(Value::from(status.source.as_str()))
        }),
        ("authoritative", boolean.clone(), |status| {
            status
                .alias
                .is_none()
                .then(|| Value::from(status.authoritative))
        }),
        ("rpkiRovFilter", boolean.clone(), |status| {
            status
                .alias
                .is_none()
                .then(|| Value::from(status.rpki_rov_filter))
        }),
        ("scopefilterEnabled", boolean.clone(), |status| {
            status.alias.is_none().then(|| Value::from(status.scope))
        }),
        ("routePreference", int.clone(), |status| {
            status.preference.map(Value::from)
        }),
        ("localJournalKept", boolean.clone(), |status| {
            status
                .alias
                .is_none()
                .then(|| Value::from(status.local_serial.is_some() || status.journal.is_some()))
        }),
        ("synchronisedSerials", boolean, |status| {
            let newest = status.journal.map(|(_, newest)| newest);
            status
                .alias
                .is_none()
                .then(|| Value::from(newest.is_some() && newest == status.serial))
        }),
        ("serialOldestJournal", int.clone(), |status| {
            status_int(status.journal.map(|(oldest, _)| oldest))
        }),
        ("serialNewestJournal", int.clone(), |status| {
            status_int(status.journal.map(|(_, newest)| newest))
        }),
        ("serialLastExport", int.clone(), |status| {
            status_int(status.last_export)
        }),
        ("serialNewestMirror", int.clone(), |status| {
            status_int(status.serial)
        }),
        (
            "nrtm4ClientSessionId",
            TypeRef::named(TypeRef::STRING),
            |status| {
                status
                    .nrtm4
                    .as_ref()
                    .map(|(session, _)| Value::from(session.as_str()))
            },
        ),
        ("nrtm4ClientVersion", int.clone(), |status| {
            status_int(status.nrtm4.as_ref().map(|(_, version)| *version))
        }),
        (
            "nrtm4ServerSessionId",
            TypeRef::named(TypeRef::STRING),
            |status| {
                status
                    .published()
                    .map(|server| Value::from(server.session.as_str()))
            },
        ),
        ("nrtm4ServerVersion", int.clone(), |status| {
            status_int(status.published().map(|server| server.version))
        }),
        (
            "nrtm4ServerLastUpdateNotificationFileUpdate",
            TypeRef::named(TypeRef::STRING),
            |status| status.published()?.updated_text().map(Value::from),
        ),
        ("nrtm4ServerLastSnapshotVersion", int, |status| {
            status_int(status.published().map(|server| server.snapshot_version))
        }),
    ];
    let mut object = GraphqlObject::new("DatabaseStatus");
    for (name, ty, value) in fields {
        object = object.field(Field::new(name, ty, move |ctx| {
            FieldFuture::new(async move {
                let status = ctx.parent_value.try_downcast_ref::<DatabaseStatus>()?;
                Ok(value(status).map(FieldValue::value))
            })
        }));
    }
    // No local equivalent: per-source commit times are not part of the stored
    // source state.
    for (name, ty) in [
        ("rpslDataUpdated", TypeRef::named(TypeRef::STRING)),
        ("lastUpdate", TypeRef::named(TypeRef::STRING)),
    ] {
        object = object.field(Field::new(name, ty, |_| {
            FieldFuture::new(async { Ok(None::<FieldValue<'_>>) })
        }));
    }
    type List = fn(&DatabaseStatus) -> Option<&Vec<String>>;
    let lists: [(&str, List); 2] = [
        ("aliased_sources", |status| status.alias.as_ref()),
        // The filter a mirror committed with its cursor, as IRRd reports its setting.
        ("objectClassFilter", |status| status.class_filter.as_ref()),
    ];
    for (name, values) in lists {
        object = object.field(Field::new(
            name,
            TypeRef::named_nn_list(TypeRef::STRING),
            move |ctx| {
                FieldFuture::new(async move {
                    let status = ctx.parent_value.try_downcast_ref::<DatabaseStatus>()?;
                    Ok(values(status)
                        .map(|values| FieldValue::list(values.iter().map(FieldValue::value))))
                })
            },
        ));
    }
    object
}

async fn database_status(
    ctx: ResolverContext<'_>,
) -> async_graphql::Result<Option<FieldValue<'_>>> {
    let lookup = ctx.data::<Lookup>()?;
    let mut sources = source_names(&ctx, &lookup.sources)?;
    // An explicit list is capped by `list_filter`. The default is every
    // configured source, as in IRRd, and is bounded by the configuration.
    if sources.is_empty() {
        return Ok(Some(FieldValue::list(Vec::<FieldValue<'_>>::new())));
    }
    let mut seen = HashSet::new();
    sources.retain(|source| seen.insert(source.clone()));
    let authoritative_sources = Arc::clone(&lookup.authoritative_sources);
    let aliases = ctx.data_unchecked::<SourceAliases>().clone();
    let rows = lookup
        .run(
            ctx.data::<QueryView>()?.clone(),
            ctx.data_opt::<crate::storage::QueryControl>().cloned(),
            move |store| {
                sources
                    .into_iter()
                    .map(|source| {
                        if let Some(members) = aliases.get(&source) {
                            return Ok(DatabaseStatus {
                                source,
                                scope: false,
                                preference: None,
                                rpki_rov_filter: false,
                                alias: Some(members.clone()),
                                authoritative: false,
                                serial: None,
                                local_serial: None,
                                journal: None,
                                nrtm4: None,
                                class_filter: None,
                                last_export: None,
                                nrtm4_server: None,
                            });
                        }
                        let authoritative = authoritative_sources.contains(&source);
                        DatabaseStatus::read(store, source, authoritative)
                    })
                    .collect::<Result<Vec<_>>>()
            },
        )
        .await?;
    Ok(Some(FieldValue::list(
        rows.into_iter().map(FieldValue::owned_any),
    )))
}

#[cfg(test)]
#[cfg(test)]
fn make_schema(
    store: Arc<Store>,
    sources: Vec<String>,
    authoritative_sources: HashSet<String>,
) -> Result<Schema> {
    schema_builder(store, sources, authoritative_sources, lookup_slots())
        .finish()
        .context("building GraphQL schema")
}

fn lookup_slots() -> Arc<Semaphore> {
    Arc::new(Semaphore::new(MAX_LOOKUPS))
}

fn schema_builder(
    store: Arc<Store>,
    sources: Vec<String>,
    authoritative_sources: HashSet<String>,
    slots: Arc<Semaphore>,
) -> SchemaBuilder {
    let list = TypeRef::named_nn_list(TypeRef::STRING);
    let ip_version = TypeRef::named(TypeRef::INT);
    let mut object_query = Field::new(
        "rpslObjects",
        TypeRef::named_nn_list(OBJECT_INTERFACE),
        |ctx| FieldFuture::new(objects(ctx)),
    )
    .argument(InputValue::new("rpslPk", list.clone()))
    .argument(InputValue::new("objectClass", list.clone()))
    .argument(InputValue::new("sources", list.clone()));
    object_query = filters::arguments(object_query);
    for &(argument, _) in INVERSE_FILTERS {
        object_query = object_query.argument(InputValue::new(argument, list.clone()));
    }
    let root = GraphqlObject::new("Query")
        .field(object_query)
        .field(
            Field::new(
                "validateOrigin",
                TypeRef::named("OriginValidation"),
                |ctx| FieldFuture::new(validate_origin(ctx)),
            )
            .argument(InputValue::new("prefix", TypeRef::named_nn("IP")))
            .argument(InputValue::new("asn", TypeRef::named_nn("ASN"))),
        )
        .field(
            Field::new(
                "databaseStatus",
                TypeRef::named_list("DatabaseStatus"),
                |ctx| FieldFuture::new(database_status(ctx)),
            )
            .argument(InputValue::new("sources", list.clone())),
        )
        .field(
            Field::new(
                "asnPrefixes",
                TypeRef::named_nn_list("ASNPrefixes"),
                |ctx| FieldFuture::new(asn_prefixes(ctx)),
            )
            .argument(InputValue::new("asns", TypeRef::named_nn_list_nn("ASN")))
            .argument(InputValue::new("ipVersion", ip_version.clone()))
            .argument(InputValue::new("sources", list.clone())),
        )
        .field(
            Field::new(
                "asSetPrefixes",
                TypeRef::named_nn_list("AsSetPrefixes"),
                |ctx| FieldFuture::new(as_set_prefixes(ctx)),
            )
            .argument(InputValue::new(
                "setNames",
                TypeRef::named_nn_list_nn(TypeRef::STRING),
            ))
            .argument(InputValue::new("ipVersion", ip_version))
            .argument(InputValue::new("sources", list.clone()))
            .argument(InputValue::new("excludeSets", list.clone()))
            .argument(InputValue::new(
                "sqlTrace",
                TypeRef::named(TypeRef::BOOLEAN),
            )),
        )
        .field(
            Field::new(
                "recursiveSetMembers",
                TypeRef::named_nn_list("SetMembers"),
                |ctx| FieldFuture::new(recursive_set_members(ctx)),
            )
            .argument(InputValue::new(
                "setNames",
                TypeRef::named_nn_list_nn(TypeRef::STRING),
            ))
            .argument(InputValue::new("depth", TypeRef::named(TypeRef::INT)))
            .argument(InputValue::new(
                "rootSource",
                TypeRef::named(TypeRef::STRING),
            ))
            .argument(InputValue::new("sources", list.clone()))
            .argument(InputValue::new("excludeSets", list))
            .argument(InputValue::new(
                "sqlTrace",
                TypeRef::named(TypeRef::BOOLEAN),
            )),
        );
    let mut interface = Interface::new(OBJECT_INTERFACE)
        .field(InterfaceField::new("journal", journal::journal_type()));
    for &(name, output) in COMMON_FIELDS {
        interface = interface.field(InterfaceField::new(name, output.graphql_type()));
    }

    let mut contact = Interface::new("RPSLContact");
    for &(name, output) in COMMON_FIELDS.iter().chain(CONTACT_FIELDS) {
        contact = contact.field(InterfaceField::new(name, output.graphql_type()));
    }
    let mut builder = Schema::build("Query", None, None)
        .register(contact)
        .register(
            Union::new("RPSLContactUnion")
                .possible_type("RPSLPerson")
                .possible_type("RPSLRole"),
        )
        .register(
            Enum::new("RoutePreferenceStatus")
                .item(EnumItem::new("visible"))
                .item(EnumItem::new("suppressed")),
        )
        .register(
            Enum::new("ScopeFilterStatus")
                .item(EnumItem::new("in_scope"))
                .item(EnumItem::new("out_scope_as"))
                .item(EnumItem::new("out_scope_prefix")),
        )
        .extension(PrefixLists)
        .data(ParsedQueries::default())
        .data(SourceAliases::new())
        .data(QueryDefaults::default())
        .data(Lookup {
            store,
            sources: sources.into(),
            authoritative_sources: Arc::new(authoritative_sources),
            slots,
        })
        .limit_depth(MAX_DEPTH)
        .limit_complexity(MAX_COMPLEXITY)
        .limit_recursive_depth(MAX_RECURSION)
        .limit_directives(4)
        .register(root)
        .register(journal::entry_type())
        .register(database_status_type())
        .register(origin_validation_type())
        .register(
            Enum::new("RPKIStatus")
                .item(EnumItem::new("valid"))
                .item(EnumItem::new("invalid"))
                .item(EnumItem::new("not_found")),
        )
        .register(interface)
        .register(Scalar::new("ASN").validator(|value| asn_value(value).is_some()))
        .register(Scalar::new("IP").validator(|value| matches!(value, Value::String(_))))
        .register(prefix_type("ASNPrefixes", "asn", "ASN"))
        .register(prefix_type("AsSetPrefixes", "rpslPk", TypeRef::STRING))
        .register(set_members_type());

    for &(class, name) in OBJECT_TYPES {
        let mut object = GraphqlObject::new(name)
            .implement(OBJECT_INTERFACE)
            .field(journal::field());
        if matches!(class, "person" | "role") {
            object = object.implement("RPSLContact");
        }
        for (field, output) in COMMON_FIELDS.iter().copied().chain(class_fields(class)) {
            object = object.field(output.field(field));
        }
        if class != "aut-num" {
            let output = match class {
                "route" | "route6" => Output::RoutePrefix,
                "inet-rtr" => Output::Key,
                _ => Output::First(class),
            };
            object = object.field(output.field(camel_case(class)));
        }
        builder = builder.register(object);
    }
    builder
}

// HTTP is loopback-only. Reject arbitrary DNS names before any route (including
// updates) to prevent a browser reaching the private API through DNS rebinding.
fn allowed_authority(value: &str, listen_ip: IpAddr) -> bool {
    if value.contains('@') {
        return false;
    }
    let Ok(authority) = value.parse::<Authority>() else {
        return false;
    };
    let Some(suffix) = authority.as_str().strip_prefix(authority.host()) else {
        return false;
    };
    if !suffix.is_empty()
        && !suffix.strip_prefix(':').is_some_and(|port| {
            port.bytes().all(|b| b.is_ascii_digit()) && port.parse::<u16>().is_ok()
        })
    {
        return false;
    }
    let host = authority.host();
    let host = host
        .strip_prefix('[')
        .and_then(|v| v.strip_suffix(']'))
        .unwrap_or(host);
    host.eq_ignore_ascii_case("localhost") || host.parse::<IpAddr>().ok() == Some(listen_ip)
}

async fn bound_host(State(listen_ip): State<IpAddr>, req: HttpRequest, next: Next) -> Response {
    let mut hosts = req.headers().get_all(HOST).iter();
    let valid = hosts
        .next()
        .and_then(|h| h.to_str().ok())
        .is_some_and(|host| allowed_authority(host, listen_ip))
        && hosts.next().is_none()
        && req
            .uri()
            .authority()
            .is_none_or(|authority| allowed_authority(authority.as_str(), listen_ip));
    if !valid {
        return (StatusCode::BAD_REQUEST, "Invalid host header").into_response();
    }
    next.run(req).await
}

async fn bound_http(
    State(limits): State<HttpLimits>,
    mut req: HttpRequest,
    next: Next,
) -> Response {
    let Some(_permit) = crate::runtime::slot(&limits.slots).await else {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    };
    if let Some(access) = journal::Access::direct(&req, &limits.journal_sources) {
        req.extensions_mut().insert(access);
    }
    let control = crate::storage::QueryControl::new(limits.timeout);
    let _cancel = control.cancel_on_drop();
    req.extensions_mut().insert(control.clone());
    match tokio::time::timeout(limits.timeout, next.run(req)).await {
        Ok(mut response) => {
            if response
                .extensions()
                .get::<crate::storage::QueryControl>()
                .is_none()
            {
                response.extensions_mut().insert(control);
            }
            crate::public_http::retain_query_control(response)
        }
        Err(_) => StatusCode::GATEWAY_TIMEOUT.into_response(),
    }
}

async fn execute(
    State(schema): State<Schema>,
    Extension(control): Extension<crate::storage::QueryControl>,
    access: Option<Extension<journal::Access>>,
    resident: Option<Extension<ResidentLookups>>,
    Json(request): Json<Request>,
) -> impl IntoResponse {
    let resident = resident.is_some() && starts_on_io_task(&request) && first_of_poll().await;
    // The request extension already owns a fresh result budget.
    let request = if let Some(Extension(access)) = access {
        request.data(access)
    } else {
        request
    }
    .data(control);
    // Encode in the same place as execution. An operation that is still on
    // its I/O task rendered at most MAX_IO_TASK_RENDER_BYTES of resident rows;
    // anything larger suspended at its lookup and is encoded by the worker.
    let mut operation = Box::pin(async move { graphql_response(schema.execute(request).await) });
    if resident {
        let first = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _stage = StageScope::enter(Stage::Resident);
            // Suspending is the only signal needed, so drop its wakes.
            let mut context = std::task::Context::from_waker(std::task::Waker::noop());
            operation.as_mut().poll(&mut context)
        }));
        match first {
            Ok(Poll::Ready(response)) => return response,
            Ok(Poll::Pending) => {}
            Err(_) => {
                tracing::error!("GraphQL operation panicked");
                return StatusCode::INTERNAL_SERVER_ERROR.into_response();
            }
        }
    }
    let runtime = tokio::runtime::Handle::current();
    match spawn_blocking(move || {
        let _stage = StageScope::enter(Stage::Worker);
        runtime.block_on(operation)
    })
    .await
    {
        Ok(response) => response,
        Err(error) => {
            tracing::error!(%error, "GraphQL operation worker failed");
            StatusCode::INTERNAL_SERVER_ERROR.into_response()
        }
    }
}

fn graphql_response(mut response: async_graphql::Response) -> Response {
    let status = if response.errors.iter().any(|error| {
        matches!(
            query_failure(error),
            Some(QueryFailure::Capacity | QueryFailure::RpkiUnavailable)
        )
    }) {
        StatusCode::SERVICE_UNAVAILABLE
    } else if response
        .errors
        .iter()
        .any(|error| query_failure(error) == Some(QueryFailure::Deadline))
    {
        StatusCode::GATEWAY_TIMEOUT
    } else {
        StatusCode::OK
    };
    limits::cap_errors(&mut response);
    let mut response = (status, Json(response)).into_response();
    if status == StatusCode::SERVICE_UNAVAILABLE {
        response.headers_mut().insert(
            axum::http::header::RETRY_AFTER,
            axum::http::HeaderValue::from_static("1"),
        );
    }
    response
}

/// What a reload can change for HTTP clients.
pub struct HttpView {
    pub sources: Vec<String>,
    pub source_aliases: SourceAliases,
    pub whois_sources: Option<Vec<String>>,
    pub whois: crate::whois::Settings,
    pub status: crate::status_page::Settings,
}

pub struct HttpServiceConfig {
    pub authoritative_sources: HashSet<String>,
    pub update_sources: Option<HashSet<String>>,
    pub partial_submissions: bool,
    pub timeout: Duration,
    /// Its `sources` are those of the current `HttpView`.
    pub dashboard: crate::dashboard::Metadata,
    pub public_queries: bool,
    pub resident_lookups: bool,
    pub journal_sources: Vec<String>,
    pub public_policy: crate::config::PublicHttpPolicy,
    pub prefix_lists: crate::prefix_lists::Config,
    pub event_stream: Option<crate::event_stream::Settings>,
}

/// Budgets of one listener. A reload replaces its routes, not these.
struct HttpSlots {
    requests: Arc<Semaphore>,
    lookups: Arc<Semaphore>,
    whois: Arc<Semaphore>,
    prefix_lists: Arc<Semaphore>,
    probes: Arc<Semaphore>,
    status: Arc<Semaphore>,
    objects: Arc<Semaphore>,
    origins: Arc<Semaphore>,
}

/// Builds the routes of the HTTP listener for one configuration at a time, so
/// that every request is answered from a single one.
pub struct HttpService {
    store: Arc<Store>,
    config: HttpServiceConfig,
    address: std::net::SocketAddr,
    slots: HttpSlots,
    started: std::time::Instant,
    public: Option<Arc<crate::public_http::PublicHttp>>,
    /// Routes which no reload changes.
    fixed: Router,
    events: Option<Arc<crate::event_stream::Hub>>,
}

impl HttpService {
    pub fn new(
        store: Arc<Store>,
        mut config: HttpServiceConfig,
        address: std::net::SocketAddr,
    ) -> Self {
        let mut fixed = crate::rpki::router(store.clone());
        if let Some(update_sources) = config.update_sources.take() {
            fixed = fixed.merge(crate::submission_http::router(
                store.clone(),
                update_sources,
                config.partial_submissions,
                config.timeout,
            ));
        }
        let events = config.event_stream.take().map(|settings| {
            let (router, hub) =
                crate::event_stream::router(store.clone(), settings, config.public_queries);
            fixed = std::mem::take(&mut fixed).merge(router);
            hub
        });
        let slots = |permits| Arc::new(Semaphore::new(permits));
        Self {
            address,
            slots: HttpSlots {
                requests: slots(MAX_HTTP_REQUESTS),
                lookups: lookup_slots(),
                whois: crate::whois::http_slots(),
                prefix_lists: slots(4),
                probes: slots(2),
                status: slots(2),
                objects: slots(8),
                origins: slots(8),
            },
            started: std::time::Instant::now(),
            public: config
                .public_queries
                .then(|| crate::public_http::PublicHttp::new(config.timeout, config.public_policy)),
            fixed,
            events,
            store,
            config,
        }
    }

    pub fn address(&self) -> std::net::SocketAddr {
        self.address
    }

    pub fn routes(&self, view: HttpView) -> Result<MethodRouter> {
        let HttpView {
            sources,
            source_aliases,
            whois_sources,
            whois,
            status,
        } = view;
        let (store, config, slots) = (&self.store, &self.config, &self.slots);
        let timeout = config.timeout;
        // The private console also counts sources hidden from HTTP queries.
        let configured = match &status.live {
            Some(live) => live.sources.clone(),
            None => sources.clone(),
        };
        journal::validate(
            &config.journal_sources,
            &sources,
            &config.authoritative_sources,
            Some(self.address),
            config.public_queries,
        )?;
        let visible_aliases = query_sources::visible(&sources, &source_aliases);
        let schema = schema_builder(
            store.clone(),
            sources.clone(),
            config.authoritative_sources.clone(),
            slots.lookups.clone(),
        )
        .data(whois.query_defaults(&sources, &visible_aliases))
        .data(visible_aliases)
        .finish()
        .context("building GraphQL schema")?;
        let mut graphql = Router::new()
            .route("/graphql", post(execute))
            .route("/graphql/", post(execute));
        if config.resident_lookups {
            graphql = graphql.layer(Extension(ResidentLookups));
        }
        let mut app = graphql
            .layer(DefaultBodyLimit::max(MAX_HTTP_BYTES))
            .layer(middleware::from_fn_with_state(
                HttpLimits {
                    journal_sources: Arc::new(config.journal_sources.iter().cloned().collect()),
                    slots: slots.requests.clone(),
                    timeout,
                },
                bound_http,
            ))
            .with_state(schema)
            .layer(Extension(store.clone()))
            .merge(crate::whois::http_router_with_aliases(
                store.clone(),
                whois_sources.unwrap_or_else(|| sources.clone()),
                source_aliases,
                whois,
                timeout,
                slots.whois.clone(),
            ))
            .merge(self.fixed.clone())
            .merge(crate::rpki::explorer(
                store.clone(),
                sources.clone(),
                timeout,
                slots.origins.clone(),
            ))
            .merge(crate::dashboard::router(
                crate::dashboard::Metadata {
                    sources: sources.clone(),
                    ..config.dashboard.clone()
                },
                configured,
                store.clone(),
                config.prefix_lists.enabled,
            )?)
            .merge(crate::prefix_lists::router(
                store.clone(),
                &sources,
                config.prefix_lists.clone(),
                timeout,
                slots.prefix_lists.clone(),
            ))
            .merge(crate::operations::router(
                store.clone(),
                sources.clone(),
                self.public.clone(),
                slots.probes.clone(),
                self.started,
            ))
            .merge(crate::status_page::router(
                store.clone(),
                sources.clone(),
                status,
                config.public_queries,
                timeout,
                slots.status.clone(),
            ))
            .merge(crate::irr_api::router(
                store.clone(),
                sources,
                timeout,
                slots.objects.clone(),
            ));
        if let Some(public) = &self.public {
            app = public.clone().wrap(app);
        }
        app = app.layer(middleware::from_fn_with_state(
            self.address.ip(),
            bound_host,
        ));
        // Outermost: sees every request as soon as its headers are parsed.
        app = app.layer(middleware::from_fn(crate::runtime::in_flight));
        // A method router can be called without the traits of a further crate.
        Ok(any_service(app))
    }
}

/// Serve every request with the routes which are current when it arrives.
pub async fn serve_reloadable(
    listener: impl axum::serve::Listener<Addr = std::net::SocketAddr>,
    service: Arc<HttpService>,
    routes: watch::Receiver<MethodRouter>,
    shutdown: impl Future<Output = ()> + Send + 'static,
) -> Result<()> {
    let app = Router::new().fallback(move |request: HttpRequest| {
        let current = routes.borrow().clone();
        axum::handler::Handler::call(current, request, ())
    });
    // The no-op tap provides peer addresses for any admission listener.
    axum::serve(
        axum::serve::ListenerExt::tap_io(listener, |_| ()),
        app.into_make_service_with_connect_info::<std::net::SocketAddr>(),
    )
    .with_graceful_shutdown(shutdown)
    .await
    .context("serving GraphQL")?;
    if let Some(events) = &service.events {
        events.drained().await;
    }
    Ok(())
}

#[cfg(test)]
async fn serve(
    listener: TcpListener,
    store: Arc<Store>,
    (config, view): (HttpServiceConfig, HttpView),
    shutdown: impl Future<Output = ()> + Send + 'static,
) -> Result<()> {
    let service = Arc::new(HttpService::new(store, config, listener.local_addr()?));
    let (_fixed, routes) = watch::channel(service.routes(view)?);
    serve_reloadable(listener, service, routes, shutdown).await
}

#[cfg(test)]
mod tests {
    use serde_json::{Value as JsonValue, json};
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::TcpStream,
        sync::oneshot,
    };

    use super::*;

    #[test]
    fn stage_scope_restores_nested_and_unwound_state() {
        assert_eq!(STAGE.get(), Stage::Detached);
        {
            let _outer = StageScope::enter(Stage::Resident);
            assert_eq!(STAGE.get(), Stage::Resident);
            {
                let _inner = StageScope::enter(Stage::Worker);
                assert_eq!(STAGE.get(), Stage::Worker);
            }
            assert_eq!(STAGE.get(), Stage::Resident);
        }
        assert_eq!(STAGE.get(), Stage::Detached);
        let _ = std::panic::catch_unwind(|| {
            let _stage = StageScope::enter(Stage::Worker);
            panic!("synthetic worker panic");
        });
        assert_eq!(STAGE.get(), Stage::Detached);
    }

    /// One request through the HTTP handler.
    pub(super) async fn http_reply(request: Request) -> Result<(StatusCode, JsonValue)> {
        let (_directory, schema) = test_schema()?;
        let response = execute(
            State(schema),
            Extension(crate::storage::QueryControl::new(Duration::from_secs(20))),
            None,
            None,
            Json(request),
        )
        .await
        .into_response();
        let status = response.status();
        let body = axum::body::to_bytes(response.into_body(), 1024 * 1024).await?;
        Ok((status, serde_json::from_slice(&body)?))
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn http_worker_preserves_cold_validation_directives_and_introspection() -> Result<()> {
        let (_directory, schema) = test_schema()?;
        for query in [
            "{ __schema { queryType { name } } }",
            "query Cold($show:Boolean!){rpslObjects(rpslPk:[\"AS64496\"],sources:[\"TEST\"]){rpslPk source @include(if:$show)}}",
            "{ asnPrefixes(asns:[64496],sources:[\"TEST\"]){asn prefixes} }",
            "{ unknownField }",
            "{ malformed",
        ] {
            let request = || {
                Request::new(query)
                    .variables(async_graphql::Variables::from_json(json!({"show":true})))
            };
            let ordinary = serde_json::to_value(schema.execute(request()).await)?;
            for resident in [false, true] {
                let reply = http_mode(&schema, request(), resident).await?;
                assert_eq!(reply, (StatusCode::OK, ordinary.clone()));
            }
        }
        assert_eq!(STAGE.get(), Stage::Detached);
        Ok(())
    }

    #[test]
    fn only_small_plain_queries_start_on_an_io_task() {
        let starts = |query: &str| starts_on_io_task(&Request::new(query));
        let exact = r#"{rpslObjects(rpslPk:["AS64496"]){__typename rpslPk}}"#;
        assert!(starts(exact));
        assert!(starts(&format!("{exact:1024}")));
        assert!(starts(
            "{rpslObjects{__typename ... on RPSLRoute{origin} ...{source}}}"
        ));
        assert!(!starts(&format!("{exact:1025}")));
        assert!(starts(&format!("{{{}}}", "a ".repeat(96))));
        assert!(!starts(&format!("{{{}}}", "a ".repeat(97))));
        for query in [
            "{__schema{queryType{name}}}",
            "{__type(name:\"Query\"){name}}",
            "{...a} fragment a on Query{__typename}",
            "{... once} fragment once on Query{__typename}",
        ] {
            assert!(!starts(query), "{query}");
        }
        // Validation copies a variable's whole value wherever it is used.
        let variables = |value| async_graphql::Variables::from_json(value);
        let with = |value| starts_on_io_task(&Request::new(exact).variables(variables(value)));
        assert!(with(json!({})));
        assert!(!with(json!({"unused": null})));
        assert!(!with(json!({"v": vec!["a"; 3_000]})));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_repeated_large_variable_never_runs_on_an_io_task() -> Result<()> {
        let stages = Arc::new(Mutex::new(Vec::new()));
        let seen = stages.clone();
        let field = Field::new("stage", TypeRef::named(TypeRef::INT), move |_| {
            seen.lock().expect("stages").push(STAGE.get());
            FieldFuture::new(async { Ok(None::<FieldValue<'_>>) })
        })
        .argument(InputValue::new("v", TypeRef::named_list(TypeRef::STRING)))
        .argument(InputValue::new("w", TypeRef::named_list(TypeRef::STRING)));
        let schema = Schema::build("Query", None, None)
            .register(GraphqlObject::new("Query").field(field))
            .finish()?;
        let repeated = "query($v:[String]){stage(v:$v w:$v) a:stage(v:$v w:$v)}";
        assert!(repeated.len() <= MAX_IO_TASK_QUERY_BYTES);
        let large = async_graphql::Variables::from_json(json!({"v": vec!["a"; 3_000]}));
        let reply = http_request(&schema, Request::new(repeated).variables(large)).await?;
        assert_eq!(reply.1["errors"], JsonValue::Null, "{reply:?}");
        assert_eq!(*stages.lock().expect("stages"), [Stage::Worker; 2]);
        // The same shape without variables is small enough to stay.
        http(&schema, "{stage(v:[\"a\"] w:[\"a\"])}").await?;
        assert_eq!(
            stages.lock().expect("stages").last(),
            Some(&Stage::Resident)
        );
        Ok(())
    }

    async fn http(schema: &Schema, query: &str) -> Result<(StatusCode, JsonValue)> {
        http_request(schema, Request::new(query)).await
    }

    async fn http_request(schema: &Schema, request: Request) -> Result<(StatusCode, JsonValue)> {
        http_mode(schema, request, true).await
    }

    /// One HTTP operation with `graphql_resident_lookups` on or off.
    pub(super) async fn http_mode(
        schema: &Schema,
        request: Request,
        resident: bool,
    ) -> Result<(StatusCode, JsonValue)> {
        // A connection waits for its next request, so each has its own poll.
        tokio::task::yield_now().await;
        http_pipelined(schema, request, resident).await
    }

    pub(super) async fn http_pipelined(
        schema: &Schema,
        request: Request,
        resident: bool,
    ) -> Result<(StatusCode, JsonValue)> {
        let response = execute(
            State(schema.clone()),
            Extension(crate::storage::QueryControl::new(Duration::from_secs(20))),
            None,
            resident.then_some(Extension(ResidentLookups)),
            Json(request),
        )
        .await
        .into_response();
        assert_eq!(STAGE.get(), Stage::Detached);
        let status = response.status();
        let body = axum::body::to_bytes(response.into_body(), 1024 * 1024).await?;
        Ok((status, serde_json::from_slice(&body).unwrap_or_default()))
    }

    fn compact_schema() -> Result<(tempfile::TempDir, Arc<Store>, Schema)> {
        let directory = tempfile::tempdir()?;
        let store = Arc::new(Store::open_compact(
            &directory.path().join("registry.redb"),
        )?);
        store.replace_source("TEST", numbered("GEN-0"))?;
        let schema = make_schema(store.clone(), vec!["TEST".into()], HashSet::new())?;
        Ok((directory, store, schema))
    }

    fn numbered(name: &str) -> Vec<Result<Object>> {
        (64496..64512)
            .map(|asn| {
                let text = format!("aut-num: AS{asn}\nas-name: {name}\nsource: TEST\n");
                crate::rpsl::parse(&text).map_err(anyhow::Error::msg)
            })
            .collect()
    }

    const EXACT_TEXT: &str =
        r#"{rpslObjects(rpslPk:["AS64496"],objectClass:["aut-num"]){rpslPk objectText}}"#;

    #[test]
    fn resident_lookups_need_no_blocking_worker_and_follow_commits() -> Result<()> {
        let (_directory, store, schema) = compact_schema()?;
        // The only blocking thread is under this test's control.
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .max_blocking_threads(1)
            .enable_all()
            .build()?;
        runtime.block_on(async {
            for name in ["GEN-0", "GEN-1"] {
                if name == "GEN-1" {
                    store.replace_source("TEST", numbered(name))?;
                    // A commit drops the shared snapshot until a worker reads.
                    assert!(store.resident_query_view().is_none());
                }
                let (_, cold) = http(&schema, EXACT_TEXT).await?;
                let text = cold["data"]["rpslObjects"][0]["objectText"].as_str();
                assert!(text.context("missing object")?.contains(name));
                let view = store.public_query_view()?;
                let _page = view.pin_exact_for_test(("TEST", "aut-num", "AS64496"))?;
                let (release, hold) = std::sync::mpsc::channel::<()>();
                let (entered, ready) = oneshot::channel();
                let busy = spawn_blocking(move || {
                    let _ = entered.send(());
                    let _ = hold.recv();
                });
                ready.await?;
                let wait = Duration::from_secs(10);
                let warm = tokio::time::timeout(wait, http(&schema, EXACT_TEXT)).await??;
                assert_eq!(warm, (StatusCode::OK, cold));
                // A miss proves nothing in memory and must wait for the worker.
                let missing =
                    r#"{rpslObjects(rpslPk:["AS64999"],objectClass:["aut-num"]){rpslPk}}"#;
                let mut miss = std::pin::pin!(http(&schema, missing));
                let wait = Duration::from_millis(100);
                assert!(tokio::time::timeout(wait, &mut miss).await.is_err());
                release.send(())?;
                assert_eq!(miss.await?.1, json!({"data":{"rpslObjects":[]}}));
                busy.await?;
            }
            Ok(())
        })
    }

    #[test]
    fn resident_rows_with_a_large_rendering_wait_for_a_worker() -> Result<()> {
        let (_directory, store, schema) = compact_schema()?;
        let members: Vec<_> = (0..290).map(|i| format!("AS{}", 64496 + i)).collect();
        let sets = ["AS-S0", "AS-S1"].map(|name| {
            let text = format!(
                "as-set: {name}\nmembers: {}\nsource: TEST\n",
                members.join(", ")
            );
            crate::rpsl::parse(&text).map_err(anyhow::Error::msg)
        });
        store.replace_source("TEST", sets)?;
        // Each root alias lists one set's members `copies` times.
        let root = |alias: &str, key: &str, copies: usize| {
            let fields: String = (0..copies).map(|i| format!("m{i}:members ")).collect();
            format!(
                r#"{alias}:rpslObjects(rpslPk:["{key}"],objectClass:["as-set"]){{... on RPSLAsSet{{{fields}}}}}"#
            )
        };
        let cases = [
            (format!("{{{}}}", root("a", "AS-S0", 1)), true),
            // Two copies are 5 KiB, but 580 separately allocated values.
            (format!("{{{}}}", root("a", "AS-S0", 2)), false),
            (format!("{{{}}}", root("a", "AS-S0", 8)), false),
            // One allowance covers every root alias of the request.
            (
                format!("{{{}{}}}", root("a", "AS-S0", 1), root("b", "AS-S1", 1)),
                false,
            ),
        ];
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .max_blocking_threads(1)
            .enable_all()
            .build()?;
        runtime.block_on(async {
            let mut cold = Vec::new();
            for (query, _) in &cases {
                let (status, reply) = http(&schema, query).await?;
                assert_eq!(status, StatusCode::OK);
                assert!(reply["errors"].is_null(), "{reply}");
                assert_eq!(reply["data"]["a"][0]["m0"], json!(members));
                cold.push(reply);
            }
            let view = store.public_query_view()?;
            let _pages = [
                view.pin_exact_for_test(("TEST", "as-set", "AS-S0"))?,
                view.pin_exact_for_test(("TEST", "as-set", "AS-S1"))?,
            ];
            for ((query, resident), cold) in cases.iter().zip(cold) {
                // The only blocking thread is busy for the whole request.
                let (release, hold) = std::sync::mpsc::channel::<()>();
                let (entered, ready) = oneshot::channel();
                let busy = spawn_blocking(move || {
                    let _ = entered.send(());
                    let _ = hold.recv();
                });
                ready.await?;
                let mut reply = std::pin::pin!(http(&schema, query));
                let wait = Duration::from_millis(if *resident { 10_000 } else { 100 });
                let early = tokio::time::timeout(wait, &mut reply).await;
                assert_eq!(early.is_ok(), *resident, "{query}");
                release.send(())?;
                let reply = match early {
                    Ok(reply) => reply?,
                    Err(_) => reply.await?,
                };
                assert_eq!(reply, (StatusCode::OK, cold));
                busy.await?;
            }
            Ok(())
        })
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn aliases_that_leave_the_io_task_match_direct_execution() -> Result<()> {
        let (_directory, store, schema) = compact_schema()?;
        let warm = r#"rpslObjects(rpslPk:["AS64496","as64497","AS64496"],objectClass:["aut-num"]){rpslPk ... on RPSLAutNum{asName}}"#;
        // More siblings than lookup permits: none may hold one while suspended.
        let cold: String = (0..MAX_LOOKUPS + 2)
            .map(|i| format!("c{i}:databaseStatus{{source}} "))
            .collect();
        let queries = [
            format!("{{{warm}}}"),
            format!("{{a:{warm} b:rpslObjects(rpslPk:[\"AS64496\"]){{source}} {warm}}}"),
            format!("{{{cold}}}"),
            "{rpslObjects(rpslPk:[\"AS64496\"],objectClass:[\"aut-num\"]){nope}}".into(),
            "{malformed".into(),
        ];
        // Direct execution hands every sibling to a worker at once, so the
        // baseline for more siblings than permits is built from one of them.
        let one = serde_json::to_value(schema.execute("{databaseStatus{source}}").await)?;
        let all: serde_json::Map<_, _> = (0..MAX_LOOKUPS + 2)
            .map(|i| (format!("c{i}"), one["data"]["databaseStatus"].clone()))
            .collect();
        assert!(one["errors"].is_null() && one["data"]["databaseStatus"].is_array());
        for query in &queries {
            let direct = if query.contains("databaseStatus") {
                json!({ "data": all })
            } else {
                serde_json::to_value(schema.execute(query.as_str()).await)?
            };
            let view = store.public_query_view()?;
            view.run(|| store.first("aut-num", "AS64496", &["TEST".into()]))?;
            let _page = view.pin_exact_for_test(("TEST", "aut-num", "AS64496"))?;
            let expected = !query.contains("nope") && !query.contains("malformed");
            assert_eq!(direct["errors"].is_null(), expected, "{direct}");
            for resident in [false, true] {
                let reply = http_mode(&schema, Request::new(query), resident).await?;
                assert_eq!(reply, (StatusCode::OK, direct.clone()));
            }
        }
        Ok(())
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn concurrent_requests_never_mix_generations() -> Result<()> {
        let (_directory, store, schema) = compact_schema()?;
        let query = r#"{a:rpslObjects(rpslPk:["AS64496"],objectClass:["aut-num"]){... on RPSLAutNum{asName}}
            b:rpslObjects(rpslPk:["AS64511"],objectClass:["aut-num"]){... on RPSLAutNum{asName}}}"#;
        let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let readers: Vec<_> = (0..4)
            .map(|reader| {
                let (schema, stop) = (schema.clone(), stop.clone());
                tokio::spawn(async move {
                    let mut last = 0;
                    while !stop.load(Ordering::Relaxed) {
                        let request = Request::new(query);
                        let (_, reply) = http_mode(&schema, request, reader % 2 == 0).await?;
                        let [a, b] = ["a", "b"].map(|alias| &reply["data"][alias][0]["asName"]);
                        assert_eq!(a, b);
                        let number = a.as_str().context("missing name")?;
                        let number = number.trim_start_matches("GEN-").parse::<u32>()?;
                        // A finished commit is visible to every later request.
                        assert!(number >= last);
                        last = number;
                    }
                    Ok::<_, anyhow::Error>(last)
                })
            })
            .collect();
        spawn_blocking(move || -> Result<()> {
            for generation in 1..=20 {
                store.replace_source("TEST", numbered(&format!("GEN-{generation}")))?;
            }
            Ok(())
        })
        .await??;
        let (_, reply) = http(&schema, query).await?;
        assert_eq!(reply["data"]["a"][0]["asName"], "GEN-20");
        stop.store(true, Ordering::Relaxed);
        for reader in readers {
            reader.await??;
        }
        Ok(())
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_panic_on_an_io_task_is_an_internal_error() -> Result<()> {
        let field = Field::new("fail", TypeRef::named(TypeRef::INT), |_| {
            FieldFuture::new(async {
                assert_ne!(STAGE.get(), Stage::Resident, "synthetic resolver panic");
                Ok(None::<FieldValue<'_>>)
            })
        });
        let schema = Schema::build("Query", None, None)
            .register(GraphqlObject::new("Query").field(field))
            .finish()?;
        let (status, _) = http(&schema, "{fail}").await?;
        assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
        Ok(())
    }

    pub(super) fn test_http_config(
        address: std::net::SocketAddr,
        update_sources: Option<HashSet<String>>,
    ) -> HttpServiceConfig {
        HttpServiceConfig {
            event_stream: None,
            authoritative_sources: HashSet::new(),
            update_sources,
            partial_submissions: false,
            timeout: Duration::from_secs(2),
            public_queries: false,
            resident_lookups: false,
            journal_sources: Vec::new(),
            public_policy: Default::default(),
            prefix_lists: crate::prefix_lists::Config::default(),
            dashboard: crate::dashboard::Metadata {
                mode: "live",
                version: env!("CARGO_PKG_VERSION"),
                node: Default::default(),
                sources: vec!["TEST".into()],
                whois_listen: address.to_string(),
                max_connections: 8,
                database_cache_mib: 64,
            },
        }
    }

    pub(super) fn test_http_view() -> HttpView {
        HttpView {
            sources: vec!["TEST".into()],
            source_aliases: SourceAliases::new(),
            whois_sources: None,
            whois: Default::default(),
            status: Default::default(),
        }
    }

    pub(super) fn validator_snapshot(
        directory: &std::path::Path,
        asn: u32,
        generated: u64,
    ) -> Result<Arc<crate::rpki::Snapshot>> {
        let file = directory.join("roas.json");
        std::fs::write(
            &file,
            serde_json::to_vec(&json!({
                "metadata":{"generated":generated},
                "roas":[{"asn":asn,"prefix":"192.0.2.0/24","maxLength":24,"ta":"test"},
                        {"asn":asn,"prefix":"2001:db8::/32","maxLength":48,"ta":"test"}]
            }))?,
        )?;
        let cfg: crate::rpki::Config = toml::from_str(&format!(
            "export = {:?}\nmax_age_seconds=60",
            file.to_str().unwrap()
        ))?;
        Ok(Arc::new(crate::rpki::read_snapshot(&cfg)?))
    }

    #[tokio::test]
    async fn updated_resolves_on_exact_aliases_filters_and_nested_contacts() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let store = Arc::new(Store::open(&dir.path().join("times.redb"))?);
        let parse = |text: &str| crate::rpsl::parse(text).map_err(anyhow::Error::msg);
        let root = parse(
            "aut-num: AS64496\nas-name: TEST\nadmin-c: OP1-EXAMPLE\nlast-modified: 1999-01-01T00:00:00Z\nupdated: untrusted\nsource: TEST\n",
        )?;
        let contact = parse("person: Person One\nnic-hdl: OP1-EXAMPLE\nsource: TEST\n")?;
        store.replace_source("TEST", [Ok(root.clone()), Ok(contact.clone())])?;
        let times = store.graphql_times(true)?;
        let parent = times.updated(&root)?.expect("missing local write time");
        let child = times.updated(&contact)?.expect("missing contact time");
        assert!(parent.ends_with("+00:00") && !parent.starts_with("1999"));
        let schema = make_schema(store, vec!["TEST".into()], HashSet::new())?;
        let query = r#"
            query {
                exact:rpslObjects(rpslPk:"AS64496") { ...When }
                filtered:rpslObjects(asn:64496) {
                    updated
                    ...on RPSLAutNum {
                        adminCObjs { ...on RPSLContact { nicHdl at:updated } }
                    }
                }
                child:rpslObjects(rpslPk:"OP1-EXAMPLE") { updated }
            }
            fragment When on RPSLObject { rpslPk at:updated }
        "#;
        for _ in 0..2 {
            let response = schema.execute(query).await;
            assert!(response.errors.is_empty(), "{:?}", response.errors);
            assert_eq!(
                response.data.into_json()?,
                json!({
                    "exact": [{"rpslPk":"AS64496","at":parent}],
                    "filtered": [{"updated":parent,"adminCObjs":[{"nicHdl":"OP1-EXAMPLE","at":child}]}],
                    "child": [{"updated":child}]
                })
            );
        }
        Ok(())
    }

    #[tokio::test]
    async fn projected_max_length_only_trusts_the_synthetic_source_and_valid_lengths() -> Result<()>
    {
        let dir = tempfile::tempdir()?;
        let store = Arc::new(Store::open(&dir.path().join("max-length.redb"))?);
        for source in ["RPKI", "TEST"] {
            let routes = [
                "route: 192.0.2.0/24\nmax-length: 26",
                "route6: 2001:db8::/32\nmax-length: 48",
                "route: 198.51.100.0/24\nmax-length: 23",
                "route6: 2001:db8:100::/48\nmax-length: 129",
            ];
            store.replace_source(
                source,
                routes.map(|row| {
                    crate::rpsl::parse(&format!("{row}\norigin: AS64496\nsource: {source}\n"))
                        .map_err(anyhow::Error::msg)
                }),
            )?;
        }
        let schema = make_schema(store, vec!["RPKI".into(), "TEST".into()], HashSet::new())?;
        let response = schema.execute(r#"{
            rpslObjects(rpslPk:["192.0.2.0/24AS64496","2001:DB8::/32AS64496","198.51.100.0/24AS64496","2001:DB8:100::/48AS64496"]){
                source ...on RPSLRoute{rpkiMaxLength} ...on RPSLRoute6{rpkiMaxLength}
            }
        }"#).await;
        assert!(response.errors.is_empty(), "{:?}", response.errors);
        let data = response.data.into_json()?;
        let rows = data["rpslObjects"].as_array().unwrap();
        assert_eq!(rows.len(), 8);
        assert_eq!(
            rows.iter()
                .filter(|row| !row["rpkiMaxLength"].is_null())
                .collect::<Vec<_>>(),
            vec![
                &json!({"source":"RPKI","rpkiMaxLength":26}),
                &json!({"source":"RPKI","rpkiMaxLength":48})
            ]
        );
        Ok(())
    }

    #[tokio::test]
    async fn rov_filter_defaults_explicit_status_and_unavailable_snapshot_are_consistent()
    -> Result<()> {
        let directory = tempfile::tempdir()?;
        let store = Arc::new(
            Store::open(&directory.path().join("rov.redb"))?
                .with_rpki(true)
                .with_rpki_filter(true),
        );
        let input = [
            "route: 192.0.2.0/24\norigin: AS64496\nmnt-by: TEST-MNT\nsource: TEST",
            "route: 192.0.2.0/24\norigin: AS64497\nmnt-by: TEST-MNT\nsource: TEST",
            "route: 198.51.100.0/24\norigin: AS64496\nsource: TEST",
            "as-set: AS-DEMO\nmembers: AS64496\nsource: TEST",
        ];
        store.replace_source(
            "TEST",
            input.map(|r| crate::rpsl::parse(r).map_err(anyhow::Error::msg)),
        )?;
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)?
            .as_secs();
        let schema = make_schema(store.clone(), vec!["TEST".into()], HashSet::new())?;
        let query = r#"{
            exact:rpslObjects(objectClass:["route"],rpslPk:["192.0.2.0/24AS64496","192.0.2.0/24AS64497"],recordLimit:1){rpslPk}
            inverse:rpslObjects(mntBy:["TEST-MNT"],recordLimit:1){rpslPk}
            invalid:rpslObjects(mntBy:["TEST-MNT"],rpkiStatus:[invalid]) {rpslPk}
            asnPrefixes(asns:[64496]) {prefixes}
            asSetPrefixes(setNames:["AS-DEMO"]){prefixes}
            databaseStatus {rpkiRovFilter}
        }"#;
        for expected in [64497, 64496] {
            store.publish_rpki(Some(validator_snapshot(directory.path(), expected, now)?));
            let result = schema.execute(query).await;
            assert!(result.errors.is_empty(), "{:?}", result.errors);
            let data = result.data.into_json()?;
            let visible = json!([{"rpslPk":format!("192.0.2.0/24AS{expected}")}]);
            assert_eq!(data["exact"], visible);
            assert_eq!(data["inverse"], visible);
            let other = if expected == 64496 { 64497 } else { 64496 };
            assert_eq!(
                data["invalid"][0]["rpslPk"],
                format!("192.0.2.0/24AS{other}")
            );
            let prefixes = if expected == 64497 {
                json!(["198.51.100.0/24"])
            } else {
                json!(["192.0.2.0/24", "198.51.100.0/24"])
            };
            assert_eq!(data["asnPrefixes"][0]["prefixes"], prefixes);
            assert_eq!(data["asSetPrefixes"][0]["prefixes"], prefixes);
            assert_eq!(data["databaseStatus"][0]["rpkiRovFilter"], true);
        }
        store.publish_rpki(None);
        let failed = schema.execute(query).await;
        assert_eq!(failed.data, Value::Null);
        assert!(
            failed
                .errors
                .iter()
                .any(|error| query_failure(error) == Some(QueryFailure::RpkiUnavailable))
        );
        assert_eq!(
            graphql_response(failed).status(),
            StatusCode::SERVICE_UNAVAILABLE
        );
        Ok(())
    }

    #[tokio::test]
    async fn reports_rpki_without_default_hiding_and_filters_before_record_limit() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let store = Arc::new(Store::open(&directory.path().join("rpki.redb"))?.with_rpki(true));
        let records = [
            "route: 192.0.2.0/24\norigin: AS64496\nsource: TEST\n",
            "route: 192.0.2.0/25\norigin: AS64497\nsource: TEST\n",
            "route: 198.51.100.0/24\norigin: AS64496\nsource: TEST\n",
            "route6: 2001:db8::/32\norigin: AS64496\nsource: TEST\n",
            "aut-num: AS64496\nsource: TEST\n",
        ]
        .map(|text| crate::rpsl::parse(text).map_err(anyhow::Error::msg));
        store.replace_source("TEST", records)?;
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)?
            .as_secs();
        store.publish_rpki(Some(validator_snapshot(directory.path(), 64496, now)?));
        let schema = make_schema(store.clone(), vec!["TEST".into()], HashSet::new())?;
        let query = "query Status($keys:[String!],$statuses:[RPKIStatus!],$limit:Int){rpslObjects(rpslPk:$keys,rpkiStatus:$statuses,recordLimit:$limit){rpslPk ... on RPSLRoute{rpkiStatus} ... on RPSLRoute6{rpkiStatus}}}";
        let keys = json!([
            "192.0.2.0/24AS64496",
            "192.0.2.0/25AS64497",
            "198.51.100.0/24AS64496",
            "2001:DB8::/32AS64496",
            "AS64496"
        ]);
        let request = |statuses: JsonValue, limit: usize| {
            Request::new(query).variables(async_graphql::Variables::from_json(
                json!({"keys":keys,"statuses":statuses,"limit":limit}),
            ))
        };
        let all = schema.execute(request(JsonValue::Null, 8)).await;
        assert!(all.errors.is_empty(), "{:?}", all.errors);
        let rows = all.data.into_json()?["rpslObjects"]
            .as_array()
            .unwrap()
            .clone();
        assert_eq!(rows.len(), 5);
        assert_eq!(
            rows.iter()
                .filter_map(|row| row["rpkiStatus"].as_str())
                .collect::<Vec<_>>(),
            ["valid", "invalid", "not_found", "valid"]
        );
        let invalid = schema.execute(request(json!(["invalid"]), 1)).await;
        assert!(invalid.errors.is_empty(), "{:?}", invalid.errors);
        assert_eq!(
            invalid.data.into_json()?,
            json!({"rpslObjects":[{"rpslPk":"192.0.2.0/25AS64497","rpkiStatus":"invalid"}]})
        );
        let absent = schema.execute(request(json!(["not_found"]), 8)).await;
        assert!(absent.errors.is_empty());
        assert_eq!(
            absent.data.into_json()?["rpslObjects"]
                .as_array()
                .unwrap()
                .len(),
            2
        );
        for statuses in [
            json!([]),
            json!(["unknown"]),
            json!(vec!["valid"; MAX_FILTER_VALUES + 1]),
        ] {
            let response = schema.execute(request(statuses.clone(), 8)).await;
            if statuses == json!([]) {
                assert_eq!(response.data.into_json()?, json!({"rpslObjects":[]}));
            } else {
                assert!(!response.errors.is_empty());
            }
        }
        let invalid = schema
            .execute("{rpslObjects(rpkiStatus:[invalid]){rpslPk}}")
            .await;
        assert!(invalid.errors.is_empty(), "{:?}", invalid.errors);
        assert_eq!(
            invalid.data.into_json()?,
            json!({"rpslObjects":[{"rpslPk":"192.0.2.0/25AS64497"}]})
        );
        assert!(
            !schema
                .execute("{rpslObjects(rpkiStatus:[not_found]){rpslPk}}")
                .await
                .errors
                .is_empty()
        );
        let check =
            r#"{validateOrigin(prefix:"192.0.2.0/24",asn:64496){prefix asn enabled status}}"#;
        let response = schema.execute(check).await;
        assert!(response.errors.is_empty(), "{:?}", response.errors);
        assert_eq!(
            response.data.into_json()?,
            json!({"validateOrigin":{"prefix":"192.0.2.0/24","asn":64496,"enabled":true,"status":"valid"}})
        );
        for bad in [
            check.replace("192.0.2.0", "999.0.2.0").as_str(),
            r#"{validateOrigin(prefix:"nonsense",asn:64496){status}}"#,
            r#"{validateOrigin(prefix:"192.0.2.0/24",asn:4294967296){status}}"#,
        ] {
            assert!(!schema.execute(bad).await.errors.is_empty());
        }
        store.publish_rpki(None);
        let unavailable = schema.execute(check).await;
        assert_eq!(
            unavailable.data.into_json()?["validateOrigin"]["status"],
            JsonValue::Null
        );
        let filtered = schema.execute(request(json!(["not_found"]), 8)).await;
        assert!(filtered.errors.is_empty());
        assert_eq!(
            filtered.data.into_json()?,
            json!({"rpslObjects":[{"rpslPk":"AS64496"}]})
        );
        let all = schema.execute(request(JsonValue::Null, 8)).await;
        assert!(all.errors.is_empty());
        let rows = all.data.into_json()?["rpslObjects"]
            .as_array()
            .unwrap()
            .clone();
        assert_eq!(rows.len(), 5);
        assert!(rows.iter().all(|row| row["rpkiStatus"].is_null()));
        // A newly captured request cannot continue presenting an expired view.
        let expiry_generation = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)?
            .as_secs()
            - 58;
        store.publish_rpki(Some(validator_snapshot(
            directory.path(),
            64496,
            expiry_generation,
        )?));
        tokio::time::sleep(Duration::from_secs(3)).await;
        assert_eq!(
            schema.execute(check).await.data.into_json()?["validateOrigin"]["enabled"],
            false
        );
        Ok(())
    }

    struct RefreshValidatorDuringRequest {
        store: Arc<Store>,
        next: Mutex<Option<Arc<crate::rpki::Snapshot>>>,
    }
    struct RefreshValidatorFactory(Arc<RefreshValidatorDuringRequest>);
    impl async_graphql::extensions::ExtensionFactory for RefreshValidatorFactory {
        fn create(&self) -> Arc<dyn async_graphql::extensions::Extension> {
            self.0.clone()
        }
    }
    #[async_graphql::async_trait::async_trait]
    impl async_graphql::extensions::Extension for RefreshValidatorDuringRequest {
        async fn prepare_request(
            &self,
            ctx: &async_graphql::extensions::ExtensionContext<'_>,
            request: Request,
            next: async_graphql::extensions::NextPrepareRequest<'_>,
        ) -> async_graphql::ServerResult<Request> {
            // PrefixLists captured the old view before this extension runs.
            if let Some(snapshot) = self.next.lock().unwrap().take() {
                self.store.publish_rpki(Some(snapshot));
            }
            next.run(ctx, request).await
        }
    }

    #[tokio::test]
    async fn rpki_status_fields_and_origin_checks_share_one_validator_generation() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let store =
            Arc::new(Store::open(&directory.path().join("generation.redb"))?.with_rpki(true));
        store.replace_source(
            "TEST",
            [
                crate::rpsl::parse("route: 192.0.2.0/24\norigin: AS64496\nsource: TEST\n")
                    .map_err(anyhow::Error::msg),
            ],
        )?;
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)?
            .as_secs();
        store.publish_rpki(Some(validator_snapshot(directory.path(), 64496, now)?));
        let refreshed = validator_snapshot(directory.path(), 64497, now)?;
        let schema = schema_builder(
            store.clone(),
            vec!["TEST".into()],
            HashSet::new(),
            lookup_slots(),
        )
        .extension(RefreshValidatorFactory(Arc::new(
            RefreshValidatorDuringRequest {
                store: store.clone(),
                next: Mutex::new(Some(refreshed)),
            },
        )))
        .finish()?;
        let query = r#"{rpslObjects(rpslPk:["192.0.2.0/24AS64496"]){... on RPSLRoute{rpkiStatus}} validateOrigin(prefix:"192.0.2.0/24",asn:64496){status}}"#;
        for status in ["valid", "invalid"] {
            let response = schema.execute(query).await;
            assert!(response.errors.is_empty(), "{:?}", response.errors);
            assert_eq!(
                response.data.into_json()?,
                json!({
                    "rpslObjects":[{"rpkiStatus":status}],"validateOrigin":{"status":status}
                })
            );
        }
        Ok(())
    }

    #[tokio::test]
    async fn excluded_sources_report_not_found_and_no_rov_filter() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let store = Store::open(&directory.path().join("excluded.redb"))?
            .with_rpki(true)
            .with_rpki_filter(true)
            .with_rpki_excluded(["LAB".into()].into());
        for source in ["TEST", "LAB"] {
            let text = format!("route: 192.0.2.0/24\norigin: AS64496\nsource: {source}\n");
            let route = crate::rpsl::parse(&text).map_err(anyhow::Error::msg);
            store.replace_source(source, [route])?;
        }
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)?
            .as_secs();
        store.publish_rpki(Some(validator_snapshot(directory.path(), 64497, now)?));
        let sources = vec!["TEST".into(), "LAB".into()];
        let schema =
            schema_builder(Arc::new(store), sources, HashSet::new(), lookup_slots()).finish()?;
        let query = r#"{
            visible: rpslObjects(rpslPk:["192.0.2.0/24AS64496"]){source ... on RPSLRoute{rpkiStatus}}
            invalid: rpslObjects(rpslPk:["192.0.2.0/24AS64496"], rpkiStatus:[invalid]){source}
            unknown: rpslObjects(rpslPk:["192.0.2.0/24AS64496"], rpkiStatus:[not_found]){source}
            databaseStatus{source rpkiRovFilter}
        }"#;
        let response = schema.execute(query).await;
        assert!(response.errors.is_empty(), "{:?}", response.errors);
        assert_eq!(
            response.data.into_json()?,
            json!({
                "visible":[{"source":"LAB","rpkiStatus":"not_found"}],
                "invalid":[{"source":"TEST"}],
                "unknown":[{"source":"LAB"}],
                "databaseStatus":[{"source":"TEST","rpkiRovFilter":true},
                    {"source":"LAB","rpkiRovFilter":false}]
            })
        );
        Ok(())
    }

    #[test]
    fn parsed_documents_are_bounded_and_do_not_retain_literal_queries() {
        let document = async_graphql::parser::parse_query("{ __typename }").unwrap();
        let mut cache = ParsedDocuments::default();
        for index in 0..100 {
            let query = format!("query Q{index} {{ __typename }}");
            cache.insert(&query, ParsedTemplate::new(&document, &[]).unwrap());
        }
        assert_eq!(cache.documents.len(), MAX_PARSED_QUERIES);
        assert!(!cache.documents.contains_key("query Q0 { __typename }"));
        assert_eq!(cache.order.len(), cache.documents.len());
        for index in 0..100 {
            let query = format!("query Long{index} {{ __typename }}{}", " ".repeat(3900));
            cache.insert(&query, ParsedTemplate::new(&document, &[]).unwrap());
        }
        assert!(cache.bytes <= MAX_PARSED_CACHE_BYTES);
        assert_eq!(
            cache.bytes,
            cache.documents.keys().map(|key| key.len()).sum::<usize>()
        );
        assert!(QueryShape::new(&" ".repeat(MAX_PARSED_QUERY_BYTES + 1)).is_none());
    }

    #[test]
    fn templates_erase_all_strings_and_reproduce_original_ast_positions() -> Result<()> {
        let original = r#"query Records {
            first: rpslObjects(rpslPk:["AS64496", "AS64497"], sources:["TEST"], recordLimit:2) { source }
            second: validateOrigin(asn:64496, prefix:"192.0.2.0/24") { status }
        }"#;
        let shape = QueryShape::new(original).unwrap();
        let parsed = async_graphql::parser::parse_query(original)?;
        let template = ParsedTemplate::new(&parsed, &shape.literals).unwrap();
        let retained = serde_json::to_string(&template.document)?;
        for literal in &shape.literals {
            assert!(!shape.key.contains(literal));
            assert!(!retained.contains(literal));
        }
        let changed = original
            .replace("AS64496", "AS64498")
            .replace("AS64497", "AS64499")
            .replace("TEST", "ELSE")
            .replace("192.0.2.0", "192.0.3.0");
        let other = QueryShape::new(&changed).unwrap();
        assert_eq!(shape.key, other.key);
        for (text, input) in [(changed.as_str(), &other), (original, &shape)] {
            let rebound = template.bind(&input.literals).unwrap();
            assert_eq!(
                serde_json::to_value(&rebound)?,
                serde_json::to_value(async_graphql::parser::parse_query(text)?)?
            );
        }
        assert!(template.bind(&shape.literals[1..]).is_none());
        assert_ne!(
            shape.key,
            QueryShape::new(&original.replace("TEST", "LONGER"))
                .unwrap()
                .key
        );
        Ok(())
    }

    #[test]
    fn complex_or_invalid_literals_use_the_normal_parser() -> Result<()> {
        for query in [
            r#"{ field(value:"") }"#,
            r#"{ field(value:"""example""") }"#,
            r#"{ field(value:"unclosed) }"#,
            r#"{ field(value:"\u0041") }"#,
            r#"{ field(value:"a\"b") }"#,
            r#"{ field(value:"München") }"#,
            "{ field(value:\"one\ntwo\") }",
            "{ __typename } # private comment",
        ] {
            assert!(QueryShape::new(query).is_none(), "{query}");
        }
        for query in [
            r#"query Q($x:String="example") { field(value:$x) }"#,
            r#"{ field(value:"same") @custom(input:"same") }"#,
            r#"{ field(values:["example", 1]) }"#,
            r#"{ field(value:{nested:"example"}) }"#,
            r#"{ field { inner(value:"example") } }"#,
            r#"{ ...F } fragment F on Query { field(value:"example") }"#,
            r#"query A { field(value:"a") } query B { field(value:"b") }"#,
        ] {
            let shape = QueryShape::new(query).unwrap();
            let document = async_graphql::parser::parse_query(query)?;
            assert!(
                ParsedTemplate::new(&document, &shape.literals).is_none(),
                "{query}"
            );
        }
        Ok(())
    }

    #[tokio::test]
    async fn parsed_templates_revalidate_variables_visibility_and_current_commit() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let store = Arc::new(Store::open(&directory.path().join("syntax.redb"))?);
        let record = |text| crate::rpsl::parse(text).map_err(anyhow::Error::msg);
        store.replace_source(
            "TEST",
            [
                record("aut-num: AS64496\nremarks: before\nsource: TEST\n"),
                record("aut-num: AS64497\nsource: TEST\n"),
                record("mntner: TEST-MNT\nauth: BCRYPT-PW never-expose\nsource: TEST\n"),
            ],
        )?;
        store.replace_source(
            "HIDE",
            [record("aut-num: AS64496\nremarks: hidden\nsource: HIDE\n")],
        )?;
        let cache = ParsedQueries::default();
        let schema = schema_builder(
            store.clone(),
            vec!["TEST".into()],
            HashSet::new(),
            lookup_slots(),
        )
        .data(cache.clone())
        .finish()?;
        let query = "query Lookup($keys:[String!],$sources:[String!]) { rpslObjects(rpslPk:$keys,sources:$sources) { rpslPk source objectText } }";
        let request = |keys: JsonValue, sources: JsonValue| {
            Request::new(query).variables(async_graphql::Variables::from_json(
                json!({"keys":keys,"sources":sources}),
            ))
        };
        let first = schema
            .execute(request(json!(["AS64496"]), json!(["TEST"])))
            .await;
        assert!(first.errors.is_empty(), "{:?}", first.errors);
        assert!(first.data.to_string().contains("before"));
        assert!(cache.0.read().unwrap().documents.contains_key(query));
        let second = schema
            .execute(request(json!(["AS64497"]), json!(["TEST"])))
            .await;
        assert!(second.errors.is_empty(), "{:?}", second.errors);
        assert!(second.data.to_string().contains("AS64497"));
        for invalid in [
            request(json!(["AS64496"]), json!(["HIDE"])),
            request(
                json!(["AS64496"]),
                json!(vec!["TEST"; MAX_FILTER_VALUES + 1]),
            ),
            request(json!({"wrong":"type"}), json!(["TEST"])),
            request(json!(["AS64496"]), json!(["TEST"])).operation_name("Missing"),
        ] {
            assert!(!schema.execute(invalid).await.errors.is_empty());
        }
        let public = schema
            .execute(request(json!(["TEST-MNT"]), json!(["TEST"])))
            .await;
        assert!(public.errors.is_empty());
        assert!(!public.data.to_string().contains("never-expose"));
        // Rebind different values of the same width in a shared syntax entry.
        // Changing a source or key must not reuse permissions or results.
        let lookup = r#"{rpslObjects(rpslPk:["AS64496"],sources:["TEST"],objectClass:["aut-num"]){rpslPk objectText}}"#;
        let result = schema.execute(lookup).await;
        assert!(result.errors.is_empty());
        assert!(result.data.to_string().contains("before"));
        let changed = schema.execute(lookup.replace("AS64496", "AS64497")).await;
        assert!(changed.errors.is_empty());
        assert!(changed.data.to_string().contains("AS64497"));
        assert!(!changed.data.to_string().contains("AS64496"));
        let denied = schema.execute(lookup.replace("TEST", "HIDE")).await;
        assert!(!denied.errors.is_empty());
        assert!(!denied.data.to_string().contains("before"));
        assert!(!denied.data.to_string().contains("hidden"));
        assert_eq!(cache.0.read().unwrap().documents.len(), 2);
        let writer = store.clone();
        spawn_blocking(move || {
            writer.replace_source(
                "TEST",
                [
                    crate::rpsl::parse("aut-num: AS64496\nremarks: after\nsource: TEST\n")
                        .map_err(anyhow::Error::msg),
                ],
            )
        })
        .await??;
        let after = schema
            .execute(request(json!(["AS64496"]), json!(["TEST"])))
            .await;
        assert!(after.errors.is_empty(), "{:?}", after.errors);
        assert!(after.data.to_string().contains("after"));
        assert!(!after.data.to_string().contains("before"));
        let refreshed = schema.execute(lookup).await;
        assert!(refreshed.errors.is_empty());
        assert!(refreshed.data.to_string().contains("after"));
        assert!(!refreshed.data.to_string().contains("before"));
        for _ in 0..2 {
            assert!(
                !schema
                    .execute("{ fieldNotInSchema }")
                    .await
                    .errors
                    .is_empty()
            );
            assert!(!schema.execute("{ malformed").await.errors.is_empty());
        }
        Ok(())
    }

    #[tokio::test]
    async fn cancelled_graphql_worker_keeps_its_coherent_view_until_it_finishes() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let store = Arc::new(Store::open(&directory.path().join("cancelled.redb"))?);
        store.replace_source(
            "TEST",
            [
                crate::rpsl::parse("route: 192.0.2.0/24\norigin: AS64496\nsource: TEST\n")
                    .map_err(anyhow::Error::msg),
            ],
        )?;
        let view = store.query_view()?;
        let lifetime = view.lifetime();
        let lookup = Lookup {
            store: store.clone(),
            sources: Arc::new([]),
            authoritative_sources: Arc::new(HashSet::new()),
            slots: Arc::new(Semaphore::new(1)),
        };
        let (started, ready) = tokio::sync::oneshot::channel();
        let (finish, wait) = std::sync::mpsc::channel();
        let (finished, done) = tokio::sync::oneshot::channel();
        let task = tokio::spawn(async move {
            lookup
                .run(view, None, move |store| {
                    let before = store.origin_prefixes("route", "AS64496", &["TEST".into()], 8)?;
                    let _ = started.send(());
                    wait.recv_timeout(Duration::from_secs(5))?;
                    let after = store.origin_prefixes("route", "AS64496", &["TEST".into()], 8)?;
                    let _ = finished.send((before, after));
                    Ok(())
                })
                .await
        });
        ready.await?;
        task.abort();
        assert!(task.await.unwrap_err().is_cancelled());
        assert!(lifetime.upgrade().is_some());
        // A cancelled caller does not prevent a concurrent writer committing,
        // but its still-running worker must continue reading the original view.
        let writer = store.clone();
        spawn_blocking(move || {
            writer.replace_source(
                "TEST",
                [
                    crate::rpsl::parse("route: 203.0.113.0/24\norigin: AS64496\nsource: TEST\n")
                        .map_err(anyhow::Error::msg),
                ],
            )
        })
        .await??;
        finish.send(())?;
        let (before, after) = tokio::time::timeout(Duration::from_secs(5), done).await??;
        assert_eq!(before, vec!["192.0.2.0/24"]);
        assert_eq!(after, before);
        tokio::time::timeout(Duration::from_secs(5), async {
            while lifetime.upgrade().is_some() {
                tokio::task::yield_now().await;
            }
        })
        .await?;
        assert_eq!(
            store.origin_prefixes("route", "AS64496", &["TEST".into()], 8)?,
            vec!["203.0.113.0/24"]
        );
        Ok(())
    }

    struct CommitBetweenAliases {
        store: Arc<Store>,
        committed: Semaphore,
        pending: std::sync::atomic::AtomicBool,
        view_lifetime: Mutex<Option<std::sync::Weak<()>>>,
    }
    struct CommitBetweenAliasesFactory(Arc<CommitBetweenAliases>);

    impl async_graphql::extensions::ExtensionFactory for CommitBetweenAliasesFactory {
        fn create(&self) -> Arc<dyn async_graphql::extensions::Extension> {
            self.0.clone()
        }
    }

    #[async_graphql::async_trait::async_trait]
    impl async_graphql::extensions::Extension for CommitBetweenAliases {
        async fn prepare_request(
            &self,
            ctx: &async_graphql::extensions::ExtensionContext<'_>,
            request: Request,
            next: async_graphql::extensions::NextPrepareRequest<'_>,
        ) -> async_graphql::ServerResult<Request> {
            let view = request
                .data
                .get(&std::any::TypeId::of::<QueryView>())
                .and_then(|value| value.downcast_ref::<QueryView>())
                .unwrap();
            *self.view_lifetime.lock().unwrap() = Some(view.lifetime());
            next.run(ctx, request).await
        }

        async fn resolve(
            &self,
            ctx: &async_graphql::extensions::ExtensionContext<'_>,
            info: async_graphql::extensions::ResolveInfo<'_>,
            next: async_graphql::extensions::NextResolve<'_>,
        ) -> async_graphql::ServerResult<Option<Value>> {
            if info.parent_type != "Query" || !self.pending.load(Ordering::Acquire) {
                return next.run(ctx, info).await;
            }
            if info.path_node.to_string() != "first" {
                self.committed.acquire().await.unwrap().forget();
                return next.run(ctx, info).await;
            }
            let first = next.run(ctx, info).await;
            let store = self.store.clone();
            let update = spawn_blocking(move || -> Result<()> {
                use crate::nrtm3::{Kind, Operation};
                let records = [
                    (
                        Kind::Delete,
                        "route: 192.0.2.0/24\norigin: AS64496\nsource: TEST\n",
                    ),
                    (
                        Kind::Add,
                        "route: 203.0.113.0/24\norigin: AS64496\nsource: TEST\n",
                    ),
                    (
                        Kind::Delete,
                        "route: 198.51.100.0/24\norigin: AS64497\nsource: TEST\n",
                    ),
                    (
                        Kind::Add,
                        "route6: 2001:db8::/32\norigin: AS64497\nsource: TEST\n",
                    ),
                    (
                        Kind::Add,
                        "as-set: AS-COHERENT\nmembers: AS64497\nsource: TEST\n",
                    ),
                ];
                let operations = records
                    .into_iter()
                    .enumerate()
                    .map(|(index, (kind, text))| {
                        Ok(Operation {
                            kind,
                            serial: index as u64 + 1,
                            object: crate::rpsl::parse(text)?,
                        })
                    });
                store.apply_nrtm3("TEST", (1, 5), Some(0), operations)?;
                Ok(())
            })
            .await;
            self.pending.store(false, Ordering::Release);
            self.committed.add_permits(32);
            update
                .map_err(|error| async_graphql::ServerError::new(error.to_string(), None))?
                .map_err(|error| async_graphql::ServerError::new(error.to_string(), None))?;
            first
        }
    }

    #[tokio::test]
    async fn graphql_aliases_rows_sets_and_serials_share_one_snapshot_across_commit() -> Result<()>
    {
        let directory = tempfile::tempdir()?;
        let store = Arc::new(Store::open(&directory.path().join("coherent.redb"))?);
        store.replace_source(
            "TEST",
            [
                "route: 192.0.2.0/24\norigin: AS64496\nsource: TEST\n",
                "route: 198.51.100.0/24\norigin: AS64497\nsource: TEST\n",
                "as-set: AS-COHERENT\nmembers: AS64496\nsource: TEST\n",
            ]
            .into_iter()
            .map(|text| crate::rpsl::parse(text).map_err(anyhow::Error::msg)),
        )?;
        let extension = Arc::new(CommitBetweenAliases {
            store: store.clone(),
            committed: Semaphore::new(0),
            pending: std::sync::atomic::AtomicBool::new(true),
            view_lifetime: Mutex::new(None),
        });
        let schema = schema_builder(store, vec!["TEST".into()], HashSet::new(), lookup_slots())
            .extension(CommitBetweenAliasesFactory(extension.clone()))
            .finish()?;
        let query = r#"{
            first: asnPrefixes(asns:[64496,64497]) { asn prefixes }
            second: asnPrefixes(asns:[64496,64497]) { asn prefixes }
            sets: asSetPrefixes(setNames:["AS-COHERENT"]) { prefixes }
            members: recursiveSetMembers(setNames:["AS-COHERENT"]) { members }
            objects: rpslObjects(rpslPk:["AS-COHERENT"]) { ... on RPSLAsSet { members } }
            state: databaseStatus(sources:["TEST"]) { serialNewestMirror serialOldestJournal serialNewestJournal }
        }"#;
        let response = tokio::time::timeout(Duration::from_secs(5), schema.execute(query)).await?;
        assert!(response.errors.is_empty(), "{:?}", response.errors);
        let old = json!([
            {"asn":64496,"prefixes":["192.0.2.0/24"]},
            {"asn":64497,"prefixes":["198.51.100.0/24"]}
        ]);
        assert_eq!(
            response.data.into_json()?,
            json!({
                "first":old,"second":old,
                "sets":[{"prefixes":["192.0.2.0/24"]}],
                "members":[{"members":["AS64496"]}],
                "objects":[{"members":["AS64496"]}],
                "state":[{"serialNewestMirror":null,"serialOldestJournal":null,"serialNewestJournal":null}]
            })
        );
        let response = schema.execute(query).await;
        assert!(response.errors.is_empty(), "{:?}", response.errors);
        let new = json!([
            {"asn":64496,"prefixes":["203.0.113.0/24"]},
            {"asn":64497,"prefixes":["2001:db8::/32"]}
        ]);
        assert_eq!(
            response.data.into_json()?,
            json!({
                "first":new,"second":new,
                "sets":[{"prefixes":["2001:db8::/32"]}],
                "members":[{"members":["AS64497"]}],
                "objects":[{"members":["AS64497"]}],
                "state":[{"serialNewestMirror":5,"serialOldestJournal":1,"serialNewestJournal":5}]
            })
        );
        // Keep the HTTP response body unconsumed. Its output lease may live on,
        // but its completed calculation must no longer retain database pages.
        let response = execute(
            State(schema),
            Extension(crate::storage::QueryControl::new(Duration::from_secs(5))),
            None,
            None,
            Json(Request::new(query)),
        )
        .await
        .into_response();
        assert_eq!(response.status(), StatusCode::OK);
        assert!(
            extension
                .view_lifetime
                .lock()
                .unwrap()
                .as_ref()
                .unwrap()
                .upgrade()
                .is_none()
        );
        let body = axum::body::to_bytes(response.into_body(), 16 * 1024).await?;
        assert_eq!(
            serde_json::from_slice::<JsonValue>(&body)?["data"]["first"],
            new
        );
        Ok(())
    }

    fn test_schema() -> Result<(tempfile::TempDir, Schema)> {
        let directory = tempfile::tempdir()?;
        let store = Arc::new(Store::open(&directory.path().join("graphql.redb"))?);
        let record = |text| crate::rpsl::parse(text).map_err(anyhow::Error::msg);
        store.replace_source(
            "TEST",
            [
                record("mntner: TEST-MNT\nauth: BCRYPT-PW hidden-secret\n+ folded-secret\nsource: TEST"),
                record(
                    "aut-num: AS64496\nas-name: EXAMPLE\nmnt-by: test-mnt, extra-mnt\nsource: TEST",
                ),
                record("route6: 2001:DB8:0::/32\norigin: as064496\nsource: TEST"),
                record("route: 192.0.2.0/24\norigin: AS64496\nsource: TEST"),
                record("route: 198.51.100.0/24\norigin: AS4200000000\nsource: TEST"),
                record("as-set: AS-EXAMPLE\nmembers: AS64496, AS-NESTED\nsource: TEST"),
                record("as-set: AS-NESTED\nmembers: AS4200000000\nsource: TEST"),
                record("as-set: AS-DUPLICATE\nmembers: AS64496,AS-CROSS\nsource: TEST"),
                record("as-set: AS-CROSS\nmembers: AS64500\nsource: TEST"),
                record("filter-set: AS64496:FLTR-DEMO\nfilter: AS64496\nmp-filter: afi ipv6 ANY\nsource: TEST"),
                record("peering-set: AS64496:PRNG-DEMO\npeering: AS64496\npeering: AS64497\nsource: TEST"),
                record("rtr-set: AS64496:RTRS-DEMO\nmembers: r1.example\nmp-members: AS64496:RTRS-CHILD\nmbrs-by-ref: ANY\nsource: TEST"),
                record("inet-rtr: r1.example\nlocal-as: as064496\nalias: alias.example\nmember-of: AS64496:RTRS-DEMO\nsource: TEST"),
            ],
        )?;
        store.replace_source(
            "OTHER",
            [
                record("aut-num: AS64496\nas-name: OTHER\nsource: OTHER"),
                record("route: 192.0.2.0/24\norigin: AS64496\nsource: OTHER"),
                record("route: 203.0.113.0/24\norigin: AS64496\nsource: OTHER"),
                record("as-set: AS-DUPLICATE\nmembers: AS64497,AS-CROSS\nsource: OTHER"),
                record("as-set: AS-CROSS\nmembers: AS64501\nsource: OTHER"),
            ],
        )?;
        let schema = make_schema(store, vec!["TEST".into(), "OTHER".into()], HashSet::new())?;
        Ok((directory, schema))
    }

    #[tokio::test]
    async fn database_status_reports_config_and_committed_mirror_state() -> Result<()> {
        use crate::{
            nrtm3::{Kind, Operation},
            nrtm4_records::Record,
            nrtm4_state::fixture_state,
        };

        const SESSION: &str = "c86f0f62-447e-4bdf-8cb6-18f861bc3532";
        let directory = tempfile::tempdir()?;
        let store = Arc::new(Store::open(&directory.path().join("status.redb"))?);
        let writer = Arc::clone(&store);
        spawn_blocking(move || -> Result<()> {
            let record = |text| crate::rpsl::parse(text).map_err(anyhow::Error::msg);
            writer.replace_source("MIRROR", [record("aut-num: AS64496\nsource: MIRROR")])?;
            writer.apply_nrtm3(
                "MIRROR",
                (42, 42),
                Some(41),
                [Ok(Operation {
                    kind: Kind::Add,
                    serial: 42,
                    object: record("aut-num: AS64497\nsource: MIRROR")?,
                })],
            )?;
            writer.replace_source(
                "FILTERED",
                [record(
                    "route: 192.0.2.0/24\norigin: AS64496\nsource: FILTERED",
                )],
            )?;
            let classes = ["route6", "route"].map(String::from).into();
            writer.confirm_mirror_base("FILTERED", 5, &classes)?;
            let state = fixture_state("NRTMFOUR", SESSION, 7);
            writer.apply_nrtm4(
                "NRTMFOUR",
                None,
                &state,
                true,
                [Ok(Record::Snapshot(record(
                    "aut-num: AS64496\nsource: NRTMFOUR",
                )?))],
            )?;
            Ok(())
        })
        .await??;
        let schema = make_schema(
            store,
            ["TEST", "MIRROR", "NRTMFOUR", "FILTERED"]
                .map(String::from)
                .into(),
            HashSet::from(["TEST".into()]),
        )?;
        let response = schema
            .execute(
                r#"{ databaseStatus(sources:["FILTERED","MIRROR"]) {
                    source objectClassFilter serialNewestMirror serialLastExport
                    nrtm4ServerSessionId rpslDataUpdated lastUpdate
                } }"#,
            )
            .await;
        assert!(response.errors.is_empty(), "{:?}", response.errors);
        assert_eq!(
            response.data.into_json()?,
            json!({"databaseStatus":[
                {
                    "source":"FILTERED","objectClassFilter":["route","route6"],
                    "serialNewestMirror":5,"serialLastExport":null,
                    "nrtm4ServerSessionId":null,"rpslDataUpdated":null,"lastUpdate":null
                },
                {
                    "source":"MIRROR","objectClassFilter":null,
                    "serialNewestMirror":42,"serialLastExport":null,
                    "nrtm4ServerSessionId":null,"rpslDataUpdated":null,"lastUpdate":null
                }
            ]})
        );
        let response = schema
            .execute(
                r#"{
                    databaseStatus(sources:["nrtmfour","TEST","MIRROR","MIRROR"]) {
                        source_type source authoritative rpkiRovFilter scopefilterEnabled
                        localJournalKept synchronisedSerials serialNewestMirror
                        serialOldestJournal serialNewestJournal
                        nrtm4ClientSessionId nrtm4ClientVersion nrtm4ServerVersion aliased_sources
                    }
                }"#,
            )
            .await;
        assert!(response.errors.is_empty(), "{:?}", response.errors);
        assert_eq!(
            response.data.into_json()?,
            json!({"databaseStatus":[
                {
                    "source_type":"regular","source":"NRTMFOUR","authoritative":false,
                    "rpkiRovFilter":false,"scopefilterEnabled":false,
                    "localJournalKept":false,"synchronisedSerials":false,"serialNewestMirror":null,
                    "serialOldestJournal":null,"serialNewestJournal":null,
                    "nrtm4ClientSessionId":SESSION,"nrtm4ClientVersion":7,
                    "nrtm4ServerVersion":null,"aliased_sources":null
                },
                {
                    "source_type":"regular","source":"TEST","authoritative":true,
                    "rpkiRovFilter":false,"scopefilterEnabled":false,
                    "localJournalKept":false,"synchronisedSerials":false,"serialNewestMirror":null,
                    "serialOldestJournal":null,"serialNewestJournal":null,
                    "nrtm4ClientSessionId":null,"nrtm4ClientVersion":null,
                    "nrtm4ServerVersion":null,"aliased_sources":null
                },
                {
                    "source_type":"regular","source":"MIRROR","authoritative":false,
                    "rpkiRovFilter":false,"scopefilterEnabled":false,
                    "localJournalKept":true,"synchronisedSerials":true,"serialNewestMirror":42,
                    "serialOldestJournal":42,"serialNewestJournal":42,
                    "nrtm4ClientSessionId":null,"nrtm4ClientVersion":null,
                    "nrtm4ServerVersion":null,"aliased_sources":null
                }
            ]})
        );
        Ok(())
    }

    #[tokio::test]
    async fn database_status_bounds_default_selection_and_keeps_pinned_int_type() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let store = Arc::new(Store::open(&directory.path().join("status.redb"))?);
        let sources = (0..=MAX_FILTER_VALUES)
            .map(|index| format!("SOURCE{index}"))
            .collect();
        let schema = make_schema(store, sources, HashSet::new())?;
        assert!(
            schema
                .sdl()
                .contains("databaseStatus(sources: [String!]): [DatabaseStatus]")
        );
        assert_eq!(status_int(Some(i32::MAX as u64 + 1)), None);
        assert_eq!(
            status_int(Some(i32::MAX as u64)),
            Some(Value::from(i32::MAX))
        );
        // Omitting `sources` reports every configured source, as in IRRd.
        let response = schema.execute("{ databaseStatus { source } }").await;
        assert!(response.errors.is_empty(), "{:?}", response.errors);
        let all = response.data.into_json()?;
        assert_eq!(
            all["databaseStatus"].as_array().unwrap().len(),
            MAX_FILTER_VALUES + 1
        );
        let explicit = format!(
            "{{ databaseStatus(sources:[{}]) {{ source }} }}",
            (0..=MAX_FILTER_VALUES)
                .map(|index| format!("\"SOURCE{index}\""))
                .collect::<Vec<_>>()
                .join(",")
        );
        for invalid in [
            explicit.as_str(),
            r#"{ databaseStatus(sources:["UNKNOWN"]) { source } }"#,
        ] {
            assert!(
                !schema.execute(invalid).await.errors.is_empty(),
                "{invalid}"
            );
        }
        let response = schema
            .execute(r#"{ databaseStatus(sources:["SOURCE0"]) { source } }"#)
            .await;
        assert!(response.errors.is_empty(), "{:?}", response.errors);
        assert_eq!(
            response.data.into_json()?,
            json!({"databaseStatus":[{"source":"SOURCE0"}]})
        );
        Ok(())
    }

    #[tokio::test]
    async fn recursive_set_members_separates_root_and_nested_source_order() -> Result<()> {
        let (_directory, schema) = test_schema()?;
        let response = schema
            .execute(r#"{
                recursiveSetMembers(setNames:["as-duplicate","AS-DUPLICATE","AS-MISSING"], sources:["OTHER","TEST"]) {
                    rpslPk rootSource members
                }
            }"#)
            .await;
        assert!(response.errors.is_empty(), "{:?}", response.errors);
        assert_eq!(
            response.data.into_json()?,
            json!({"recursiveSetMembers":[
                {"rpslPk":"AS-DUPLICATE","rootSource":"OTHER","members":["AS64497","AS64501"]},
                {"rpslPk":"AS-DUPLICATE","rootSource":"TEST","members":["AS64496","AS64501"]}
            ]})
        );

        let response = schema
            .execute(r#"{
                recursiveSetMembers(setNames:["AS-DUPLICATE","AS-MISSING"], rootSource:"test", sources:["OTHER"]) {
                    rpslPk rootSource members
                }
            }"#)
            .await;
        assert!(response.errors.is_empty(), "{:?}", response.errors);
        assert_eq!(
            response.data.into_json()?,
            json!({"recursiveSetMembers":[
                {"rpslPk":"AS-DUPLICATE","rootSource":"TEST","members":["AS64496","AS64501"]},
                {"rpslPk":"AS-MISSING","rootSource":"TEST","members":[]}
            ]})
        );
        Ok(())
    }

    #[tokio::test]
    async fn recursive_set_members_supports_depth_and_excludes_with_input_limits() -> Result<()> {
        let (_directory, schema) = test_schema()?;
        let response = schema
            .execute(r#"{
                limited: recursiveSetMembers(setNames:["AS-DUPLICATE"], rootSource:"TEST", depth:1) { members }
                excluded: recursiveSetMembers(setNames:["AS-DUPLICATE"], rootSource:"TEST", excludeSets:["as-cross"]) { members }
            }"#)
            .await;
        assert!(response.errors.is_empty(), "{:?}", response.errors);
        assert_eq!(
            response.data.into_json()?,
            json!({
                "limited":[{"members":["AS-CROSS","AS64496"]}],
                "excluded":[{"members":["AS64496"]}]
            })
        );
        for query in [
            r#"{ recursiveSetMembers(setNames:["AS-DUPLICATE"], rootSource:"UNKNOWN") { members } }"#,
            r#"{ recursiveSetMembers(setNames:["AS-DUPLICATE"], depth:-1) { members } }"#,
            r#"{ recursiveSetMembers(setNames:["AS-DUPLICATE"], depth:65) { members } }"#,
            r#"{ recursiveSetMembers(setNames:["AS-DUPLICATE"], sqlTrace:true) { members } }"#,
        ] {
            assert!(!schema.execute(query).await.errors.is_empty(), "{query}");
        }
        Ok(())
    }

    #[tokio::test]
    async fn exposes_policy_and_router_fields_with_canonical_router_identity() -> Result<()> {
        let (_directory, schema) = test_schema()?;
        let response = schema.execute(r#"{
            filter: rpslObjects(rpslPk:["AS64496:FLTR-DEMO"],sources:["TEST"]) { ... on RPSLFilterSet { filter mpFilter } }
            peering: rpslObjects(rpslPk:["AS64496:PRNG-DEMO"],sources:["TEST"]) { ... on RPSLPeeringSet { peering mpPeering } }
            routers: rpslObjects(rpslPk:["AS64496:RTRS-DEMO"],sources:["TEST"]) { ... on RPSLRtrSet { members mpMembers mbrsByRef } }
            router: rpslObjects(rpslPk:["r1.example"],sources:["TEST"]) { ... on RPSLInetRtr { inetRtr localAs alias memberOf } }
        }"#).await;
        assert!(response.errors.is_empty(), "{:?}", response.errors);
        assert_eq!(
            response.data.into_json()?,
            json!({
                "filter":[{"filter":"AS64496","mpFilter":"afi ipv6 ANY"}],
                "peering":[{"peering":["AS64496","AS64497"],"mpPeering":null}],
                "routers":[{"members":["R1.EXAMPLE"],"mpMembers":["AS64496:RTRS-CHILD"],"mbrsByRef":["ANY"]}],
                "router":[{"inetRtr":"R1.EXAMPLE","localAs":"AS64496","alias":["ALIAS.EXAMPLE"],"memberOf":["AS64496:RTRS-DEMO"]}]
            })
        );
        Ok(())
    }

    #[tokio::test]
    async fn exact_projection_uses_field_names_and_keeps_public_text_redacted() -> Result<()> {
        let (_directory, schema) = test_schema()?;
        for include in [false, true] {
            let request: Request = serde_json::from_value(json!({
                "query": r#"query Project($include: Boolean!) {
                    m: rpslObjects(rpslPk:["TEST-MNT"]) {
                        __typename objectText:rpslPk ...PublicDetails
                    }
                    a: rpslObjects(rpslPk:["AS64496"], objectClass:["aut-num"]) {
                        source ... on RPSLAutNum { rpslPk:asName }
                    }
                }
                fragment PublicDetails on RPSLObject {
                    rpslPk:objectText @include(if:$include)
                }"#,
                "variables": {"include":include},
            }))?;
            let response = schema.execute(request).await;
            assert!(response.errors.is_empty(), "{:?}", response.errors);
            let mut mntner = json!({"__typename":"RPSLMntner","objectText":"TEST-MNT"});
            if include {
                mntner["rpslPk"] = json!("mntner: TEST-MNT\nsource: TEST");
            }
            assert_eq!(
                serde_json::to_value(response.data)?,
                json!({"m":[mntner],"a":[
                    {"source":"TEST","rpslPk":"EXAMPLE"},
                    {"source":"OTHER","rpslPk":"OTHER"}
                ]})
            );
        }
        Ok(())
    }

    #[tokio::test]
    async fn queries_exact_keys_filters_and_typed_fields() -> Result<()> {
        let (_directory, schema) = test_schema()?;
        let request: Request = serde_json::from_value(json!({
            "query": "query Find($keys:[String!]) {
                rpslObjects(rpslPk:$keys, sources:[\"test\"], objectClass:[\"aut-num\"], recordLimit:1) {
                    __typename rpslPk objectClass source mntBy ... on RPSLAutNum { autNum asName }
                }
            }",
            "variables": {"keys": ["TEST-MNT", "as64496", "AS64497"]}
        }))?;
        let response = schema.execute(request).await;
        assert!(response.errors.is_empty(), "{:?}", response.errors);
        assert_eq!(
            serde_json::to_value(response.data)?,
            json!({"rpslObjects":[{
                "__typename":"RPSLAutNum",
                "rpslPk":"AS64496",
                "objectClass":"aut-num",
                "source":"TEST",
                "mntBy":["TEST-MNT", "EXTRA-MNT"],
                "autNum":"AS64496",
                "asName":"EXAMPLE",
            }]})
        );
        let route = schema
            .execute(
                r#"{ rpslObjects(rpslPk:["2001:db8::/32AS64496"]) {
                    ... on RPSLRoute6 { route6 origin }
                } }"#,
            )
            .await;
        assert!(route.errors.is_empty(), "{:?}", route.errors);
        assert_eq!(
            serde_json::to_value(route.data)?,
            json!({"rpslObjects":[{"route6":"2001:db8::/32","origin":"AS64496"}]})
        );
        Ok(())
    }

    #[tokio::test]
    async fn inverse_object_filters_combine_with_keys_classes_and_sources() -> Result<()> {
        let (_directory, schema) = test_schema()?;
        for (arguments, expected) in [
            (r#"mntBy:["test-mnt","extra-mnt"]"#, vec!["AS64496"]),
            (
                r#"mntBy:["TEST-MNT"],rpslPk:["AS64496"],objectClass:["aut-num"]"#,
                vec!["AS64496"],
            ),
            (r#"mntBy:["TEST-MNT"],sources:["OTHER"]"#, vec![]),
            (r#"mntBy:["TEST-MNT"],objectClass:["route"]"#, vec![]),
            (r#"mntBy:["TEST-MNT"],techC:["ABSENT-TEST"]"#, vec![]),
            (r#"memberOf:["AS64496:RTRS-DEMO"]"#, vec!["R1.EXAMPLE"]),
            (r#"mbrsByRef:["ANY"]"#, vec!["AS64496:RTRS-DEMO"]),
            (r#"mntBy:[]"#, vec![]),
        ] {
            let query = format!("{{ rpslObjects({arguments}) {{ rpslPk }} }}");
            let response = schema.execute(query).await;
            assert!(
                response.errors.is_empty(),
                "{arguments}: {:?}",
                response.errors
            );
            let data = serde_json::to_value(response.data)?;
            let keys: Vec<_> = data["rpslObjects"]
                .as_array()
                .unwrap()
                .iter()
                .map(|row| row["rpslPk"].as_str().unwrap())
                .collect();
            assert_eq!(keys, expected, "{arguments}");
        }
        for arguments in [
            r#"mntBy:["TEST-MNT"],sources:["UNKNOWN"]"#,
            r#"mntBy:[""]"#,
            "mntBy:null",
        ] {
            assert!(
                !schema
                    .execute(format!("{{rpslObjects({arguments}){{rpslPk}}}}"))
                    .await
                    .errors
                    .is_empty()
            );
        }
        Ok(())
    }

    #[tokio::test]
    async fn exposes_only_public_object_text_and_returns_empty_hits() -> Result<()> {
        let (_directory, schema) = test_schema()?;
        let response = schema
            .execute(
                r#"{
                    hit: rpslObjects(rpslPk:["TEST-MNT"]) { objectText }
                    miss: rpslObjects(rpslPk:["AS64497"]) { rpslPk }
                }"#,
            )
            .await;
        assert!(response.errors.is_empty(), "{:?}", response.errors);
        let data: JsonValue = serde_json::to_value(response.data)?;
        assert_eq!(
            data["hit"][0]["objectText"],
            "mntner: TEST-MNT\nsource: TEST"
        );
        assert_eq!(data["miss"], json!([]));
        Ok(())
    }

    #[tokio::test]
    async fn resolves_asn_prefixes_with_unsigned_asns_and_source_filters() -> Result<()> {
        let (_directory, schema) = test_schema()?;
        let request: Request = serde_json::from_value(json!({
            "query": "query Find($origins:[ASN!]!) {
                all: asnPrefixes(asns:$origins) { asn prefixes }
                ipv6: asnPrefixes(asns:[64496], ipVersion:6, sources:[\"TEST\"]) { asn prefixes }
                filtered: asnPrefixes(asns:[64496], ipVersion:4, sources:[\"OTHER\"]) { asn prefixes }
            }",
            "variables": {"origins": [4_200_000_000_u32, 64496, 64497, "64496"]}
        }))?;
        let response = schema.execute(request).await;
        assert!(response.errors.is_empty(), "{:?}", response.errors);
        let both = json!({
            "asn":64496,
            "prefixes":["192.0.2.0/24","203.0.113.0/24","2001:db8::/32"]
        });
        assert_eq!(
            serde_json::to_value(response.data)?,
            json!({
                "all": [
                    {"asn":4_200_000_000_u32, "prefixes":["198.51.100.0/24"]},
                    both,
                    {"asn":64497, "prefixes":[]},
                    both
                ],
                "ipv6":[{"asn":64496, "prefixes":["2001:db8::/32"]}],
                "filtered":[{"asn":64496, "prefixes":["192.0.2.0/24","203.0.113.0/24"]}]
            })
        );
        Ok(())
    }

    #[tokio::test]
    async fn source_groups_deduplicate_prefixes_in_request_order_before_charging() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let store = Arc::new(Store::open_compact(&directory.path().join("origins.redb"))?);
        for (source, extra) in [("FIRST", "10.0.0.0/8"), ("SECOND", "192.0.2.0/24")] {
            let routes = [extra, "203.0.113.0/24", "2001:DB8::/32"].map(|prefix| {
                let class = if prefix.contains(':') {
                    "route6"
                } else {
                    "route"
                };
                crate::rpsl::parse(&format!(
                    "{class}: {prefix}\norigin: AS64496\nsource: {source}"
                ))
                .map_err(anyhow::Error::msg)
            });
            store.replace_source(source, routes)?;
        }
        let schema = make_schema(store, vec!["FIRST".into(), "SECOND".into()], HashSet::new())?;
        let query = r#"{
            selected: asnPrefixes(asns:[64496], sources:["GROUP","SECOND"]) { prefixes }
            defaults: asnPrefixes(asns:[64496]) { prefixes }
        }"#;
        let request = |count| {
            Request::new(query)
                .data(SourceAliases::from([(
                    "GROUP".into(),
                    vec!["SECOND".into(), "FIRST".into()],
                )]))
                .data(QueryDefaults {
                    sources: Some(vec!["FIRST".into()].into()),
                    ..Default::default()
                })
                .data(Arc::new(sets::ResultBudget::new(count, 1024)))
        };
        // Four distinct prefixes across the group and three in the default
        // source. Duplicates within a result use scan budget only.
        let short = schema.execute(request(6)).await;
        assert_eq!(short.data, Value::Null);
        assert!(
            short
                .errors
                .iter()
                .any(|e| query_failure(e) == Some(QueryFailure::Limit))
        );
        let exact = schema.execute(request(7)).await;
        assert!(exact.errors.is_empty(), "{:?}", exact.errors);
        assert_eq!(
            exact.data.into_json()?,
            json!({
                "selected": [{"prefixes":["192.0.2.0/24", "203.0.113.0/24", "10.0.0.0/8", "2001:db8::/32"]}],
                "defaults": [{"prefixes":["10.0.0.0/8", "203.0.113.0/24", "2001:db8::/32"]}]
            })
        );
        Ok(())
    }

    #[tokio::test]
    async fn expands_as_set_prefixes_with_exclusions_and_empty_results() -> Result<()> {
        let (_directory, schema) = test_schema()?;
        let response = schema
            .execute(
                r#"{
                    expanded: asSetPrefixes(setNames:["as-example","AS-EXAMPLE","AS-MISSING"], sources:["TEST"]) {
                        rpslPk prefixes
                    }
                    excluded: asSetPrefixes(setNames:["AS-EXAMPLE"], excludeSets:["as-nested"], ipVersion:4) {
                        rpslPk prefixes
                    }
                    filtered: asSetPrefixes(setNames:["AS-EXAMPLE"], sources:["OTHER"]) { rpslPk prefixes }
                }"#,
            )
            .await;
        assert!(response.errors.is_empty(), "{:?}", response.errors);
        assert_eq!(
            serde_json::to_value(response.data)?,
            json!({
                "expanded":[
                    {"rpslPk":"AS-EXAMPLE","prefixes":["192.0.2.0/24","198.51.100.0/24","2001:db8::/32"]},
                    {"rpslPk":"AS-MISSING","prefixes":[]}
                ],
                "excluded":[{"rpslPk":"AS-EXAMPLE","prefixes":["192.0.2.0/24","203.0.113.0/24"]}],
                "filtered":[{"rpslPk":"AS-EXAMPLE","prefixes":[]}]
            })
        );
        Ok(())
    }

    #[tokio::test]
    async fn graph_query_failures_use_typed_codes_and_discard_all_alias_data() -> Result<()> {
        let (_directory, schema) = test_schema()?;
        let query = "{ first: asnPrefixes(asns:[64496]) { prefixes } second: asnPrefixes(asns:[64496]) { prefixes } }";
        let limited = schema
            .execute(Request::new(query).data(Arc::new(sets::ResultBudget::new(3, 4096))))
            .await;
        assert_eq!(limited.data, Value::Null);
        assert!(
            limited
                .errors
                .iter()
                .any(|error| query_failure(error) == Some(QueryFailure::Limit))
        );
        let expired = schema
            .execute(Request::new(query).data(crate::storage::QueryControl::new(Duration::ZERO)))
            .await;
        assert_eq!(expired.data, Value::Null);
        assert!(
            expired
                .errors
                .iter()
                .any(|error| query_failure(error) == Some(QueryFailure::Deadline))
        );
        let directory = tempfile::tempdir()?;
        let saturated = Lookup {
            store: Arc::new(Store::open(&directory.path().join("registry.redb"))?),
            sources: Arc::new(["TEST".into()]),
            authoritative_sources: Arc::new(HashSet::new()),
            slots: Arc::new(Semaphore::new(0)),
        };
        let busy = schema.execute(Request::new(query).data(saturated)).await;
        assert_eq!(busy.data, Value::Null);
        assert!(
            busy.errors
                .iter()
                .any(|error| query_failure(error) == Some(QueryFailure::Capacity))
        );
        let recovery = schema.execute(query).await;
        assert!(recovery.errors.is_empty());
        Ok(())
    }

    #[tokio::test]
    async fn prefix_scalar_fast_path_preserves_fragments_directives_and_alias_budgets() -> Result<()>
    {
        let (_directory, schema) = test_schema()?;
        let query = r#"query($skip: Boolean!) {
            origin: asnPrefixes(asns:[64496]) { asn ...PrefixFields }
        }
        fragment PrefixFields on ASNPrefixes {
            first: prefixes
            second: prefixes @skip(if:$skip)
        }"#;
        for (skip, budget, valid) in [(false, 6, true), (false, 5, false), (true, 3, true)] {
            let response = schema
                .execute(
                    Request::new(query)
                        .variables(async_graphql::Variables::from_json(json!({"skip":skip})))
                        .data(Arc::new(sets::ResultBudget::new(budget, 4096))),
                )
                .await;
            assert_eq!(response.errors.is_empty(), valid, "{:?}", response.errors);
            if valid {
                let value = serde_json::to_value(response.data)?;
                assert_eq!(value["origin"][0]["first"].as_array().unwrap().len(), 3);
                if skip {
                    assert!(value["origin"][0].get("second").is_none());
                } else {
                    assert_eq!(value["origin"][0]["first"], value["origin"][0]["second"]);
                }
            } else {
                assert_eq!(response.data, Value::Null);
            }
        }
        // Invalid scalar selections are rejected by the ordinary GraphQL
        // validator before the specialized value executor can run.
        let invalid = schema
            .execute("{ asnPrefixes(asns:[64496]) { prefixes { bogus } } }")
            .await;
        assert!(!invalid.errors.is_empty());
        Ok(())
    }

    #[tokio::test]
    async fn prefix_aliases_share_one_output_budget_and_recover() -> Result<()> {
        let (_directory, schema) = test_schema()?;
        let query = r#"{
            first: asnPrefixes(asns:[64496]) { prefixes }
            second: asSetPrefixes(setNames:["AS-EXAMPLE"]) { prefixes }
        }"#;
        let response = schema
            .execute(Request::new(query).data(Arc::new(sets::ResultBudget::new(4, 1024))))
            .await;
        assert!(
            response
                .errors
                .iter()
                .any(|error| error.message.contains("resource limits")),
            "{:?}",
            response.errors
        );
        let recovery = schema
            .execute(
                Request::new(r#"{ asnPrefixes(asns:[64496]) { prefixes } }"#)
                    .data(Arc::new(sets::ResultBudget::new(3, 1024))),
            )
            .await;
        assert!(recovery.errors.is_empty(), "{:?}", recovery.errors);
        Ok(())
    }

    #[tokio::test]
    async fn rejects_unbounded_queries_and_large_alias_sets() -> Result<()> {
        let (_directory, schema) = test_schema()?;
        for query in [
            r#"{ rpslObjects { rpslPk } }"#,
            r#"{ rpslObjects(rpslPk:["AS64496"], recordLimit:129) { rpslPk } }"#,
            r#"{ rpslObjects(mntBy:["TEST-MNT"], recordLimit:0) { rpslPk } }"#,
            r#"{ rpslObjects(rpslPk:["AS64496"], sources:["UNKNOWN"]) { rpslPk } }"#,
            r#"{ asnPrefixes(asns:[4294967296]) { prefixes } }"#,
            r#"{ asnPrefixes(asns:[64496], ipVersion:5) { prefixes } }"#,
            r#"{ asSetPrefixes(setNames:["AS-EXAMPLE"], sqlTrace:true) { prefixes } }"#,
            r#"{ asSetPrefixes(setNames:["AS-EXAMPLE"], sources:["UNKNOWN"]) { prefixes } }"#,
        ] {
            assert!(!schema.execute(query).await.errors.is_empty(), "{query}");
        }

        let aliases = (0..MAX_COMPLEXITY)
            .map(|index| format!(r#"q{index}: rpslObjects(rpslPk:["AS64496"]) {{ rpslPk }}"#))
            .collect::<Vec<_>>()
            .join(" ");
        let response = schema
            .execute(format!(
                "query {{ ...AliasSet }} fragment AliasSet on Query {{ {aliases} }}"
            ))
            .await;
        assert!(
            response
                .errors
                .iter()
                .any(|error| error.message.contains("complex")),
            "{:?}",
            response.errors
        );
        Ok(())
    }

    #[test]
    fn loopback_authorities_reject_external_and_ambiguous_names() {
        let ipv4: IpAddr = "127.0.0.1".parse().unwrap();
        let ipv6: IpAddr = "::1".parse().unwrap();
        for host in ["localhost", "LOCALHOST:9080", "127.0.0.1", "127.0.0.1:9080"] {
            assert!(allowed_authority(host, ipv4), "{host}");
        }
        assert!(allowed_authority("[::1]:9080", ipv6));
        for host in [
            "",
            "evil.example",
            "localhost.evil.example",
            "evil@localhost",
            "localhost,evil.example",
            "localhost:99999",
            "localhost:bad",
            "localhost:+80",
            "localhost.",
            "[::1]",
            "127.0.0.2",
            "localhost/path",
        ] {
            assert!(!allowed_authority(host, ipv4), "{host}");
        }
    }

    #[tokio::test]
    async fn all_http_routes_reject_untrusted_hosts_before_handling_requests() -> Result<()> {
        for resident in [false, true] {
            all_http_routes_reject_untrusted_hosts_before_handling_requests_with(resident).await?;
        }
        Ok(())
    }

    async fn all_http_routes_reject_untrusted_hosts_before_handling_requests_with(
        resident: bool,
    ) -> Result<()> {
        let directory = tempfile::tempdir()?;
        let store = Arc::new(Store::open(&directory.path().join("host.redb"))?);
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let address = listener.local_addr()?;
        let (stop, stopped) = oneshot::channel();
        let server = tokio::spawn(serve(
            listener,
            store,
            (
                HttpServiceConfig {
                    resident_lookups: resident,
                    ..test_http_config(address, Some(HashSet::from(["TEST".into()])))
                },
                test_http_view(),
            ),
            async move {
                let _ = stopped.await;
            },
        ));
        async fn request(
            address: std::net::SocketAddr,
            target: &str,
            host: &str,
        ) -> Result<String> {
            let mut connection = TcpStream::connect(address).await?;
            let body = r#"{"query":"{ rpslObjects(rpslPk:[\"AS64496\"]) { rpslPk } }"}"#;
            connection.write_all(format!("POST {target} HTTP/1.0\r\n{host}Connection: close\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}", body.len()).as_bytes()).await?;
            let mut reply = String::new();
            tokio::time::timeout(
                Duration::from_secs(3),
                connection.read_to_string(&mut reply),
            )
            .await??;
            Ok(reply)
        }
        for target in [
            "/graphql/",
            "/v1/whois/?q=AS64496",
            "/v1/submit/",
            "/missing",
        ] {
            for host in [
                "Host: secret.evil.example\r\n",
                "",
                "Host: localhost\r\nHost: secret.evil.example\r\n",
            ] {
                let reply = request(address, target, host).await?;
                assert_eq!(
                    reply.split_whitespace().nth(1),
                    Some("400"),
                    "{target}: {reply}"
                );
                assert!(!reply.contains("secret.evil.example"));
            }
        }
        let reply = request(
            address,
            "http://secret.evil.example/graphql/",
            "Host: localhost\r\n",
        )
        .await?;
        assert_eq!(reply.split_whitespace().nth(1), Some("400"), "{reply}");
        for host in [
            "Host: localhost\r\n".to_owned(),
            format!("Host: {address}\r\n"),
        ] {
            let reply = request(address, "/graphql/", &host).await?;
            assert_eq!(reply.split_whitespace().nth(1), Some("200"), "{reply}");
        }
        let _ = stop.send(());
        tokio::time::timeout(Duration::from_secs(3), server).await???;
        Ok(())
    }

    #[tokio::test]
    async fn accepts_json_posts_and_limits_request_bytes() -> Result<()> {
        for resident in [false, true] {
            accepts_json_posts_and_limits_request_bytes_with(resident).await?;
        }
        Ok(())
    }

    async fn accepts_json_posts_and_limits_request_bytes_with(resident: bool) -> Result<()> {
        let directory = tempfile::tempdir()?;
        let store = Arc::new(Store::open(&directory.path().join("http.redb"))?);
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let address = listener.local_addr()?;
        let (stop, stopped) = oneshot::channel();
        let server = tokio::spawn(serve(
            listener,
            store.clone(),
            (
                HttpServiceConfig {
                    resident_lookups: resident,
                    ..test_http_config(address, None)
                },
                test_http_view(),
            ),
            async move {
                let _ = stopped.await;
            },
        ));

        async fn request(address: std::net::SocketAddr, body: &str) -> Result<String> {
            let mut connection = TcpStream::connect(address).await?;
            let headers = format!(
                "POST /graphql/ HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n",
                body.len()
            );
            connection
                .write_all(format!("{headers}{body}").as_bytes())
                .await?;
            let mut reply = String::new();
            tokio::time::timeout(
                Duration::from_secs(3),
                connection.read_to_string(&mut reply),
            )
            .await??;
            Ok(reply)
        }

        let body = json!({"query":"{ rpslObjects(rpslPk:[\"AS64496\"]) { rpslPk } }"}).to_string();
        // A mirror writer's mutation gate must not stop an unrelated GraphQL
        // read from serving the latest committed MVCC snapshot over HTTP.
        let writer = store.query_gate().clone().write_owned().await;
        let reply = request(address, &body).await?;
        drop(writer);
        assert!(reply.starts_with("HTTP/1.1 200 "), "{reply}");
        assert!(reply.contains(r#""rpslObjects":[]"#), "{reply}");
        let reply = request(address, &" ".repeat(MAX_HTTP_BYTES + 1)).await?;
        assert!(reply.starts_with("HTTP/1.1 413 "), "{reply}");

        let _ = stop.send(());
        tokio::time::timeout(Duration::from_secs(3), server).await???;
        Ok(())
    }
    #[tokio::test]
    async fn whois_source_and_member_settings_shape_graphql_as_in_irrd() -> Result<()> {
        const QUERY: &str = r#"{
            omitted: rpslObjects(rpslPk:"AS64496") { source }
            explicit: rpslObjects(rpslPk:"AS64496", sources:["FIRST","OTHER"]) { source }
            prefixes: asnPrefixes(asns:[64496]) { prefixes }
            expanded: asSetPrefixes(setNames:["AS-TEST"]) { prefixes }
            members: recursiveSetMembers(setNames:["RS-TEST"]) { rootSource members }
            chosen: recursiveSetMembers(setNames:["RS-TEST"], sources:["FIRST"]) { rootSource }
            databaseStatus { source }
        }"#;
        // Explicit sources and `databaseStatus` ignore `sources_default`.
        async fn answer(settings: &str) -> Result<JsonValue> {
            let directory = tempfile::tempdir()?;
            let file = directory.path().join("graphql.toml");
            std::fs::write(
                &file,
                format!(
                    "database=\"graphql.redb\"\nlisten=\"127.0.0.1:0\"\nmax_connections=8\n\
                     io_timeout_seconds=2\nmax_snapshot_bytes=4096\n\
                     sources=[\"FIRST\",\"SECOND\",\"OTHER\"]\n{settings}"
                ),
            )?;
            let config = crate::config::Config::load(&file)?;
            let store = Arc::new(Store::open(&config.database)?);
            for (source, route) in [
                ("FIRST", "192.0.2"),
                ("SECOND", "198.51.100"),
                ("OTHER", "203.0.113"),
            ] {
                let objects = [
                    "aut-num: AS64496".to_owned(),
                    "as-set: AS-TEST\nmembers: AS64496".to_owned(),
                    format!("route: {route}.0/24\norigin: AS64496"),
                    "route-set: RS-TEST\nmembers: 192.0.2.0/24\n\
                     mp-members: 2001:db8::/32, 2001:db8:1::/48^+"
                        .to_owned(),
                ];
                store.replace_source(
                    source,
                    objects.iter().map(|text| {
                        crate::rpsl::parse(&format!("{text}\nsource: {source}\n"))
                            .map_err(anyhow::Error::msg)
                    }),
                )?;
            }
            let listener = TcpListener::bind("127.0.0.1:0").await?;
            let address = listener.local_addr()?;
            let (stop, stopped) = oneshot::channel();
            let server = tokio::spawn(serve(
                listener,
                store,
                (
                    test_http_config(address, None),
                    HttpView {
                        sources: config.sources.clone(),
                        source_aliases: config.source_aliases.clone(),
                        whois: crate::whois::Settings::new(&config),
                        ..test_http_view()
                    },
                ),
                async move {
                    let _ = stopped.await;
                },
            ));
            let body = json!({ "query": QUERY }).to_string();
            let mut connection = TcpStream::connect(address).await?;
            connection
                .write_all(
                    format!(
                        "POST /graphql/ HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\
                         Content-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
                        body.len()
                    )
                    .as_bytes(),
                )
                .await?;
            let mut reply = String::new();
            connection.read_to_string(&mut reply).await?;
            let _ = stop.send(());
            tokio::time::timeout(Duration::from_secs(3), server).await???;
            let (_, body) = reply.split_once("\r\n\r\n").context("no body")?;
            Ok(serde_json::from_str(body)?)
        }
        let sources = |names: &[&str]| -> JsonValue {
            names.iter().map(|name| json!({ "source": name })).collect()
        };
        let all = ["192.0.2.0/24", "2001:db8:1::/48^+", "2001:db8::/32"];
        let rooted = |names: &[&str], members: &[&str]| -> JsonValue {
            names
                .iter()
                .map(|name| json!({ "rootSource": name, "members": members }))
                .collect()
        };

        let unset = answer("").await?;
        let data = &unset["data"];
        assert_eq!(
            data["omitted"],
            sources(&["FIRST", "SECOND", "OTHER"]),
            "{unset}"
        );
        assert_eq!(data["members"], rooted(&["FIRST", "SECOND", "OTHER"], &all));

        let set = answer(
            "sources_default=[\"PAIR\"]\n[source_aliases]\nPAIR=[\"SECOND\",\"FIRST\"]\n\
             [compatibility]\nipv4_only_route_set_members=true\n",
        )
        .await?;
        let data = &set["data"];
        assert_eq!(data["omitted"], sources(&["SECOND", "FIRST"]), "{set}");
        assert_eq!(data["explicit"], sources(&["FIRST", "OTHER"]));
        for field in ["prefixes", "expanded"] {
            let found = data[field][0]["prefixes"].as_array().context("prefixes")?;
            let mut found: Vec<_> = found.iter().filter_map(JsonValue::as_str).collect();
            found.sort_unstable();
            assert_eq!(found, ["192.0.2.0/24", "198.51.100.0/24"], "{field}");
        }
        // As in IRRd, a prefix with a range operator stays.
        assert_eq!(data["members"], rooted(&["SECOND", "FIRST"], &all[..2]));
        assert_eq!(data["chosen"], json!([{ "rootSource": "FIRST" }]));
        assert_eq!(
            data["databaseStatus"],
            sources(&["FIRST", "SECOND", "OTHER", "PAIR"])
        );
        Ok(())
    }

    #[test]
    fn converted_owner_identifiers_are_absent_from_structured_remarks() {
        let object = crate::rpsl::parse_snapshot("route: 192.0.2.0/24\norigin: AS64496\nremarks: registro.br ownerid: 000.000.000-00\n+ private continuation\nremarks: Public provenance\nsource: TEST\n").unwrap();
        let visible = VisibleObject::new(object);
        assert_eq!(
            visible.values("remarks").collect::<Vec<_>>(),
            vec!["Public provenance"]
        );
        assert!(!visible.text.contains("000.000.000-00"));
    }
}
