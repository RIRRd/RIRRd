//! Durable, indexed storage for locally imported source snapshots.

use std::{
    borrow::Cow,
    cell::RefCell,
    cmp::Ordering,
    collections::{HashMap, HashSet},
    io::Write,
    net::{Ipv4Addr, Ipv6Addr},
    path::Path,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, Ordering as AtomicOrdering},
    },
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use anyhow::{Context, Result, ensure};
use redb::{
    Database, Durability, MultimapTable, MultimapTableDefinition, MultimapTableHandle,
    ReadTransaction, ReadableMultimapTable, ReadableTable, ReadableTableMetadata, Table,
    TableDefinition, TableHandle, WriteTransaction,
};
use tokio::sync::{OwnedRwLockWriteGuard, RwLock};

use crate::{
    authoritative::{Attempt, Change, Credentials, authorize},
    nrtm3::{Kind, Operation},
    nrtm4_records::Record as Nrtm4Record,
    nrtm4_state::CommittedState,
    route_policy::RoutePolicy,
    rpsl::{Object, lookup::LookupAttributes, lookup_attributes},
};

#[path = "storage_accounts.rs"]
mod account_access;
#[path = "storage_suspension.rs"]
pub(crate) mod suspension;

#[path = "storage_compact.rs"]
pub(crate) mod compact;
use compact::tables::{ObjectLookup, ReadMulti, ReadTable};
#[cfg(test)]
#[path = "storage_enclosing_tests.rs"]
mod enclosing_tests;
#[cfg(test)]
#[path = "storage_exact_tests.rs"]
mod exact_tests;
#[path = "storage_leaf.rs"]
mod leaf;
#[path = "storage_maintenance.rs"]
mod maintenance;
#[cfg(test)]
#[path = "storage_origin_tests.rs"]
mod origin_tests;
use leaf::{WriteMulti, WriteTable};
#[path = "storage_policy.rs"]
pub(crate) mod policy;
#[path = "storage_projection.rs"]
pub(crate) mod projection;

#[path = "storage_publication.rs"]
pub(crate) mod publication;

#[path = "storage_graphql_journal.rs"]
pub(crate) mod graphql_journal;

#[path = "storage_object_times.rs"]
mod object_times;

#[path = "storage_graphql.rs"]
pub(crate) mod graphql;
#[path = "storage_names.rs"]
mod names;

#[path = "storage_events.rs"]
pub(crate) mod events;

#[path = "storage_reconcile.rs"]
mod reconcile;
#[path = "storage_text_repair.rs"]
mod text_repair;
pub(crate) use reconcile::{ImportCursor, ImportLimits};

#[path = "storage_key_lifecycle.rs"]
mod key_lifecycle;

#[path = "storage_mail.rs"]
mod mail;

#[path = "storage_signed_update.rs"]
mod signed_update;

/// The credentials of an HTTP submission which may be applied in part.
pub(crate) enum Proof<'a> {
    Operator(crate::submission_http::Approval),
    Token(&'a str),
    Passwords(&'a [String]),
}

/// An index and the objects disagree: nothing which a submitter did.
#[derive(Debug)]
struct Corrupt(&'static str);

impl std::fmt::Display for Corrupt {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.0)
    }
}

impl std::error::Error for Corrupt {}

pub(crate) fn storage_failure(error: &anyhow::Error) -> bool {
    error.is::<Corrupt>()
        || error.is::<redb::StorageError>()
        || error.is::<redb::TableError>()
        || error.is::<redb::CommitError>()
        || error.is::<redb::TransactionError>()
        || error.is::<std::io::Error>()
}

enum Submission<'a> {
    Operator {
        changes: Vec<Change>,
        approval: &'a crate::submission_http::Approval,
    },
    Token {
        changes: Vec<Change>,
        access: &'a crate::accounts::Access,
    },
    Passwords {
        changes: Vec<Change>,
        passwords: &'a [String],
    },
    Revocation {
        changes: Vec<Change>,
        passwords: &'a [String],
        signature: &'a [u8],
    },
    Signed(Box<crate::signed_update::Request<'a>>),
}

#[path = "storage_queries.rs"]
mod queries;
pub(crate) use queries::{InverseFilter, QueryScanLimit};

#[path = "storage_replies.rs"]
mod replies;
pub(crate) use replies::{Replies, charge_reply, reply_with_objects, settle_reply};

#[path = "storage_index_text.rs"]
mod index_text;
use index_text::{IndexText, TextTuple};

type Identity<'a> = (&'a str, &'a str, &'a str);
type IdentityKey = TextTuple<3>;
type ExactKey = TextTuple<2>;
type PrefixIndexKey = (IndexText, IndexText, u128, u8, u32);
type CoverIndexKey = (IndexText, u32, u8, u32, IndexText);
type PrefixKey<'a> = (&'a str, &'a str, u128, u8, u32);
type RangeCoverKey<'a> = (&'a str, u32, u8, u32, &'a str);
type InverseKey = TextTuple<5>;
type JournalKey = (&'static str, u64);
type JournalValue = (bool, &'static str, &'static str, &'static str);
type ObjectWriteTable<'txn> = WriteTable<'txn, IdentityKey, &'static str>;
type AuditValue = (u64, &'static str, &'static str, &'static str);

// Identity is (source, class, key). The exact index maps (source, key) to classes.
const OBJECTS: TableDefinition<IdentityKey, &str> = TableDefinition::new("objects_v1");
const EXACT: MultimapTableDefinition<ExactKey, &str> = MultimapTableDefinition::new("exact_v1");
// The origin index maps (source, class, origin) to distinct canonical prefixes.
const ORIGINS: MultimapTableDefinition<IdentityKey, &str> =
    MultimapTableDefinition::new("origins_v1");
// Per-source order by network address permits one range scan for all descendants.
const PREFIXES: TableDefinition<PrefixIndexKey, ()> = TableDefinition::new("route_prefixes_v1");
// Keyed by source, block network, block length, allocation size minus one and object key.
const INETNUM_COVER: TableDefinition<CoverIndexKey, ()> = TableDefinition::new("inetnum_cover_v1");
const AS_BLOCK_COVER: TableDefinition<CoverIndexKey, ()> =
    TableDefinition::new("as_block_cover_v1");
// A row is (source, field, normalized value, class, object key).
const INVERSE: TableDefinition<InverseKey, ()> = TableDefinition::new("inverse_v1");
const CLASS_COUNTS: TableDefinition<ExactKey, u64> = TableDefinition::new("object_class_counts_v1");
const SERIALS: TableDefinition<&str, u64> = TableDefinition::new("source_serials_v1");
const MIRROR_FILTERS: TableDefinition<&str, &str> = TableDefinition::new("mirror_class_filters_v1");
const AUTH_NRTM3_SERIALS: TableDefinition<&str, u64> =
    TableDefinition::new("authoritative_nrtm3_serials_v1");
const NRTM4_STATE: TableDefinition<&str, &str> = TableDefinition::new("nrtm4_state_v1");
const MAX_NRTM4_STATE_BYTES: usize = 16 * 1024 * 1024;
// The journal value is (is_add, object class, object key, raw object text).
const JOURNAL: TableDefinition<JournalKey, JournalValue> = TableDefinition::new("nrtm3_journal_v1");
// Keyed by source and sequence. The value is (timestamp, class, key, action).
const AUTH_AUDIT: TableDefinition<JournalKey, AuditValue> =
    TableDefinition::new("authoritative_audit_v1");
const PROTECTED_NAMES: TableDefinition<Identity<'static>, ()> =
    TableDefinition::new("authoritative_protected_names_v1");
const NRTM3_RETAINED_OPERATIONS: u64 = 4096;

#[derive(Debug, Default, serde::Serialize, PartialEq, Eq)]
pub struct ReconcileReport {
    pub objects: u64,
    pub inserted: u64,
    pub modified: u64,
    pub deleted: u64,
    pub unchanged: u64,
}

/// A journal request which only a full reload of the client can answer. The
/// text is IRRd's.
#[derive(Debug)]
pub(crate) struct SerialsUnavailable {
    pub(crate) from: u64,
    pub(crate) to: u64,
}

impl std::fmt::Display for SerialsUnavailable {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Serials {} - {} do not exist", self.from, self.to)
    }
}

impl std::error::Error for SerialsUnavailable {}

type ObjectReader = ReadTable<IdentityKey, &'static str>;
type OriginIndex = ReadMulti<IdentityKey>;

#[derive(Default)]
struct QueryTables {
    objects: std::sync::OnceLock<Arc<ObjectReader>>,
    origins: std::sync::OnceLock<Arc<OriginIndex>>,
}

#[derive(Clone)]
struct SharedRead {
    transaction: Arc<ReadTransaction>,
    tables: Arc<QueryTables>,
}

/// One immutable redb snapshot for an entire logical query. It is registry
/// bound and owned by calculation scopes, never by outgoing response bodies.
/// redb readers coexist with staged and committing writers, so mirrors need
/// not hold ordinary queries behind their mutation gate.
#[derive(Clone)]
pub(crate) struct QueryView {
    visibility: crate::rov_filter::Visibility,
    rpki: Option<Arc<crate::rpki::Snapshot>>,
    tables: Arc<QueryTables>,
    set_revision: Option<crate::sets::cache::Revision>,
    registry: Arc<RwLock<()>>,
    transaction: Arc<ReadTransaction>,
    #[cfg(test)]
    lifetime: Arc<()>,
}

pub(crate) struct VisibleExport {
    pub(crate) objects: u64,
    pub(crate) hidden: u64,
    pub(crate) serial: Option<u64>,
}

thread_local! {
    static QUERY_VIEW: RefCell<Option<QueryView>> = const { RefCell::new(None) };
}

impl QueryView {
    /// Install this snapshot only for synchronous database calculations on
    /// this worker. A nested scope or panic restores the previous view.
    pub(crate) fn run<T>(&self, work: impl FnOnce() -> T) -> T {
        struct Restore(Option<QueryView>);
        impl Drop for Restore {
            fn drop(&mut self) {
                QUERY_VIEW.with(|active| active.replace(self.0.take()));
            }
        }
        let _restore = Restore(QUERY_VIEW.with(|active| active.replace(Some(self.clone()))));
        work()
    }

    pub(crate) fn rpki(&self) -> Option<&Arc<crate::rpki::Snapshot>> {
        self.rpki.as_ref()
    }

    #[cfg(test)]
    pub(crate) fn lifetime(&self) -> std::sync::Weak<()> {
        Arc::downgrade(&self.lifetime)
    }
}

/// Object-returning WHOIS replies carry their configured byte budget. Every
/// other caller keeps the fixed per-lookup limit.
fn query_object_bytes() -> usize {
    QUERY_CONTROL
        .with(|active| active.borrow().as_ref()?.state.object_bytes)
        .unwrap_or(MAX_QUERY_OBJECT_BYTES)
}

#[derive(Clone)]
pub(crate) struct QueryControl {
    state: Arc<QueryState>,
}

// The guard, resolver and worker share a single allocation and lifetime.
struct QueryState {
    deadline: Instant,
    object_bytes: Option<usize>,
    /// Present exactly when `object_bytes` is.
    meter: Option<std::sync::Mutex<replies::Meter>>,
    cancelled: AtomicBool,
    heavy: std::sync::Mutex<Option<Arc<HeavyQueryLease>>>,
}

thread_local! {
    static QUERY_CONTROL: RefCell<Option<QueryControl>> = const { RefCell::new(None) };
}

pub(crate) struct CancelQuery(QueryControl);
impl Drop for CancelQuery {
    fn drop(&mut self) {
        self.0.state.cancelled.store(true, AtomicOrdering::Relaxed);
    }
}

#[derive(Debug)]
pub(crate) struct QueryDeadlineExceeded;
impl std::fmt::Display for QueryDeadlineExceeded {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("query deadline exceeded or request cancelled")
    }
}
impl std::error::Error for QueryDeadlineExceeded {}

impl QueryControl {
    pub(crate) fn new(timeout: Duration) -> Self {
        Self::build(timeout, None, None)
    }

    /// `client` is the address the reply counts against in `replies`.
    pub(crate) fn with_objects(
        timeout: Duration,
        object_bytes: usize,
        replies: &Arc<Replies>,
        client: std::net::IpAddr,
    ) -> Self {
        let meter = replies::Meter::new(replies.clone(), client);
        Self::build(timeout, Some(object_bytes), Some(meter.into()))
    }

    fn build(
        timeout: Duration,
        object_bytes: Option<usize>,
        meter: Option<std::sync::Mutex<replies::Meter>>,
    ) -> Self {
        Self {
            state: Arc::new(QueryState {
                deadline: Instant::now() + timeout,
                object_bytes,
                meter,
                cancelled: AtomicBool::new(false),
                heavy: std::sync::Mutex::new(None),
            }),
        }
    }

    /// Whether delivering this reply keeps capacity from other clients.
    pub(crate) fn holds_capacity(&self) -> bool {
        let meter = self.state.meter.as_ref();
        meter.is_some_and(|meter| meter.lock().unwrap_or_else(|e| e.into_inner()).holds())
            || self.state.heavy.lock().expect("query lease").is_some()
    }

    /// Time its client to read this reply of `len` bytes from `start` on,
    /// with at least `rate` bytes a second.
    pub(crate) fn delivery(&self, start: Instant, len: usize, rate: u32) -> Delivery {
        let meter = self.state.meter.as_ref();
        let hurried =
            meter.and_then(|meter| meter.lock().unwrap_or_else(|e| e.into_inner()).hurried());
        Delivery {
            reply: Arc::downgrade(&self.state),
            by: start + Duration::from_secs_f64(len as f64 / f64::from(rate)),
            hurried: hurried.map(|time| start + time),
        }
    }

    pub(crate) fn cancel_on_drop(&self) -> CancelQuery {
        CancelQuery(self.clone())
    }

    pub(crate) fn run<T>(&self, work: impl FnOnce() -> Result<T>) -> Result<T> {
        struct Restore(Option<QueryControl>);
        impl Drop for Restore {
            fn drop(&mut self) {
                QUERY_CONTROL.with(|active| active.replace(self.0.take()));
            }
        }
        let _restore = Restore(QUERY_CONTROL.with(|active| active.replace(Some(self.clone()))));
        check_query_deadline()?;
        work()
    }
}

/// When the client of a reply must have read it.
pub(crate) struct Delivery {
    /// Gone once the reply is delivered.
    reply: std::sync::Weak<QueryState>,
    pub(crate) by: Instant,
    /// Applies instead while the reply keeps too much from others.
    hurried: Option<Instant>,
}

impl Delivery {
    pub(crate) fn late(&self, grace: Duration) -> bool {
        let now = Instant::now();
        let Some(reply) = self.reply.upgrade() else {
            return false;
        };
        now >= self.by + grace
            || self.hurried.is_some_and(|by| now >= by + grace)
                && reply
                    .meter
                    .as_ref()
                    .is_some_and(|meter| meter.lock().unwrap_or_else(|e| e.into_inner()).short())
    }

    /// Return when the client is late.
    pub(crate) async fn missed(&self, grace: Duration) {
        while !self.late(grace) {
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
    }
}

// One oversized prefix expansion may run/serialize at a time. Small lookups
// retain their normal concurrency. The request control owns the lease beyond
// the blocking worker, including HTTP body consumption. A WHOIS reply trades
// it for a reservation in `Replies` before it is sent.
static HEAVY_QUERY_ACTIVE: AtomicBool = AtomicBool::new(false);
pub(crate) struct HeavyQueryLease;
impl Drop for HeavyQueryLease {
    fn drop(&mut self) {
        HEAVY_QUERY_ACTIVE.store(false, AtomicOrdering::Release);
    }
}
#[derive(Debug)]
pub(crate) struct HeavyQueryBusy;
impl std::fmt::Display for HeavyQueryBusy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("large query capacity busy; retry later")
    }
}
impl std::error::Error for HeavyQueryBusy {}

pub(crate) fn acquire_heavy_query() -> Result<Arc<HeavyQueryLease>> {
    QUERY_CONTROL.with(|active| {
        let active = active.borrow();
        let mut held = active
            .as_ref()
            .map(|control| control.state.heavy.lock().expect("query lease"));
        if let Some(lease) = held.as_ref().and_then(|guard| guard.as_ref()) {
            return Ok(lease.clone());
        }
        HEAVY_QUERY_ACTIVE
            .compare_exchange(
                false,
                true,
                AtomicOrdering::Acquire,
                AtomicOrdering::Relaxed,
            )
            .map_err(|_| HeavyQueryBusy)?;
        let lease = Arc::new(HeavyQueryLease);
        if let Some(held) = held.as_mut() {
            **held = Some(lease.clone());
        }
        Ok(lease)
    })
}

pub(crate) fn check_query_deadline() -> Result<()> {
    QUERY_CONTROL.with(|active| {
        if let Some(control) = active.borrow().as_ref() {
            ensure!(
                !control.state.cancelled.load(AtomicOrdering::Relaxed)
                    && Instant::now() < control.state.deadline,
                QueryDeadlineExceeded
            );
        }
        Ok(())
    })
}

/// Keep the derived fields paired with their original bytes. Only the
/// snapshot producer prepares records; other callers extract on the writer.
pub(crate) struct SnapshotRecord {
    object: Object,
    attributes: Option<LookupAttributes>,
}

impl From<Object> for SnapshotRecord {
    fn from(object: Object) -> Self {
        Self {
            object,
            attributes: None,
        }
    }
}

impl SnapshotRecord {
    pub(crate) fn prepare(object: Object) -> Result<Self> {
        // Large sets can expand into many allocated member values. Never
        // prepare those concurrently with another large record on the writer.
        let attributes = if object.text.len() <= 16 * 1024 {
            Some(object.lookup_attributes().map_err(anyhow::Error::msg)?)
        } else {
            None
        };
        Ok(Self { object, attributes })
    }
}

enum SourceReplacement {
    Mirror,
    Stream,
    Authoritative { serial_floor: Option<u64> },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PrefixMatch {
    Exact,
    ClosestCovering,
    AllCovering,
    MoreSpecific,
}

#[derive(serde::Serialize)]
pub struct AuditEntry {
    pub sequence: u64,
    pub timestamp_unix_seconds: u64,
    pub source: String,
    pub class: String,
    pub key: String,
    pub action: String,
}

/// The validator view and routes behind one pending authoritative update.
struct Admission {
    view: Arc<crate::rpki::Snapshot>,
    routes: Vec<(String, String, u32)>,
}

pub struct Store {
    leaf: bool,
    compact: Option<Arc<compact::Catalog>>,
    pub(crate) mail: std::sync::OnceLock<Arc<crate::mail_intake::Settings>>,
    pub(crate) bgp: std::sync::OnceLock<crate::bgp::BgpView>,
    pub(crate) rpki_configured: bool,
    pub(crate) rpki_rov_filter: bool,
    pub(crate) rpki_excluded: Arc<HashSet<String>>,
    pub(crate) rpki_reloads: crate::rpki::Reloads,
    pub(crate) query_policy: Option<Arc<policy::Policy>>,
    rpki: std::sync::RwLock<crate::rpki::LiveViews>,
    pub(crate) set_cache: crate::sets::cache::Cache,
    names: names::Names,
    shared_read: std::sync::RwLock<std::sync::OnceLock<SharedRead>>,
    db: Database,
    query_gate: Arc<RwLock<()>>,
    /// Memory and concurrency shared by the WHOIS replies of every listener.
    pub(crate) replies: Arc<Replies>,
    auth_policies: HashMap<String, crate::maintainer_auth::AuthPolicy>,
    accounts: Option<(crate::accounts::Config, std::path::PathBuf)>,
    suspension_hash: Option<zeroize::Zeroizing<String>>,
    operator: Option<Arc<crate::submission_http::Operator>>,
    key_lifecycle_sources: HashSet<String>,
    route_policy: RoutePolicy,
    mirror_status:
        std::sync::Mutex<std::collections::BTreeMap<String, crate::mirror_worker::Status>>,
    export_serials: std::sync::Mutex<std::collections::BTreeMap<String, u64>>,
    nrtm4_servers: std::sync::Mutex<
        std::collections::BTreeMap<String, crate::nrtm4_publish::schedule::Status>,
    >,
    snapshot_comparisons:
        std::sync::Mutex<std::collections::BTreeMap<String, std::sync::Weak<AtomicBool>>>,
    /// Set by the first admitted event stream client, never otherwise.
    events: std::sync::OnceLock<Arc<events::Log>>,
}

impl Store {
    #[cfg(test)]
    pub fn open(path: &Path) -> Result<Self> {
        Self::open_with_cache(
            path,
            crate::config::DEFAULT_DATABASE_CACHE_MIB * 1024 * 1024,
        )
    }

    pub fn open_with_cache(path: &Path, cache_bytes: usize) -> Result<Self> {
        let db = Database::builder()
            .set_cache_size(cache_bytes)
            .create(path)
            .with_context(|| format!("open {}", path.display()))?;
        Self::initialize(db)
    }

    /// Open an existing registry database and upgrade its indexes before serving queries.
    #[cfg(test)]
    pub fn open_for_service(path: &Path) -> Result<Self> {
        Self::open_for_service_with_cache(
            path,
            crate::config::DEFAULT_DATABASE_CACHE_MIB * 1024 * 1024,
        )
    }

    pub fn open_for_service_with_cache(path: &Path, cache_bytes: usize) -> Result<Self> {
        let db = Database::builder()
            .set_cache_size(cache_bytes)
            .open(path)
            .with_context(|| format!("open {}", path.display()))?;
        {
            let read = db.begin_read()?;
            if leaf::detected(&read)? {
                drop(read);
                return Self::from_database(db);
            }
            read.open_table(OBJECTS)
                .context("missing or invalid registry objects table")?;
            read.open_multimap_table(EXACT)
                .context("missing or invalid registry exact lookup index")?;
        }
        Self::initialize(db)
    }

    fn initialize(db: Database) -> Result<Self> {
        if leaf::detected(&db.begin_read()?)? {
            return Self::from_database(db);
        }
        let mut write = db.begin_write()?;
        write.set_durability(Durability::Immediate);
        {
            let records = write.open_table(OBJECTS)?;
            write.open_multimap_table(EXACT)?;
            let backfill_origins = !write
                .list_multimap_tables()?
                .any(|table| table.name() == ORIGINS.name());
            let tables: HashSet<_> = write
                .list_tables()?
                .map(|table| table.name().to_owned())
                .collect();
            if !tables.contains(CLASS_COUNTS.name()) {
                let mut counts = write.open_table(CLASS_COUNTS)?;
                // OBJECTS is ordered by (source, class, key). Aggregate one
                // contiguous group at a time: constant memory and one metadata
                // write per class, rather than a B-tree update per object.
                let mut group = (String::new(), String::new());
                let mut count = 0u64;
                for entry in records.iter()? {
                    let (identity, _) = entry?;
                    let (source, class, _) = identity.value();
                    if group.0 != source || group.1 != class {
                        if count > 0 {
                            counts.insert((group.0.as_str(), group.1.as_str()), count)?;
                        }
                        group = (source.to_owned(), class.to_owned());
                        count = 0;
                    }
                    count += 1;
                }
                if count > 0 {
                    counts.insert((group.0.as_str(), group.1.as_str()), count)?;
                }
            }
            let backfill_prefixes = !tables.contains(PREFIXES.name());
            let backfill_inverse = !tables.contains(INVERSE.name());
            let backfill_inetnum = !tables.contains(INETNUM_COVER.name());
            let backfill_as_block = !tables.contains(AS_BLOCK_COVER.name());
            let mut origins = write.open_multimap_table(ORIGINS)?;
            let mut prefixes = write.open_table(PREFIXES)?;
            let mut inverse = write.open_table(INVERSE)?;
            let mut inetnum_cover = write.open_table(INETNUM_COVER)?;
            let mut as_block_cover = write.open_table(AS_BLOCK_COVER)?;
            write.open_table(SERIALS)?;
            write.open_table(MIRROR_FILTERS)?;
            write.open_table(AUTH_NRTM3_SERIALS)?;
            write.open_table(NRTM4_STATE)?;
            write.open_table(JOURNAL)?;
            let audit = write.open_table(AUTH_AUDIT)?;
            let mut protected = write.open_table(PROTECTED_NAMES)?;
            if !tables.contains(PROTECTED_NAMES.name()) {
                for entry in audit.iter()? {
                    let (identity, metadata) = entry?;
                    let (source, _) = identity.value();
                    let (_, class, key, action) = metadata.value();
                    if matches!(action, "delete" | "override-delete")
                        && let Some(name) = protected_name((source, class, key))
                    {
                        protected.insert(name, ())?;
                    }
                }
            }
            if backfill_origins
                || backfill_prefixes
                || backfill_inverse
                || backfill_inetnum
                || backfill_as_block
            {
                for entry in records.iter()? {
                    let (identity, text) = entry?;
                    let (source, class, key) = identity.value();
                    if let Some((prefix, origin)) = route_index_parts(class, key)? {
                        if backfill_origins {
                            origins.insert((source, class, origin), prefix)?;
                        }
                        if backfill_prefixes {
                            prefixes
                                .insert(prefix_index_key(source, class, prefix, origin)?, ())?;
                        }
                    }
                    if backfill_inverse {
                        let attributes =
                            lookup_attributes(class, text.value()).map_err(anyhow::Error::msg)?;
                        for (field, value) in attributes.inverse_entries() {
                            inverse.insert((source, field, value.as_ref(), class, key), ())?;
                        }
                    }
                    if backfill_inetnum && class == "inetnum" {
                        for entry in inetnum_cover_keys(source, key)? {
                            inetnum_cover.insert(entry, ())?;
                        }
                    }
                    if backfill_as_block && class == "as-block" {
                        for entry in as_block_cover_keys(source, key)? {
                            as_block_cover.insert(entry, ())?;
                        }
                    }
                }
            }
        }
        write.commit()?;
        Self::from_database(db)
    }

    /// Open without creating the file or initializing its application tables.
    #[cfg(test)]
    pub fn open_existing(path: &Path) -> Result<Self> {
        Self::open_existing_with_cache(
            path,
            crate::config::DEFAULT_DATABASE_CACHE_MIB * 1024 * 1024,
        )
    }

    pub fn open_existing_with_cache(path: &Path, cache_bytes: usize) -> Result<Self> {
        let db = Database::builder()
            .set_cache_size(cache_bytes)
            .open(path)
            .with_context(|| format!("open {}", path.display()))?;
        Self::from_database(db)
    }

    /// Wrap an already opened redb handle without initializing registry tables.
    pub(crate) fn from_database(db: Database) -> Result<Self> {
        let leaf = leaf::detected(&db.begin_read()?)?;
        Ok(Self {
            leaf,
            db,
            compact: None,
            shared_read: Default::default(),
            query_gate: Arc::new(RwLock::new(())),
            replies: Default::default(),
            set_cache: Default::default(),
            names: Default::default(),
            rpki: Default::default(),
            bgp: Default::default(),
            mail: Default::default(),
            rpki_configured: false,
            rpki_rov_filter: false,
            rpki_excluded: Default::default(),
            rpki_reloads: Default::default(),
            query_policy: None,
            auth_policies: HashMap::new(),
            accounts: None,
            suspension_hash: None,
            operator: None,
            key_lifecycle_sources: HashSet::new(),
            route_policy: RoutePolicy::default(),
            mirror_status: std::sync::Mutex::new(std::collections::BTreeMap::new()),
            export_serials: Default::default(),
            nrtm4_servers: Default::default(),
            snapshot_comparisons: std::sync::Mutex::new(std::collections::BTreeMap::new()),
            events: Default::default(),
        })
    }

    // Only immutable redb handles are shared. Request policy, expiry, deadlines
    // and RPKI state are still resolved independently on every request.
    fn shared_snapshot(&self) -> Result<SharedRead> {
        let slot = self.shared_read.try_read().ok();
        if let Some(read) = slot.as_ref().and_then(|s| s.get()) {
            return Ok(read.clone());
        }
        let read = SharedRead {
            transaction: Arc::new(self.db.begin_read()?),
            tables: Default::default(),
        };
        Ok(match slot {
            Some(slot) => slot.get_or_init(|| read).clone(),
            None => read,
        })
    }

    // Hold the slot through publication, even on an uncertain commit. Readers
    // racing fsync get independent snapshots and cannot reinstall an old view.
    fn publish_write(&self, write: redb::WriteTransaction) -> Result<()> {
        let mut slot = self.shared_read.write().unwrap_or_else(|p| p.into_inner());
        slot.take();
        write.commit()?;
        Ok(())
    }

    /// Pin a committed view without taking the writer-ordering gate. Capture
    /// this once per logical TCP/HTTP/GraphQL request and clone it into workers.
    pub(crate) fn query_view(&self) -> Result<QueryView> {
        self.view(|| self.shared_snapshot().map(Some))?
            .context("missing registry snapshot")
    }

    fn view(&self, open: impl FnOnce() -> Result<Option<SharedRead>>) -> Result<Option<QueryView>> {
        let (read, set_revision) = self.set_cache.snapshot(open)?;
        Ok(read.map(|read| QueryView {
            visibility: Default::default(),
            rpki: self.current_rpki(),
            registry: self.query_gate.clone(),
            transaction: read.transaction,
            tables: read.tables,
            set_revision,
            #[cfg(test)]
            lifetime: Arc::new(()),
        }))
    }

    /// The shared snapshot, only if a worker has already opened it. This never
    /// touches redb or waits for a lock. Filtered views stay on the worker.
    pub(crate) fn resident_query_view(&self) -> Option<QueryView> {
        if self.rpki_rov_filter || self.query_policy.is_some() {
            return None;
        }
        self.view(|| {
            let slot = self.shared_read.try_read().ok();
            Ok(slot.and_then(|slot| slot.get().cloned()))
        })
        .ok()?
    }

    /// Only public query entry points opt into suppression. Normal read
    /// snapshots, exports, authorisation, journals and imports remain raw.
    pub(crate) fn public_query_view(&self) -> Result<QueryView> {
        self.selected_query_view(false, false, false)
    }
    pub(crate) fn selected_query_view(
        &self,
        include_invalid: bool,
        include_scope: bool,
        include_suppressed: bool,
    ) -> Result<QueryView> {
        let mut view = self.query_view()?;
        if self.rpki_rov_filter && !include_invalid {
            view.visibility = crate::rov_filter::Visibility::filtered(
                view.rpki.clone(),
                self.rpki_excluded.clone(),
            );
            // Set cache revisions track IRR commits but cannot identify
            // concurrent validator publications or expiry.
            view.set_revision = None;
        }
        if let Some(policy) = &self.query_policy {
            view.visibility.1 = Some(Arc::new(policy::Pinned::new(
                policy.clone(),
                view.transaction.clone(),
                include_scope,
                include_suppressed,
            )));
            view.set_revision = None;
        }
        Ok(view)
    }

    pub(crate) fn visibility(&self) -> crate::rov_filter::Visibility {
        if !self.rpki_rov_filter && self.query_policy.is_none() {
            return Default::default();
        }
        QUERY_VIEW.with(|active| {
            active
                .borrow()
                .as_ref()
                .filter(|view| Arc::ptr_eq(&view.registry, &self.query_gate))
                .map(|view| view.visibility.clone())
                .unwrap_or_default()
        })
    }

    pub(crate) fn with_rpki_filter(mut self, enabled: bool) -> Self {
        self.rpki_rov_filter = enabled;
        self
    }

    /// Sources exempt from origin validation, as IRRd's `rpki_excluded`.
    pub(crate) fn with_rpki_excluded(mut self, sources: HashSet<String>) -> Self {
        self.rpki_excluded = Arc::new(sources);
        self
    }

    pub(crate) fn with_replies(mut self, replies: Replies) -> Self {
        self.replies = Arc::new(replies);
        self
    }

    pub(crate) fn with_rpki(mut self, configured: bool) -> Self {
        self.rpki_configured = configured;
        self
    }

    pub(crate) fn publish_rpki(&self, snapshot: Option<Arc<crate::rpki::Snapshot>>) {
        let old = std::mem::replace(
            &mut *self.rpki.write().unwrap_or_else(|e| e.into_inner()),
            crate::rpki::LiveViews {
                active: snapshot,
                successor: None,
            },
        );
        drop(old);
    }

    pub(crate) fn prepare_expiry(
        &self,
        parent: &Arc<crate::rpki::Snapshot>,
        next: Arc<crate::rpki::Snapshot>,
    ) {
        let mut views = self.rpki.write().unwrap_or_else(|e| e.into_inner());
        if views
            .active
            .as_ref()
            .is_some_and(|current| Arc::ptr_eq(current, parent))
        {
            views.successor = Some(next);
        }
    }

    pub(crate) fn current_rpki(&self) -> Option<Arc<crate::rpki::Snapshot>> {
        self.rpki
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .current()
    }

    pub(crate) fn query_rpki(&self) -> Option<Arc<crate::rpki::Snapshot>> {
        QUERY_VIEW.with(|active| match active.borrow().as_ref() {
            Some(view) if Arc::ptr_eq(&view.registry, &self.query_gate) => view.rpki.clone(),
            Some(_) => None,
            None => self.current_rpki(),
        })
    }

    pub(crate) fn rpki_enabled(&self) -> bool {
        self.query_rpki().is_some()
    }

    pub(crate) fn validate_origin(&self, prefix: &str, asn: u32) -> Option<&'static str> {
        self.query_rpki()?.status(prefix, asn)
    }

    pub(crate) fn rpki_status(&self, source: &str, class: &str, key: &str) -> Option<&'static str> {
        if !matches!(class, "route" | "route6") {
            return None;
        }
        if self.rpki_configured && self.rpki_excluded.contains(source) {
            return Some("not_found");
        }
        let snapshot = self.query_rpki()?;
        let (prefix, asn) = key.rsplit_once("AS")?;
        snapshot.status(prefix, asn.parse().ok()?)
    }

    pub(crate) fn set_revision(&self) -> Option<crate::sets::cache::Revision> {
        QUERY_VIEW.with(|active| {
            active
                .borrow()
                .as_ref()
                .filter(|view| Arc::ptr_eq(&view.registry, &self.query_gate))
                .and_then(|view| view.set_revision)
        })
    }

    /// Only share a table with the transaction that opened it. Reads outside
    /// a query scope have independent lifetimes and must not populate a slot.
    fn query_table<T>(
        &self,
        read: &Arc<ReadTransaction>,
        slot: impl FnOnce(&QueryTables) -> &std::sync::OnceLock<Arc<T>>,
        open: impl FnOnce(&Self, &ReadTransaction) -> Result<T>,
    ) -> Result<Arc<T>> {
        QUERY_VIEW.with(|active| {
            let active = active.borrow();
            let Some(view) = active
                .as_ref()
                .filter(|v| Arc::ptr_eq(read, &v.transaction))
            else {
                return Ok(Arc::new(open(self, read)?));
            };
            let slot = slot(&view.tables);
            if let Some(table) = slot.get() {
                return Ok(table.clone());
            }
            let table = Arc::new(open(self, read)?);
            Ok(slot.get_or_init(|| table).clone())
        })
    }

    fn object_reader(&self, read: &Arc<ReadTransaction>) -> Result<Arc<ObjectReader>> {
        self.query_table(read, |t| &t.objects, Self::objects_table)
    }

    fn origin_reader(&self, read: &Arc<ReadTransaction>) -> Result<Arc<OriginIndex>> {
        self.query_table(read, |t| &t.origins, Self::origins_table)
    }

    fn read_transaction(&self) -> Result<Arc<ReadTransaction>> {
        check_query_deadline()?;
        QUERY_VIEW.with(|active| {
            if let Some(view) = active.borrow().as_ref() {
                ensure!(
                    Arc::ptr_eq(&view.registry, &self.query_gate),
                    "query view belongs to a different registry"
                );
                Ok(view.transaction.clone())
            } else {
                Ok(Arc::new(self.db.begin_read()?))
            }
        })
    }

    #[cfg(test)]
    pub(crate) fn active_query_view_lifetime(&self) -> Option<std::sync::Weak<()>> {
        QUERY_VIEW.with(|active| {
            active.borrow().as_ref().and_then(|view| {
                Arc::ptr_eq(&view.registry, &self.query_gate).then(|| view.lifetime())
            })
        })
    }

    /// Serialize writer/authentication operations. Public queries use MVCC
    /// snapshots; read guards remain available only for explicit coordination.
    pub fn query_gate(&self) -> &Arc<RwLock<()>> {
        &self.query_gate
    }

    pub fn set_mirror_status(&self, source: String, status: crate::mirror_worker::Status) {
        self.mirror_status
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .insert(source, status);
    }

    pub fn mirror_status(
        &self,
    ) -> std::collections::BTreeMap<String, crate::mirror_worker::Status> {
        self.mirror_status
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .clone()
    }

    /// Forget a mirror or scheduled import which is no longer configured.
    pub(crate) fn remove_mirror_status(&self, source: &str) {
        self.mirror_status
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .remove(source);
    }

    /// Serial of the latest scheduled export (`rpsl_export`), if it has one.
    pub(crate) fn set_export_serial(&self, source: &str, serial: Option<u64>) {
        let mut serials = self
            .export_serials
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        match serial {
            Some(serial) => serials.insert(source.to_owned(), serial),
            None => serials.remove(source),
        };
    }

    pub(crate) fn export_serial(&self, source: &str) -> Option<u64> {
        self.export_serials
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .get(source)
            .copied()
    }

    /// Change what is reported about the scheduled NRTMv4 publication.
    pub(crate) fn update_nrtm4_server(
        &self,
        source: &str,
        update: impl FnOnce(&mut crate::nrtm4_publish::schedule::Status),
    ) {
        let mut servers = self
            .nrtm4_servers
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        update(servers.entry(source.to_owned()).or_default());
    }

    /// Forget a scheduled NRTMv4 publication which is no longer configured.
    pub(crate) fn remove_nrtm4_server(&self, source: &str) {
        self.nrtm4_servers
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .remove(source);
    }

    /// The scheduled NRTMv4 publication of a source, if it has one.
    pub(crate) fn nrtm4_server(
        &self,
        source: &str,
    ) -> Option<crate::nrtm4_publish::schedule::Status> {
        self.nrtm4_servers
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .get(source)
            .cloned()
    }

    /// Transactionally maintained counts; no object scan during status polling.
    pub fn class_counts(
        &self,
    ) -> Result<std::collections::BTreeMap<String, std::collections::BTreeMap<String, u64>>> {
        let read = self.read_transaction()?;
        let counts = read.open_table(CLASS_COUNTS)?;
        let mut result =
            std::collections::BTreeMap::<String, std::collections::BTreeMap<String, u64>>::new();
        for entry in counts.iter()? {
            let (key, count) = entry?;
            let (source, class) = key.value();
            result
                .entry(source.into())
                .or_default()
                .insert(class.into(), count.value());
        }
        Ok(result)
    }

    /// The first count at or after this source answers an importer's bootstrap
    /// check without collecting every source and class in the registry.
    pub(crate) fn source_is_empty(&self, source: &str) -> Result<bool> {
        let source = canonical_source(source)?;
        let read = self.read_transaction()?;
        let counts = read.open_table(CLASS_COUNTS)?;
        let first = counts.range((source.as_str(), "")..)?.next().transpose()?;
        Ok(first.is_none_or(|(key, _)| key.value().0 != source))
    }

    pub fn object_keys(
        &self,
        source: &str,
        class: &str,
        after: Option<&str>,
        limit: usize,
    ) -> Result<(Vec<String>, bool)> {
        ensure!(limit > 0 && limit <= 100, "object page limit must be 1–100");
        let visibility = self.visibility();
        if matches!(class, "route" | "route6") {
            visibility.require_snapshot()?;
        }
        let read = self.read_transaction()?;
        let records = self.objects_table(&read)?;
        let upper = format!("{class}\0");
        let lower = after.map_or(std::ops::Bound::Included((source, class, "")), |key| {
            std::ops::Bound::Excluded((source, class, key))
        });
        let mut keys = Vec::new();
        for entry in records.range((
            lower,
            std::ops::Bound::Excluded((source, upper.as_str(), "")),
        ))? {
            let (key, _) = entry?;
            let value = key.value().2;
            if visibility.object_at(source, class, value)? {
                keys.push(value.to_owned());
                if keys.len() > limit {
                    break;
                }
            }
        }
        let more = keys.len() > limit;
        keys.truncate(limit);
        Ok((keys, more))
    }

    pub fn object_count(&self) -> Result<u64> {
        let read = self.read_transaction()?;
        if self.leaf {
            let mut total = 0u64;
            for row in read.open_table(CLASS_COUNTS)?.iter()? {
                total = total
                    .checked_add(row?.1.value())
                    .context("object count overflow")?;
            }
            return Ok(total);
        }
        self.objects_table(&read)?.len()
    }

    fn mirror_policy(classes: &HashSet<String>) -> String {
        let mut policy = classes.iter().map(String::as_str).collect::<Vec<_>>();
        policy.sort_unstable();
        policy.join(",")
    }

    /// A quiet poll of an existing cursor never needs a writer. Check the
    /// serial and policy together in a fresh snapshot after the network wait.
    /// If a replacement cleared the serial, do not stamp the old cursor on it.
    pub(crate) fn check_idle_mirror(
        &self,
        source: &str,
        base: u64,
        classes: &HashSet<String>,
    ) -> Result<()> {
        let source = canonical_source(source)?;
        let source = source.as_str();
        let read = self.db.begin_read()?;
        ensure!(
            read.open_table(NRTM4_STATE)?.get(source)?.is_none(),
            "source has committed NRTMv4 state; explicit reset is required"
        );
        ensure!(
            read_serial(&read, AUTH_NRTM3_SERIALS, source)?.is_none()
                && read
                    .open_table(AUTH_AUDIT)?
                    .range((source, 0)..=(source, u64::MAX))?
                    .next()
                    .transpose()?
                    .is_none(),
            "source has authoritative history or local publication state"
        );
        let expected = (!classes.is_empty()).then(|| Self::mirror_policy(classes));
        let filters = read.open_table(MIRROR_FILTERS)?;
        ensure!(
            read_serial(&read, SERIALS, source)? == Some(base)
                && filters.get(source)?.as_ref().map(|v| v.value()) == expected.as_deref(),
            "mirror cursor or class filter changed; explicit snapshot reset required"
        );
        Ok(())
    }

    /// Persist a verified snapshot cursor after a complete no-new-updates reply.
    /// This also pins the class policy for quiet sources across restarts.
    pub fn confirm_mirror_base(
        &self,
        source: &str,
        base: u64,
        classes: &HashSet<String>,
    ) -> Result<()> {
        let _gate = self.query_gate.blocking_write();
        self.confirm_mirror_base_inner(source, base, classes)
    }

    pub(crate) fn confirm_mirror_base_with_guard(
        &self,
        source: &str,
        base: u64,
        classes: &HashSet<String>,
        guard: &OwnedRwLockWriteGuard<()>,
    ) -> Result<()> {
        self.require_write_guard(guard)?;
        self.confirm_mirror_base_inner(source, base, classes)
    }

    fn require_write_guard(&self, guard: &OwnedRwLockWriteGuard<()>) -> Result<()> {
        ensure!(
            Arc::ptr_eq(OwnedRwLockWriteGuard::rwlock(guard), &self.query_gate),
            "write guard belongs to a different registry"
        );
        Ok(())
    }

    fn confirm_mirror_base_inner(
        &self,
        source: &str,
        base: u64,
        classes: &HashSet<String>,
    ) -> Result<()> {
        let source = canonical_source(source)?;
        ensure!(
            !classes.is_empty()
                && classes
                    .iter()
                    .all(|class| crate::rpsl::supported_class(class)),
            "invalid mirror filter"
        );
        let policy = Self::mirror_policy(classes);
        let mut write = self.db.begin_write()?;
        write.set_durability(Durability::Immediate);
        {
            reject_nrtm4_source(&write, &source)?;
            reject_authoritative_source(&write, &source)?;
            let mut serials = write.open_table(SERIALS)?;
            let mut filters = write.open_table(MIRROR_FILTERS)?;
            if let Some(recorded) = serials.get(source.as_str())? {
                ensure!(
                    recorded.value() == base
                        && filters
                            .get(source.as_str())?
                            .is_some_and(|value| value.value() == policy),
                    "mirror cursor or class filter changed; explicit snapshot reset required"
                );
                return Ok(());
            }
            let records = WriteTable::open(&write, OBJECTS)?;
            let nonempty = check_source_classes(
                &records,
                &source,
                |class| classes.contains(class),
                "snapshot contains an excluded mirror class",
            )?;
            ensure!(nonempty, "mirror bootstrap requires a nonempty snapshot");
            serials.insert(source.as_str(), base)?;
            filters.insert(source.as_str(), policy.as_str())?;
        }
        self.commit_source_write(&source, write, Default::default())?;
        Ok(())
    }

    pub(crate) fn with_key_lifecycle(mut self, sources: HashSet<String>) -> Self {
        self.key_lifecycle_sources = sources;
        self
    }

    pub fn with_auth_policies(
        mut self,
        policies: HashMap<String, crate::maintainer_auth::AuthPolicy>,
    ) -> Self {
        self.auth_policies = policies;
        self
    }

    pub(crate) fn auth_policy(&self, source: &str) -> crate::maintainer_auth::AuthPolicy {
        self.auth_policies.get(source).copied().unwrap_or_default()
    }

    pub(crate) fn route_in_scope(&self, source: &str, prefix: &str, origin: u32) -> Result<bool> {
        self.route_policy.in_scope(source, prefix, origin)
    }

    pub fn with_route_policy(mut self, policy: RoutePolicy) -> Self {
        self.route_policy = policy;
        self
    }

    /// Compact an offline registry after validating its application indexes and metadata.
    pub fn compact(&mut self) -> Result<bool> {
        let before = self
            .verify()
            .context("verifying registry before compaction")?;
        let compacted = self.db.compact().context("compacting registry database")?;
        let after = self
            .verify()
            .context("verifying registry after compaction")?;
        ensure!(
            before == after,
            "compaction changed the registry object count"
        );
        Ok(compacted)
    }

    /// Publish a source's replacement snapshot and its index in one durable commit.
    /// Readers continue to see the previous committed state while records are processed.
    /// An empty iterator clears the named source.
    pub fn replace_source(
        &self,
        source: &str,
        objects: impl IntoIterator<Item = Result<Object>>,
    ) -> Result<u64> {
        self.replace_source_mode(source, objects, SourceReplacement::Mirror)
    }

    pub(crate) fn replace_prepared_source(
        &self,
        source: &str,
        objects: impl IntoIterator<Item = Result<SnapshotRecord>>,
    ) -> Result<u64> {
        self.replace_source_mode(source, objects, SourceReplacement::Stream)
    }

    /// Provision or rebase an authoritative publication, using an empty input
    /// to purge. A serial floor can recover from an older backup without
    /// reusing serials that clients may have seen.
    pub fn replace_authoritative_source(
        &self,
        source: &str,
        objects: impl IntoIterator<Item = Result<Object>>,
        serial_floor: Option<u64>,
    ) -> Result<u64> {
        self.replace_source_mode(
            source,
            objects,
            SourceReplacement::Authoritative { serial_floor },
        )
    }

    fn replace_source_mode<T: Into<SnapshotRecord>>(
        &self,
        source: &str,
        objects: impl IntoIterator<Item = Result<T>>,
        mode: SourceReplacement,
    ) -> Result<u64> {
        let source = canonical_source(source)?;
        let set_changes;
        let mut write = self.db.begin_write()?;
        write.set_durability(Durability::Immediate);
        let mut count = 0;
        let mut skipped_lookup_values = 0;
        {
            reject_nrtm4_source(&write, &source)?;
            match mode {
                SourceReplacement::Mirror | SourceReplacement::Stream => {
                    reject_authoritative_source(&write, &source)?;
                    write.open_table(SERIALS)?.remove(source.as_str())?;
                    write.open_table(MIRROR_FILTERS)?.remove(source.as_str())?;
                }
                SourceReplacement::Authoritative { serial_floor } => {
                    mail::rebase(&write, &source)?;
                    ensure!(
                        write.open_table(SERIALS)?.get(source.as_str())?.is_none(),
                        "cannot rebase an authoritative source with a committed mirror serial"
                    );
                    let mut serials = write.open_table(AUTH_NRTM3_SERIALS)?;
                    let previous = serials.get(source.as_str())?.map(|serial| serial.value());
                    let serial =
                        previous
                            .into_iter()
                            .chain(serial_floor)
                            .max()
                            .map_or(Ok(0), |last| {
                                last.checked_add(1)
                                    .context("authoritative serial exhausted")
                            })?;
                    serials.insert(source.as_str(), serial)?;
                }
            }
            let mut records = WriteTable::open(&write, OBJECTS)?;
            let mut indexes = WriteIndexes::open(&write)?;
            write.open_table(JOURNAL)?.retain_in(
                (source.as_str(), 0)..=(source.as_str(), u64::MAX),
                |_, _| false,
            )?;

            suspension::check_rebase(&write, &source)?;
            clear_source_objects(&mut records, &mut indexes, &source, || true)?;
            if self.leaf {
                set_changes = indexes.changes;
                let mut updated = indexes.updated;
                drop((
                    records,
                    indexes.exact,
                    indexes.origins,
                    indexes.prefixes,
                    indexes.inverse,
                    indexes.inetnum_cover,
                    indexes.as_block_cover,
                    indexes.class_counts,
                ));
                updated.begin_replacement(&source, true)?;
                (count, skipped_lookup_values) = leaf::builder::build(
                    &write,
                    &source,
                    objects.into_iter().map(|obj| {
                        let record: SnapshotRecord = obj?.into();
                        if matches!(mode, SourceReplacement::Authoritative { .. })
                            && record.object.class == "key-cert"
                        {
                            key_lifecycle::check_existing(&write, &record.object)?;
                        }
                        Ok(record)
                    }),
                )?;
                updated.finish_replacement(&source, count != 0)?;
            } else {
                indexes
                    .updated
                    .begin_replacement(&source, matches!(mode, SourceReplacement::Stream))?;
                // Only replacement has an insert-only phase. Flush counts before
                // publishing, in the same transaction as every object and index.
                let mut counts = HashMap::<String, u64>::new();
                for object in objects {
                    let SnapshotRecord { object, attributes } = object?.into();
                    if matches!(mode, SourceReplacement::Authoritative { .. })
                        && object.class == "key-cert"
                    {
                        key_lifecycle::check_existing(&write, &object)?;
                    }
                    insert_snapshot_record(&mut records, &source, &object)?;
                    skipped_lookup_values += indexes.insert_fields(&object, attributes)?;
                    let pending = counts.entry(object.class).or_default();
                    *pending = pending.checked_add(1).context("object count overflow")?;
                    if counts.len() >= 32 {
                        indexes.flush_counts(&source, &mut counts)?;
                    }
                    count += 1;
                }
                indexes.flush_counts(&source, &mut counts)?;
                indexes.updated.finish_replacement(&source, count != 0)?;
                set_changes = indexes.changes;
            }
        }
        self.commit_source_write(&source, write, set_changes)?;
        warn_skipped_lookup_values(&source, skipped_lookup_values);
        Ok(count)
    }

    /// Atomically apply one contiguous NRTMv3 response and its last serial.
    pub fn apply_nrtm3(
        &self,
        source: &str,
        declared: (u64, u64),
        initial_base: Option<u64>,
        operations: impl IntoIterator<Item = Result<Operation, String>>,
    ) -> Result<u64> {
        self.apply_nrtm3_if(source, declared, initial_base, operations, || true)
    }

    /// Check cancellation after waiting for active queries and before opening the transaction.
    pub(crate) fn apply_nrtm3_if(
        &self,
        source: &str,
        declared: (u64, u64),
        initial_base: Option<u64>,
        operations: impl IntoIterator<Item = Result<Operation, String>>,
        should_start: impl FnOnce() -> bool,
    ) -> Result<u64> {
        self.apply_nrtm3_filtered_if(
            source,
            declared,
            initial_base,
            operations,
            None,
            should_start,
        )
    }

    /// A filtered mirror consumes a complete stream but must not republish an incomplete journal.
    pub(crate) fn apply_nrtm3_filtered_if(
        &self,
        source: &str,
        declared: (u64, u64),
        initial_base: Option<u64>,
        operations: impl IntoIterator<Item = Result<Operation, String>>,
        classes: Option<&HashSet<String>>,
        should_start: impl FnOnce() -> bool,
    ) -> Result<u64> {
        let _gate = self.query_gate.blocking_write();
        self.apply_nrtm3_filtered_inner(
            source,
            declared,
            initial_base,
            operations,
            classes,
            should_start,
        )
    }

    pub(crate) fn apply_nrtm3_filtered_with_guard(
        &self,
        source: &str,
        declared: (u64, u64),
        initial_base: Option<u64>,
        operations: impl IntoIterator<Item = Result<Operation, String>>,
        classes: Option<&HashSet<String>>,
        guard: &OwnedRwLockWriteGuard<()>,
    ) -> Result<u64> {
        self.require_write_guard(guard)?;
        self.apply_nrtm3_filtered_inner(source, declared, initial_base, operations, classes, || {
            true
        })
    }

    fn apply_nrtm3_filtered_inner(
        &self,
        source: &str,
        declared: (u64, u64),
        initial_base: Option<u64>,
        operations: impl IntoIterator<Item = Result<Operation, String>>,
        classes: Option<&HashSet<String>>,
        should_start: impl FnOnce() -> bool,
    ) -> Result<u64> {
        let source = canonical_source(source)?;
        let (start, end) = declared;
        ensure!(start > 0 && end >= start, "invalid NRTMv3 serial range");
        ensure!(should_start(), "NRTMv3 apply cancelled before write");
        let set_changes;
        let mut write = self.db.begin_write()?;
        write.set_durability(Durability::Immediate);
        let expire_through = end.saturating_sub(NRTM3_RETAINED_OPERATIONS);
        let mut skipped_lookup_values = 0;
        {
            reject_nrtm4_source(&write, &source)?;
            reject_authoritative_source(&write, &source)?;
            let mut serials = write.open_table(SERIALS)?;
            let mut journal = write.open_table(JOURNAL)?;
            let mut records = WriteTable::open(&write, OBJECTS)?;
            let mut indexes = WriteIndexes::open(&write)?;
            let recorded = serials.get(source.as_str())?.map(|serial| serial.value());
            let mut filters = write.open_table(MIRROR_FILTERS)?;
            let policy = classes.map(Self::mirror_policy);
            if recorded.is_some() {
                ensure!(
                    filters.get(source.as_str())?.as_ref().map(|v| v.value()) == policy.as_deref(),
                    "NRTMv3 class filter changed; explicit snapshot reset required"
                );
            } else if let Some(policy) = &policy {
                ensure!(!policy.is_empty(), "empty NRTMv3 class filter");
                // Refuse a bootstrap that already contains excluded classes.
                check_source_classes(
                    &records,
                    &source,
                    |class| classes.is_some_and(|classes| classes.contains(class)),
                    "snapshot contains objects outside the mirror class filter",
                )?;
                filters.insert(source.as_str(), policy.as_str())?;
            }
            let mut last = if let Some(recorded) = recorded {
                ensure!(
                    initial_base.is_none(),
                    "a base serial is already recorded for {source}"
                );
                recorded
            } else {
                let base = initial_base
                    .context("initial NRTMv3 apply requires the imported snapshot serial")?;
                let next_source = format!("{source}\0");
                ensure!(
                    records
                        .range((source.as_str(), "", "")..(next_source.as_str(), "", ""))?
                        .next()
                        .transpose()?
                        .is_some(),
                    "initial NRTMv3 apply requires an imported snapshot for {source}"
                );
                base
            };
            ensure!(
                last.checked_add(1) == Some(start),
                "NRTMv3 range starts at {start} after serial {last}"
            );

            // The iterator reports terminal framing errors after yielding its last operation.
            for operation in operations {
                let Operation {
                    kind,
                    serial,
                    object,
                } = operation.map_err(anyhow::Error::msg)?;
                ensure!(
                    last.checked_add(1)
                        .is_some_and(|next| if classes.is_some() {
                            serial >= next
                        } else {
                            serial == next
                        })
                        && serial <= end,
                    "non-contiguous NRTMv3 serial {serial} after {last}"
                );
                let identity = validate_identity(&source, &object)?;
                let retained = classes.is_none_or(|classes| classes.contains(&object.class));
                match (kind, retained) {
                    (Kind::Add, true) => {
                        let (_, skipped) =
                            upsert_object(&mut records, &mut indexes, identity, &object)?;
                        skipped_lookup_values += skipped;
                    }
                    (Kind::Delete, true) => {
                        delete_object(&mut records, &mut indexes, identity)?;
                    }
                    (_, false) => {}
                }
                if classes.is_none() && serial > expire_through {
                    let (_, class, key) = identity;
                    ensure!(
                        journal
                            .insert(
                                (source.as_str(), serial),
                                (kind == Kind::Add, class, key, object.text.as_str()),
                            )?
                            .is_none(),
                        "duplicate retained NRTMv3 serial {serial}"
                    );
                }
                last = serial;
            }
            ensure!(
                (classes.is_some() && last <= end) || last == end,
                "NRTMv3 stream ended at serial {last}, expected {end}"
            );
            journal.retain_in(
                (source.as_str(), 0)
                    ..=(
                        source.as_str(),
                        if classes.is_some() {
                            u64::MAX
                        } else {
                            expire_through
                        },
                    ),
                |_, _| false,
            )?;
            serials.insert(source.as_str(), end)?;
            set_changes = indexes.changes;
        }
        self.commit_source_write(&source, write, set_changes)?;
        warn_skipped_lookup_values(&source, skipped_lookup_values);
        Ok(end)
    }

    pub fn source_serial(&self, source: &str) -> Result<Option<u64>> {
        let source = canonical_source(source)?;
        let read = self.read_transaction()?;
        self.objects_table(&read)
            .context("missing or invalid registry objects table")?;
        read_serial(&read, SERIALS, &source)
    }

    /// Return the authoritative publication serial, separately from the
    /// upstream serial used to resume mirrored sources.
    pub fn source_local_serial(&self, source: &str) -> Result<Option<u64>> {
        let source = canonical_source(source)?;
        let read = self.read_transaction()?;
        self.objects_table(&read)
            .context("missing or invalid registry objects table")?;
        read_serial(&read, AUTH_NRTM3_SERIALS, &source)
    }

    /// The sorted class filter a mirror committed together with its cursor.
    /// A gap-tolerant mirror without a filter of its own commits every
    /// supported class; that removes nothing and is not reported as a filter.
    pub(crate) fn mirror_class_filter(&self, source: &str) -> Result<Option<Vec<String>>> {
        let source = canonical_source(source)?;
        let read = self.read_transaction()?;
        let filters = match read.open_table(MIRROR_FILTERS) {
            Ok(table) => table,
            Err(redb::TableError::TableDoesNotExist(_)) => return Ok(None),
            Err(error) => return Err(error.into()),
        };
        Ok(filters
            .get(source.as_str())?
            .map(|policy| policy.value().split(',').map(str::to_owned).collect())
            .filter(|classes: &Vec<String>| classes.len() < crate::rpsl::SUPPORTED_CLASSES.len()))
    }

    /// Read the committed NRTMv4 trust and session state for a source.
    pub fn nrtm4_state(&self, source: &str) -> Result<Option<CommittedState>> {
        let source = canonical_source(source)?;
        let read = self.read_transaction()?;
        self.objects_table(&read)
            .context("missing or invalid registry objects table")?;
        let state = match read.open_table(NRTM4_STATE) {
            Ok(table) => table,
            Err(redb::TableError::TableDoesNotExist(_)) => return Ok(None),
            Err(error) => return Err(error.into()),
        };
        state
            .get(source.as_str())?
            .map(|value| decode_nrtm4_state(&source, value.value()))
            .transpose()
    }

    /// Apply a verified snapshot and/or ordered deltas with the associated trust transition.
    /// The caller verifies every selected file, and the iterator must report any trailing error.
    pub fn apply_nrtm4(
        &self,
        source: &str,
        expected: Option<&CommittedState>,
        next: &CommittedState,
        replace: bool,
        records: impl IntoIterator<Item = Result<Nrtm4Record>>,
    ) -> Result<u64> {
        let source = canonical_source(source)?;
        ensure!(next.source == source, "NRTMv4 next state source mismatch");
        let _guard = self.query_gate.blocking_write();
        self.apply_nrtm4_inner(expected, next, replace, records, || true)
    }

    /// Publish all records and trust metadata together. Scheduled updates
    /// acquire the registry gate after verification and can roll back until
    /// commit starts. Once started, a durable commit must finish.
    pub(crate) fn apply_nrtm4_with_guard(
        &self,
        expected: Option<&CommittedState>,
        next: &CommittedState,
        replace: bool,
        records: impl IntoIterator<Item = Result<Nrtm4Record>>,
        guard: &OwnedRwLockWriteGuard<()>,
        active: impl Fn() -> bool,
    ) -> Result<u64> {
        self.require_write_guard(guard)?;
        self.apply_nrtm4_inner(expected, next, replace, records, active)
    }

    fn apply_nrtm4_inner(
        &self,
        expected: Option<&CommittedState>,
        next: &CommittedState,
        replace: bool,
        records: impl IntoIterator<Item = Result<Nrtm4Record>>,
        active: impl Fn() -> bool,
    ) -> Result<u64> {
        let source = canonical_source(&next.source)?;
        ensure!(next.source == source, "NRTMv4 next state source mismatch");
        next.validate().context("validating NRTMv4 next state")?;
        let encoded = serde_json::to_string(next).context("encoding NRTMv4 next state")?;
        ensure!(
            encoded.len() <= MAX_NRTM4_STATE_BYTES,
            "NRTMv4 state exceeds byte limit"
        );

        ensure!(active(), "NRTMv4 apply cancelled before write");
        let set_changes;
        let mut write = self.db.begin_write()?;
        write.set_durability(Durability::Immediate);
        let mut count = 0;
        let mut skipped_lookup_values = 0;
        {
            let mut state = write.open_table(NRTM4_STATE)?;
            let current = state
                .get(source.as_str())?
                .map(|value| decode_nrtm4_state(&source, value.value()))
                .transpose()?;
            ensure!(
                current.as_ref() == expected,
                "NRTMv4 state changed after planning"
            );
            let serials = write.open_table(SERIALS)?;
            ensure!(
                serials.get(source.as_str())?.is_none(),
                "cannot apply NRTMv4 to a source with a committed NRTM serial"
            );
            reject_authoritative_source(&write, &source)?;

            let mut metadata_only = false;
            if let Some(current) = current {
                if current.session_id == next.session_id {
                    ensure!(next.version >= current.version, "NRTMv4 version regression");
                    metadata_only = next.version == current.version;
                    ensure!(
                        !metadata_only || !replace,
                        "cannot replace an unchanged NRTMv4 version"
                    );
                } else {
                    ensure!(replace, "new NRTMv4 session requires a snapshot");
                }
            } else {
                ensure!(replace, "initial NRTMv4 apply requires a snapshot");
            }

            let mut objects = WriteTable::open(&write, OBJECTS)?;
            let mut indexes = WriteIndexes::open(&write)?;
            if replace {
                clear_source_objects(&mut objects, &mut indexes, &source, &active)?;
            }
            let mut records = records.into_iter().peekable();
            let bulk = replace && self.leaf;
            if bulk {
                // Bulk-load just the snapshot prefix. Subsequent deltas in the
                // same notification must see it before the trust state advances.
                drop((objects, indexes));
                let mut updated = object_times::Writer::new(&write);
                updated.begin_replacement(&source, true)?;
                let mut excluded = 0u64;
                let snapshot = std::iter::from_fn(|| {
                    loop {
                        if !active() {
                            return Some(Err(anyhow::anyhow!("NRTMv4 apply cancelled")));
                        }
                        match records.peek()? {
                            Ok(Nrtm4Record::Snapshot(_)) => {
                                let Some(Ok(Nrtm4Record::Snapshot(obj))) = records.next() else {
                                    unreachable!()
                                };
                                return Some(Ok(SnapshotRecord::from(obj)));
                            }
                            Ok(Nrtm4Record::ExcludedRipeExtension(
                                crate::nrtm4_records::FileKind::Snapshot,
                            )) if source == "RIPE" => {
                                excluded += 1;
                                records.next();
                            }
                            _ => return None,
                        }
                    }
                });
                let (n, skipped) = leaf::builder::build(&write, &source, snapshot)?;
                updated.finish_replacement(&source, n != 0)?;
                count = n + excluded;
                skipped_lookup_values = skipped;
                objects = WriteTable::open(&write, OBJECTS)?;
                indexes = WriteIndexes::open(&write)?;
                indexes.changes.touch("as-set");
                indexes.changes.touch("route");
            }
            let mut snapshot_phase = replace && !bulk;
            for record in records {
                ensure!(active(), "NRTMv4 apply cancelled");
                let record = record?;
                ensure!(
                    !metadata_only,
                    "unchanged NRTMv4 version cannot apply records"
                );
                match record {
                    Nrtm4Record::ExcludedRipeExtension(kind) => {
                        ensure!(source == "RIPE", "invalid source for RIPE extension");
                        if kind == crate::nrtm4_records::FileKind::Snapshot {
                            ensure!(snapshot_phase, "NRTMv4 snapshot extension follows a delta");
                        } else {
                            snapshot_phase = false;
                        }
                    }
                    Nrtm4Record::Snapshot(object) => {
                        ensure!(
                            snapshot_phase,
                            "NRTMv4 snapshot record follows a delta or appears in a delta apply"
                        );
                        skipped_lookup_values +=
                            insert_snapshot_object(&mut objects, &mut indexes, &source, &object)?;
                    }
                    Nrtm4Record::AddModify(object) => {
                        snapshot_phase = false;
                        let identity = validate_identity(&source, &object)?;
                        let (_, skipped) =
                            upsert_object(&mut objects, &mut indexes, identity, &object)?;
                        skipped_lookup_values += skipped;
                    }
                    Nrtm4Record::Delete { class, key } => {
                        snapshot_phase = false;
                        ensure!(
                            !class.is_empty() && !key.is_empty(),
                            "empty NRTMv4 delete identity"
                        );
                        delete_object(&mut objects, &mut indexes, (&source, &class, &key))?;
                    }
                }
                count += 1;
            }
            ensure!(
                replace || metadata_only || count > 0,
                "NRTMv4 version advance has no delta records"
            );
            state.insert(source.as_str(), encoded.as_str())?;
            set_changes = indexes.changes;
        }
        ensure!(active(), "NRTMv4 apply cancelled before commit");
        self.commit_source_write(&source, write, set_changes)?;
        warn_skipped_lookup_values(&source, skipped_lookup_values);
        Ok(count)
    }

    /// Authorize and commit a submission against the same registry write transaction.
    pub fn apply_authoritative(
        &self,
        source: &str,
        changes: Vec<Change>,
        passwords: &[String],
    ) -> Result<u64> {
        Ok(self
            .apply_authoritative_report(source, changes, passwords)?
            .len() as u64)
    }

    /// Commit a submission and return API action names in input order.
    /// Call from synchronous code or a blocking worker.
    pub fn apply_authoritative_report(
        &self,
        source: &str,
        changes: Vec<Change>,
        passwords: &[String],
    ) -> Result<Vec<&'static str>> {
        let _gate = self.query_gate.blocking_write();
        self.apply_authoritative_report_inner(source, Submission::Passwords { changes, passwords })
    }

    pub(crate) fn apply_authoritative_report_with_guard(
        &self,
        source: &str,
        changes: Vec<Change>,
        passwords: &[String],
        guard: &OwnedRwLockWriteGuard<()>,
    ) -> Result<Vec<&'static str>> {
        self.require_write_guard(guard)?;
        self.apply_http_submission(
            source,
            Submission::Passwords { changes, passwords },
            &mut Attempt::default(),
        )
    }

    /// As IRRd does, leave out the objects which are refused and commit the
    /// others together. An object whose maintainer or contact is refused is
    /// refused as well, so each try leaves out the first refused one.
    /// The outcomes are actions or reasons, in input order.
    pub(crate) fn apply_partial_with_guard(
        &self,
        source: &str,
        changes: Vec<Change>,
        proof: Proof<'_>,
        guard: &OwnedRwLockWriteGuard<()>,
    ) -> Result<Vec<Result<&'static str, Option<&'static str>>>> {
        // Held to the end: no other write can come between two tries.
        self.require_write_guard(guard)?;
        let access = match &proof {
            // Also a busy account file refuses the token, and is no failure of
            // the registry.
            Proof::Token(token) => Some(
                self.token_access(token)
                    .map_err(|error| anyhow::anyhow!("account token refused: {error:#}"))?,
            ),
            _ => None,
        };
        let mut attempt = Attempt::default();
        let mut outcomes = vec![Err(None); changes.len()];
        let mut left: Vec<_> = changes.into_iter().enumerate().collect();
        while !left.is_empty() {
            let changes = left.iter().map(|(_, change)| change.clone()).collect();
            attempt.at = None;
            let result = match (&proof, &access) {
                (Proof::Operator(approval), _) => self.apply_authoritative_bundle(
                    source,
                    Submission::Operator { changes, approval },
                    None,
                    &mut attempt,
                ),
                (Proof::Passwords(passwords), _) => self.apply_http_submission(
                    source,
                    Submission::Passwords { changes, passwords },
                    &mut attempt,
                ),
                (Proof::Token(_), Some(access)) => self.apply_http_submission(
                    source,
                    Submission::Token { changes, access },
                    &mut attempt,
                ),
                (Proof::Token(_), None) => anyhow::bail!("account tokens disabled"),
            };
            match (result, attempt.at) {
                (Ok(actions), _) => {
                    for ((index, _), action) in left.drain(..).zip(actions) {
                        outcomes[index] = Ok(action);
                    }
                }
                (Err(error), Some(at)) if at < left.len() && !storage_failure(&error) => {
                    let (index, _) = left.remove(at);
                    outcomes[index] = Err(crate::authoritative::reason(&error));
                }
                // Not about one object, so it would refuse the others too.
                (Err(error), _) => {
                    if storage_failure(&error) {
                        return Err(error);
                    }
                    break;
                }
            }
        }
        Ok(outcomes)
    }

    pub(crate) fn with_authoritative_override(
        mut self,
        operator: Option<crate::submission_http::Operator>,
    ) -> Self {
        self.operator = operator.map(Arc::new);
        self
    }

    pub(crate) fn operator(&self) -> Option<&Arc<crate::submission_http::Operator>> {
        self.operator.as_ref()
    }

    pub(crate) fn apply_operator_with_guard(
        &self,
        source: &str,
        changes: Vec<Change>,
        approval: crate::submission_http::Approval,
        guard: &OwnedRwLockWriteGuard<()>,
    ) -> Result<Vec<&'static str>> {
        self.require_write_guard(guard)?;
        self.apply_authoritative_report_inner(
            source,
            Submission::Operator {
                changes,
                approval: &approval,
            },
        )
    }

    pub(crate) fn apply_signed_update(
        &self,
        request: crate::signed_update::Request<'_>,
    ) -> Result<()> {
        let _gate = self.query_gate.blocking_write();
        let source = request.grant().source.clone();
        self.apply_authoritative_report_inner(&source, Submission::Signed(Box::new(request)))?;
        Ok(())
    }

    fn apply_authoritative_report_inner(
        &self,
        source: &str,
        submission: Submission<'_>,
    ) -> Result<Vec<&'static str>> {
        self.apply_authoritative_bundle(source, submission, None, &mut Attempt::default())
    }

    // Both ordinary upserts and restoration from the suspension archive
    // must satisfy the policy in force at the time of the new publication.
    fn admit_route(
        &self,
        source: &str,
        object: &Object,
        admission: &mut Option<Admission>,
    ) -> Result<()> {
        if let Some((prefix, origin)) = route_index_parts(&object.class, &object.key)? {
            let origin = origin
                .strip_prefix("AS")
                .context("invalid route origin")?
                .parse()?;
            if admission.is_none() && self.route_policy.requires_rpki(source) {
                *admission = self.current_rpki().map(|view| Admission {
                    view,
                    routes: Vec::new(),
                });
            }
            let view = admission.as_ref().map(|a| a.view.as_ref());
            self.route_policy.validate(source, prefix, origin, view)?;
            if self.route_policy.requires_rpki(source)
                && let Some(admission) = admission
            {
                let route = (source.to_owned(), prefix.to_owned(), origin);
                admission.routes.push(route);
            }
        }
        Ok(())
    }

    fn check_admission(&self, admission: Option<Admission>) -> Result<()> {
        // A reload or expiry during hashing or staging may change the verdict
        // for these routes. Do not block publication on a filesystem sync.
        if let Some(Admission { view, routes }) = admission {
            let current = self.current_rpki();
            if current.as_ref().is_some_and(|v| Arc::ptr_eq(v, &view)) {
                return Ok(());
            }
            for (source, prefix, origin) in routes {
                self.route_policy
                    .validate(&source, &prefix, origin, current.as_deref())
                    .context("authoritative RPKI publication changed during update")?;
            }
        }
        Ok(())
    }

    fn apply_authoritative_bundle(
        &self,
        source: &str,
        submission: Submission<'_>,
        intake: Option<&crate::mail_intake::Envelope>,
        attempt: &mut Attempt,
    ) -> Result<Vec<&'static str>> {
        let source = canonical_source(source)?;
        let set_changes;
        let verified;
        let mut write = self.db.begin_write()?;
        write.set_durability(Durability::Immediate);
        let mut actions = Vec::new();
        let mut admission = None;
        let mut token_access = None;
        let mut notice = None;
        let mut staged = None;
        {
            reject_nrtm4_source(&write, &source)?;
            let serials = write.open_table(SERIALS)?;
            ensure!(
                serials.get(source.as_str())?.is_none(),
                "cannot write to a source with a committed NRTM serial"
            );
            let mut records = WriteTable::open(&write, OBJECTS)?;
            let mut indexes = WriteIndexes::open(&write)?;
            if let Some(envelope) = intake {
                mail::reserve(&write, &source, envelope)?;
            }
            let revocation = match &submission {
                Submission::Revocation { signature, .. } => Some(*signature),
                _ => None,
            };
            let (mut changes, credentials) = match submission {
                Submission::Operator { changes, approval } => {
                    approval.require_grant(self, &source)?;
                    (changes, Credentials::Operator(approval))
                }
                Submission::Token { changes, access } => {
                    account_access::verify(&write, &records, &source, &changes, access, attempt)?;
                    token_access = Some(access);
                    (changes, Credentials::Token(access))
                }
                Submission::Passwords { changes, passwords }
                | Submission::Revocation {
                    changes, passwords, ..
                } => (changes, Credentials::Passwords(passwords)),
                Submission::Signed(request) => {
                    let (change, proof, plan) = signed_update::verify(&write, &records, *request)?;
                    notice = plan;
                    verified = proof;
                    (vec![change], Credentials::Signature(&verified))
                }
            };
            // Signatures were verified over the submitted bytes above. Deletes
            // are stripped too: an operator delete is schema-validated.
            for change in &mut changes {
                let (Change::Upsert(object) | Change::Delete(object)) = change;
                crate::authoritative_validation::strip_generated(object);
            }
            let deleted_identities: HashSet<_> = changes
                .iter()
                .filter_map(|change| match change {
                    Change::Delete(object) => Some((object.class.as_str(), object.key.as_str())),
                    Change::Upsert(_) => None,
                })
                .collect();
            let admission_result = authorize(
                &source,
                &changes,
                credentials,
                self.auth_policy(&source),
                |class, key| read_object(&records, &source, class, key),
                |class, key| {
                    indexes.has_strong_reference_excluding(&source, class, key, &deleted_identities)
                },
                |object| indexes.allocation_parent(&records, object),
                attempt,
            )
            .and_then(|authenticated| {
                for (index, change) in changes.iter().enumerate() {
                    attempt.at = Some(index);
                    if let Change::Upsert(object) = change {
                        self.admit_route(&source, object, &mut admission)?;
                    }
                }
                attempt.at = None;
                Ok(authenticated)
            });
            if let Some(notice) = notice {
                // A plan exists only after cryptographic verification. Resolve
                // recipients against the pre-change snapshot in this transaction.
                let batch = notice.stage(
                    &changes[0],
                    admission_result.as_ref().err(),
                    |class, key| read_object(&records, &source, class, key),
                )?;
                if admission_result.is_err() {
                    batch.publish()?;
                } else {
                    staged = Some(batch);
                }
            }
            if intake.is_some()
                && let Err(error) = &admission_result
                && let Some(settings) = self.mail.get()
                && mail::failed(settings, &records, error).is_err()
            {
                tracing::warn!("Could not stage an authorization failure notice");
            }
            let authenticated = admission_result?;
            let recipients = intake
                .map(|envelope| {
                    let settings = self.mail.get().context("missing mail settings")?;
                    mail::recipients(settings, &records, envelope, &authenticated, &changes)
                })
                .transpose()?;
            crate::authoritative_validation::key_cert::prepare(&mut changes, |key| {
                read_object(&records, &source, "key-cert", key)
            })?;

            // Names are checked before the key lifecycle and password hashing, so
            // that a refused one costs neither.
            let pending_deletions: HashSet<_> = changes
                .iter()
                .filter_map(|change| match change {
                    Change::Delete(object) => {
                        protected_name((&object.source, &object.class, &object.key))
                    }
                    Change::Upsert(_) => None,
                })
                .collect();
            {
                let protected = write.open_table(PROTECTED_NAMES)?;
                for (index, change) in changes.iter().enumerate() {
                    attempt.at = Some(index);
                    let Change::Upsert(object) = change else {
                        continue;
                    };
                    let identity = validate_identity(&source, object)?;
                    suspension::check_name(&write, identity)?;
                    if let Some(name) = protected_name(identity)
                        && (pending_deletions.contains(&name) || protected.get(name)?.is_some())
                    {
                        ensure!(
                            records.get(identity)?.is_some(),
                            "authoritative object name is protected after deletion"
                        );
                    }
                }
                attempt.at = None;
            }

            key_lifecycle::apply(
                &write,
                &records,
                &changes,
                self.key_lifecycle_sources.contains(&source),
                revocation,
            )?;

            // Authentication and all admission checks precede expensive replacement
            // hashing. No placeholder credential can enter storage or a journal.
            for change in &mut changes {
                if let Change::Upsert(object) = change
                    && crate::maintainer_auth::dummy_update(object)?
                {
                    let password = credentials
                        .passwords()?
                        .first()
                        .context("missing replacement password")?;
                    *object = crate::maintainer_auth::materialize_dummy_update(object, password)?;
                }
            }

            let mut audit = write.open_table(AUTH_AUDIT)?;
            let mut journal = write.open_table(JOURNAL)?;
            let mut local_serials = write.open_table(AUTH_NRTM3_SERIALS)?;
            let mut local_serial = local_serials
                .get(source.as_str())?
                .map_or(0, |serial| serial.value());
            let mut protected = write.open_table(PROTECTED_NAMES)?;
            let mut sequence = audit
                .range((source.as_str(), 0)..=(source.as_str(), u64::MAX))?
                .next_back()
                .transpose()?
                .map_or(0, |(key, _)| key.value().1);
            let timestamp = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .context("system time before Unix epoch")?
                .as_secs();
            for change in &changes {
                local_serial = local_serial
                    .checked_add(1)
                    .context("authoritative serial exhausted")?;
                let (identity, audit_action, report_action, journal_text) = match change {
                    Change::Upsert(object) => {
                        let identity = validate_identity(&source, object)?;
                        let (updated, skipped) =
                            upsert_object(&mut records, &mut indexes, identity, object)?;
                        ensure!(
                            skipped == 0,
                            "invalid lookup attributes in authoritative object"
                        );
                        let (audit_action, report_action) = if updated {
                            ("update", "modify")
                        } else {
                            ("create", "create")
                        };
                        (identity, audit_action, report_action, object.public_text())
                    }
                    Change::Delete(object) => {
                        let identity = validate_identity(&source, object)?;
                        let previous = read_object(&records, identity.0, identity.1, identity.2)?
                            .context("object to delete does not exist")?;
                        let journal_text = Cow::Owned(previous.public_text().into_owned());
                        ensure!(
                            delete_object(&mut records, &mut indexes, identity)?,
                            "object to delete does not exist"
                        );
                        if let Some(name) = protected_name(identity) {
                            protected.insert(name, ())?;
                        }
                        (identity, "delete", "delete", journal_text)
                    }
                };
                let (source, class, key) = identity;
                sequence = sequence
                    .checked_add(1)
                    .context("authoritative audit sequence exhausted")?;
                // The journal still describes the actual ADD/DEL. Keep the
                // privileged provenance private to the authoritative audit.
                let audit_label = match (credentials, audit_action) {
                    (Credentials::Operator(_), "create") => "override-create",
                    (Credentials::Operator(_), "update") => "override-update",
                    (Credentials::Operator(_), "delete") => "override-delete",
                    _ => audit_action,
                };
                audit.insert((source, sequence), (timestamp, class, key, audit_label))?;
                ensure!(
                    journal
                        .insert(
                            (source, local_serial),
                            (audit_action != "delete", class, key, journal_text.as_ref()),
                        )?
                        .is_none(),
                    "duplicate authoritative NRTMv3 serial {local_serial}"
                );
                actions.push(report_action);
            }
            journal.retain_in(
                (source.as_str(), 0)
                    ..=(
                        source.as_str(),
                        local_serial.saturating_sub(NRTM3_RETAINED_OPERATIONS),
                    ),
                |_, _| false,
            )?;
            if let Some(envelope) = intake {
                mail::record(
                    &write,
                    &source,
                    envelope,
                    recipients.context("missing notification batch")?,
                    &actions,
                    local_serial,
                )?;
            }
            local_serials.insert(source.as_str(), local_serial)?;
            set_changes = indexes.changes;
        }
        self.check_admission(admission)?;
        if let Some(access) = token_access {
            access.require_current()?;
        }
        if let Some(batch) = &mut staged {
            batch.preserve_for_commit();
        }
        self.commit_source_write(&source, write, set_changes)?;
        if intake.is_some()
            && let Some(settings) = self.mail.get()
        {
            settings.dirty.store(true, AtomicOrdering::Release);
        }
        if let Some(batch) = staged {
            batch.publish().context(
                "registry write committed but spool publication failed; check pending batch",
            )?;
        }
        Ok(actions)
    }

    /// Read recent successful authoritative operations, most recent first.
    pub fn source_history(&self, source: &str, limit: usize) -> Result<Vec<AuditEntry>> {
        ensure!(limit <= 1000, "authoritative history limit exceeds 1000");
        let source = canonical_source(source)?;
        let read = self.read_transaction()?;
        self.objects_table(&read)
            .context("missing or invalid registry objects table")?;
        let audit = match read.open_table(AUTH_AUDIT) {
            Ok(table) => table,
            Err(redb::TableError::TableDoesNotExist(_)) => return Ok(Vec::new()),
            Err(error) => return Err(error.into()),
        };
        let mut entries = Vec::new();
        for entry in audit
            .range((source.as_str(), 0)..=(source.as_str(), u64::MAX))?
            .rev()
            .take(limit)
        {
            let (audit_key, metadata) = entry?;
            let (source, sequence) = audit_key.value();
            let (timestamp_unix_seconds, class, key, action) = metadata.value();
            entries.push(AuditEntry {
                sequence,
                timestamp_unix_seconds,
                source: source.to_owned(),
                class: class.to_owned(),
                key: key.to_owned(),
                action: action.to_owned(),
            });
        }
        Ok(entries)
    }

    /// Return the oldest and newest retained NRTMv3 operations for one source.
    pub fn nrtm3_journal_bounds(&self, source: &str) -> Result<Option<(u64, u64)>> {
        let source = canonical_source(source)?;
        let read = self.read_transaction()?;
        let journal = match read.open_table(JOURNAL) {
            Ok(table) => table,
            Err(redb::TableError::TableDoesNotExist(_)) => return Ok(None),
            Err(error) => return Err(error.into()),
        };
        let mut range = journal.range((source.as_str(), 0)..=(source.as_str(), u64::MAX))?;
        let Some((first, _)) = range.next().transpose()? else {
            return Ok(None);
        };
        let first = first.value().1;
        let last = range
            .next_back()
            .transpose()?
            .map_or(first, |(key, _)| key.value().1);
        ensure!(
            publication_serial(&read, &source)? == Some(last),
            "NRTMv3 journal does not end at the publication serial"
        );
        Ok(Some((first, last)))
    }

    /// Read one retained contiguous interval and its ending serial from a single snapshot.
    /// An open-ended request (`end` of `None`) is clamped to the caps and reports
    /// the last serial actually read, so a mirror far behind resumes in batches.
    /// An explicit range over a cap is an error.
    /// Returned operation text is raw and can contain sensitive attributes.
    pub fn nrtm3_journal(
        &self,
        source: &str,
        start: u64,
        end: Option<u64>,
        max_entries: usize,
        max_bytes: usize,
    ) -> Result<Option<(u64, Vec<Operation>)>> {
        let source = canonical_source(source)?;
        ensure!(start > 0, "invalid NRTMv3 journal range");
        let read = self.read_transaction()?;
        let committed =
            publication_serial(&read, &source)?.context("NRTMv3 journal unavailable for source")?;
        if end.is_none() && committed.checked_add(1) == Some(start) {
            return Ok(None);
        }
        let open_ended = end.is_none();
        let mut end = end.unwrap_or(committed);
        let last = if open_ended { start } else { end };
        ensure!(
            last <= committed,
            SerialsUnavailable {
                from: committed,
                to: last
            }
        );
        ensure!(start <= end, "NRTMv3 journal range is reversed");
        let journal = read
            .open_table(JOURNAL)
            .context("NRTMv3 journal unavailable")?;
        let first = journal
            .range((source.as_str(), 0)..=(source.as_str(), u64::MAX))?
            .next()
            .transpose()?
            .map_or(committed.saturating_add(1), |(key, _)| key.value().1)
            .max(committed.saturating_sub(NRTM3_RETAINED_OPERATIONS) + 1);
        ensure!(
            start >= first,
            SerialsUnavailable {
                from: start,
                to: first
            }
        );
        if open_ended {
            // Always serve at least one operation so the requester advances.
            end = end.min(start.saturating_add(max_entries.max(1) as u64 - 1));
        }
        ensure!(
            end - start < max_entries.max(1) as u64 && (open_ended || max_entries > 0),
            "NRTMv3 journal entry limit exceeded"
        );
        let mut operations = Vec::new();
        let mut remaining_bytes = max_bytes;
        for entry in journal.range((source.as_str(), start)..=(source.as_str(), end))? {
            let (key, value) = entry?;
            let (_, serial) = key.value();
            ensure!(
                serial == start + operations.len() as u64,
                "NRTMv3 journal range unavailable"
            );
            let (is_add, class, key, text) = value.value();
            remaining_bytes = match remaining_bytes.checked_sub(text.len()) {
                Some(remaining) => remaining,
                None if open_ended && !operations.is_empty() => {
                    end = serial - 1;
                    break;
                }
                None if open_ended => 0,
                None => anyhow::bail!("NRTMv3 journal byte limit exceeded"),
            };
            operations.push(Operation {
                kind: if is_add { Kind::Add } else { Kind::Delete },
                serial,
                object: Object {
                    source: source.clone(),
                    class: class.to_owned(),
                    key: key.to_owned(),
                    text: text.to_owned(),
                },
            });
        }
        ensure!(
            operations.len() as u64 == end - start + 1,
            "NRTMv3 journal range unavailable"
        );
        Ok(Some((end, operations)))
    }

    /// Find up to `limit` objects by their key in the given source priority order.
    #[cfg(test)]
    pub fn exact(&self, key: &str, sources: &[String], limit: usize) -> Result<Vec<Object>> {
        self.exact_keys(
            std::iter::once(key.to_uppercase()),
            sources,
            &[],
            limit,
            ExactFields::Complete,
        )
    }

    /// Find objects for all keys in one read snapshot, optionally restricted by class.
    pub fn exact_objects(
        &self,
        keys: &[String],
        sources: &[String],
        classes: &[String],
        limit: usize,
    ) -> Result<Vec<Object>> {
        self.exact_object_fields(keys, sources, classes, limit, ExactFields::Complete)
    }

    pub(crate) fn exact_object_fields(
        &self,
        keys: &[String],
        sources: &[String],
        classes: &[String],
        limit: usize,
        fields: ExactFields,
    ) -> Result<Vec<Object>> {
        if let [key] = keys {
            return self.exact_keys(
                std::iter::once(key.to_uppercase()),
                sources,
                classes,
                limit,
                fields,
            );
        }
        let mut seen = HashSet::new();
        let keys = keys
            .iter()
            .map(|key| key.to_uppercase())
            .filter(|key| seen.insert(key.clone()));
        self.exact_keys(keys, sources, classes, limit, fields)
    }

    fn exact_keys(
        &self,
        keys: impl IntoIterator<Item = String>,
        sources: &[String],
        classes: &[String],
        limit: usize,
        fields: ExactFields,
    ) -> Result<Vec<Object>> {
        if limit == 0 || sources.is_empty() {
            return Ok(Vec::new());
        }
        let visibility = self.visibility();
        if classes
            .iter()
            .any(|class| matches!(class.as_str(), "route" | "route6"))
        {
            visibility.require_snapshot()?;
        }
        let read = self.read_transaction()?;
        let records = self.object_reader(&read)?;
        let mut objects = Vec::new();
        let mut remaining_bytes = query_object_bytes();
        // A single requested class supplies the entire primary key. Preserve
        // key/source order, duplicate handling and the aggregate byte limit.
        if let [class] = classes {
            let points = leaf::sparse::Objects(&records, sources.len() > 1);
            for key in keys {
                for source in sources {
                    check_query_deadline()?;
                    if let Some(object) = read_visible_object(
                        &points,
                        source,
                        class,
                        &key,
                        &mut remaining_bytes,
                        &visibility,
                        fields,
                    )? {
                        objects.push(object);
                        if objects.len() == limit {
                            return Ok(objects);
                        }
                    }
                }
            }
            return Ok(objects);
        }
        let exact = self.exact_table(&read)?;
        for key in keys {
            for source in sources {
                for entry in exact.get((source.as_str(), key.as_str()))? {
                    let entry = entry?;
                    let class = entry.value();
                    if (classes.is_empty() || classes.iter().any(|filter| filter == class))
                        && visibility.object_at(source, class, &key)?
                    {
                        let object = read_visible_object(
                            records.as_ref(),
                            source,
                            class,
                            &key,
                            &mut remaining_bytes,
                            &Default::default(),
                            fields,
                        )?
                        .context("exact lookup index points to a missing object")?;
                        objects.push(object);
                        if objects.len() == limit {
                            return Ok(objects);
                        }
                    }
                }
            }
        }
        Ok(objects)
    }

    /// Find objects containing the exact lookup attribute value in source priority order.
    #[cfg(test)]
    pub fn inverse(
        &self,
        field: &str,
        value: &str,
        sources: &[String],
        limit: usize,
    ) -> Result<Vec<Object>> {
        let mut objects = Vec::new();
        self.visit_inverse(field, value, sources, &[], limit, &mut |object| {
            objects.push(object);
            Ok(())
        })?;
        Ok(objects)
    }

    /// As `inverse`, of the given classes or of all, handing over one object
    /// at a time so that a large reply need not hold them all.
    pub(crate) fn visit_inverse(
        &self,
        field: &str,
        value: &str,
        sources: &[String],
        classes: &[String],
        limit: usize,
        visit: &mut dyn FnMut(Object) -> Result<()>,
    ) -> Result<()> {
        if limit == 0 || sources.is_empty() {
            return Ok(());
        }
        let field = field.to_ascii_lowercase();
        let value = value.to_uppercase();
        if field == "origin" {
            return self.visit_routes_by_origin(&value, sources, classes, limit, visit);
        }
        let next_value = format!("{value}\0");
        let next_classes: Vec<_> = classes.iter().map(|class| format!("{class}\0")).collect();
        let visibility = self.visibility();
        if classes
            .iter()
            .any(|class| matches!(class.as_str(), "route" | "route6"))
        {
            visibility.require_snapshot()?;
        }
        let read = self.read_transaction()?;
        let records = self.objects_table(&read)?;
        let inverse = self.inverse_table(&read)?;
        let mut found = 0;
        let mut remaining_bytes = query_object_bytes();
        for source in sources {
            let (source, field, value) = (source.as_str(), field.as_str(), value.as_str());
            let every = (source, field, value, "", "")..(source, field, &next_value, "", "");
            let selected = classes.iter().zip(&next_classes).map(|(class, next)| {
                (source, field, value, class.as_str(), "")
                    ..(source, field, value, next.as_str(), "")
            });
            for range in selected.chain(classes.is_empty().then_some(every)) {
                for entry in inverse.range(range)? {
                    check_query_deadline()?;
                    let (identity, _) = entry?;
                    let (source, _, _, class, key) = identity.value();
                    if !visibility.object_at(source, class, key)? {
                        continue;
                    }
                    visit(
                        read_query_object(&records, source, class, key, &mut remaining_bytes)?
                            .context("inverse lookup index points to a missing object")?,
                    )?;
                    found += 1;
                    if found == limit {
                        return Ok(());
                    }
                }
            }
        }
        Ok(())
    }

    fn visit_routes_by_origin(
        &self,
        origin: &str,
        sources: &[String],
        classes: &[String],
        limit: usize,
        visit: &mut dyn FnMut(Object) -> Result<()>,
    ) -> Result<()> {
        let visibility = self.visibility();
        visibility.require_snapshot()?;
        let read = self.read_transaction()?;
        let records = self.object_reader(&read)?;
        let origins = self.origin_reader(&read)?;
        let mut found = 0;
        let mut remaining_bytes = query_object_bytes();
        for source in sources {
            for class in ["route", "route6"] {
                if !classes.is_empty() && !classes.iter().any(|name| name == class) {
                    continue;
                }
                for prefix in origins.get((source.as_str(), class, origin))? {
                    check_query_deadline()?;
                    let prefix = prefix?;
                    if !visibility.route_at(source, class, prefix.value(), origin)? {
                        continue;
                    }
                    let key = format!("{}{origin}", prefix.value());
                    let route = read_query_object(
                        records.as_ref(),
                        source,
                        class,
                        &key,
                        &mut remaining_bytes,
                    )?
                    .context("route origin index points to a missing route")?;
                    visit(route)?;
                    found += 1;
                    if found == limit {
                        return Ok(());
                    }
                }
            }
        }
        Ok(())
    }

    /// Resolve only small, positive first-source hits for a new TCP request.
    /// Keep routes on the worker so validation annotations use a pinned view.
    /// A miss cannot establish the precedence of any later source.
    pub(crate) fn try_cached_first(
        &self,
        class: &str,
        key: &str,
        sources: &[String],
    ) -> Option<Object> {
        let source = sources.first()?;
        if self.rpki_rov_filter
            || self.query_policy.is_some()
            || matches!(class, "route" | "route6")
            || source.len() + class.len() + key.len() > 256
        {
            return None;
        }
        // Borrow the shared snapshot only long enough to pin the page.
        // publish_write invalidates this slot under the matching write lock.
        let guard = {
            let slot = self.shared_read.try_read().ok()?;
            let ReadTable::Leaf(table) = slot.get()?.tables.objects.get()?.as_ref() else {
                return None;
            };
            table.cached_text((source, class, key))?
        };
        let mut budget = MAX_QUERY_OBJECT_BYTES;
        materialize_query_object(
            source,
            class,
            key,
            guard.value(),
            &mut budget,
            ExactFields::Complete,
        )
        .ok()
    }

    /// Exact lookups answered in full by pages already decoded for this very
    /// view. Every key must be a hit: a miss proves nothing, so the worker
    /// repeats the whole lookup. Returns the rows `exact_object_fields` would.
    pub(crate) fn resident_objects(
        &self,
        view: &QueryView,
        keys: &[String],
        sources: &[String],
        classes: &[String],
        limit: usize,
        fields: ExactFields,
    ) -> Option<Vec<Object>> {
        // Bound copying on the caller's I/O task. The caller bounds rendering.
        const MAX_BYTES: usize = 16 * 1024;
        let ([source], [class]) = (sources, classes) else {
            return None;
        };
        if self.rpki_rov_filter
            || self.query_policy.is_some()
            || keys.is_empty()
            || limit == 0
            || !Arc::ptr_eq(&view.registry, &self.query_gate)
        {
            return None;
        }
        let ReadTable::Leaf(table) = view.tables.objects.get()?.as_ref() else {
            return None;
        };
        let mut rows = Vec::<Object>::with_capacity(keys.len().min(limit));
        let mut budget = MAX_BYTES;
        for key in keys {
            let key = key.to_uppercase();
            if rows.iter().any(|row| row.key == key) {
                continue;
            }
            if source.len() + class.len() + key.len() > 256 {
                return None;
            }
            let text = table.cached_text((source, class, &key))?;
            let row =
                materialize_query_object(source, class, &key, text.value(), &mut budget, fields);
            rows.push(row.ok()?);
            if rows.len() == limit {
                break;
            }
        }
        Some(rows)
    }

    /// Find the first object of the specified class and canonical key in source order.
    pub fn first(&self, class: &str, key: &str, sources: &[String]) -> Result<Option<Object>> {
        let visibility = self.visibility();
        if matches!(class, "route" | "route6") {
            visibility.require_snapshot()?;
        }
        let read = self.read_transaction()?;
        let records = self.object_reader(&read)?;
        let points = leaf::sparse::Objects(&records, sources.len() > 1);
        let mut remaining_bytes = query_object_bytes();
        for source in sources {
            if let Some(object) = read_visible_object(
                &points,
                source,
                class,
                key,
                &mut remaining_bytes,
                &visibility,
                ExactFields::Complete,
            )? {
                return Ok(Some(object));
            }
        }
        Ok(None)
    }

    pub(crate) fn set_reader(&self) -> Result<SetReader> {
        let read = self.read_transaction()?;
        Ok(SetReader {
            compact: self.compact.clone(),
            visibility: self.visibility(),
            records: self.objects_table(&read)?,
            read,
            inverse: Default::default(),
            origins: Default::default(),
        })
    }

    /// Find routes at one canonical prefix in source priority order.
    /// IPv6 prefixes use uppercase hexadecimal, as in stored route identities.
    pub fn routes_at_prefix(
        &self,
        class: &str,
        prefix: &str,
        sources: &[String],
        limit: usize,
    ) -> Result<Vec<Object>> {
        self.map_routes_at_prefix(
            class,
            prefix,
            sources,
            limit,
            ExactFields::Complete,
            |(source, class, key), text| {
                Ok(Object {
                    source: source.to_owned(),
                    class: class.to_owned(),
                    key: key.to_owned(),
                    text: text.to_owned(),
                })
            },
        )
    }

    /// The IRRd origin-only command returns ASNs in the exact object order,
    /// including duplicates across sources. Charge the same complete record
    /// budget without copying text into temporary objects.
    pub(crate) fn origins_at_prefix(
        &self,
        class: &str,
        prefix: &str,
        sources: &[String],
        limit: usize,
    ) -> Result<Vec<String>> {
        self.map_routes_at_prefix(
            class,
            prefix,
            sources,
            limit,
            ExactFields::Identity,
            |(_, _, key), _| {
                Ok(key
                    .strip_prefix(prefix)
                    .context("invalid route key in storage")?
                    .to_owned())
            },
        )
    }

    fn map_routes_at_prefix<T>(
        &self,
        class: &str,
        prefix: &str,
        sources: &[String],
        limit: usize,
        fields: ExactFields,
        project: impl Fn(Identity<'_>, &str) -> Result<T>,
    ) -> Result<Vec<T>> {
        if limit == 0 || sources.is_empty() {
            return Ok(Vec::new());
        }
        let start = format!("{prefix}AS");
        let end = format!("{prefix}AT");
        let visibility = self.visibility();
        visibility.require_snapshot()?;
        let read = self.read_transaction()?;
        let records = self.object_reader(&read)?;
        let mut routes = Vec::new();
        let mut remaining_bytes = query_object_bytes();
        let mut push = |id: Identity<'_>, text: &str, bytes: usize| -> Result<bool> {
            let (source, class, key) = id;
            if !visibility.object_at(source, class, key)? {
                return Ok(false);
            }
            charge_query_object(source, class, key, bytes, &mut remaining_bytes)?;
            routes.push(project(id, text)?);
            Ok(routes.len() == limit)
        };
        for source in sources {
            check_query_deadline()?;
            let lower = (source.as_str(), class, start.as_str());
            let upper = (source.as_str(), class, end.as_str());
            if fields == ExactFields::Identity
                && let ReadTable::Leaf(table) = records.as_ref()
            {
                for entry in table.object_lengths(lower..upper)? {
                    let (identity, length) = entry?;
                    if push(identity.value(), "", length.value() as usize)? {
                        return Ok(routes);
                    }
                }
            } else {
                for entry in records.range(lower..upper)? {
                    let (identity, text) = entry?;
                    let text = text.value();
                    if push(identity.value(), text, text.len())? {
                        return Ok(routes);
                    }
                }
            }
        }
        Ok(routes)
    }

    /// Bare RIPE address searches include both route and allocation objects.
    /// Probe only covering blocks in source order, sharing one read snapshot
    /// and one materialization budget across both indexes.
    pub(crate) fn covering_resources(
        &self,
        class: &str,
        prefix: &str,
        sources: &[String],
        classes: &[String],
        limit: usize,
    ) -> Result<Vec<Object>> {
        let prefix = RoutePrefix::parse(class, prefix)?;
        let allocation = if class == "route" {
            "inetnum"
        } else {
            "inet6num"
        };
        let selected = |name: &str| classes.is_empty() || classes.iter().any(|c| c == name);
        let routes = selected(class);
        let allocations = selected(allocation);
        if limit == 0 || sources.is_empty() || !(routes || allocations) {
            return Ok(Vec::new());
        }

        let visibility = self.visibility();
        if routes {
            visibility.require_snapshot()?;
        }
        let read = self.read_transaction()?;
        let records = self.objects_table(&read)?;
        let prefixes = routes.then(|| self.prefixes_table(&read)).transpose()?;
        let ranges = (allocations && allocation == "inetnum")
            .then(|| self.inetnum_table(&read))
            .transpose()?;
        let mut objects = Vec::new();
        let mut remaining_bytes = query_object_bytes();
        for source in sources {
            let source = source.as_str();
            let (mut routes, mut blocks) = (Enclosing::new(prefix), Enclosing::new(prefix));
            let mut next_route = || match &prefixes {
                Some(table) => routes.find(|net, len| table.last_route(source, class, net, len)),
                None => Ok(None),
            };
            let mut next_block = || match &ranges {
                Some(table) => blocks.find(|net, len| table.last_block(source, net, len)),
                None => Ok(None),
            };
            let mut allocations = if allocations && allocation == "inet6num" {
                inet6num_lengths(&records, source, prefix)?
            } else {
                Vec::new()
            };
            let (mut route, mut block) = (next_route()?, next_block()?);
            loop {
                let length_of = |found: Option<(u128, u8)>| found.map(|(_, length)| length);
                let allocated = allocations.last().copied();
                let Some(length) = length_of(route).max(length_of(block)).max(allocated) else {
                    break;
                };
                check_query_deadline()?;
                let network = prefix.network_at(length);
                if let Some(prefixes) = &prefixes
                    && length_of(route) == Some(length)
                {
                    let block = (network, length);
                    for entry in prefixes.routes(source, class, block, block)? {
                        let (_, _, origin) = entry?;
                        let key = route_key(class, network, length, origin)?;
                        if !visibility.object_at(source, class, &key)? {
                            continue;
                        }
                        objects.push(
                            read_query_object(&records, source, class, &key, &mut remaining_bytes)?
                                .context("route prefix index points to a missing route")?,
                        );
                        if objects.len() == limit {
                            return Ok(objects);
                        }
                    }
                    route = next_route()?;
                }
                if let Some(ranges) = &ranges
                    && length_of(block) == Some(length)
                {
                    // Each matching IPv4 range has exactly one maximal
                    // aligned block containing the entire requested CIDR.
                    let network = u32::try_from(network)?;
                    let first = (source, network, length, 0, "");
                    let last = (source, network, length + 1, 0, "");
                    for entry in ranges.range(first..last)? {
                        let (identity, _) = entry?;
                        let key = identity.value().4;
                        objects.push(
                            read_query_object(
                                &records,
                                source,
                                allocation,
                                key,
                                &mut remaining_bytes,
                            )?
                            .context("inetnum cover index points to a missing allocation")?,
                        );
                        if objects.len() == limit {
                            return Ok(objects);
                        }
                    }
                    block = next_block()?;
                }
                if allocated == Some(length) {
                    allocations.pop();
                    let key = inet6num_key(network, length);
                    if let Some(object) =
                        read_query_object(&records, source, allocation, &key, &mut remaining_bytes)?
                    {
                        objects.push(object);
                        if objects.len() == limit {
                            return Ok(objects);
                        }
                    }
                }
            }
        }
        Ok(objects)
    }

    /// Find routes with the requested prefix relationship in a single read snapshot.
    #[cfg(test)]
    pub fn routes_matching_prefix(
        &self,
        class: &str,
        prefix: &str,
        mode: PrefixMatch,
        sources: &[String],
        limit: usize,
    ) -> Result<Vec<Object>> {
        let mut routes = Vec::new();
        self.visit_routes_matching_prefix(class, prefix, mode, sources, limit, &mut |route| {
            routes.push(route);
            Ok(())
        })?;
        Ok(routes)
    }

    /// As `routes_matching_prefix`, handing over one route at a time.
    pub(crate) fn visit_routes_matching_prefix(
        &self,
        class: &str,
        prefix: &str,
        mode: PrefixMatch,
        sources: &[String],
        limit: usize,
        visit: &mut dyn FnMut(Object) -> Result<()>,
    ) -> Result<()> {
        if limit == 0 || sources.is_empty() {
            return Ok(());
        }
        // Few routes share one prefix or cover it.
        if mode == PrefixMatch::Exact {
            let routes = self.routes_at_prefix(class, prefix, sources, limit)?;
            return routes.into_iter().try_for_each(visit);
        }
        if mode == PrefixMatch::AllCovering {
            let classes = [class.to_owned()];
            let routes = self.covering_resources(class, prefix, sources, &classes, limit)?;
            return routes.into_iter().try_for_each(visit);
        }
        let prefix = RoutePrefix::parse(class, prefix)?;
        let visibility = self.visibility();
        visibility.require_snapshot()?;
        let read = self.read_transaction()?;
        let records = self.objects_table(&read)?;
        let prefixes = self.prefixes_table(&read)?;
        let mut found = 0;
        let mut remaining_bytes = query_object_bytes();
        let mut collect = |source: &str, first: (u128, u8), last: (u128, u8)| -> Result<usize> {
            for entry in prefixes.routes(source, class, first, last)? {
                check_query_deadline()?;
                let (network, length, origin) = entry?;
                let key = route_key(class, network, length, origin)?;
                if !visibility.object_at(source, class, &key)? {
                    continue;
                }
                let object =
                    read_query_object(&records, source, class, &key, &mut remaining_bytes)?
                        .context("route prefix index points to a missing route")?;
                visit(object)?;
                found += 1;
                if found == limit {
                    break;
                }
            }
            Ok(found)
        };
        match mode {
            PrefixMatch::Exact | PrefixMatch::AllCovering => unreachable!(),
            PrefixMatch::ClosestCovering => {
                let Some(shorter) = prefix.length.checked_sub(1) else {
                    return Ok(());
                };
                let mut blocks = Vec::with_capacity(sources.len());
                for source in sources {
                    let mut above = Enclosing {
                        block: prefix,
                        next: Some(shorter),
                    };
                    let next = above.find(|network, length| {
                        prefixes.last_route(source, class, network, length)
                    })?;
                    blocks.push((source.as_str(), above, next));
                }
                // The nearest block of all sources can hold only hidden routes.
                while let Some(length) = blocks.iter().filter_map(|b| Some(b.2?.1)).max() {
                    let mut count = 0;
                    for (source, above, next) in &mut blocks {
                        if next.is_none_or(|(_, found)| found != length) {
                            continue;
                        }
                        let source = *source;
                        let block = (prefix.network_at(length), length);
                        count = collect(source, block, block)?;
                        if count == limit {
                            break;
                        }
                        *next = above.find(|network, length| {
                            prefixes.last_route(source, class, network, length)
                        })?;
                    }
                    if count > 0 {
                        break;
                    }
                }
            }
            PrefixMatch::MoreSpecific => {
                if prefix.length == prefix.width {
                    return Ok(());
                }
                let last = prefix.network | prefix.host_mask(prefix.length);
                for source in sources {
                    let source = source.as_str();
                    // A longer prefix starting inside a CIDR block is contained in it.
                    // A shorter prefix can only share the block's first address.
                    let first = (prefix.network, prefix.length + 1);
                    if collect(source, first, (last, prefix.width))? == limit {
                        break;
                    }
                }
            }
        }
        Ok(())
    }

    /// The routes registered at or above `prefix`, or strictly below it, from
    /// the prefix index alone. The visitor receives the position of the source
    /// and ends that source by returning false.
    pub(crate) fn visit_route_origins(
        &self,
        prefix: crate::network_prefix::Prefix,
        below: bool,
        sources: &[String],
        mut visit: impl FnMut(usize, crate::network_prefix::Prefix, u32) -> Result<bool>,
    ) -> Result<()> {
        let class = if prefix.v6 { "route6" } else { "route" };
        let width = if prefix.v6 { 128 } else { 32 };
        let visibility = self.visibility();
        visibility.require_snapshot()?;
        let read = self.read_transaction()?;
        let prefixes = self.prefixes_table(&read)?;
        let mut scan = |index: usize, first: (u128, u8), last: (u128, u8)| -> Result<bool> {
            let source = sources[index].as_str();
            for entry in prefixes.routes(source, class, first, last)? {
                check_query_deadline()?;
                let (net, len, origin) = entry?;
                // The range already restricts the address family. Only policy
                // and ROV need a textual key for these numeric index entries.
                if visibility.unrestricted()
                    || visibility.object_at(source, class, &route_key(class, net, len, origin)?)?
                {
                    let found = crate::network_prefix::Prefix { net, len, ..prefix };
                    if !visit(index, found, origin)? {
                        return Ok(false);
                    }
                }
            }
            Ok(true)
        };
        for (index, source) in sources.iter().enumerate() {
            check_query_deadline()?;
            let source = source.as_str();
            if below {
                if prefix.len < width {
                    // A longer prefix that starts inside a block is contained
                    // in it, and a shorter one can only share its first address.
                    let hosts = u128::MAX >> (128 - u32::from(width - prefix.len));
                    let last = (prefix.net | hosts, width);
                    scan(index, (prefix.net, prefix.len + 1), last)?;
                }
                continue;
            }
            let mut above = Enclosing::new(RoutePrefix {
                network: prefix.net,
                length: prefix.len,
                width,
            });
            while let Some((net, len)) =
                above.find(|net, len| prefixes.last_route(source, class, net, len))?
            {
                if !scan(index, (net, len), (net, len))? {
                    break;
                }
            }
        }
        Ok(())
    }

    /// Collect the same sequence used by WHOIS for tests of the storage layer.
    #[cfg(test)]
    pub fn origin_prefixes(
        &self,
        class: &str,
        origin: &str,
        sources: &[String],
        limit: usize,
    ) -> Result<Vec<String>> {
        let mut prefixes = Vec::new();
        self.distinct_origin_prefixes(class, origin, sources, limit, |prefix| {
            prefixes.push(prefix.to_ascii_lowercase());
            Ok(())
        })?;
        Ok(prefixes)
    }

    /// Visit canonical prefixes in source priority order, sorted within each
    /// source. A consumer can build a single reply while we deduplicate, with
    /// no second vector of individually allocated strings.
    pub(crate) fn distinct_origin_prefixes(
        &self,
        class: &str,
        origin: &str,
        sources: &[String],
        limit: usize,
        mut visit: impl FnMut(&str) -> Result<()>,
    ) -> Result<()> {
        if limit == 0 || sources.is_empty() {
            return Ok(());
        }
        let visibility = self.visibility();
        visibility.require_snapshot()?;
        let read = self.read_transaction()?;
        let origins = self.origin_reader(&read)?;
        // Values are already unique and ordered inside one source. A common
        // single-source query needs neither a hash set nor duplicate strings.
        if let [source] = sources {
            let mut remaining = limit;
            for prefix in origins.get((source.as_str(), class, origin))? {
                check_query_deadline()?;
                let prefix = prefix?;
                if visibility.route_at(source, class, prefix.value(), origin)? {
                    visit(prefix.value())?;
                    remaining -= 1;
                    if remaining == 0 {
                        break;
                    }
                }
            }
            return Ok(());
        }
        let mut seen = HashSet::<Box<str>>::new();
        let mut remaining_scans = 2_000_000usize;
        for source in sources {
            // A source's first visible entry may come after many invalid registrations.
            let full =
                leaf::sparse::visit_origin(&origins, (source.as_str(), class, origin), |prefix| {
                    check_query_deadline()?;
                    remaining_scans = remaining_scans.checked_sub(1).ok_or(QueryScanLimit)?;
                    if visibility.route_at(source, class, prefix, origin)? && !seen.contains(prefix)
                    {
                        visit(prefix)?;
                        if seen.len() + 1 == limit {
                            return Ok(true);
                        }
                        seen.insert(prefix.into());
                    }
                    Ok(false)
                })?;
            if full {
                break;
            }
        }
        Ok(())
    }

    /// Nonblocking shortcut for a new public TCP request. Borrow the current
    /// snapshot under the same lock that invalidates it on every commit.
    /// Filtered requests always go through the visibility-aware worker.
    pub(crate) fn try_cached_origin_prefixes(
        &self,
        class: &str,
        origin: &str,
        sources: &[String],
    ) -> Option<Vec<String>> {
        let [source] = sources else { return None };
        if self.rpki_rov_filter || self.query_policy.is_some() {
            return None;
        }
        let slot = self.shared_read.try_read().ok()?;
        let ReadMulti::Leaf(index) = slot.get()?.tables.origins.get()?.as_ref() else {
            return None;
        };
        index.cached_prefixes((source, class, origin))
    }

    /// Visit indexed prefixes without materializing route objects or a second
    /// per-origin result collection. The caller charges every visited row and
    /// can stop the complete expansion by returning its budget error.
    pub(crate) fn visit_origin_prefixes(
        &self,
        class: &str,
        origin: &str,
        sources: &[String],
        mut visit: impl FnMut(&str) -> Result<()>,
    ) -> Result<()> {
        let read = self.read_transaction()?;
        let origins = self.origin_reader(&read)?;
        let visibility = self.visibility();
        if sources.len() <= 1 {
            return visit_prefixes(&origins, class, origin, sources, &visibility, visit);
        }
        visibility.require_snapshot()?;
        check_query_deadline()?;
        // Independent ASN queries benefit from point reads. Large recursive
        // expansions use SetReader and retain page locality across many ASNs.
        for source in sources {
            visit_sparse_origin(&origins, class, origin, source, &visibility, &mut visit)?;
        }
        Ok(())
    }

    /// The registered prefixes of one origin in one source. Most sources do not
    /// know most origins, which the reader can often prove from its digests.
    pub(crate) fn visit_source_origin(
        &self,
        class: &str,
        origin: &str,
        source: &str,
        mut visit: impl FnMut(&str) -> Result<()>,
    ) -> Result<()> {
        let visibility = self.visibility();
        visibility.require_snapshot()?;
        let read = self.read_transaction()?;
        let origins = self.origin_reader(&read)?;
        visit_sparse_origin(&origins, class, origin, source, &visibility, &mut visit)
    }

    /// Write raw RPSL from one committed source snapshot, including any sensitive attributes.
    pub fn export_source(&self, source: &str, output: impl Write) -> Result<u64> {
        let (count, _) = self.export_snapshot(source, false, output)?;
        ensure!(count > 0, "source {source} has no objects to export");
        Ok(count)
    }

    /// Write public RPSL and return the publication serial observed by the
    /// same redb read snapshot.
    pub fn export_public_source(
        &self,
        source: &str,
        output: impl Write,
    ) -> Result<(u64, Option<u64>)> {
        let (count, serial) = self.export_snapshot(source, true, output)?;
        ensure!(count > 0, "source {source} has no objects to export");
        Ok((count, serial))
    }

    fn export_snapshot(
        &self,
        source: &str,
        public: bool,
        output: impl Write,
    ) -> Result<(u64, Option<u64>)> {
        let source = canonical_source(source)?;
        let read = self.read_transaction()?;
        let serial = publication_serial(&read, &source)?;
        let count = write_source_records(self, &read, &source, output, public, |_, _| Ok(true))?;
        Ok((count, serial))
    }

    /// False while origin validation filters this source and no unexpired
    /// validator view is loaded: the visible set is then unknown.
    pub(crate) fn export_ready(&self, source: &str) -> bool {
        !self.rpki_rov_filter
            || self.rpki_excluded.contains(source)
            || self.current_rpki().is_some()
    }

    /// Pin the registry, validator view and suppression policy for a scheduled
    /// export. The scan has no query budget: it visits every object once.
    pub(crate) fn export_view(&self, source: &str) -> Result<QueryView> {
        let rpki = self.current_rpki();
        ensure!(
            !self.rpki_rov_filter || rpki.is_some() || self.rpki_excluded.contains(source),
            crate::rov_filter::Unavailable
        );
        self.complete_view(rpki)
    }

    /// The present registry as public queries see it under a given validator
    /// view, without their scan budgets.
    fn complete_view(&self, rpki: Option<Arc<crate::rpki::Snapshot>>) -> Result<QueryView> {
        let mut view = self.query_view()?;
        view.rpki = rpki;
        if self.rpki_rov_filter {
            view.visibility = crate::rov_filter::Visibility::complete(
                view.rpki.clone(),
                self.rpki_excluded.clone(),
            );
        }
        if let Some(policy) = &self.query_policy {
            let pinned =
                policy::Pinned::new(policy.clone(), view.transaction.clone(), false, false);
            view.visibility.1 = Some(Arc::new(pinned.unbounded()));
        }
        Ok(view)
    }

    /// Stream the objects of one source which public queries can see, with
    /// the serial of the same snapshot. `check` runs before every object.
    pub(crate) fn export_visible(
        &self,
        view: &QueryView,
        source: &str,
        public: bool,
        output: impl Write,
        check: &dyn Fn() -> Result<()>,
    ) -> Result<VisibleExport> {
        let source = canonical_source(source)?;
        view.run(|| {
            let read = self.read_transaction()?;
            let serial = publication_serial(&read, &source)?;
            let mut hidden = 0;
            let visible = |class: &str, key: &str| {
                check()?;
                let visible = view.visibility.object_at(&source, class, key)?;
                hidden += u64::from(!visible);
                Ok(visible)
            };
            let objects = write_source_records(self, &read, &source, output, public, visible)?;
            Ok(VisibleExport {
                objects,
                hidden,
                serial,
            })
        })
    }

    /// Check index coverage and retained journal metadata.
    pub fn verify(&self) -> Result<u64> {
        self.verify_with_cancel(None)
    }

    fn verify_with_cancel(&self, cancel: Option<&std::sync::atomic::AtomicBool>) -> Result<u64> {
        maintenance::check_cancelled(cancel)?;
        let read = self.read_transaction()?;
        let indexed = if self.leaf {
            leaf::verify(&read, cancel)?
        } else {
            self.verify_native(&read, cancel)?
        };
        suspension::verify(&read, cancel)?;
        mail::verify(&read)?;
        verify_journal(&read)?;
        verify_mirror_filters(&read)?;
        verify_nrtm4_state(&read)?;
        Ok(indexed)
    }
    fn verify_native(
        &self,
        read: &ReadTransaction,
        cancel: Option<&std::sync::atomic::AtomicBool>,
    ) -> Result<u64> {
        let records = read.open_table(OBJECTS)?;
        let exact = read.open_multimap_table(EXACT)?;
        let origins = read.open_multimap_table(ORIGINS)?;
        let prefixes = read.open_table(PREFIXES)?;
        let inverse = read.open_table(INVERSE)?;
        let inetnum_cover = match read.open_table(INETNUM_COVER) {
            Ok(table) => Some(table),
            Err(redb::TableError::TableDoesNotExist(_)) => None,
            Err(error) => return Err(error.into()),
        };
        let as_block_cover = match read.open_table(AS_BLOCK_COVER) {
            Ok(table) => Some(table),
            Err(redb::TableError::TableDoesNotExist(_)) => None,
            Err(error) => return Err(error.into()),
        };
        let mut indexed = 0;
        let mut routes = 0;
        for entry in exact.iter()? {
            maintenance::check_cancelled(cancel)?;
            let (identity, classes) = entry?;
            let (source, key) = identity.value();
            for class in classes {
                maintenance::check_cancelled(cancel)?;
                let class = class?;
                ensure!(
                    records.get((source, class.value(), key))?.is_some(),
                    "exact lookup index points to a missing object"
                );
                indexed += 1;
                if route_index_parts(class.value(), key)?.is_some() {
                    routes += 1;
                }
            }
        }
        // Each index entry identifies a distinct object, so matching counts prove coverage.
        ensure!(
            indexed == records.len()?,
            "some objects are missing from the exact lookup index"
        );
        let mut indexed_routes = 0;
        for entry in origins.iter()? {
            maintenance::check_cancelled(cancel)?;
            let (identity, prefixes) = entry?;
            let (source, class, origin) = identity.value();
            for prefix in prefixes {
                maintenance::check_cancelled(cancel)?;
                let prefix = prefix?;
                let key = format!("{}{origin}", prefix.value());
                ensure!(
                    route_index_parts(class, &key)? == Some((prefix.value(), origin))
                        && records.get((source, class, key.as_str()))?.is_some(),
                    "route origin index points to a missing route"
                );
                indexed_routes += 1;
            }
        }
        ensure!(
            indexed_routes == routes,
            "some routes are missing from the route origin index"
        );
        for entry in prefixes.iter()? {
            maintenance::check_cancelled(cancel)?;
            let (identity, _) = entry?;
            let (source, class, network, length, origin) = identity.value();
            let key = route_key(class, network, length, origin)?;
            ensure!(
                records.get((source, class, key.as_str()))?.is_some(),
                "route prefix index points to a missing route"
            );
        }
        ensure!(
            prefixes.len()? == routes,
            "some routes are missing from the route prefix index"
        );
        let mut expected_counts = std::collections::BTreeMap::<(String, String), u64>::new();
        // Object keys are ordered by source and class. Count each contiguous
        // group without allocating two temporary strings for every record.
        let mut count_group = (String::new(), String::new());
        let mut group_count = 0;
        let mut indexed_attributes = 0;
        let mut indexed_inetnum_blocks = 0;
        let mut indexed_as_blocks = 0;
        object_times::verify_defaults(read)?;
        // Merge the optional sparse timestamp index in object key order.
        // Older rows have no local write time. Orphaned timestamps are invalid.
        let times = object_times::read(read)?;
        let mut entries = times
            .as_ref()
            .map(|table| table.iter())
            .transpose()?
            .into_iter()
            .flatten();
        let mut next_time = entries.next().transpose()?;
        for entry in records.iter()? {
            maintenance::check_cancelled(cancel)?;
            let (identity, text) = entry?;
            let (source, class, key) = identity.value();
            if let Some((id, value)) = &next_time
                && id.value() == (source, class, key)
            {
                object_times::validate(value.value())?;
                next_time = entries.next().transpose()?;
            }
            if (source, class) != (count_group.0.as_str(), count_group.1.as_str()) {
                let next = (source.to_owned(), class.to_owned());
                let previous = std::mem::replace(&mut count_group, next);
                if group_count > 0 {
                    expected_counts.insert(previous, group_count);
                }
                group_count = 0;
            }
            group_count += 1;
            if class == "inetnum"
                && let Some(inetnum_cover) = &inetnum_cover
            {
                for entry in inetnum_cover_keys(source, key)? {
                    ensure!(
                        inetnum_cover.get(entry)?.is_some(),
                        "object is missing from the inetnum cover index"
                    );
                    indexed_inetnum_blocks += 1;
                }
            }
            if class == "as-block"
                && let Some(as_block_cover) = &as_block_cover
            {
                for entry in as_block_cover_keys(source, key)? {
                    ensure!(
                        as_block_cover.get(entry)?.is_some(),
                        "object is missing from the AS-block cover index"
                    );
                    indexed_as_blocks += 1;
                }
            }
            let attributes = lookup_attributes(class, text.value()).map_err(anyhow::Error::msg)?;
            for (field, value) in attributes.inverse_entries().collect::<HashSet<_>>() {
                ensure!(
                    inverse
                        .get((source, field, value.as_ref(), class, key))?
                        .is_some(),
                    "object is missing from the inverse lookup index"
                );
                indexed_attributes += 1;
            }
        }
        ensure!(
            next_time.is_none(),
            "timestamp points to a missing registry object"
        );
        if group_count > 0 {
            expected_counts.insert(count_group, group_count);
        }
        ensure!(
            inverse.len()? == indexed_attributes,
            "unexpected inverse lookup index entries"
        );
        if let Some(inetnum_cover) = inetnum_cover {
            ensure!(
                inetnum_cover.len()? == indexed_inetnum_blocks,
                "unexpected inetnum cover index entries"
            );
        }
        if let Some(as_block_cover) = as_block_cover {
            ensure!(
                as_block_cover.len()? == indexed_as_blocks,
                "unexpected AS-block cover index entries"
            );
        }
        match read.open_table(CLASS_COUNTS) {
            Ok(counts) => {
                let mut actual = std::collections::BTreeMap::new();
                for entry in counts.iter()? {
                    let (key, n) = entry?;
                    let (source, class) = key.value();
                    actual.insert((source.to_owned(), class.to_owned()), n.value());
                }
                ensure!(
                    actual == expected_counts,
                    "object class counts do not match stored objects"
                );
            }
            Err(redb::TableError::TableDoesNotExist(_)) => {}
            Err(error) => return Err(error.into()),
        }
        Ok(indexed)
    }
}

/// A recursive traversal opens each index at most once, on one snapshot.
/// Lazy handles avoid opening route or inverse indexes for simple AS sets.
pub(crate) struct SetReader {
    compact: Option<Arc<compact::Catalog>>,
    visibility: crate::rov_filter::Visibility,
    read: Arc<ReadTransaction>,
    records: ObjectReader,
    inverse: std::cell::OnceCell<ReadTable<InverseKey, ()>>,
    origins: std::cell::OnceCell<OriginIndex>,
}

impl SetReader {
    /// Extract a set's lookup fields directly from borrowed storage text. Large
    /// remarks and other RPSL fields never become owned query result strings.
    pub(crate) fn first_set_attributes(
        &self,
        class: &str,
        key: &str,
        sources: &[String],
        remaining_bytes: &mut usize,
    ) -> Result<Option<(String, crate::rpsl::lookup::LookupAttributes)>> {
        ensure!(matches!(class, "as-set" | "route-set"), "invalid set class");
        let records = &self.records;
        for source in sources {
            check_query_deadline()?;
            if let Some(text) = records.get((source.as_str(), class, key))? {
                *remaining_bytes = remaining_bytes
                    .checked_sub(text.value().len())
                    .ok_or(QueryMaterializationLimit)?;
                bound_set_lookup_values(text.value())?;
                let attributes =
                    lookup_attributes(class, text.value()).map_err(anyhow::Error::msg)?;
                return Ok(Some((source.clone(), attributes)));
            }
        }
        Ok(None)
    }

    /// Resolve member-of and mnt-by from indexes. Descriptions, credentials and
    /// unrelated attributes of member objects are neither read nor cloned.
    pub(crate) fn visit_indirect_set_members(
        &self,
        source: &str,
        key: &str,
        as_set: bool,
        maintainers: &[String],
        remaining_lookups: &mut usize,
        mut visit: impl FnMut(crate::rpsl::lookup::SetMember) -> Result<()>,
    ) -> Result<()> {
        use crate::rpsl::lookup::SetMember;
        if maintainers.is_empty() {
            return Ok(());
        }
        let any_maintainer = maintainers.iter().any(|mnt| mnt == "ANY");
        let inverse = if let Some(table) = self.inverse.get() {
            table
        } else {
            let table = match &self.compact {
                Some(c) => ReadTable::Packed(c.inverse.clone()),
                None => leaf::read_table(&self.read, INVERSE)?,
            };
            self.inverse.get_or_init(|| table)
        };
        let classes: &[&str] = if as_set {
            &["aut-num"]
        } else {
            &["route", "route6"]
        };
        for &class in classes {
            let next_class = format!("{class}\0");
            let lower = (source, "member-of", key, class, "");
            let upper = (source, "member-of", key, next_class.as_str(), "");
            for entry in inverse.range(lower..upper)? {
                check_query_deadline()?;
                *remaining_lookups = remaining_lookups.checked_sub(1).ok_or(QueryScanLimit)?;
                let (identity, _) = entry?;
                let (_, _, _, _, member_key) = identity.value();
                let mut allowed = any_maintainer;
                if !allowed {
                    for maintainer in maintainers {
                        check_query_deadline()?;
                        *remaining_lookups =
                            remaining_lookups.checked_sub(1).ok_or(QueryScanLimit)?;
                        if inverse
                            .get((source, "mnt-by", maintainer.as_str(), class, member_key))?
                            .is_some()
                        {
                            allowed = true;
                            break;
                        }
                    }
                }
                if !allowed || !self.visibility.object_at(source, class, member_key)? {
                    continue;
                }
                let member = if as_set {
                    SetMember::Asn(
                        member_key
                            .strip_prefix("AS")
                            .context("invalid indexed ASN")?
                            .parse()?,
                        None,
                    )
                } else {
                    let (prefix, _) = member_key
                        .rsplit_once("AS")
                        .context("invalid indexed route")?;
                    SetMember::Prefix(prefix.to_ascii_lowercase(), None)
                };
                visit(member)?;
            }
        }
        Ok(())
    }

    /// Visit indexed prefixes without materializing route objects or a second
    /// per-origin result collection. The caller charges every visited row and
    /// can stop the complete expansion by returning its budget error.
    pub(crate) fn visit_origin_prefixes(
        &self,
        class: &str,
        origin: &str,
        sources: &[String],
        visit: impl FnMut(&str) -> Result<()>,
    ) -> Result<()> {
        let origins = if let Some(table) = self.origins.get() {
            table
        } else {
            let table = match &self.compact {
                Some(c) => ReadMulti::Packed(c.origins.clone()),
                None => leaf::read_multi(&self.read, ORIGINS)?,
            };
            self.origins.get_or_init(|| table)
        };
        visit_prefixes(origins, class, origin, sources, &self.visibility, visit)
    }
}

fn visit_sparse_origin(
    origins: &OriginIndex,
    class: &str,
    origin: &str,
    source: &str,
    visibility: &crate::rov_filter::Visibility,
    visit: &mut impl FnMut(&str) -> Result<()>,
) -> Result<()> {
    leaf::sparse::visit_origin(origins, (source, class, origin), |prefix| {
        check_query_deadline()?;
        if visibility.route_at(source, class, prefix, origin)? {
            visit(prefix)?;
        }
        Ok(false)
    })?;
    Ok(())
}

fn visit_prefixes(
    origins: &OriginIndex,
    class: &str,
    origin: &str,
    sources: &[String],
    visibility: &crate::rov_filter::Visibility,
    mut visit: impl FnMut(&str) -> Result<()>,
) -> Result<()> {
    visibility.require_snapshot()?;
    check_query_deadline()?;
    for source in sources {
        for prefix in origins.get((source.as_str(), class, origin))? {
            check_query_deadline()?;
            let prefix = prefix?;
            if visibility.route_at(source, class, prefix.value(), origin)? {
                visit(prefix.value())?;
            }
        }
    }
    Ok(())
}

fn verify_mirror_filters(read: &ReadTransaction) -> Result<()> {
    let filters = match read.open_table(MIRROR_FILTERS) {
        Ok(table) => table,
        Err(redb::TableError::TableDoesNotExist(_)) => return Ok(()),
        Err(error) => return Err(error.into()),
    };
    let records = leaf::read_table(read, OBJECTS)?;
    let journal = read.open_table(JOURNAL)?;
    for entry in filters.iter()? {
        let (source, policy) = entry?;
        let source = source.value();
        ensure!(
            canonical_source(source)? == source && read_serial(read, SERIALS, source)?.is_some(),
            "filtered mirror has no corresponding source serial"
        );
        let classes = policy.value().split(',').collect::<Vec<_>>();
        ensure!(
            !classes.is_empty()
                && classes
                    .iter()
                    .all(|class| crate::rpsl::supported_class(class))
                && classes.windows(2).all(|pair| pair[0] < pair[1]),
            "invalid persisted mirror class filter"
        );
        ensure!(
            journal
                .range((source, 0)..=(source, u64::MAX))?
                .next()
                .is_none(),
            "filtered mirror must not expose a partial journal"
        );
        check_source_classes(
            &records,
            source,
            |class| classes.contains(&class),
            "filtered mirror contains an excluded class",
        )?;
    }
    Ok(())
}

fn write_source_records(
    store: &Store,
    read: &ReadTransaction,
    source: &str,
    mut output: impl Write,
    public: bool,
    mut visible: impl FnMut(&str, &str) -> Result<bool>,
) -> Result<u64> {
    let next_source = format!("{source}\0");
    let records = store.objects_table(read)?;
    let mut count = 0;
    for entry in records.range((source, "", "")..(next_source.as_str(), "", ""))? {
        let (identity, text) = entry?;
        let (_, class, key) = identity.value();
        if !visible(class, key)? {
            continue;
        }
        let raw = text.value();
        let text = if public {
            crate::rpsl::public_text(raw)
        } else {
            Cow::Borrowed(raw)
        };
        output.write_all(text.as_bytes())?;
        if !text.ends_with('\n') {
            output.write_all(b"\n")?;
        }
        output.write_all(b"\n")?;
        count += 1;
    }
    Ok(count)
}

/// The primary key groups each source's objects by class. Seek past each class
/// rather than reading every object body to validate a mirror's retained scope.
/// This reads actual object keys, independently of the cached class counts.
trait ObjectRange {
    fn object_range<'a>(
        &self,
        bounds: impl std::ops::RangeBounds<Identity<'a>> + 'a,
    ) -> Result<compact::tables::Rows<'_, IdentityKey, &'static str>>;
}
macro_rules! object_range {
    ($t:ty) => {
        impl ObjectRange for $t {
            fn object_range<'a>(
                &self,
                bounds: impl std::ops::RangeBounds<Identity<'a>> + 'a,
            ) -> Result<compact::tables::Rows<'_, IdentityKey, &'static str>> {
                self.range(bounds)
            }
        }
    };
}
object_range!(ReadTable<IdentityKey,&'static str>);
object_range!(ObjectWriteTable<'_>);
fn check_source_classes(
    records: &impl ObjectRange,
    source: &str,
    accepts: impl Fn(&str) -> bool,
    message: &str,
) -> Result<bool> {
    let upper = format!("{source}\0");
    let mut lower_class = String::new();
    let mut nonempty = false;
    loop {
        let class = {
            let mut range = records
                .object_range((source, lower_class.as_str(), "")..(upper.as_str(), "", ""))?;
            let Some((identity, _)) = range.next().transpose()? else {
                break;
            };
            identity.value().1.to_owned()
        };
        ensure!(accepts(&class), "{message}");
        nonempty = true;
        lower_class = class;
        lower_class.push('\0');
    }
    Ok(nonempty)
}

fn read_serial(
    read: &ReadTransaction,
    definition: TableDefinition<&str, u64>,
    source: &str,
) -> Result<Option<u64>> {
    let table = match read.open_table(definition) {
        Ok(table) => table,
        Err(redb::TableError::TableDoesNotExist(_)) => return Ok(None),
        Err(error) => return Err(error.into()),
    };
    Ok(table.get(source)?.map(|serial| serial.value()))
}

fn publication_serial(read: &ReadTransaction, source: &str) -> Result<Option<u64>> {
    let mirror = read_serial(read, SERIALS, source)?;
    let local = read_serial(read, AUTH_NRTM3_SERIALS, source)?;
    ensure!(
        mirror.is_none() || local.is_none(),
        "source has both local and mirror NRTMv3 serials"
    );
    Ok(local.or(mirror))
}

fn verify_nrtm4_state(read: &ReadTransaction) -> Result<()> {
    let states = match read.open_table(NRTM4_STATE) {
        Ok(table) => table,
        Err(redb::TableError::TableDoesNotExist(_)) => return Ok(()),
        Err(error) => return Err(error.into()),
    };
    let audit = read.open_table(AUTH_AUDIT)?;
    for entry in states.iter()? {
        let (source, state) = entry?;
        let source = source.value();
        decode_nrtm4_state(source, state.value())?;
        ensure!(
            publication_serial(read, source)?.is_none(),
            "NRTMv4 source also has a committed NRTM serial"
        );
        ensure!(
            audit
                .range((source, 0)..=(source, u64::MAX))?
                .next()
                .transpose()?
                .is_none(),
            "NRTMv4 source also has authoritative history"
        );
    }
    Ok(())
}

fn decode_nrtm4_state(source: &str, encoded: &str) -> Result<CommittedState> {
    ensure!(
        encoded.len() <= MAX_NRTM4_STATE_BYTES,
        "NRTMv4 state exceeds byte limit"
    );
    let state: CommittedState =
        serde_json::from_str(encoded).context("decoding committed NRTMv4 state")?;
    ensure!(
        state.source == source,
        "committed NRTMv4 state source mismatch"
    );
    state
        .validate()
        .context("validating committed NRTMv4 state")?;
    Ok(state)
}

fn reject_nrtm4_source(write: &WriteTransaction, source: &str) -> Result<()> {
    let states = write.open_table(NRTM4_STATE)?;
    ensure!(
        states.get(source)?.is_none(),
        "source has committed NRTMv4 state; explicit reset is required"
    );
    Ok(())
}

fn reject_authoritative_source(write: &WriteTransaction, source: &str) -> Result<()> {
    let local = write.open_table(AUTH_NRTM3_SERIALS)?;
    let audit = write.open_table(AUTH_AUDIT)?;
    ensure!(
        local.get(source)?.is_none()
            && audit
                .range((source, 0)..=(source, u64::MAX))?
                .next()
                .transpose()?
                .is_none(),
        "source has authoritative history or local publication state"
    );
    Ok(())
}

fn verify_journal(read: &ReadTransaction) -> Result<()> {
    let local = match read.open_table(AUTH_NRTM3_SERIALS) {
        Ok(table) => Some(table),
        Err(redb::TableError::TableDoesNotExist(_)) => None,
        Err(error) => return Err(error.into()),
    };
    if let Some(local) = &local {
        for entry in local.iter()? {
            let (source, _) = entry?;
            let source = source.value();
            ensure!(
                canonical_source(source)? == source,
                "invalid authoritative serial source"
            );
            ensure!(
                read_serial(read, SERIALS, source)?.is_none(),
                "source has both local and mirror NRTMv3 serials"
            );
        }
    }
    let journal = match read.open_table(JOURNAL) {
        Ok(table) => table,
        Err(redb::TableError::TableDoesNotExist(_)) => {
            if let Some(local) = &local {
                ensure!(
                    local.is_empty()?,
                    "authoritative NRTMv3 journal table is missing"
                );
            }
            return Ok(());
        }
        Err(error) => return Err(error.into()),
    };
    let mut previous: Option<(String, u64, u64)> = None;
    for entry in journal.iter()? {
        let (key, _) = entry?;
        let (source, serial) = key.value();
        if let Some((previous_source, last, _)) = &mut previous
            && previous_source == source
        {
            ensure!(
                last.checked_add(1) == Some(serial),
                "NRTMv3 journal has a serial gap for {source}"
            );
            *last = serial;
            continue;
        }
        if let Some((previous_source, last, committed)) = previous {
            ensure!(
                last == committed,
                "NRTMv3 journal does not end at the committed serial for {previous_source}"
            );
        }
        let committed = publication_serial(read, source)?
            .context("NRTMv3 journal has no corresponding source serial")?;
        ensure!(
            serial > committed.saturating_sub(NRTM3_RETAINED_OPERATIONS),
            "NRTMv3 journal exceeds retention for {source}"
        );
        previous = Some((source.to_owned(), serial, committed));
    }
    if let Some((source, last, committed)) = previous {
        ensure!(
            last == committed,
            "NRTMv3 journal does not end at the committed serial for {source}"
        );
    }
    Ok(())
}

struct WriteIndexes<'txn> {
    updated: object_times::Writer<'txn>,
    changes: crate::sets::cache::Changes,
    exact: WriteMulti<'txn, ExactKey>,
    origins: WriteMulti<'txn, IdentityKey>,
    prefixes: WriteTable<'txn, PrefixIndexKey, ()>,
    inverse: WriteTable<'txn, InverseKey, ()>,
    inetnum_cover: WriteTable<'txn, CoverIndexKey, ()>,
    as_block_cover: WriteTable<'txn, CoverIndexKey, ()>,
    class_counts: Table<'txn, ExactKey, u64>,
}

impl<'txn> WriteIndexes<'txn> {
    fn open(write: &'txn WriteTransaction) -> Result<Self> {
        Ok(Self {
            updated: object_times::Writer::new(write),
            changes: Default::default(),
            exact: WriteMulti::open(write, EXACT)?,
            origins: WriteMulti::open(write, ORIGINS)?,
            prefixes: WriteTable::open(write, PREFIXES)?,
            inverse: WriteTable::open(write, INVERSE)?,
            inetnum_cover: WriteTable::open(write, INETNUM_COVER)?,
            as_block_cover: WriteTable::open(write, AS_BLOCK_COVER)?,
            class_counts: write.open_table(CLASS_COUNTS)?,
        })
    }

    #[cfg(test)]
    fn has_strong_reference(&self, source: &str, class: &str, key: &str) -> Result<bool> {
        self.has_strong_reference_excluding(source, class, key, &HashSet::new())
    }

    fn has_strong_reference_excluding(
        &self,
        source: &str,
        class: &str,
        key: &str,
        deleted: &HashSet<(&str, &str)>,
    ) -> Result<bool> {
        let fields: &[&str] = match class {
            "mntner" => &["mnt-by"],
            "person" | "role" => &["admin-c", "tech-c", "zone-c"],
            _ => &[],
        };
        let end = format!("{key}\0");
        for &field in fields {
            let lower = (source, field, key, "", "");
            let upper = (source, field, end.as_str(), "", "");
            // Each field has at most one index entry per referring identity.
            // After the batch's deletions and self-reference, the next entry
            // must reject the operation. The caller bounds batches to 32.
            for entry in self.inverse.range(lower..upper)?.take(deleted.len() + 2) {
                let (identity, _) = entry?;
                let (_, _, _, referring_class, referring_key) = identity.value();
                if (referring_class, referring_key) != (class, key)
                    && !deleted.contains(&(referring_class, referring_key))
                {
                    return Ok(true);
                }
            }
        }
        Ok(false)
    }

    fn allocation_parent(
        &self,
        records: &ObjectWriteTable<'_>,
        object: &Object,
    ) -> Result<Option<Object>> {
        if object.class != "aut-num" {
            return self.route_parent(records, object);
        }
        let source = object.source.as_str();
        let asn = stored_asn(&object.key)?;
        let Some(key) = narrowest_cover_key(&self.as_block_cover, source, asn, 32, "AS-block")?
        else {
            return Ok(None);
        };
        let parent = read_object(records, source, "as-block", &key)?.ok_or(Corrupt(
            "AS-block cover index points to a missing allocation",
        ))?;
        Ok(Some(parent))
    }

    fn route_parent(
        &self,
        records: &ObjectWriteTable<'_>,
        route: &Object,
    ) -> Result<Option<Object>> {
        let source = route.source.as_str();
        let class = route.class.as_str();
        let (prefix, _) = route_index_parts(class, &route.key)?
            .context("parent lookup requires a route object")?;
        let prefix = RoutePrefix::parse(class, prefix)?;

        if class == "route" {
            if let Some(key) = narrowest_cover_key(
                &self.inetnum_cover,
                source,
                u32::try_from(prefix.network)?,
                prefix.length,
                "inetnum",
            )? {
                let parent = read_object(records, source, "inetnum", &key)?.ok_or(Corrupt(
                    "inetnum cover index points to a missing allocation",
                ))?;
                return Ok(Some(parent));
            }
        } else {
            for length in (0..=prefix.length).rev() {
                let network = Ipv6Addr::from(prefix.network_at(length));
                let key = format!("{network}/{length}").to_ascii_uppercase();
                if let Some(parent) = read_object(records, source, "inet6num", &key)? {
                    return Ok(Some(parent));
                }
            }
        }

        for length in (0..prefix.length).rev() {
            let network = prefix.network_at(length);
            let first = (source, class, network, length, 0);
            let last = (source, class, network, length, u32::MAX);
            let mut candidates = self.prefixes.range(first..=last)?;
            if let Some((entry, _)) = candidates.next().transpose()? {
                ensure!(
                    candidates.next().transpose()?.is_none(),
                    "ambiguous covering route parent"
                );
                let (_, _, network, length, origin) = entry.value();
                let key = route_key(class, network, length, origin)?;
                let parent = read_object(records, source, class, &key)?
                    .context("route prefix index points to a missing parent")?;
                return Ok(Some(parent));
            }
        }
        Ok(None)
    }

    fn insert(&mut self, object: &Object) -> Result<usize> {
        let skipped = self.insert_fields(object, None)?;
        self.increment_count(&object.source, &object.class, 1)?;
        Ok(skipped)
    }

    fn insert_fields(
        &mut self,
        object: &Object,
        prepared: Option<LookupAttributes>,
    ) -> Result<usize> {
        let source = object.source.as_str();
        let class = object.class.as_str();
        let key = object.key.as_str();
        self.changes.touch(class);
        ensure!(
            !self.exact.insert((source, key), class)?,
            "unexpected duplicate entry in the exact lookup index"
        );
        if let Some((prefix, origin)) = route_index_parts(class, key)? {
            ensure!(
                !self.origins.insert((source, class, origin), prefix)?,
                "unexpected duplicate entry in the route origin index"
            );
            ensure!(
                self.prefixes
                    .insert(prefix_index_key(source, class, prefix, origin)?, ())?
                    .is_none(),
                "unexpected duplicate entry in the route prefix index"
            );
        }
        if class == "inetnum" {
            for entry in inetnum_cover_keys(source, key)? {
                ensure!(
                    self.inetnum_cover.insert(entry, ())?.is_none(),
                    "duplicate inetnum cover index entry"
                );
            }
        }
        if class == "as-block" {
            for entry in as_block_cover_keys(source, key)? {
                ensure!(
                    self.as_block_cover.insert(entry, ())?.is_none(),
                    "duplicate AS-block cover index entry"
                );
            }
        }
        let attributes = match prepared {
            Some(attributes) => attributes,
            None => object.lookup_attributes().map_err(anyhow::Error::msg)?,
        };
        for (field, value) in attributes.inverse_entries() {
            self.inverse
                .insert((source, field, value.as_ref(), class, key), ())?;
        }
        self.updated.upsert((source, class, key))?;
        Ok(attributes.skipped_invalid_values)
    }

    fn flush_counts(&mut self, source: &str, counts: &mut HashMap<String, u64>) -> Result<()> {
        for (class, amount) in counts.drain() {
            self.increment_count(source, &class, amount)?;
        }
        Ok(())
    }

    fn increment_count(&mut self, source: &str, class: &str, amount: u64) -> Result<()> {
        let count = self
            .class_counts
            .get((source, class))?
            .map_or(0, |value| value.value());
        self.class_counts.insert(
            (source, class),
            count.checked_add(amount).context("object count overflow")?,
        )?;
        Ok(())
    }

    fn remove(&mut self, (source, class, key): Identity<'_>, text: &str) -> Result<()> {
        self.changes.touch(class);
        ensure!(
            self.exact.remove((source, key), class)?,
            "object is missing from the exact lookup index"
        );
        if let Some((prefix, origin)) = route_index_parts(class, key)? {
            ensure!(
                self.origins.remove((source, class, origin), prefix)?,
                "object is missing from the route origin index"
            );
            ensure!(
                self.prefixes
                    .remove(prefix_index_key(source, class, prefix, origin)?)?
                    .is_some(),
                "object is missing from the route prefix index"
            );
        }
        if class == "inetnum" {
            for entry in inetnum_cover_keys(source, key)? {
                ensure!(
                    self.inetnum_cover.remove(entry)?.is_some(),
                    "object is missing from the inetnum cover index"
                );
            }
        }
        if class == "as-block" {
            for entry in as_block_cover_keys(source, key)? {
                ensure!(
                    self.as_block_cover.remove(entry)?.is_some(),
                    "object is missing from the AS-block cover index"
                );
            }
        }
        let attributes = lookup_attributes(class, text).map_err(anyhow::Error::msg)?;
        for (field, value) in attributes.inverse_entries().collect::<HashSet<_>>() {
            ensure!(
                self.inverse
                    .remove((source, field, value.as_ref(), class, key))?
                    .is_some(),
                "object is missing from the inverse lookup index"
            );
        }
        let count = self
            .class_counts
            .get((source, class))?
            .context("missing object class count")?
            .value();
        ensure!(count > 0, "invalid zero object class count");
        if count == 1 {
            self.class_counts.remove((source, class))?;
        } else {
            self.class_counts.insert((source, class), count - 1)?;
        }
        Ok(())
    }
}

fn narrowest_cover_key(
    table: &WriteTable<'_, CoverIndexKey, ()>,
    source: &str,
    address: u32,
    query_length: u8,
    allocation_class: &str,
) -> Result<Option<String>> {
    let mut best = None::<(u32, String)>;
    let mut tied = false;
    for length in (0..=query_length).rev() {
        let mask = u32::MAX.checked_shl(u32::from(32 - length)).unwrap_or(0);
        let network = address & mask;
        let first = (source, network, length, 0, "");
        let last = (source, network, length + 1, 0, "");
        // A query contained by an allocation fits in one of its maximal
        // aligned blocks. Each block's candidates sort by allocation size.
        for entry in table.range(first..last)?.take(2) {
            let (key, _) = entry?;
            let (_, _, _, size, object_key) = key.value();
            match best.as_ref().map(|(best_size, _)| size.cmp(best_size)) {
                None | Some(Ordering::Less) => {
                    best = Some((size, object_key.to_owned()));
                    tied = false;
                }
                Some(Ordering::Equal) => tied = true,
                Some(Ordering::Greater) => break,
            }
        }
    }
    ensure!(!tied, "ambiguous covering {allocation_class} parent");
    Ok(best.map(|(_, key)| key))
}

fn inetnum_cover_keys<'a>(
    source: &'a str,
    key: &'a str,
) -> Result<impl Iterator<Item = RangeCoverKey<'a>>> {
    let address_number = |value: &str| -> Result<u32> {
        let ip = value.split_once('/').map_or(value, |(ip, _)| ip);
        Ok(u32::from(
            ip.parse::<Ipv4Addr>()
                .context("invalid stored inetnum address")?,
        ))
    };
    let (first, last) = if let Some((first, last)) = key.split_once(" - ") {
        (address_number(first)?, address_number(last)?)
    } else if key.contains('/') {
        let prefix = RoutePrefix::parse("route", key)?;
        (
            u32::try_from(prefix.network)?,
            u32::try_from(prefix.network | prefix.host_mask(prefix.length))?,
        )
    } else {
        let address = address_number(key)?;
        (address, address)
    };
    range_cover_keys(source, key, first, last).context("invalid stored inetnum range")
}

fn stored_asn(value: &str) -> Result<u32> {
    let digits = value.strip_prefix("AS").context("invalid stored ASN key")?;
    ensure!(
        digits.bytes().all(|byte| byte.is_ascii_digit()),
        "invalid stored ASN key"
    );
    digits.parse().context("invalid stored ASN key")
}

fn as_block_cover_keys<'a>(
    source: &'a str,
    key: &'a str,
) -> Result<impl Iterator<Item = RangeCoverKey<'a>>> {
    let (first, last) = key
        .split_once(" - ")
        .context("invalid stored AS-block key")?;
    range_cover_keys(source, key, stored_asn(first)?, stored_asn(last)?)
        .context("invalid stored AS-block range")
}

fn range_cover_keys<'a>(
    source: &'a str,
    key: &'a str,
    first: u32,
    last: u32,
) -> Result<impl Iterator<Item = RangeCoverKey<'a>>> {
    let size = last
        .checked_sub(first)
        .context("reversed allocation range")?;
    let mut next = u64::from(first);
    let end = u64::from(last);
    Ok(std::iter::from_fn(move || {
        if next > end {
            return None;
        }
        let network = next as u32;
        let host_bits = network.trailing_zeros().min((end - next + 1).ilog2());
        next += 1_u64 << host_bits;
        Some((source, network, (32 - host_bits) as u8, size, key))
    }))
}

fn upsert_object(
    records: &mut ObjectWriteTable<'_>,
    indexes: &mut WriteIndexes<'_>,
    identity: Identity<'_>,
    object: &Object,
) -> Result<(bool, usize)> {
    let previous = records.insert(identity, object.text.as_str())?;
    if let Some(text) = &previous {
        indexes.remove(identity, text.value())?;
    }
    Ok((previous.is_some(), indexes.insert(object)?))
}

fn clear_source_objects(
    records: &mut ObjectWriteTable<'_>,
    indexes: &mut WriteIndexes<'_>,
    source: &str,
    active: impl Fn() -> bool,
) -> Result<()> {
    // Appending the smallest character gives the exclusive end of this source's range.
    let next_source = format!("{source}\0");
    let WriteTable::Native(records) = records else {
        ensure!(active(), "source replacement cancelled");
        records.clear(source)?;
        indexes.exact.clear(source)?;
        indexes.origins.clear(source)?;
        indexes.prefixes.clear(source)?;
        indexes.inverse.clear(source)?;
        indexes.inetnum_cover.clear(source)?;
        indexes.as_block_cover.clear(source)?;
        indexes
            .class_counts
            .retain_in((source, "")..(next_source.as_str(), ""), |_, _| false)?;
        indexes.updated.clear_source(source)?;
        indexes.changes.touch("as-set");
        indexes.changes.touch("route");
        ensure!(active(), "source replacement cancelled");
        return Ok(());
    };
    let old_records = records
        .extract_from_if((source, "", "")..(next_source.as_str(), "", ""), |_, _| {
            true
        })?;
    for entry in old_records {
        ensure!(active(), "source replacement cancelled");
        let (identity, text) = entry?;
        indexes.remove(identity.value(), text.value())?;
        indexes.updated.remove(identity.value())?;
    }
    Ok(())
}

fn insert_snapshot_object(
    records: &mut ObjectWriteTable<'_>,
    indexes: &mut WriteIndexes<'_>,
    source: &str,
    object: &Object,
) -> Result<usize> {
    insert_snapshot_record(records, source, object)?;
    indexes.insert(object)
}

fn insert_snapshot_record(
    records: &mut ObjectWriteTable<'_>,
    source: &str,
    object: &Object,
) -> Result<()> {
    let identity = validate_identity(source, object)?;
    let (_, class, key) = identity;
    ensure!(
        records.insert(identity, object.text.as_str())?.is_none(),
        "duplicate {class} object {key} in {source}"
    );
    Ok(())
}

fn delete_object(
    records: &mut ObjectWriteTable<'_>,
    indexes: &mut WriteIndexes<'_>,
    identity: Identity<'_>,
) -> Result<bool> {
    let Some(previous) = records.remove(identity)? else {
        return Ok(false);
    };
    indexes.remove(identity, previous.value())?;
    indexes.updated.remove(identity)?;
    Ok(true)
}

fn canonical_source(source: &str) -> Result<String> {
    ensure!(
        !source.is_empty() && !source.contains('\0'),
        "invalid source name"
    );
    Ok(source.to_ascii_uppercase())
}

fn validate_identity<'a>(source: &str, object: &'a Object) -> Result<Identity<'a>> {
    ensure!(
        object.source == source,
        "object source does not match {source}"
    );
    ensure!(
        !object.class.is_empty() && !object.key.is_empty(),
        "empty object identity"
    );
    Ok((&object.source, &object.class, &object.key))
}

fn protected_name((source, class, key): Identity<'_>) -> Option<Identity<'_>> {
    let category = match class {
        "person" | "role" => "contact",
        "mntner" => "mntner",
        _ => return None,
    };
    Some((source, category, key))
}

fn warn_skipped_lookup_values(source: &str, skipped_lookup_values: usize) {
    if skipped_lookup_values != 0 {
        tracing::warn!(%source, skipped_lookup_values, "retained malformed lookup attribute values in stored object text without indexing them");
    }
}

#[derive(Clone, Copy)]
struct RoutePrefix {
    network: u128,
    length: u8,
    width: u8,
}

impl RoutePrefix {
    fn parse(class: &str, prefix: &str) -> Result<Self> {
        let (address, length) = prefix.split_once('/').context("invalid route prefix")?;
        let length: u8 = length.parse().context("invalid route prefix length")?;
        let (network, width) = match class {
            "route" => (u128::from(u32::from(address.parse::<Ipv4Addr>()?)), 32),
            "route6" => (u128::from(address.parse::<Ipv6Addr>()?), 128),
            _ => anyhow::bail!("invalid route class"),
        };
        ensure!(length <= width, "invalid route prefix length");
        let route = Self {
            network,
            length,
            width,
        };
        ensure!(
            route.network_at(length) == network,
            "route prefix contains host bits"
        );
        Ok(route)
    }

    fn host_mask(&self, length: u8) -> u128 {
        u128::MAX
            .checked_shr(u32::from(128 - (self.width - length)))
            .unwrap_or(0)
    }

    fn network_at(&self, length: u8) -> u128 {
        self.network & !self.host_mask(length)
    }

    /// The longest containing length at which the address is still `network`.
    fn last_length_at(&self, network: u128) -> u8 {
        let rest = (self.network ^ network) << (128 - self.width);
        self.length.min(rest.leading_zeros() as u8)
    }
}

/// The indexed blocks which contain `block`, the most specific first.
///
/// An index ordered by network and length answers "what is the last block at or
/// before this one" with a single seek. If that block does not contain ours,
/// every containing block is at most as long as the part both have in common,
/// so the lengths in between need no seek of their own.
struct Enclosing {
    block: RoutePrefix,
    next: Option<u8>,
}

impl Enclosing {
    fn new(block: RoutePrefix) -> Self {
        let next = Some(block.length);
        Self { block, next }
    }

    fn find(
        &mut self,
        last: impl Fn(u128, u8) -> Result<Option<(u128, u8)>>,
    ) -> Result<Option<(u128, u8)>> {
        while let Some(length) = self.next {
            check_query_deadline()?;
            let network = self.block.network_at(length);
            let Some((found, bits)) = last(network, length)? else {
                self.next = None;
                break;
            };
            if bits <= length && found == self.block.network_at(bits) {
                self.next = bits.checked_sub(1);
                return Ok(Some((found, bits)));
            }
            let common = ((found ^ network) << (128 - self.block.width)).leading_zeros() as u8;
            self.next = length.checked_sub(1).map(|shorter| shorter.min(common));
        }
        Ok(None)
    }
}

fn inet6num_key(network: u128, length: u8) -> String {
    format!("{}/{length}", Ipv6Addr::from(network)).to_ascii_uppercase()
}

/// The lengths of the IPv6 allocations which contain `block`, shortest first.
///
/// These keys have text order, which no numeric seek can use. Yet cutting an
/// address at successive lengths gives few different addresses, and all keys
/// with one address are neighbours.
fn inet6num_lengths(
    records: &ReadTable<IdentityKey, &'static str>,
    source: &str,
    block: RoutePrefix,
) -> Result<Vec<u8>> {
    const CLASS: &str = "inet6num";
    let mut lengths = Vec::new();
    let any = records
        .range((source, CLASS, "")..(source, "inet6num\0", ""))?
        .next();
    if any.transpose()?.is_none() {
        // Most sources hold no allocations at all.
        return Ok(lengths);
    }
    let mut previous = None;
    for length in 0..=block.length {
        let network = block.network_at(length);
        if previous.replace(network) == Some(network) {
            continue;
        }
        check_query_deadline()?;
        let address = Ipv6Addr::from(network).to_string().to_ascii_uppercase();
        // The character after a slash is a zero.
        let (first, end) = (format!("{address}/"), format!("{address}0"));
        let last = block.last_length_at(network);
        for row in records.range((source, CLASS, first.as_str())..(source, CLASS, end.as_str()))? {
            let (identity, _) = row?;
            let found = identity.value().2[first.len()..].parse::<u8>()?;
            if (length..=last).contains(&found) {
                lengths.push(found);
            }
        }
    }
    lengths.sort_unstable();
    Ok(lengths)
}

fn prefix_index_key<'a>(
    source: &'a str,
    class: &'a str,
    prefix: &str,
    origin: &str,
) -> Result<PrefixKey<'a>> {
    let prefix = RoutePrefix::parse(class, prefix)?;
    let origin = origin
        .strip_prefix("AS")
        .context("invalid route origin")?
        .parse()?;
    Ok((source, class, prefix.network, prefix.length, origin))
}

fn route_key(class: &str, network: u128, length: u8, origin: u32) -> Result<String> {
    match class {
        "route" => Ok(format!(
            "{}/{length}AS{origin}",
            Ipv4Addr::from(u32::try_from(network)?)
        )),
        "route6" => {
            Ok(format!("{}/{length}AS{origin}", Ipv6Addr::from(network)).to_ascii_uppercase())
        }
        _ => anyhow::bail!("invalid route class in prefix index"),
    }
}

fn route_index_parts<'a>(class: &str, key: &'a str) -> Result<Option<(&'a str, &'a str)>> {
    if !matches!(class, "route" | "route6") {
        return Ok(None);
    }
    let (prefix, asn) = key.rsplit_once("AS").context("invalid stored route key")?;
    ensure!(
        !prefix.is_empty() && !asn.is_empty() && asn.bytes().all(|byte| byte.is_ascii_digit()),
        "invalid stored route key"
    );
    Ok(Some((prefix, &key[prefix.len()..])))
}

/// Bound raw object text and owned identities before public query materialization.
/// Stored snapshot records can be much larger than the public response budget.
pub(crate) const MAX_QUERY_OBJECT_BYTES: usize = 2 * 1024 * 1024;

/// Exact metadata queries still pay the full stored-record byte budget.
/// Identity-only projections never copy potentially sensitive RPSL text.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum ExactFields {
    Complete,
    Identity,
}

/// Bound typed lookup extraction before allocating member vectors. Large
/// irrelevant remarks are cheap, but millions of repeated members are not.
pub(crate) fn bound_set_lookup_values(text: &str) -> Result<()> {
    let mut remaining = crate::sets::MAX_RESULTS;
    let mut lookup_field = false;
    for line in text.lines() {
        check_query_deadline()?;
        if line.starts_with(['#', '%']) {
            continue;
        }
        let value = if line.starts_with([' ', '\t', '+']) {
            &line[1..]
        } else if let Some((name, value)) = line.split_once(':') {
            lookup_field = crate::rpsl::inverse_field_name(name).is_some();
            value
        } else {
            lookup_field = false;
            continue;
        };
        if lookup_field && !value.trim().is_empty() {
            let count = value.bytes().filter(|&byte| byte == b',').count() + 1;
            remaining = remaining
                .checked_sub(count)
                .ok_or(QueryMaterializationLimit)?;
        }
    }
    Ok(())
}

#[derive(Debug)]
pub(crate) struct QueryMaterializationLimit;

impl std::fmt::Display for QueryMaterializationLimit {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("query object byte limit exceeded")
    }
}

impl std::error::Error for QueryMaterializationLimit {}

fn charge_query_object(
    source: &str,
    class: &str,
    key: &str,
    text_bytes: usize,
    remaining_bytes: &mut usize,
) -> Result<()> {
    // Do not clone any record content until every owned string fits. A failure
    // aborts the whole lookup rather than returning a truncated object list.
    let bytes = text_bytes
        .checked_add(source.len())
        .and_then(|bytes| bytes.checked_add(class.len()))
        .and_then(|bytes| bytes.checked_add(key.len()))
        .ok_or(QueryMaterializationLimit)?;
    *remaining_bytes = remaining_bytes
        .checked_sub(bytes)
        .ok_or(QueryMaterializationLimit)?;
    charge_reply(1, bytes + replies::ROW_BYTES)
}

/// A WHOIS reply has copied this object and is about to drop it.
pub(crate) fn refund_query_object(object: &Object) {
    let bytes = object.source.len() + object.class.len() + object.key.len() + object.text.len();
    replies::refund(bytes + replies::ROW_BYTES);
}

fn materialize_query_object(
    source: &str,
    class: &str,
    key: &str,
    text: &str,
    remaining_bytes: &mut usize,
    fields: ExactFields,
) -> Result<Object> {
    charge_query_object(source, class, key, text.len(), remaining_bytes)?;
    Ok(Object {
        source: source.to_owned(),
        class: class.to_owned(),
        key: key.to_owned(),
        text: match fields {
            ExactFields::Complete => text.to_owned(),
            ExactFields::Identity => String::new(),
        },
    })
}

fn read_visible_object(
    records: &impl ObjectLookup,
    source: &str,
    class: &str,
    key: &str,
    remaining_bytes: &mut usize,
    visibility: &crate::rov_filter::Visibility,
    fields: ExactFields,
) -> Result<Option<Object>> {
    let Some(text) = records.text_at((source, class, key))? else {
        return Ok(None);
    };
    if !visibility.object_at(source, class, key)? {
        return Ok(None);
    }
    materialize_query_object(source, class, key, text.value(), remaining_bytes, fields).map(Some)
}

pub(crate) fn read_query_object(
    records: &impl ObjectLookup,
    source: &str,
    class: &str,
    key: &str,
    remaining_bytes: &mut usize,
) -> Result<Option<Object>> {
    read_visible_object(
        records,
        source,
        class,
        key,
        remaining_bytes,
        &Default::default(),
        ExactFields::Complete,
    )
}

fn read_object(
    records: &impl ObjectLookup,
    source: &str,
    class: &str,
    key: &str,
) -> Result<Option<Object>> {
    Ok(records.text_at((source, class, key))?.map(|text| Object {
        source: source.to_owned(),
        class: class.to_owned(),
        key: key.to_owned(),
        text: text.value().to_owned(),
    }))
}

#[cfg(test)]
mod tests {
    use std::{
        env, fs,
        path::PathBuf,
        process::{Child, Command},
        thread,
        time::{Duration, Instant},
    };

    use super::*;

    const CRASH_TEST_DATABASE: &str = "RUST_IRRD_CRASH_TEST_DATABASE";
    const CRASH_TEST_READY: &[u8] = b"replacement in progress\n";

    #[test]
    fn query_views_are_registry_bound_and_restore_nested_and_panicking_scopes() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let first = Store::open(&directory.path().join("first.redb"))?;
        let second = Store::open(&directory.path().join("second.redb"))?;
        let one = first.query_view()?;
        let two = second.query_view()?;
        one.run(|| -> Result<()> {
            assert!(first.active_query_view_lifetime().is_some());
            assert!(
                second
                    .object_count()
                    .unwrap_err()
                    .to_string()
                    .contains("different registry")
            );
            two.run(|| -> Result<()> {
                assert_eq!(second.object_count()?, 0);
                assert!(first.object_count().is_err());
                Ok(())
            })?;
            assert_eq!(first.object_count()?, 0);
            Ok(())
        })?;
        assert!(first.active_query_view_lifetime().is_none());
        let panic = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            one.run(|| panic!("synthetic calculation panic"));
        }));
        assert!(panic.is_err());
        assert!(first.active_query_view_lifetime().is_none());
        assert_eq!(second.object_count()?, 0);
        Ok(())
    }

    #[test]
    fn query_view_keeps_indexes_metadata_exports_and_recursive_results_on_one_commit() -> Result<()>
    {
        let directory = tempfile::tempdir()?;
        let store = Store::open(&directory.path().join("registry.redb"))?;
        let object = |text: &str| crate::rpsl::parse(text).map_err(anyhow::Error::msg);
        let old_root = object("as-set: AS-ROOT\nmembers: AS64496\nsource: TEST\n")?;
        let old_route = object("route: 192.0.2.0/24\norigin: AS64496\nsource: TEST\n")?;
        store.replace_source("TEST", [Ok(old_root), Ok(old_route.clone())])?;
        let view = store.query_view()?;
        let initial_counts = store.class_counts()?;
        let mut initial_export = Vec::new();
        store.export_public_source("TEST", &mut initial_export)?;
        let new_route = object("route: 198.51.100.0/24\norigin: AS64497\nsource: TEST\n")?;
        let new_root = object("as-set: AS-ROOT\nmembers: AS64497\nsource: TEST\n")?;
        let person = object("person: Synthetic Person\nnic-hdl: TEST-PERSON\nsource: TEST\n")?;
        store.apply_nrtm3(
            "TEST",
            (1, 4),
            Some(0),
            [
                Ok(Operation {
                    kind: Kind::Delete,
                    serial: 1,
                    object: old_route,
                }),
                Ok(Operation {
                    kind: Kind::Add,
                    serial: 2,
                    object: new_route,
                }),
                Ok(Operation {
                    kind: Kind::Add,
                    serial: 3,
                    object: new_root,
                }),
                Ok(Operation {
                    kind: Kind::Add,
                    serial: 4,
                    object: person,
                }),
            ],
        )?;
        // The writer committed while the old read transaction was still
        // pinned. Every nested read must remain on that same prior version.
        view.run(|| -> Result<()> {
            let sources = ["TEST".into()];
            assert_eq!(store.object_count()?, 2);
            assert_eq!(store.class_counts()?, initial_counts);
            assert_eq!(store.source_serial("TEST")?, None);
            assert_eq!(store.nrtm3_journal_bounds("TEST")?, None);
            assert!(store.object_keys("TEST", "person", None, 8)?.0.is_empty());
            assert_eq!(
                crate::sets::routes_for_as_set(&store, &sources, "AS-ROOT", None, &[])?,
                ["192.0.2.0/24"]
            );
            let mut export = Vec::new();
            store.export_public_source("TEST", &mut export)?;
            assert_eq!(export, initial_export);
            Ok(())
        })?;
        let fresh = store.query_view()?;
        fresh.run(|| -> Result<()> {
            assert_eq!(store.object_count()?, 3);
            assert_eq!(store.source_serial("TEST")?, Some(4));
            assert_eq!(store.nrtm3_journal_bounds("TEST")?, Some((1, 4)));
            assert_eq!(
                crate::sets::routes_for_as_set(&store, &["TEST".into()], "AS-ROOT", None, &[])?,
                ["198.51.100.0/24"]
            );
            Ok(())
        })?;
        Ok(())
    }

    #[test]
    fn oversized_query_lease_survives_workers_and_is_shared_by_request() -> Result<()> {
        let first = QueryControl::new(Duration::from_secs(60));
        let first_lease = first.run(acquire_heavy_query)?;
        let another_field = first.run(acquire_heavy_query)?;
        assert!(Arc::ptr_eq(&first_lease, &another_field));
        let contender = QueryControl::new(Duration::from_secs(60));
        assert!(contender.run(acquire_heavy_query).is_err());
        drop(first_lease);
        drop(another_field);
        // The request owner still protects serialization / slow-reader output.
        assert!(contender.run(acquire_heavy_query).is_err());
        drop(first);
        let recovered = contender.run(acquire_heavy_query)?;
        drop(recovered);
        drop(contender);
        // A WHOIS reply has given the lease back before it is sent.
        let whois = QueryControl::with_objects(
            Duration::from_secs(60),
            crate::config::WhoisConfig::default().max_object_bytes,
            &Default::default(),
            std::net::IpAddr::from([127, 0, 0, 1]),
        );
        drop(whois.run(acquire_heavy_query)?);
        assert!(whois.holds_capacity());
        whois.run(|| settle_reply(1024 * 1024))?;
        drop(QueryControl::new(Duration::from_secs(60)).run(acquire_heavy_query)?);
        Ok(())
    }

    #[test]
    fn a_metered_lookup_keeps_its_reply_reserved_and_passes_the_lease_on() -> Result<()> {
        const MIB: usize = 1024 * 1024;
        let directory = tempfile::tempdir()?;
        let store = Store::open(&directory.path().join("budget.redb"))?
            .with_replies(Replies::new(48 * MIB, None));
        store.replace_source(
            "TEST",
            (0..3).map(|index| {
                crate::rpsl::parse_snapshot(&format!(
                    "aut-num: AS{}\nmnt-by: BIG-MNT\nremarks: {}\nsource: TEST\n",
                    64496 + index,
                    "x".repeat(7 * MIB)
                ))
                .map_err(anyhow::Error::msg)
            }),
        )?;
        let sources = [String::from("TEST")];
        let search = |bytes| {
            let control = QueryControl::with_objects(
                Duration::from_secs(60),
                bytes,
                &store.replies,
                std::net::IpAddr::from([127, 0, 0, 1]),
            );
            let result = control.run(|| store.inverse("mnt-by", "BIG-MNT", &sources, 11));
            (result, control)
        };
        let (rows, control) = search(15 * MIB);
        assert!(rows.unwrap_err().is::<QueryMaterializationLimit>());
        drop(control);
        let (rows, first) = search(64 * MIB);
        assert_eq!(rows?.len(), 3);
        assert_eq!(store.replies.used(), 22 * MIB);
        let (_, second) = search(64 * MIB);
        // The third would pass the pool, until a reply has been delivered.
        assert!(search(64 * MIB).0.unwrap_err().is::<HeavyQueryBusy>());
        assert_eq!(store.replies.used(), 44 * MIB);
        drop(second);
        assert!(search(64 * MIB).0.is_ok());
        assert!(first.holds_capacity());
        first.run(|| settle_reply(21 * MIB))?;
        assert_eq!(store.replies.used(), 21 * MIB);
        first.run(|| settle_reply(1000))?;
        assert!(!first.holds_capacity());
        assert_eq!(store.replies.used(), 0);
        Ok(())
    }

    #[test]
    fn set_lookup_preflight_bounds_duplicate_tokens_before_extraction() -> Result<()> {
        let repeated = "AS1,".repeat(crate::sets::MAX_RESULTS);
        let error = bound_set_lookup_values(&format!("as-set: AS-BIG\nmembers: {repeated}AS1\n"))
            .unwrap_err();
        assert!(error.is::<QueryMaterializationLimit>());
        bound_set_lookup_values(&format!(
            "as-set: AS-SMALL\nmembers: AS1\nremarks: {}\n",
            "x".repeat(MAX_QUERY_OBJECT_BYTES + 1)
        ))?;
        Ok(())
    }

    #[test]
    fn cancelled_index_scan_stops_before_next_row_and_restores_worker_context() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let store = Store::open(&directory.path().join("cancel.redb"))?;
        store.replace_source(
            "TEST",
            ["192.0.2.0/24", "198.51.100.0/24"]
                .into_iter()
                .map(|prefix| {
                    crate::rpsl::parse(&format!("route: {prefix}\norigin: AS64496\nsource: TEST\n"))
                        .map_err(anyhow::Error::msg)
                }),
        )?;
        let control = QueryControl::new(Duration::from_secs(10));
        let cancel = control.cancel_on_drop();
        let (ready, started) = std::sync::mpsc::channel();
        let (resume, resumed) = std::sync::mpsc::channel();
        let worker = thread::spawn(move || {
            let mut visited = 0;
            let result = control.run(|| {
                store.visit_origin_prefixes("route", "AS64496", &["TEST".into()], |_| {
                    visited += 1;
                    if visited == 1 {
                        ready.send(())?;
                        resumed.recv()?;
                    }
                    Ok(())
                })
            });
            (result, visited, check_query_deadline().is_ok())
        });
        started.recv_timeout(Duration::from_secs(2))?;
        drop(cancel);
        resume.send(())?;
        let (result, visited, restored) = worker.join().expect("query worker panicked");
        assert!(result.unwrap_err().is::<QueryDeadlineExceeded>());
        assert_eq!(visited, 1);
        assert!(restored);
        let expired = QueryControl::new(Duration::ZERO)
            .run(|| -> Result<()> { panic!("expired work must never start") });
        assert!(expired.unwrap_err().is::<QueryDeadlineExceeded>());
        Ok(())
    }

    struct CrashChild(Child);

    impl Drop for CrashChild {
        fn drop(&mut self) {
            if !matches!(self.0.try_wait(), Ok(Some(_))) {
                let _ = self.0.kill();
                let _ = self.0.wait();
            }
        }
    }

    fn object(source: &str, class: &str, key: &str) -> Object {
        Object {
            source: source.to_owned(),
            class: class.to_owned(),
            key: key.to_owned(),
            text: format!("{class}: {key}\nsource: {source}\n"),
        }
    }

    fn authoritative_contact(name: &str, key: &str) -> Result<Object> {
        crate::rpsl::parse(&format!(
            "person: {name}\naddress: Example Office\nphone: +1 555 0100\ne-mail: operator@example.net\nnic-hdl: {key}\nmnt-by: TEST-MNT\nsource: TEST\n"
        )).map_err(anyhow::Error::msg)
    }

    fn seed_authoritative_maintainer(store: &Store, password: &str) -> Result<()> {
        let hash = bcrypt::hash(password, 4)?;
        let maintainer = crate::rpsl::parse(&format!(
            "mntner: TEST-MNT\nauth: BCRYPT-PW {hash}\nmnt-by: TEST-MNT\nsource: TEST\n"
        ))
        .map_err(anyhow::Error::msg)?;
        if store.source_local_serial("TEST")?.is_some() {
            store.replace_authoritative_source("TEST", [Ok(maintainer)], None)?;
        } else {
            store.replace_source("TEST", [Ok(maintainer)])?;
        }
        Ok(())
    }

    #[tokio::test]
    async fn service_write_guards_are_bound_to_the_registry_and_not_reacquired() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let store = Store::open(&dir.path().join("one.redb"))?;
        let other = Store::open(&dir.path().join("two.redb"))?;
        store.replace_source("TEST", [Ok(object("TEST", "aut-num", "AS64496"))])?;
        let classes = HashSet::from([String::from("aut-num")]);
        let guard = Arc::clone(store.query_gate()).write_owned().await;
        // These must return immediately using the already held gate. Trying to
        // acquire a second write lock would deadlock the service worker.
        store.confirm_mirror_base_with_guard("TEST", 10, &classes, &guard)?;
        assert_eq!(
            store.apply_nrtm3_filtered_with_guard(
                "TEST",
                (11, 11),
                None,
                [Ok(Operation {
                    kind: Kind::Add,
                    serial: 11,
                    object: object("TEST", "aut-num", "AS64497")
                })],
                Some(&classes),
                &guard,
            )?,
            11
        );
        for error in [
            other
                .confirm_mirror_base_with_guard("TEST", 10, &classes, &guard)
                .unwrap_err(),
            other
                .apply_nrtm3_filtered_with_guard("TEST", (11, 11), None, [], Some(&classes), &guard)
                .unwrap_err(),
            other
                .apply_authoritative_report_with_guard("TEST", vec![], &[], &guard)
                .unwrap_err(),
        ] {
            assert!(error.to_string().contains("different registry"));
        }
        drop(guard);
        assert_eq!(store.source_serial("TEST")?, Some(11));
        assert_eq!(store.verify()?, 2);
        assert_eq!(other.verify()?, 0);
        Ok(())
    }

    #[test]
    fn public_queries_bound_large_record_materialization_without_changing_storage() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let store = Store::open(&dir.path().join("bounded.redb"))?;
        let text = format!(
            "route: 192.0.2.0/24\norigin: AS64496\nmnt-by: TEST-MNT\nremarks: {}\nsource: TEST\n",
            "x".repeat(MAX_QUERY_OBJECT_BYTES),
        );
        let object = crate::rpsl::parse_snapshot(&text).map_err(anyhow::Error::msg)?;
        let key = object.key.clone();
        store.replace_source("TEST", [Ok(object)])?;
        let sources = [String::from("TEST")];
        let limit = |error: anyhow::Error| assert!(error.is::<QueryMaterializationLimit>());
        limit(store.first("route", &key, &sources).unwrap_err());
        limit(store.exact(&key, &sources, 17).unwrap_err());
        limit(store.exact_objects(&[key], &sources, &[], 17).unwrap_err());
        limit(
            store
                .inverse("mnt-by", "TEST-MNT", &sources, 129)
                .unwrap_err(),
        );
        limit(
            store
                .inverse("origin", "AS64496", &sources, 17)
                .unwrap_err(),
        );
        limit(
            store
                .routes_at_prefix("route", "192.0.2.0/24", &sources, 17)
                .unwrap_err(),
        );
        limit(
            store
                .routes_matching_prefix(
                    "route",
                    "192.0.2.0/25",
                    PrefixMatch::AllCovering,
                    &sources,
                    17,
                )
                .unwrap_err(),
        );
        // Mirror/import, verification and offline public/raw exports keep the
        // full snapshot record despite its public query materialization limit.
        assert_eq!(store.verify()?, 1);
        let mut output = Vec::new();
        assert_eq!(store.export_public_source("TEST", &mut output)?, (1, None));
        assert_eq!(output, format!("{text}\n").as_bytes());
        Ok(())
    }

    fn check_writable_stores(check: impl Fn(&Store) -> Result<()>) -> Result<()> {
        let dir = tempfile::tempdir()?;
        check(&Store::open(&dir.path().join("native.redb"))?)?;
        check(&Store::open_compact(&dir.path().join("compact.redb"))?)
    }

    #[test]
    fn query_materialization_budget_is_shared_across_sources_and_records() -> Result<()> {
        check_writable_stores(check_shared_query_budget)
    }

    fn check_shared_query_budget(store: &Store) -> Result<()> {
        for source in ["FIRST", "SECOND"] {
            let text = format!(
                "route: 192.0.2.0/24\norigin: AS64496\nmnt-by: TEST-MNT\nremarks: {}\nsource: {source}\n",
                "x".repeat(MAX_QUERY_OBJECT_BYTES / 2)
            );
            store.replace_source(
                source,
                [crate::rpsl::parse_snapshot(&text).map_err(anyhow::Error::msg)],
            )?;
        }
        let sources = [String::from("FIRST"), String::from("SECOND")];
        assert_eq!(store.exact("192.0.2.0/24AS64496", &sources, 1)?.len(), 1);
        assert_eq!(
            store
                .inverse("mnt-by", "TEST-MNT", &sources[..1], 129)?
                .len(),
            1
        );
        assert!(
            store
                .first("route", "192.0.2.0/24AS64496", &sources)?
                .is_some()
        );
        for result in [
            store.exact("192.0.2.0/24AS64496", &sources, 17),
            store.exact_objects(
                &["192.0.2.0/24AS64496".into()],
                &sources,
                &["route".into()],
                17,
            ),
            store.exact_object_fields(
                &["192.0.2.0/24AS64496".into()],
                &sources,
                &["route".into()],
                17,
                ExactFields::Identity,
            ),
            store.inverse("mnt-by", "TEST-MNT", &sources, 129),
            store.inverse("origin", "AS64496", &sources, 17),
            store.routes_at_prefix("route", "192.0.2.0/24", &sources, 17),
            store.routes_matching_prefix(
                "route",
                "192.0.2.0/25",
                PrefixMatch::ClosestCovering,
                &sources,
                17,
            ),
        ] {
            assert!(result.unwrap_err().is::<QueryMaterializationLimit>());
        }
        let origins = || store.origins_at_prefix("route", "192.0.2.0/24", &sources, 17);
        let view = store.query_view()?;
        for _ in 0..2 {
            assert!(
                view.run(origins)
                    .unwrap_err()
                    .is::<QueryMaterializationLimit>()
            );
        }
        assert_eq!(store.verify()?, 2);
        Ok(())
    }

    #[test]
    fn verification_rejects_corrupt_counts_at_every_group_boundary() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let store = Store::open(&dir.path().join("counts.redb"))?;
        store.replace_source(
            "ALPHA",
            [
                Ok(object("ALPHA", "as-set", "AS-A")),
                Ok(object("ALPHA", "as-set", "AS-B")),
                Ok(object("ALPHA", "aut-num", "AS64496")),
            ],
        )?;
        store.replace_source("OMEGA", [Ok(object("OMEGA", "aut-num", "AS64497"))])?;
        assert_eq!(store.verify()?, 4);
        // First, internal and final groups must all be counted independently.
        for (source, class) in [
            ("ALPHA", "as-set"),
            ("ALPHA", "aut-num"),
            ("OMEGA", "aut-num"),
        ] {
            let write = store.db.begin_write()?;
            let previous = write
                .open_table(CLASS_COUNTS)?
                .insert((source, class), 999)?
                .unwrap()
                .value();
            write.commit()?;
            assert!(
                store
                    .verify()
                    .unwrap_err()
                    .to_string()
                    .contains("object class counts")
            );
            let write = store.db.begin_write()?;
            write
                .open_table(CLASS_COUNTS)?
                .insert((source, class), previous)?;
            write.commit()?;
            assert_eq!(store.verify()?, 4);
        }
        let write = store.db.begin_write()?;
        write
            .open_table(CLASS_COUNTS)?
            .insert(("GHOST", "route"), 0)?;
        write.commit()?;
        assert!(
            store
                .verify()
                .unwrap_err()
                .to_string()
                .contains("object class counts")
        );
        Ok(())
    }

    #[test]
    fn class_counts_and_key_pages_follow_commits_rollbacks_and_legacy_upgrade() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("counts.redb");
        let store = Store::open(&path)?;
        store.replace_source(
            "TEST",
            [
                Ok(object("TEST", "as-set", "AS-A")),
                Ok(object("TEST", "as-set", "AS-B")),
                Ok(object("TEST", "route", "192.0.2.0/24AS64496")),
            ],
        )?;
        assert_eq!(store.class_counts()?["TEST"]["as-set"], 2);
        assert_eq!(
            store.object_keys("TEST", "as-set", None, 1)?,
            (vec![String::from("AS-A")], true)
        );
        assert_eq!(
            store.object_keys("TEST", "as-set", Some("AS-A"), 1)?,
            (vec![String::from("AS-B")], false)
        );
        let bad = [
            Ok(object("TEST", "as-set", "AS-C")),
            Err(anyhow::anyhow!("late fixture failure")),
        ];
        assert!(store.replace_source("TEST", bad).is_err());
        assert_eq!(store.class_counts()?["TEST"]["as-set"], 2);
        assert_eq!(store.verify()?, 3);
        let write = store.db.begin_write()?;
        write.delete_table(CLASS_COUNTS)?;
        write.commit()?;
        drop(store);
        let store = Store::open_for_service(&path)?;
        assert_eq!(store.class_counts()?["TEST"]["route"], 1);
        assert_eq!(store.verify()?, 3);
        store.replace_source("TEST", std::iter::empty())?;
        assert!(store.class_counts()?.is_empty());
        assert_eq!(store.verify()?, 0);
        Ok(())
    }

    #[test]
    fn authoritative_writes_require_auth_and_preserve_identity_audit_on_reopen() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("registry.redb");
        let store = Store::open(&path)?;
        let passwords = [String::from("fixture password")];
        let sources = [String::from("TEST")];
        seed_authoritative_maintainer(&store, &passwords[0])?;
        let original = authoritative_contact("Example Operator", "EO1-TEST")?;
        let updated = authoritative_contact("Second Operator", "EO1-TEST")?;

        assert!(
            store
                .apply_authoritative("TEST", vec![Change::Upsert(original.clone())], &[])
                .is_err()
        );
        assert!(store.exact("EO1-TEST", &sources, 1)?.is_empty());
        assert_eq!(
            store.apply_authoritative("test", vec![Change::Upsert(original)], &passwords)?,
            1
        );
        assert_eq!(
            store.apply_authoritative("TEST", vec![Change::Upsert(updated.clone())], &passwords)?,
            1
        );
        assert_eq!(
            store.exact("EO1-TEST", &sources, 1)?,
            std::slice::from_ref(&updated)
        );
        assert!(
            store
                .inverse("person", "Example Operator", &sources, 1)?
                .is_empty()
        );
        assert_eq!(
            store.inverse("person", "Second Operator", &sources, 1)?,
            std::slice::from_ref(&updated)
        );
        assert_eq!(
            store.apply_authoritative(
                "TEST",
                vec![Change::Delete(authoritative_contact(
                    "Untrusted Delete Text",
                    "EO1-TEST"
                )?)],
                &passwords,
            )?,
            1
        );
        drop(store);

        let store = Store::open_existing(&path)?;
        assert!(store.exact("EO1-TEST", &sources, 1)?.is_empty());
        assert_eq!(store.verify()?, 1);
        assert_eq!(store.source_serial("TEST")?, None);
        assert_eq!(store.source_local_serial("TEST")?, Some(3));
        assert_eq!(store.nrtm3_journal_bounds("TEST")?, Some((1, 3)));
        let (_, journal) = store.nrtm3_journal("TEST", 1, None, 3, 65536)?.unwrap();
        assert_eq!(
            journal.iter().map(|entry| entry.kind).collect::<Vec<_>>(),
            [Kind::Add, Kind::Add, Kind::Delete]
        );
        assert_eq!(journal[2].object.text, updated.text);
        let audit = store.source_history("TEST", 10)?;
        assert_eq!(audit.len(), 3);
        for (offset, (entry, action)) in
            audit.iter().zip(["delete", "update", "create"]).enumerate()
        {
            assert_eq!(entry.sequence, 3 - offset as u64);
            assert!(entry.timestamp_unix_seconds > 0);
            assert_eq!(
                (
                    entry.source.as_str(),
                    entry.class.as_str(),
                    entry.key.as_str(),
                    entry.action.as_str()
                ),
                ("TEST", "person", "EO1-TEST", action)
            );
        }
        assert_eq!(store.source_history("TEST", 2)?.len(), 2);
        assert!(store.source_history("OTHER", 10)?.is_empty());
        assert!(store.source_history("TEST", 1001).is_err());
        Ok(())
    }

    #[test]
    fn authoritative_write_rolls_back_audit_and_objects_on_late_index_failure() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let store = Store::open(&dir.path().join("registry.redb"))?;
        let passwords = [String::from("fixture password")];
        let sources = [String::from("TEST")];
        seed_authoritative_maintainer(&store, &passwords[0])?;
        let first = authoritative_contact("First Operator", "FO1-TEST")?;
        let second = authoritative_contact("Second Operator", "SO1-TEST")?;

        let write = store.db.begin_write()?;
        write
            .open_multimap_table(EXACT)?
            .insert(("TEST", "SO1-TEST"), "person")?;
        write.commit()?;
        let error = store
            .apply_authoritative(
                "TEST",
                vec![Change::Upsert(first.clone()), Change::Upsert(second)],
                &passwords,
            )
            .unwrap_err();
        assert!(
            error
                .to_string()
                .contains("duplicate entry in the exact lookup index")
        );
        assert!(store.exact("FO1-TEST", &sources, 1)?.is_empty());
        assert!(store.db.begin_read()?.open_table(AUTH_AUDIT)?.is_empty()?);
        assert_eq!(store.source_local_serial("TEST")?, None);
        assert_eq!(store.nrtm3_journal_bounds("TEST")?, None);

        // The NRTM guard runs within the same write transaction as the update.
        store.apply_nrtm3(
            "TEST",
            (1, 1),
            Some(0),
            [Ok(Operation {
                kind: Kind::Delete,
                serial: 1,
                object: object("TEST", "aut-num", "AS64496"),
            })],
        )?;
        let error = store
            .apply_authoritative("TEST", vec![Change::Upsert(first)], &passwords)
            .unwrap_err();
        assert!(error.to_string().contains("committed NRTM serial"));
        assert!(store.db.begin_read()?.open_table(AUTH_AUDIT)?.is_empty()?);
        Ok(())
    }

    #[test]
    fn authoritative_reference_probe_excludes_self_and_other_sources() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let store = Store::open(&dir.path().join("registry.redb"))?;
        seed_authoritative_maintainer(&store, "fixture password")?;
        let mut elsewhere = object("OTHER", "role", "RO1-OTHER");
        elsewhere
            .text
            .push_str("mnt-by: TEST-MNT\nadmin-c: EO1-TEST\n");
        store.replace_source("OTHER", [Ok(elsewhere)])?;
        {
            let write = store.db.begin_write()?;
            let indexes = WriteIndexes::open(&write)?;
            assert!(!indexes.has_strong_reference("TEST", "mntner", "TEST-MNT")?);
            assert!(!indexes.has_strong_reference("TEST", "person", "EO1-TEST")?);
        }
        let mut role = object("TEST", "role", "RO1-TEST");
        role.text.push_str("mnt-by: TEST-MNT\ntech-c: EO1-TEST\n");
        store.replace_source("TEST", [Ok(role)])?;
        let write = store.db.begin_write()?;
        let indexes = WriteIndexes::open(&write)?;
        assert!(indexes.has_strong_reference("TEST", "mntner", "TEST-MNT")?);
        assert!(indexes.has_strong_reference("TEST", "person", "EO1-TEST")?);
        Ok(())
    }

    #[test]
    fn authoritative_dangling_contacts_cannot_be_claimed_without_a_tombstone() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let store = Store::open(&dir.path().join("registry.redb"))?;
        let passwords = [String::from("fixture password")];
        let sources = [String::from("TEST")];
        seed_authoritative_maintainer(&store, &passwords[0])?;
        let maintainer = store.first("mntner", "TEST-MNT", &sources)?.unwrap();
        let dangling = crate::rpsl::parse(
            "domain: dangling.example\nadmin-c: ADMIN-TEST\ntech-c: TECH-TEST\nzone-c: ZONE-TEST\nmnt-by: TEST-MNT\nsource: TEST\n",
        ).map_err(anyhow::Error::msg)?;
        store.replace_source("TEST", [Ok(maintainer), Ok(dangling.clone())])?;
        for handle in ["ADMIN-TEST", "TECH-TEST", "ZONE-TEST"] {
            for class in ["person", "role"] {
                let person = authoritative_contact("Claimed Contact", handle)?;
                let candidate =
                    crate::rpsl::parse(&person.text.replacen("person:", &format!("{class}:"), 1))
                        .map_err(anyhow::Error::msg)?;
                let error = store
                    .apply_authoritative("TEST", vec![Change::Upsert(candidate)], &passwords)
                    .unwrap_err();
                assert!(
                    error
                        .to_string()
                        .contains("protected by existing references")
                );
                assert!(store.first(class, handle, &sources)?.is_none());
            }
        }
        assert!(store.source_history("TEST", 10)?.is_empty());
        assert_eq!(store.source_local_serial("TEST")?, None);
        assert_eq!(store.nrtm3_journal_bounds("TEST")?, None);
        // Cross-source references do not reserve a local contact name.
        let elsewhere = crate::rpsl::parse(
            &dangling
                .text
                .replace("source: TEST", "source: OTHER")
                .replace("ADMIN-TEST", "ELSE-TEST"),
        )
        .map_err(anyhow::Error::msg)?;
        store.replace_source("OTHER", [Ok(elsewhere)])?;
        store.apply_authoritative(
            "TEST",
            vec![Change::Upsert(authoritative_contact(
                "Local Contact",
                "ELSE-TEST",
            )?)],
            &passwords,
        )?;
        assert_eq!(store.verify()?, 4);
        Ok(())
    }

    #[test]
    fn authoritative_batch_deletions_ignore_only_deleted_same_source_referrers() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let store = Store::open(&dir.path().join("registry.redb"))?;
        let passwords = [String::from("fixture password")];
        let sources = [String::from("TEST")];
        seed_authoritative_maintainer(&store, &passwords[0])?;
        let maintainer = store.first("mntner", "TEST-MNT", &sources)?.unwrap();
        let contact = authoritative_contact("Existing Contact", "CONTACT-TEST")?;
        let domain = crate::rpsl::parse("domain: batch.example\nadmin-c: CONTACT-TEST\ntech-c: CONTACT-TEST\nzone-c: CONTACT-TEST\nmnt-by: TEST-MNT\nsource: TEST\n")
            .map_err(anyhow::Error::msg)?;
        let extra = crate::rpsl::parse(&domain.text.replace("batch.example", "remaining.example"))
            .map_err(anyhow::Error::msg)?;
        store.replace_source(
            "TEST",
            [
                Ok(maintainer),
                Ok(contact.clone()),
                Ok(domain.clone()),
                Ok(extra.clone()),
            ],
        )?;
        assert!(
            store
                .apply_authoritative(
                    "TEST",
                    vec![
                        Change::Delete(contact.clone()),
                        Change::Delete(domain.clone())
                    ],
                    &passwords
                )
                .is_err()
        );
        assert!(store.source_history("TEST", 10)?.is_empty());
        // An upserted referrer still counts: modifications are not deletions.
        assert!(
            store
                .apply_authoritative(
                    "TEST",
                    vec![
                        Change::Delete(contact.clone()),
                        Change::Delete(domain.clone()),
                        Change::Upsert(extra.clone())
                    ],
                    &passwords
                )
                .is_err()
        );
        let other = crate::rpsl::parse(&extra.text.replace("source: TEST", "source: OTHER"))
            .map_err(anyhow::Error::msg)?;
        store.replace_source("OTHER", [Ok(other.clone())])?;
        assert!(
            store
                .apply_authoritative(
                    "TEST",
                    vec![
                        Change::Delete(contact.clone()),
                        Change::Delete(domain.clone()),
                        Change::Delete(other)
                    ],
                    &passwords
                )
                .is_err()
        );
        assert_eq!(store.verify()?, 5);
        assert_eq!(
            store.apply_authoritative(
                "TEST",
                vec![
                    Change::Delete(contact.clone()),
                    Change::Delete(domain),
                    Change::Delete(extra)
                ],
                &passwords
            )?,
            3
        );
        assert!(store.first("person", &contact.key, &sources)?.is_none());
        assert_eq!(store.source_history("TEST", 10)?.len(), 3);
        assert_eq!(store.source_local_serial("TEST")?, Some(3));
        assert_eq!(store.nrtm3_journal_bounds("TEST")?, Some((1, 3)));
        assert_eq!(store.verify()?, 2);
        Ok(())
    }

    #[test]
    fn authoritative_reference_probe_handles_a_full_deletion_batch() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let store = Store::open(&dir.path().join("registry.redb"))?;
        let passwords = [String::from("fixture password")];
        let sources = [String::from("TEST")];
        seed_authoritative_maintainer(&store, &passwords[0])?;
        let maintainer = store.first("mntner", "TEST-MNT", &sources)?.unwrap();
        let mut objects = vec![maintainer];
        for number in 0..32 {
            objects.push(
                crate::rpsl::parse(&format!(
                    "domain: batch-{number:02}.example\nmnt-by: TEST-MNT\nsource: TEST\n"
                ))
                .map_err(anyhow::Error::msg)?,
            );
        }
        store.replace_source("TEST", objects.iter().cloned().map(Ok))?;
        let batch = || objects[..32].iter().cloned().map(Change::Delete).collect();
        assert!(
            store
                .apply_authoritative("TEST", batch(), &passwords)
                .is_err()
        );
        assert_eq!(store.verify()?, 33);
        store.apply_authoritative(
            "TEST",
            vec![Change::Delete(objects[32].clone())],
            &passwords,
        )?;
        assert_eq!(store.apply_authoritative("TEST", batch(), &passwords)?, 32);
        assert_eq!(store.verify()?, 0);
        assert_eq!(store.source_local_serial("TEST")?, Some(33));
        assert_eq!(store.source_history("TEST", 100)?.len(), 33);
        Ok(())
    }

    #[test]
    fn authoritative_protection_covers_contact_aliases_and_survives_reopen_and_purge() -> Result<()>
    {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("registry.redb");
        let store = Store::open(&path)?;
        let passwords = [String::from("fixture password")];
        let sources = [String::from("TEST")];
        seed_authoritative_maintainer(&store, &passwords[0])?;
        let person = authoritative_contact("Example Operator", "EO1-TEST")?;
        let role = crate::rpsl::parse(&person.text.replacen("person:", "role:", 1))
            .map_err(anyhow::Error::msg)?;
        assert_eq!(
            store.apply_authoritative_report(
                "TEST",
                vec![Change::Upsert(person.clone())],
                &passwords
            )?,
            ["create"]
        );
        assert_eq!(
            store.apply_authoritative_report(
                "TEST",
                vec![Change::Upsert(person.clone())],
                &passwords
            )?,
            ["modify"]
        );
        let error = store
            .apply_authoritative_report(
                "TEST",
                vec![Change::Upsert(role.clone()), Change::Delete(person.clone())],
                &passwords,
            )
            .unwrap_err();
        assert!(error.to_string().contains("name is protected"));
        assert_eq!(
            store.first("person", "EO1-TEST", &sources)?.as_ref(),
            Some(&person)
        );
        assert!(store.first("role", "EO1-TEST", &sources)?.is_none());
        assert_eq!(
            store.apply_authoritative_report(
                "TEST",
                vec![Change::Delete(person.clone())],
                &passwords
            )?,
            ["delete"]
        );
        for object in [person.clone(), role.clone()] {
            let error = store
                .apply_authoritative_report("TEST", vec![Change::Upsert(object)], &passwords)
                .unwrap_err();
            assert!(error.to_string().contains("name is protected"));
        }
        let write = store.db.begin_write()?;
        assert!(write.delete_table(PROTECTED_NAMES)?);
        write.commit()?;
        drop(store);

        let store = Store::open_for_service(&path)?;
        store.replace_authoritative_source("TEST", [], None)?;
        seed_authoritative_maintainer(&store, &passwords[0])?;
        let error = store
            .apply_authoritative_report("TEST", vec![Change::Upsert(role)], &passwords)
            .unwrap_err();
        assert!(error.to_string().contains("name is protected"));
        assert_eq!(store.source_history("TEST", 10)?.len(), 3);

        // An operator can restore the old record from a trusted snapshot and update it.
        let maintainer = store
            .first("mntner", "TEST-MNT", &sources)?
            .context("test maintainer missing")?;
        store.replace_authoritative_source("TEST", [Ok(maintainer), Ok(person.clone())], None)?;
        assert_eq!(
            store.apply_authoritative_report("TEST", vec![Change::Upsert(person)], &passwords)?,
            ["modify"]
        );
        Ok(())
    }

    #[test]
    fn authoritative_rebases_preserve_serial_floors_and_invalidate_old_history() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("registry.redb");
        let store = Store::open(&path)?;
        let passwords = ["fixture password".to_owned()];
        let sources = ["TEST".to_owned()];
        seed_authoritative_maintainer(&store, &passwords[0])?;
        let maintainer = store.first("mntner", "TEST-MNT", &sources)?.unwrap();
        store.replace_authoritative_source("TEST", [Ok(maintainer.clone())], None)?;
        assert_eq!(store.source_local_serial("TEST")?, Some(0));
        assert_eq!(store.nrtm3_journal_bounds("TEST")?, None);
        let mut public = Vec::new();
        assert_eq!(
            store.export_public_source("TEST", &mut public)?,
            (1, Some(0))
        );
        assert!(!String::from_utf8(public)?.contains("BCRYPT-PW"));
        assert!(store.replace_source("TEST", []).is_err());
        assert!(store.apply_nrtm3("TEST", (1, 1), Some(0), []).is_err());

        let person = authoritative_contact("Example Operator", "EO1-TEST")?;
        store.apply_authoritative("TEST", vec![Change::Upsert(person.clone())], &passwords)?;
        assert!(
            store
                .replace_authoritative_source(
                    "TEST",
                    [Err(anyhow::anyhow!("interrupted snapshot"))],
                    Some(10),
                )
                .is_err()
        );
        assert_eq!(store.source_local_serial("TEST")?, Some(1));
        assert_eq!(store.nrtm3_journal_bounds("TEST")?, Some((1, 1)));
        assert!(
            store
                .replace_authoritative_source("TEST", [], Some(u64::MAX))
                .is_err()
        );
        assert_eq!(store.source_local_serial("TEST")?, Some(1));

        store.replace_authoritative_source("TEST", [], Some(10))?;
        assert_eq!(store.verify()?, 0);
        assert!(store.export_public_source("TEST", std::io::sink()).is_err());
        assert_eq!(store.source_local_serial("TEST")?, Some(11));
        assert_eq!(store.nrtm3_journal_bounds("TEST")?, None);
        assert!(store.nrtm3_journal("TEST", 2, None, 16, 65536).is_err());
        assert!(store.nrtm3_journal("TEST", 12, None, 16, 65536)?.is_none());
        drop(store);

        let store = Store::open_for_service(&path)?;
        store.replace_authoritative_source("TEST", [Ok(maintainer)], None)?;
        assert_eq!(store.source_local_serial("TEST")?, Some(12));
        store.apply_authoritative("TEST", vec![Change::Upsert(person)], &passwords)?;
        assert_eq!(store.nrtm3_journal_bounds("TEST")?, Some((13, 13)));
        assert!(store.nrtm3_journal("TEST", 12, None, 16, 65536).is_err());
        assert_eq!(store.verify()?, 2);
        assert_eq!(store.source_history("TEST", 10)?.len(), 2);
        Ok(())
    }

    #[test]
    fn authoritative_journal_retains_a_bounded_suffix_and_omits_credential_hashes() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let store = Store::open(&dir.path().join("registry.redb"))?;
        let passwords = ["fixture password".to_owned()];
        seed_authoritative_maintainer(&store, &passwords[0])?;
        let person = authoritative_contact("Example Operator", "EO1-TEST")?;
        store.apply_authoritative("TEST", vec![Change::Upsert(person.clone())], &passwords)?;
        let write = store.db.begin_write()?;
        {
            write
                .open_table(AUTH_NRTM3_SERIALS)?
                .insert("TEST", NRTM3_RETAINED_OPERATIONS)?;
            let mut journal = write.open_table(JOURNAL)?;
            for serial in 2..=NRTM3_RETAINED_OPERATIONS {
                journal.insert(
                    ("TEST", serial),
                    (true, "person", person.key.as_str(), person.text.as_str()),
                )?;
            }
        }
        write.commit()?;
        assert_eq!(store.verify()?, 2);

        let hash = bcrypt::hash(&passwords[0], 4)?;
        let updated = crate::rpsl::parse(&format!(
            "mntner: TEST-MNT\nadmin-c: EO1-TEST\nupd-to: noc@example.net\n\
             auth: BCRYPT-PW {hash}\nmnt-by: TEST-MNT\nsource: TEST\n"
        ))
        .map_err(anyhow::Error::msg)?;
        store.apply_authoritative("TEST", vec![Change::Upsert(updated)], &passwords)?;
        let newest = NRTM3_RETAINED_OPERATIONS + 1;
        assert_eq!(store.nrtm3_journal_bounds("TEST")?, Some((2, newest)));
        assert!(
            store
                .nrtm3_journal("TEST", 1, None, 5000, 16 * 1024 * 1024)
                .is_err()
        );
        let (_, records) = store
            .nrtm3_journal("TEST", newest, None, 1, 65536)?
            .unwrap();
        assert_eq!(records[0].object.class, "mntner");
        assert!(!records[0].object.text.contains("auth:"));
        assert!(!records[0].object.text.contains(&hash));
        assert_eq!(store.verify()?, 2);
        Ok(())
    }

    fn route_parent(store: &Store, route: &Object) -> Result<Option<Object>> {
        let write = store.db.begin_write()?;
        let records = WriteTable::open(&write, OBJECTS)?;
        let indexes = WriteIndexes::open(&write)?;
        indexes.route_parent(&records, route)
    }

    fn allocation_parent(store: &Store, object: &Object) -> Result<Option<Object>> {
        let write = store.db.begin_write()?;
        let records = WriteTable::open(&write, OBJECTS)?;
        let indexes = WriteIndexes::open(&write)?;
        indexes.allocation_parent(&records, object)
    }

    #[test]
    fn as_block_cover_backfills_and_tracks_transactional_replacement() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("registry.redb");
        let store = Store::open(&path)?;
        let aut_num = object("TEST", "aut-num", "AS64496");
        let maximum = object("TEST", "aut-num", "AS4294967295");
        let broad = object("TEST", "as-block", "AS0 - AS4294967295");
        let narrower = object("TEST", "as-block", "AS64490 - AS64496");
        let exact = object("TEST", "as-block", "AS64496 - AS64496");
        let foreign = object("OTHER", "as-block", &exact.key);
        store.replace_source("OTHER", [Ok(foreign)])?;
        store.replace_source("TEST", [Ok(broad.clone()), Ok(narrower.clone())])?;
        assert_eq!(
            allocation_parent(&store, &aut_num)?.as_ref(),
            Some(&narrower)
        );
        assert_eq!(allocation_parent(&store, &maximum)?.as_ref(), Some(&broad));

        assert!(
            store
                .replace_source(
                    "TEST",
                    [
                        Ok(exact.clone()),
                        Err(anyhow::anyhow!("interrupted snapshot"))
                    ]
                )
                .is_err()
        );
        assert_eq!(
            allocation_parent(&store, &aut_num)?.as_ref(),
            Some(&narrower)
        );

        let write = store.db.begin_write()?;
        assert!(write.delete_table(AS_BLOCK_COVER)?);
        write.commit()?;
        assert_eq!(store.verify()?, 3); // Older backups need not carry the index.
        drop(store);

        let store = Store::open_for_service(&path)?;
        assert_eq!(store.verify()?, 3);
        assert_eq!(
            allocation_parent(&store, &aut_num)?.as_ref(),
            Some(&narrower)
        );
        store.replace_source("TEST", [Ok(exact.clone())])?;
        assert_eq!(allocation_parent(&store, &aut_num)?.as_ref(), Some(&exact));
        assert!(allocation_parent(&store, &maximum)?.is_none());
        assert_eq!(store.verify()?, 2);

        let write = store.db.begin_write()?;
        {
            let mut cover = write.open_table(AS_BLOCK_COVER)?;
            let key = as_block_cover_keys("TEST", &exact.key)?.next().unwrap();
            assert!(cover.remove(key)?.is_some());
        }
        write.commit()?;
        assert!(
            store
                .verify()
                .unwrap_err()
                .to_string()
                .contains("AS-block cover index")
        );
        Ok(())
    }

    #[test]
    fn as_block_cover_rejects_equally_specific_parents_without_fallback() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let store = Store::open(&dir.path().join("registry.redb"))?;
        let aut_num = object("TEST", "aut-num", "AS64496");
        let broad = object("TEST", "as-block", "AS64000 - AS65000");
        let left = object("TEST", "as-block", "AS64490 - AS64500");
        let right = object("TEST", "as-block", "AS64495 - AS64505");
        store.replace_source("TEST", [Ok(broad), Ok(left), Ok(right)])?;
        assert!(
            allocation_parent(&store, &aut_num)
                .unwrap_err()
                .to_string()
                .contains("ambiguous covering AS-block")
        );
        Ok(())
    }

    #[test]
    fn authoritative_route_parent_prefers_smallest_same_source_allocation() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("registry.redb");
        let store = Store::open(&path)?;
        let route = object("TEST", "route", "192.0.2.0/24AS64496");
        let broader = object("TEST", "inetnum", "192.0.0.0/16");
        let smaller = object("TEST", "inetnum", "192.0.1.252 - 192.0.3.4");
        let exact = object("TEST", "inetnum", "192.0.2.0 - 192.0.2.255");
        let fallback = object("TEST", "route", "192.0.2.0/23AS64497");
        let foreign = object("OTHER", "inetnum", &exact.key);
        store.replace_source("OTHER", [Ok(foreign)])?;
        store.replace_source(
            "TEST",
            [
                Ok(broader.clone()),
                Ok(smaller.clone()),
                Ok(fallback.clone()),
            ],
        )?;
        assert_eq!(route_parent(&store, &route)?.as_ref(), Some(&smaller));
        store.replace_source(
            "TEST",
            [
                Ok(broader),
                Ok(smaller),
                Ok(exact.clone()),
                Ok(fallback.clone()),
            ],
        )?;
        assert_eq!(route_parent(&store, &route)?.as_ref(), Some(&exact));

        let write = store.db.begin_write()?;
        assert!(write.delete_table(INETNUM_COVER)?);
        write.commit()?;
        drop(store);
        let store = Store::open_for_service(&path)?;
        assert_eq!(route_parent(&store, &route)?.as_ref(), Some(&exact));
        assert_eq!(store.verify()?, 5);

        let partial = object("TEST", "inetnum", "192.0.2.0 - 192.0.2.254");
        let same_prefix = object("TEST", "route", "192.0.2.0/24AS64498");
        store.replace_source("TEST", [Ok(partial), Ok(fallback.clone()), Ok(same_prefix)])?;
        assert_eq!(route_parent(&store, &route)?.as_ref(), Some(&fallback));
        assert_eq!(store.verify()?, 4);
        store.replace_source("TEST", [])?;
        assert!(route_parent(&store, &route)?.is_none());
        Ok(())
    }

    #[test]
    fn authoritative_route_parent_rejects_equal_allocation_and_route_candidates() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let store = Store::open(&dir.path().join("registry.redb"))?;
        let route = object("TEST", "route", "192.0.2.0/25AS64496");
        let left = object("TEST", "inetnum", "192.0.1.255 - 192.0.2.128");
        let right = object("TEST", "inetnum", "192.0.2.0 - 192.0.2.129");
        store.replace_source("TEST", [Ok(left), Ok(right)])?;
        assert!(
            route_parent(&store, &route)
                .unwrap_err()
                .to_string()
                .contains("ambiguous covering inetnum")
        );

        let broad = object("TEST", "route", "192.0.2.0/23AS64497");
        let near1 = object("TEST", "route", "192.0.2.0/24AS64497");
        let near2 = object("TEST", "route", "192.0.2.0/24AS64498");
        store.replace_source("TEST", [Ok(broad), Ok(near1), Ok(near2)])?;
        assert!(
            route_parent(&store, &route)
                .unwrap_err()
                .to_string()
                .contains("ambiguous covering route")
        );
        Ok(())
    }

    #[test]
    fn authoritative_route6_parent_prefers_exact_then_smallest_inet6num() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let store = Store::open(&dir.path().join("registry.redb"))?;
        let route = object("TEST", "route6", "2001:DB8:1::/48AS64496");
        let exact = object("TEST", "inet6num", "2001:DB8:1::/48");
        let parent = object("TEST", "inet6num", "2001:DB8::/32");
        let fallback = object("TEST", "route6", "2001:DB8::/47AS64497");
        store.replace_source("TEST", [Ok(parent.clone()), Ok(fallback.clone())])?;
        assert_eq!(route_parent(&store, &route)?.as_ref(), Some(&parent));
        store.replace_source(
            "TEST",
            [Ok(exact.clone()), Ok(parent), Ok(fallback.clone())],
        )?;
        assert_eq!(route_parent(&store, &route)?.as_ref(), Some(&exact));
        store.replace_source("TEST", [Ok(fallback.clone())])?;
        assert_eq!(route_parent(&store, &route)?.as_ref(), Some(&fallback));
        Ok(())
    }

    #[test]
    fn exact_preserves_class_and_source_identity_across_reopen() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let file = dir.path().join("registry.redb");
        let sources = [String::from("TEST2"), String::from("TEST")];
        {
            let store = Store::open(&file)?;
            assert!(store.exact("AA1-TEST", &sources, 10)?.is_empty());
            assert_eq!(
                store.replace_source(
                    "test",
                    [
                        Ok(object("TEST", "person", "AA1-TEST")),
                        Ok(object("TEST", "role", "AA1-TEST")),
                    ],
                )?,
                2
            );
            store.replace_source("TEST2", [Ok(object("TEST2", "person", "AA1-TEST"))])?;
        }

        let store = Store::open(&file)?;
        let objects = store.exact("aa1-test", &sources, 10)?;
        assert_eq!(objects.len(), 3);
        assert_eq!(objects[0].source, "TEST2");
        assert_eq!(objects[0].text, "person: AA1-TEST\nsource: TEST2\n");
        assert_eq!(
            (objects[1].source.as_str(), objects[1].class.as_str()),
            ("TEST", "person")
        );
        assert_eq!(
            (objects[2].source.as_str(), objects[2].class.as_str()),
            ("TEST", "role")
        );
        assert_eq!(store.exact("AA1-TEST", &sources, 1)?, &objects[..1]);
        assert_eq!(store.exact("AA1-TEST", &sources[1..], 10)?, &objects[1..]);
        assert!(store.exact("AA1-TEST", &sources, 0)?.is_empty());
        assert!(store.exact("AA1-TEST", &[], 10)?.is_empty());
        assert_eq!(
            store.first("person", "AA1-TEST", &sources)?.as_ref(),
            Some(&objects[0])
        );
        assert_eq!(
            store.first("person", "AA1-TEST", &sources[1..])?.as_ref(),
            Some(&objects[1])
        );
        assert_eq!(
            store.first("role", "AA1-TEST", &sources)?.as_ref(),
            Some(&objects[2])
        );
        assert!(store.first("role", "aa1-test", &sources)?.is_none());
        assert_eq!(store.verify()?, 3);
        Ok(())
    }

    #[test]
    fn exact_lookup_uses_unicode_uppercase() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let store = Store::open(&dir.path().join("registry.redb"))?;
        let record = object("TEST", "domain", "CAFÉ.EXAMPLE");
        store.replace_source("TEST", [Ok(record.clone())])?;
        assert_eq!(
            store.exact_objects(
                &["café.example".into()],
                &["TEST".into()],
                &["domain".into()],
                1
            )?,
            std::slice::from_ref(&record)
        );
        assert_eq!(
            store.exact("café.example", &[String::from("TEST")], 1)?,
            [record]
        );
        Ok(())
    }

    #[test]
    fn batch_exact_filters_before_limit_and_deduplicates_keys() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let store = Store::open(&dir.path().join("registry.redb"))?;
        let sources = [String::from("TEST2"), String::from("TEST")];
        let low = object("TEST", "role", "AA1-TEST");
        let later = object("TEST", "role", "AA2-TEST");
        store.replace_source("TEST", [Ok(later.clone()), Ok(low.clone())])?;
        store.replace_source("TEST2", [Ok(object("TEST2", "person", "AA1-TEST"))])?;
        let keys = [
            String::from("aa1-test"),
            String::from("AA1-TEST"),
            String::from("AA2-TEST"),
        ];
        let classes = [String::from("role")];
        assert_eq!(
            store.exact_objects(&keys, &sources, &classes, 2)?,
            [low, later]
        );
        Ok(())
    }

    #[test]
    fn single_class_lookup_uses_canonical_contact_and_composite_keys() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let store = Store::open(&directory.path().join("keys.redb"))?;
        let sources = ["TEST".to_owned()];
        for (body, found, missing) in [
            (
                "person: Operator\nnic-hdl: eo1-test",
                "eo1-test",
                "Operator",
            ),
            ("role: Contact\nnic-hdl: noc-test", "noc-test", "Contact"),
            (
                "route: 192.0.2.0/24\norigin: AS64496",
                "192.0.2.0/24as64496",
                "192.0.2.0/24",
            ),
            (
                "route6: 2001:db8::/32\norigin: AS64496",
                "2001:db8::/32as64496",
                "2001:db8::/32",
            ),
            ("as-block: as064496-as64511", "AS64496 - AS64511", "AS64496"),
        ] {
            let object = crate::rpsl::parse(&format!("{body}\nsource: TEST\n"))
                .map_err(anyhow::Error::msg)?;
            let classes = [object.class.clone()];
            store.replace_source("TEST", [Ok(object.clone())])?;
            let fetch = |key: &str| store.exact_objects(&[key.to_owned()], &sources, &classes, 1);
            assert!(fetch(missing)?.is_empty());
            assert_eq!(fetch(found)?, store.exact(found, &sources, 1)?);
            assert_eq!(fetch(found)?, [object]);
        }
        Ok(())
    }

    #[test]
    fn single_class_primary_lookup_matches_filtered_index_priority_and_limits() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let store = Store::open(&dir.path().join("registry.redb"))?;
        let sources = ["FIRST".to_owned(), "SECOND".to_owned()];
        for source in &sources {
            store.replace_source(
                source,
                [
                    Ok(object(source, "role", "AA1-TEST")),
                    Ok(object(source, "role", "AA2-TEST")),
                    Ok(object(source, "person", "AA1-TEST")),
                ],
            )?;
        }
        let keys = [
            "aa2-test".into(),
            "AA2-TEST".into(),
            "AA1-test".into(),
            "miss".into(),
        ];
        let classes = ["role".into(), "role".into()];
        for inputs in [&keys[..1], &keys[..], &keys[3..]] {
            for limit in 0..=5 {
                assert_eq!(
                    store.exact_objects(inputs, &sources, &classes[..1], limit)?,
                    store.exact_objects(inputs, &sources, &classes, limit)?,
                );
                for filters in [&classes[..1], &classes[..], &classes[..0]] {
                    let mut expected = store.exact_objects(inputs, &sources, filters, limit)?;
                    for object in &mut expected {
                        object.text.clear();
                    }
                    assert_eq!(
                        store.exact_object_fields(
                            inputs,
                            &sources,
                            filters,
                            limit,
                            ExactFields::Identity,
                        )?,
                        expected,
                    );
                }
            }
        }
        Ok(())
    }

    #[test]
    fn inverse_queries_preserve_valid_values_and_reuse_origin_index() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let store = Store::open(&dir.path().join("registry.redb"))?;
        let sources = [String::from("TEST2"), String::from("TEST")];
        let mut high = object("TEST2", "route6", "2001:DB8::/32AS64496");
        high.text
            .push_str("mnt-by: Example-MNT, bad value!, EXAMPLE-MNT\n");
        let mut low = object("TEST", "route", "192.0.2.0/24AS64496");
        low.text.push_str("mnt-by: Other-MNT,\n+ EXAMPLE-MNT\n");
        let mut unrelated = object("TEST", "aut-num", "AS64496");
        unrelated.text.push_str("mnt-by: EXAMPLE-MNT2\n");
        store.replace_source("TEST2", [Ok(high.clone())])?;
        store.replace_source("TEST", [Ok(low.clone()), Ok(unrelated)])?;

        let expected = [high, low];
        assert_eq!(
            store.inverse("MNT-BY", "example-mnt", &sources, 10)?,
            expected
        );
        assert_eq!(
            store.inverse("mnt-by", "example-mnt", &sources, 1)?,
            expected[..1]
        );
        assert_eq!(
            store.inverse("mnt-by", "example-mnt", &sources[1..], 10)?,
            expected[1..]
        );
        assert!(
            store
                .inverse("mnt-by", "bad value!", &sources, 10)?
                .is_empty()
        );
        assert_eq!(store.inverse("origin", "as64496", &sources, 10)?, expected);
        assert_eq!(store.verify()?, 3);
        Ok(())
    }

    #[test]
    fn inverse_index_backfills_and_replaces_atomically() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("registry.redb");
        let sources = [String::from("TEST")];
        let mut old = object("TEST", "aut-num", "AS64496");
        old.text.push_str("mnt-by: TEST-MNT, TEST-MNT\n");
        let mut new = object("TEST", "aut-num", "AS64497");
        new.text.push_str("mnt-by: TEST-MNT\n");
        let store = Store::open(&path)?;
        store.replace_source("TEST", [Ok(old.clone())])?;
        let write = store.db.begin_write()?;
        assert!(write.delete_table(INVERSE)?);
        write.commit()?;
        drop(store);

        let store = Store::open_for_service(&path)?;
        let query = || store.inverse("mnt-by", "TEST-MNT", &sources, 2);
        assert_eq!(query()?, std::slice::from_ref(&old));
        assert!(
            store
                .replace_source(
                    "TEST",
                    [Ok(new.clone()), Err(anyhow::anyhow!("import failed"))]
                )
                .is_err()
        );
        assert_eq!(query()?, std::slice::from_ref(&old));
        let replacement = std::iter::once_with(|| {
            assert_eq!(query().unwrap(), [old]);
            Ok(new.clone())
        });
        store.replace_source("TEST", replacement)?;
        assert_eq!(query()?, [new]);
        assert_eq!(store.verify()?, 1);

        let write = store.db.begin_write()?;
        write
            .open_table(INVERSE)?
            .insert(("TEST", "mnt-by", "OTHER-MNT", "aut-num", "AS64497"), ())?;
        write.commit()?;
        assert!(
            store
                .verify()
                .unwrap_err()
                .to_string()
                .contains("unexpected inverse lookup index entries")
        );
        Ok(())
    }

    #[test]
    fn nrtm3_apply_updates_indexes_and_retains_source_serial_across_reopen() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("registry.redb");
        let store = Store::open(&path)?;
        let sources = [String::from("TEST")];
        let replaced_key = "192.0.2.0/24AS64496";
        let deleted_key = "192.0.3.0/24AS64496";
        let mut previous = object("TEST", "route", replaced_key);
        previous.text.push_str("mnt-by: OLD-MNT\n");
        let mut updated = object("TEST", "route", replaced_key);
        updated.text.push_str("mnt-by: NEW-MNT\n");
        let deleted = object("TEST", "route", deleted_key);
        let add = Operation {
            kind: Kind::Add,
            serial: 42,
            object: updated.clone(),
        };
        let delete = Operation {
            kind: Kind::Delete,
            serial: 43,
            object: deleted.clone(),
        };
        assert!(store.apply_nrtm3("TEST", (42, 43), Some(41), []).is_err());
        store.replace_source("TEST", [Ok(previous), Ok(deleted)])?;
        store.replace_source("OTHER", [Ok(object("OTHER", "route", deleted_key))])?;
        assert!(store.apply_nrtm3("TEST", (42, 43), None, []).is_err());
        assert_eq!(
            store.apply_nrtm3("TEST", (42, 43), Some(41), [Ok(add), Ok(delete)])?,
            43
        );
        drop(store);

        let store = Store::open_existing(&path)?;
        assert_eq!(store.source_serial("test")?, Some(43));
        assert_eq!(store.source_serial("OTHER")?, None);
        assert_eq!(
            store.exact(replaced_key, &sources, 2)?,
            std::slice::from_ref(&updated)
        );
        assert!(store.exact(deleted_key, &sources, 2)?.is_empty());
        assert_eq!(
            store.exact(deleted_key, &[String::from("OTHER")], 2)?.len(),
            1
        );
        assert!(store.inverse("mnt-by", "OLD-MNT", &sources, 2)?.is_empty());
        assert_eq!(
            store.inverse("mnt-by", "NEW-MNT", &sources, 2)?,
            std::slice::from_ref(&updated)
        );
        assert_eq!(
            store.origin_prefixes("route", "AS64496", &sources, 2)?,
            ["192.0.2.0/24"]
        );
        assert_eq!(
            store.routes_matching_prefix(
                "route",
                "192.0.2.0/23",
                PrefixMatch::MoreSpecific,
                &sources,
                2
            )?,
            [updated]
        );
        assert_eq!(store.verify()?, 2);
        assert!(store.apply_nrtm3("TEST", (42, 43), None, []).is_err());
        assert!(store.apply_nrtm3("TEST", (44, 44), Some(43), []).is_err());
        Ok(())
    }

    #[test]
    fn mirror_class_checks_preserve_prefix_boundaries_and_read_actual_keys() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let store = Store::open(&dir.path().join("registry.redb"))?;
        let parse = |text: &str| crate::rpsl::parse_snapshot(text).map_err(anyhow::Error::msg);
        store.replace_source(
            "TEST",
            [
                parse("route: 192.0.2.0/24\norigin: AS64496\nsource: TEST\n"),
                parse("route: 198.51.100.0/24\norigin: AS64496\nsource: TEST\n"),
                parse("route-set: RS-EXAMPLE\nsource: TEST\n"),
                parse("route6: 2001:db8::/32\norigin: AS64496\nsource: TEST\n"),
            ],
        )?;
        store.replace_source(
            "TEST-OTHER",
            [parse(
                "person: Neighbour Source\nnic-hdl: EX1-OTHER\nsource: TEST-OTHER\n",
            )],
        )?;
        // Cached statistics are not a substitute for inspecting stored classes.
        let write = store.db.begin_write()?;
        write.open_table(CLASS_COUNTS)?.remove(("TEST", "route6"))?;
        write.commit()?;
        for names in [
            vec!["route"],
            vec!["route", "route-set"],
            vec!["route", "route6"],
        ] {
            let filter = names.into_iter().map(str::to_owned).collect::<HashSet<_>>();
            assert!(
                store
                    .confirm_mirror_base("TEST", 10, &filter)
                    .unwrap_err()
                    .to_string()
                    .contains("excluded mirror class")
            );
            assert!(
                store
                    .apply_nrtm3_filtered_if("TEST", (11, 11), Some(10), [], Some(&filter), || true)
                    .unwrap_err()
                    .to_string()
                    .contains("outside the mirror class filter")
            );
            assert_eq!(store.source_serial("TEST")?, None);
        }
        let write = store.db.begin_write()?;
        write
            .open_table(CLASS_COUNTS)?
            .insert(("TEST", "route6"), 1)?;
        write.commit()?;
        let filter = ["route", "route-set", "route6"]
            .into_iter()
            .map(str::to_owned)
            .collect::<HashSet<_>>();
        assert!(store.confirm_mirror_base("EMPTY", 10, &filter).is_err());
        assert_eq!(store.source_serial("EMPTY")?, None);
        assert_eq!(
            store
                .apply_nrtm3_filtered_if("TEST", (11, 11), Some(10), [], Some(&filter), || true)?,
            11
        );
        store.confirm_mirror_base("TEST", 11, &filter)?;
        assert_eq!(store.verify()?, 5);
        // Keep all ordinary indexes coherent, but violate only the mirror policy.
        let write = store.db.begin_write()?;
        {
            let mut records = WriteTable::open(&write, OBJECTS)?;
            let mut indexes = WriteIndexes::open(&write)?;
            insert_snapshot_object(
                &mut records,
                &mut indexes,
                "TEST",
                &parse("rtr-set: RTRS-OUTSIDE\nsource: TEST\n")?,
            )?;
        }
        write.commit()?;
        assert!(
            store
                .verify()
                .unwrap_err()
                .to_string()
                .contains("filtered mirror contains an excluded class")
        );
        Ok(())
    }

    const NRTM4_SESSION_A: &str = "c86f0f62-447e-4bdf-8cb6-18f861bc3532";
    const NRTM4_SESSION_B: &str = "06c2a859-f39a-48f4-9913-e111985a7476";

    #[test]
    fn nrtm4_applies_snapshot_and_deltas_with_committed_state_across_reopen() -> Result<()> {
        use crate::nrtm4_state::fixture_state;

        let dir = tempfile::tempdir()?;
        let path = dir.path().join("registry.redb");
        let store = Store::open(&path)?;
        let sources = [String::from("TEST")];
        let initial = fixture_state("TEST", NRTM4_SESSION_A, 2);
        let next = fixture_state("TEST", NRTM4_SESSION_A, 3);
        let snapshot = object("TEST", "route", "192.0.2.0/24AS64496");
        let mut delta = object("TEST", "route", "198.51.100.0/24AS64496");
        delta.text.push_str("mnt-by: TEST-MNT\n");
        store.replace_source("TEST", [Ok(object("TEST", "aut-num", "AS64500"))])?;
        store.replace_source("OTHER", [Ok(object("OTHER", "aut-num", "AS64500"))])?;
        assert!(
            store
                .apply_nrtm4("TEST", None, &initial, false, [])
                .is_err()
        );
        assert_eq!(
            store.apply_nrtm4(
                "TEST",
                None,
                &initial,
                true,
                [
                    Ok(Nrtm4Record::Snapshot(snapshot.clone())),
                    Ok(Nrtm4Record::AddModify(delta.clone())),
                    Ok(Nrtm4Record::Delete {
                        class: snapshot.class,
                        key: snapshot.key
                    }),
                ]
            )?,
            3
        );
        assert!(store.exact("AS64500", &sources, 2)?.is_empty());
        assert_eq!(
            store.exact("AS64500", &[String::from("OTHER")], 2)?.len(),
            1
        );
        assert_eq!(
            store.origin_prefixes("route", "AS64496", &sources, 2)?,
            ["198.51.100.0/24"]
        );
        assert_eq!(
            store.inverse("mnt-by", "TEST-MNT", &sources, 2)?,
            std::slice::from_ref(&delta)
        );
        drop(store);

        let store = Store::open_existing(&path)?;
        assert_eq!(store.nrtm4_state("test")?.as_ref(), Some(&initial));
        assert_eq!(store.source_serial("TEST")?, None);
        let deletion = || {
            Ok(Nrtm4Record::Delete {
                class: delta.class.clone(),
                key: delta.key.clone(),
            })
        };
        assert_eq!(
            store.apply_nrtm4("TEST", Some(&initial), &next, false, [deletion()])?,
            1
        );
        assert!(
            store
                .apply_nrtm4("TEST", Some(&initial), &next, false, [deletion()])
                .is_err()
        );
        assert!(
            store
                .apply_nrtm4("TEST", Some(&next), &initial, false, [deletion()])
                .is_err()
        );
        assert!(
            store
                .apply_nrtm4("TEST", Some(&next), &next, false, [deletion()])
                .is_err()
        );
        assert_eq!(store.apply_nrtm4("TEST", Some(&next), &next, false, [])?, 0);
        assert_eq!(store.nrtm4_state("TEST")?.as_ref(), Some(&next));
        assert!(store.inverse("mnt-by", "TEST-MNT", &sources, 2)?.is_empty());
        assert_eq!(store.verify()?, 1);
        Ok(())
    }

    #[test]
    fn nrtm4_rolls_back_late_errors_and_requires_snapshot_for_new_session() -> Result<()> {
        use crate::nrtm4_state::fixture_state;

        let dir = tempfile::tempdir()?;
        let store = Store::open(&dir.path().join("registry.redb"))?;
        let sources = [String::from("TEST")];
        let initial = fixture_state("TEST", NRTM4_SESSION_A, 7);
        let next = fixture_state("TEST", NRTM4_SESSION_B, 1);
        let old = object("TEST", "aut-num", "AS64496");
        let new = object("TEST", "aut-num", "AS64497");
        store.apply_nrtm4(
            "TEST",
            None,
            &initial,
            true,
            [Ok(Nrtm4Record::Snapshot(old.clone()))],
        )?;
        assert!(
            store
                .apply_nrtm4(
                    "TEST",
                    Some(&initial),
                    &next,
                    false,
                    [Ok(Nrtm4Record::AddModify(new.clone()))]
                )
                .is_err()
        );
        for records in [
            [
                Ok(Nrtm4Record::Snapshot(new.clone())),
                Err(anyhow::anyhow!("invalid terminal record")),
            ],
            [
                Ok(Nrtm4Record::AddModify(new.clone())),
                Ok(Nrtm4Record::Snapshot(old.clone())),
            ],
            [
                Ok(Nrtm4Record::Snapshot(new.clone())),
                Ok(Nrtm4Record::Snapshot(new.clone())),
            ],
            [
                Ok(Nrtm4Record::Snapshot(new.clone())),
                Ok(Nrtm4Record::AddModify(object(
                    "OTHER", "aut-num", "AS64498",
                ))),
            ],
        ] {
            assert!(
                store
                    .apply_nrtm4("TEST", Some(&initial), &next, true, records)
                    .is_err()
            );
            assert_eq!(store.nrtm4_state("TEST")?.as_ref(), Some(&initial));
            assert_eq!(
                store.exact("AS64496", &sources, 2)?,
                std::slice::from_ref(&old)
            );
            assert!(store.exact("AS64497", &sources, 2)?.is_empty());
        }
        assert_eq!(
            store.apply_nrtm4(
                "TEST",
                Some(&initial),
                &next,
                true,
                [Ok(Nrtm4Record::Snapshot(new))]
            )?,
            1
        );
        assert_eq!(store.nrtm4_state("TEST")?.as_ref(), Some(&next));
        assert!(store.exact("AS64496", &sources, 2)?.is_empty());
        assert_eq!(store.verify()?, 1);
        Ok(())
    }

    #[test]
    fn nrtm4_state_excludes_other_write_modes_and_rejects_corrupt_metadata() -> Result<()> {
        use crate::nrtm4_state::fixture_state;

        let dir = tempfile::tempdir()?;
        let store = Store::open(&dir.path().join("registry.redb"))?;
        let state = fixture_state("TEST", NRTM4_SESSION_A, 1);
        let test_object = object("TEST", "aut-num", "AS64496");
        store.apply_nrtm4(
            "TEST",
            None,
            &state,
            true,
            [Ok(Nrtm4Record::Snapshot(test_object.clone()))],
        )?;
        assert!(
            store
                .replace_source("TEST", [Ok(test_object.clone())])
                .is_err()
        );
        assert!(store.replace_source("TEST", []).is_err());
        assert!(
            store
                .apply_nrtm3(
                    "TEST",
                    (1, 1),
                    Some(0),
                    [Ok(Operation {
                        kind: Kind::Add,
                        serial: 1,
                        object: test_object.clone()
                    })]
                )
                .is_err()
        );
        assert!(
            store
                .apply_authoritative("TEST", vec![Change::Upsert(test_object)], &[])
                .is_err()
        );
        assert_eq!(store.nrtm4_state("TEST")?.as_ref(), Some(&state));

        let legacy = object("LEGACY", "aut-num", "AS64496");
        store.replace_source("LEGACY", [Ok(legacy.clone())])?;
        store.apply_nrtm3(
            "LEGACY",
            (1, 1),
            Some(0),
            [Ok(Operation {
                kind: Kind::Add,
                serial: 1,
                object: legacy,
            })],
        )?;
        let legacy_state = fixture_state("LEGACY", NRTM4_SESSION_A, 1);
        let error = store
            .apply_nrtm4("LEGACY", None, &legacy_state, true, [])
            .unwrap_err();
        assert!(error.to_string().contains("committed NRTM serial"));

        let write = store.db.begin_write()?;
        write
            .open_table(AUTH_AUDIT)?
            .insert(("AUTH", 1), (1, "person", "EO1-AUTH", "delete"))?;
        write.commit()?;
        let auth_state = fixture_state("AUTH", NRTM4_SESSION_A, 1);
        let error = store
            .apply_nrtm4("AUTH", None, &auth_state, true, [])
            .unwrap_err();
        assert!(error.to_string().contains("authoritative history"));

        let write = store.db.begin_write()?;
        write.open_table(NRTM4_STATE)?.insert("TEST", "{}")?;
        write.commit()?;
        assert!(store.nrtm4_state("TEST").is_err());
        assert!(store.verify().is_err());
        assert!(store.replace_source("TEST", []).is_err());
        Ok(())
    }

    #[test]
    fn nrtm3_bad_batches_roll_back_and_snapshot_replacement_resets_serial() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let store = Store::open(&dir.path().join("registry.redb"))?;
        let sources = [String::from("TEST")];
        let old = object("TEST", "aut-num", "AS64496");
        store.replace_source("TEST", [Ok(old.clone())])?;
        let absent = object("TEST", "aut-num", "AS64500");
        assert_eq!(
            store.apply_nrtm3(
                "TEST",
                (10, 10),
                Some(9),
                [Ok(Operation {
                    kind: Kind::Delete,
                    serial: 10,
                    object: absent
                })]
            )?,
            10
        );

        let delete = || {
            Ok(Operation {
                kind: Kind::Delete,
                serial: 11,
                object: old.clone(),
            })
        };
        let add = |source, serial| {
            Ok(Operation {
                kind: Kind::Add,
                serial,
                object: object(source, "aut-num", "AS64497"),
            })
        };
        for bad in [
            [delete(), Err(String::from("missing END"))],
            [delete(), add("OTHER", 12)],
            [delete(), add("TEST", 11)],
            [delete(), add("TEST", 13)],
        ] {
            assert!(store.apply_nrtm3("TEST", (11, 12), None, bad).is_err());
            assert_eq!(store.source_serial("TEST")?, Some(10));
            assert_eq!(
                store.exact("AS64496", &sources, 2)?,
                std::slice::from_ref(&old)
            );
            assert!(store.exact("AS64497", &sources, 2)?.is_empty());
        }
        // A terminal parse error after the declared final operation must still roll back.
        assert!(
            store
                .apply_nrtm3(
                    "TEST",
                    (11, 11),
                    None,
                    [delete(), Err(String::from("trailing data"))]
                )
                .is_err()
        );
        assert!(
            store
                .apply_nrtm3("TEST", (11, 12), None, [delete()])
                .is_err()
        );
        assert!(
            store
                .replace_source("TEST", [Err(anyhow::anyhow!("snapshot failed"))])
                .is_err()
        );
        assert_eq!(store.source_serial("TEST")?, Some(10));
        store.replace_source("TEST", [Ok(old)])?;
        assert_eq!(store.source_serial("TEST")?, None);
        assert_eq!(
            store.apply_nrtm3("TEST", (11, 11), Some(10), [add("TEST", 11)])?,
            11
        );
        store.replace_source("TEST", [])?;
        assert_eq!(store.source_serial("TEST")?, None);
        assert_eq!(store.verify()?, 0);
        Ok(())
    }

    #[test]
    fn nrtm3_journal_reopens_with_caps_and_rolls_back_with_source_changes() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("registry.redb");
        let store = Store::open(&path)?;
        let old = object("TEST", "aut-num", "AS64496");
        let new = object("TEST", "aut-num", "AS64497");
        store.replace_source("TEST", [Ok(old.clone())])?;
        store.apply_nrtm3(
            "TEST",
            (2, 3),
            Some(1),
            [
                Ok(Operation {
                    kind: Kind::Add,
                    serial: 2,
                    object: new.clone(),
                }),
                Ok(Operation {
                    kind: Kind::Delete,
                    serial: 3,
                    object: old.clone(),
                }),
            ],
        )?;
        let rollback = [
            Ok(Operation {
                kind: Kind::Delete,
                serial: 4,
                object: new.clone(),
            }),
            Err(String::from("invalid END")),
        ];
        assert!(store.apply_nrtm3("TEST", (4, 4), None, rollback).is_err());
        assert!(
            store
                .replace_source("TEST", [Err(anyhow::anyhow!("failed snapshot"))])
                .is_err()
        );
        drop(store);

        let store = Store::open_existing(&path)?;
        let bytes = old.text.len() + new.text.len();
        let expected = [
            Operation {
                kind: Kind::Add,
                serial: 2,
                object: new,
            },
            Operation {
                kind: Kind::Delete,
                serial: 3,
                object: old.clone(),
            },
        ];
        let (end, operations) = store.nrtm3_journal("test", 2, None, 2, bytes)?.unwrap();
        assert_eq!(end, 3);
        assert_eq!(operations, expected);
        assert_eq!(store.verify()?, 1);
        assert_eq!(
            store
                .nrtm3_journal("TEST", 2, Some(2), 2, bytes)?
                .unwrap()
                .1,
            expected[..1]
        );
        assert_eq!(store.nrtm3_journal("TEST", 4, None, 0, 0)?, None);
        assert!(store.nrtm3_journal("TEST", 4, Some(4), 2, bytes).is_err());
        assert!(store.nrtm3_journal("TEST", 2, Some(4), 2, bytes).is_err());
        assert!(store.nrtm3_journal("TEST", 5, None, 2, bytes).is_err());
        assert!(store.nrtm3_journal("TEST", 1, None, 3, bytes).is_err());
        // LAST is clamped to either cap and reports the serial actually read;
        // the next request resumes after it. One operation is always served.
        for (entries, bytes) in [(1, bytes), (2, bytes - 1), (0, 0)] {
            let (end, operations) = store
                .nrtm3_journal("TEST", 2, None, entries, bytes)?
                .unwrap();
            assert_eq!((end, &operations[..]), (2, &expected[..1]));
        }
        let (end, operations) = store.nrtm3_journal("TEST", 3, None, 1, 0)?.unwrap();
        assert_eq!((end, &operations[..]), (3, &expected[1..]));
        // An explicit range over a cap stays an error.
        assert!(
            store
                .nrtm3_journal("TEST", 2, Some(3), 1, bytes)
                .unwrap_err()
                .to_string()
                .contains("entry limit")
        );
        assert!(
            store
                .nrtm3_journal("TEST", 2, Some(3), 2, bytes - 1)
                .unwrap_err()
                .to_string()
                .contains("byte limit")
        );

        // Reusing an earlier serial after replacement would collide with any stale history.
        store.replace_source("TEST", [Ok(old.clone())])?;
        store.apply_nrtm3(
            "TEST",
            (2, 2),
            Some(1),
            [Ok(Operation {
                kind: Kind::Delete,
                serial: 2,
                object: old,
            })],
        )?;
        assert_eq!(
            store.nrtm3_journal("TEST", 2, None, 2, bytes)?.unwrap().1[0].kind,
            Kind::Delete
        );
        store.replace_source("TEST", [])?;
        assert!(store.nrtm3_journal("TEST", 2, None, 2, bytes).is_err());
        let read = store.db.begin_read()?;
        assert!(read.open_table(JOURNAL)?.is_empty()?);
        Ok(())
    }

    #[test]
    fn mirror_class_filter_is_reported_only_when_it_removes_a_class() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let store = Store::open(&directory.path().join("filters.redb"))?;
        let object = |source: &str| {
            crate::rpsl::parse(&format!(
                "route: 192.0.2.0/24\norigin: AS64496\nsource: {source}\n"
            ))
            .map_err(anyhow::Error::msg)
        };
        let every: HashSet<String> = crate::rpsl::SUPPORTED_CLASSES
            .iter()
            .map(|class| (*class).to_owned())
            .collect();
        let some: HashSet<String> = ["route6", "route"].map(String::from).into();
        store.replace_source("PLAIN", [object("PLAIN")])?;
        for (source, classes) in [("SOME", some), ("EVERY", every)] {
            store.replace_source(source, [object(source)])?;
            store.confirm_mirror_base(source, 5, &classes)?;
        }
        assert_eq!(store.mirror_class_filter("PLAIN")?, None);
        assert_eq!(
            store.mirror_class_filter("SOME")?,
            Some(vec!["route".to_owned(), "route6".to_owned()])
        );
        assert_eq!(store.mirror_class_filter("EVERY")?, None);
        Ok(())
    }

    #[test]
    fn nrtm3_journal_expires_only_old_records_from_the_named_source() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("registry.redb");
        let store = Store::open(&path)?;
        let delete = |source, serial| {
            Ok(Operation {
                kind: Kind::Delete,
                serial,
                object: object(source, "aut-num", "AS64497"),
            })
        };
        for source in ["TEST", "TEST2"] {
            store.replace_source(source, [Ok(object(source, "aut-num", "AS64496"))])?;
            store.apply_nrtm3(
                source,
                (1, 2),
                Some(0),
                [delete(source, 1), delete(source, 2)],
            )?;
        }
        let end = NRTM3_RETAINED_OPERATIONS + 4;
        store.apply_nrtm3(
            "TEST",
            (3, end),
            None,
            (3..=end).map(|serial| delete("TEST", serial)),
        )?;
        assert!(
            store
                .nrtm3_journal("TEST", 4, None, 4097, usize::MAX)
                .is_err()
        );
        let (_, retained) = store
            .nrtm3_journal("TEST", 5, None, 4096, usize::MAX)?
            .unwrap();
        assert_eq!(retained.len(), 4096);
        assert_eq!(retained.first().unwrap().serial, 5);
        assert_eq!(retained.last().unwrap().serial, end);
        assert_eq!(
            store
                .nrtm3_journal("TEST2", 1, None, 2, usize::MAX)?
                .unwrap()
                .1
                .len(),
            2
        );

        assert_eq!(store.verify()?, 2);
        let write = store.db.begin_write()?;
        write.open_table(JOURNAL)?.remove(("TEST", 6))?;
        write.commit()?;
        assert!(
            store
                .nrtm3_journal("TEST", 5, Some(7), 3, usize::MAX)
                .is_err()
        );
        assert!(
            store
                .verify()
                .unwrap_err()
                .to_string()
                .contains("serial gap")
        );

        let write = store.db.begin_write()?;
        let operation = &retained[1].object;
        write.open_table(JOURNAL)?.insert(
            ("TEST", 6),
            (
                false,
                operation.class.as_str(),
                operation.key.as_str(),
                operation.text.as_str(),
            ),
        )?;
        write.open_table(SERIALS)?.insert("TEST", end + 1)?;
        // Remove the oldest row to keep this synthetic history within the retention window.
        write.open_table(JOURNAL)?.remove(("TEST", 5))?;
        write.commit()?;
        assert!(
            store
                .verify()
                .unwrap_err()
                .to_string()
                .contains("does not end at the committed serial")
        );

        let write = store.db.begin_write()?;
        write.open_table(SERIALS)?.remove("TEST")?;
        write.commit()?;
        assert!(
            store
                .verify()
                .unwrap_err()
                .to_string()
                .contains("no corresponding source serial")
        );
        Ok(())
    }

    #[test]
    fn nrtm3_journal_without_backfill_reports_old_serial_as_unavailable() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("registry.redb");
        let store = Store::open(&path)?;
        let old = object("TEST", "aut-num", "AS64496");
        store.replace_source("TEST", [Ok(old.clone())])?;
        store.apply_nrtm3(
            "TEST",
            (9, 9),
            Some(8),
            [Ok(Operation {
                kind: Kind::Delete,
                serial: 9,
                object: old.clone(),
            })],
        )?;
        let write = store.db.begin_write()?;
        assert!(write.delete_table(JOURNAL)?);
        write.commit()?;
        drop(store);
        let store = Store::open_for_service(&path)?;
        assert_eq!(store.source_serial("TEST")?, Some(9));
        assert_eq!(store.verify()?, 0);
        assert!(store.nrtm3_journal("TEST", 9, None, 1, usize::MAX).is_err());
        assert_eq!(store.nrtm3_journal("TEST", 10, None, 1, usize::MAX)?, None);
        store.apply_nrtm3(
            "TEST",
            (10, 10),
            None,
            [Ok(Operation {
                kind: Kind::Add,
                serial: 10,
                object: old,
            })],
        )?;
        assert_eq!(
            store
                .nrtm3_journal("TEST", 10, None, 1, usize::MAX)?
                .unwrap()
                .0,
            10
        );
        Ok(())
    }

    #[test]
    fn compaction_preserves_sources_and_journal_after_reopen() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("registry.redb");
        let route = object("TEST", "route", "192.0.2.0/24AS64496");
        let other = object("TEST2", "aut-num", "AS64497");
        let sources = [String::from("TEST"), String::from("TEST2")];
        let store = Store::open(&path)?;
        let remarks = "x".repeat(8192);
        store.replace_source(
            "TEST",
            (1..=128).map(|asn| {
                let mut record = object("TEST", "aut-num", &format!("AS{asn}"));
                record.text.push_str(&format!("remarks: {remarks}\n"));
                Ok(record)
            }),
        )?;
        store.replace_source("TEST2", [Ok(other.clone())])?;
        store.replace_source("TEST", [Ok(object("TEST", "aut-num", "AS64496"))])?;
        store.apply_nrtm3(
            "TEST",
            (10, 10),
            Some(9),
            [Ok(Operation {
                kind: Kind::Add,
                serial: 10,
                object: route.clone(),
            })],
        )?;
        drop(store);

        let mut store = Store::open_existing(&path)?;
        store.compact()?;
        drop(store);
        let store = Store::open_existing(&path)?;
        assert_eq!(store.verify()?, 3);
        assert_eq!(store.exact("AS64497", &sources, 2)?, [other]);
        assert_eq!(
            store.routes_at_prefix("route", "192.0.2.0/24", &sources, 2)?,
            std::slice::from_ref(&route)
        );
        assert_eq!(store.source_serial("TEST")?, Some(10));
        let (end, journal) = store
            .nrtm3_journal("TEST", 10, None, 1, route.text.len())?
            .unwrap();
        assert_eq!(end, 10);
        assert_eq!(
            journal,
            [Operation {
                kind: Kind::Add,
                serial: 10,
                object: route
            }]
        );
        Ok(())
    }

    #[test]
    fn verifies_index_coverage_and_dangling_references() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("registry.redb");
        assert!(Store::open_existing(&path).is_err());
        assert!(Store::open_for_service(&path).is_err());
        assert!(!path.exists());
        drop(Database::create(&path)?);
        assert!(Store::open_for_service(&path).is_err());
        assert!(Store::open_existing(&path)?.verify().is_err());
        assert!(
            Store::open_existing(&path)?
                .compact()
                .unwrap_err()
                .to_string()
                .contains("verifying registry before compaction")
        );

        let store = Store::open(&path)?;
        store.replace_source("TEST", [Ok(object("TEST", "aut-num", "AS64496"))])?;

        let write = store.db.begin_write()?;
        assert!(
            write
                .open_multimap_table(EXACT)?
                .remove(("TEST", "AS64496"), "aut-num")?
        );
        write.commit()?;
        assert!(
            store
                .verify()
                .unwrap_err()
                .to_string()
                .contains("missing from")
        );

        let write = store.db.begin_write()?;
        write
            .open_multimap_table(EXACT)?
            .insert(("TEST", "AS64497"), "aut-num")?;
        write.commit()?;
        assert!(
            store
                .verify()
                .unwrap_err()
                .to_string()
                .contains("points to")
        );
        Ok(())
    }

    #[test]
    fn failed_replacement_rolls_back_data_and_index() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let store = Store::open(&dir.path().join("registry.redb"))?;
        let sources = [String::from("TEST")];
        store.replace_source("TEST", [Ok(object("TEST", "aut-num", "AS64496"))])?;
        assert!(
            store
                .replace_source(
                    "TEST",
                    [
                        Ok(object("TEST", "aut-num", "AS64497")),
                        Err(anyhow::anyhow!("snapshot stream failed")),
                    ],
                )
                .is_err()
        );
        assert!(
            store
                .replace_source(
                    "TEST",
                    [
                        Ok(object("TEST", "aut-num", "AS64497")),
                        Ok(object("TEST", "aut-num", "AS64497")),
                    ],
                )
                .is_err()
        );
        assert_eq!(store.exact("AS64496", &sources, 10)?.len(), 1);
        assert!(store.exact("AS64497", &sources, 10)?.is_empty());
        Ok(())
    }

    #[test]
    fn export_selects_only_the_named_source_and_separates_raw_objects() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let store = Store::open(&dir.path().join("registry.redb"))?;
        let mut first = object("TEST", "aut-num", "AS64496");
        first.text.pop();
        let second = object("TEST", "aut-num", "AS64497");
        let expected = format!("{}\n\n{}\n", first.text, second.text);
        store.replace_source("TEST", [Ok(second), Ok(first)])?;
        store.replace_source("TEST2", [Ok(object("TEST2", "aut-num", "AS64498"))])?;

        let mut output = Vec::new();
        assert_eq!(store.export_source("test", &mut output)?, 2);
        assert_eq!(output, expected.as_bytes());
        output.clear();
        assert!(store.export_source("MISSING", &mut output).is_err());
        assert!(output.is_empty());
        Ok(())
    }

    #[test]
    fn public_export_borrows_large_records_and_redacts_sensitive_attributes() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let store = Store::open(&dir.path().join("export.redb"))?;
        let policy = format!(
            "filter-set: FLTR-LARGE\r\nfilter: {}\r\nsource: TEST\r\n",
            "AS64496 OR ".repeat(100_000) + "AS64497"
        );
        let sensitive = "mntner: TEST-MNT\nauth: BCRYPT-PW private-fixture\n+ folded-secret\nremarks: registro.br ownerid: private-owner\n+ continued-owner\nrpki-ov-state: valid\nremarks: public remark\n# private comment\nsource: TEST\n";
        store.replace_source(
            "TEST",
            [&policy, sensitive]
                .into_iter()
                .map(|text| crate::rpsl::parse_snapshot(text).map_err(anyhow::Error::msg)),
        )?;
        store.replace_source("OTHER", [Ok(object("OTHER", "aut-num", "AS64498"))])?;
        let mut output = Vec::new();
        assert_eq!(store.export_public_source("TEST", &mut output)?, (2, None));
        let expected =
            format!("{policy}\nmntner: TEST-MNT\nremarks: public remark\nsource: TEST\n\n");
        assert_eq!(output, expected.as_bytes());
        // An ordinary policy remains borrowed, including original CRLF bytes.
        assert!(matches!(
            crate::rpsl::public_text(&policy),
            Cow::Borrowed(_)
        ));
        assert!(
            store
                .export_public_source("TEST", std::io::Cursor::new(&mut [0; 1][..]))
                .is_err()
        );
        let mut raw = Vec::new();
        assert_eq!(store.export_source("TEST", &mut raw)?, 2);
        assert!(String::from_utf8(raw)?.contains("private-fixture"));
        Ok(())
    }

    #[test]
    fn route_lookup_selects_the_exact_prefix_in_source_order() -> Result<()> {
        check_writable_stores(check_route_lookup_order)
    }

    fn check_route_lookup_order(store: &Store) -> Result<()> {
        let sources = [String::from("TEST2"), String::from("TEST")];
        let first = object("TEST2", "route", "192.0.2.0/24AS64497");
        let second = object("TEST", "route", "192.0.2.0/24AS64496");
        let third = object("TEST", "route", "192.0.2.0/24AS64498");
        let ipv6 = object("TEST", "route6", "2001:DB8::/32AS64496");
        store.replace_source("TEST2", [Ok(first.clone())])?;
        store.replace_source(
            "TEST",
            [
                Ok(object("TEST", "route", "192.0.2.0/23AS64496")),
                Ok(object("TEST", "route", "192.0.2.0/25AS64496")),
                Ok(third.clone()),
                Ok(second.clone()),
                Ok(ipv6.clone()),
            ],
        )?;
        let expected = [first, second, third];
        assert_eq!(
            store.origins_at_prefix("route", "192.0.2.0/24", &sources, 8)?,
            ["AS64497", "AS64496", "AS64498"]
        );
        assert_eq!(
            store.origins_at_prefix("route", "192.0.2.0/24", &sources, 2)?,
            ["AS64497", "AS64496"]
        );
        assert_eq!(
            store.origins_at_prefix("route6", "2001:DB8::/32", &sources, 8)?,
            ["AS64496"]
        );
        assert_eq!(
            store.routes_at_prefix("route", "192.0.2.0/24", &sources, 8)?,
            expected
        );
        assert_eq!(
            store.routes_at_prefix("route", "192.0.2.0/24", &sources, 2)?,
            expected[..2]
        );
        assert_eq!(
            store.routes_at_prefix("route", "192.0.2.0/24", &sources[1..], 8)?,
            expected[1..]
        );
        assert_eq!(
            store.routes_at_prefix("route6", "2001:DB8::/32", &sources, 8)?,
            [ipv6]
        );
        assert!(
            store
                .routes_at_prefix("route", "192.0.2.0/24", &sources, 0)?
                .is_empty()
        );
        assert!(
            store
                .routes_at_prefix("route", "192.0.2.0/24", &[], 8)?
                .is_empty()
        );
        Ok(())
    }

    #[test]
    fn route_covering_queries_select_the_nearest_prefix_across_sources() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let store = Store::open(&dir.path().join("registry.redb"))?;
        let sources = [String::from("TEST2"), String::from("TEST")];
        let high_parent = object("TEST2", "route", "192.0.0.0/16AS64498");
        let high_root = object("TEST2", "route", "0.0.0.0/0AS0");
        let exact = object("TEST", "route", "192.0.2.0/24AS64496");
        let close = object("TEST", "route", "192.0.2.0/23AS64496");
        let close_other_origin = object("TEST", "route", "192.0.2.0/23AS4294967295");
        store.replace_source("TEST2", [Ok(high_parent.clone()), Ok(high_root.clone())])?;
        store.replace_source(
            "TEST",
            [
                Ok(close_other_origin.clone()),
                Ok(exact.clone()),
                Ok(close.clone()),
            ],
        )?;

        let nearest = PrefixMatch::ClosestCovering;
        let all = PrefixMatch::AllCovering;
        assert_eq!(
            store.routes_matching_prefix("route", "192.0.2.0/24", nearest, &sources, 8)?,
            [close.clone(), close_other_origin.clone()]
        );
        assert_eq!(
            store.routes_matching_prefix("route", "192.0.2.0/24", nearest, &sources[..1], 8)?,
            std::slice::from_ref(&high_parent)
        );
        assert_eq!(
            store.routes_matching_prefix("route", "192.0.2.0/24", all, &sources, 8)?,
            [
                high_parent,
                high_root.clone(),
                exact,
                close,
                close_other_origin
            ]
        );
        assert_eq!(
            store.routes_matching_prefix("route", "0.0.0.0/0", all, &sources, 1)?,
            [high_root]
        );
        assert!(
            store
                .routes_matching_prefix("route", "0.0.0.0/0", nearest, &sources, 8)?
                .is_empty()
        );
        Ok(())
    }

    #[test]
    fn route_descendants_exclude_exact_sibling_and_ancestor_prefixes() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let store = Store::open(&dir.path().join("registry.redb"))?;
        let sources = [String::from("TEST2"), String::from("TEST")];
        let high = object("TEST2", "route6", "2001:DB8:0:FFFF::/64AS64496");
        let first = object("TEST", "route6", "2001:DB8::/33AS64496");
        let last = object(
            "TEST",
            "route6",
            "2001:DB8:FFFF:FFFF:FFFF:FFFF:FFFF:FFFF/128AS4294967295",
        );
        store.replace_source("TEST2", [Ok(high.clone())])?;
        store.replace_source(
            "TEST",
            [
                Ok(object("TEST", "route6", "::/0AS64496")),
                Ok(object("TEST", "route6", "2001:DB8::/31AS64496")),
                Ok(object("TEST", "route6", "2001:DB8::/32AS64496")),
                Ok(object("TEST", "route6", "2001:DB9::/32AS64496")),
                Ok(object("TEST", "route", "0.0.0.0/0AS64496")),
                Ok(first.clone()),
                Ok(last.clone()),
            ],
        )?;
        let more = PrefixMatch::MoreSpecific;
        let expected = [high, first, last];
        assert_eq!(
            store.routes_matching_prefix("route6", "2001:DB8::/32", more, &sources, 8)?,
            expected
        );
        assert_eq!(
            store.routes_matching_prefix("route6", "2001:DB8::/32", more, &sources, 2)?,
            expected[..2]
        );
        assert_eq!(
            store.routes_matching_prefix("route6", "2001:DB8::/32", more, &sources[1..], 8)?,
            expected[1..]
        );
        assert_eq!(
            store
                .routes_matching_prefix("route6", "::/0", more, &sources, 20)?
                .len(),
            6
        );
        assert!(
            store
                .routes_matching_prefix("route6", "2001:DB8::/128", more, &sources, 8)?
                .is_empty()
        );
        Ok(())
    }

    #[test]
    fn prefix_index_backfills_and_tracks_committed_replacement() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("registry.redb");
        let sources = [String::from("TEST")];
        let old = object("TEST", "route", "192.0.2.0/24AS64496");
        let new = object("TEST", "route", "192.0.3.0/24AS64496");
        let store = Store::open(&path)?;
        store.replace_source("TEST", [Ok(old.clone())])?;
        let write = store.db.begin_write()?;
        assert!(write.delete_table(PREFIXES)?);
        write.commit()?;
        drop(store);
        let store = Store::open(&path)?;
        let query = || {
            store.routes_matching_prefix(
                "route",
                "192.0.2.0/23",
                PrefixMatch::MoreSpecific,
                &sources,
                8,
            )
        };
        assert_eq!(query()?, std::slice::from_ref(&old));
        assert!(
            store
                .replace_source(
                    "TEST",
                    [Ok(new.clone()), Err(anyhow::anyhow!("import failed"))]
                )
                .is_err()
        );
        assert_eq!(query()?, std::slice::from_ref(&old));
        let replacement = std::iter::once_with(|| {
            assert_eq!(query().unwrap(), [old]);
            Ok(new.clone())
        });
        store.replace_source("TEST", replacement)?;
        assert_eq!(query()?, [new]);
        assert_eq!(store.verify()?, 1);

        let write = store.db.begin_write()?;
        write.open_table(PREFIXES)?.remove(prefix_index_key(
            "TEST",
            "route",
            "192.0.3.0/24",
            "AS64496",
        )?)?;
        write.commit()?;
        assert!(
            store
                .verify()
                .unwrap_err()
                .to_string()
                .contains("missing from the route prefix index")
        );
        Ok(())
    }

    #[test]
    fn origin_lookup_is_bounded_deduplicated_and_transactional() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let store = Store::open(&dir.path().join("registry.redb"))?;
        let sources = [String::from("TEST2"), String::from("TEST")];
        store.replace_source(
            "TEST2",
            [
                Ok(object("TEST2", "route", "198.51.100.0/24AS64496")),
                Ok(object("TEST2", "route", "192.0.2.0/24AS64496")),
                Ok(object("TEST2", "route6", "2001:DB8::/32AS64496")),
                Ok(object("TEST2", "route", "203.0.113.0/24AS64497")),
            ],
        )?;
        store.replace_source(
            "TEST",
            [
                Ok(object("TEST", "route", "198.51.100.0/24AS64496")),
                Ok(object("TEST", "route", "192.0.2.0/24AS64496")),
                Ok(object("TEST", "route", "203.0.113.0/24AS64496")),
            ],
        )?;
        let expected = ["192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24"];
        assert_eq!(
            store.origin_prefixes("route", "AS64496", &sources, 3)?,
            expected
        );
        assert_eq!(
            store.origin_prefixes("route", "AS64496", &sources, 2)?,
            expected[..2]
        );
        assert_eq!(
            store.origin_prefixes("route", "AS64496", &sources[..1], 3)?,
            expected[..2]
        );
        assert_eq!(
            store.origin_prefixes("route6", "AS64496", &sources, 3)?,
            ["2001:db8::/32"]
        );
        assert!(
            store
                .origin_prefixes("route", "AS64496", &sources, 0)?
                .is_empty()
        );

        assert!(
            store
                .replace_source(
                    "TEST",
                    [
                        Ok(object("TEST", "route", "10.0.0.0/8AS64496")),
                        Err(anyhow::anyhow!("input failed"))
                    ]
                )
                .is_err()
        );
        assert_eq!(
            store.origin_prefixes("route", "AS64496", &sources, 3)?,
            expected
        );
        let replacement = std::iter::once_with(|| {
            assert_eq!(
                store
                    .origin_prefixes("route", "AS64496", &sources, 3)
                    .unwrap(),
                expected
            );
            Ok(object("TEST", "route", "10.0.0.0/8AS64496"))
        });
        store.replace_source("TEST", replacement)?;
        assert_eq!(
            store.origin_prefixes("route", "AS64496", &sources, 3)?,
            ["192.0.2.0/24", "198.51.100.0/24", "10.0.0.0/8"]
        );
        assert_eq!(store.verify()?, 5);
        Ok(())
    }

    #[test]
    fn open_backfills_origin_index_and_verify_detects_missing_routes() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("registry.redb");
        let sources = [String::from("TEST")];
        let store = Store::open(&path)?;
        store.replace_source("TEST", [Ok(object("TEST", "route", "192.0.2.0/24AS64496"))])?;
        let write = store.db.begin_write()?;
        assert!(write.delete_multimap_table(ORIGINS)?);
        write.commit()?;
        drop(store);
        let store = Store::open(&path)?;
        assert_eq!(
            store.origin_prefixes("route", "AS64496", &sources, 1)?,
            ["192.0.2.0/24"]
        );
        assert_eq!(store.verify()?, 1);

        let write = store.db.begin_write()?;
        assert!(
            write
                .open_multimap_table(ORIGINS)?
                .remove(("TEST", "route", "AS64496"), "192.0.2.0/24")?
        );
        write.commit()?;
        assert!(
            store
                .verify()
                .unwrap_err()
                .to_string()
                .contains("missing from the route origin index")
        );

        let write = store.db.begin_write()?;
        write
            .open_multimap_table(ORIGINS)?
            .insert(("TEST", "route", "AS64496"), "192.0.3.0/24")?;
        write.commit()?;
        assert!(
            store
                .verify()
                .unwrap_err()
                .to_string()
                .contains("points to a missing route")
        );
        Ok(())
    }

    #[test]
    fn shared_reads_rotate_on_non_set_writes() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let store = Store::open(&dir.path().join("registry.redb"))?;
        let sources = [String::from("TEST")];
        let old = store.query_view()?;
        let count = || store.exact("ONE", &sources, 10).map(|v| v.len());
        assert_eq!(old.run(count)?, 0);
        assert!(Arc::ptr_eq(
            &old.transaction,
            &store.query_view()?.transaction
        ));
        store.replace_source("TEST", [Ok(object("TEST", "person", "ONE"))])?;
        let new = store.query_view()?;
        assert!(!Arc::ptr_eq(&old.transaction, &new.transaction));
        assert!(
            new.run(|| store.first("person", "ONE", &sources))?
                .is_some()
        );
        let reader = new.tables.objects.get().unwrap().clone();
        assert_eq!(new.run(count)?, 1);
        assert!(Arc::ptr_eq(&reader, new.tables.objects.get().unwrap()));
        assert!(
            old.run(|| store.first("person", "ONE", &sources))?
                .is_none()
        );
        assert_eq!(old.run(count)?, 0);
        Ok(())
    }

    #[test]
    fn shared_origin_table_is_pinned_to_the_read_transaction() -> Result<()> {
        check_writable_stores(check_pinned_origin_table)
    }

    fn check_pinned_origin_table(store: &Store) -> Result<()> {
        let sources = ["TEST".to_owned()];
        let find = || store.origin_prefixes("route", "AS64496", &sources, 8);
        store.replace_source("TEST", [Ok(object("TEST", "route", "192.0.2.0/24AS64496"))])?;
        let before = store.query_view()?;
        assert_eq!(before.run(find)?, ["192.0.2.0/24"]);
        let same = store.query_view()?;
        assert_eq!(same.run(find)?, ["192.0.2.0/24"]);
        assert!(Arc::ptr_eq(
            before.tables.origins.get().unwrap(),
            same.tables.origins.get().unwrap()
        ));
        store.replace_source("TEST", [Ok(object("TEST", "route", "192.0.2.0/24AS64497"))])?;
        let after = store.query_view()?;
        assert!(after.run(find)?.is_empty());
        assert_eq!(before.run(find)?, ["192.0.2.0/24"]);
        assert!(!Arc::ptr_eq(
            before.tables.origins.get().unwrap(),
            after.tables.origins.get().unwrap()
        ));
        Ok(())
    }

    #[test]
    fn readers_observe_old_snapshot_until_commit() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let store = Store::open(&dir.path().join("registry.redb"))?;
        let sources = [String::from("TEST"), String::from("TEST2")];
        store.replace_source("TEST", [Ok(object("TEST", "aut-num", "AS64496"))])?;
        store.replace_source("TEST2", [Ok(object("TEST2", "aut-num", "AS64496"))])?;

        let new_snapshot = std::iter::once_with(|| {
            assert_eq!(store.exact("AS64496", &sources, 10).unwrap().len(), 2);
            assert!(store.exact("AS64497", &sources, 10).unwrap().is_empty());
            Ok(object("TEST", "aut-num", "AS64497"))
        });
        store.replace_source("TEST", new_snapshot)?;

        let old = store.exact("AS64496", &sources, 10)?;
        assert_eq!(old.len(), 1);
        assert_eq!(old[0].source, "TEST2");
        assert_eq!(store.exact("AS64497", &sources, 10)?.len(), 1);
        Ok(())
    }

    #[test]
    fn process_crash_preserves_commit_and_rolls_back_replacement() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("registry.redb");
        let marker = path.with_extension("ready");
        let mut child = CrashChild(
            Command::new(env::current_exe()?)
                .args([
                    "--ignored",
                    "--exact",
                    "storage::tests::crash_replacement_child",
                ])
                .env(CRASH_TEST_DATABASE, &path)
                .spawn()?,
        );
        let deadline = Instant::now() + Duration::from_secs(30);
        loop {
            if let Some(status) = child.0.try_wait()? {
                anyhow::bail!(
                    "crash test child exited before reaching the interruption point: {status}"
                );
            }
            if fs::read(&marker).is_ok_and(|bytes| bytes == CRASH_TEST_READY) {
                break;
            }
            ensure!(
                Instant::now() < deadline,
                "timed out waiting for interrupted replacement"
            );
            thread::sleep(Duration::from_millis(20));
        }
        child.0.kill()?;
        ensure!(
            !child.0.wait()?.success(),
            "crash test child was not terminated"
        );

        let store = Store::open_existing(&path)?;
        let sources = [String::from("TEST")];
        let old = "192.0.2.0/24AS64496";
        let new = "198.51.100.0/24AS64496";
        assert_eq!(
            store.exact(old, &sources, 2)?,
            [object("TEST", "route", old)]
        );
        assert!(store.exact(new, &sources, 2)?.is_empty());
        assert_eq!(
            store.origin_prefixes("route", "AS64496", &sources, 2)?,
            ["192.0.2.0/24"]
        );
        assert_eq!(store.verify()?, 1);
        Ok(())
    }

    #[test]
    #[ignore = "subprocess helper for process_crash_preserves_commit_and_rolls_back_replacement"]
    fn crash_replacement_child() -> Result<()> {
        let Some(path) = env::var_os(CRASH_TEST_DATABASE).map(PathBuf::from) else {
            return Ok(());
        };
        let store = Store::open(&path)?;
        store.replace_source("TEST", [Ok(object("TEST", "route", "192.0.2.0/24AS64496"))])?;
        let replacement = std::iter::once(Ok(object("TEST", "route", "198.51.100.0/24AS64496")))
            .chain(std::iter::once_with(|| {
                // The first object and both index entries have been inserted by now.
                let mut marker = fs::File::create(path.with_extension("ready"))?;
                marker.write_all(CRASH_TEST_READY)?;
                marker.flush()?;
                // Exit even if the parent itself is interrupted before it can clean up.
                thread::sleep(Duration::from_secs(60));
                anyhow::bail!("crash test child was not terminated")
            }));
        store.replace_source("TEST", replacement)?;
        anyhow::bail!("crash test child unexpectedly finished the replacement")
    }
}
