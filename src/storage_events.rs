//! A total order over the changes of all sources, for the IRRd event stream.
//!
//! The order exists only in memory. It starts when the first admitted client
//! asks for it, is recorded where source writes commit, and ends with the
//! process. Object text stays in the journal of each source. Every serial from
//! an earlier process, or one whose journal rows have expired, is refused, so
//! a reader can never miss a change unknowingly.

use std::{
    collections::{BTreeMap, VecDeque},
    sync::{Mutex, MutexGuard},
};

use tokio::sync::watch;

use super::*;
use crate::{network_prefix::Prefix, rpki::Snapshot};

/// Commits kept in the order; the journal of each source is usually shorter.
const MAX_ENTRIES: usize = 65_536;
/// Visibility changes kept in the order, and accepted from one RPKI update.
const MAX_FLIPS: usize = 200_000;
const MAX_FLIPS_PER_UPDATE: usize = 50_000;
/// One batch for one reader. A single larger object is still delivered.
const BATCH_EVENTS: u64 = 256;
const BATCH_BYTES: usize = 1024 * 1024;
/// 1 January 2026: a clock before this has not been set.
const EARLIEST_CLOCK: u64 = 1_767_225_600;
const SERIAL_BITS: u32 = 21;

/// Sources offered over HTTP, in configured order.
pub(crate) struct Scope {
    pub sources: Vec<String>,
    pub authoritative: HashSet<String>,
}

#[derive(Clone, Copy, Default)]
struct State {
    authority: Option<u64>,
    mirror: Option<u64>,
    filtered: bool,
    /// False after a commit whose outcome is uncertain.
    known: bool,
}

enum Body {
    /// Consecutive journal rows of the source, from this serial.
    Journal {
        serial: u64,
        origin: &'static str,
        /// Offsets of rows whose route validator data hid at that time,
        /// ascending. No reader can hold those: hiding a route which readers
        /// may hold is a flip, and so is revealing one.
        hidden: Arc<[u32]>,
    },
    /// Routes which crossed the RPKI invalid boundary.
    Flips(Arc<[Flip]>),
    Reload,
}

struct Flip {
    class: &'static str,
    key: String,
    hidden: bool,
}

struct Entry {
    first: u64,
    last: u64,
    source: Arc<str>,
    at: u64,
    body: Body,
}

struct Inner {
    /// Newest serial which is no longer in `entries`.
    base: u64,
    head: u64,
    entries: VecDeque<Entry>,
    /// Flips and hidden journal rows in `entries`.
    flips: usize,
    states: HashMap<Arc<str>, State>,
    /// Latest full reload of each source: its serial and time.
    reloads: HashMap<Arc<str>, (u64, u64)>,
    changed: Option<u64>,
    /// The validator view every reader applies. It changes in the same step as
    /// the visibility changes it causes are recorded.
    applied: Option<Arc<Snapshot>>,
}

pub(crate) struct Log {
    scope: Scope,
    /// Journalled sources can still be invisible for reasons which leave no
    /// journal entry; those are never streamed.
    suppressible: HashSet<String>,
    /// Sources whose routes validator data can hide.
    validated: HashSet<String>,
    started: u64,
    head: watch::Sender<u64>,
    inner: Mutex<Inner>,
}

/// What one write transaction is about to commit.
pub(super) struct Observed {
    state: State,
    body: Option<(u64, Body)>,
}

/// The order, the registry and the validator view at one instant.
pub(crate) struct Pin {
    pub serial: u64,
    pub changed: Option<u64>,
    view: QueryView,
}

pub(crate) struct Row<'a> {
    pub source: &'a str,
    pub class: &'a str,
    pub key: &'a str,
    /// Without credentials.
    pub text: Cow<'a, str>,
    pub updated: Option<u64>,
}

pub(crate) enum Event {
    Change {
        serial: u64,
        journal_serial: Option<u64>,
        add: bool,
        origin: &'static str,
        at: u64,
        /// Text is without credentials. It is empty for a deletion of an
        /// object which is hidden now: only its identity may be sent.
        object: Object,
    },
    Extended {
        serial: u64,
        at: u64,
        source: Arc<str>,
    },
    Reload {
        serial: u64,
        at: u64,
        source: Arc<str>,
    },
}

pub(crate) enum Batch<T = Event> {
    Events {
        events: Vec<T>,
        next: u64,
    },
    /// Visibility is unknown until validator data arrives.
    Waiting,
    /// The history after the requested serial is not available.
    Lost {
        oldest: u64,
        newest: u64,
    },
}

/// Origin validation hides routes and has no current data.
#[derive(Debug)]
pub(crate) struct NotReady;
impl std::fmt::Display for NotReady {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("RPKI validation unavailable")
    }
}
impl std::error::Error for NotReady {}

/// Microseconds since the epoch as Python's `str(datetime)` in UTC.
pub(crate) fn utc_text(micros: u64) -> Result<String> {
    object_times::render(micros)
}

pub(crate) fn now_micros() -> Result<u64> {
    object_times::now()
}

/// Higher than any serial of an earlier process while the clock advances, and
/// unlikely to equal one if it does not. Exact as a JSON number (below 2^53).
fn first_serial() -> Result<u64> {
    let seconds = object_times::now()? / 1_000_000;
    ensure!(
        seconds >= EARLIEST_CLOCK,
        "the system clock is not set; event serials would repeat"
    );
    let mut random = [0; 4];
    getrandom::fill(&mut random).map_err(|error| anyhow::anyhow!("random serial: {error}"))?;
    let random = u64::from(u32::from_le_bytes(random)) & ((1 << SERIAL_BITS) - 1);
    Ok((seconds << SERIAL_BITS) | random)
}

impl State {
    fn read(read: &ReadTransaction, source: &str) -> Result<Self> {
        let filtered = match read.open_table(MIRROR_FILTERS) {
            Ok(table) => table.get(source)?.is_some(),
            Err(redb::TableError::TableDoesNotExist(_)) => false,
            Err(error) => return Err(error.into()),
        };
        Ok(Self {
            authority: read_serial(read, AUTH_NRTM3_SERIALS, source)?,
            mirror: read_serial(read, SERIALS, source)?,
            filtered,
            known: true,
        })
    }

    fn staged(write: &WriteTransaction, source: &str) -> Result<Self> {
        let serial = |table| -> Result<Option<u64>> {
            let table = write.open_table(table)?;
            Ok(table.get(source)?.map(|serial| serial.value()))
        };
        Ok(Self {
            authority: serial(AUTH_NRTM3_SERIALS)?,
            mirror: serial(SERIALS)?,
            filtered: write.open_table(MIRROR_FILTERS)?.get(source)?.is_some(),
            known: true,
        })
    }
}

impl Inner {
    fn reload_after(&self, source: &str, serial: u64) -> bool {
        self.reloads
            .get(source)
            .is_some_and(|(reload, _)| *reload > serial)
    }

    fn append(&mut self, source: Arc<str>, at: u64, count: u64, body: Body) {
        let (first, last) = (self.head + 1, self.head + count);
        self.head = last;
        self.changed = Some(at);
        match &body {
            Body::Reload => {
                self.reloads.insert(source.clone(), (last, at));
            }
            Body::Flips(flips) => self.flips += flips.len(),
            Body::Journal { hidden, .. } => self.flips += hidden.len(),
        }
        self.entries.push_back(Entry {
            first,
            last,
            source,
            at,
            body,
        });
        while self.entries.len() > MAX_ENTRIES || self.flips > MAX_FLIPS {
            let Some(old) = self.entries.pop_front() else {
                break;
            };
            self.flips -= match &old.body {
                Body::Flips(flips) => flips.len(),
                Body::Journal { hidden, .. } => hidden.len(),
                Body::Reload => 0,
            };
            self.base = old.last;
        }
    }
}

impl Log {
    fn inner(&self) -> MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(|error| error.into_inner())
    }

    /// Follows the newest serial.
    pub fn subscribe(&self) -> watch::Receiver<u64> {
        self.head.subscribe()
    }

    fn streams(&self, source: &str, state: &State) -> bool {
        !self.suppressible.contains(source)
            && match (state.authority, state.mirror) {
                (Some(_), _) => true,
                (None, Some(_)) => !state.filtered,
                // An authority before its first change.
                (None, None) => self.scope.authoritative.contains(source),
            }
    }

    /// Classify a transaction before its commit. Anything which is not an
    /// exact extension of the journal is a reload. This never fails: a problem
    /// here must not reject the write itself.
    pub(super) fn observe(&self, write: &WriteTransaction, source: &str) -> Option<Observed> {
        let (old, view) = {
            let inner = self.inner();
            let view = inner.applied.clone();
            let view = view.filter(|_| self.validated.contains(source));
            (*inner.states.get(source)?, view)
        };
        let observed = State::staged(write, source).and_then(|state| {
            let body = match (self.streams(source, &old), self.streams(source, &state)) {
                (false, false) => None,
                (true, true) if old.known => Some(
                    extension(write, source, &old, &state, view.as_deref())?
                        .unwrap_or((1, Body::Reload)),
                ),
                _ => Some((1, Body::Reload)),
            };
            Ok(Observed { state, body })
        });
        Some(observed.unwrap_or_else(|error| {
            tracing::warn!(%source, error = %format!("{error:#}"), "event stream could not follow a change; clients reload the source");
            Observed {
                state: State::default(),
                body: Some((1, Body::Reload)),
            }
        }))
    }

    /// Record the outcome, in commit order.
    pub(super) fn settle(&self, source: &str, observed: Option<Observed>, committed: bool) {
        let Some(observed) = observed else { return };
        let mut inner = self.inner();
        let Some((name, _)) = inner.states.get_key_value(source) else {
            return;
        };
        let name = name.clone();
        if committed {
            inner.states.insert(name.clone(), observed.state);
            if let Some((count, body)) = observed.body {
                // Only a clock past the year 9999 has no time to report.
                let at = object_times::now().unwrap_or(self.started);
                inner.append(name, at, count, body);
            }
        } else {
            // The change may or may not have become durable.
            inner.states.insert(name, State::default());
            inner.entries.clear();
            inner.flips = 0;
            inner.head += 1;
            inner.base = inner.head;
        }
        self.head.send_replace(inner.head);
    }
}

/// The journal rows a transaction added, if they are all it changed.
fn extension(
    write: &WriteTransaction,
    source: &str,
    old: &State,
    new: &State,
    view: Option<&Snapshot>,
) -> Result<Option<(u64, Body)>> {
    let (from, to, authority) = match (old.authority, old.mirror, new.authority, new.mirror) {
        (from, None, Some(to), None) => (from.unwrap_or(0), to, true),
        (None, Some(from), None, Some(to)) => (from, to, false),
        _ => return Ok(None),
    };
    if to <= from {
        return Ok(None);
    }
    let (rows, hidden) = hidden_rows(&write.open_table(JOURNAL)?, source, from + 1, to, view)?;
    if rows != to - from {
        return Ok(None);
    }
    let origin = if authority {
        // One transaction holds either submissions or suspensions.
        write
            .open_table(AUTH_AUDIT)?
            .range((source, 0)..=(source, u64::MAX))?
            .next_back()
            .transpose()?
            .and_then(|(_, row)| graphql_journal::audit_origin(row.value().3))
            .map_or("unknown", |(_, origin)| origin)
    } else {
        "mirror"
    };
    let serial = from + 1;
    let body = Body::Journal {
        serial,
        origin,
        hidden,
    };
    Ok(Some((rows, body)))
}

/// Count these journal rows and find those whose route a view hides.
fn hidden_rows(
    journal: &impl ReadableTable<JournalKey, JournalValue>,
    source: &str,
    from: u64,
    to: u64,
    view: Option<&Snapshot>,
) -> Result<(u64, Arc<[u32]>)> {
    let mut rows = 0;
    let mut hidden = Vec::new();
    for row in journal.range((source, from)..=(source, to))? {
        let (id, row) = row?;
        rows += 1;
        if let Some(view) = view {
            let (_, class, key, _) = row.value();
            if let Some((prefix, origin)) = journal_route(class, key)?
                && invalid(view, prefix, origin)
            {
                hidden.push((id.value().1 - from) as u32);
            }
        }
    }
    Ok((rows, hidden.into()))
}

fn journal_route(class: &str, key: &str) -> Result<Option<(Prefix, u32)>> {
    let Some((prefix, origin)) = route_index_parts(class, key)? else {
        return Ok(None);
    };
    let prefix = Prefix::parse(prefix).context("invalid journal route")?;
    Ok(Some((prefix, origin[2..].parse()?)))
}

fn invalid(view: &Snapshot, prefix: Prefix, origin: u32) -> bool {
    view.state(prefix, origin) == "invalid"
}

/// The widest prefixes which cover every changed payload.
fn covers(mut prefixes: Vec<Prefix>) -> Vec<Prefix> {
    prefixes.sort_unstable_by_key(|prefix| (prefix.v6, prefix.net, prefix.len));
    let mut result: Vec<Prefix> = Vec::new();
    for prefix in prefixes {
        let covered = result.last().is_some_and(|wide| {
            wide.v6 == prefix.v6
                && wide.len <= prefix.len
                && prefix.truncate(wide.len).net == wide.net
        });
        if !covered {
            result.push(prefix);
        }
    }
    result
}

impl Store {
    pub(crate) fn events(&self) -> Option<&Arc<Log>> {
        self.events.get()
    }

    fn commits(
        &self,
    ) -> MutexGuard<'_, std::collections::BTreeMap<String, std::sync::Weak<AtomicBool>>> {
        self.snapshot_comparisons
            .lock()
            .unwrap_or_else(|poison| poison.into_inner())
    }

    /// Start the order at the present state. True for the call which did.
    pub(crate) fn start_events(&self, scope: Scope) -> Result<bool> {
        let _commits = self.commits();
        if self.events.get().is_some() {
            return Ok(false);
        }
        let read = self.db.begin_read()?;
        let mut states = HashMap::new();
        for source in &scope.sources {
            states.insert(
                Arc::from(source.as_str()),
                State::read(&read, source).with_context(|| format!("reading {source}"))?,
            );
        }
        let validated = scope
            .sources
            .iter()
            .filter(|source| self.rpki_rov_filter && !self.rpki_excluded.contains(*source))
            .cloned()
            .collect();
        let suppressible = scope
            .sources
            .iter()
            .filter(|source| {
                self.query_policy
                    .as_ref()
                    .is_some_and(|policy| policy.suppressible(source))
            })
            .cloned()
            .collect();
        let head = first_serial()?;
        let log = Log {
            scope,
            suppressible,
            validated,
            started: object_times::now()?,
            head: watch::Sender::new(head),
            inner: Mutex::new(Inner {
                base: head,
                head,
                entries: VecDeque::new(),
                flips: 0,
                states,
                reloads: HashMap::new(),
                changed: None,
                applied: self.current_rpki(),
            }),
        };
        Ok(self.events.set(Arc::new(log)).is_ok())
    }

    /// Waits for a commit in progress, so call this on a thread that may block.
    pub(crate) fn pin_events(&self) -> Result<Pin> {
        let log = self.events.get().context("event stream not started")?;
        let _commits = self.commits();
        let inner = log.inner();
        self.pin(log, &inner)
    }

    fn pin(&self, log: &Log, inner: &Inner) -> Result<Pin> {
        ensure!(
            log.validated.is_empty() || (inner.applied.is_some() && self.current_rpki().is_some()),
            NotReady
        );
        Ok(Pin {
            serial: inner.head,
            changed: inner.changed,
            view: self.complete_view(inner.applied.clone())?,
        })
    }

    /// The streamed sources with the time since when each has a continuous
    /// history: its last reload, or the start of the order.
    pub(crate) fn streamed_sources(&self) -> Result<Vec<(String, u64)>> {
        let log = self.events.get().context("event stream not started")?;
        let inner = log.inner();
        Ok(log
            .scope
            .sources
            .iter()
            .filter(|source| {
                inner
                    .states
                    .get(source.as_str())
                    .is_some_and(|state| log.streams(source, state))
            })
            .map(|source| {
                let since = inner
                    .reloads
                    .get(source.as_str())
                    .map_or(log.started, |(_, at)| *at);
                (source.clone(), since)
            })
            .collect())
    }

    /// Visit every visible object of a pinned view, by source, class and key.
    /// `None` selects everything; an unknown name selects nothing.
    pub(crate) fn visit_events_snapshot(
        &self,
        pin: &Pin,
        sources: Option<&[String]>,
        classes: Option<&[String]>,
        visit: &mut dyn FnMut(Option<Row<'_>>) -> Result<()>,
    ) -> Result<()> {
        let log = self.events.get().context("event stream not started")?;
        let read = &pin.view.transaction;
        let records = self.objects_table(read)?;
        let times = object_times::read(read)?;
        for source in &log.scope.sources {
            if sources.is_some_and(|names| !names.contains(source)) {
                continue;
            }
            let source = source.as_str();
            let imported = object_times::imported(read, source)?;
            let classes = classes.map_or_else(
                || vec![None],
                |names| {
                    crate::rpsl::SUPPORTED_CLASSES
                        .into_iter()
                        .filter(|class| names.iter().any(|name| name == class))
                        .map(Some)
                        .collect()
                },
            );
            for class in classes {
                let upper_source = format!("{source}\0");
                let upper_class = class.map(|class| format!("{class}\0"));
                let lower = (source, class.unwrap_or(""), "");
                let upper = match &upper_class {
                    Some(class) => (source, class.as_str(), ""),
                    None => (upper_source.as_str(), "", ""),
                };
                // Both tables have the same key order, so one pass over each
                // replaces a lookup per object.
                let mut updates = times
                    .as_ref()
                    .map(|times| times.range(lower..upper))
                    .transpose()?;
                let mut update = None;
                for row in records.range(lower..upper)? {
                    let (identity, text) = row?;
                    let (_, class, key) = identity.value();
                    if !pin.view.visibility.object_at(source, class, key)? {
                        visit(None)?;
                        continue;
                    }
                    let mut updated = imported;
                    if let Some(updates) = &mut updates {
                        loop {
                            if update.is_none() {
                                update = updates.next().transpose()?;
                            }
                            let Some((id, at)) = &update else { break };
                            let (_, other_class, other_key) = id.value();
                            match (other_class, other_key).cmp(&(class, key)) {
                                Ordering::Less => update = None,
                                Ordering::Equal => {
                                    updated = Some(at.value());
                                    break;
                                }
                                Ordering::Greater => break,
                            }
                        }
                    }
                    visit(Some(Row {
                        source,
                        class,
                        key,
                        text: crate::rpsl::public_text(text.value()),
                        updated,
                    }))?;
                }
            }
        }
        Ok(())
    }

    /// The changes after a serial, oldest first. `live` is the newest serial
    /// when the reader subscribed; later commits are announced as well.
    pub(crate) fn events_after(&self, after: u64, live: u64) -> Result<Batch> {
        let log = self.events.get().context("event stream not started")?;
        struct Part {
            first: u64,
            last: u64,
            start: u64,
            source: Arc<str>,
            at: u64,
            body: Body,
        }
        let mut parts = Vec::new();
        let mut next = after;
        let (pin, oldest) = {
            let _commits = self.commits();
            let inner = log.inner();
            if !(inner.base..=inner.head).contains(&after) {
                return Ok(Batch::Lost {
                    oldest: inner.base,
                    newest: inner.head,
                });
            }
            let pin = match self.pin(log, &inner) {
                Err(error) if error.is::<NotReady>() => return Ok(Batch::Waiting),
                pin => pin?,
            };
            let mut budget = BATCH_EVENTS;
            let from = inner.entries.partition_point(|entry| entry.last <= after);
            for entry in inner.entries.range(from..) {
                if budget == 0 {
                    break;
                }
                // A later reload replaces everything the source did before.
                if inner.reload_after(&entry.source, entry.last) {
                    next = entry.last;
                    continue;
                }
                let first = entry.first.max(after + 1);
                let last = entry.last.min(first + budget - 1);
                budget -= last - first + 1;
                parts.push(Part {
                    first,
                    last,
                    start: entry.first,
                    source: entry.source.clone(),
                    at: entry.at,
                    body: match &entry.body {
                        Body::Journal {
                            serial,
                            origin,
                            hidden,
                        } => Body::Journal {
                            serial: serial + (first - entry.first),
                            origin,
                            hidden: hidden.clone(),
                        },
                        Body::Flips(flips) => Body::Flips(flips.clone()),
                        Body::Reload => Body::Reload,
                    },
                });
                next = last;
            }
            (pin, inner.base)
        };

        let read = &pin.view.transaction;
        let visibility = &pin.view.visibility;
        let mut events = Vec::new();
        let mut bytes = 0;
        for part in parts {
            let source: &str = &part.source;
            if bytes >= BATCH_BYTES {
                next = part.first - 1;
                break;
            }
            match part.body {
                Body::Reload => events.push(Event::Reload {
                    serial: part.last,
                    at: part.at,
                    source: part.source.clone(),
                }),
                Body::Journal {
                    serial,
                    origin,
                    hidden,
                } => {
                    if part.start > live && part.first == part.start {
                        events.push(Event::Extended {
                            serial: part.first,
                            at: part.at,
                            source: part.source.clone(),
                        });
                    }
                    let journal = read.open_table(JOURNAL)?;
                    let count = part.last - part.first + 1;
                    let mut position = 0;
                    for row in journal.range((source, serial)..=(source, serial + count - 1))? {
                        let (id, row) = row?;
                        if id.value().1 != serial + position {
                            break;
                        }
                        let (add, class, key, text) = row.value();
                        // Judge a row by the view of its commit, so that an
                        // addition and its deletion are sent or withheld
                        // alike. An addition hidden only since then can be
                        // withheld: its flip or deletion is still to come. The
                        // reader may hold the object of such a deletion, but
                        // is told only its identity. Scope does not change
                        // while running.
                        let offset = part.first - part.start + position;
                        let withheld = hidden.binary_search(&(offset as u32)).is_ok()
                            || !visibility.selected(source, class, key, false, true, true)?;
                        let visible = !withheld && visibility.object_at(source, class, key)?;
                        if visible || !(add || withheld) {
                            let text = if visible {
                                crate::rpsl::public_text(text).into_owned()
                            } else {
                                String::new()
                            };
                            bytes += text.len();
                            events.push(Event::Change {
                                serial: part.first + position,
                                journal_serial: Some(serial + position),
                                add,
                                origin,
                                at: part.at,
                                object: Object {
                                    source: source.to_owned(),
                                    class: class.to_owned(),
                                    key: key.to_owned(),
                                    text,
                                },
                            });
                        }
                        position += 1;
                        if bytes >= BATCH_BYTES {
                            break;
                        }
                    }
                    if position < count {
                        if bytes < BATCH_BYTES {
                            // The journal kept fewer changes than the order.
                            return Ok(Batch::Lost {
                                oldest: oldest.max(part.first + position),
                                newest: pin.serial,
                            });
                        }
                        next = part.first + position - 1;
                        break;
                    }
                }
                Body::Flips(flips) => {
                    let records = self.objects_table(read)?;
                    let mut stopped = false;
                    for serial in part.first..=part.last {
                        let Flip { class, key, hidden } = &flips[(serial - part.start) as usize];
                        if !visibility.selected(source, class, key, false, true, true)? {
                            continue;
                        }
                        // Hiding is always reported, even if the object is gone
                        // by now: its deletion may have been withheld. For a
                        // revealed route send the present text. If it is gone
                        // or hidden again, an event of that is still to come.
                        let text = if *hidden {
                            String::new()
                        } else {
                            let row = records.get((source, *class, key.as_str()))?;
                            let Some(row) = row else { continue };
                            if !visibility.object_at(source, class, key)? {
                                continue;
                            }
                            crate::rpsl::public_text(row.value()).into_owned()
                        };
                        bytes += text.len();
                        events.push(Event::Change {
                            serial,
                            journal_serial: None,
                            add: !hidden,
                            origin: "rpki_status",
                            at: part.at,
                            object: Object {
                                source: source.to_owned(),
                                class: (*class).to_owned(),
                                key: key.clone(),
                                text,
                            },
                        });
                        if bytes >= BATCH_BYTES && serial < part.last {
                            next = serial;
                            stopped = true;
                            break;
                        }
                    }
                    if stopped {
                        break;
                    }
                }
            }
        }
        Ok(Batch::Events { events, next })
    }

    /// True when validator data changed since the order last applied it.
    pub(crate) fn events_rpki_pending(&self) -> bool {
        let Some(log) = self.events.get() else {
            return false;
        };
        let Some(current) = self.current_rpki() else {
            return false;
        };
        !log.validated.is_empty()
            && !log
                .inner()
                .applied
                .as_ref()
                .is_some_and(|applied| Arc::ptr_eq(applied, &current))
    }

    /// Apply the current validator view and record the routes it hides or
    /// reveals. Only routes below a changed payload are examined.
    pub(crate) fn follow_rpki(&self, stopped: &dyn Fn() -> bool) -> Result<()> {
        let log = self.events.get().context("event stream not started")?;
        let Some(new) = self.current_rpki() else {
            return Ok(());
        };
        let (pin, old, sources) = {
            let _commits = self.commits();
            let mut inner = log.inner();
            let Some(old) = inner.applied.clone() else {
                // Nothing could be read before the first view, so the changes
                // until now count as made under it.
                let read = self.db.begin_read()?;
                let journal = read.open_table(JOURNAL)?;
                let mut added = 0;
                for entry in &mut inner.entries {
                    let count = entry.last - entry.first;
                    if let Body::Journal { serial, hidden, .. } = &mut entry.body
                        && log.validated.contains(&*entry.source)
                    {
                        let last = *serial + count;
                        let view = Some(&*new);
                        *hidden = hidden_rows(&journal, &entry.source, *serial, last, view)?.1;
                        added += hidden.len();
                    }
                }
                // The next append applies the limit.
                inner.flips += added;
                inner.applied = Some(new);
                return Ok(());
            };
            let pin = self.pin(log, &inner)?;
            let sources: Vec<_> = inner
                .states
                .iter()
                .filter(|(source, state)| {
                    log.streams(source, state) && !self.rpki_excluded.contains(&***source)
                })
                .map(|(source, _)| source.clone())
                .collect();
            (pin, old, sources)
        };

        // By identity: whether the route is hidden now.
        type Found = BTreeMap<(&'static str, String), bool>;
        // `None`: too many changes for single events.
        let mut found: BTreeMap<Arc<str>, Option<Found>> = BTreeMap::new();
        let covers = covers(old.changed_prefixes(&new));
        let index = leaf::read_table(&pin.view.transaction, PREFIXES)?;
        for source in &sources {
            let mut flips = Found::new();
            let mut overflow = false;
            'covers: for cover in &covers {
                let (class, width) = if cover.v6 {
                    ("route6", 128)
                } else {
                    ("route", 32)
                };
                let range = RoutePrefix {
                    network: cover.net,
                    length: cover.len,
                    width,
                };
                let name: &str = source;
                let low = (name, class, cover.net, 0, 0);
                let high = (
                    name,
                    class,
                    cover.net | range.host_mask(cover.len),
                    width,
                    u32::MAX,
                );
                for row in index.range(low..=high)? {
                    ensure!(!stopped(), "event stream stopped");
                    let (id, _) = row?;
                    let (_, _, net, len, origin) = id.value();
                    let prefix = Prefix {
                        v6: cover.v6,
                        net,
                        len,
                    };
                    let hidden = invalid(&new, prefix, origin);
                    if len < cover.len || invalid(&old, prefix, origin) == hidden {
                        continue;
                    }
                    flips.insert((class, route_key(class, net, len, origin)?), hidden);
                    if flips.len() > MAX_FLIPS_PER_UPDATE {
                        overflow = true;
                        break 'covers;
                    }
                }
            }
            if overflow || !flips.is_empty() {
                found.insert(source.clone(), (!overflow).then_some(flips));
            }
        }

        let _commits = self.commits();
        let mut inner = log.inner();
        let read = self.db.begin_read()?;
        // Routes committed during the scan were judged by the old view.
        let from = inner
            .entries
            .partition_point(|entry| entry.last <= pin.serial);
        for entry in inner.entries.range(from..) {
            if self.rpki_excluded.contains(&*entry.source) {
                continue;
            }
            let Body::Journal { serial, .. } = entry.body else {
                // Reloaded or first streamed since: not examined above.
                found.insert(entry.source.clone(), None);
                continue;
            };
            let slot = found
                .entry(entry.source.clone())
                .or_insert_with(|| Some(Found::new()));
            let source: &str = &entry.source;
            let count = entry.last - entry.first + 1;
            let mut rows = 0;
            for row in read
                .open_table(JOURNAL)?
                .range((source, serial)..=(source, serial + count - 1))?
            {
                let (_, row) = row?;
                rows += 1;
                let (_, class, key, _) = row.value();
                let Some((prefix, origin)) = journal_route(class, key)? else {
                    continue;
                };
                let class = if prefix.v6 { "route6" } else { "route" };
                let hidden = invalid(&new, prefix, origin);
                if invalid(&old, prefix, origin) != hidden
                    && let Some(flips) = slot
                {
                    flips.insert((class, key.to_owned()), hidden);
                }
            }
            if rows != count {
                *slot = None;
            }
        }
        let at = object_times::now()?;
        for (source, flips) in found {
            match flips {
                None => inner.append(source, at, 1, Body::Reload),
                Some(flips) if flips.is_empty() => {}
                Some(flips) => {
                    let flips: Arc<[_]> = flips
                        .into_iter()
                        .map(|((class, key), hidden)| Flip { class, key, hidden })
                        .collect();
                    inner.append(source, at, flips.len() as u64, Body::Flips(flips));
                }
            }
        }
        inner.applied = Some(new);
        log.head.send_replace(inner.head);
        Ok(())
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    fn object(text: &str) -> Object {
        crate::rpsl::parse(text).unwrap()
    }

    fn aut(source: &str, number: u32, name: &str) -> Object {
        object(&format!(
            "aut-num: AS{number}\nas-name: {name}\nsource: {source}\n"
        ))
    }

    fn route(source: &str, prefix: &str, origin: u32) -> Object {
        object(&format!(
            "route: {prefix}\norigin: AS{origin}\nsource: {source}\n"
        ))
    }

    fn mirror(store: &Store, source: &str, first: u64, objects: &[(Kind, Object)]) -> Result<()> {
        let operations = objects.iter().zip(first..).map(|((kind, object), serial)| {
            Ok(Operation {
                kind: *kind,
                serial,
                object: object.clone(),
            })
        });
        let base = store.source_serial(source)?.is_none().then(|| first - 1);
        let last = first + objects.len() as u64 - 1;
        store.apply_nrtm3(source, (first, last), base, operations)?;
        Ok(())
    }

    fn scope(sources: &[&str], authoritative: &[&str]) -> Scope {
        Scope {
            sources: sources.iter().map(ToString::to_string).collect(),
            authoritative: authoritative.iter().map(ToString::to_string).collect(),
        }
    }

    /// Two unfiltered mirrors at serial 1, and the order started.
    fn fixture(directory: &Path) -> Result<Store> {
        start(Store::open(&directory.join("events.redb"))?)
    }

    fn start(store: Store) -> Result<Store> {
        for source in ["AA", "BB"] {
            store.replace_source(source, [Ok(aut(source, 1, "BASE"))])?;
            mirror(&store, source, 1, &[(Kind::Add, aut(source, 2, "FIRST"))])?;
        }
        store.replace_source("SNAPSHOT", [Ok(aut("SNAPSHOT", 1, "BASE"))])?;
        assert!(store.start_events(scope(&["BB", "AA", "SNAPSHOT"], &[]))?);
        assert!(!store.start_events(scope(&["BB", "AA"], &[]))?);
        Ok(store)
    }

    fn describe(event: &Event) -> String {
        match event {
            Event::Change {
                journal_serial,
                add,
                origin,
                object,
                ..
            } => format!(
                "{} {} {} {} {}",
                if *add { "+" } else { "-" },
                object.source,
                object.key,
                journal_serial.map_or("none".into(), |serial| serial.to_string()),
                origin
            ),
            Event::Extended { source, .. } => format!("extended {source}"),
            Event::Reload { source, .. } => format!("reload {source}"),
        }
    }

    /// Everything after a serial, checking that serials only rise.
    fn read(store: &Store, mut after: u64, live: u64) -> Result<Vec<String>> {
        let mut result = Vec::new();
        let mut previous = after;
        loop {
            let Batch::Events { events, next } = store.events_after(after, live)? else {
                anyhow::bail!("lost or waiting");
            };
            for event in &events {
                let (Event::Change { serial, .. }
                | Event::Extended { serial, .. }
                | Event::Reload { serial, .. }) = event;
                assert!(*serial > after && *serial <= next && *serial >= previous);
                previous = *serial;
                result.push(describe(event));
            }
            if next == after {
                return Ok(result);
            }
            after = next;
        }
    }

    fn lost(store: &Store, after: u64) -> Result<bool> {
        Ok(matches!(
            store.events_after(after, after)?,
            Batch::Lost { .. }
        ))
    }

    /// The visible registry as an initial download reports it.
    fn snapshot(store: &Store) -> Result<(u64, BTreeMap<String, String>)> {
        let pin = store.pin_events()?;
        let mut objects = BTreeMap::new();
        store.visit_events_snapshot(&pin, None, None, &mut |row| {
            if let Some(row) = row {
                objects.insert(
                    format!("{} {} {}", row.source, row.class, row.key),
                    row.text.into_owned(),
                );
            }
            Ok(())
        })?;
        Ok((pin.serial, objects))
    }

    /// Apply events the way a client does.
    fn follow(store: &Store, mut after: u64, state: &mut BTreeMap<String, String>) -> Result<u64> {
        loop {
            let Batch::Events { events, next } = store.events_after(after, after)? else {
                anyhow::bail!("lost or waiting");
            };
            for event in events {
                if let Event::Change { add, object, .. } = event {
                    let id = format!("{} {} {}", object.source, object.class, object.key);
                    if add {
                        state.insert(id, object.text);
                    } else {
                        state.remove(&id);
                    }
                }
            }
            if next == after {
                return Ok(next);
            }
            after = next;
        }
    }

    #[test]
    fn commits_of_all_sources_share_one_contiguous_order() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let store = fixture(dir.path())?;
        let start = store.pin_events()?.serial;
        assert!(start < 1 << 53);
        assert!(read(&store, start, start)?.is_empty());
        mirror(&store, "AA", 2, &[(Kind::Add, aut("AA", 3, "X"))])?;
        mirror(
            &store,
            "BB",
            2,
            &[
                (Kind::Delete, aut("BB", 1, "BASE")),
                (Kind::Add, aut("BB", 9, "Y")),
            ],
        )?;
        mirror(&store, "AA", 3, &[(Kind::Add, aut("AA", 3, "Z"))])?;
        // Not journalled: in the download only.
        store.replace_source("SNAPSHOT", [Ok(aut("SNAPSHOT", 2, "NEW"))])?;
        assert_eq!(store.pin_events()?.serial, start + 4);
        let all = [
            "+ AA AS3 2 mirror",
            "- BB AS1 2 mirror",
            "+ BB AS9 3 mirror",
            "+ AA AS3 3 mirror",
        ];
        assert_eq!(read(&store, start, u64::MAX)?, all);
        assert_eq!(read(&store, start + 2, u64::MAX)?, all[2..]);
        assert_eq!(
            read(&store, start + 1, start + 1)?,
            ["extended BB", all[1], all[2], "extended AA", all[3]]
        );
        assert!(lost(&store, start - 1)?);
        assert!(lost(&store, start + 5)?);
        let streamed: Vec<_> = store.streamed_sources()?.into_iter().map(|s| s.0).collect();
        assert_eq!(streamed, ["BB", "AA"]);
        Ok(())
    }

    #[test]
    fn an_older_process_shares_no_serial_with_a_later_one() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let store = fixture(dir.path())?;
        mirror(&store, "AA", 2, &[(Kind::Add, aut("AA", 3, "X"))])?;
        let old = store.pin_events()?.serial;
        drop(store);
        std::thread::sleep(Duration::from_millis(1100));
        let store = Store::open_existing(&dir.path().join("events.redb"))?;
        assert!(store.pin_events().is_err());
        store.start_events(scope(&["AA", "BB"], &[]))?;
        assert!(store.pin_events()?.serial > old);
        assert!(lost(&store, old)?);
        Ok(())
    }

    #[test]
    fn restored_characters_do_not_make_clients_load_the_source_again() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let store = fixture(directory.path())?;
        let text = |name: &str| {
            object(&format!(
                "aut-num: AS3\ndescr: {name}\nlast-modified: 2026-12-23T10:00:00Z\nsource: AA\n"
            ))
        };
        mirror(&store, "AA", 2, &[(Kind::Add, text("K?opotek"))])?;
        let before = *store.events().unwrap().subscribe().borrow();
        assert_eq!(store.repair_text("AA", &[text("Kłopotek")])?, 1);
        assert_eq!(*store.events().unwrap().subscribe().borrow(), before);
        mirror(&store, "AA", 3, &[(Kind::Add, aut("AA", 4, "NEXT"))])?;
        assert_eq!(read(&store, before, before + 1)?, ["+ AA AS4 3 mirror"]);
        Ok(())
    }

    #[test]
    fn a_reload_replaces_the_history_of_its_source_only() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let store = fixture(dir.path())?;
        let start = store.pin_events()?.serial;
        mirror(&store, "AA", 2, &[(Kind::Add, aut("AA", 3, "OLD"))])?;
        mirror(&store, "BB", 2, &[(Kind::Add, aut("BB", 3, "KEPT"))])?;
        // The same serials come back with other contents.
        store.replace_source("AA", [Ok(aut("AA", 7, "RELOADED"))])?;
        mirror(&store, "AA", 2, &[(Kind::Add, aut("AA", 8, "FIRST"))])?;
        mirror(&store, "AA", 3, &[(Kind::Add, aut("AA", 9, "NEXT"))])?;
        assert_eq!(
            read(&store, start, u64::MAX)?,
            ["+ BB AS3 2 mirror", "reload AA", "+ AA AS9 3 mirror"]
        );
        let since: HashMap<_, _> = store.streamed_sources()?.into_iter().collect();
        assert!(since["AA"] > since["BB"]);
        Ok(())
    }

    #[test]
    fn an_authority_streams_from_its_first_change_and_reloads_on_a_rebase() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let store = Store::open(&dir.path().join("authority.redb"))?;
        store.start_events(scope(&["LOCAL"], &["LOCAL"]))?;
        let start = store.pin_events()?.serial;
        store.replace_authoritative_source("LOCAL", [Ok(aut("LOCAL", 1, "SEED"))], None)?;
        store.replace_authoritative_source("LOCAL", [Ok(aut("LOCAL", 2, "SEED"))], Some(50))?;
        assert_eq!(store.pin_events()?.serial, start + 2);
        // Only the newest reload matters to a reader.
        assert_eq!(read(&store, start, u64::MAX)?, ["reload LOCAL"]);
        Ok(())
    }

    #[test]
    fn expired_journal_rows_and_bounded_history_are_reported_as_lost() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let store = fixture(dir.path())?;
        let start = store.pin_events()?.serial;
        mirror(&store, "AA", 2, &[(Kind::Add, aut("AA", 3, "X"))])?;
        let many = |from: u32, count: u32| -> Vec<_> {
            (from..from + count)
                .map(|number| (Kind::Add, aut("AA", number, "BULK")))
                .collect()
        };
        mirror(&store, "AA", 3, &many(1000, 4095))?;
        assert_eq!(read(&store, start, u64::MAX)?.len(), 4096);
        mirror(&store, "AA", 4098, &many(9000, 1))?;
        assert!(lost(&store, start)?);
        assert_eq!(read(&store, start + 1, u64::MAX)?.len(), 4096);
        // More changes at once than the journal retains.
        let before = store.pin_events()?.serial;
        mirror(&store, "AA", 4099, &many(10_000, 4097))?;
        assert_eq!(read(&store, before, u64::MAX)?, ["reload AA"]);

        let mut inner = store.events().unwrap().inner();
        for _ in 0..=MAX_ENTRIES {
            inner.append("BB".into(), 0, 1, Body::Flips(Arc::new([])));
        }
        assert_eq!(inner.entries.len(), MAX_ENTRIES);
        assert_eq!(inner.base + MAX_ENTRIES as u64, inner.head);
        drop(inner);
        assert!(lost(&store, before)?);
        Ok(())
    }

    #[test]
    fn an_uncertain_commit_invalidates_every_serial() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let store = fixture(dir.path())?;
        mirror(&store, "AA", 2, &[(Kind::Add, aut("AA", 3, "X"))])?;
        let before = store.pin_events()?.serial;
        let log = store.events().unwrap();
        let state = State::default();
        log.settle("AA", Some(Observed { state, body: None }), false);
        assert!(lost(&store, before)?);
        let after = store.pin_events()?.serial;
        mirror(&store, "AA", 3, &[(Kind::Add, aut("AA", 4, "X"))])?;
        assert_eq!(read(&store, after, u64::MAX)?, ["reload AA"]);
        Ok(())
    }

    #[test]
    fn large_batches_split_without_losing_or_repeating_a_change() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let store = fixture(dir.path())?;
        let start = store.pin_events()?.serial;
        let large = |number: u32| {
            object(&format!(
                "aut-num: AS{number}\nremarks: {}\nsource: AA\n",
                "x".repeat(60_000)
            ))
        };
        let objects: Vec<_> = (100..150).map(|n| (Kind::Add, large(n))).collect();
        mirror(&store, "AA", 2, &objects)?;
        let Batch::Events { events, next } = store.events_after(start, u64::MAX)? else {
            panic!("lost");
        };
        assert!(events.len() < 20 && next == start + events.len() as u64);
        let expected: Vec<_> = (0..50)
            .map(|n| format!("+ AA AS{} {} mirror", 100 + n, 2 + n))
            .collect();
        assert_eq!(read(&store, start, u64::MAX)?, expected);
        Ok(())
    }

    #[test]
    fn a_snapshot_joins_the_order_exactly_while_commits_race_it() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let store = fixture(dir.path())?;
        std::thread::scope(|threads| -> Result<()> {
            let writers: Vec<_> = ["AA", "BB"]
                .into_iter()
                .map(|source| {
                    let store = &store;
                    threads.spawn(move || -> Result<()> {
                        for serial in 2..60 {
                            let number = 10 + (serial as u32 % 7);
                            let kind = if serial % 5 == 0 {
                                Kind::Delete
                            } else {
                                Kind::Add
                            };
                            let object = aut(source, number, &format!("N{serial}"));
                            mirror(store, source, serial, &[(kind, object)])?;
                        }
                        Ok(())
                    })
                })
                .collect();
            let mut readers = Vec::new();
            while readers.len() < 5 || writers.iter().any(|writer| !writer.is_finished()) {
                readers.push(snapshot(&store)?);
            }
            for writer in writers {
                writer.join().unwrap()?;
            }
            let (head, expected) = snapshot(&store)?;
            for (serial, mut state) in readers {
                assert_eq!(follow(&store, serial, &mut state)?, head);
                assert_eq!(state, expected);
            }
            Ok(())
        })
    }

    #[test]
    fn snapshot_rows_carry_update_times_and_follow_the_selection() -> Result<()> {
        for compact in [false, true] {
            let dir = tempfile::tempdir()?;
            let path = dir.path().join("times.redb");
            let store = start(if compact {
                Store::open_compact(&path)?
            } else {
                Store::open(&path)?
            })?;
            store.replace_prepared_source(
                "SNAPSHOT",
                [
                    SnapshotRecord::prepare(aut("SNAPSHOT", 1, "ONE")),
                    SnapshotRecord::prepare(route("SNAPSHOT", "192.0.2.0/24", 1)),
                ],
            )?;
            mirror(
                &store,
                "AA",
                2,
                &[
                    (Kind::Add, route("AA", "192.0.2.0/24", 1)),
                    (Kind::Delete, aut("AA", 1, "BASE")),
                ],
            )?;
            let pin = store.pin_events()?;
            let times = pin.view.run(|| store.graphql_times(true))?;
            let select = |sources: Option<&[&str]>, classes: Option<&[&str]>| -> Result<Vec<_>> {
                let owned = |names: &[&str]| -> Vec<String> {
                    names.iter().map(ToString::to_string).collect()
                };
                let (sources, classes) = (sources.map(owned), classes.map(owned));
                let mut rows = Vec::new();
                store.visit_events_snapshot(
                    &pin,
                    sources.as_deref(),
                    classes.as_deref(),
                    &mut |row| {
                        let row = row.unwrap();
                        let object = Object {
                            source: row.source.into(),
                            class: row.class.into(),
                            key: row.key.into(),
                            text: String::new(),
                        };
                        let expected = pin.view.run(|| times.updated(&object))?;
                        assert!(expected.is_some());
                        assert_eq!(row.updated.map(|at| utc_text(at).unwrap()), expected);
                        rows.push(format!("{} {}", row.source, row.key));
                        Ok(())
                    },
                )?;
                Ok(rows)
            };
            let all = [
                "BB AS1",
                "BB AS2",
                "AA AS2",
                "AA 192.0.2.0/24AS1",
                "SNAPSHOT AS1",
                "SNAPSHOT 192.0.2.0/24AS1",
            ];
            assert_eq!(select(None, None)?, all);
            assert_eq!(select(Some(&["AA"]), None)?, all[2..4]);
            assert_eq!(select(None, Some(&["route", "poem"]))?, [all[3], all[5]]);
            assert!(select(Some(&["NONE"]), None)?.is_empty());
        }
        Ok(())
    }

    pub(crate) fn validator(directory: &Path, rows: &[(&str, u32)]) -> Result<Arc<Snapshot>> {
        let path = directory.join("roas.json");
        let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
        let roas: Vec<_> = rows
            .iter()
            .map(|(prefix, asn)| {
                serde_json::json!({"prefix": prefix, "asn": asn, "maxLength": 24, "ta": "test"})
            })
            .collect();
        let export = serde_json::json!({"metadata": {"generated": now}, "roas": roas});
        std::fs::write(&path, export.to_string())?;
        let config = toml::from_str(&format!("export = {:?}", path.to_str().unwrap()))?;
        Ok(Arc::new(crate::rpki::read_snapshot(&config)?))
    }

    #[test]
    fn validator_changes_hide_and_reveal_routes_in_the_same_order() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let store = Store::open(&dir.path().join("rpki.redb"))?
            .with_rpki(true)
            .with_rpki_filter(true)
            .with_rpki_excluded(HashSet::from(["BB".into()]));
        let store = start(store)?;
        assert!(store.pin_events().err().unwrap().is::<NotReady>());
        let other = ("203.0.113.0/24", 64500);
        store.publish_rpki(Some(validator(
            dir.path(),
            &[("192.0.2.0/24", 64496), other],
        )?));
        assert!(store.events_rpki_pending());
        store.follow_rpki(&|| false)?;
        assert!(!store.events_rpki_pending());
        for source in ["AA", "BB"] {
            let routes = [
                (Kind::Add, route(source, "192.0.2.0/24", 64496)),
                (Kind::Add, route(source, "192.0.2.0/24", 64497)),
                (Kind::Add, route(source, "198.51.100.0/24", 64496)),
            ];
            mirror(&store, source, 2, &routes)?;
        }
        let (start, mut state) = snapshot(&store)?;
        assert!(!state.contains_key("AA route 192.0.2.0/24AS64497"));
        assert!(state.contains_key("BB route 192.0.2.0/24AS64497"));
        // The hidden addition is not announced either.
        assert_eq!(
            read(&store, start - 6, u64::MAX)?,
            [
                "+ AA 192.0.2.0/24AS64496 2 mirror",
                "+ AA 198.51.100.0/24AS64496 4 mirror",
                "+ BB 192.0.2.0/24AS64496 2 mirror",
                "+ BB 192.0.2.0/24AS64497 3 mirror",
                "+ BB 198.51.100.0/24AS64496 4 mirror",
            ]
        );

        // The other origin becomes the authorized one.
        store.publish_rpki(Some(validator(
            dir.path(),
            &[("192.0.2.0/24", 64497), other],
        )?));
        // A commit between publication and its application.
        mirror(
            &store,
            "AA",
            5,
            &[(Kind::Add, route("AA", "192.0.2.0/25", 64497))],
        )?;
        let (between, mut middle) = snapshot(&store)?;
        store.follow_rpki(&|| false)?;
        assert_eq!(
            read(&store, start, u64::MAX)?,
            [
                "- AA 192.0.2.0/24AS64496 none rpki_status",
                "+ AA 192.0.2.0/24AS64497 none rpki_status",
            ]
        );
        let (head, expected) = snapshot(&store)?;
        assert_eq!(follow(&store, start, &mut state)?, head);
        assert_eq!(follow(&store, between, &mut middle)?, head);
        assert_eq!(state, expected);
        assert_eq!(middle, expected);
        assert!(!expected.contains_key("AA route 192.0.2.0/24AS64496"));

        // Nobody holds a hidden route, so its deletion is withheld. A reader
        // which still held it learns that from the earlier flip.
        mirror(
            &store,
            "AA",
            6,
            &[(Kind::Delete, route("AA", "192.0.2.0/24", 64496))],
        )?;
        assert!(read(&store, head, u64::MAX)?.is_empty());
        assert_eq!(
            read(&store, start, u64::MAX)?,
            [
                "- AA 192.0.2.0/24AS64496 none rpki_status",
                "+ AA 192.0.2.0/24AS64497 none rpki_status",
            ]
        );
        // Without data nothing is delivered, and nothing is lost.
        store.publish_rpki(None);
        assert!(matches!(store.events_after(head, head)?, Batch::Waiting));
        assert!(!store.events_rpki_pending());
        Ok(())
    }

    #[test]
    fn hidden_routes_stay_unmentioned_and_every_reader_ends_consistent() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let store = Store::open(&dir.path().join("replay.redb"))?
            .with_rpki(true)
            .with_rpki_filter(true);
        let store = start(store)?;
        let prefix = "192.0.2.0/24";
        // No view reveals origin 64499.
        let views = [64496, 64497, 64498]
            .map(|asn| validator(dir.path(), &[(prefix, asn), ("203.0.113.0/24", 1)]).unwrap());
        store.publish_rpki(Some(views[0].clone()));
        // Changes made before the first view count as made under it.
        let hidden = || route("AA", prefix, 64499);
        let before = store.events().unwrap().inner().head;
        mirror(&store, "AA", 2, &[(Kind::Add, hidden())])?;
        mirror(&store, "AA", 3, &[(Kind::Delete, hidden())])?;
        store.follow_rpki(&|| false)?;
        assert!(read(&store, before, u64::MAX)?.is_empty());

        let mut state = 0x9e37_79b9_7f4a_7c15_u64;
        let mut random = |below: u64| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state % below
        };
        let mut present = HashSet::new();
        let mut serial = 4;
        // The first reader is always current; the others lag.
        let mut readers = vec![snapshot(&store)?];
        let mut held: HashSet<String> = readers[0].1.keys().cloned().collect();
        for step in 0..600 {
            match random(8) {
                0 => store.publish_rpki(Some(views[random(3) as usize].clone())),
                1 | 2 => store.follow_rpki(&|| false)?,
                _ => {
                    let origin = 64496 + random(4) as u32;
                    let kind = if present.remove(&origin) {
                        Kind::Delete
                    } else {
                        present.insert(origin);
                        Kind::Add
                    };
                    mirror(&store, "AA", serial, &[(kind, route("AA", prefix, origin))])?;
                    serial += 1;
                }
            }
            let Batch::Events { events, .. } = store.events_after(readers[0].0, 0)? else {
                panic!("lost");
            };
            for event in events {
                if let Event::Change { add, object, .. } = event {
                    let id = format!("AA {} {}", object.class, object.key);
                    assert!(!object.key.ends_with("AS64499"));
                    assert!(
                        add || held.contains(&id),
                        "step {step}: {id} was never sent"
                    );
                    if add {
                        held.insert(id);
                    }
                }
            }
            if step % 20 == 0 {
                readers.push(snapshot(&store)?);
            }
            let lagging = random(readers.len() as u64) as usize;
            for reader in [0, lagging] {
                let (after, copy) = &mut readers[reader];
                *after = follow(&store, *after, copy)?;
            }
        }
        store.follow_rpki(&|| false)?;
        let (head, expected) = snapshot(&store)?;
        for (after, mut copy) in readers {
            assert_eq!(follow(&store, after, &mut copy)?, head);
            assert_eq!(copy, expected);
        }
        Ok(())
    }

    #[test]
    fn deletions_of_objects_hidden_by_now_carry_no_text() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let store = Store::open(&dir.path().join("text.redb"))?
            .with_rpki(true)
            .with_rpki_filter(true);
        let store = start(store)?;
        let prefix = "192.0.2.0/24";
        store.publish_rpki(Some(validator(dir.path(), &[(prefix, 64496)])?));
        store.follow_rpki(&|| false)?;
        let after = store.pin_events()?.serial;
        let routes = ["192.0.2.0/24", "198.51.100.0/24"].map(|p| route("AA", p, 64496));
        mirror(&store, "AA", 2, &routes.clone().map(|r| (Kind::Add, r)))?;
        mirror(&store, "AA", 4, &routes.map(|r| (Kind::Delete, r)))?;
        mirror(&store, "AA", 6, &[(Kind::Add, route("AA", prefix, 64496))])?;
        store.publish_rpki(Some(validator(dir.path(), &[(prefix, 64497)])?));
        store.follow_rpki(&|| false)?;
        let Batch::Events { events, .. } = store.events_after(after, u64::MAX)? else {
            panic!("lost");
        };
        let sent: Vec<_> = events
            .iter()
            .map(|event| match event {
                Event::Change { object, .. } => (describe(event), !object.text.is_empty()),
                _ => panic!("unexpected notice"),
            })
            .collect();
        let expected = [
            ("+ AA 198.51.100.0/24AS64496 3 mirror", true),
            ("- AA 192.0.2.0/24AS64496 4 mirror", false),
            ("- AA 198.51.100.0/24AS64496 5 mirror", true),
            ("- AA 192.0.2.0/24AS64496 none rpki_status", false),
        ];
        assert_eq!(sent, expected.map(|(text, full)| (text.to_owned(), full)));
        Ok(())
    }

    #[test]
    fn widest_changed_prefixes_cover_all_others() {
        let prefix = |text| Prefix::parse(text).unwrap();
        let result = covers(
            [
                "192.0.2.128/25",
                "2001:db8::/32",
                "192.0.2.0/24",
                "192.0.3.0/24",
                "192.0.2.0/24",
                "::/0",
            ]
            .map(prefix)
            .to_vec(),
        );
        assert_eq!(result, ["192.0.2.0/24", "192.0.3.0/24", "::/0"].map(prefix));
    }
}
