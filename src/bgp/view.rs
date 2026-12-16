//! Each peer owns both indexes for its current TCP session. Readers copy
//! at most the requested rows and release the table before doing RPKI work.
use super::{
    Settings,
    wire::{Path, Update},
};
use crate::network_prefix::Prefix;
use anyhow::{Result, ensure};
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::{Arc, RwLock, RwLockReadGuard},
    time::{SystemTime, UNIX_EPOCH},
};

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum State {
    Idle,
    OpenSent,
    OpenConfirm,
    Established,
}
impl State {
    pub(crate) fn name(self) -> &'static str {
        match self {
            Self::Idle => "idle",
            Self::OpenSent => "open_sent",
            Self::OpenConfirm => "open_confirm",
            Self::Established => "established",
        }
    }
}

#[derive(Clone)]
pub(crate) struct Session {
    pub(super) name: String,
    pub(crate) state: State,
    pub(crate) prefixes: usize,
    pub(super) updates: u64,
    pub(super) since_ms: u64,
}

impl Session {
    fn set(&mut self, state: State) {
        self.state = state;
        self.since_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis() as u64;
    }
}

pub(super) struct Route {
    pub(super) session: String,
    pub(super) prefix: Prefix,
    pub(super) origin: Option<u32>,
    pub(super) path: Arc<Path>,
}

struct Peering {
    status: Session,
    data: Table,
}

impl Peering {
    fn row(&self, prefix: &Prefix) -> Option<Route> {
        let path = self.data.paths.get(prefix)?;
        Some(Route {
            session: self.status.name.clone(),
            prefix: *prefix,
            origin: path.origin(),
            path: path.clone(),
        })
    }
}

// The per-row estimate covers both ordered keys, tree nodes, Arc header
// and Vec handles. Charge the entire path even when one UPDATE shares it
// across many prefixes. Each origin bucket also has a fixed charge.
const INDEX_BYTES: usize = 160;
// Include the initial BTreeSet node, even for a single-prefix origin.
const BUCKET_BYTES: usize = 448;
const BLACKHOLE: u32 = 0xffff_029a; // RFC 7999

#[derive(Default)]
struct Table {
    paths: BTreeMap<Prefix, Arc<Path>>,
    origins: BTreeMap<u32, BTreeSet<Prefix>>,
    bytes: usize,
}

impl Table {
    fn remove(&mut self, key: &Prefix) {
        if let Some(path) = self.paths.remove(key) {
            self.bytes -= INDEX_BYTES + path.heap_bytes();
            if let Some(origin) = path.origin()
                && let Some(keys) = self.origins.get_mut(&origin)
            {
                keys.remove(key);
                if keys.is_empty() {
                    self.origins.remove(&origin);
                    self.bytes -= BUCKET_BYTES;
                }
            }
        }
    }

    fn apply(&mut self, change: Update, config: &Settings, budget: usize) -> Result<()> {
        for key in &change.withdrawn {
            self.remove(key);
        }
        let filtered = change.treat_as_withdraw
            || change
                .communities
                .iter()
                .any(|c| *c == BLACKHOLE || config.blackhole_communities.contains(c));
        let Some(path) = change.path.filter(|_| !filtered) else {
            for key in &change.announced {
                self.remove(key);
            }
            return Ok(());
        };
        let path = Arc::new(path);
        let origin = path.origin();
        let charge = INDEX_BYTES + path.heap_bytes();
        for key in change.announced {
            self.remove(&key);
            let new_bucket = origin.is_some_and(|a| !self.origins.contains_key(&a));
            let cost = charge + if new_bucket { BUCKET_BYTES } else { 0 };
            ensure!(
                self.paths.len() < config.max_prefixes && self.bytes.saturating_add(cost) <= budget,
                "collector table budget reached"
            );
            self.paths.insert(key, path.clone());
            if let Some(a) = origin {
                self.origins.entry(a).or_default().insert(key);
            }
            self.bytes += cost;
        }
        Ok(())
    }
}

pub(crate) struct Rib {
    peers: Vec<Peering>,
}

impl Rib {
    pub(crate) fn bytes(&self) -> usize {
        self.peers.iter().map(|p| p.data.bytes).sum()
    }
    pub(crate) fn sessions(&self) -> Vec<Session> {
        self.peers.iter().map(|p| p.status.clone()).collect()
    }
    pub(super) fn exact(&self, prefix: &Prefix) -> Vec<Route> {
        self.peers.iter().filter_map(|p| p.row(prefix)).collect()
    }
    pub(super) fn by_origin(&self, origin: u32, limit: usize) -> (Vec<Route>, usize) {
        let mut total = 0;
        let mut selected = Vec::new();
        for peer in &self.peers {
            if let Some(prefixes) = peer.data.origins.get(&origin) {
                total += prefixes.len();
                selected.extend(
                    prefixes
                        .iter()
                        .take(limit - selected.len())
                        .filter_map(|k| peer.row(k)),
                );
            }
        }
        (selected, total)
    }
}

#[derive(Clone)]
pub(crate) struct BgpView(Arc<RwLock<Rib>>);

impl BgpView {
    pub(super) fn new(config: &Settings) -> Self {
        let peers = config
            .neighbors
            .iter()
            .map(|n| Peering {
                status: Session {
                    name: n.name.clone(),
                    state: State::Idle,
                    prefixes: 0,
                    updates: 0,
                    since_ms: 0,
                },
                data: Table::default(),
            })
            .collect();
        Self(Arc::new(RwLock::new(Rib { peers })))
    }

    pub(crate) fn try_read(&self) -> Option<RwLockReadGuard<'_, Rib>> {
        self.0.try_read().ok()
    }

    /// Reserve the address before spawning. Duplicate connections cannot
    /// clear a live peer, including across two different listening sockets.
    pub(super) fn reserve(&self, index: usize) -> Option<Lease> {
        let mut rib = self.0.write().ok()?;
        let peer = rib.peers.get_mut(index)?;
        if peer.status.state != State::Idle {
            return None;
        }
        peer.status.set(State::OpenSent);
        peer.status.updates = 0;
        Some(Lease {
            view: self.clone(),
            index,
        })
    }
}

pub(super) struct Lease {
    view: BgpView,
    index: usize,
}
impl Lease {
    pub(super) fn set(&self, state: State) {
        if let Ok(mut rib) = self.view.0.write() {
            rib.peers[self.index].status.set(state);
        }
    }
    pub(super) fn apply(&self, update: Update, config: &Settings) -> Result<()> {
        let mut rib = self
            .view
            .0
            .write()
            .map_err(|_| anyhow::anyhow!("BGP view unavailable"))?;
        let other_bytes = rib.bytes() - rib.peers[self.index].data.bytes;
        let peer = &mut rib.peers[self.index];
        let result = peer.data.apply(
            update,
            config,
            config.max_rib_bytes.saturating_sub(other_bytes),
        );
        if result.is_err() {
            // Never expose a partially accepted UPDATE on session overflow.
            let retired = std::mem::take(&mut peer.data);
            peer.status.prefixes = 0;
            drop(rib);
            drop(retired);
        } else {
            peer.status.prefixes = peer.data.paths.len();
            peer.status.updates = peer.status.updates.saturating_add(1);
        }
        result
    }
}

impl Drop for Lease {
    fn drop(&mut self) {
        // Includes cancellation, malformed frames, EOF and task abortion.
        // Destruction of a full peer table must not hold the write lock.
        if let Ok(mut rib) = self.view.0.write() {
            let peer = &mut rib.peers[self.index];
            peer.status.set(State::Idle);
            peer.status.prefixes = 0;
            let retired = std::mem::take(&mut peer.data);
            drop(rib);
            drop(retired);
        }
    }
}
