//! RPKI-to-Router cache. Protocol references are RFC 6810, RFC 8210 and
//! draft-ietf-sidrops-8210bis-31 (in particular sections 5, 7, 8 and 11.2).
//! Only validated IRR daemon publications enter this module. Neither the
//! connection tasks nor the publication history read the IRR database.

use crate::network_prefix::Prefix;
use std::{
    cmp::Ordering,
    collections::BTreeMap,
    sync::{Arc, Mutex},
};
use tokio::sync::watch;

mod server;
mod wire;
pub(super) use server::serve;

#[cfg(test)]
mod tests;

pub(super) type Aspas = BTreeMap<u32, Vec<u32>>;

#[derive(Clone, Copy)]
pub(super) struct Intervals {
    refresh: u32,
    retry: u32,
    expire: u32,
}

impl Default for Intervals {
    fn default() -> Self {
        Self {
            refresh: 3600,
            retry: 600,
            expire: 7200,
        }
    }
}

impl Intervals {
    // RFC 8210 section 6: Expire is at least 600 s and longer than Refresh and
    // Retry. Shorten all three so a router drops the data with its publication.
    fn remaining(self, seconds: i64) -> Self {
        let expire = seconds.clamp(600, i64::from(self.expire)) as u32;
        Self {
            refresh: self.refresh.min(expire / 2),
            retry: self.retry.min(expire / 4),
            expire,
        }
    }
}

/// One row can expire long before the publication reaches its age limit.
#[derive(Clone, Copy, Default)]
pub(super) struct Deadlines {
    /// No query may start on this view from here on.
    pub next: i64,
    /// No transfer may continue from here on.
    pub limit: i64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Vrp {
    pub prefix: Prefix,
    pub asn: u32,
    pub max_len: u8,
}

impl Vrp {
    fn valid(&self) -> bool {
        let p = self.prefix;
        p.len <= self.max_len
            && self.max_len <= if p.v6 { 128 } else { 32 }
            && (p.v6 || p.net <= u32::MAX as u128)
            && p == p.truncate(p.len)
    }
}

// §11.2.1. Ascending keys are withdrawal order. Announcements use the
// reverse order, within each address family, before any withdrawals.
impl Ord for Vrp {
    fn cmp(&self, other: &Self) -> Ordering {
        let order = |v: &Self| (v.prefix.v6, v.prefix.net, v.max_len, v.prefix.len, v.asn);
        order(self).cmp(&order(other))
    }
}
impl PartialOrd for Vrp {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

// Keep the latest full publication only. Each retained patch is already the
// minimal transformation from an older serial to the current one. A large
// discontinuity causes a Cache Reset for clients outside these limits.
const MAX_HISTORY: usize = 32;
const MAX_KEYS: usize = 65_536;
const MAX_OLD_PROVIDERS: usize = 262_144;

#[derive(Clone, Default)]
struct Patch {
    // True for newly present, false for absent.
    prefixes: BTreeMap<Vrp, bool>,
    // The former list allows A -> B -> A to disappear from the delta.
    providers: BTreeMap<u32, Option<Vec<u32>>>,
    provider_count: usize,
}

impl Patch {
    fn keys(&self) -> usize {
        self.prefixes.len() + self.providers.len()
    }

    fn between(old: &Publication, rows: &[Vrp], aspas: &Aspas) -> Option<Self> {
        let mut changes = Self::default();
        let mut before = old.rows.iter().peekable();
        let mut after = rows.iter().peekable();
        loop {
            match (before.peek(), after.peek()) {
                (Some(a), Some(b)) if a == b => {
                    before.next();
                    after.next();
                    continue;
                }
                (Some(a), Some(b)) if a < b => {
                    changes.prefixes.insert(**a, false);
                    before.next();
                }
                (_, Some(b)) => {
                    changes.prefixes.insert(**b, true);
                    after.next();
                }
                (Some(a), None) => {
                    changes.prefixes.insert(**a, false);
                    before.next();
                }
                (None, None) => break,
            }
            if changes.keys() > MAX_KEYS {
                return None;
            }
        }
        changes.replace_providers(&old.aspas, aspas)
    }

    // Expiry only removes rows, so the complete sorted sets need no diff.
    fn withdrawal(old: &Publication, removed: &[Vrp], aspas: &Aspas) -> Option<Self> {
        if removed.len() > MAX_KEYS {
            return None;
        }
        Self {
            prefixes: removed.iter().map(|v| (*v, false)).collect(),
            ..Default::default()
        }
        .replace_providers(&old.aspas, aspas)
    }

    fn replace_providers(mut self, old: &Aspas, aspas: &Aspas) -> Option<Self> {
        for (customer, prior) in old {
            if aspas.get(customer) != Some(prior) {
                self.provider_count += prior.len();
                if self.provider_count > MAX_OLD_PROVIDERS || self.keys() >= MAX_KEYS {
                    return None;
                }
                self.providers.insert(*customer, Some(prior.clone()));
            }
        }
        for customer in aspas.keys() {
            if !old.contains_key(customer) {
                if self.keys() >= MAX_KEYS {
                    return None;
                }
                self.providers.insert(*customer, None);
            }
        }
        Some(self)
    }

    // Fold consecutive changes once at publication time. Each prefix can
    // only toggle. A replacement ASPA is always sent as one full list.
    fn extend(&mut self, last: &Self, current: &Aspas) {
        for (vrp, announced) in &last.prefixes {
            if self.prefixes.remove(vrp).is_none() {
                self.prefixes.insert(*vrp, *announced);
            }
        }
        for (customer, earlier) in &last.providers {
            if let Some(original) = self.providers.get(customer) {
                if original.as_ref() == current.get(customer) {
                    self.provider_count -= original.as_ref().map_or(0, Vec::len);
                    self.providers.remove(customer);
                }
            } else {
                self.provider_count += earlier.as_ref().map_or(0, Vec::len);
                self.providers.insert(*customer, earlier.clone());
            }
        }
    }
}

struct Publication {
    seed: u16,
    serial: u32,
    deadlines: Deadlines,
    rows: Vec<Vrp>,
    ipv4_end: usize,
    aspas: Aspas,
    // Entry zero starts at serial - 1, entry one at serial - 2 and so on.
    history: Arc<Vec<Patch>>,
}

impl Publication {
    fn current(&self) -> bool {
        self.deadlines.next > super::now()
    }

    // An individual row expiry is an ordinary later serial. Only the age
    // limit invalidates a transfer which is already under way.
    fn usable(&self) -> bool {
        self.deadlines.limit > super::now()
    }

    fn session(&self, version: u8) -> u16 {
        self.seed.wrapping_add(u16::from(version))
    }

    fn difference(&self, latest: Option<Patch>, aspas: &Aspas) -> (u32, Arc<Vec<Patch>>) {
        if latest.as_ref().is_some_and(|patch| patch.keys() == 0) {
            return (self.serial, self.history.clone());
        }
        let serial = self.serial.wrapping_add(1);
        let Some(latest) = latest else {
            return (serial, Arc::default());
        };
        let mut keys = latest.keys();
        let mut providers = latest.provider_count;
        let mut history = vec![latest];
        for previous in self.history.iter().take(MAX_HISTORY - 1) {
            let mut combined = previous.clone();
            combined.extend(&history[0], aspas);
            keys += combined.keys();
            providers += combined.provider_count;
            if keys > MAX_KEYS || providers > MAX_OLD_PROVIDERS {
                break;
            }
            history.push(combined);
        }
        (serial, Arc::new(history))
    }
}

type Views = watch::Receiver<Option<Arc<Publication>>>;

pub(super) struct Cache {
    intervals: Intervals,
    current: watch::Sender<Option<Arc<Publication>>>,
    // Only publication workers take this lock. Readers clone an Arc and
    // never wait for sorting, deduplication, or difference calculation.
    writer: Mutex<Option<u16>>,
}

impl Cache {
    pub(super) fn new(intervals: Intervals) -> Arc<Self> {
        Arc::new(Self {
            intervals,
            current: watch::channel(None).0,
            writer: Mutex::new(None),
        })
    }

    pub(super) fn update(&self, mut rows: Vec<Vrp>, mut aspas: Aspas, deadlines: Deadlines) {
        let mut seed = self.writer.lock().unwrap_or_else(|e| e.into_inner());
        if rows.is_empty() || deadlines.limit <= super::now() {
            self.current.send_replace(None);
            return;
        }
        for providers in aspas.values_mut() {
            providers.sort_unstable();
            providers.dedup();
            // In a validated union AS0 only denotes an empty provider set.
            if providers.len() > 1 && providers[0] == 0 {
                providers.remove(0);
            }
        }
        if rows.iter().any(|v| !v.valid())
            || aspas
                .iter()
                .any(|(c, p)| *c == 0 || p.is_empty() || p.len() > wire::MAX_PROVIDERS)
        {
            tracing::error!("RTR publication has unencodable records");
            self.current.send_replace(None);
            return;
        }
        rows.sort_unstable();
        rows.dedup();
        let ipv4_end = rows.partition_point(|v| !v.prefix.v6);
        let previous = self.current.borrow().clone();
        let (session, serial, history) = if let Some(old) = previous {
            let (serial, history) = old.difference(Patch::between(&old, &rows, &aspas), &aspas);
            (old.seed, serial, history)
        } else {
            let next = if let Some(last) = *seed {
                last.wrapping_add(3)
            } else {
                let mut bytes = [0; 2];
                if getrandom::fill(&mut bytes).is_err() {
                    tracing::error!("RTR session randomness unavailable");
                    return;
                }
                u16::from_be_bytes(bytes)
            };
            *seed = Some(next);
            (next, 0, Arc::default())
        };
        self.current.send_replace(Some(Arc::new(Publication {
            seed: session,
            serial,
            deadlines,
            rows,
            ipv4_end,
            aspas,
            history,
        })));
    }

    /// Advance to a view which only lost records. `aspas` comes from
    /// `aspa_view` and is already canonical. False needs a full update.
    pub(super) fn withdraw(
        &self,
        mut removed: Vec<Vrp>,
        aspas: &Aspas,
        deadlines: Deadlines,
    ) -> bool {
        let _writer = self.writer.lock().unwrap_or_else(|e| e.into_inner());
        let Some(old) = self.current.borrow().clone() else {
            return false;
        };
        removed.sort_unstable();
        let mut gone = removed.iter().peekable();
        let rows: Vec<_> = old
            .rows
            .iter()
            .filter(|row| gone.next_if_eq(row).is_none())
            .copied()
            .collect();
        // Any leftover means the caller compared against another publication.
        if gone.next().is_some() || rows.is_empty() || deadlines.limit <= super::now() {
            return false;
        }
        let (serial, history) = old.difference(Patch::withdrawal(&old, &removed, aspas), aspas);
        self.current.send_replace(Some(Arc::new(Publication {
            seed: old.seed,
            serial,
            deadlines,
            ipv4_end: rows.partition_point(|v| !v.prefix.v6),
            rows,
            aspas: aspas.clone(),
            history,
        })));
        true
    }
}
