//! Optional origin validation. One immutable payload set per logical request.
//! The validator and file reader never acquire the registry writer gate.
use std::{
    collections::BTreeMap,
    fs::File,
    io::{Read, Write},
    net::SocketAddr,
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex, Weak,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use crate::network_prefix::Prefix;
use ::rpki::{
    resources::{MaxLenPrefix, Prefix as Resource},
    slurm::PrefixFilter,
};
use anyhow::{Context, Result, ensure};
use axum::{
    Json, Router,
    extract::{Query, State},
    http::StatusCode,
    routing::get,
};
#[cfg(target_os = "linux")]
pub(crate) mod collector;
mod explorer;
mod export;
mod rtr;
use export::{RoaExport, load_export};
use rtr::{Aspas, Cache, Deadlines, Intervals, Vrp};
use serde::Deserialize;
use serde_json::{Value, json};
use tokio::sync::watch;
use tokio_util::sync::CancellationToken;

use crate::storage::Store;

mod health;

const MAX_EXPORT: u64 = 384 * 1024 * 1024;
const MAX_SLURM: u64 = 1024 * 1024;
pub(crate) const STATUS_PATH: &str = "/v1/rpki/status";
pub(crate) const VALIDATE_PATH: &str = "/v1/rpki/validate";
pub(crate) const ORIGIN_PATH: &str = "/v1/rpki/roas";
pub(crate) const ASPA_PATH: &str = "/v1/rpki/aspa";

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Config {
    pub export: PathBuf,
    pub slurm: Option<PathBuf>,
    pub roa_url: Option<String>,
    pub tal_dir: Option<PathBuf>,
    pub cache_dir: Option<PathBuf>,
    pub rtr_listen: Option<SocketAddr>,
    #[serde(default = "default_age")]
    pub max_age_seconds: u32,
    #[serde(default = "default_reload")]
    pub reload_seconds: u32,
    #[serde(default = "default_parallel")]
    pub validator_parallel: usize,
    #[serde(default)]
    #[cfg(target_os = "linux")]
    pub allow_nonstandard_authorities: bool,
    pub max_unsynced_repositories: Option<u64>,
    #[serde(default)]
    pub retry_on_sync_regression: bool,
    #[serde(default = "default_timeout")]
    pub validator_timeout_seconds: u32,
    /// Drop records this close to an expiry in the same step.
    #[serde(default = "default_coalesce")]
    pub expiry_coalesce_seconds: u32,
    /// One-shot command line acknowledgement, never a standing setting.
    #[serde(skip)]
    accept_coverage_loss: bool,
}
fn default_age() -> u32 {
    86400
}
fn default_reload() -> u32 {
    60
}
fn default_coalesce() -> u32 {
    10
}
fn default_parallel() -> usize {
    4
}
fn default_timeout() -> u32 {
    1800
}

impl Config {
    pub(crate) fn check(&self, database: &Path) -> Result<()> {
        ensure!(
            self.export.extension().is_some_and(|v| v == "json")
                && self.export != database
                && self.slurm.as_ref() != Some(&self.export),
            "rpki.export must be a separate JSON file"
        );
        ensure!(
            (1..=3600).contains(&self.reload_seconds)
                && (60..=86400).contains(&self.max_age_seconds)
                && self.reload_seconds <= self.max_age_seconds,
            "invalid RPKI reload or validity interval"
        );
        ensure!(
            (1..=32).contains(&self.validator_parallel)
                && (60..=7200).contains(&self.validator_timeout_seconds),
            "invalid validator resource limits"
        );
        ensure!(
            self.expiry_coalesce_seconds <= 300,
            "rpki.expiry_coalesce_seconds must be at most 300"
        );
        ensure!(
            self.tal_dir.is_some() == self.cache_dir.is_some()
                && !(self.tal_dir.is_some() && self.roa_url.is_some()),
            "choose one RPKI source, tal_dir with cache_dir, or roa_url"
        );
        ensure!(
            (self.max_unsynced_repositories.is_none() && !self.retry_on_sync_regression)
                || self.tal_dir.is_some(),
            "repository thresholds and retry_on_sync_regression require native validation"
        );
        if let Some(url) = &self.roa_url {
            let uri: ureq::http::Uri = url.parse().context("invalid RPKI URL")?;
            ensure!(
                uri.scheme_str() == Some("https")
                    && uri.host().is_some()
                    && !uri.authority().is_some_and(|a| a.as_str().contains('@')),
                "RPKI URL requires HTTPS without user information"
            );
        }
        if let Some(addr) = self.rtr_listen {
            ensure!(
                addr.port() != 0 && !addr.ip().is_unspecified(),
                "RTR requires an explicit local interface and port"
            );
        }
        Ok(())
    }
}

fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64
}

fn read_bounded(path: &Path, max: u64) -> Result<Vec<u8>> {
    let file = File::open(path).with_context(|| format!("open {}", path.display()))?;
    let meta = file.metadata()?;
    ensure!(
        meta.is_file() && meta.len() <= max,
        "RPKI input is not a bounded regular file"
    );
    let mut buf = Vec::with_capacity(meta.len() as usize);
    file.take(max + 1).read_to_end(&mut buf)?;
    ensure!(buf.len() as u64 <= max, "RPKI file exceeded byte budget");
    Ok(buf)
}

fn read_slurm(config: &Config) -> Result<Option<Vec<u8>>> {
    config
        .slurm
        .as_deref()
        .map(|path| read_bounded(path, MAX_SLURM))
        .transpose()
}

fn parse(config: &Config, bytes: &[u8], slurm: Option<&[u8]>, instant: i64) -> Result<RoaExport> {
    let data = load_export(bytes, slurm, instant + 1)?;
    let built = data
        .built_unix
        .context("RPKI metadata.generated or metadata.buildtime required")?;
    ensure!(
        built > instant - i64::from(config.max_age_seconds),
        "expired RPKI publication"
    );
    ensure!(
        built <= instant + 300,
        Untimely {
            reason: "future-dated RPKI publication",
            ready: built - 300,
        }
    );
    ensure!(!data.roas.is_empty(), "refusing empty RPKI publication");
    data.health.check(config.max_unsynced_repositories)?;
    Ok(data)
}

// Each prefix length has a sorted dense array. A covering lookup probes only
// occupied lengths and never builds a list of all covering entries.
#[derive(Clone)]
struct Bucket {
    len: u8,
    rows: Vec<(u128, u32, u8, u16, i64)>,
    // Only large buckets get a directory. Offsets delimit contiguous spans
    // sharing the high address bits, including empty spans.
    offsets: Vec<u32>,
    shift: u32,
}
impl Bucket {
    fn rebuild_directory(&mut self, v6: bool) {
        self.offsets.clear();
        if self.len == 0 || self.rows.len() < 512 {
            return;
        }
        let bits = (self.rows.len().ilog2() - 3).min(14).min(self.len.into());
        self.shift = if v6 { 128 - bits } else { 32 - bits };
        self.offsets.reserve_exact((1usize << bits) + 1);
        let mut index = 0;
        for key in 0..(1usize << bits) {
            while index < self.rows.len() && ((self.rows[index].0 >> self.shift) as usize) < key {
                index += 1;
            }
            self.offsets.push(index as u32);
        }
        self.offsets.push(self.rows.len() as u32);
    }
    // Stop at the directory boundary. A miss in an empty span need not
    // touch any entry in the much larger payload array.
    fn candidates(&self, net: u128) -> std::ops::Range<usize> {
        let (lo, hi) = if self.offsets.is_empty() {
            (0, self.rows.len())
        } else {
            let key = (net >> self.shift) as usize;
            (self.offsets[key] as usize, self.offsets[key + 1] as usize)
        };
        let start = lo + self.rows[lo..hi].partition_point(|row| row.0 < net);
        start..hi
    }
}
/// Only the active publication and one survivor view are retained. Readers
/// pin individual snapshots and never retain a linked history of old views.
#[derive(Default)]
pub(crate) struct LiveViews {
    pub(crate) active: Option<Arc<Snapshot>>,
    pub(crate) successor: Option<Arc<Snapshot>>,
}

impl LiveViews {
    fn at(&self, instant: i64) -> Option<Arc<Snapshot>> {
        let active = self.active.as_ref()?;
        if instant < active.expires {
            return Some(active.clone());
        }
        self.successor
            .as_ref()
            .filter(|s| instant < s.expires)
            .cloned()
    }

    pub(crate) fn current(&self) -> Option<Arc<Snapshot>> {
        self.at(now())
    }
}

fn expiry_delay(end: i64) -> Duration {
    let instant = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    Duration::from_secs(end.max(0) as u64).saturating_sub(instant)
}

// Identify one immutable view for pagination.
fn next_revision() -> String {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos()
        .to_string()
}

fn vrp(v6: bool, len: u8, (net, asn, max_len): (u128, u32, u8)) -> Vrp {
    Vrp {
        prefix: Prefix { net, len, v6 },
        asn,
        max_len,
    }
}

fn anchor_id(name: &str, index: usize) -> Result<u16> {
    ensure!(
        name.len() <= 255 && !name.chars().any(char::is_control),
        "invalid RPKI trust anchor"
    );
    u16::try_from(index).context("too many trust anchors")
}

// Refresh and CLI status need the same counts and expiry cutoff as a reader,
// but never query a prefix or an origin. Drop decoded rows before loading
// the previous publication so both large tables never coexist.
struct PublicationSummary {
    built: i64,
    max_age_until: i64,
    expires: i64,
    vrps: usize,
    counts: BTreeMap<String, usize>,
    aspas: usize,
    health: health::Health,
}
impl PublicationSummary {
    fn from_export(export: RoaExport, age: u32) -> Result<Self> {
        let built = export.built_unix.context("missing RPKI generation time")?;
        let max_age_until = built + i64::from(age);
        let mut expires = max_age_until;
        let mut counts = BTreeMap::<String, usize>::new();
        for row in &export.roas {
            if let Some(end) = row.expires {
                expires = expires.min(end);
            }
            let name = row.trust_anchor.as_ref();
            if let Some(count) = counts.get_mut(name) {
                *count += 1;
            } else {
                anchor_id(name, counts.len())?;
                counts.insert(name.to_owned(), 1);
            }
        }
        // The reader keeps locally filtered rows and applies the same check.
        for row in &export.filtered {
            anchor_id(&row.trust_anchor, 0)?;
        }
        // load_export already filtered expired assertions and merged lifetimes.
        let aspas = export::aspa_view(&export.aspa_providers, i64::MIN, &mut expires).len();
        Ok(Self {
            built,
            max_age_until,
            expires,
            vrps: export.roas.len(),
            counts,
            aspas,
            health: export.health,
        })
    }

    fn current(&self) -> bool {
        now() < self.expires
    }

    fn report(&self) -> Value {
        json!({
            "generated": self.built, "valid_until":self.expires,
            "max_age_until": self.max_age_until,
            "vrps":self.vrps,"aspas":self.aspas,"trust_anchors":self.counts,
            "unsynced_repositories":self.health.unsynced,
            "repository_health": self.health.repositories,
            "degraded":self.health.unsynced.map(|n|n!=0),
            "rejected_points":self.health.rejected_points,
            "outside_constraints":self.health.outside_constraints
        })
    }
}

pub(crate) struct Snapshot {
    built: i64,
    max_age_until: i64,
    expires: i64,
    // Successive views share every bucket without an expired row.
    by_family: [Vec<Arc<Bucket>>; 2],
    anchors: Vec<String>,
    counts: BTreeMap<String, usize>,
    aspas: Aspas,
    aspa_providers: Arc<export::ProviderLifetimes>,
    // Fixed-width locators into the same immutable prefix buckets.
    origins: Vec<(u32, u8, u8, u32)>,
    revision: String,
    vrps: usize,
    policy: Arc<LocalPolicy>,
    health: health::Health,
}

// The SLURM result behind a view. Coverage checks need the rows it removed.
struct LocalPolicy {
    filters: Vec<PrefixFilter>,
    filtered: Vec<(MaxLenPrefix, u32, u16, i64)>,
    assertions: usize,
}

impl Snapshot {
    fn build(export: RoaExport, age: u32) -> Result<Self> {
        let built = export.built_unix.context("missing RPKI generation time")?;
        let mut expires = built + i64::from(age);
        let mut anchors = BTreeMap::new();
        let mut counts = BTreeMap::new();
        let mut names = Vec::new();
        // Prefix lengths are bounded. Count once to allocate each dense
        // array exactly, avoiding tree lookups and spare capacity retained
        // by active and precomputed views over millions of records.
        let mut sizes = [[0usize; 129]; 2];
        for row in &export.roas {
            let prefix = row.limit.prefix();
            sizes[prefix.is_v6() as usize][prefix.len() as usize] += 1;
        }
        let mut buckets = sizes.map(|family| family.map(Vec::with_capacity));
        let vrps = export.roas.len();
        let mut intern = |name: &Arc<str>| -> Result<u16> {
            if let Some(id) = anchors.get(name) {
                return Ok(*id);
            }
            let id = anchor_id(name, names.len())?;
            names.push(name.to_string());
            anchors.insert(name.clone(), id);
            Ok(id)
        };
        for row in export.roas {
            if let Some(end) = row.expires {
                expires = expires.min(end);
            }
            let id = intern(&row.trust_anchor)?;
            *counts.entry(id).or_default() += 1;
            let prefix = Prefix::from_address(row.limit.addr(), row.limit.prefix_len());
            buckets[prefix.v6 as usize][prefix.len as usize].push((
                prefix.net,
                row.asn,
                row.limit.resolved_max_len(),
                id,
                row.expires.unwrap_or(i64::MAX),
            ));
        }
        let filtered = export.filtered.into_iter().map(|row| {
            let end = row.expires.unwrap_or(i64::MAX);
            Ok((row.limit, row.asn, intern(&row.trust_anchor)?, end))
        });
        let policy = LocalPolicy {
            filtered: filtered.collect::<Result<_>>()?,
            filters: export.filters,
            assertions: export.local,
        };
        // Input has already been filtered at the publication cutoff.
        let aspas = export::aspa_view(&export.aspa_providers, i64::MIN, &mut expires);
        let counts = counts
            .into_iter()
            .map(|(id, n)| (names[id as usize].clone(), n))
            .collect();
        let mut by_family = [Vec::new(), Vec::new()];
        for (family, lengths) in buckets.into_iter().enumerate() {
            for (len, mut rows) in lengths.into_iter().enumerate() {
                if rows.is_empty() {
                    continue;
                }
                rows.sort_unstable();
                let mut bucket = Bucket {
                    len: len as u8,
                    rows,
                    offsets: Vec::new(),
                    shift: 0,
                };
                bucket.rebuild_directory(family == 1);
                by_family[family].push(Arc::new(bucket));
            }
        }
        Ok(Self {
            built,
            max_age_until: built + i64::from(age),
            expires,
            by_family,
            anchors: names,
            counts,
            aspas,
            aspa_providers: Arc::new(export.aspa_providers),
            origins: Vec::new(),
            revision: next_revision(),
            vrps,
            policy: Arc::new(policy),
            health: export.health,
        }
        .index_origins())
    }

    fn index_origins(mut self) -> Self {
        self.origins.reserve(self.vrps);
        for (family, buckets) in self.by_family.iter().enumerate() {
            for (i, bucket) in buckets.iter().enumerate() {
                // At most 129 lengths and fewer than 2^32 records in a bounded export.
                self.origins.extend(
                    bucket
                        .rows
                        .iter()
                        .enumerate()
                        .map(|(j, row)| (row.1, family as u8, i as u8, j as u32)),
                );
            }
        }
        self.origins.sort_unstable();
        self
    }

    // Expiring one signing chain must not withdraw the entire RTR table.
    // Work from the last good view even if the on-disk feed has since failed.
    fn surviving(&self, instant: i64, max_age: u32) -> Option<Self> {
        let mut expires = self.built + i64::from(max_age);
        if expires <= instant {
            return None;
        }
        let mut by_family = [Vec::new(), Vec::new()];
        // New position of each old bucket and the sorted rows it lost.
        let mut moved = [Vec::new(), Vec::new()];
        let mut totals = vec![0usize; self.anchors.len()];
        for (family, buckets) in self.by_family.iter().enumerate() {
            for bucket in buckets {
                let mut lost = Vec::new();
                for (index, row) in bucket.rows.iter().enumerate() {
                    if row.4 <= instant {
                        lost.push(index as u32);
                    } else {
                        totals[row.3 as usize] += 1;
                        expires = expires.min(row.4);
                    }
                }
                let kept: &mut Vec<Arc<Bucket>> = &mut by_family[family];
                let next = kept.len() as u8;
                if lost.is_empty() {
                    kept.push(bucket.clone());
                } else if lost.len() < bucket.rows.len() {
                    let mut rows = Vec::with_capacity(bucket.rows.len() - lost.len());
                    rows.extend(bucket.rows.iter().filter(|row| row.4 > instant));
                    let mut next = Bucket {
                        rows,
                        offsets: Vec::new(),
                        ..**bucket
                    };
                    next.rebuild_directory(family == 1);
                    kept.push(Arc::new(next));
                }
                moved[family].push((next, lost));
            }
        }
        let vrps = totals.iter().sum();
        if vrps == 0 {
            return None;
        }
        let counts = self
            .anchors
            .iter()
            .cloned()
            .zip(totals)
            .filter(|(_, n)| *n > 0)
            .collect();
        let aspas = export::aspa_view(&self.aspa_providers, instant, &mut expires);
        // Removing rows never reorders the survivors, so shift their locators
        // instead of sorting the whole table again.
        let mut origins = Vec::with_capacity(vrps);
        origins.extend(self.origins.iter().filter_map(|&(asn, family, i, j)| {
            let (next, lost) = &moved[family as usize][i as usize];
            let before = lost.binary_search(&j).err()?;
            Some((asn, family, *next, j - before as u32))
        }));
        Some(Self {
            built: self.built,
            max_age_until: self.built + i64::from(max_age),
            expires,
            by_family,
            anchors: self.anchors.clone(),
            counts,
            aspas,
            aspa_providers: Arc::clone(&self.aspa_providers),
            origins,
            revision: next_revision(),
            vrps,
            policy: Arc::clone(&self.policy),
            health: self.health.clone(),
        })
    }

    // One rebuild covers every expiry within the window. Never let a planned
    // early withdrawal empty the view or run into the publication age limit.
    fn successor(&self, instant: i64, max_age: u32, window: u32) -> Option<Self> {
        self.surviving(instant + i64::from(window), max_age)
            .or_else(|| self.surviving(instant, max_age))
    }

    // Payloads of this view without a surviving duplicate in a later one.
    fn withdrawn(&self, next: &Self) -> Vec<Vrp> {
        let key = |row: &(u128, u32, u8, u16, i64)| (row.0, row.1, row.2);
        let mut values = Vec::new();
        for (family, buckets) in self.by_family.iter().enumerate() {
            for bucket in buckets {
                let kept = next.by_family[family].iter().find(|b| b.len == bucket.len);
                if kept.is_some_and(|b| Arc::ptr_eq(b, bucket)) {
                    continue;
                }
                let mut kept = kept.iter().flat_map(|b| &b.rows).map(key).peekable();
                for group in bucket.rows.chunk_by(|a, b| key(a) == key(b)) {
                    let row = key(&group[0]);
                    let mut found = false;
                    while kept.next_if_eq(&row).is_some() {
                        found = true;
                    }
                    if !found {
                        values.push(vrp(family == 1, bucket.len, row));
                    }
                }
            }
        }
        values
    }

    /// Prefixes of the payloads in only one of two views. The status of a
    /// route can differ only below one of them.
    pub(crate) fn changed_prefixes(&self, next: &Self) -> Vec<Prefix> {
        let mut values = self.withdrawn(next);
        values.extend(next.withdrawn(self));
        values.into_iter().map(|vrp| vrp.prefix).collect()
    }

    fn deadlines(&self) -> Deadlines {
        Deadlines {
            next: self.expires,
            limit: self.max_age_until,
        }
    }

    // Coverage of this view had it been loaded under another local policy.
    // Refresh compares both exports under the current SLURM file as well.
    fn coverage_under(
        &self,
        policy: &LocalPolicy,
        instant: i64,
    ) -> (usize, BTreeMap<String, usize>) {
        let local = |vrps: usize| vrps + policy.assertions - self.policy.assertions;
        if self.policy.filters == policy.filters {
            return (local(self.vrps), self.counts.clone());
        }
        let mut totals = vec![0usize; self.anchors.len()];
        let assertion = self.anchors.iter().position(|name| name == export::LOCAL);
        for (v6, buckets) in self.by_family.iter().enumerate() {
            for bucket in buckets {
                for &(net, asn, max_len, ta, _) in &bucket.rows {
                    let prefix = vrp(v6 == 1, bucket.len, (net, asn, max_len)).prefix;
                    let limit = Resource::new(prefix.ip_addr(), bucket.len)
                        .ok()
                        .and_then(|p| MaxLenPrefix::new(p, Some(max_len)).ok());
                    // Filters never apply to local assertions.
                    if assertion == Some(ta.into())
                        || limit.is_none_or(|l| !export::dropped(&policy.filters, l, asn))
                    {
                        totals[ta as usize] += 1;
                    }
                }
            }
        }
        for &(limit, asn, ta, end) in &self.policy.filtered {
            if end > instant && !export::dropped(&policy.filters, limit, asn) {
                totals[ta as usize] += 1;
            }
        }
        let vrps = local(totals.iter().sum());
        (vrps, self.anchors.iter().cloned().zip(totals).collect())
    }

    // The registry's route index has one row per (prefix, origin). Emit
    // the union with a reversible list of individual signed payloads. The
    // origin API below also serves one canonical /ML object per payload.
    pub(crate) fn pseudo_routes(
        &self,
        mut emit: impl FnMut(crate::rpsl::Object) -> Result<()>,
    ) -> Result<()> {
        use std::fmt::Write as _;
        for (v6, buckets) in self.by_family.iter().enumerate() {
            for bucket in buckets {
                for group in bucket.rows.chunk_by(|a, b| (a.0, a.1) == (b.0, b.1)) {
                    let (net, asn, max_length, _, _) = *group.last().context("empty VRP group")?;
                    let prefix = Prefix {
                        net,
                        len: bucket.len,
                        v6: v6 == 1,
                    };
                    let class = if prefix.v6 { "route6" } else { "route" };
                    let mut text = format!(
                        "{class}: {prefix}\ndescr: RPKI ROA for {prefix} / AS{asn}\nmax-length: {max_length}\norigin: AS{asn}\n"
                    );
                    for &(_, _, length, ta, _) in group {
                        writeln!(
                            &mut text,
                            "remarks: {prefix}AS{asn}/ML{length} # Trust Anchor: {}",
                            self.safe_anchor(ta)?
                        )?;
                        ensure!(
                            text.len() < crate::rpsl::MAX_OBJECT_BYTES - 16,
                            "too many VRPs for one route"
                        );
                    }
                    text.push_str("source: RPKI\n");
                    emit(crate::rpsl::parse(&text).map_err(anyhow::Error::msg)?)?;
                }
            }
        }
        Ok(())
    }
    fn safe_anchor(&self, ta: u16) -> Result<&str> {
        let anchor = &self.anchors[ta as usize];
        ensure!(
            anchor.len() <= 255 && !anchor.chars().any(char::is_control),
            "invalid trust anchor label"
        );
        Ok(anchor)
    }
    pub(crate) fn has_pseudo(&self, key: &str) -> Result<bool> {
        let (prefix, asn) = key.rsplit_once("AS").context("bad pseudo route key")?;
        let prefix = Prefix::parse(prefix).context("bad pseudo route prefix")?;
        let target = (prefix.net, asn.parse::<u32>()?);
        Ok(self.by_family[prefix.v6 as usize]
            .iter()
            .find(|b| b.len == prefix.len)
            .is_some_and(|bucket| {
                bucket
                    .rows
                    .binary_search_by_key(&target, |x| (x.0, x.1))
                    .is_ok()
            }))
    }
    fn origin_page(&self, q: OriginInput) -> Result<Value, StatusCode> {
        if (q.offset > 0 || q.revision.is_some()) && q.revision.as_deref() != Some(&self.revision) {
            return Err(StatusCode::CONFLICT);
        }
        let first = self.origins.partition_point(|row| row.0 < q.asn);
        let last = self.origins.partition_point(|row| row.0 <= q.asn);
        let count = last - first;
        if q.offset > count {
            return Err(StatusCode::BAD_REQUEST);
        }
        let end = (q.offset + 100).min(count);
        let mut rows = Vec::with_capacity(end - q.offset);
        for &(_, family, i, j) in &self.origins[first + q.offset..first + end] {
            let bucket = &self.by_family[family as usize][i as usize];
            let (net, asn, max_len, ta, expiry) = bucket.rows[j as usize];
            let prefix = Prefix {
                net,
                v6: family == 1,
                len: bucket.len,
            };
            let class = if prefix.v6 { "route6" } else { "route" };
            let prefix = prefix.to_string();
            let label = self
                .safe_anchor(ta)
                .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
            let text = format!(
                "{class}: {prefix}\ndescr: RPKI ROA for {prefix} / AS{asn}\nremarks: Generated from a validated payload\nmax-length: {max_len}\norigin: AS{asn}\nsource: RPKI  # Trust Anchor: {label}\n"
            );
            let mut row = json!({"asn":asn,"maxLength":max_len,"ta":label,
                "rpslPk":format!("{prefix}AS{asn}/ML{max_len}"),"expires":(expiry!=i64::MAX).then_some(expiry)});
            row["prefix"] = Value::String(prefix);
            row["objectText"] = Value::String(text);
            rows.push(row);
        }
        let mut page = json!({"asn":q.asn,"providers":self.aspas.get(&q.asn),"generated":self.built,"revision":self.revision,
            "offset":q.offset,"next_offset":(end<count).then_some(end),"total":count});
        page["roas"] = Value::Array(rows);
        Ok(page)
    }

    pub(crate) fn current(&self) -> bool {
        now() < self.expires
    }

    fn evaluate(
        &self,
        prefix: Prefix,
        origin: u32,
        mut evidence: Option<&mut Vec<Value>>,
    ) -> (&'static str, &'static str, usize) {
        let mut matches = 0;
        let mut authorized = false;
        let mut origin_seen = false;
        let buckets = &self.by_family[prefix.v6 as usize];
        let end = buckets.partition_point(|bucket| bucket.len <= prefix.len);
        let mut candidates = buckets[..end].iter();
        // Status lookups often match the exact prefix. A mismatch still
        // needs all less-specifics. Explanations retain their public order.
        while let Some(bucket) = if evidence.is_none() {
            candidates.next_back()
        } else {
            candidates.next()
        } {
            let cover = prefix.truncate(bucket.len);
            for &(_, asn, max_len, anchor, expiry) in bucket.rows[bucket.candidates(cover.net)]
                .iter()
                .take_while(|row| row.0 == cover.net)
            {
                matches += 1;
                if asn != 0 && asn == origin {
                    origin_seen = true;
                    authorized |= prefix.len <= max_len;
                    if authorized && evidence.is_none() {
                        return ("valid", "authorized", matches);
                    }
                }
                if let Some(rows) = evidence.as_deref_mut()
                    && rows.len() < 100
                {
                    rows.push(json!({"prefix":cover.to_string(),"asn":asn,"maxLength":max_len,"ta":self.anchors[anchor as usize],"expires":(expiry!=i64::MAX).then_some(expiry)}));
                }
            }
        }
        if authorized {
            ("valid", "authorized", matches)
        } else if matches == 0 {
            ("not_found", "no_covering_roa", 0)
        } else if origin_seen {
            ("invalid", "invalid_length", matches)
        } else {
            ("invalid", "invalid_asn", matches)
        }
    }
    pub(crate) fn state(&self, prefix: Prefix, asn: u32) -> &'static str {
        self.evaluate(prefix, asn, None).0
    }
    pub(crate) fn status(&self, prefix: &str, asn: u32) -> Option<&'static str> {
        Some(self.evaluate(Prefix::parse(prefix)?, asn, None).0)
    }
    pub(crate) fn provider_authorized(&self, customer: u32, provider: u32) -> Option<bool> {
        self.aspas
            .get(&customer)
            .map(|values| values.binary_search(&provider).is_ok())
    }
    pub(crate) fn report(&self) -> Value {
        PublicationSummary {
            built: self.built,
            max_age_until: self.max_age_until,
            expires: self.expires,
            vrps: self.vrps,
            counts: self.counts.clone(),
            aspas: self.aspas.len(),
            health: self.health.clone(),
        }
        .report()
    }
    fn explain(&self, prefix: Prefix, origin: Option<u32>) -> Value {
        let mut evidence = Vec::new();
        let (state, reason, total) =
            self.evaluate(prefix, origin.unwrap_or_default(), Some(&mut evidence));
        let mut answer = json!({"prefix":prefix.to_string(),
            "covering_count":total,"truncated":total>evidence.len(),"generated":self.built});
        answer["covering"] = Value::Array(evidence);
        if let Some(asn) = origin {
            answer["asn"] = asn.into();
            answer["status"] = state.into();
            answer["reason"] = reason.into();
        }
        answer
    }
    fn rtr_values(&self) -> Vec<Vrp> {
        let mut values = Vec::with_capacity(self.vrps);
        for (index, buckets) in self.by_family.iter().enumerate() {
            for bucket in buckets {
                values.extend(
                    bucket
                        .rows
                        .iter()
                        .map(|row| vrp(index == 1, bucket.len, (row.0, row.1, row.2))),
                );
            }
        }
        values
    }
}

pub(crate) fn read_snapshot(cfg: &Config) -> Result<Snapshot> {
    let bytes = read_bounded(&cfg.export, MAX_EXPORT)?;
    decode_snapshot(cfg, bytes)
}

fn decode_snapshot(cfg: &Config, bytes: Vec<u8>) -> Result<Snapshot> {
    decode_at(cfg, bytes, now())
}

fn decode_at(cfg: &Config, bytes: Vec<u8>, instant: i64) -> Result<Snapshot> {
    let export = parse(cfg, &bytes, read_slurm(cfg)?.as_deref(), instant)?;
    drop(bytes);
    let snapshot = Snapshot::build(export, cfg.max_age_seconds)?;
    ensure!(
        snapshot.current(),
        Untimely {
            reason: "RPKI payload expired during loading",
            ready: snapshot.expires,
        }
    );
    Ok(snapshot)
}

#[derive(clap::Subcommand)]
pub(crate) enum Command {
    /// Validate repositories or fetch the configured HTTPS feed, then atomically publish.
    Refresh {
        /// Publish once despite a large loss of VRPs, such as after removing a trust anchor.
        #[arg(long)]
        accept_coverage_loss: bool,
    },
    /// Inspect a locally validated publication without opening the IRR database.
    Status,
    /// Explain route origin validity against the configured publication.
    Validate { prefix: String, asn: u32 },
}
pub(crate) fn execute(cfg: &Config, command: Command) -> Result<()> {
    let result = match command {
        Command::Refresh {
            accept_coverage_loss,
        } => refresh(&Config {
            accept_coverage_loss,
            ..cfg.clone()
        })?,
        Command::Status => {
            let bytes = read_bounded(&cfg.export, MAX_EXPORT)?;
            let view = publication_summary(cfg, &bytes, read_slurm(cfg)?.as_deref(), now())?;
            ensure!(view.current(), "RPKI payload expired during loading");
            view.report()
        }
        Command::Validate { prefix, asn } => read_snapshot(cfg)?.explain(
            Prefix::parse(&prefix).context("invalid canonical prefix")?,
            Some(asn),
        ),
    };
    println!("{result}");
    Ok(())
}

fn download(url: &str) -> Result<Vec<u8>> {
    use ureq::tls::{RootCerts, TlsConfig, TlsProvider};
    let agent: ureq::Agent = ureq::Agent::config_builder()
        .proxy(None)
        .https_only(true)
        .max_redirects(0)
        .max_response_header_size(16 * 1024)
        .timeout_global(Some(Duration::from_secs(180)))
        .timeout_resolve(Some(Duration::from_secs(15)))
        .tls_config(
            TlsConfig::builder()
                .provider(TlsProvider::Rustls)
                .root_certs(RootCerts::WebPki)
                .build(),
        )
        .build()
        .into();
    let mut response = agent
        .get(url)
        .header("Accept-Encoding", "identity")
        .call()?;
    ensure!(
        response.status() == 200,
        "RPKI feed did not return HTTP 200"
    );
    ensure!(
        response
            .body()
            .content_length()
            .is_none_or(|len| len <= MAX_EXPORT),
        "RPKI feed too large"
    );
    Ok(response
        .body_mut()
        .with_config()
        .limit(MAX_EXPORT)
        .read_to_vec()?)
}

// The validator insists that an unmarked cache is empty and prunes files it
// does not own. Locking a file inside the cache breaks both a cold start and
// mutual exclusion after pruning. Linux flock works on the directory inode,
// including when two export paths use different aliases for the same cache.
#[cfg(target_os = "linux")]
fn lock_cache(path: &Path) -> Result<(File, Option<File>)> {
    std::fs::create_dir_all(path)?;
    let directory = File::open(path)?;
    fs2::FileExt::try_lock_exclusive(&directory).context("RPKI cache is already in use")?;

    // An older process may already be writing this cache. Respect its lock
    // while it exists. Never create a file or mark an unknown cache as safe.
    let legacy_path = path.join(".rirrd-validation.lock");
    let legacy = match legacy_path.symlink_metadata() {
        Ok(meta) => {
            ensure!(
                meta.is_file() && meta.len() == 0,
                "unexpected legacy RPKI lock"
            );
            let file = File::open(&legacy_path)?;
            fs2::FileExt::try_lock_exclusive(&file).context("legacy RPKI refresh is running")?;
            ensure!(
                path.join(collector::MARKER).is_file(),
                "unmarked RPKI cache contains a legacy lock; use a dedicated empty cache"
            );
            Some(file)
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
        Err(error) => return Err(error.into()),
    };
    Ok((directory, legacy))
}

#[cfg(any(test, target_os = "linux"))]
const MIN_RETRY_SECS: u64 = 90;

#[cfg(any(test, target_os = "linux"))]
fn regressed(
    previous: Option<u64>,
    prior: Option<&health::Repositories>,
    current: &health::Repositories,
) -> bool {
    let (Some(old), Some(failures)) = (previous, current.total.checked_sub(current.synced)) else {
        return false;
    };
    failures > old || prior.is_some_and(|prev| current.newly_failing_host(prev))
}

// Stable outages are common. Inspect only repository health first. If a retry
// might help, validate the very same bytes before projecting coverage.
#[cfg(any(test, target_os = "linux"))]
fn retry_snapshot(cfg: &Config, current: &health::Repositories) -> Result<Option<Snapshot>> {
    let bytes = read_bounded(&cfg.export, MAX_EXPORT)?;
    let health = health::read(&bytes, cfg.max_unsynced_repositories)?;
    if !regressed(health.unsynced, health.repositories.as_ref(), current) {
        return Ok(None);
    }
    decode_snapshot(cfg, bytes).map(Some)
}

// A newly worse network outcome can be transient. A single expiring row
// need not block a retry if the old publication will retain enough coverage.
#[cfg(any(test, target_os = "linux"))]
fn retry_budget(
    previous: Option<&Snapshot>,
    reload_seconds: u32,
    current: &health::Repositories,
    mut clock: impl FnMut() -> (i64, Duration),
) -> Option<Duration> {
    let old = previous?;
    if !regressed(
        old.health.unsynced,
        old.health.repositories.as_ref(),
        current,
    ) {
        return None;
    }
    let (instant, remaining) = clock();
    let mut available = remaining.as_secs().min(300);
    if available < MIN_RETRY_SECS || old.expires <= instant {
        return None;
    }
    let deadline = instant.checked_add(available as i64)?;
    let horizon = deadline.checked_add((i64::from(reload_seconds) + 5).max(120))?;
    if old.max_age_until <= horizon {
        return None;
    }
    if old.expires <= horizon {
        // Only project on a regression near a record expiry. Do not publish
        // this projection or retain it while the validator worker runs.
        // Count survivors directly. Rebuilding the prefix and origin indexes
        // for this check would temporarily duplicate the entire publication.
        let mut totals = vec![0usize; old.anchors.len()];
        for bucket in old.by_family.iter().flatten() {
            for row in &bucket.rows {
                if row.4 > horizon {
                    totals[row.3 as usize] += 1;
                }
            }
        }
        let vrps = totals.iter().sum();
        let counts = old.anchors.iter().cloned().zip(totals).collect();
        check_coverage(old.vrps, &old.counts, vrps, &counts).ok()?;
        // Projection costs time. Preserve both the worker timeout and the
        // reserve after the retry, including when the wall clock advances.
        let (after, remaining) = clock();
        available = available
            .min(remaining.as_secs())
            .min(u64::try_from(deadline.checked_sub(after)?).ok()?);
    }
    (available >= MIN_RETRY_SECS).then_some(Duration::from_secs(available))
}

#[cfg(any(test, target_os = "linux"))]
fn coverage_improved(previous: &health::Repositories, retry: &health::Repositories) -> bool {
    retry.total >= previous.total
        && retry.total - retry.synced < previous.total - previous.synced
        && !retry.newly_failing_host(previous)
}

#[cfg(target_os = "linux")]
fn validate_repositories(cfg: &Config) -> Result<Publication> {
    let tal_dir = cfg
        .tal_dir
        .as_ref()
        .context("set rpki.tal_dir and cache_dir or roa_url to refresh")?;
    let cache_dir = cfg
        .cache_dir
        .as_ref()
        .context("missing RPKI cache directory")?;
    let timeout = Duration::from_secs(cfg.validator_timeout_seconds.into());
    let started = std::time::Instant::now();
    let run = collector::collect(tal_dir, cache_dir, cfg, timeout)?;
    let tals = run.counts.len();
    let first_failures = run.repositories.total - run.repositories.synced;
    let mut retry = "not_requested";
    let remaining = || timeout.saturating_sub(started.elapsed());
    if cfg.retry_on_sync_regression
        && first_failures != 0
        && remaining().as_secs() >= MIN_RETRY_SECS
    {
        let budget = retry_budget(
            retry_snapshot(cfg, &run.repositories)
                .ok()
                .flatten()
                .as_ref(),
            cfg.reload_seconds,
            &run.repositories,
            || (now(), remaining()),
        );
        if let Some(budget) = budget {
            retry = "no_improvement";
            // Independent complete publications only. No blending of payloads
            // across validation passes. The normal thresholds still apply.
            match collector::collect(tal_dir, cache_dir, cfg, budget) {
                Err(_) => retry = "failed",
                Ok(second)
                    if second.counts.len() == tals
                        && run.counts.iter().zip(&second.counts).all(
                            |((name, n, _), (other, m, _))| name == other && *m > 0 && *m * 2 >= *n,
                        )
                        && coverage_improved(&run.repositories, &second.repositories) =>
                {
                    let candidate = prepare_run(cfg, second, first_failures, "improved", started);
                    return prefer_retry(candidate, || {
                        prepare_run(cfg, run, first_failures, "rejected", started)
                    });
                }
                Ok(_) => {}
            }
        }
    }
    prepare_run(cfg, run, first_failures, retry, started)
}

// Never lose a usable first pass just because the second fetched more hosts.
// The caller holds the publication lock while both candidates are checked.
#[cfg(any(test, target_os = "linux"))]
fn prefer_retry(
    candidate: Result<Publication>,
    first: impl FnOnce() -> Result<Publication>,
) -> Result<Publication> {
    candidate.or_else(|error| {
        tracing::warn!(%error, "RPKI retry rejected, checking original validation pass");
        first()
    })
}

#[cfg(target_os = "linux")]
fn prepare_run(
    cfg: &Config,
    run: collector::Run,
    first_failures: u64,
    retry: &str,
    started: std::time::Instant,
) -> Result<Publication> {
    let repositories = run.repositories;
    let unsynced = repositories.total - repositories.synced;
    if unsynced != 0 {
        tracing::warn!(health = %serde_json::to_string(&repositories)?, "RPKI repository synchronization incomplete");
    }
    let summary = json!({
        "mode": "validator",
        "unsynced_repositories": unsynced,
        "transport_diagnostics": run.transport_diagnostics,
        "transport_failures": {
            "rrdp": run.rrdp_fails,
            "rsync": run.rsync_fails,

        },
        "cache_bytes": run.cache_bytes,
        "anchors": run.counts,
        "rejected_points":run.rejected_points,
        "outside_constraints":run.outside_constraints,
        "first_pass_unsynced": first_failures,
        "retry": retry,
        "elapsed_seconds": started.elapsed().as_secs()
    });
    let mut data = run.json;
    ensure!(data.first() == Some(&b'{'), "unexpected validator output");
    // Publish health with the validated payloads in one atomic replacement.
    let header = format!(
        r#""rirrd_unsynced_repositories":{unsynced},"rirrd_repository_health":{},"rirrd_rejected_points":{},"rirrd_outside_constraints":{},"#,
        serde_json::to_string(&repositories)?,
        run.rejected_points,
        run.outside_constraints
    );
    data.splice(1..1, header.bytes());
    prepare_publication(cfg, data, summary)
}
#[cfg(not(target_os = "linux"))]
fn validate_repositories(_: &Config) -> Result<Publication> {
    anyhow::bail!(
        "native repository validation requires Linux; configure a validated JSON file or HTTPS feed"
    )
}

fn lock(path: &Path) -> Result<File> {
    let file = File::options()
        .write(true)
        .create(true)
        .truncate(false)
        .open(path)?;
    fs2::FileExt::try_lock_exclusive(&file).context("another RPKI refresh is running")?;
    Ok(file)
}

#[derive(Debug)]
struct CoverageLoss(&'static str);
impl std::fmt::Display for CoverageLoss {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.0)
    }
}
impl std::error::Error for CoverageLoss {}

// Only the clock refused this input. The same file can load from `ready` on.
#[derive(Debug)]
struct Untimely {
    reason: &'static str,
    ready: i64,
}
impl std::fmt::Display for Untimely {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.reason)
    }
}
impl std::error::Error for Untimely {}

fn check_replacement(old: &Snapshot, new: &Snapshot) -> Result<()> {
    ensure!(new.built >= old.built, "refusing older RPKI publication");
    let (vrps, counts) = old.coverage_under(&new.policy, now());
    check_coverage(vrps, &counts, new.vrps, &new.counts)
}

// The operator's acknowledgement names the publication it replaced. Keep it
// beside the export, so a downloaded feed can never supply its own.
fn accepted_loss_path(cfg: &Config) -> PathBuf {
    cfg.export.with_extension("json.accepted-loss")
}

// Views up to the acknowledged publication may lose coverage. Anything built
// later, including the accepted replacement itself, is protected as usual.
fn loss_accepted(cfg: &Config, old: i64, new: i64) -> bool {
    read_bounded(&accepted_loss_path(cfg), 32)
        .ok()
        .and_then(|text| std::str::from_utf8(&text).ok()?.trim().parse::<i64>().ok())
        .is_some_and(|replaced| old <= replaced && new > replaced)
}

fn check_coverage(
    previous_vrps: usize,
    previous_counts: &BTreeMap<String, usize>,
    vrps: usize,
    counts: &BTreeMap<String, usize>,
) -> Result<()> {
    ensure!(
        vrps * 100 >= previous_vrps * 80,
        CoverageLoss("RPKI publication lost more than 20% of VRPs")
    );
    for (name, count) in previous_counts {
        if !name.is_empty() && name != export::LOCAL {
            ensure!(
                counts.get(name).copied().unwrap_or_default() * 2 >= *count,
                CoverageLoss("RPKI trust anchor lost more than half of its VRPs")
            );
        }
    }
    Ok(())
}

struct Publication {
    data: Vec<u8>,
    summary: Value,
    snapshot: PublicationSummary,
    // Generation time of a publication whose coverage the operator gave up.
    accepted: Option<i64>,
}

fn publication_summary(
    cfg: &Config,
    data: &[u8],
    slurm: Option<&[u8]>,
    instant: i64,
) -> Result<PublicationSummary> {
    PublicationSummary::from_export(parse(cfg, data, slurm, instant)?, cfg.max_age_seconds)
}

fn prepare_publication(cfg: &Config, data: Vec<u8>, summary: Value) -> Result<Publication> {
    ensure!(
        data.len() as u64 <= MAX_EXPORT,
        "validator result too large"
    );
    let slurm = read_slurm(cfg)?;
    let instant = now();
    let new = publication_summary(cfg, &data, slurm.as_deref(), instant)?;
    let mut accepted = None;
    if cfg.export.try_exists()? {
        let previous = read_bounded(&cfg.export, MAX_EXPORT)?;
        // Compare survivors under the same policy and cutoff. The previous
        // export may now have no VRPs, but its timestamp still prevents rollback.
        let prior = load_export(&previous, slurm.as_deref(), instant + 1)?;
        drop(previous);
        let prior_time = prior
            .built_unix
            .context("existing file is not a timestamped RPKI publication")?;
        ensure!(new.built >= prior_time, "refusing older RPKI publication");
        // Sync health cannot show a CA whose objects no longer validate.
        if let (Some(before), Some(after)) =
            (prior.health.rejected_points, new.health.rejected_points)
            && after > before
        {
            tracing::warn!(before, after, "more RPKI publication points rejected");
        }
        if prior_time > instant - i64::from(cfg.max_age_seconds) {
            let old = PublicationSummary::from_export(prior, cfg.max_age_seconds)?;
            if let Err(error) = check_coverage(old.vrps, &old.counts, new.vrps, &new.counts) {
                if !cfg.accept_coverage_loss || new.built <= prior_time {
                    return Err(error);
                }
                tracing::warn!(%error, "accepting RPKI coverage loss as requested");
                accepted = Some(prior_time);
            }
        }
    }
    ensure!(new.current(), "RPKI publication already expired");
    Ok(Publication {
        data,
        summary,
        snapshot: new,
        accepted,
    })
}

fn refresh(cfg: &Config) -> Result<Value> {
    let parent = cfg
        .export
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let _lock = lock(&cfg.export.with_extension("json.lock"))?;
    let publication = if let Some(url) = &cfg.roa_url {
        prepare_publication(cfg, download(url)?, json!({"mode":"https"}))?
    } else {
        validate_repositories(cfg)?
    };
    replace_export(cfg, parent, publication)
}

// The caller holds the publication lock.
fn replace_export(cfg: &Config, parent: &Path, publication: Publication) -> Result<Value> {
    let Publication {
        data,
        summary: mut result,
        snapshot: new,
        accepted,
    } = publication;
    let mut file = tempfile::NamedTempFile::new_in(parent)?;
    file.write_all(&data)?;
    file.as_file().sync_all()?;
    ensure!(new.current(), "RPKI publication expired before replacement");
    if let Some(replaced) = accepted {
        // The reader must find the acknowledgement along with the new export.
        let mut note = tempfile::NamedTempFile::new_in(parent)?;
        write!(note, "{replaced}")?;
        note.as_file().sync_all()?;
        let _ = std::fs::set_permissions(note.path(), cfg.export.metadata()?.permissions());
        note.persist(accepted_loss_path(cfg))?;
        result["accepted_coverage_loss"] = replaced.into();
    }
    file.persist(&cfg.export)?;
    #[cfg(unix)]
    File::open(parent)?.sync_all()?;
    result["publication"] = new.report();
    Ok(result)
}

#[derive(Clone, PartialEq, Eq)]
struct Version(Vec<(SystemTime, u64, u64, u64)>);
fn version(cfg: &Config) -> Result<Version> {
    let mut files = Vec::new();
    for path in std::iter::once(&cfg.export).chain(cfg.slurm.iter()) {
        let meta = path.metadata()?;
        #[cfg(unix)]
        let (device, inode) = {
            use std::os::unix::fs::MetadataExt;
            (meta.dev(), meta.ino())
        };
        #[cfg(not(unix))]
        let (device, inode) = (0, 0);
        files.push((meta.modified()?, meta.len(), device, inode));
    }
    Ok(Version(files))
}

/// Only the reload task writes to the store. Run expiry maintenance even
/// while waiting for a slow or broken file, without spawning duplicate reads.
#[derive(Default)]
struct Rotation {
    active: Option<Arc<Snapshot>>,
    prepared: bool,
    window: u32,
}

impl Rotation {
    fn wake_in(&self, age: u32, lead: i64) -> Option<Duration> {
        let view = self.active.as_ref()?;
        let prepare = !self.prepared && view.expires < view.built + i64::from(age);
        let wake = if prepare {
            view.expires - lead
        } else {
            view.expires
        };
        Some(expiry_delay(wake))
    }

    async fn rotate(
        &mut self,
        store: &Arc<Store>,
        rtr: &Option<Arc<Cache>>,
        age: u32,
    ) -> Result<()> {
        let Some(old) = self.active.clone() else {
            return Ok(());
        };
        let window = self.window;
        if old.current() {
            if self.prepared || old.expires >= old.built + i64::from(age) {
                return Ok(());
            }
            let parent = old.clone();
            let next = tokio::task::spawn_blocking(move || {
                parent.successor(parent.expires, age, window).map(Arc::new)
            })
            .await?;
            if let Some(next) = next {
                store.prepare_expiry(&old, next);
            }
            self.prepared = true;
            return Ok(());
        }

        let cache = rtr.clone();
        let registry = store.clone();
        self.active = tokio::task::spawn_blocking(move || {
            // A clock jump may have crossed multiple individual deadlines.
            let mut next = registry.current_rpki().filter(|s| !Arc::ptr_eq(s, &old));
            loop {
                let view = next
                    .take()
                    .or_else(|| old.successor(now(), age, window).map(Arc::new));
                let withdrawn = cache.as_ref().and(view.as_ref()).map(|s| old.withdrawn(s));
                if view.as_ref().is_some_and(|s| !s.current()) {
                    continue;
                }
                registry.publish_rpki(view.clone());
                if let Some(cache) = &cache {
                    let Some(next) = &view else {
                        cache.update(Vec::new(), Aspas::new(), Deadlines::default());
                        return view;
                    };
                    let rows = withdrawn.unwrap_or_default();
                    if !cache.withdraw(rows, &next.aspas, next.deadlines()) {
                        cache.update(next.rtr_values(), next.aspas.clone(), next.deadlines());
                    }
                }
                return view;
            }
        })
        .await?;
        self.prepared = false;
        Ok(())
    }
}

/// Reload outcomes for metrics. Details stay in the log because an error can
/// name local paths.
#[derive(Default)]
pub(crate) struct Reloads {
    failures: AtomicU64,
    rejected: Mutex<Option<&'static str>>,
}

impl Reloads {
    pub(crate) fn failures(&self) -> u64 {
        self.failures.load(Ordering::Relaxed)
    }
    pub(crate) fn rejected(&self) -> Option<&'static str> {
        *self.rejected.lock().unwrap_or_else(|e| e.into_inner())
    }
    fn record(&self, error: Option<&anyhow::Error>) {
        let reason = error.map(|error| {
            self.failures.fetch_add(1, Ordering::Relaxed);
            if error.is::<CoverageLoss>() {
                "coverage_loss"
            } else if unreadable(error) {
                "unreadable"
            } else {
                "invalid"
            }
        });
        *self.rejected.lock().unwrap_or_else(|e| e.into_inner()) = reason;
    }
}

fn unreadable(error: &anyhow::Error) -> bool {
    error.chain().any(|e| e.is::<std::io::Error>())
}

// Decoding a rejected file again usually repeats the same answer. Only the
// served view or the clock can change it, and `Untimely` says when.
const REJECTED_RETRY: Duration = Duration::from_secs(300);
struct Rejected {
    version: Version,
    base: Option<Weak<Snapshot>>,
    retry: Instant,
}

impl Rejected {
    fn new(version: Version, active: &Option<Arc<Snapshot>>, error: &anyhow::Error) -> Self {
        let wait = error
            .downcast_ref::<Untimely>()
            .map_or(REJECTED_RETRY, |e| {
                expiry_delay(e.ready).min(REJECTED_RETRY)
            });
        Self {
            version,
            base: active.as_ref().map(Arc::downgrade),
            retry: Instant::now() + wait,
        }
    }
    fn stands(&self, active: &Option<Arc<Snapshot>>) -> bool {
        Instant::now() < self.retry
            && match (&self.base, active) {
                (Some(base), Some(view)) => std::ptr::eq(base.as_ptr(), Arc::as_ptr(view)),
                (base, view) => base.is_none() && view.is_none(),
            }
    }
}

// The identity is absent if the input is unreadable or still being replaced.
type Loaded = (Option<Version>, Result<Option<Snapshot>>);
fn load_changed(cfg: &Config, known: &[Option<Version>]) -> Loaded {
    let current = match version(cfg) {
        Ok(current) => Some(current),
        Err(error) => return (None, Err(error)),
    };
    if known.contains(&current) {
        return (current, Ok(None));
    }
    let next = read_snapshot(cfg);
    if version(cfg).ok() != current {
        return (
            None,
            Err(anyhow::anyhow!("RPKI input changed while loading")),
        );
    }
    let stable = !next.as_ref().is_err_and(unreadable);
    (current.filter(|_| stable), next.map(Some))
}

pub(crate) async fn serve(
    cfg: Config,
    store: Arc<Store>,
    mut stop: watch::Receiver<bool>,
) -> Result<()> {
    let cancel = CancellationToken::new();
    let _shutdown = cancel.clone().drop_guard();
    let rtr = if let Some(addr) = cfg.rtr_listen {
        let cache = Cache::new(Intervals::default());
        rtr::serve(cache.clone(), &[addr.to_string()], 64, 4, cancel)
            .await
            .context("bind RPKI router feed")?;
        Some(cache)
    } else {
        None
    };
    let mut loaded = None;
    let mut rejected: Option<Rejected> = None;
    let mut rotation = Rotation {
        window: cfg.expiry_coalesce_seconds,
        ..Default::default()
    };
    let reload_seconds = cfg.reload_seconds;
    let age = cfg.max_age_seconds;
    let lead = i64::from(reload_seconds).max(15) + 5;
    loop {
        let refused = rejected.as_ref().filter(|r| r.stands(&rotation.active));
        let known = [loaded.clone(), refused.map(|r| r.version.clone())];
        let settings = cfg.clone();
        let mut reload =
            crate::runtime::dedicated("rirrd-rpki", move || load_changed(&settings, &known));
        let (identity, loaded_snapshot) = loop {
            let delay = rotation.wake_in(age, lead);
            if delay.is_some_and(|d| d.is_zero()) {
                rotation.rotate(&store, &rtr, age).await?;
                continue;
            }
            tokio::select! {
                biased;
                _=stop.changed()=>return Ok(()),
                _=tokio::time::sleep(delay.unwrap_or_default()), if delay.is_some()=> {
                    rotation.rotate(&store,&rtr,age).await?;
                }
                // A thread that could not start is a failed reload like any other.
                outcome=&mut reload=>break outcome.unwrap_or_else(|_| {
                    (None, Err(anyhow::anyhow!("RPKI snapshot loader did not run")))
                }),
            }
        };
        let updated = match loaded_snapshot {
            Ok(Some(snapshot)) => {
                let settings = cfg.clone();
                let cache = rtr.clone();
                let registry = store.clone();
                let snapshot = Arc::new(snapshot);
                let published = snapshot.clone();
                let previous = rotation.active.clone();
                let result = tokio::task::spawn_blocking(move || -> Result<()> {
                    // A row deadline during reload must not bypass regression
                    // checks while the old publication still has survivors.
                    if let Some(old) = registry
                        .current_rpki()
                        .or_else(|| previous.and_then(|s| s.surviving(now(), age).map(Arc::new)))
                    {
                        check_replacement(&old, &snapshot).or_else(|error| {
                            ensure!(
                                error.is::<CoverageLoss>()
                                    && loss_accepted(&settings, old.built, snapshot.built),
                                error
                            );
                            tracing::warn!(%error, "RPKI coverage loss accepted by the operator");
                            Ok(())
                        })?;
                    }
                    let values = cache
                        .as_ref()
                        .map(|_| (snapshot.rtr_values(), snapshot.aspas.clone()));
                    ensure!(
                        snapshot.current(),
                        Untimely {
                            reason: "RPKI payloads expired before activation",
                            ready: snapshot.expires,
                        }
                    );
                    let deadlines = snapshot.deadlines();
                    registry.publish_rpki(Some(snapshot));
                    if let (Some(cache), Some((vrps, aspas))) = (cache, values) {
                        cache.update(vrps, aspas, deadlines);
                    }
                    Ok(())
                })
                .await?;
                if result.is_ok() {
                    rotation.active = Some(published);
                    rotation.prepared = false;
                }
                result.map(|()| true)
            }
            // Either the served file or one already refused.
            Ok(None) => Ok(identity == loaded),
            Err(error) => Err(error),
        };
        match updated {
            Ok(true) => {
                store.rpki_reloads.record(None);
                rejected = None;
                loaded = identity;
            }
            Ok(false) => {}
            Err(error) => {
                tracing::warn!(%error,"RPKI reload deferred");
                store.rpki_reloads.record(Some(&error));
                rejected = identity.map(|version| Rejected::new(version, &rotation.active, &error));
            }
        }
        let mut wait = Duration::from_secs(u64::from(reload_seconds));
        if let Some(delay) = rotation.wake_in(age, lead) {
            wait = wait.min(delay);
        }
        if wait.is_zero() {
            continue;
        }
        tokio::select! {
            _=stop.changed()=>return Ok(()),
            _=tokio::time::sleep(wait)=>{}
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Customer {
    asn: u32,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct OriginInput {
    asn: u32,
    #[serde(default)]
    offset: usize,
    revision: Option<String>,
}
async fn origins(
    State(store): State<Arc<Store>>,
    Query(q): Query<OriginInput>,
) -> Result<Json<Value>, StatusCode> {
    let snapshot = store
        .current_rpki()
        .ok_or(StatusCode::SERVICE_UNAVAILABLE)?;
    snapshot.origin_page(q).map(Json)
}
async fn status(State(store): State<Arc<Store>>) -> Json<Value> {
    Json(store.current_rpki().map_or_else(
        || json!({"available":false}),
        |s| {
            let mut v = s.report();
            v["available"] = true.into();
            v
        },
    ))
}
async fn aspa(
    State(store): State<Arc<Store>>,
    Query(q): Query<Customer>,
) -> Result<Json<Value>, StatusCode> {
    let snapshot = store
        .current_rpki()
        .ok_or(StatusCode::SERVICE_UNAVAILABLE)?;
    let providers = snapshot.aspas.get(&q.asn);
    Ok(Json(
        json!({"customer":q.asn,"providers":providers,"generated":snapshot.built}),
    ))
}
pub(crate) use explorer::router as explorer;

pub(crate) fn router(store: Arc<Store>) -> Router {
    if !store.rpki_configured {
        return Router::new();
    }
    Router::new()
        .route(STATUS_PATH, get(status))
        .route(ORIGIN_PATH, get(origins))
        .route(ASPA_PATH, get(aspa))
        .with_state(store)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rpsl::parse_snapshot;

    fn config(dir: &Path) -> Config {
        let mut cfg: Config = toml::from_str("export = 'validated.json'").unwrap();
        cfg.export = dir.join("validated.json");
        cfg
    }
    fn publication(asn: u32, built: i64) -> Value {
        json!({"metadata":{"generated":built},
            "roas":[
                {"prefix":"192.0.2.0/24","asn":asn,"maxLength":25,"ta":"test"},
                {"prefix":"2001:db8::/32","asn":"AS64498","maxLength":48,"ta":"test"},
                {"prefix":"198.51.100.0/24","asn":0,"maxLength":24,"ta":"test"}
            ],
            "aspas":[{"customer_asid":64496,"providers":[64497,64498]}]})
    }
    fn install(cfg: &Config, data: Value) -> Result<Snapshot> {
        std::fs::write(&cfg.export, data.to_string())?;
        read_snapshot(cfg)
    }

    #[test]
    fn collector_summary_matches_indexed_reader_and_rejects_bad_anchors() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let mut cfg = config(dir.path());
        let t = now();
        let mut data = publication(64496, t);
        data["roas"][0]["expires"] = (t + 800).into();
        data["roas"][1]["ta"] = "second".into();
        data["aspas"] = json!([
            {"customer":64496,"providers":[0,64497],"expires":t+200},
            {"customer":64496,"providers":[64497],"expires":t+800}
        ]);
        let health = json!({"total":4,"synced":3,"failures":[
            {"host":"rpki.example.org","method":"rsync","category":"timeout"}
        ],"omitted":0});
        data["rirrd_repository_health"] = health.clone();
        data["rirrd_unsynced_repositories"] = 1.into();
        let prior = install(&cfg, data.clone())?;
        let view = prepare_publication(&cfg, serde_json::to_vec(&data)?, Value::Null)?.snapshot;
        assert_eq!(view.report(), prior.report());
        assert_eq!(view.expires, t + 200);
        let prior_health = serde_json::from_value(health.clone())?;
        assert!(retry_snapshot(&cfg, &prior_health)?.is_none());
        let mut swapped = health;
        swapped["failures"][0]["host"] = "other.example.org".into();
        let swapped = serde_json::from_value(swapped)?;
        assert_eq!(
            retry_snapshot(&cfg, &swapped)?.unwrap().report(),
            prior.report()
        );
        cfg.max_unsynced_repositories = Some(0);
        assert!(retry_snapshot(&cfg, &swapped).is_err());
        assert!(prepare_publication(&cfg, serde_json::to_vec(&data)?, Value::Null).is_err());
        cfg.max_unsynced_repositories = None;
        for invalid in ["x".repeat(256), "broken\nanchor".into()] {
            data["roas"][1]["ta"] = invalid.into();
            let bytes = serde_json::to_vec(&data)?;
            assert!(publication_summary(&cfg, &bytes, None, t).is_err());
            assert!(Snapshot::build(parse(&cfg, &bytes, None, t)?, cfg.max_age_seconds).is_err());
        }
        Ok(())
    }

    #[test]
    fn slurm_refresh_recovers_after_all_prior_vrps_expire_or_are_filtered() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let mut cfg = config(dir.path());
        let policy = dir.path().join("rules.json");
        let rules = json!({
            "slurmVersion":1,
            "validationOutputFilters":{"prefixFilters":[{"asn":64499}],"bgpsecFilters":[]},
            "locallyAddedAssertions":{"prefixAssertions":[],"bgpsecAssertions":[]}
        });
        std::fs::write(&policy, rules.to_string())?;
        cfg.slurm = Some(policy);
        let t = now();
        let prepare =
            |data: Value| prepare_publication(&cfg, data.to_string().into_bytes(), Value::Null);
        for filtered in [false, true] {
            let mut prior = publication(64496, t - 10);
            for row in prior["roas"].as_array_mut().unwrap() {
                if filtered {
                    row["asn"] = 64499.into();
                } else {
                    row["expires"] = (t - 1).into();
                }
            }
            std::fs::write(&cfg.export, prior.to_string())?;
            assert!(read_snapshot(&cfg).is_err());
            assert_eq!(prepare(publication(64496, t))?.snapshot.vrps, 3);
            assert!(prepare(publication(64496, t - 11)).is_err());
            assert!(prepare(prior).is_err());
        }
        Ok(())
    }

    #[test]
    fn aspa_rotation_matches_reload_with_overlaps_slurm_and_as_zero() -> Result<()> {
        let mut data = publication(64496, 100);
        data["aspas"] = json!([
            {"customer":64500,"providers":[1,3],"expires":130},
            {"customer":64500,"providers":[2,3],"expires":110},
            {"customer":64501,"providers":[0],"expires":145},
            {"customer":64501,"providers":[3],"expires":110},
            {"customer":64502,"providers":[4,5],"expires":110},
            {"customer":64502,"providers":[4,6]}
        ]);
        let bytes = serde_json::to_vec(&data)?;
        let rules = serde_json::to_vec(&json!({
            "slurmVersion":2,
            "validationOutputFilters":{"prefixFilters":[],"bgpsecFilters":[],"aspaFilters":[]},
            "locallyAddedAssertions":{"prefixAssertions":[],"bgpsecAssertions":[],
                "aspaAssertions":[{"customerAsn":64500,"providerAsns":[1,4]}]}
        }))?;
        let reload = |t: i64| Snapshot::build(load_export(&bytes, Some(&rules), t + 1)?, 120);
        let mut snapshot = reload(100)?;
        assert_eq!(snapshot.aspas[&64500], [1, 2, 3, 4]);
        assert_eq!(snapshot.aspas[&64501], [3]);
        for t in [110, 130, 145] {
            assert_eq!(snapshot.expires, t);
            snapshot = snapshot.surviving(t, 120).unwrap();
            let loaded = reload(t)?;
            assert_eq!(snapshot.aspas, loaded.aspas);
            assert_eq!(snapshot.expires, loaded.expires);
            assert_eq!(snapshot.aspas[&64502], [4, 6]);
            if t == 110 {
                assert_eq!(snapshot.aspas[&64500], [1, 3, 4]);
                assert_eq!(snapshot.aspas[&64501], [0]);
            }
        }
        assert_eq!(snapshot.aspas[&64500], [1, 4]);
        assert!(!snapshot.aspas.contains_key(&64501));
        assert_eq!(snapshot.expires, 220);
        assert!(snapshot.surviving(220, 120).is_none());
        Ok(())
    }

    #[test]
    fn policy_edits_are_compared_under_the_new_filters() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let mut cfg = config(dir.path());
        let policy = dir.path().join("rules.json");
        cfg.slurm = Some(policy.clone());
        let t = now();
        let rules = |filters: Value, assertions: Value| {
            let rules = json!({"slurmVersion":1,
                "validationOutputFilters":{"prefixFilters":filters,"bgpsecFilters":[]},
                "locallyAddedAssertions":{"prefixAssertions":assertions,"bgpsecAssertions":[]}});
            std::fs::write(&policy, rules.to_string())
        };
        // Four rows of "small" and six of "large", with matching origins.
        let export = |skip: &[u32]| {
            let roas: Vec<_> = (0..10)
                .filter(|n| !skip.contains(n))
                .map(|n| {
                    json!({"prefix":format!("192.0.2.{n}/32"),"asn":n+1,"maxLength":32,
                    "ta":if n < 4 {"small"} else {"large"}})
                })
                .collect();
            json!({"metadata":{"generated":t},"roas":roas})
        };
        rules(json!([]), json!([]))?;
        let plain = install(&cfg, export(&[]))?;
        let lossy = install(&cfg, export(&[0, 1, 2]))?;
        assert!(
            check_replacement(&plain, &lossy)
                .unwrap_err()
                .is::<CoverageLoss>()
        );
        // The filter hides "small" and two others, and an assertion adds one.
        rules(
            json!([{"prefix":"192.0.2.0/30"},{"asn":5},{"asn":6}]),
            json!([{"prefix":"203.0.113.0/24","asn":1}]),
        )?;
        let filtered = install(&cfg, export(&[]))?;
        assert_eq!((filtered.vrps, plain.vrps), (5, 10));
        check_replacement(&plain, &filtered)?;
        check_replacement(&filtered, &plain)?;
        // Losing hidden rows is irrelevant while the policy still hides them.
        let hidden = install(&cfg, export(&[0, 1, 2]))?;
        check_replacement(&plain, &hidden)?;
        check_replacement(&filtered, &hidden)?;
        // Real losses still count, whichever way the policy changed.
        assert!(check_replacement(&filtered, &lossy).is_err());
        let worse = install(&cfg, export(&[6, 7, 8]))?;
        assert!(check_replacement(&plain, &worse).is_err());
        assert!(check_replacement(&filtered, &worse).is_err());
        Ok(())
    }

    #[test]
    fn coverage_loss_needs_an_explicit_acknowledgement_for_that_publication() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let mut cfg = config(dir.path());
        let t = now();
        let data = |built, second: bool| {
            let mut data = publication(64496, built);
            data["roas"][1]["ta"] = "removed".into();
            if !second {
                data["roas"].as_array_mut().unwrap().remove(1);
            }
            data
        };
        let old = install(&cfg, data(t - 10, true))?;
        let next = data(t, false).to_string().into_bytes();
        let prepare = |cfg: &Config, data: Vec<u8>| prepare_publication(cfg, data, Value::Null);
        assert!(prepare(&cfg, next.clone()).is_err());
        cfg.accept_coverage_loss = true;
        // Age and rollback protection cannot be waived.
        let stale = data(t - 11, false).to_string().into_bytes();
        assert!(prepare(&cfg, stale).is_err());
        assert_eq!(prepare(&cfg, next.clone())?.accepted, Some(t - 10));
        let same = data(t, true).to_string().into_bytes();
        assert_eq!(prepare(&cfg, same)?.accepted, None);
        std::fs::write(accepted_loss_path(&cfg), (t - 10).to_string())?;
        assert!(loss_accepted(&cfg, old.built, t));
        assert!(loss_accepted(&cfg, t - 30, t));
        assert!(!loss_accepted(&cfg, t, t + 1)); // A later loss is protected again.
        std::fs::write(accepted_loss_path(&cfg), "all")?;
        assert!(!loss_accepted(&cfg, old.built, t));
        Ok(())
    }

    #[tokio::test]
    async fn a_refused_loader_thread_defers_the_reload_and_keeps_the_service() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let mut cfg = config(dir.path());
        cfg.reload_seconds = 1;
        cfg.rtr_listen = None;
        std::fs::write(&cfg.export, publication(64496, now()).to_string())?;
        let store = Arc::new(Store::open(&dir.path().join("registry.redb"))?);
        let (stop, stopped) = watch::channel(false);
        crate::runtime::REFUSED_STARTS.set(1);
        let service = tokio::spawn(serve(cfg, store.clone(), stopped));
        tokio::time::timeout(Duration::from_secs(30), async {
            while store.current_rpki().is_none() {
                assert!(!service.is_finished());
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await?;
        assert_eq!(crate::runtime::REFUSED_STARTS.get(), 0);
        stop.send(true)?;
        service.await?
    }

    #[test]
    fn only_clock_dependent_rejections_are_retried_early() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let cfg = config(dir.path());
        let t = now();
        let mut data = publication(64496, t);
        std::fs::write(&cfg.export, data.to_string())?;
        let stands = |error| Rejected::new(version(&cfg).unwrap(), &None, &error).stands(&None);
        // The first row's deadline passes between the cutoff and the last check.
        data["roas"][0]["expires"] = t.into();
        let bytes = data.to_string().into_bytes();
        let error = decode_at(&cfg, bytes.clone(), t - 1).err().unwrap();
        assert_eq!(error.to_string(), "RPKI payload expired during loading");
        assert!(!stands(error));
        assert_eq!(decode_snapshot(&cfg, bytes)?.vrps, 2);
        // A future date is final until the clock reaches it.
        let error = install(&cfg, publication(64496, t + 400)).err().unwrap();
        assert_eq!(error.downcast_ref::<Untimely>().unwrap().ready, t + 100);
        assert!(stands(error));
        assert!(stands(CoverageLoss("lost").into()));
        let error = install(&cfg, publication(64496, t - 90000)).err().unwrap();
        assert!(!error.is::<Untimely>() && stands(error));
        Ok(())
    }

    #[test]
    fn nearby_expiries_share_one_view_without_emptying_it_or_reaching_the_age_limit() -> Result<()>
    {
        let mut data = publication(64496, 100);
        for (row, end) in [(0, 110), (1, 118), (2, 140)] {
            data["roas"][row]["expires"] = end.into();
        }
        data["aspas"][0]["expires"] = 119.into();
        let view = Snapshot::build(load_export(data.to_string().as_bytes(), None, 101)?, 60)?;
        assert_eq!(view.expires, 110);
        let next = view.successor(110, 60, 10).unwrap();
        assert_eq!((next.vrps, next.aspas.len(), next.expires), (1, 0, 140));
        assert_eq!(view.successor(110, 60, 0).unwrap().vrps, 2);
        // The last row and the final seconds of a publication are kept in full.
        assert_eq!(next.successor(132, 60, 10).unwrap().vrps, 1);
        let data = publication(64496, 100);
        let view = Snapshot::build(load_export(data.to_string().as_bytes(), None, 101)?, 60)?;
        assert_eq!(view.successor(155, 60, 10).unwrap().vrps, 3);
        assert!(view.successor(160, 60, 10).is_none());
        Ok(())
    }

    #[test]
    fn rejected_points_are_reported_apart_from_transport_health() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let cfg = config(dir.path());
        let mut data = publication(64496, now());
        assert!(install(&cfg, data.clone())?.report()["rejected_points"].is_null());
        data["rirrd_unsynced_repositories"] = 0.into();
        data["rirrd_rejected_points"] = 7.into();
        data["rirrd_outside_constraints"] = 2.into();
        let view = install(&cfg, data.clone())?;
        let next = view.surviving(now(), cfg.max_age_seconds).unwrap();
        for report in [view.report(), next.report()] {
            assert_eq!(report["degraded"], false);
            assert_eq!(report["rejected_points"], 7);
            assert_eq!(report["outside_constraints"], 2);
        }
        let summary = prepare_publication(&cfg, data.to_string().into_bytes(), Value::Null)?;
        assert_eq!(summary.snapshot.report(), view.report());
        Ok(())
    }

    #[test]
    fn retry_checks_publication_before_discarding_original() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let mut cfg = config(dir.path());
        let built = now();
        let data =
            |n: u32, unsynced: u32| {
                let roas: Vec<_> = (0..n).map(|i| json!({
                "prefix":format!("192.0.2.{i}/32"), "asn":64496, "maxLength":32, "ta":"test"
            })).collect();
                json!({"metadata":{"generated":built}, "roas":roas,
                "rirrd_unsynced_repositories":unsynced})
                .to_string()
                .into_bytes()
            };
        let old = data(100, 4);
        std::fs::write(&cfg.export, &old)?;
        let first = data(99, 6);
        let retry = data(70, 5);
        let chosen = prefer_retry(
            prepare_publication(&cfg, retry.clone(), Value::Null),
            || prepare_publication(&cfg, first.clone(), Value::Null),
        )?;
        assert_eq!(chosen.snapshot.vrps, 99);
        assert_eq!(chosen.snapshot.health.unsynced, Some(6));
        assert_eq!(chosen.data, first);
        let better = prefer_retry(prepare_publication(&cfg, data(98, 5), Value::Null), || {
            panic!("accepted retry should skip the first pass")
        })?;
        assert_eq!(better.snapshot.vrps, 98);
        cfg.max_unsynced_repositories = Some(5);
        assert!(
            prefer_retry(prepare_publication(&cfg, retry, Value::Null), || {
                prepare_publication(&cfg, first, Value::Null)
            })
            .is_err()
        );
        assert_eq!(std::fs::read(&cfg.export)?, old);
        Ok(())
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn cache_lock_preserves_empty_directory_and_excludes_aliases() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let cache = dir.path().join("cache");
        let alias = dir.path().join("alias");
        let held = lock_cache(&cache)?;
        assert!(std::fs::read_dir(&cache)?.next().is_none());
        std::os::unix::fs::symlink(&cache, &alias)?;
        assert!(lock_cache(&cache).is_err());
        assert!(lock_cache(&alias).is_err());
        drop(held);
        let _held = lock_cache(&alias)?;
        assert!(std::fs::read_dir(&cache)?.next().is_none());
        Ok(())
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn cache_lock_respects_legacy_holder_and_preserves_unmarked_files() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let cache = dir.path();
        let marker = cache.join(collector::MARKER);
        let legacy = cache.join(".rirrd-validation.lock");
        let unrelated = cache.join("unrelated");
        std::fs::write(&unrelated, b"private data")?;
        let previous = lock(&legacy)?;
        assert!(lock_cache(cache).is_err());
        drop(previous);
        assert!(lock_cache(cache).is_err());
        assert!(!marker.exists() && legacy.is_file());
        assert_eq!(std::fs::read(&unrelated)?, b"private data");
        std::fs::write(&marker, b"")?;
        let previous = lock(&legacy)?;
        assert!(lock_cache(cache).is_err());
        drop(previous);
        let held = lock_cache(cache)?;
        assert!(lock(&legacy).is_err());
        std::fs::remove_file(&legacy)?;
        assert!(lock_cache(cache).is_err());
        drop(held);
        let _next = lock_cache(cache)?;
        assert!(!legacy.exists());
        Ok(())
    }

    fn unlisted(total: u64, failed: u64) -> health::Repositories {
        serde_json::from_value(json!({
            "total":total,"synced":total-failed,"omitted":failed,"failures":[]
        }))
        .unwrap()
    }

    fn listed(names: &[&str]) -> health::Repositories {
        let failures: Vec<_> = names
            .iter()
            .map(|name| {
                json!({
                    "host":name,"method":"rsync","category":"timeout"
                })
            })
            .collect();
        serde_json::from_value(json!({
            "total":127,"synced":127-names.len(),"omitted":0,"failures":failures
        }))
        .unwrap()
    }

    #[test]
    fn retry_detects_new_failed_hosts_even_when_others_recovered() -> Result<()> {
        let mut old = retry_view(900, &[])?;
        old.health.unsynced = Some(2);
        old.health.repositories = Some(listed(&["a.example", "b.example"]));
        let budget = |current: &health::Repositories| {
            retry_budget(Some(&old), 60, current, || (1000, Duration::from_secs(120)))
        };
        let full = Some(Duration::from_secs(120));
        assert_eq!(budget(&listed(&["B.example", "a.example"])), None);
        assert_eq!(budget(&listed(&["b.example"])), None);
        assert_eq!(budget(&listed(&["c.example", "a.example"])), full);
        assert_eq!(budget(&listed(&["c.example"])), full);
        assert_eq!(budget(&listed(&["a.example", "a.example"])), full);
        assert_eq!(budget(&unlisted(127, 2)), None);
        assert_eq!(budget(&unlisted(127, 3)), full);
        Ok(())
    }

    #[test]
    fn retry_must_not_trade_known_hosts_for_a_better_count() {
        let first = listed(&["a.example", "b.example", "a.example"]);
        assert!(!coverage_improved(&first, &listed(&["c.example"])));
        assert!(!coverage_improved(
            &first,
            &listed(&["b.example", "b.example"])
        ));
        assert!(coverage_improved(
            &first,
            &listed(&["B.example", "a.example"])
        ));
        assert!(coverage_improved(&first, &listed(&[])));
    }

    // Two VRPs from a small trust anchor and eight from a large one.
    fn retry_view(age: u32, expiring: &[usize]) -> Result<Snapshot> {
        let roas: Vec<_> = (0..10)
            .map(|i| {
                json!({
                    "prefix":format!("192.0.2.{i}/32"), "asn":64496, "maxLength":32,
                    "ta":if i < 2 { "small" } else { "large" },
                    "expires":if expiring.contains(&i) { 1100 } else { 2000 }
                })
            })
            .collect();
        let data = json!({"metadata":{"generated":1000}, "roas":roas}).to_string();
        let mut old = Snapshot::build(load_export(data.as_bytes(), None, 1001)?, age)?;
        old.health.unsynced = Some(5);
        Ok(old)
    }

    #[test]
    fn retry_is_bounded_and_never_hides_lost_repositories() -> Result<()> {
        let mut old = retry_view(900, &[])?;
        let clock = || (1000, Duration::from_secs(800));
        assert_eq!(
            retry_budget(Some(&old), 60, &unlisted(127, 6), clock),
            Some(Duration::from_secs(300))
        );
        // Leave at least a full reload cycle plus five seconds for slow readers.
        assert_eq!(
            retry_budget(Some(&old), 595, &unlisted(127, 6), clock),
            None
        );
        assert_eq!(
            retry_budget(Some(&old), 594, &unlisted(127, 6), clock),
            Some(Duration::from_secs(300))
        );
        assert_eq!(retry_budget(None, 60, &unlisted(127, 6), clock), None);
        assert_eq!(retry_budget(Some(&old), 60, &unlisted(127, 5), clock), None);
        assert_eq!(retry_budget(Some(&old), 60, &unlisted(127, 4), clock), None);
        assert_eq!(
            retry_budget(Some(&old), 60, &unlisted(127, 6), || (
                1000,
                Duration::from_secs(89)
            )),
            None
        );
        old.health.unsynced = None;
        assert_eq!(retry_budget(Some(&old), 60, &unlisted(127, 6), clock), None);
        assert!(!coverage_improved(&unlisted(127, 6), &unlisted(126, 5)));
        assert!(!coverage_improved(&unlisted(127, 6), &unlisted(128, 6)));
        assert!(coverage_improved(&unlisted(127, 6), &unlisted(127, 5)));
        Ok(())
    }

    #[test]
    fn retry_projects_coverage_through_the_reserve() -> Result<()> {
        let clock = || (1000, Duration::from_secs(800));
        let budget = |age, expiring: &[usize]| -> Result<_> {
            Ok(retry_budget(
                Some(&retry_view(age, expiring)?),
                60,
                &unlisted(127, 6),
                clock,
            ))
        };
        let full = Some(Duration::from_secs(300));
        assert_eq!(budget(421, &[0])?, full);
        assert_eq!(budget(421, &[0, 2])?, full); // 80% overall and half of small.
        assert_eq!(budget(421, &[0, 1])?, None); // All of small lost.
        assert_eq!(budget(421, &[2, 3, 4])?, None); // 70% overall.
        assert_eq!(budget(421, &[0, 1, 2, 3, 4, 5, 6, 7, 8, 9])?, None);
        assert_eq!(budget(420, &[0])?, None); // Publication ages out at the horizon.
        let old = retry_view(900, &[0, 1])?;
        // These rows remain through a 90-second retry but expire in the reserve.
        assert_eq!(
            retry_budget(Some(&old), 60, &unlisted(127, 6), || (
                1000,
                Duration::from_secs(90)
            )),
            None
        );
        let old = retry_view(900, &[0])?;
        assert_eq!(
            retry_budget(Some(&old), 60, &unlisted(127, 6), || (1100, clock().1)),
            None
        );
        Ok(())
    }

    #[test]
    fn retry_deducts_projection_cost_from_both_deadlines() -> Result<()> {
        let old = retry_view(900, &[0])?;
        let budget = |after, remaining| {
            let mut samples = [(1000, 180), (after, remaining)].into_iter();
            retry_budget(Some(&old), 60, &unlisted(127, 6), || {
                let (instant, seconds) = samples.next().unwrap();
                (instant, Duration::from_secs(seconds))
            })
        };
        assert_eq!(budget(1001, 170), Some(Duration::from_secs(170)));
        assert_eq!(budget(1090, 179), Some(Duration::from_secs(90)));
        assert_eq!(budget(1091, 179), None);
        assert_eq!(budget(1000, 89), None);
        Ok(())
    }

    #[test]
    fn native_health_is_atomic_and_strict_mode_requires_evidence() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let mut cfg = config(dir.path());
        let mut data = publication(64496, now());
        assert!(install(&cfg, data.clone())?.report()["degraded"].is_null());
        cfg.tal_dir = Some(dir.path().into());
        cfg.cache_dir = Some(dir.path().join("cache"));
        cfg.max_unsynced_repositories = Some(0);
        assert!(install(&cfg, data.clone()).is_err());
        data["rirrd_unsynced_repositories"] = 2.into();
        assert!(install(&cfg, data.clone()).is_err());
        cfg.max_unsynced_repositories = Some(2);
        let report = install(&cfg, data.clone())?.report();
        assert_eq!(report["degraded"], true);
        assert_eq!(report["unsynced_repositories"], 2);
        data["rirrd_unsynced_repositories"] = 0.into();
        assert_eq!(install(&cfg, data)?.report()["degraded"], false);
        Ok(())
    }

    #[test]
    fn repository_health_survives_expiry_without_changing_coverage() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let cfg = config(dir.path());
        let t = now();
        let mut data = publication(64496, t);
        data["roas"][0]["expires"] = (t + 65).into();
        data["rirrd_unsynced_repositories"] = 1.into();
        data["rirrd_repository_health"] = json!({"total":4,"synced":3,"omitted":0,
            "failures":[{"host":"unavailable.example","method":"rsync","category":"dns"}]});
        let original = install(&cfg, data.clone())?;
        assert_eq!(
            original.report()["repository_health"],
            data["rirrd_repository_health"]
        );
        let next = original.surviving(t + 66, cfg.max_age_seconds).unwrap();
        assert_eq!(
            next.report()["repository_health"],
            original.report()["repository_health"]
        );
        assert_eq!(next.report()["unsynced_repositories"], 1);
        assert_eq!(next.report()["degraded"], true);
        assert_eq!(next.report()["vrps"], 2);
        Ok(())
    }

    #[test]
    fn individual_expiry_preserves_other_payloads_and_invalidates_pages() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let cfg = config(dir.path());
        let t = now();
        let mut data = publication(64496, t);
        data["roas"][0]["expires"] = (t + 30).into();
        data["aspas"][0]["expires"] = (t + 35).into();
        for i in 0..101 {
            data["roas"].as_array_mut().unwrap().push(
                json!({"prefix":format!("10.0.{i}.0/24"),"asn":64496,"ta":"test","maxLength":24}),
            );
        }
        let s = install(&cfg, data)?;
        let query = |offset, revision| OriginInput {
            asn: 64496,
            offset,
            revision,
        };
        let first = s.origin_page(query(0, None)).unwrap();
        assert_eq!(first["total"], 102);
        assert_eq!(first["next_offset"], 100);
        let last = s.origin_page(query(100, Some(s.revision.clone()))).unwrap();
        assert_eq!(last["roas"].as_array().unwrap().len(), 2);
        assert!(last["next_offset"].is_null());
        let kept = s.surviving(t + 30, cfg.max_age_seconds).unwrap();
        assert_eq!(kept.vrps, s.vrps - 1);
        assert_eq!(kept.expires, t + 35);
        assert_eq!(kept.status("192.0.2.0/24", 64496), Some("not_found"));
        assert_eq!(s.status("192.0.2.0/24", 64496), Some("valid"));
        assert_eq!(
            kept.origin_page(query(100, Some(s.revision.clone())))
                .unwrap_err(),
            StatusCode::CONFLICT
        );
        assert_eq!(kept.origin_page(query(0, None)).unwrap()["total"], 101);
        let next = kept.surviving(t + 36, cfg.max_age_seconds).unwrap();
        assert!(next.aspas.is_empty());
        assert_eq!(next.vrps, kept.vrps);
        assert!(
            next.surviving(t + i64::from(cfg.max_age_seconds), cfg.max_age_seconds)
                .is_none()
        );
        Ok(())
    }

    #[test]
    fn expiry_preparation_selects_only_current_payloads_and_drops_obsolete_views() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let cfg = config(dir.path());
        let t = now();
        let mut data = publication(64496, t);
        data["roas"][0]["expires"] = (t + 20).into();
        data["aspas"][0]["expires"] = (t + 21).into();
        let parent = Arc::new(install(&cfg, data)?);
        let next = Arc::new(parent.surviving(t + 20, cfg.max_age_seconds).unwrap());
        let views = LiveViews {
            active: Some(parent.clone()),
            successor: Some(next.clone()),
        };
        assert_eq!(views.at(t + 19).unwrap().vrps, 3);
        let after = views.at(t + 20).unwrap();
        assert_eq!(after.vrps, 2);
        assert_eq!(after.aspas.len(), 1);
        assert!(views.at(t + 21).is_none());
        assert!(views.at(t + i64::from(cfg.max_age_seconds)).is_none());
        let newer = Arc::new(install(&cfg, publication(64497, t))?);
        let store = Store::open(&dir.path().join("db"))?;
        store.publish_rpki(Some(parent.clone()));
        store.prepare_expiry(&parent, next.clone());
        assert!(Arc::ptr_eq(&parent, &store.current_rpki().unwrap()));
        store.publish_rpki(Some(newer.clone()));
        let uses = Arc::strong_count(&next);
        store.prepare_expiry(&parent, next.clone());
        assert_eq!(Arc::strong_count(&next), uses);
        assert!(Arc::ptr_eq(&newer, &store.current_rpki().unwrap()));
        store.publish_rpki(None);
        assert!(store.current_rpki().is_none());
        Ok(())
    }

    #[test]
    fn validation_reasons_expiry_and_source_guards() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let mut cfg = config(dir.path());
        let t = now();
        let s = install(&cfg, publication(64496, t))?;
        for (prefix, origin, status, reason) in [
            ("192.0.2.0/25", 64496, "valid", "authorized"),
            ("192.0.2.0/26", 64496, "invalid", "invalid_length"),
            ("192.0.2.0/24", 64497, "invalid", "invalid_asn"),
            ("2001:db8:1::/48", 64498, "valid", "authorized"),
            ("2001:db8:1::/49", 64498, "invalid", "invalid_length"),
            ("198.51.100.0/24", 0, "invalid", "invalid_asn"),
            ("203.0.113.0/24", 64496, "not_found", "no_covering_roa"),
        ] {
            let detail = s.explain(Prefix::parse(prefix).unwrap(), Some(origin));
            assert_eq!(detail["status"], status);
            assert_eq!(detail["reason"], reason);
            assert_eq!(s.status(prefix, origin), Some(status));
        }
        assert_eq!(s.aspas[&64496], [64497, 64498]);
        assert_eq!(s.rtr_values().len(), 3);
        assert!(install(&cfg, publication(64496, t - 86401)).is_err());
        assert!(install(&cfg, publication(64496, t + 600)).is_err());
        let mut expired = publication(64496, t);
        expired["roas"][0]["expires"] = (t - 1).into();
        let reduced = install(&cfg, expired)?;
        assert_eq!(reduced.vrps, 2);
        assert!(check_replacement(&s, &reduced).is_err());
        assert!(install(&cfg, json!({"roas":[],"metadata":{"generated":t}})).is_err());
        cfg.roa_url = Some("http://invalid.example/vrps.json".into());
        assert!(cfg.check(Path::new("registry.redb")).is_err());
        cfg.roa_url = None;
        cfg.tal_dir = Some(dir.path().into());
        assert!(cfg.check(Path::new("registry.redb")).is_err());
        Ok(())
    }

    #[test]
    fn queries_pin_validation_and_filter_before_record_limit() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let cfg = config(dir.path());
        let store = Store::open(&dir.path().join("test.redb"))?.with_rpki(true);
        let sources = ["TEST".to_owned()];
        let keys = [
            "192.0.2.0/24AS64496".to_owned(),
            "192.0.2.0/24AS64497".to_owned(),
        ];
        store.replace_source(
            "TEST",
            [64496, 64497].map(|asn| {
                parse_snapshot(&format!(
                    "route: 192.0.2.0/24\norigin: AS{asn}\nsource: TEST\n"
                ))
                .map_err(anyhow::Error::msg)
            }),
        )?;
        let empty = store.query_view()?;
        store.publish_rpki(Some(Arc::new(install(&cfg, publication(64497, now()))?)));
        let first = store.query_view()?;
        store.publish_rpki(Some(Arc::new(install(&cfg, publication(64496, now()))?)));
        let second = store.query_view()?;
        let valid =
            || store.filtered_objects_rpki(Some(&keys), &sources, &[], &[], &["valid".into()], 1);
        assert!(empty.run(valid)?.is_empty());
        assert_eq!(first.run(valid)?[0].key, keys[1]);
        assert_eq!(second.run(valid)?[0].key, keys[0]);
        store.publish_rpki(None);
        assert_eq!(second.run(valid)?[0].key, keys[0]);
        assert!(store.query_view()?.run(valid)?.is_empty());
        Ok(())
    }
}

#[cfg(test)]
mod serve_tests;
#[cfg(test)]
mod workload;
