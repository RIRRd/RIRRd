//! Collect validated payloads using the RPKI standards library.
use super::health::Repositories;
use anyhow::{Context, Result, ensure};
use routinator::{
    config::{Config, FallbackPolicy, FilterPolicy},
    engine::Engine,
    payload::{PayloadInfo, ValidationReport},
    slurm::LocalExceptions,
};
use serde::{Deserialize, Serialize};
use std::{
    io::{BufRead, Read, Seek, Write},
    os::unix::process::CommandExt,
    process::{Command, Stdio},
    time::Instant,
};
mod constraints;
mod points;

pub(super) const MARKER: &str = ".rirrd-repository-v1";
#[derive(Serialize, Deserialize)]
pub(super) struct Run {
    pub repositories: Repositories,
    pub counts: Vec<(String, usize, usize)>,
    pub rrdp_fails: u64,
    pub rsync_fails: u64,
    pub cache_bytes: u64,
    pub rejected_points: u32,
    pub outside_constraints: u64,
    #[serde(skip)]
    pub json: Vec<u8>,
}
#[derive(Default)]
pub(super) struct FetchStats {
    pub repos: Vec<RepoOutcome>,
    pub by_method_outcome: BTreeMap<(&'static str, &'static str), u64>,
    pub rrdp_fails: u64,
    pub rsync_fails: u64,
}
#[derive(Clone)]
pub(super) struct RepoOutcome {
    pub uri: String,
    pub method: &'static str,
    pub outcome: &'static str,
    pub reason: Option<String>,
}
impl FetchStats {
    pub(super) fn unsynced_repositories(&self) -> u64 {
        self.by_method_outcome
            .iter()
            .filter(|((_, s), _)| *s != "ok")
            .map(|(_, n)| *n)
            .sum()
    }
    fn from_metrics(
        metrics: &routinator::metrics::Metrics,
        table: points::Associations,
    ) -> Result<Self> {
        let mut fetch = Self::default();
        let mut http = BTreeMap::new();
        let mut sync = BTreeMap::new();
        let reason = |book: &Option<routinator::log::LogBook>| {
            book.as_ref().map(|b| {
                b.into_iter()
                    .take(12)
                    .map(|l| l.content.as_str())
                    .collect::<Vec<_>>()
                    .join(" ")
            })
        };
        for item in &metrics.rrdp {
            let ok = matches!(item.status().into_i16(), 200 | 304);
            fetch.rrdp_fails += u64::from(!ok);
            http.insert(item.notify_uri.to_string(), (ok, reason(&item.log_book)));
        }
        for item in &metrics.rsync {
            let ok = item.status.as_ref().is_ok_and(|s| s.success());
            fetch.rsync_fails += u64::from(!ok);
            let detail = match item.status.as_ref().ok().and_then(|s| s.code()) {
                Some(30 | 35) => Some("timeout".to_owned()),
                _ => reason(&item.log_book),
            };
            sync.insert(item.module.canonical_module().into_owned(), (ok, detail));
        }
        for (uri, notification) in table
            .into_inner()
            .map_err(|_| anyhow::anyhow!("incomplete RPKI transport audit"))?
        {
            let first = notification.as_ref().and_then(|name| http.get(name));
            let (method, outcome, reason) = match (first, sync.get(&uri)) {
                (Some((true, _)), _) => ("rrdp", "ok", None),
                (_, Some((true, _))) => ("rsync", "ok", None),
                (_, Some((false, why))) => ("rsync", "failed", why.clone()),
                (Some((false, why)), _) => ("rrdp", "failed", why.clone()),
                _ => ("none", "cache", None),
            };
            *fetch
                .by_method_outcome
                .entry((method, outcome))
                .or_default() += 1;
            fetch.repos.push(RepoOutcome {
                uri,
                method,
                outcome,
                reason,
            });
        }
        ensure!(!fetch.repos.is_empty(), "no repository results");
        Ok(fetch)
    }
}

fn tree_bytes(dir: &Path) -> Result<u64> {
    let mut total = 0;
    for file in std::fs::read_dir(dir)? {
        let file = file?;
        let kind = file.file_type()?;
        if kind.is_file() {
            total += file.metadata()?.len()
        } else if kind.is_dir() {
            total += tree_bytes(&file.path())?
        }
    }
    Ok(total)
}

fn repository(cache: &Path) -> Result<std::path::PathBuf> {
    let mark = cache.join(MARKER);
    if !mark.try_exists()? {
        ensure!(
            std::fs::read_dir(cache)?.next().is_none(),
            "use an empty cache_dir for native validation"
        );
        std::fs::File::create_new(&mark)?.sync_all()?;
    }
    ensure!(
        mark.symlink_metadata()?.is_file(),
        "invalid repository marker"
    );
    let dir = cache.join("repository");
    if !dir.try_exists()? {
        std::fs::create_dir(&dir)?
    }
    ensure!(
        dir.symlink_metadata()?.is_dir(),
        "invalid repository directory"
    );
    Ok(dir)
}

pub(crate) fn worker(dir: &Path, root: &Path, threads: usize, external_ports: bool) -> Result<()> {
    ensure!((1..=32).contains(&threads), "invalid validator threads");
    let _lock = super::lock_cache(root)?;
    let target = repository(root)?;
    let result = validate(dir, &target, threads, external_ports)?;
    let mut out = std::io::stdout().lock();
    serde_json::to_writer(&mut out, &result)?;
    out.write_all(b"\n")?;
    out.write_all(&result.json)?;
    out.flush()?;
    Ok(())
}

// A hung transport must not outlive the publication deadline. The child
// holds the cache lock. Only the parent can replace the public export.
pub(super) fn collect(
    dir: &Path,
    cache: &Path,
    cfg: &super::Config,
    budget: Duration,
) -> Result<Run> {
    let mut out = tempfile::tempfile()?;
    let mut cmd = Command::new("/proc/self/exe");
    cmd.arg("validation-worker")
        .arg(dir)
        .arg(cache)
        .arg(cfg.validator_parallel.to_string());
    if cfg.allow_nonstandard_authorities {
        cmd.arg("--allow-nonstandard-authorities");
    }
    let mut child = cmd
        .process_group(0)
        .stdin(Stdio::null())
        .stdout(Stdio::from(out.try_clone()?))
        .spawn()?;
    let started = Instant::now();
    loop {
        match child.try_wait() {
            Ok(Some(code)) => {
                ensure!(code.success(), "validator worker failed ({code})");
                break;
            }
            Ok(None) if started.elapsed() < budget => {
                std::thread::sleep(Duration::from_millis(100))
            }
            other => {
                // The running child is leader of a private process
                // group, including any outstanding rsync transfer.
                if let Some(group) = rustix::process::Pid::from_raw(child.id() as i32) {
                    let _ =
                        rustix::process::kill_process_group(group, rustix::process::Signal::KILL);
                }
                let _ = child.kill();
                let _ = child.wait();
                other?;
                anyhow::bail!("repository validation timed out")
            }
        }
    }
    ensure!(
        out.metadata()?.len() <= super::MAX_EXPORT + 1024 * 1024,
        "oversized validation response"
    );
    out.rewind()?;
    let mut input = std::io::BufReader::new(out);
    let mut header = String::new();
    input.by_ref().take(1024 * 1024).read_line(&mut header)?;
    let mut result: Run = serde_json::from_str(&header)?;
    input.read_to_end(&mut result.json)?;
    Ok(result)
}

use std::{collections::BTreeMap, path::Path, time::Duration};

#[derive(Serialize)]
struct Row<'a> {
    asn: u32,
    prefix: String,
    #[serde(rename = "maxLength")]
    max_length: u8,
    ta: &'a str,
    expires: i64,
}
#[derive(Serialize)]
struct Providers {
    customer_asid: u32,
    providers: Vec<u32>,
    expires: i64,
}
fn deadline(info: &PayloadInfo) -> Result<i64> {
    let signed = info
        .publish_info()
        .context("missing signed payload provenance")?;
    Ok(signed
        .roa_validity
        .not_after()
        .timestamp()
        .min(signed.chain_validity.not_after().timestamp())
        .min(signed.point_stale.timestamp()))
}
fn validate(dir: &Path, cache: &Path, threads: usize, external_ports: bool) -> Result<Run> {
    let boundaries = constraints::load(dir)?;
    let mut outside_constraints = 0;
    let mut c = Config::default_with_paths(cache.join("validation.conf"), cache.into());
    c.no_rir_tals = true;
    c.extra_tals_dir = Some(dir.into());
    c.enable_aspa = true;
    c.enable_bgpsec = false;
    c.validation_threads = threads.try_into()?;
    c.allow_dubious_hosts = external_ports;
    c.stale = FilterPolicy::Reject;
    c.rsync_command = "/usr/bin/rsync".into();
    c.rrdp_fallback = FallbackPolicy::Stale;
    c.rrdp_fallback_time = Duration::ZERO;
    c.rsync_timeout = Some(Duration::from_secs(120));
    c.rrdp_timeout = Some(Duration::from_secs(300));
    c.rrdp_read_timeout = Some(Duration::from_secs(60));
    c.rrdp_connect_timeout = Some(Duration::from_secs(15));
    let mut validator = Engine::new(&c, true)
        .map_err(|_| anyhow::anyhow!("could not initialise RPKI cache or TALs"))?;
    validator
        .ignite()
        .map_err(|_| anyhow::anyhow!("could not start repository workers"))?;
    let report = ValidationReport::new(&c);
    let table = points::Associations::default();
    let mut pass = validator
        .start(points::Audit(&report, &table), false)
        .map_err(|_| anyhow::anyhow!("repository validation start"))?;
    pass.process()
        .map_err(|_| anyhow::anyhow!("RPKI validation failed"))?;
    pass.cleanup()
        .map_err(|_| anyhow::anyhow!("RPKI cache maintenance failed"))?;
    let mut metrics = pass.done();
    let fetch = FetchStats::from_metrics(&metrics, table)?;
    let valid = report.into_snapshot(&LocalExceptions::empty(), &mut metrics);
    let mut counts = BTreeMap::<&str, (usize, usize)>::new();
    let mut data = b"{\"roas\":[".to_vec();
    for (origin, info) in valid.origins() {
        let ta = info.tal_name().context("missing trust anchor")?;
        if !boundaries
            .get(ta)
            .context("unknown TAL")?
            .permits(origin.prefix.addr(), origin.prefix.prefix_len())
        {
            outside_constraints += 1;
            continue;
        }
        let row = Row {
            asn: origin.asn.into_u32(),
            prefix: format!("{}/{}", origin.prefix.addr(), origin.prefix.prefix_len()),
            max_length: origin.prefix.resolved_max_len(),
            ta,
            expires: deadline(info)?,
        };
        if data.last() != Some(&b'[') {
            data.push(b',');
        }
        serde_json::to_writer(&mut data, &row)?;
        counts.entry(ta).or_default().0 += 1;
    }
    data.extend_from_slice(b"],\"aspas\":[");
    for (aspa, info) in valid.aspas() {
        let ta = info.tal_name().context("missing ASPA trust anchor")?;
        if !boundaries
            .get(ta)
            .context("unknown TAL")?
            .customer(aspa.customer.into_u32())
        {
            outside_constraints += 1;
            continue;
        }
        let row = Providers {
            customer_asid: aspa.customer.into_u32(),
            providers: aspa.providers.iter().map(|p| p.into_u32()).collect(),
            expires: deadline(info)?,
        };
        if data.last() != Some(&b'[') {
            data.push(b',');
        }
        serde_json::to_writer(&mut data, &row)?;
        counts.entry(ta).or_default().1 += 1;
    }
    data.extend_from_slice(
        format!("],\"metadata\":{{\"generated\":{}}}}}", metrics.timestamp()).as_bytes(),
    );
    ensure!(
        counts.len() == boundaries.len() && counts.values().all(|(n, _)| *n > 0),
        "missing trust anchor coverage"
    );
    Ok(Run {
        repositories: Repositories::from_fetch(&fetch)?,
        counts: counts
            .into_iter()
            .map(|(ta, (n, m))| (ta.to_owned(), n, m))
            .collect(),
        rrdp_fails: fetch.rrdp_fails,
        rsync_fails: fetch.rsync_fails,
        cache_bytes: tree_bytes(cache)?,
        outside_constraints,
        rejected_points: metrics.publication.rejected_points,
        json: data,
    })
}
