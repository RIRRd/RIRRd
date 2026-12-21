//! Collect validated payloads using the RPKI standards library.
use super::health::{Category, MAX_FAILURES, Method, Repositories, category, repository_host};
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
    pub transport_diagnostics: TransportDiagnostics,
    pub cache_bytes: u64,
    pub rejected_points: u32,
    pub outside_constraints: u64,
    #[serde(skip)]
    pub json: Vec<u8>,
}

// Worker-to-CLI diagnostics only. The shared publication keeps its existing
// schema. Never send logs, notification URLs or resolver addresses to stdout.
#[derive(Default, Deserialize, Serialize)]
pub(super) struct TransportDiagnostics {
    recovered_via_rsync: u64,
    failures: Vec<FailedTransports>,
    omitted: u64,
}

#[derive(Deserialize, Serialize)]
struct FailedTransports {
    host: Option<String>,
    // None means no RRDP advertisement. NotFetched means no metric.
    rrdp: Option<Category>,
    rsync: Category,
    rrdp_path_missing: bool,
    rsync_at_capacity: bool,
}

struct Attempt {
    ok: bool,
    reason: Option<String>,
    at_capacity: bool,
}

impl Attempt {
    fn rsync(code: Option<i32>, log: Option<String>) -> Self {
        // Exit 5 covers several unrelated protocol errors. Require the
        // daemon's explicit connection-limit response as well.
        let at_capacity = code == Some(5)
            && log.as_deref().is_some_and(|text| {
                text.split_once("@ERROR: max connections (")
                    .and_then(|(_, tail)| tail.split_once(") reached"))
                    .is_some_and(|(limit, _)| limit.parse::<u32>().is_ok())
            });
        Self {
            ok: code == Some(0),
            reason: match code {
                Some(30 | 35) => Some("timeout".to_owned()),
                _ => log,
            },
            at_capacity,
        }
    }
}

#[derive(Default)]
pub(super) struct FetchStats {
    pub repos: Vec<RepoOutcome>,
    pub by_method_outcome: BTreeMap<(&'static str, &'static str), u64>,
    pub rrdp_fails: u64,
    pub rsync_fails: u64,
    pub(super) transport_diagnostics: TransportDiagnostics,
}
#[derive(Clone)]
pub(super) struct RepoOutcome {
    pub uri: String,
    pub method: &'static str,
    pub outcome: &'static str,
    pub reason: Option<String>,
}
// The HTTP status is recorded when the headers arrive. A body can still
// fail during decoding, XML processing or integrity checks. Routinator 0.16
// exposes the terminal stale/unavailable result only in its repository log.
// Use the final local disposition, never a substring from a publisher or
// an intermediate delta error followed by a successful snapshot.
fn rrdp_updated(item: &routinator::metrics::RrdpRepositoryMetrics) -> bool {
    let notification = item.notify_status.into_i16();
    let payload = item.payload_status.map(|s| s.into_i16());
    if !matches!(
        (notification, payload),
        (200 | 304, None) | (200, Some(200))
    ) || item.serial.is_none()
        || item.session.is_none()
    {
        return false;
    }
    let last = item
        .log_book
        .as_ref()
        .and_then(|log| log.into_iter().next_back());
    !last.is_some_and(|entry| {
        entry.content == "Update failed and there is no current copy."
            || entry
                .content
                .starts_with("Update failed and current copy is expired since ")
    })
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
            let ok = rrdp_updated(item);
            fetch.rrdp_fails += u64::from(!ok);
            http.insert(
                points::notification_key(&item.notify_uri),
                Attempt {
                    ok,
                    reason: reason(&item.log_book),
                    at_capacity: false,
                },
            );
        }
        for item in &metrics.rsync {
            let attempt = Attempt::rsync(
                item.status.as_ref().ok().and_then(|s| s.code()),
                reason(&item.log_book),
            );
            fetch.rsync_fails += u64::from(!attempt.ok);
            sync.insert(item.module.canonical_module().into_owned(), attempt);
        }
        for (uri, notification) in table
            .into_inner()
            .map_err(|_| anyhow::anyhow!("incomplete RPKI transport audit"))?
        {
            fetch.record(uri, notification.as_ref(), &http, &sync);
        }
        ensure!(!fetch.repos.is_empty(), "no repository results");
        Ok(fetch)
    }

    fn record(
        &mut self,
        uri: String,
        notification: Option<&points::NotificationKey>,
        http: &BTreeMap<points::NotificationKey, Attempt>,
        sync: &BTreeMap<String, Attempt>,
    ) {
        let first = notification.and_then(|name| http.get(name));
        let second = sync.get(&uri);
        let diag = &mut self.transport_diagnostics;
        let (method, outcome, reason) = match (first, second) {
            (Some(a), _) if a.ok => ("rrdp", "ok", None),
            (_, Some(b)) if b.ok => {
                diag.recovered_via_rsync += u64::from(first.is_some());
                ("rsync", "ok", None)
            }
            (_, Some(b)) => ("rsync", "failed", b.reason.clone()),
            (Some(a), _) => ("rrdp", "failed", a.reason.clone()),
            _ => ("none", "cache", None),
        };
        if outcome != "ok" {
            if diag.failures.len() < MAX_FAILURES {
                let cause = |method, attempt: Option<&Attempt>| {
                    attempt.map_or(Category::NotFetched, |a| {
                        category(method, a.reason.as_deref())
                    })
                };
                diag.failures.push(FailedTransports {
                    host: repository_host(&uri),
                    rrdp: notification.map(|_| cause(Method::Rrdp, first)),
                    rsync: cause(Method::Rsync, second),
                    rrdp_path_missing: notification.is_some_and(|(_, path)| path.is_empty()),
                    rsync_at_capacity: second.is_some_and(|a| a.at_capacity),
                });
            } else {
                diag.omitted += 1;
            }
        }
        *self.by_method_outcome.entry((method, outcome)).or_default() += 1;
        self.repos.push(RepoOutcome {
            uri,
            method,
            outcome,
            reason,
        });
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

use std::{
    collections::{BTreeMap, BTreeSet},
    path::Path,
    time::Duration,
};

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
struct Providers<'a> {
    customer_asid: u32,
    providers: &'a [u32],
    expires: i64,
}
// The library links every object behind one payload, in processing order.
fn published(info: &PayloadInfo) -> impl Iterator<Item = (&str, i64)> {
    info.iter().filter_map(|item| {
        let signed = item.publish_info()?;
        let end = signed
            .roa_validity
            .not_after()
            .min(signed.chain_validity.not_after())
            .min(signed.point_stale);
        Some((signed.tal.name(), end.timestamp()))
    })
}

// Several objects can authorize one payload. Keep the longest lifetime under
// each trust anchor that may sign it, whichever object was processed first.
fn signers<'a>(
    objects: impl Iterator<Item = (&'a str, i64)>,
    permits: impl Fn(&str) -> Result<bool>,
) -> Result<BTreeMap<&'a str, i64>> {
    let mut anchors = BTreeMap::new();
    for (ta, expires) in objects {
        if permits(ta)? {
            let end = anchors.entry(ta).or_insert(i64::MIN);
            *end = expires.max(*end);
        }
    }
    Ok(anchors)
}

type ProviderSets<'a> = (BTreeMap<&'a [u32], i64>, BTreeSet<&'a str>);
fn provider_sets(
    objects: &[points::Aspa],
    permits: impl Fn(&str) -> Result<bool>,
) -> Result<ProviderSets<'_>> {
    let mut sets = BTreeMap::new();
    let mut anchors = BTreeSet::new();
    for aspa in objects {
        for (ta, expires) in signers(std::iter::once((aspa.tal.name(), aspa.expires)), &permits)? {
            let end = sets.entry(aspa.providers.as_slice()).or_insert(expires);
            *end = expires.max(*end);
            anchors.insert(ta);
        }
    }
    Ok((sets, anchors))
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
    // The library also uses its daemon refresh interval as the minimum
    // lifetime of an RRDP cache entry. We schedule one-shot workers
    // externally. Permit rsync fallback even on a rapid retry.
    c.refresh = Duration::ZERO;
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
    let tables = points::Tables::default();
    let mut pass = validator
        .start(points::Audit(&report, &tables), false)
        .map_err(|_| anyhow::anyhow!("repository validation start"))?;
    pass.process()
        .map_err(|_| anyhow::anyhow!("RPKI validation failed"))?;
    pass.cleanup()
        .map_err(|_| anyhow::anyhow!("RPKI cache maintenance failed"))?;
    let mut metrics = pass.done();
    let fetch = FetchStats::from_metrics(&metrics, tables.associations)?;
    let valid = report.into_snapshot(&LocalExceptions::empty(), &mut metrics);
    let customers = tables
        .aspas
        .into_inner()
        .map_err(|_| anyhow::anyhow!("incomplete ASPA audit"))?;
    let mut counts = BTreeMap::<&str, (usize, usize)>::new();
    let boundary = |ta: &str| boundaries.get(ta).context("unknown TAL");
    let mut data = b"{\"roas\":[".to_vec();
    for (origin, info) in valid.origins() {
        let anchors = signers(published(info), |ta| {
            Ok(boundary(ta)?.permits(origin.prefix.addr(), origin.prefix.prefix_len()))
        })?;
        let Some((&ta, &expires)) = anchors.iter().max_by_key(|(_, end)| **end) else {
            outside_constraints += 1;
            continue;
        };
        let row = Row {
            asn: origin.asn.into_u32(),
            prefix: format!("{}/{}", origin.prefix.addr(), origin.prefix.prefix_len()),
            max_length: origin.prefix.resolved_max_len(),
            ta,
            expires,
        };
        if data.last() != Some(&b'[') {
            data.push(b',');
        }
        serde_json::to_writer(&mut data, &row)?;
        for ta in anchors.into_keys() {
            counts.entry(ta).or_default().0 += 1;
        }
    }
    data.extend_from_slice(b"],\"aspas\":[");
    // The snapshot decides which customers are usable, but merges providers.
    // Emit one record per object so each provider keeps its own lifetime.
    for (aspa, _) in valid.aspas() {
        let customer = aspa.customer.into_u32();
        let objects = customers.get(&customer).context("missing ASPA object")?;
        let (records, anchors) = provider_sets(objects, |ta| Ok(boundary(ta)?.customer(customer)))?;
        if records.is_empty() {
            outside_constraints += 1;
            continue;
        }
        for (providers, expires) in records {
            if data.last() != Some(&b'[') {
                data.push(b',');
            }
            let row = Providers {
                customer_asid: customer,
                providers,
                expires,
            };
            serde_json::to_writer(&mut data, &row)?;
        }
        for ta in anchors {
            counts.entry(ta).or_default().1 += 1;
        }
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
        transport_diagnostics: fetch.transport_diagnostics,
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

#[cfg(test)]
mod tests {
    use super::*;
    use points::notification_key;
    use routinator::rpki::repository::tal::TalInfo;

    #[test]
    fn merged_origins_keep_the_longest_permitted_lifetime_in_any_order() -> Result<()> {
        let rows = [("small", 100), ("small", 900), ("large", 500)];
        for order in [[0, 1, 2], [2, 1, 0], [1, 2, 0]] {
            let objects = || order.iter().map(|i| rows[*i]);
            let select = |denied: &str| signers(objects(), |ta| Ok(ta != denied));
            assert_eq!(
                select("")?,
                BTreeMap::from([("small", 900), ("large", 500)])
            );
            assert_eq!(select("small")?, BTreeMap::from([("large", 500)]));
            let unknown = signers(objects(), |_| anyhow::bail!("unknown TAL"));
            assert!(unknown.is_err());
        }
        Ok(())
    }

    #[test]
    fn merged_aspas_keep_one_lifetime_per_object_and_drop_denied_signers() -> Result<()> {
        let object = |ta: &str, providers: &[u32], expires| points::Aspa {
            providers: providers.to_vec(),
            tal: TalInfo::from_name(ta.into()).into_arc(),
            expires,
        };
        let mut objects = vec![
            object("a", &[0], 300),
            object("a", &[1, 2], 100),
            object("a", &[1, 2], 200),
            object("b", &[3], 900),
        ];
        for _ in 0..2 {
            let (sets, anchors) = provider_sets(&objects, |ta| Ok(ta == "a"))?;
            let expected: [(&[u32], i64); 2] = [(&[0], 300), (&[1, 2], 200)];
            assert_eq!(sets, BTreeMap::from(expected));
            assert_eq!(anchors, BTreeSet::from(["a"]));
            assert!(provider_sets(&objects, |_| Ok(false))?.0.is_empty());
            objects.reverse();
        }
        Ok(())
    }

    #[test]
    fn http_success_requires_a_completed_rrdp_update() {
        use routinator::{
            collector::HttpStatus, log::LogBookWriter, metrics::RrdpRepositoryMetrics,
        };
        let mut item =
            RrdpRepositoryMetrics::new("https://rrdp.example/notification.xml".parse().unwrap());
        item.notify_status = HttpStatus::Response(200u16.try_into().unwrap());
        assert!(!rrdp_updated(&item)); // Notification body never parsed.
        item.serial = Some(1);
        item.session = Some(Default::default());
        item.payload_status = Some(HttpStatus::Response(200u16.try_into().unwrap()));
        assert!(rrdp_updated(&item));
        for message in [
            "Update failed and there is no current copy.",
            "Update failed and current copy is expired since 2026-01-01 00:00:00 UTC.",
        ] {
            let mut log = LogBookWriter::new(None, None, "warn".parse().unwrap());
            log.warn(format_args!("{message}"));
            item.log_book = Some(log.into_book());
            assert!(!rrdp_updated(&item));
        }
        let mut log = LogBookWriter::new(None, None, "warn".parse().unwrap());
        log.warn(format_args!("Failed delta. Trying snapshot."));
        item.log_book = Some(log.into_book());
        assert!(rrdp_updated(&item));
        item.payload_status = None;
        item.notify_status = HttpStatus::Response(304u16.try_into().unwrap());
        assert!(rrdp_updated(&item));
        item.payload_status = Some(HttpStatus::Error);
        assert!(!rrdp_updated(&item));
        item.notify_status = HttpStatus::Response(200u16.try_into().unwrap());
        assert!(!rrdp_updated(&item));
        item.payload_status = Some(HttpStatus::Response(304u16.try_into().unwrap()));
        assert!(!rrdp_updated(&item));
    }

    #[test]
    fn notification_identity_matches_validator_and_preserves_path() {
        let key = |text: &str| notification_key(&text.parse().unwrap());
        let ca = key("HTTPS://NOTIFY.example/Repo/notification.xml");
        let transfer = key("https://notify.EXAMPLE/Repo/notification.xml");
        let other = key("https://notify.example/repo/notification.xml");
        assert_eq!(ca, transfer);
        assert_ne!(ca, other);
        let success = Attempt {
            ok: true,
            reason: None,
            at_capacity: false,
        };
        let http = BTreeMap::from([(transfer, success)]);
        let mut fetch = FetchStats::default();
        let uri = "rsync://ca.example/repo";
        fetch.record(uri.into(), Some(&ca), &http, &BTreeMap::new());
        fetch.record(uri.into(), Some(&other), &http, &BTreeMap::new());
        assert_eq!(fetch.repos[0].method, "rrdp");
        assert_eq!(fetch.unsynced_repositories(), 1);
        assert_eq!(
            fetch.transport_diagnostics.failures[0].rrdp,
            Some(Category::NotFetched)
        );
    }

    #[test]
    fn transport_details_are_separate_from_the_public_outcome() -> Result<()> {
        let key = notification_key(&"https://notification.example".parse()?);
        let failure = Attempt {
            ok: false,
            reason: Some("TLS alert at 192.0.2.1 for notification.example".into()),
            at_capacity: false,
        };
        let http = BTreeMap::from([(key.clone(), failure)]);
        let uri = "rsync://CA.example/private";
        let mut sync = BTreeMap::from([(uri.to_owned(), Attempt::rsync(Some(35), None))]);
        let mut fetch = FetchStats::default();
        fetch.record(uri.into(), Some(&key), &http, &sync);
        sync.insert(uri.into(), Attempt::rsync(Some(0), None));
        fetch.record(uri.into(), Some(&key), &http, &sync);
        fetch.record(uri.into(), None, &http, &sync);
        let summary = serde_json::to_value(&fetch.transport_diagnostics)?;
        assert_eq!(
            summary,
            serde_json::json!({
                "recovered_via_rsync": 1,
                "failures": [{"host":"ca.example","rrdp":"tls","rsync":"timeout",
                    "rrdp_path_missing":true,"rsync_at_capacity":false}],
                "omitted": 0
            })
        );
        let public = serde_json::to_value(Repositories::from_fetch(&fetch)?)?;
        assert_eq!(
            public,
            serde_json::json!({
                "total":3,"synced":2,"omitted":0,
                "failures":[{"host":"ca.example","method":"rsync","category":"timeout"}]
            })
        );
        Ok(())
    }

    #[test]
    fn capacity_requires_an_explicit_limit_and_a_daemon_failure() {
        let limit = "rsync: @ERROR: max connections (50) reached -- try again later";
        let attempt = |code, msg: &str| Attempt::rsync(Some(code), Some(msg.to_owned()));
        assert!(attempt(5, limit).at_capacity);
        assert!(!attempt(5, "@ERROR: Unknown module").at_capacity);
        assert!(!attempt(5, "@ERROR: max connections (unknown) reached").at_capacity);
        assert!(!attempt(30, limit).at_capacity);
        assert_eq!(attempt(30, limit).reason.as_deref(), Some("timeout"));
    }

    #[test]
    fn diagnostics_cap_failed_rows_and_redact_publisher_inputs() -> Result<()> {
        let mut fetch = FetchStats::default();
        let http = BTreeMap::new();
        let sync = BTreeMap::new();
        for uri in [
            "rsync://192.0.2.1/private",
            "rsync://user@ca.example/private",
        ]
        .into_iter()
        .cycle()
        .take(MAX_FAILURES + 3)
        {
            fetch.record(uri.into(), None, &http, &sync);
        }
        let wire = serde_json::to_vec(&fetch.transport_diagnostics)?;
        let diag: TransportDiagnostics = serde_json::from_slice(&wire)?;
        assert_eq!(diag.failures.len(), MAX_FAILURES);
        assert_eq!(diag.omitted, 3);
        assert!(
            diag.failures
                .iter()
                .all(|f| f.host.is_none() && f.rrdp.is_none() && f.rsync == Category::NotFetched)
        );
        Ok(())
    }
}
