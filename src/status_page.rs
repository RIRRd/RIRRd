//! IRRd 4.5 `GET /v1/status/`: a plain text report of every HTTP-visible
//! source. Closed to everyone unless `status_access_list` admits the client.
//! Upstream servers are not queried; mirror state comes from the local workers.
use std::{
    collections::{BTreeMap, HashMap, HashSet},
    fmt::{Display, Write},
    net::{IpAddr, SocketAddr},
    sync::Arc,
    time::Duration,
};

use anyhow::Result;
use axum::{
    Router,
    extract::{ConnectInfo, State},
    http::{HeaderMap, StatusCode, header},
    response::{IntoResponse, Response},
    routing::get,
};
use time::{OffsetDateTime, format_description::well_known::Rfc3339};
use tokio::{sync::Semaphore, sync::watch};

use crate::{
    config::{Config, Reloadable},
    graphql::DatabaseStatus,
    mirror_worker::Status as MirrorStatus,
    storage::Store,
};

pub(crate) const PATH: &str = "/v1/status/";

/// What the page needs from the configuration. The default admits nobody.
#[derive(Clone, Default)]
pub struct Settings {
    live: Option<watch::Receiver<Arc<Reloadable>>>,
    whois: Option<SocketAddr>,
    authoritative: HashSet<String>,
    remotes: HashMap<String, String>,
}

impl Settings {
    pub fn new(config: &Config, live: watch::Receiver<Arc<Reloadable>>, whois: SocketAddr) -> Self {
        let nrtm3 = config.nrtm3_sync.iter().map(|(source, mirror)| {
            let (host, port) = (mirror.endpoint.host(), mirror.endpoint.port());
            (source.clone(), format!("NRTM host: {host} port {port}"))
        });
        let nrtm4 = config.nrtm4_sync.iter().map(|(source, mirror)| {
            let url = &mirror.notification_url;
            (
                source.clone(),
                format!("NRTMv4 client Update Notification File URL: {url}"),
            )
        });
        let snapshots = config
            .imports
            .iter()
            .filter(|(source, _)| config.snapshot_only(source))
            .map(|(source, import)| {
                let seconds = import.interval(false).as_secs();
                (
                    source.clone(),
                    format!("Snapshot import every {seconds} seconds"),
                )
            });
        Self {
            live: Some(live),
            whois: Some(whois),
            authoritative: config.authoritative_sources.clone(),
            remotes: nrtm3.chain(nrtm4).chain(snapshots).collect(),
        }
    }

    fn permits(&self, client: IpAddr) -> bool {
        self.live
            .as_ref()
            .is_some_and(|live| live.borrow().permits_status(client))
    }
}

struct Page {
    store: Arc<Store>,
    sources: Vec<String>,
    settings: Settings,
    public_queries: bool,
    deadline: Duration,
    // Monitoring polls one at a time; a slow disk cannot collect readers.
    slot: Arc<Semaphore>,
}

pub(crate) fn router(
    store: Arc<Store>,
    sources: Vec<String>,
    settings: Settings,
    public_queries: bool,
    deadline: Duration,
) -> Router {
    Router::new()
        .route(PATH, get(status))
        .with_state(Arc::new(Page {
            store,
            sources,
            settings,
            public_queries,
            deadline,
            slot: Arc::new(Semaphore::new(2)),
        }))
}

async fn status(
    State(page): State<Arc<Page>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
) -> Response {
    let client = crate::public_http::client_address(peer.ip(), &headers, page.public_queries);
    if !client.is_some_and(|client| page.settings.permits(client)) {
        return text(StatusCode::FORBIDDEN, "Access denied".into());
    }
    let busy = || text(StatusCode::SERVICE_UNAVAILABLE, "Status unavailable".into());
    let Ok(permit) = page.slot.clone().try_acquire_owned() else {
        return busy();
    };
    let deadline = page.deadline;
    let report = tokio::task::spawn_blocking(move || {
        let _permit = permit;
        page.store.query_view()?.run(|| report(&page))
    });
    match tokio::time::timeout(deadline, report).await {
        Ok(Ok(Ok(report))) => text(StatusCode::OK, report),
        Ok(Ok(Err(error))) => {
            tracing::warn!(error = %format!("{error:#}"), "status page failed");
            busy()
        }
        _ => busy(),
    }
}

fn text(code: StatusCode, body: String) -> Response {
    (
        code,
        [
            (header::CONTENT_TYPE, "text/plain; charset=utf-8"),
            (header::CACHE_CONTROL, "no-store"),
        ],
        body,
    )
        .into_response()
}

fn yes(value: bool) -> &'static str {
    if value { "Yes" } else { "No" }
}

/// Python's rendering of an absent value, which IRRd prints.
fn known<T: Display>(value: Option<T>) -> String {
    value.map_or_else(|| "None".into(), |value| value.to_string())
}

fn date(seconds: u64) -> String {
    i64::try_from(seconds)
        .ok()
        .and_then(|seconds| OffsetDateTime::from_unix_timestamp(seconds).ok())
        .and_then(|time| time.format(&Rfc3339).ok())
        .unwrap_or_else(|| "None".into())
}

/// The newest serial this server holds, mirrored or authoritative.
fn newest(status: &DatabaseStatus) -> Option<u64> {
    status
        .serial
        .or(status.journal.map(|(_, newest)| newest))
        .or(status.local_serial)
}

/// IRRd's table: a rule above and below the heading and none below the total,
/// every cell padded by one space and two spaces between columns. The source
/// column alone is left aligned.
fn table(rows: &[[String; 6]]) -> String {
    let widths: [usize; 6] =
        std::array::from_fn(|i| rows.iter().map(|row| row[i].len()).max().unwrap_or(0) + 2);
    let rule = "-".repeat(widths.iter().sum::<usize>() + 2 * (widths.len() - 1));
    let mut out = format!("{rule}\n");
    for (index, row) in rows.iter().enumerate() {
        let cells: Vec<String> = row
            .iter()
            .zip(widths)
            .enumerate()
            .map(|(column, (cell, width))| {
                let width = width - 2;
                if column == 0 {
                    format!(" {cell:<width$} ")
                } else {
                    format!(" {cell:>width$} ")
                }
            })
            .collect();
        out.push_str(&cells.join("  "));
        out.push('\n');
        if index == 0 {
            out.push_str(&rule);
            out.push('\n');
        }
    }
    out
}

fn report(page: &Page) -> Result<String> {
    let mut sources = page.sources.clone();
    // IRRd lists sources by name.
    sources.sort_unstable();
    let mut statuses = Vec::with_capacity(sources.len());
    for source in &sources {
        let authoritative = page.settings.authoritative.contains(source);
        statuses.push(DatabaseStatus::read(
            &page.store,
            source.clone(),
            authoritative,
        )?);
    }
    let counts = page.store.class_counts()?;
    let mirrors = page.store.mirror_status();

    let mut out = format!("RIRRd version {}\n", env!("CARGO_PKG_VERSION"));
    if let Some(whois) = page.settings.whois {
        writeln!(out, "Listening on {} port {}", whois.ip(), whois.port())?;
    }
    out.push_str("\n\n");

    let heading = [
        "source",
        "total obj",
        "rt obj",
        "aut-num obj",
        "serial",
        "last export",
    ];
    let mut rows = vec![heading.map(String::from)];
    let count = |classes: Option<&BTreeMap<String, u64>>| {
        let class = |name| classes.and_then(|c| c.get(name)).copied().unwrap_or(0);
        [
            classes.map_or(0, |c| c.values().sum()),
            class("route"),
            class("aut-num"),
        ]
    };
    let mut total = [0_u64; 3];
    for status in &statuses {
        let numbers = count(counts.get(&status.source));
        total = std::array::from_fn(|i| total[i] + numbers[i]);
        let [objects, routes, aut_nums] = numbers.map(|n| n.to_string());
        rows.push([
            status.source.clone(),
            objects,
            routes,
            aut_nums,
            known(newest(status)),
            status
                .last_export
                .map_or_else(String::new, |serial| serial.to_string()),
        ]);
    }
    let [objects, routes, aut_nums] = total.map(|n| n.to_string());
    rows.push([
        "TOTAL".into(),
        objects,
        routes,
        aut_nums,
        String::new(),
        String::new(),
    ]);
    out.push_str(&table(&rows));
    out.push('\n');

    for status in &statuses {
        detail(&mut out, page, status, mirrors.get(&status.source))?;
    }
    Ok(out)
}

fn detail(
    out: &mut String,
    page: &Page,
    status: &DatabaseStatus,
    mirror: Option<&MirrorStatus>,
) -> Result<()> {
    let source = &status.source;
    let filter = status
        .class_filter
        .as_ref()
        .map_or_else(|| "None".into(), |classes| classes.join(","));
    let journal_kept = status.local_serial.is_some() || status.journal.is_some();
    let synchronised = status
        .journal
        .is_some_and(|(_, newest)| Some(newest) == status.serial);
    let rpki = page.store.rpki_configured && !page.store.rpki_excluded.contains(source);
    let published = status.published();
    // A failing mirror: the time of its latest attempt.
    let failed = mirror
        .filter(|mirror| mirror.consecutive_failures > 0)
        .map(|mirror| date(mirror.checked_at_unix_seconds));
    write!(
        out,
        "\nStatus for {source}\n-------------------\nLocal information:\n    \
         Authoritative: {}\n    \
         Object class filter: {filter}\n    \
         Oldest serial seen: None\n    \
         Newest serial seen: {}\n    \
         Oldest local journal serial number: {}\n    \
         Newest local journal serial number: {}\n    \
         Last export at serial number: {}\n    \
         Newest serial number mirrored: {}\n    \
         NRTMv4 client: current session: {}\n    \
         NRTMv4 client: current version: {}\n    \
         NRTMv4 server: current session: {}\n    \
         NRTMv4 server: current version: {}\n    \
         NRTMv4 server: last Update Notification File update: {}\n    \
         NRTMv4 server: last snapshot version: {}\n    \
         NRTMv4 server: number of deltas: {}\n    \
         Synchronised NRTM serials: {}\n    \
         Last change to RPSL data: None\n    \
         Last internal status update: None\n    \
         Local journal kept: {}\n    \
         Last import error occurred at: {}\n    \
         RPKI validation enabled: {}\n    \
         Scope filter enabled: {}\n    \
         Route object preference: {}\n",
        yes(status.authoritative),
        known(newest(status)),
        known(status.journal.map(|(oldest, _)| oldest)),
        known(status.journal.map(|(_, newest)| newest)),
        known(status.last_export),
        known(status.serial),
        known(status.nrtm4.as_ref().map(|(session, _)| session)),
        known(status.nrtm4.as_ref().map(|(_, version)| version)),
        known(published.map(|server| &server.session)),
        known(published.map(|server| server.version)),
        known(published.map(|server| date(server.updated / 1_000_000))),
        known(published.map(|server| server.snapshot_version)),
        published.map_or(0, |server| server.deltas),
        yes(synchronised),
        yes(journal_kept),
        known(failed),
        yes(rpki),
        yes(status.scope),
        known(status.preference),
    )?;
    if let Some(server) = &status.nrtm4_server {
        writeln!(out, "    NRTMv4 server: state: {}", server.state)?;
        writeln!(
            out,
            "    NRTMv4 server: published serial: {}",
            known(published.map(|server| server.serial))
        )?;
        writeln!(
            out,
            "    NRTMv4 server: consecutive failures: {}",
            server.consecutive_failures
        )?;
        writeln!(
            out,
            "    NRTMv4 server: snapshot failures: {}",
            server.snapshot_failures
        )?;
        writeln!(
            out,
            "    NRTMv4 server: last error: {}",
            known(server.last_error)
        )?;
    }
    out.push_str("\nRemote information:\n");
    let Some(remote) = page.settings.remotes.get(source) else {
        out.push_str("    No NRTM configured.\n\n");
        return Ok(());
    };
    writeln!(out, "    {remote}")?;
    if let Some(mirror) = mirror {
        writeln!(out, "    Mirror state: {}", mirror.state)?;
        writeln!(
            out,
            "    Last successful update: {}",
            known(mirror.last_success_unix_seconds.map(date))
        )?;
        writeln!(
            out,
            "    Consecutive failures: {}",
            mirror.consecutive_failures
        )?;
        writeln!(out, "    Last error: {}", known(mirror.last_error))?;
    }
    out.push('\n');
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_page_lists_sources_by_name_in_the_irrd_layout() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let store = Arc::new(Store::open(&directory.path().join("status.redb"))?);
        let route = crate::rpsl::parse("route: 192.0.2.0/24\norigin: AS64496\nsource: SECOND\n")
            .map_err(anyhow::Error::msg)?;
        store.replace_source("SECOND", [Ok(route)])?;
        let page = Page {
            store,
            sources: vec!["SECOND".into(), "FIRST".into()],
            settings: Settings::default(),
            public_queries: false,
            deadline: Duration::from_secs(5),
            slot: Arc::new(Semaphore::new(1)),
        };
        let page = report(&page)?;
        let rule = "-".repeat(71);
        let start = format!(
            "RIRRd version {}\n\n\n{rule}\n \
             source    total obj    rt obj    aut-num obj    serial    last export \n{rule}\n \
             FIRST             0         0              0      None                \n \
             SECOND            1         1              0      None                \n \
             TOTAL             1         1              0                          \n\n\n\
             Status for FIRST\n-------------------\n",
            env!("CARGO_PKG_VERSION")
        );
        assert!(page.starts_with(&start), "{page}");
        assert!(
            page.contains("    No NRTM configured.\n\n\nStatus for SECOND\n"),
            "{page}"
        );
        assert!(page.ends_with("    No NRTM configured.\n\n"), "{page}");
        Ok(())
    }
}
