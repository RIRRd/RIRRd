//! Local scheduler probes and Prometheus text exposition.
//! Only configured HTTP source names are labels. No query, object, error
//! message, validator URI or client address is a metric label.
use std::{
    fmt::Write,
    sync::Arc,
    time::{Duration, Instant},
};

use axum::{
    Json, Router,
    extract::{Request, State},
    http::{StatusCode, header},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::get,
};
use serde_json::json;
use tokio::sync::Semaphore;

use crate::{public_http::PublicHttp, storage::Store};

struct Monitor {
    store: Arc<Store>,
    sources: Vec<String>,
    http: Option<Arc<PublicHttp>>,
    slots: Arc<Semaphore>,
    started: Instant,
}

pub fn router(
    store: Arc<Store>,
    sources: Vec<String>,
    http: Option<Arc<PublicHttp>>,
    slots: Arc<Semaphore>,
    started: Instant,
) -> Router {
    let bgp = crate::bgp::router(store.clone());
    Router::new()
        .route("/healthz", get(|| async { "ok\n" }))
        .route("/readyz", get(readiness))
        .route("/metrics", get(metrics))
        .with_state(Arc::new(Monitor {
            store,
            sources,
            http,
            slots,
            started,
        }))
        .merge(bgp)
        .layer(middleware::from_fn(local))
}

async fn local(req: Request, next: Next) -> Response {
    if req.headers().contains_key("x-rirrd-client") {
        return StatusCode::NOT_FOUND.into_response();
    }
    let mut response = next.run(req).await;
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, "no-store".parse().unwrap());
    response
}

struct Counts {
    objects: Vec<u64>,
    ready: bool,
    rpki: Option<Arc<crate::rpki::Snapshot>>,
}

impl Monitor {
    async fn counts(self: &Arc<Self>) -> Result<Counts, StatusCode> {
        // A disconnected or timed out scraper cannot leave unbounded work.
        let busy = StatusCode::SERVICE_UNAVAILABLE;
        let slot = self.slots.clone().try_acquire_owned().map_err(|_| busy)?;
        let monitor = self.clone();
        // Off the blocking pool: a probe must not queue behind query workers.
        let read = crate::runtime::dedicated("rirrd-probe", move || -> anyhow::Result<_> {
            let _slot = slot;
            // One snapshot of the transactionally maintained counters.
            let table = monitor.store.class_counts()?;
            let objects: Vec<u64> = monitor
                .sources
                .iter()
                .map(|s| table.get(s).map_or(0, |classes| classes.values().sum()))
                .collect();
            // Use the same current publication for readiness and the entire scrape.
            let rpki = monitor.store.current_rpki();
            Ok(Counts {
                ready: !objects.is_empty()
                    && !objects.contains(&0)
                    && (!monitor.store.rpki_rov_filter || rpki.is_some()),
                rpki,
                objects,
            })
        });
        match tokio::time::timeout(Duration::from_secs(5), read).await {
            Ok(Ok(Ok(counts))) => Ok(counts),
            _ => Err(busy),
        }
    }
}

async fn readiness(State(m): State<Arc<Monitor>>) -> Response {
    let Ok(counts) = m.counts().await else {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({"ready":false,"error":"counts unavailable"})),
        )
            .into_response();
    };
    let waiting: Vec<_> = m
        .sources
        .iter()
        .zip(&counts.objects)
        .filter_map(|(s, &n)| (n == 0).then_some(s))
        .collect();
    let status = if counts.ready {
        StatusCode::OK
    } else {
        StatusCode::SERVICE_UNAVAILABLE
    };
    let mut body = json!({"ready":counts.ready,"waiting_for":waiting});
    if m.store.rpki_rov_filter && counts.rpki.is_none() {
        body["error"] = json!("RPKI validation unavailable");
    }
    (status, Json(body)).into_response()
}

async fn metrics(State(m): State<Arc<Monitor>>) -> Result<Response, StatusCode> {
    let counts = m.counts().await?;
    let mut out = String::new();
    macro_rules! gauge {
        ($name:literal, $value:expr) => {
            writeln!(
                out,
                concat!("# TYPE rirrd_", $name, " gauge\nrirrd_", $name, " {}"),
                $value
            )
            .unwrap()
        };
    }
    gauge!("uptime_seconds", m.started.elapsed().as_secs_f64());
    gauge!("ready", u8::from(counts.ready));
    gauge!("objects", counts.objects.iter().sum::<u64>());
    out.push_str("# TYPE rirrd_source_objects gauge\n");
    for (name, n) in m.sources.iter().zip(counts.objects) {
        // Config only permits ASCII alphanumeric, '-' and '_' in names.
        writeln!(out, "rirrd_source_objects{{source=\"{name}\"}} {n}").unwrap();
    }
    let mirrors = m.store.mirror_status();
    macro_rules! mirror {
        ($name:literal, $field:ident => $value:expr) => {{
            writeln!(out, concat!("# TYPE rirrd_mirror_", $name, " gauge")).unwrap();
            for source in &m.sources {
                if let Some($field) = mirrors.get(source)
                    && let Some(value) = $value
                {
                    writeln!(
                        out,
                        concat!("rirrd_mirror_", $name, "{{source=\"{}\"}} {}"),
                        source, value
                    )
                    .unwrap();
                }
            }
        }};
    }
    mirror!("following", s => Some(u8::from(matches!(s.state, "following" | "snapshot"))));
    mirror!("serial", s => s.serial);
    mirror!("consecutive_failures", s => Some(s.consecutive_failures));
    mirror!("last_success_timestamp_seconds", s => s.last_success_unix_seconds);
    mirror!("next_retry_timestamp_seconds", s => s.next_retry_unix_seconds);
    let servers: Vec<_> = m
        .sources
        .iter()
        .filter_map(|source| Some((source, m.store.nrtm4_server(source)?)))
        .collect();
    macro_rules! published {
        ($name:literal, $server:ident => $value:expr) => {
            if !servers.is_empty() {
                writeln!(out, concat!("# TYPE rirrd_nrtm4_server_", $name, " gauge")).unwrap();
                for (source, $server) in &servers {
                    if let Some(value) = $value {
                        writeln!(
                            out,
                            concat!("rirrd_nrtm4_server_", $name, "{{source=\"{}\"}} {}"),
                            source, value
                        )
                        .unwrap();
                    }
                }
            }
        };
    }
    published!("version", s => s.publication.as_ref().map(|p| p.version));
    published!("snapshot_version", s => s.publication.as_ref().map(|p| p.snapshot_version));
    published!("serial", s => s.publication.as_ref().map(|p| p.serial));
    published!("notification_timestamp_seconds", s => s.publication.as_ref().map(|p| p.updated / 1_000_000));
    published!("consecutive_failures", s => Some(s.consecutive_failures));
    published!("snapshot_failures", s => Some(s.snapshot_failures));
    published!("ended_sessions", s => s.publication.as_ref().map(|p| p.ended_sessions));
    if let Some(view) = m.store.bgp.get() {
        let rib = view.try_read().ok_or(StatusCode::SERVICE_UNAVAILABLE)?;
        let sessions = rib.sessions();
        gauge!("bgp_sessions", sessions.len());
        gauge!(
            "bgp_established",
            sessions
                .iter()
                .filter(|s| s.state.name() == "established")
                .count()
        );
        gauge!(
            "bgp_paths",
            sessions.iter().map(|s| s.prefixes).sum::<usize>()
        );
        gauge!("bgp_estimated_bytes", rib.bytes());
    }
    let cache = m.store.set_cache.statistics();
    gauge!("set_cache_entries", cache.entries);
    gauge!("set_cache_bytes", cache.bytes);
    writeln!(
        out,
        "# TYPE rirrd_set_cache_hits_total counter\nrirrd_set_cache_hits_total {}",
        cache.hits
    )
    .unwrap();
    writeln!(
        out,
        "# TYPE rirrd_set_cache_misses_total counter\nrirrd_set_cache_misses_total {}",
        cache.misses
    )
    .unwrap();
    writeln!(
        out,
        "# TYPE rirrd_whois_rejected_total counter\nrirrd_whois_rejected_total{{reason=\"global\"}} {}\nrirrd_whois_rejected_total{{reason=\"per_ip\"}} {}\nrirrd_whois_rejected_total{{reason=\"access_list\"}} {}",
        crate::whois::REJECTED_GLOBAL.load(std::sync::atomic::Ordering::Relaxed),
        crate::whois::REJECTED_PER_IP.load(std::sync::atomic::Ordering::Relaxed),
        crate::whois::REJECTED_ACCESS.load(std::sync::atomic::Ordering::Relaxed)
    )
    .unwrap();
    let rpki = counts.rpki;
    gauge!("rpki_configured", u8::from(m.store.rpki_configured));
    gauge!("rpki_available", u8::from(rpki.is_some()));
    let reloads = &m.store.rpki_reloads;
    writeln!(
        out,
        "# TYPE rirrd_rpki_reload_failures_total counter\nrirrd_rpki_reload_failures_total {}",
        reloads.failures()
    )
    .unwrap();
    if let Some(reason) = reloads.rejected() {
        writeln!(
            out,
            "# TYPE rirrd_rpki_reload_rejected gauge\nrirrd_rpki_reload_rejected{{reason=\"{reason}\"}} 1"
        )
        .unwrap();
    }
    if let Some(snapshot) = rpki {
        let report = snapshot.report();
        gauge!("rpki_vrps", report["vrps"]);
        gauge!("rpki_aspas", report["aspas"]);
        gauge!("rpki_generated_timestamp_seconds", report["generated"]);
        gauge!("rpki_next_expiry_timestamp_seconds", report["valid_until"]);
        gauge!("rpki_max_age_timestamp_seconds", report["max_age_until"]);
        let coverage = &report["repository_health"];
        if let (Some(synced), Some(total)) =
            (coverage["synced"].as_u64(), coverage["total"].as_u64())
        {
            gauge!("rpki_synced_repositories", synced);
            gauge!("rpki_total_repositories", total);
        }
        if let Some(n) = report["unsynced_repositories"].as_u64() {
            gauge!("rpki_unsynced_repositories", n);
        }
        if let Some(n) = report["rejected_points"].as_u64() {
            gauge!("rpki_rejected_points", n);
        }
        if let Some(n) = report["outside_constraints"].as_u64() {
            gauge!("rpki_outside_constraints", n);
        }
    }
    if let Some(http) = &m.http {
        http.write_metrics(&mut out);
    }
    Ok((
        [(
            header::CONTENT_TYPE,
            "text/plain; version=0.0.4; charset=utf-8",
        )],
        out,
    )
        .into_response())
}
