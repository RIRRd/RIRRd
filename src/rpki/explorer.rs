//! Origin validation of one announcement or of the routes this registry holds.
//!
//! One request answers a whole page of the console, so that a visitor costs
//! one admission instead of one per registered route.
use std::{cmp::Reverse, collections::BTreeMap, net::IpAddr, sync::Arc, time::Duration};

use anyhow::{Context, Result};
use axum::{
    Json, Router,
    extract::{Query, State},
    http::StatusCode,
    routing::get,
};
use serde::Deserialize;
use serde_json::{Value, json};
use tokio::sync::Semaphore;

use super::{Snapshot, VALIDATE_PATH};
use crate::{
    network_prefix::Prefix,
    storage::{QueryControl, QueryDeadlineExceeded, QueryScanLimit, Store, check_query_deadline},
};

const PAGE: usize = 100;
/// Registrations of one origin across all sources. The largest origins hold
/// tens of thousands.
const MAX_REGISTRATIONS: usize = 200_000;

#[derive(Clone)]
struct Service {
    store: Arc<Store>,
    sources: Arc<[String]>,
    slots: Arc<Semaphore>,
    deadline: Duration,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Input {
    prefix: Option<String>,
    asn: Option<u32>,
    status: Option<String>,
    offset: Option<usize>,
}

enum Lookup {
    Prefix(Prefix),
    Origin {
        asn: u32,
        status: Option<String>,
        offset: usize,
    },
}

/// A prefix, or an address as the longest prefix which holds it.
fn announcement(text: &str) -> Option<Prefix> {
    if text.contains('/') {
        return Prefix::parse(text);
    }
    let address = text.parse::<IpAddr>().ok()?;
    let len = if address.is_ipv4() { 32 } else { 128 };
    Some(Prefix::from_address(address, len))
}

#[derive(Default)]
struct Totals {
    valid: usize,
    invalid: usize,
    not_found: usize,
}

impl Totals {
    fn add(&mut self, state: &str) {
        match state {
            "valid" => self.valid += 1,
            "invalid" => self.invalid += 1,
            _ => self.not_found += 1,
        }
    }
    fn total(&self) -> usize {
        self.valid + self.invalid + self.not_found
    }
    fn report(&self) -> Value {
        json!({"total":self.total(),"valid":self.valid,
            "invalid":self.invalid,"not_found":self.not_found})
    }
}

struct Registry<'a> {
    store: &'a Store,
    sources: &'a [String],
    snapshot: Arc<Snapshot>,
}

impl Registry<'_> {
    fn row(
        &self,
        prefix: Prefix,
        asn: u32,
        sources: impl Iterator<Item = usize>,
        status: &str,
        reason: &str,
    ) -> Value {
        let mut row =
            json!({"prefix":prefix.to_string(),"asn":asn,"status":status,"reason":reason});
        row["sources"] = sources
            .map(|i| Value::from(self.sources[i].as_str()))
            .collect();
        row
    }

    fn at_prefix(&self, prefix: Prefix) -> Result<Value> {
        // Every covering network is a truncation of the same address. Sort
        // just the length, ASN and source, most specific first.
        let mut above = Vec::new();
        self.store
            .visit_route_origins(prefix, false, self.sources, |source, found, asn| {
                above.push((Reverse(found.len), asn, source));
                Ok(true)
            })?;
        check_query_deadline()?;
        above.sort_unstable();
        let mut totals = Totals::default();
        let mut routes = Vec::new();
        for group in above.chunk_by(|a, b| (a.0, a.1) == (b.0, b.1)) {
            check_query_deadline()?;
            let (Reverse(len), asn, _) = group[0];
            let found = prefix.truncate(len);
            let (status, reason, _) = self.snapshot.evaluate(found, asn, None);
            totals.add(status);
            if routes.len() < PAGE {
                routes.push(self.row(found, asn, group.iter().map(|r| r.2), status, reason));
            }
        }
        let mut registered = totals.report();
        registered["truncated"] = (totals.total() > PAGE).into();
        registered["routes"] = Value::Array(routes);

        // Each source walks in network, length and ASN order. Keep only the
        // first page across all sources. A tie must still add its source.
        let mut below = BTreeMap::<(Prefix, u32), Vec<usize>>::new();
        let mut truncated = false;
        self.store
            .visit_route_origins(prefix, true, self.sources, |source, found, asn| {
                let key = (found, asn);
                if below.len() == PAGE
                    && below.last_key_value().is_some_and(|(last, _)| key > *last)
                {
                    truncated = true;
                    return Ok(false);
                }
                below.entry(key).or_default().push(source);
                if below.len() > PAGE {
                    truncated = true;
                    below.pop_last();
                }
                Ok(true)
            })?;

        // No origin was given, so only the evidence of this answer applies.
        let mut answer = self.snapshot.explain(prefix, None);
        answer["registered"] = registered;
        answer["more_specific"] = json!({"truncated":truncated});
        let mut rows = Vec::with_capacity(below.len());
        for ((found, asn), sources) in below {
            check_query_deadline()?;
            let (status, reason, _) = self.snapshot.evaluate(found, asn, None);
            rows.push(self.row(found, asn, sources.into_iter(), status, reason));
        }
        answer["more_specific"]["routes"] = Value::Array(rows);
        Ok(answer)
    }

    fn at_origin(&self, asn: u32, status: Option<&str>, offset: usize) -> Result<Value> {
        let origin = format!("AS{asn}");
        let mut found: Vec<(Prefix, usize)> = Vec::new();
        for (index, source) in self.sources.iter().enumerate() {
            for class in ["route", "route6"] {
                self.store
                    .visit_source_origin(class, &origin, source, |prefix| {
                        anyhow::ensure!(found.len() < MAX_REGISTRATIONS, QueryScanLimit);
                        let prefix = Prefix::parse(prefix).context("bad prefix in origin index")?;
                        found.push((prefix, index));
                        Ok(())
                    })?;
            }
        }
        found.sort_unstable();
        let mut totals = Totals::default();
        let (mut routes, mut selected) = (Vec::new(), 0);
        for group in found.chunk_by(|a, b| a.0 == b.0) {
            check_query_deadline()?;
            let prefix = group[0].0;
            let (state, reason, _) = self.snapshot.evaluate(prefix, asn, None);
            totals.add(state);
            if status.is_none_or(|wanted| wanted == state) {
                if selected >= offset && routes.len() < PAGE {
                    routes.push(self.row(
                        prefix,
                        asn,
                        group.iter().map(|row| row.1),
                        state,
                        reason,
                    ));
                }
                selected += 1;
            }
        }
        let next = offset.saturating_add(routes.len());
        let mut registered = totals.report();
        registered["selected"] = selected.into();
        registered["offset"] = offset.into();
        registered["next_offset"] = (!routes.is_empty() && next < selected)
            .then_some(next)
            .into();
        registered["routes"] = Value::Array(routes);
        let mut answer = json!({"asn":asn,"generated":self.snapshot.built});
        answer["registered"] = registered;
        Ok(answer)
    }
}

async fn validate(
    State(context): State<Service>,
    Query(input): Query<Input>,
) -> Result<Json<Value>, StatusCode> {
    let prefix = input
        .prefix
        .as_deref()
        .map(|text| announcement(text).ok_or(StatusCode::BAD_REQUEST))
        .transpose()?;
    let paged = input.status.is_some() || input.offset.is_some();
    let lookup = match (prefix, input.asn) {
        (_, None) | (Some(_), _) if paged => return Err(StatusCode::BAD_REQUEST),
        (None, None) => return Err(StatusCode::BAD_REQUEST),
        (Some(prefix), Some(asn)) => {
            let snapshot = context.store.current_rpki();
            let snapshot = snapshot.ok_or(StatusCode::SERVICE_UNAVAILABLE)?;
            return Ok(Json(snapshot.explain(prefix, Some(asn))));
        }
        (Some(prefix), None) => Lookup::Prefix(prefix),
        (None, Some(asn)) => {
            let status = input.status;
            if let Some(status) = &status
                && !["valid", "invalid", "not_found"].contains(&status.as_str())
            {
                return Err(StatusCode::BAD_REQUEST);
            }
            let offset = input.offset.unwrap_or(0);
            Lookup::Origin {
                asn,
                status,
                offset,
            }
        }
    };
    let Some(permit) = crate::runtime::slot(&context.slots).await else {
        return Err(StatusCode::SERVICE_UNAVAILABLE);
    };
    let (store, sources) = (context.store, context.sources);
    let control = QueryControl::new(context.deadline);
    let _cancel = control.cancel_on_drop();
    let worker = tokio::task::spawn_blocking(move || {
        let _permit = permit;
        control.run(|| {
            // This page exists to show invalid registrations, also where the
            // operator hides them from ordinary answers. Other policies hold.
            store.selected_query_view(true, false, false)?.run(|| {
                let snapshot = store.query_rpki().context(crate::rov_filter::Unavailable)?;
                let registry = Registry {
                    store: &store,
                    sources: &sources,
                    snapshot,
                };
                match lookup {
                    Lookup::Prefix(prefix) => registry.at_prefix(prefix),
                    Lookup::Origin {
                        asn,
                        status,
                        offset,
                    } => registry.at_origin(asn, status.as_deref(), offset),
                }
            })
        })
    });
    match tokio::time::timeout(context.deadline, worker).await {
        Ok(Ok(Ok(answer))) => Ok(Json(answer)),
        Ok(Ok(Err(error))) if error.is::<QueryScanLimit>() => Err(StatusCode::UNPROCESSABLE_ENTITY),
        Ok(Ok(Err(error))) if error.is::<QueryDeadlineExceeded>() => {
            Err(StatusCode::GATEWAY_TIMEOUT)
        }
        Ok(Ok(Err(error))) => {
            if !error.is::<crate::rov_filter::Unavailable>() {
                tracing::error!(%error, "RPKI registration lookup failed");
            }
            Err(StatusCode::SERVICE_UNAVAILABLE)
        }
        Ok(Err(_)) => Err(StatusCode::SERVICE_UNAVAILABLE),
        Err(_) => Err(StatusCode::GATEWAY_TIMEOUT),
    }
}

pub(crate) fn router(
    store: Arc<Store>,
    sources: Vec<String>,
    deadline: Duration,
    slots: Arc<Semaphore>,
) -> Router {
    if !store.rpki_configured {
        return Router::new();
    }
    Router::new()
        .route(VALIDATE_PATH, get(validate))
        .with_state(Service {
            store,
            sources: sources.into(),
            slots,
            deadline,
        })
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;

    use super::*;
    use crate::rpsl::Object;

    fn registration(source: &str, (class, prefix, asn): (&str, &str, u32)) -> Result<Object> {
        let text = format!("{class}: {prefix}\norigin: AS{asn}\nsource: {source}\n");
        crate::rpsl::parse(&text).map_err(anyhow::Error::msg)
    }

    /// 64496 is authorized for 192.0.2.0/24 and 2001:db8::/32, at
    /// these lengths only.
    fn service(hide: bool) -> Result<(tempfile::TempDir, Arc<Store>, Service)> {
        let dir = tempfile::tempdir()?;
        let store = Store::open(&dir.path().join("explorer.redb"))?
            .with_rpki(true)
            .with_rpki_filter(hide)
            .with_rpki_excluded(HashSet::new());
        for (source, routes) in [
            (
                "AA",
                &[
                    ("route", "192.0.0.0/16", 64500),
                    ("route", "192.0.2.0/24", 64496),
                    ("route", "192.0.2.0/24", 64497),
                    ("route", "192.0.2.128/25", 64496),
                    ("route", "198.51.100.0/24", 64496),
                    ("route6", "2001:db8:1::/48", 64496),
                ][..],
            ),
            ("BB", &[("route", "192.0.2.0/24", 64496)][..]),
            ("HIDDEN", &[("route", "192.0.2.0/24", 64511)][..]),
        ] {
            store.replace_source(source, routes.iter().map(|&row| registration(source, row)))?;
        }
        let path = dir.path().join("roas.json");
        let export = json!({"metadata":{"generated":super::super::now()},"roas":[
            {"prefix":"192.0.2.0/24","asn":64496,"maxLength":24,"ta":"test"},
            {"prefix":"2001:db8::/32","asn":64496,"maxLength":32,"ta":"test"}
        ]});
        std::fs::write(&path, export.to_string())?;
        let config = toml::from_str(&format!("export = {:?}", path.to_str().unwrap()))?;
        store.publish_rpki(Some(Arc::new(super::super::read_snapshot(&config)?)));
        let store = Arc::new(store);
        let routes = Service {
            store: store.clone(),
            sources: ["AA".into(), "BB".into()].into(),
            slots: Arc::new(Semaphore::new(2)),
            deadline: Duration::from_secs(5),
        };
        Ok((dir, store, routes))
    }

    async fn ask(service: &Service, query: &str) -> (StatusCode, Value) {
        let uri = format!("{VALIDATE_PATH}?{query}").parse().unwrap();
        let Ok(input) = Query::try_from_uri(&uri) else {
            return (StatusCode::BAD_REQUEST, Value::Null);
        };
        match validate(State(service.clone()), input).await {
            Ok(Json(answer)) => (StatusCode::OK, answer),
            Err(status) => (status, Value::Null),
        }
    }

    fn rows(value: &Value) -> Vec<String> {
        let row = |row: &Value| {
            format!(
                "{} {} {} {}",
                row["prefix"].as_str().unwrap(),
                row["asn"],
                row["reason"].as_str().unwrap(),
                row["sources"]
            )
        };
        value["routes"]
            .as_array()
            .unwrap()
            .iter()
            .map(row)
            .collect()
    }

    #[tokio::test]
    async fn a_prefix_or_address_lists_its_registrations_and_their_state() -> Result<()> {
        for hide in [false, true] {
            let (_dir, _store, routes) = service(hide)?;
            let (status, answer) = ask(&routes, "prefix=192.0.2.0/24").await;
            assert_eq!(status, StatusCode::OK);
            assert_eq!(answer["prefix"], "192.0.2.0/24");
            assert_eq!(answer["covering_count"], 1);
            assert!(answer.get("status").is_none() && answer.get("asn").is_none());
            // Most specific first, one row per origin, no source hidden from HTTP.
            assert_eq!(
                rows(&answer["registered"]),
                [
                    r#"192.0.2.0/24 64496 authorized ["AA","BB"]"#,
                    r#"192.0.2.0/24 64497 invalid_asn ["AA"]"#,
                    r#"192.0.0.0/16 64500 no_covering_roa ["AA"]"#,
                ]
            );
            let totals = &answer["registered"];
            assert_eq!(
                [
                    &totals["total"],
                    &totals["valid"],
                    &totals["invalid"],
                    &totals["not_found"]
                ],
                [3, 1, 1, 1]
            );
            assert_eq!(
                rows(&answer["more_specific"]),
                [r#"192.0.2.128/25 64496 invalid_length ["AA"]"#]
            );
            // Host bits are ignored, and an address is its own /32.
            let (_, masked) = ask(&routes, "prefix=192.0.2.9/24").await;
            assert_eq!(masked, answer);
            let (_, address) = ask(&routes, "prefix=192.0.2.200").await;
            assert_eq!(address["prefix"], "192.0.2.200/32");
            assert_eq!(rows(&address["registered"]).len(), 4);
            let (_, all) = ask(&routes, "prefix=::/0").await;
            assert_eq!(
                rows(&all["more_specific"]),
                [r#"2001:db8:1::/48 64496 invalid_length ["AA"]"#]
            );
        }
        Ok(())
    }

    #[tokio::test]
    async fn an_origin_counts_every_registration_and_pages_one_state() -> Result<()> {
        let (_dir, store, routes) = service(false)?;
        let (_, answer) = ask(&routes, "asn=64496").await;
        let found = &answer["registered"];
        assert_eq!(
            [
                &found["total"],
                &found["valid"],
                &found["invalid"],
                &found["not_found"]
            ],
            [4, 1, 2, 1]
        );
        assert_eq!(found["next_offset"], Value::Null);
        assert_eq!(
            rows(found)[0],
            r#"192.0.2.0/24 64496 authorized ["AA","BB"]"#
        );
        let (_, invalid) = ask(&routes, "asn=64496&status=invalid&offset=1").await;
        let invalid = &invalid["registered"];
        assert_eq!([&invalid["total"], &invalid["selected"]], [4, 2]);
        assert_eq!(
            rows(invalid),
            [r#"2001:db8:1::/48 64496 invalid_length ["AA"]"#]
        );
        let (_, none) = ask(&routes, "asn=1").await;
        assert_eq!(none["registered"]["total"], 0);

        store.replace_source(
            "BB",
            (0..150).map(|i| registration("BB", ("route", &format!("10.0.{i}.0/24"), 7))),
        )?;
        let (_, first) = ask(&routes, "asn=7").await;
        assert_eq!(first["registered"]["next_offset"], 100);
        let (_, last) = ask(&routes, "asn=7&offset=100").await;
        assert_eq!(rows(&last["registered"]).len(), 50);
        assert_eq!(last["registered"]["next_offset"], Value::Null);
        let (_, beyond) = ask(&routes, "asn=7&offset=999").await;
        assert_eq!(beyond["registered"]["next_offset"], Value::Null);
        let (_, below) = ask(&routes, "prefix=10.0.0.0/8").await;
        assert_eq!(rows(&below["more_specific"]).len(), 100);
        assert_eq!(below["more_specific"]["truncated"], true);
        Ok(())
    }

    #[tokio::test]
    async fn prefix_pages_keep_overlapping_sources_and_count_the_unlisted_routes() -> Result<()> {
        let (_dir, store, service) = service(false)?;
        let route = |asn| ("route", "10.0.0.0/16", asn);
        store.replace_source("AA", (2..=101).map(|n| registration("AA", route(n))))?;
        store.replace_source("BB", (2..=101).map(|n| registration("BB", route(n))))?;

        let (_, page) = ask(&service, "prefix=10.0.0.0/8").await;
        let below = &page["more_specific"];
        assert_eq!(below["truncated"], false);
        assert_eq!(below["routes"][99]["sources"], json!(["AA", "BB"]));

        // AA now stops early. BB still inserts a lower key, keeps the new
        // boundary and also has a row beyond the boundary.
        store.replace_source("AA", (2..=102).map(|n| registration("AA", route(n))))?;
        store.replace_source(
            "BB",
            [1, 100, 101, 102]
                .into_iter()
                .map(|n| registration("BB", route(n))),
        )?;
        let (_, page) = ask(&service, "prefix=10.0.0.0/8").await;
        let below = &page["more_specific"];
        assert_eq!(below["truncated"], true);
        assert_eq!(below["routes"][0]["asn"], 1);
        assert_eq!(below["routes"][0]["sources"], json!(["BB"]));
        assert_eq!(below["routes"][99]["asn"], 100);
        assert_eq!(below["routes"][99]["sources"], json!(["AA", "BB"]));
        let (_, page) = ask(&service, "prefix=10.0.0.1").await;
        let above = &page["registered"];
        assert_eq!(above["total"], 102);
        assert_eq!(above["not_found"], 102);
        assert_eq!(above["truncated"], true);
        assert_eq!(above["routes"], below["routes"]);
        Ok(())
    }

    #[tokio::test]
    async fn one_announcement_keeps_its_answer_and_bad_requests_are_refused() -> Result<()> {
        let (_dir, store, routes) = service(false)?;
        let (_, answer) = ask(&routes, "prefix=192.0.2.0/24&asn=64497").await;
        assert_eq!(answer["status"], "invalid");
        assert_eq!(answer["reason"], "invalid_asn");
        assert!(answer.get("registered").is_none());
        for bad in [
            "",
            "prefix=nonsense",
            "prefix=192.0.2.0/33",
            "asn=AS1",
            "asn=1&status=unknown",
            "prefix=192.0.2.0/24&status=valid",
            "prefix=192.0.2.0/24&asn=1&offset=0",
            "asn=1&extra=1",
        ] {
            assert_eq!(ask(&routes, bad).await.0, StatusCode::BAD_REQUEST, "{bad}");
        }
        store.publish_rpki(None);
        for query in ["asn=1", "prefix=192.0.2.0/24", "prefix=192.0.2.0/24&asn=1"] {
            let status = ask(&routes, query).await.0;
            assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{query}");
        }
        Ok(())
    }
}
