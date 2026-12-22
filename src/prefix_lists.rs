//! Read-only HTTP prefix lists and AS paths from an explicitly scoped IRR view.
//! Render from typed values in-process. No command is executed.

mod paths;
mod prefixes;

use std::{
    collections::{BTreeSet, HashSet},
    sync::Arc,
    time::Duration,
};

use anyhow::{Context, Result, ensure};
use axum::{
    Extension, Json, Router,
    extract::{Path, Query, State, rejection::QueryRejection},
    http::{StatusCode, header},
    response::{IntoResponse, Response},
    routing::get,
};
use serde::Deserialize;
use serde_json::json;
use tokio::sync::Semaphore;

use crate::{
    network_prefix::Prefix,
    sets,
    storage::{self, QueryControl, Store, check_query_deadline},
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Format {
    Arista,
    Bird,
    Cisco,
    CiscoExtAcl,
    Huawei,
    HuaweiXpl,
    IosXr,
    Json,
    JuniperPrefixList,
    JuniperRouteFilter,
    JuniperRouteFilterList,
    Nokia,
    NokiaMd,
    NokiaSrl,
    OpenBgpd,
    OpenBgpdPrefixSet,
    RouterOs6,
    RouterOs7,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum AsPath {
    Input,
    Output,
}

// bgpq4 1.12 excludes AS_TRANS, documentation, private-use and reserved ASNs
// from explicit targets and from AS-path members. The IRR set lookup itself
// remains independent of this rendering policy.
fn special_asn(n: u32) -> bool {
    matches!(n, 23_456 | 64_496..=65_551 | 4_200_000_000..)
}

// Maximum peer argument accepted by bgpq4 1.12 (-f and -G).
const MAX_PEER: u32 = 4_294_836_225;

// Bound the actual write, including vendor-specific expansion, before growing
// the response. Preserve the limit error for the HTTP 422 mapping.
struct Output(String);

impl Output {
    fn new() -> Self {
        Self(String::with_capacity(1024))
    }

    fn write_fmt(&mut self, arguments: std::fmt::Arguments<'_>) -> Result<()> {
        std::fmt::write(self, arguments).map_err(|_| storage::QueryMaterializationLimit.into())
    }
}

impl std::fmt::Write for Output {
    fn write_str(&mut self, value: &str) -> std::fmt::Result {
        if value.len() > MAX_OUTPUT - self.0.len() {
            return Err(std::fmt::Error);
        }
        self.0.push_str(value);
        Ok(())
    }
}

const INFO: &str = "/api/prefix-lists";
const VENDORS: &[(&str, Format)] = &[
    ("arista", Format::Arista),
    ("eos", Format::Arista),
    ("juniper", Format::JuniperRouteFilter),
    ("bird", Format::Bird),
    ("routeros6", Format::RouterOs6),
    ("routeros7", Format::RouterOs7),
    ("ios-xr", Format::IosXr),
    ("ext-acl", Format::CiscoExtAcl),
    ("cisco", Format::Cisco),
    ("json", Format::Json),
    ("junos-prefix-list", Format::JuniperPrefixList),
    ("junos-route-filter-list", Format::JuniperRouteFilterList),
    ("nokia", Format::Nokia),
    ("nokia-mdcli", Format::NokiaMd),
    ("srlinux", Format::NokiaSrl),
    ("huawei", Format::Huawei),
    ("huawei-xpl", Format::HuaweiXpl),
    ("openbgpd", Format::OpenBgpd),
    ("openbgpd-prefix-set", Format::OpenBgpdPrefixSet),
];
const MAX_PREFIXES: usize = 524_288;
const MAX_SCANS: usize = 8_000_000;
const MAX_OUTPUT: usize = 64 * 1024 * 1024;
const HEAVY: usize = 65_536;

#[derive(Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub(crate) struct Config {
    pub enabled: bool,
    sources: Option<Vec<String>>,
    allow_source_override: bool,
    match_parent: bool,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            enabled: false,
            sources: None,
            allow_source_override: true,
            match_parent: true,
        }
    }
}

impl Config {
    fn defaults(&self, visible: &[String]) -> Vec<String> {
        match &self.sources {
            None => visible
                .iter()
                .filter(|s| {
                    matches!(
                        s.as_str(),
                        "RPKI" | "RIPE" | "ARIN" | "APNIC" | "AFRINIC" | "LACNIC"
                    )
                })
                .cloned()
                .collect(),
            Some(sources) if sources.is_empty() => visible.to_vec(),
            Some(sources) => sources.clone(),
        }
    }

    pub fn validate(&self, visible: &[String]) -> Result<()> {
        let defaults = self.defaults(visible);
        let mut seen = HashSet::new();
        ensure!(
            defaults
                .iter()
                .all(|s| visible.contains(s) && seen.insert(s)),
            "prefix_lists.sources must contain distinct HTTP-visible sources"
        );
        ensure!(
            !self.enabled || self.allow_source_override || !defaults.is_empty(),
            "prefix lists need default sources when source selection is disabled"
        );
        Ok(())
    }
}

struct Service {
    store: Arc<Store>,
    config: Config,
    visible: Vec<String>,
    defaults: Vec<String>,
    slots: Arc<Semaphore>,
    timeout: Duration,
}

#[derive(Clone, Copy)]
struct Vendor(&'static str, Format);

/// The same narrow paths are accepted by the trusted forwarding middleware.
pub(crate) fn public_path(path: &str) -> bool {
    if path == INFO {
        return true;
    }
    let mut parts = path.split('/');
    matches!(
        (parts.next(), parts.next(), parts.next(), parts.next(), parts.next()),
        (Some(""), Some(vendor), Some("v4" | "v6" | "as-path-in" | "as-path-out"), Some(target), None)
            if VENDORS.iter().any(|&(name,_)| name == vendor)
            && (3..=50).contains(&target.len())
            && target.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b':' | b'_' | b'-'))
    )
}

pub(crate) fn router(
    store: Arc<Store>,
    visible: &[String],
    config: Config,
    timeout: Duration,
) -> Router {
    let mut app = Router::new().route(INFO, get(info));
    if config.enabled {
        for &(vendor, format) in VENDORS {
            app = app.route(
                &format!("/{vendor}/{{mode}}/{{target}}"),
                get(generate).layer(Extension(Vendor(vendor, format))),
            );
        }
    }
    app.with_state(Arc::new(Service {
        store,
        defaults: config.defaults(visible),
        config,
        visible: visible.to_owned(),
        slots: Arc::new(Semaphore::new(4)),
        timeout,
    }))
}

async fn info(State(service): State<Arc<Service>>) -> impl IntoResponse {
    let body = if service.config.enabled {
        json!({
            "enabled": true,
            "vendors": VENDORS.iter().map(|v| v.0).collect::<Vec<_>>(),
            "sources": service.defaults,
            "available_sources": service.visible,
            "allow_source_override": service.config.allow_source_override,
            "match_parent": service.config.match_parent,
            "cache_seconds": 0,
            "rpki": service.store.rpki_configured,
            "rpki_available": service.store.rpki_enabled(),
            "limits": {"prefixes":MAX_PREFIXES, "members":sets::MAX_RESULTS, "bytes": MAX_OUTPUT, "v4":24, "v6":48}
        })
    } else {
        json!({"enabled":false})
    };
    ([(header::CACHE_CONTROL, "no-store")], Json(body))
}

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct Options {
    name: Option<String>,
    sources: Option<String>,
    aggregate: Option<String>,
    asn: Option<String>,
}

#[derive(Debug, PartialEq, Eq)]
enum Target {
    Origin(u32),
    Set(String),
}

fn asn(text: &str) -> Option<u32> {
    if text.is_empty() || !text.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    text.parse().ok().filter(|v| *v != 0)
}

impl Target {
    fn parse(target: &str) -> Option<Self> {
        if !(3..=50).contains(&target.len()) || !target.is_ascii() {
            return None;
        }
        let target = target.to_ascii_uppercase().replace('_', ":");
        if let Some(origin) = target.strip_prefix("AS").and_then(asn) {
            return Some(Self::Origin(origin));
        }
        let mut components = Vec::new();
        for part in target.split(':') {
            if let Some(number) = part.strip_prefix("AS").and_then(asn) {
                components.push(format!("AS{number}"));
            } else if part.starts_with("AS-") && crate::rpsl::generic_name(part) {
                components.push(part.to_owned());
            } else {
                return None;
            }
        }
        components
            .last()?
            .starts_with("AS-")
            .then(|| Self::Set(components.join(":")))
    }

    fn members(&self, store: &Store, sources: &[String]) -> Result<Vec<u32>> {
        match self {
            Self::Origin(origin) => Ok(vec![*origin]),
            Self::Set(set) => sets::members(store, sources, set, true, &[])?
                .into_iter()
                .map(|member| {
                    check_query_deadline()?;
                    member
                        .strip_prefix("AS")
                        .and_then(asn)
                        .context("unexpected AS-set member")
                })
                .collect(),
        }
    }
}

#[derive(Clone, Copy)]
enum Mode {
    Prefixes {
        v6: bool,
        aggregate: bool,
        refine: bool,
    },
    Paths {
        kind: AsPath,
        peer: u32,
    },
}

struct Request {
    vendor: Vendor,
    mode: Mode,
    target: Target,
    name: String,
    sources: Vec<String>,
}

type InputError = (StatusCode, String);

fn bad(message: impl Into<String>) -> InputError {
    (StatusCode::BAD_REQUEST, message.into())
}

impl Service {
    fn select(&self, requested: Option<&str>) -> Result<Vec<String>, InputError> {
        let Some(requested) = requested else {
            if self.defaults.is_empty() {
                return Err((
                    StatusCode::SERVICE_UNAVAILABLE,
                    "Choose sources with ?sources=.".into(),
                ));
            }
            return Ok(self.defaults.clone());
        };
        if !self.config.allow_source_override {
            return Err((
                StatusCode::FORBIDDEN,
                "Source selection is disabled.".into(),
            ));
        }
        let mut sources = Vec::new();
        for part in requested.split(',') {
            let name = part.trim_matches(' ').to_ascii_uppercase();
            if !self.visible.contains(&name) {
                return Err(bad("Unknown or unavailable source."));
            }
            if !sources.contains(&name) {
                sources.push(name);
            }
        }
        Ok(sources)
    }

    fn request(
        &self,
        vendor: Vendor,
        mode: &str,
        target: &str,
        options: Options,
    ) -> Result<Request, InputError> {
        let sources = self.select(options.sources.as_deref())?;
        let target = Target::parse(target).ok_or_else(|| bad("Expected AS number or AS-set."))?;
        let name = options.name.unwrap_or_else(|| "NN".into());
        if !(1..=64).contains(&name.len())
            || !name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
        {
            return Err(bad(
                "List names allow 1–64 ASCII letters, digits, underscores, hyphens or dots.",
            ));
        }
        let format = vendor.1;
        let mode = match mode {
            "v4" | "v6" => {
                if options.asn.is_some() {
                    return Err(bad("asn is only valid for AS paths."));
                }
                let v6 = mode == "v6";
                let plain = format == Format::JuniperPrefixList;
                let aggregate = match options
                    .aggregate
                    .as_deref()
                    .map(str::to_ascii_lowercase)
                    .as_deref()
                {
                    None => !plain,
                    Some("true" | "yes" | "1" | "y" | "on") => true,
                    Some("false" | "no" | "0" | "n" | "off") => false,
                    _ => return Err(bad("aggregate must be true or false.")),
                };
                if plain && aggregate {
                    return Err(bad("Plain Junos prefix lists cannot use aggregation."));
                }
                if v6 && format == Format::CiscoExtAcl {
                    return Err(bad("Extended ACLs support IPv4 only."));
                }
                Mode::Prefixes {
                    v6,
                    aggregate,
                    refine: !plain && self.config.match_parent,
                }
            }
            "as-path-in" | "as-path-out" => {
                if options.aggregate.is_some() {
                    return Err(bad("aggregate is only valid for prefix lists."));
                }
                let kind = if mode == "as-path-in" {
                    AsPath::Input
                } else {
                    AsPath::Output
                };
                let peer = match options.asn {
                    Some(value) => {
                        let value = value.to_ascii_uppercase();
                        asn(value.strip_prefix("AS").unwrap_or(&value))
                    }
                    None => match target {
                        Target::Origin(origin) => Some(origin),
                        Target::Set(_) => None,
                    },
                }
                .filter(|v| *v <= MAX_PEER)
                .ok_or_else(|| bad("Provide a valid peer ASN with ?asn=."))?;
                // Reject unsupported vendor/direction pairs before doing any IRR work.
                if !paths::supported(format, kind) {
                    return Err(bad("Unsupported vendor or AS-path direction."));
                }
                Mode::Paths { kind, peer }
            }
            _ => return Err(bad("Expected v4, v6, as-path-in or as-path-out.")),
        };
        Ok(Request {
            vendor,
            mode,
            target,
            name,
            sources,
        })
    }
}

#[derive(Debug)]
struct Unavailable;
impl std::fmt::Display for Unavailable {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Configured RPKI validation is unavailable.")
    }
}
impl std::error::Error for Unavailable {}

fn bounded(size: usize, maximum: usize) -> Result<()> {
    ensure!(size <= maximum, storage::QueryMaterializationLimit);
    if size == HEAVY {
        storage::acquire_heavy_query()?;
    }
    Ok(())
}

impl Request {
    fn prefixes(
        &self,
        store: &Store,
        v6: bool,
        max_length: u8,
        validator: Option<&crate::rpki::Snapshot>,
    ) -> Result<BTreeSet<Prefix>> {
        let mut prefixes = BTreeSet::new();
        // bgpq4 filters special direct targets but resolves the members of
        // a server-expanded set as one IRR query.
        if matches!(self.target, Target::Origin(n) if special_asn(n)) {
            return Ok(prefixes);
        }
        let members = self.target.members(store, &self.sources)?;
        let reader = store.set_reader()?;
        let class = if v6 { "route6" } else { "route" };
        let mut scans = MAX_SCANS;
        let mut charge = || -> Result<()> {
            scans = scans.checked_sub(1).ok_or(storage::QueryScanLimit)?;
            Ok(())
        };
        for origin in members {
            let key = format!("AS{origin}");
            for source in &self.sources {
                charge()?;
                // Preserve each (source, prefix, origin) until after scope and
                // RPKI checks. Another origin may legitimately cover the prefix.
                reader.visit_origin_prefixes(
                    class,
                    &key,
                    std::slice::from_ref(source),
                    |text| {
                        charge()?;
                        let prefix = Prefix::parse(text).context("invalid origin index prefix")?;
                        ensure!(prefix.v6 == v6, "incorrect family in origin index");
                        if prefix.len > max_length
                            || prefixes.contains(&prefix)
                            || !store.route_in_scope(source, text, origin)?
                        {
                            return Ok(());
                        }
                        if let Some(snapshot) = validator
                            && !store.rpki_excluded.contains(source)
                        {
                            match snapshot.status(text, origin) {
                                Some("invalid") => return Ok(()),
                                Some("valid" | "not_found") => {}
                                _ => return Err(Unavailable.into()),
                            }
                        }
                        bounded(prefixes.len() + 1, MAX_PREFIXES)?;
                        prefixes.insert(prefix);
                        Ok(())
                    },
                )?;
            }
        }
        Ok(prefixes)
    }

    fn render(&self, store: &Store) -> Result<(String, &'static str)> {
        let Vendor(vendor, format) = self.vendor;
        let snapshot = if matches!(self.mode, Mode::Prefixes { .. }) && store.rpki_configured {
            Some(store.query_rpki().ok_or(Unavailable)?)
        } else {
            None
        };
        let (output, policy) = match self.mode {
            Mode::Paths { kind, peer } => {
                let members = self.target.members(store, &self.sources)?;
                if members.len() >= HEAVY {
                    storage::acquire_heavy_query()?;
                }
                check_query_deadline()?;
                let body = paths::render(members, kind, format, peer, &self.name)?;
                (body, "not-applicable")
            }
            Mode::Prefixes {
                v6,
                aggregate,
                refine,
            } => {
                let max_length = if v6 { 48 } else { 24 };
                let prefixes = self.prefixes(store, v6, max_length, snapshot.as_deref())?;
                check_query_deadline()?;
                let body = prefixes::render(
                    prefixes,
                    v6,
                    format,
                    refine.then_some(max_length),
                    aggregate,
                    &self.name,
                )?;
                let policy = if snapshot.is_some() {
                    "invalid-excluded"
                } else {
                    "disabled"
                };
                (body, policy)
            }
        };
        check_query_deadline()?;
        let output = finish_output(output, vendor, &self.name)?;
        if let Some(snapshot) = snapshot {
            ensure!(snapshot.current(), Unavailable);
        }
        check_query_deadline()?;
        Ok((output, policy))
    }
}

fn finish_output(mut text: String, vendor: &str, name: &str) -> Result<String> {
    ensure!(text.len() <= MAX_OUTPUT, storage::QueryMaterializationLimit);
    if vendor == "eos" {
        // The entries-only endpoint has no list declaration or synthetic deny.
        let entries = text.splitn(3, '\n').nth(2).context("missing EOS entries")?;
        ensure!(
            entries
                .lines()
                .all(|line| line.trim_start().starts_with("seq ") && line.contains(" permit ")),
            "empty or unexpected EOS list"
        );
        text.drain(..text.len() - entries.len());
    }
    if text.trim().is_empty() && vendor == "bird" {
        text = format!("{name} = [];\n");
    }
    ensure!(!text.trim().is_empty(), "empty generated output");
    ensure!(
        text.bytes()
            .all(|b| b.is_ascii_graphic() || matches!(b, b' ' | b'\t' | b'\n')),
        "invalid renderer output"
    );
    if !text.ends_with('\n') {
        text.push('\n');
    }
    ensure!(text.len() <= MAX_OUTPUT, storage::QueryMaterializationLimit);
    if vendor == "json" {
        serde_json::from_str::<serde::de::IgnoredAny>(&text)?;
    }
    Ok(text)
}

async fn generate(
    State(service): State<Arc<Service>>,
    Extension(vendor): Extension<Vendor>,
    uri: axum::http::Uri,
    Path((mode, target)): Path<(String, String)>,
    options: Result<Query<Options>, QueryRejection>,
) -> Response {
    if uri.to_string().len() > 4096 {
        return StatusCode::URI_TOO_LONG.into_response();
    }
    if !public_path(uri.path()) {
        return StatusCode::BAD_REQUEST.into_response();
    }
    let Ok(Query(options)) = options else {
        return bad("Invalid, repeated or unknown option.").into_response();
    };
    let request = match service.request(vendor, &mode, &target, options) {
        Ok(request) => request,
        Err(error) => return error.into_response(),
    };
    let Ok(permit) = service.slots.clone().try_acquire_owned() else {
        return busy();
    };
    let control = QueryControl::new(service.timeout);
    let _cancel = control.cancel_on_drop();
    let worker_control = control.clone();
    let store = service.store.clone();
    let worker = tokio::task::spawn_blocking(move || {
        let _permit = permit;
        worker_control.run(|| {
            let view = store.selected_query_view(true, false, false)?;
            view.run(|| request.render(&store))
        })
    });
    let result = match tokio::time::timeout(service.timeout, worker).await {
        Err(_) => return StatusCode::GATEWAY_TIMEOUT.into_response(),
        Ok(Err(error)) => {
            tracing::error!(%error, "prefix-list worker failed");
            return StatusCode::INTERNAL_SERVER_ERROR.into_response();
        }
        Ok(Ok(result)) => result,
    };
    let (output, policy) = match result {
        Ok(result) => result,
        Err(error) if error.is::<storage::QueryDeadlineExceeded>() => {
            return StatusCode::GATEWAY_TIMEOUT.into_response();
        }
        Err(error) if error.is::<storage::HeavyQueryBusy>() => return busy(),
        Err(error) if error.is::<Unavailable>() => {
            return (
                StatusCode::SERVICE_UNAVAILABLE,
                "Configured RPKI validation is unavailable.",
            )
                .into_response();
        }
        Err(error)
            if error.is::<sets::LimitExceeded>()
                || error.is::<storage::QueryScanLimit>()
                || error.is::<storage::QueryMaterializationLimit>() =>
        {
            return (
                StatusCode::UNPROCESSABLE_ENTITY,
                "List exceeds resource limits. Narrow the target or sources.",
            )
                .into_response();
        }
        Err(error) => {
            tracing::error!(%error, "prefix-list generation failed");
            return (StatusCode::INTERNAL_SERVER_ERROR, "Generation failed.").into_response();
        }
    };
    let content_type = if vendor.1 == Format::Json {
        "application/json"
    } else {
        "text/plain; charset=utf-8"
    };
    let mut response = (
        [
            (header::CONTENT_TYPE, content_type),
            (header::CACHE_CONTROL, "no-store"),
            (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
            (header::HeaderName::from_static("x-rirrd-rpki"), policy),
        ],
        output,
    )
        .into_response();
    response.extensions_mut().insert(control);
    crate::public_http::retain_query_control(response)
}

fn busy() -> Response {
    (
        StatusCode::SERVICE_UNAVAILABLE,
        [(header::RETRY_AFTER, "1")],
        "Generation capacity busy.",
    )
        .into_response()
}

#[cfg(test)]
mod tests;
