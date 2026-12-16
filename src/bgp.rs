//! Optional passive collector. Observed paths are volatile and never alter IRR data.
use crate::storage::Store;
use anyhow::{Result, ensure};
use axum::{
    Json, Router,
    extract::{Query, State},
    http::StatusCode,
    routing::get,
};
#[cfg(test)]
mod lab;
mod receiver;
mod view;
pub(crate) mod wire;
use crate::network_prefix::Prefix;
use serde::Deserialize;
use serde_json::{Value, json};
use std::{
    collections::HashSet,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    sync::Arc,
};
use tokio_util::sync::CancellationToken;
pub(crate) use view::BgpView;
use wire::Segment;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    listen: Vec<SocketAddr>,
    local_as: u32,
    router_id: Ipv4Addr,
    neighbors: Vec<Neighbor>,
    hold_time: Option<u16>,
    max_prefixes: Option<usize>,
    max_rib_mib: Option<usize>,
    #[serde(default)]
    blackhole_communities: Vec<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Neighbor {
    name: String,
    address: IpAddr,
    remote_as: u32,
}

pub(crate) struct Settings {
    listen: Vec<SocketAddr>,
    local_as: u32,
    router_id: Ipv4Addr,
    neighbors: Vec<Neighbor>,
    max_rib_bytes: usize,
    max_prefixes: usize,
    hold_time: u16,
    blackhole_communities: Vec<u32>,
}

impl Config {
    pub fn checked(&self) -> Result<Settings> {
        ensure!(
            (1..=8).contains(&self.listen.len()),
            "BGP needs one to eight explicit listeners"
        );
        ensure!(
            (1..=32).contains(&self.neighbors.len()),
            "BGP needs one to 32 permitted neighbors"
        );
        ensure!(
            self.local_as != 0
                && !self.router_id.is_unspecified()
                && !self.router_id.is_multicast()
                && !self.router_id.is_broadcast(),
            "invalid local BGP identity"
        );
        let mut listen = HashSet::new();
        for addr in &self.listen {
            let ip = addr.ip().to_canonical();
            ensure!(
                !ip.is_unspecified()
                    && !ip.is_multicast()
                    && addr.port() > 0
                    && listen.insert((ip, addr.port())),
                "invalid or duplicate BGP listener"
            );
        }
        let mut names = HashSet::new();
        let mut peers = HashSet::new();
        let mut neighbors = Vec::new();
        for neighbor in &self.neighbors {
            let address = neighbor.address.to_canonical();
            let name = &neighbor.name;
            ensure!(
                !address.is_unspecified()
                    && !address.is_multicast()
                    && peers.insert(address)
                    && neighbor.remote_as != 0,
                "invalid or duplicate BGP neighbor"
            );
            ensure!(
                (1..=48).contains(&name.len())
                    && name
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
                    && names.insert(name),
                "invalid or duplicate BGP name"
            );
            neighbors.push(Neighbor {
                name: name.clone(),
                address,
                remote_as: neighbor.remote_as,
            });
        }
        let hold_time = self.hold_time.unwrap_or(90);
        let max_prefixes = self.max_prefixes.unwrap_or(1_500_000);
        let mib = self.max_rib_mib.unwrap_or(384);
        ensure!(
            (3..=3600).contains(&hold_time)
                && (1..=5_000_000).contains(&max_prefixes)
                && (1..=2048).contains(&mib),
            "invalid BGP resource limits"
        );
        ensure!(
            self.blackhole_communities.len() <= 64,
            "too many BGP blackhole communities"
        );
        let mut blackhole_communities = Vec::new();
        for item in &self.blackhole_communities {
            let (a, b) = item
                .split_once(':')
                .ok_or_else(|| anyhow::anyhow!("invalid BGP community"))?;
            blackhole_communities
                .push((u32::from(a.parse::<u16>()?) << 16) | u32::from(b.parse::<u16>()?));
        }
        Ok(Settings {
            listen: self.listen.clone(),
            local_as: self.local_as,
            router_id: self.router_id,
            neighbors,
            max_rib_bytes: mib << 20,
            max_prefixes,
            hold_time,
            blackhole_communities,
        })
    }

    pub fn start(&self, store: &Store, cancel: CancellationToken) -> Result<()> {
        let server = receiver::Server::bind(self.checked()?)?;
        ensure!(
            store.bgp.set(server.view.clone()).is_ok(),
            "BGP already configured"
        );
        server.run(cancel);
        Ok(())
    }
}

// Mounted beneath the same native-only guard as readiness and metrics.
pub fn router(store: Arc<Store>) -> Router {
    if store.bgp.get().is_none() {
        return Router::new();
    }
    Router::new()
        .route("/v1/bgp/status", get(status))
        .route("/v1/bgp/routes", get(routes))
        .with_state(store)
}

fn collector(store: &Store) -> Result<&BgpView, StatusCode> {
    store.bgp.get().ok_or(StatusCode::NOT_FOUND)
}
async fn status(State(store): State<Arc<Store>>) -> Result<Json<Value>, StatusCode> {
    let (sessions, bytes) = {
        let rib = collector(&store)?
            .try_read()
            .ok_or(StatusCode::SERVICE_UNAVAILABLE)?;
        (rib.sessions(), rib.bytes())
    };
    let rows = sessions
        .into_iter()
        .map(|s| {
            json!({
                "session":s.name,"state":s.state.name(),"prefixes":s.prefixes,
                "updates":s.updates,"since_ms":s.since_ms,
            })
        })
        .collect::<Vec<_>>();
    Ok(Json(json!({"sessions":rows,"estimated_bytes":bytes})))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Search {
    asn: Option<u32>,
    prefix: Option<String>,
    limit: Option<usize>,
}

// Only the unambiguous pair next to the origin. Skip prepends. Never guess
// adjacency across an AS_SET, or infer a direction for an entire AS path.
pub(crate) fn adjacent(path: &[Segment], origin: u32) -> Option<u32> {
    for segment in path.iter().rev() {
        let Segment::Seq(seq) = segment else {
            return None;
        };
        if let Some(&other) = seq.iter().rev().find(|&&n| n != origin) {
            return Some(other);
        }
    }
    None
}

async fn routes(
    State(store): State<Arc<Store>>,
    Query(q): Query<Search>,
) -> Result<Json<Value>, StatusCode> {
    let limit = q.limit.unwrap_or(50);
    if !(1..=100).contains(&limit) {
        return Err(StatusCode::BAD_REQUEST);
    }
    let (mut selected, total) = {
        let rib = collector(&store)?
            .try_read()
            .ok_or(StatusCode::SERVICE_UNAVAILABLE)?;
        match (q.asn, q.prefix) {
            (Some(asn), None) if asn > 0 => rib.by_origin(asn, limit),
            (None, Some(prefix)) if prefix.len() <= 50 => {
                let p = Prefix::parse(&prefix).ok_or(StatusCode::BAD_REQUEST)?;
                let rows = rib.exact(&p);
                let count = rows.len();
                (rows, count)
            }
            _ => return Err(StatusCode::BAD_REQUEST),
        }
    };
    selected.truncate(limit);
    let snapshot = store.current_rpki();
    let items = selected
        .into_iter()
        .map(|row| {
            let prefix = row.prefix.to_string();
            let rpki = row
                .origin
                .and_then(|origin| snapshot.as_ref()?.status(&prefix, origin));
            let neighbor = row.origin.and_then(|origin| adjacent(&row.path.0, origin));
            let authorized =
                neighbor.and_then(|n| snapshot.as_ref()?.provider_authorized(row.origin?, n));
            let path = row
                .path
                .0
                .iter()
                .map(|s| match s {
                    Segment::Seq(ns) => json!({"sequence":ns}),
                    Segment::Set(ns) => json!({"set":ns}),
                })
                .collect::<Vec<_>>();
            json!({"session":row.session,"prefix":prefix,"origin":row.origin,"path":path,
               "rpki_status":rpki,"adjacent_as":neighbor,"listed_provider":authorized})
        })
        .collect::<Vec<_>>();
    Ok(Json(
        json!({"total":total,"truncated":items.len()<total,"routes":items,
                    "rpki_available":snapshot.is_some()}),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn adjacency_preserves_uncertainty() {
        assert_eq!(adjacent(&[Segment::Seq(vec![1, 2, 4, 4])], 4), Some(2));
        assert_eq!(
            adjacent(
                &[
                    Segment::Seq(vec![1]),
                    Segment::Set(vec![2, 3]),
                    Segment::Seq(vec![4, 4])
                ],
                4
            ),
            None
        );
        assert_eq!(adjacent(&[Segment::Seq(vec![4])], 4), None);
    }
    #[test]
    fn refuse_ambiguous_neighbors_and_invalid_budgets() -> Result<()> {
        let mut cfg: Config = toml::from_str(
            r#"
      listen=["127.0.0.1:1179"]
      local_as=64496
      router_id="192.0.2.1"
      blackhole_communities=["64496:99"]
      [[neighbors]]
      name="lab"
      address="127.0.0.1"
      remote_as=64497
    "#,
        )?;
        assert_eq!(cfg.checked()?.blackhole_communities, [(64496 << 16) + 99]);
        cfg.max_rib_mib = Some(0);
        assert!(cfg.checked().is_err());
        cfg.max_rib_mib = None;
        cfg.neighbors.push(Neighbor {
            name: "peer".into(),
            address: "::ffff:127.0.0.1".parse()?,
            remote_as: 64498,
        });
        assert!(cfg.checked().is_err());
        Ok(())
    }
}
