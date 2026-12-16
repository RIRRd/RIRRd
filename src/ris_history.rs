//! Verify a bounded RIS Live capture against its raw messages. This CLI never
//! opens a peer, changes the live RIB or installs public collector data.
use crate::bgp::wire::{self, Message, Segment};
use anyhow::{Context, Result, ensure};
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeSet,
    fs::File,
    io::{BufRead, BufReader, Read},
    net::IpAddr,
    path::PathBuf,
};

#[derive(clap::Args)]
pub(crate) struct Args {
    #[arg(long)]
    file: PathBuf,
    #[arg(long)]
    sha256: String,
    /// Limit the returned event history to this exact prefix.
    #[arg(long)]
    prefix: Option<String>,
    #[arg(long,default_value_t=100,value_parser=clap::value_parser!(u32).range(1..=1000))]
    limit: u32,
}
#[derive(Deserialize)]
struct Envelope {
    #[serde(rename = "type")]
    kind: String,
    data: Event,
}
#[derive(Deserialize)]
struct Event {
    #[serde(rename = "type")]
    kind: String,
    host: String,
    id: String,
    peer: IpAddr,
    peer_asn: String,
    timestamp: f64,
    raw: String,
    path: Vec<Value>,
    withdrawals: Vec<String>,
    announcements: Vec<Announcement>,
}
#[derive(Deserialize)]
struct Announcement {
    prefixes: Vec<String>,
}

fn check(row: &Event) -> Result<wire::Update> {
    let raw = &row.raw;
    ensure!(
        raw.len() <= 2 * wire::MAX_MSG_LEN
            && raw.len().is_multiple_of(2)
            && raw.bytes().all(|b| b.is_ascii_hexdigit()),
        "bad RIS wire hex"
    );
    let bytes = (0..raw.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&raw[i..i + 2], 16))
        .collect::<Result<Vec<_>, _>>()?;
    // A collector can have legacy and AS4-capable peers. The envelope
    // does not include the OPEN. Require an exact path and NLRI match.
    for as4 in [true, false] {
        if let Ok(Message::Update(update)) = wire::decode(&bytes, as4)
            && !update.treat_as_withdraw
            && matches_event(row, &update)?
        {
            return Ok(update);
        }
    }
    anyhow::bail!("RIS UPDATE invalid or wire metadata mismatch")
}
fn matches_event(row: &Event, update: &wire::Update) -> Result<bool> {
    let mut hops = vec![];
    if let Some(path) = &update.path {
        for segment in &path.0 {
            match segment {
                Segment::Seq(seq) => hops.extend(seq.iter().copied().map(Value::from)),
                Segment::Set(set) => hops.push(json!(set)),
            }
        }
    }
    let parse = |s: &String| crate::network_prefix::Prefix::parse(s).context("invalid RIS prefix");
    let announced = row
        .announcements
        .iter()
        .flat_map(|a| a.prefixes.iter())
        .map(parse)
        .collect::<Result<Vec<_>>>()?;
    let withdrawn = row
        .withdrawals
        .iter()
        .map(parse)
        .collect::<Result<Vec<_>>>()?;
    Ok(announced == update.announced && withdrawn == update.withdrawn && row.path == hops)
}

pub(crate) fn inspect(args: Args, cfg: Option<&crate::rpki::Config>) -> Result<Value> {
    ensure!(
        args.sha256.len() == 64 && args.sha256.bytes().all(|b| b.is_ascii_hexdigit()),
        "expected SHA-256"
    );
    if let Some(prefix) = &args.prefix {
        ensure!(
            crate::network_prefix::Prefix::parse(prefix).is_some_and(|p| p.to_string() == *prefix),
            "use canonical prefix"
        )
    }
    let file = File::open(args.file)?;
    const MAX: u64 = 128 * 1024 * 1024;
    let meta = file.metadata()?;
    ensure!(
        meta.is_file() && meta.len() <= MAX,
        "expected a bounded regular capture"
    );
    let mut input = BufReader::new(file.take(MAX + 1));
    let mut digest = Sha256::new();
    let snapshot = cfg.map(crate::rpki::read_snapshot).transpose()?;
    let mut bytes = 0;
    let mut event_count = 0u64;
    let mut peer_ids = BTreeSet::new();
    let mut collectors = BTreeSet::new();
    let mut announcements = 0u64;
    let mut withdrawals = 0u64;
    let mut listed = 0;
    let mut unlisted = 0;
    let mut unknown = 0;
    let mut history = std::collections::VecDeque::<Value>::new();
    let mut matched = 0u64;
    let mut line = vec![];
    loop {
        line.clear();
        let n = input
            .by_ref()
            .take(1024 * 1024)
            .read_until(b'\n', &mut line)?;
        if n == 0 {
            break;
        }
        bytes += n as u64;
        ensure!(
            line.ends_with(b"\n") && bytes <= MAX && event_count < 100000,
            "invalid capture framing or size"
        );
        digest.update(&line);
        let event: Envelope = serde_json::from_slice(&line)
            .map_err(|_| anyhow::anyhow!("invalid RIS JSON at event {}", event_count + 1))?;
        let e = event.data;
        let peer_asn = e.peer_asn.parse::<u32>()?;
        ensure!(
            event.kind == "ris_message"
                && e.kind == "UPDATE"
                && e.timestamp > 0.0
                && peer_asn != 0
                && e.id.len() <= 128
                && !e.id.is_empty()
                && e.id.is_ascii()
                && e.host
                    .strip_prefix("rrc")
                    .and_then(|s| s.strip_suffix(".ripe.net"))
                    .is_some_and(|v| v.len() == 2 && v.bytes().all(|b| b.is_ascii_digit())),
            "invalid collector metadata"
        );
        let update =
            check(&e).with_context(|| format!("checking RIS event {}", event_count + 1))?;
        collectors.insert(e.host.clone());
        peer_ids.insert((e.host.clone(), e.peer, peer_asn));
        event_count += 1;
        let path_origin = update.path.as_ref().and_then(|p| p.origin());
        let next =
            path_origin.and_then(|origin| crate::bgp::adjacent(&update.path.as_ref()?.0, origin));
        for (withdraw, list) in [(true, &update.withdrawn), (false, &update.announced)] {
            for p in list {
                let origin = (!withdraw).then_some(path_origin).flatten();
                let adjacent = origin.and(next);
                let provider =
                    origin.and_then(|asn| snapshot.as_ref()?.provider_authorized(asn, adjacent?));
                if withdraw {
                    withdrawals += 1
                } else {
                    announcements += 1;
                    match provider {
                        Some(true) => listed += 1,
                        Some(false) => unlisted += 1,
                        None => unknown += 1,
                    }
                }
                if args.prefix.as_ref().is_some_and(|q| p.to_string() != *q) {
                    continue;
                }
                matched += 1;
                if history.len() == args.limit as usize {
                    history.pop_front();
                }
                let validation =
                    origin.and_then(|asn| snapshot.as_ref()?.status(&p.to_string(), asn));
                history.push_back(json!({"collector":e.host,"id":e.id,"record":event_count,"peer":e.peer,
                    "peer_asn":peer_asn,"timestamp":e.timestamp,"action":if withdraw{"withdraw"}else{"announce"},
                    "prefix":p.to_string(),"origin":origin,"path":if withdraw{&[][..]}else{&e.path[..]},
                    "rpki_status":validation,"adjacent_as":adjacent,"listed_provider":provider}));
            }
        }
    }
    use std::fmt::Write as _;
    let mut actual = String::with_capacity(64);
    for b in digest.finalize() {
        write!(&mut actual, "{b:02x}")?;
    }
    ensure!(
        event_count > 0 && args.sha256.eq_ignore_ascii_case(&actual),
        "empty capture or capture digest mismatch"
    );
    ensure!(
        snapshot.as_ref().is_none_or(|s| s.current()),
        "RPKI publication expired during inspection"
    );
    Ok(
        json!({"sha256":actual,"events":event_count,"peer_count":peer_ids.len(),"collectors":collectors,
        "announced":announcements,"withdrawn":withdrawals,"adjacency":{"listed":listed,"not_listed":unlisted,"unknown":unknown},
        "validation_generated":snapshot.as_ref().map(|s|s.report()["generated"].clone()),
        "matched":matched,"truncated":matched>args.limit as u64,"history":history}),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    const WITHDRAWAL: &str = r#"{"type":"ris_message","data":{"timestamp":1750000000.0,"peer":"2001:db8::1","peer_asn":"64496","id":"fixture-1","host":"rrc00.ripe.net","type":"UPDATE","path":[],"announcements":[],"withdrawals":["2001:db8:0:0:0:0:0:0/33"],"raw":"FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF0024020000000D900F00090002012120010DB800"}}
"#;

    fn run(body: &str, expected: &str) -> Result<Value> {
        let mut file = tempfile::NamedTempFile::new()?;
        file.write_all(body.as_bytes())?;
        inspect(
            Args {
                file: file.path().to_owned(),
                sha256: Sha256::digest(expected)
                    .iter()
                    .map(|b| format!("{b:02x}"))
                    .collect(),
                limit: 1,
                prefix: Some("2001:db8::/33".into()),
            },
            None,
        )
    }
    #[test]
    fn verifies_collector_framing_wire_prefix_and_capture_digest() -> Result<()> {
        let body = WITHDRAWAL.repeat(2);
        let r = run(&body, &body)?;
        assert_eq!(r["withdrawn"], 2);
        assert_eq!(r["matched"], 2);
        assert_eq!(r["truncated"], true);
        assert_eq!(r["history"][0]["action"], "withdraw");
        assert!(r["history"][0]["origin"].is_null());
        assert_eq!(r["history"][0]["record"], 2);
        assert!(run(WITHDRAWAL, "wrong").is_err());
        for bad in [
            "".to_string(),
            WITHDRAWAL.replace("/33", "/32"),
            WITHDRAWAL.replace("rrc00.", "other."),
            WITHDRAWAL.replace("1750000000", "-1"),
            WITHDRAWAL.replace("[],", "[42],"),
            WITHDRAWAL.replace("FFFFFFFF", "GGGGGGGG"),
            WITHDRAWAL.trim_end().to_string(),
        ] {
            assert!(run(&bad, &bad).is_err());
        }
        Ok(())
    }
    #[test]
    fn verifies_dual_asn_widths_against_independent_mp_reach_frames() -> Result<()> {
        // Fixed network-order UPDATE bytes, independent of the live sender.
        let mut body = String::new();
        for (origin, raw) in [
            (
                64496u32,
                "ffffffffffffffffffffffffffffffff0042020000002b400101004002060202fbf1fbf0800e1b0002011020010db8000000000000000000000002002120010db800",
            ),
            (
                70000,
                "ffffffffffffffffffffffffffffffff0046020000002f4001010040020a02020000fbf100011170800e1b0002011020010db8000000000000000000000002002120010db800",
            ),
        ] {
            let mut event: Value = serde_json::from_str(WITHDRAWAL)?;
            let metadata = &mut event["data"];
            metadata["path"] = json!([64497, origin]);
            metadata["withdrawals"] = json!([]);
            metadata["announcements"] = json!([{"prefixes":["2001:db8::/33"]}]);
            metadata["raw"] = json!(raw);
            body.push_str(&event.to_string());
            body.push('\n');
        }
        let report = run(&body, &body)?;
        assert_eq!(report["announced"], 2);
        assert_eq!(report["history"][0]["origin"], 70000);
        assert_eq!(report["history"][0]["adjacent_as"], 64497);
        for bad in [
            body.replace("70000", "70001"),
            body.replace("2001:db8::/33", "2001:db8::/32"),
            body.replace("40010100", "40010103"),
        ] {
            assert!(run(&bad, &bad).is_err());
        }
        Ok(())
    }

    #[test]
    fn skip_prepends_but_never_infer_a_neighbor_across_sets() {
        assert_eq!(
            crate::bgp::adjacent(&[Segment::Seq(vec![64496, 64497, 64497])], 64497),
            Some(64496)
        );
        assert_eq!(
            crate::bgp::adjacent(
                &[Segment::Set(vec![64498, 64496]), Segment::Seq(vec![64497])],
                64497
            ),
            None
        );
    }
}
