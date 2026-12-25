use super::*;

#[test]
#[ignore = "requires RIRRD_BENCH_EXPORT"]
fn frozen_export() -> Result<()> {
    use std::{hint::black_box, time::Instant};
    let path = std::env::var_os("RIRRD_BENCH_EXPORT").context("set RIRRD_BENCH_EXPORT")?;
    let bytes = read_bounded(Path::new(&path), MAX_EXPORT)?;
    let start = Instant::now();
    let export = load_export(&bytes, None, 0)?;
    drop(bytes);
    let decoded = start.elapsed();
    let view = Snapshot::build(export, 10800)?;
    let indexed = start.elapsed();
    ensure!(view.vrps > 0, "empty workload");
    let mut hits = 0;
    let n = 500_000;
    let mut seed = 17u64;
    let start = Instant::now();
    for i in 0..n {
        seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1);
        let (asn, family, b, r) = view.origins[(seed >> 16) as usize % view.vrps];
        let bucket = &view.by_family[family as usize][b as usize];
        let mut p = Prefix {
            v6: family == 1,
            net: bucket.rows[r as usize].0,
            len: bucket.len,
        };
        if i % 3 == 2 {
            p.len = if p.v6 { 128 } else { 32 };
        }
        let origin = if i % 3 == 1 { asn ^ 1 } else { asn };
        hits += usize::from(black_box(view.evaluate(p, origin, None)).0 == "valid");
    }
    println!(
        "vrps={} decode_ms={} ready_ms={} queries={n} valid={hits} lookup_ms={}",
        view.vrps,
        decoded.as_millis(),
        indexed.as_millis(),
        start.elapsed().as_millis()
    );
    Ok(())
}

#[test]
fn directory_matches_full_search_at_boundaries() {
    for (v6, width) in [(false, 32u8), (true, 128)] {
        for len in [0, 1, 8, 24, width] {
            for size in [0, 1, 511, 512, 513, 2048] {
                let mut bucket = Bucket {
                    len,
                    rows: Vec::new(),
                    offsets: Vec::new(),
                    shift: 0,
                };
                // Clusters, duplicate prefixes, empty spans and both endpoints.
                for i in 0..size {
                    let key = if i % 3 == 0 {
                        0
                    } else if i % 3 == 1 {
                        65535
                    } else {
                        i * 25
                    };
                    let p = Prefix {
                        v6,
                        net: (key as u128) << (width - 16),
                        len,
                    }
                    .truncate(len);
                    bucket.rows.push((p.net, 64496, len, 0, 100));
                }
                bucket.rows.sort_unstable();
                bucket.rebuild_directory(v6);
                for key in (0..=65535u128).step_by(257) {
                    let net = Prefix {
                        v6,
                        net: key << (width - 16),
                        len,
                    }
                    .truncate(len)
                    .net;
                    let span = bucket.candidates(net);
                    assert_eq!(
                        span.start,
                        bucket.rows.partition_point(|row| row.0 < net),
                        "family={width} len={len} size={size} key={key}"
                    );
                    assert!(span.end >= bucket.rows.partition_point(|row| row.0 <= net));
                    assert!(span.end <= bucket.rows.len());
                }
            }
        }
    }
}

#[test]
fn dense_prefix_evidence_preserves_order_and_counts_authority_beyond_the_first_page() -> Result<()>
{
    let mut roas = Vec::new();
    for asn in (0..513u32).rev() {
        roas.push(json!({"prefix":"2001:db8::/32","maxLength":48,"asn":asn,"ta":"test"}));
    }
    roas.push(json!({"prefix":"2001:db8::/128","maxLength":128,"asn":1,"ta":"test"}));
    roas.push(json!({"prefix":"192.0.2.1/32","maxLength":32,"asn":2,"ta":"test"}));
    let bytes = serde_json::to_vec(&json!({"metadata":{"generated":1},"roas":roas}))?;
    let view = Snapshot::build(load_export(&bytes, None, 1)?, 300)?;
    let prefix = Prefix::parse("2001:db8::/48").unwrap();
    let result = view.explain(prefix, Some(512));
    assert_eq!(result["status"], "valid");
    assert_eq!(result["covering_count"], 513);
    assert_eq!(result["truncated"], true);
    let evidence = result["covering"].as_array().unwrap();
    assert_eq!(evidence.len(), 100);
    assert_eq!(evidence[0]["asn"], 0);
    assert_eq!(evidence[99]["asn"], 99);
    let prefix_only = view.explain(prefix, None);
    assert_eq!(prefix_only["covering"], result["covering"]);
    assert!(prefix_only.get("reason").is_none());
    assert_eq!(view.status("2001:db8::/128", 1), Some("valid"));
    assert_eq!(view.status("192.0.2.1/32", 2), Some("valid"));
    Ok(())
}

#[test]
fn expiry_reindexes_both_families_and_preserves_evidence() -> Result<()> {
    let mut rows = Vec::new();
    for i in 0..1200u32 {
        for (prefix, max) in [
            (format!("10.{}.{}.0/24", i / 256, i % 256), 25),
            (format!("2001:db8:{i:x}::/48"), 64),
        ] {
            rows.push(
                json!({"prefix":prefix,"ta":"test","asn":i+1,"maxLength":max,
                             "expires":if i%2==0 {110}else{150}}),
            );
        }
    }
    let bytes = serde_json::to_vec(&json!({"metadata":{"generated":100},"roas":rows}))?;
    let view = Snapshot::build(load_export(&bytes, None, 100)?, 100)?;
    let next = view.surviving(110, 100).unwrap();
    assert_eq!(next.vrps, 1200);
    assert_eq!(next.counts["test"], 1200);
    // Shifted locators and the direct delta match a complete rebuild.
    let rebuilt = Snapshot::build(load_export(&bytes, None, 111)?, 100)?;
    assert_eq!(next.origins, rebuilt.origins);
    assert_eq!(next.rtr_values(), rebuilt.rtr_values());
    let gone: std::collections::BTreeSet<_> = view.withdrawn(&next).into_iter().collect();
    let mut kept = view.rtr_values();
    kept.retain(|v| !gone.contains(v));
    assert_eq!((gone.len(), kept), (1200, next.rtr_values()));
    for i in 0..1200u32 {
        for key in [
            format!("10.{}.{}.128/25", i / 256, i % 256),
            format!("2001:db8:{i:x}::/64"),
        ] {
            let p = Prefix::parse(&key).unwrap();
            assert_eq!(view.evaluate(p, i + 1, None).0, "valid");
            if i % 2 == 0 {
                assert_eq!(
                    next.evaluate(p, i + 1, None),
                    ("not_found", "no_covering_roa", 0)
                );
            } else {
                let mut evidence = Vec::new();
                assert_eq!(
                    next.evaluate(p, i + 1, Some(&mut evidence)),
                    ("valid", "authorized", 1)
                );
                assert_eq!(evidence[0]["asn"], i + 1);
                assert_eq!(next.evaluate(p, 0, None).1, "invalid_asn");
                assert_eq!(
                    next.evaluate(
                        Prefix {
                            len: p.len + 1,
                            ..p
                        },
                        i + 1,
                        None
                    )
                    .1,
                    "invalid_length"
                );
            }
        }
    }
    Ok(())
}

#[test]
fn status_checks_specifics_first_and_agrees_with_ordered_evidence() -> Result<()> {
    for (broad, middle, exact, child, max, outside) in [
        (
            "10.0.0.0/8",
            "10.1.0.0/16",
            "10.1.2.0/24",
            "10.1.2.0/25",
            24,
            "11.0.0.0/8",
        ),
        (
            "2001:db8::/32",
            "2001:db8:100::/40",
            "2001:db8:123::/48",
            "2001:db8:123::/49",
            48,
            "2001:db9::/32",
        ),
    ] {
        let roas = [(broad, 64496), (middle, 0), (exact, 64497)]
            .map(|(prefix, asn)| json!({"prefix":prefix,"maxLength":max,"asn":asn,"ta":"test"}));
        let bytes = serde_json::to_vec(&json!({"metadata":{"generated":1},"roas":roas}))?;
        let view = Snapshot::build(load_export(&bytes, None, 1)?, 300)?;
        for (key, asn, state, reason, visited, total) in [
            (exact, 64497, "valid", "authorized", 1, 3),
            (exact, 64496, "valid", "authorized", 3, 3),
            (exact, 0, "invalid", "invalid_asn", 3, 3),
            (middle, 64497, "invalid", "invalid_asn", 2, 2),
            (child, 64497, "invalid", "invalid_length", 3, 3),
            (outside, 64497, "not_found", "no_covering_roa", 0, 0),
        ] {
            let p = Prefix::parse(key).unwrap();
            let mut evidence = Vec::new();
            let full = view.evaluate(p, asn, Some(&mut evidence));
            assert_eq!(full, (state, reason, total));
            assert_eq!(view.evaluate(p, asn, None), (state, reason, visited));
            let order: Vec<_> = evidence
                .iter()
                .map(|row| row["prefix"].as_str().unwrap())
                .collect();
            assert_eq!(order, [broad, middle, exact][..total]);
        }
    }
    Ok(())
}

#[test]
fn escaped_strings_share_names_and_bad_tail_fails() -> Result<()> {
    let bytes = br#"{"metadata":{"generated":1},"roas":[
      {"prefix":"::\/0","ta":"t\u0061","asn":"AS0","maxLength":128},
      {"prefix":"0.0.0.0/0","ta":"ta","asn":4294967295,"maxLength":32}]}"#;
    let data = load_export(bytes, None, 1)?;
    assert!(Arc::ptr_eq(
        &data.roas[0].trust_anchor,
        &data.roas[1].trust_anchor
    ));
    let view = Snapshot::build(data, 300)?;
    assert_eq!(view.status("::/0", 0), Some("invalid"));
    assert_eq!(view.status("255.255.255.255/32", u32::MAX), Some("valid"));
    let mut bad: Value = serde_json::from_slice(bytes)?;
    bad["roas"][1]["maxLength"] = json!(33);
    assert!(load_export(&serde_json::to_vec(&bad)?, None, 1).is_err());
    Ok(())
}

#[test]
fn withdrawals_ignore_payloads_with_a_surviving_duplicate() -> Result<()> {
    let row = |prefix: &str, ta: &str, end: i64| json!({"prefix":prefix,"asn":1,"maxLength":32,"ta":ta,"expires":end});
    let data = json!({"metadata":{"generated":100},"roas":[
        row("192.0.2.0/24", "a", 110), row("192.0.2.0/24", "b", 150),
        row("198.51.100.0/24", "a", 110), row("198.51.100.0/24", "b", 110),
        row("10.0.0.0/8", "a", 110), row("172.16.0.0/12", "a", 150)]});
    let view = Snapshot::build(load_export(data.to_string().as_bytes(), None, 101)?, 100)?;
    let next = view.surviving(110, 100).unwrap();
    let gone: Vec<_> = view
        .withdrawn(&next)
        .iter()
        .map(|v| v.prefix.to_string())
        .collect();
    assert_eq!(gone, ["10.0.0.0/8", "198.51.100.0/24"]);
    // Untouched prefix lengths are shared, not copied.
    assert!(Arc::ptr_eq(&view.by_family[0][1], &next.by_family[0][0]));
    Ok(())
}
