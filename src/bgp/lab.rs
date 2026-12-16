//! Synthetic wire fixtures and loopback-only passive-session tests.
use super::{
    Neighbor, Settings,
    receiver::Server,
    view::BgpView,
    wire::{self, Message, Segment, Update},
};
use crate::network_prefix::Prefix;
use anyhow::Result;
use std::{net::Ipv4Addr, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
    time::{sleep, timeout},
};
use tokio_util::sync::CancellationToken;

fn settings() -> Settings {
    Settings {
        listen: vec!["127.0.0.1:0".parse().unwrap()],
        local_as: 70_000,
        router_id: Ipv4Addr::new(192, 0, 2, 1),
        neighbors: vec![Neighbor {
            name: "local".into(),
            address: Ipv4Addr::LOCALHOST.into(),
            remote_as: 64497,
        }],
        hold_time: 90,
        max_prefixes: 8,
        max_rib_bytes: 1 << 20,
        blackhole_communities: vec![64497 << 16 | 666],
    }
}

fn bytes(s: &str) -> Vec<u8> {
    let s = s.replace(' ', "");
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn msg(attrs: &str, announced: &str) -> Vec<u8> {
    let fields = bytes(attrs);
    let mut body = vec![0, 0];
    body.extend((fields.len() as u16).to_be_bytes());
    body.extend(fields);
    body.extend(bytes(announced));
    wire::frame(2, &body)
}

fn parse(frame: &[u8], four: bool) -> Update {
    let Message::Update(u) = wire::decode(frame, four).unwrap() else {
        panic!()
    };
    u
}

const BASIC: &str = "40010100 400206 0202 fbf1 fbf0 400304 c0000202";
const MP: &str = "800e1c 00020110 20010db8000000000000000000000002 00 3020010db80001 40010100 40020a 0202 0000fbf1 00011170";

#[test]
fn checked_framing_open_and_capabilities() {
    let frame = wire::hello(70000, Ipv4Addr::new(192, 0, 2, 1), 90);
    assert_eq!(&frame[20..22], &23456u16.to_be_bytes());
    let Message::Open(peer) = wire::decode(&frame, false).unwrap() else {
        panic!()
    };
    assert_eq!(
        (peer.asn, peer.hold, peer.four_octet, peer.ipv6),
        (70000, 90, true, true)
    );
    for n in 0..frame.len() {
        assert!(wire::decode(&frame[..n], false).is_err());
    }
    for (pos, val) in [
        (0, 0),
        (18, 9),
        (19, 3),
        (23, 1),
        (28, 19),
        (29, 8),
        (30, 50),
        (32, 8),
    ] {
        let mut bad = frame.clone();
        bad[pos] = val;
        assert!(wire::decode(&bad, false).is_err(), "{pos}");
    }
    let mut oversized = wire::frame(2, &vec![0; wire::MAX_MSG_LEN]);
    assert!(wire::decode(&oversized, false).is_err());
    oversized.truncate(4096);
    assert!(wire::decode(&oversized, false).is_err());
    assert!(wire::decode(&wire::frame(4, &[0]), false).is_err());
    assert!(wire::decode(&wire::frame(3, &[0]), false).is_err());
    assert!(matches!(
        wire::decode(&wire::frame(3, &[6, 0]), false),
        Ok(Message::Notification)
    ));
}

#[test]
fn as4_reconstruction_sets_and_legacy_aggregation() {
    let suffix = "c01106 0201 00011170";
    let base = "40010100 40020e 0201 fbf1 0102 fbf0 fbf2 0201 5ba0 400304 c0000202";
    let u = parse(&msg(&format!("{base} {suffix}"), "18c00002"), false);
    assert!(!u.treat_as_withdraw);
    let path = u.path.unwrap();
    assert_eq!(
        path.0,
        [
            Segment::Seq(vec![64497]),
            Segment::Set(vec![64496, 64498]),
            Segment::Seq(vec![70000])
        ]
    );
    assert_eq!(path.origin(), Some(70000));
    assert_eq!(super::adjacent(&path.0, 70000), None);
    let aggregate = "c00706 fbf1 c0000201 c01208 00011170 c0000201";
    let u = parse(
        &msg(&format!("{base} {suffix} {aggregate}"), "18c00002"),
        false,
    );
    assert_eq!(u.path.unwrap().origin(), Some(23456));
    let longer = "c0110e 0203 00011170 00011171 00011172";
    let u = parse(&msg(&format!("{BASIC} {longer}"), "18c00002"), false);
    assert_eq!(u.path.unwrap().origin(), Some(64496));
    let u = parse(
        &msg(&BASIC.replace("0202 fbf1", "0102 fbf1"), "18c00002"),
        false,
    );
    assert_eq!(u.path.unwrap().origin(), None);
}

#[test]
fn dual_stack_prefix_bits_extended_attributes_and_end_of_rib() {
    let v4 = parse(&msg(BASIC, "00 19c00002ff"), false);
    assert_eq!(v4.announced[0].to_string(), "0.0.0.0/0");
    assert_eq!(v4.announced[1].to_string(), "192.0.2.128/25");
    let v6 = parse(&msg(MP, ""), true);
    assert!(v6.ipv6 && !v6.treat_as_withdraw);
    assert_eq!(v6.announced[0].to_string(), "2001:db8:1::/48");
    assert_eq!(v6.path.unwrap().origin(), Some(70000));
    let gone = parse(&msg("900f000a 000201 3020010db80001", ""), true);
    assert_eq!(gone.withdrawn, v6.announced);
    for eor in ["", "800f03 000201"] {
        let u = parse(&msg(eor, ""), true);
        assert!(u.withdrawn.is_empty() && u.announced.is_empty() && !u.treat_as_withdraw);
    }
}

#[test]
fn distinguish_bad_attributes_from_unrecoverable_nlri() {
    for attrs in [
        BASIC.replace("40010100", ""),
        BASIC.replace("40010100", "40010103"),
        BASIC.replace("400206", "800206"),
        BASIC.replace("0202", "0203"),
        BASIC.replace("fbf0", "0000"),
        BASIC.replace("400304 c0000202", ""),
        format!("{BASIC} c00803 010203"),
    ] {
        let u = parse(&msg(&attrs, "18c00002"), false);
        assert!(u.treat_as_withdraw && u.announced.len() == 1, "{attrs}");
    }
    for frame in [
        msg(BASIC, "21c000020000"),
        msg(BASIC, "18c0"),
        msg("40010900", ""),
        msg("800f04 00020181", ""),
        msg("900f001b 000201", ""),
        msg("800f03 000201 800f03 000201", ""),
        msg("800e04 00020110", ""),
    ] {
        assert!(wire::decode(&frame, false).is_err());
    }
}

#[test]
fn withdrawal_filter_replacement_and_collision_cleanup() -> Result<()> {
    let mut cfg = settings();
    cfg.neighbors.push(Neighbor {
        name: "second".into(),
        address: Ipv4Addr::new(127, 0, 0, 2).into(),
        remote_as: 64498,
    });
    let view = BgpView::new(&cfg);
    let a = view.reserve(0).unwrap();
    assert!(view.reserve(0).is_none());
    let b = view.reserve(1).unwrap();
    let key = Prefix::parse("192.0.2.0/24").unwrap();
    a.apply(parse(&msg(BASIC, "18c00002 18c00003"), false), &cfg)?;
    b.apply(parse(&msg(BASIC, "18c00002"), false), &cfg)?;
    {
        let read = view.try_read().unwrap();
        let (rows, total) = read.by_origin(64496, 1);
        assert_eq!((rows.len(), total), (1, 3));
        assert_eq!(read.exact(&key).len(), 2);
    }
    drop(b);
    let base = view.try_read().unwrap().bytes();
    for marker in ["ffff029a", "fbf1029a"] {
        let filter = format!("{BASIC} c00804 {marker}");
        a.apply(parse(&msg(&filter, "18c00002"), false), &cfg)?;
        assert!(view.try_read().unwrap().exact(&key).is_empty());
        a.apply(parse(&msg(BASIC, "18c00002"), false), &cfg)?;
        assert_eq!(view.try_read().unwrap().bytes(), base);
    }
    a.apply(
        parse(&msg(&BASIC.replace("fbf0", "fbf2"), "18c00002"), false),
        &cfg,
    )?;
    assert_eq!(view.try_read().unwrap().by_origin(64496, 50).1, 1);
    assert_eq!(view.try_read().unwrap().by_origin(64498, 50).1, 1);
    a.apply(parse(&msg("", "18c00002"), false), &cfg)?;
    assert!(view.try_read().unwrap().exact(&key).is_empty());
    a.apply(
        parse(&wire::frame(2, &bytes("0004 18c00003 0000")), false),
        &cfg,
    )?;
    assert_eq!(view.try_read().unwrap().bytes(), 0);
    Ok(())
}

#[test]
fn resource_ceiling_clears_only_offending_session() -> Result<()> {
    let mut cfg = settings();
    cfg.neighbors.push(Neighbor {
        name: "other".into(),
        address: Ipv4Addr::new(127, 0, 0, 2).into(),
        remote_as: 65501,
    });
    let view = BgpView::new(&cfg);
    let good = view.reserve(0).unwrap();
    good.apply(parse(&msg(BASIC, "18c00002"), false), &cfg)?;
    let before = view.try_read().unwrap().bytes();
    for oversized in [false, true] {
        let limited = view.reserve(1).unwrap();
        cfg.max_prefixes = if oversized { 4 } else { 1 };
        cfg.max_rib_bytes = if oversized { before * 2 - 1 } else { 1 << 20 };
        assert!(
            limited
                .apply(parse(&msg(BASIC, "18c00003 18c00004"), false), &cfg)
                .is_err()
        );
        let rib = view.try_read().unwrap();
        assert_eq!(rib.bytes(), before);
        assert_eq!(rib.by_origin(64496, 8).1, 1);
    }
    drop(good);
    assert_eq!(view.try_read().unwrap().bytes(), 0);
    Ok(())
}

async fn read(sock: &mut TcpStream) -> Result<Vec<u8>> {
    let mut frame = vec![0u8; wire::HEADER];
    sock.read_exact(&mut frame).await?;
    let size = wire::length(&frame)?;
    frame.resize(size, 0);
    sock.read_exact(&mut frame[wire::HEADER..]).await?;
    Ok(frame)
}

async fn wait_state(view: &BgpView, expected: &str, count: usize) -> Result<()> {
    timeout(Duration::from_secs(3), async {
        loop {
            if let Some(rib) = view.try_read() {
                let s = &rib.sessions()[0];
                if s.state.name() == expected && s.prefixes == count {
                    break;
                }
            }
            sleep(Duration::from_millis(5)).await;
        }
    })
    .await?;
    Ok(())
}

#[tokio::test]
async fn passive_session_as4_duplicate_shutdown_and_wrong_as() -> Result<()> {
    timeout(Duration::from_secs(8), async {
        let stop = CancellationToken::new();
        let server = Server::bind(settings())?;
        let (addr, view) = (server.address(), server.view.clone());
        server.run(stop.clone());
        let mut wrong = TcpStream::connect(addr).await?;
        assert_eq!(read(&mut wrong).await?[18], 1);
        wrong
            .write_all(&wire::hello(64500, Ipv4Addr::LOCALHOST, 60))
            .await?;
        assert_eq!(&read(&mut wrong).await?[19..], &[2, 2]);
        wait_state(&view, "idle", 0).await?;
        let mut sock = TcpStream::connect(addr).await?;
        let Message::Open(peer) = wire::decode(&read(&mut sock).await?, false)? else {
            panic!()
        };
        assert_eq!(peer.asn, 70000);
        sock.write_all(&wire::hello(64497, Ipv4Addr::LOCALHOST, 30))
            .await?;
        assert_eq!(read(&mut sock).await?, wire::frame(4, &[]));
        sock.write_all(&wire::frame(4, &[])).await?;
        sock.write_all(&msg(MP, "")).await?;
        wait_state(&view, "established", 1).await?;
        assert_eq!(view.try_read().unwrap().by_origin(70000, 1).1, 1);
        let mut collision = TcpStream::connect(addr).await?;
        assert!(read(&mut collision).await.is_err());
        assert_eq!(view.try_read().unwrap().by_origin(70000, 1).1, 1);
        sock.write_all(&msg("800f0a 000201 3020010db80001", ""))
            .await?;
        wait_state(&view, "established", 0).await?;
        sock.write_all(&msg(MP, "")).await?;
        wait_state(&view, "established", 1).await?;
        stop.cancel();
        wait_state(&view, "idle", 0).await?;
        assert!(read(&mut sock).await.is_err());
        assert_eq!(view.try_read().unwrap().bytes(), 0);
        assert!(TcpStream::connect(addr).await.is_err());
        Ok::<_, anyhow::Error>(())
    })
    .await?
}

#[tokio::test]
async fn non_peer_is_refused_before_open() -> Result<()> {
    let mut cfg = settings();
    cfg.neighbors[0].address = Ipv4Addr::new(192, 0, 2, 1).into();
    let server = Server::bind(cfg)?;
    let (addr, view) = (server.address(), server.view.clone());
    let stop = CancellationToken::new();
    server.run(stop.clone());
    let mut rejected = TcpStream::connect(addr).await?;
    assert!(
        timeout(Duration::from_secs(2), read(&mut rejected))
            .await?
            .is_err()
    );
    wait_state(&view, "idle", 0).await?;
    stop.cancel();
    Ok(())
}

#[tokio::test]
async fn partial_frame_does_not_reset_hold_or_stop_keepalives() -> Result<()> {
    timeout(Duration::from_secs(8), async {
        let server = Server::bind(settings())?;
        let (addr, view) = (server.address(), server.view.clone());
        let stop = CancellationToken::new();
        server.run(stop.clone());
        let mut sock = TcpStream::connect(addr).await?;
        read(&mut sock).await?;
        sock.write_all(&wire::hello(64497, Ipv4Addr::LOCALHOST, 3))
            .await?;
        read(&mut sock).await?;
        sock.write_all(&wire::frame(4, &[])).await?;
        let packet = msg(MP, "");
        sock.write_all(&packet[..20]).await?;
        assert_eq!(read(&mut sock).await?[18], 4);
        sock.write_all(&packet[20..]).await?;
        wait_state(&view, "established", 1).await?;
        sock.write_all(&packet[..20]).await?;
        loop {
            let response = read(&mut sock).await?;
            if response[18] == 3 {
                assert_eq!(&response[19..], &[4, 0]);
                break;
            }
            assert_eq!(response[18], 4);
        }
        wait_state(&view, "idle", 0).await?;
        stop.cancel();
        Ok::<_, anyhow::Error>(())
    })
    .await?
}
