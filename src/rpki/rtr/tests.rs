use super::*;
use std::time::Duration;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    time::timeout,
};
use tokio_util::sync::CancellationToken;

fn vrp(prefix: &str, max_len: u8, asn: u32) -> Vrp {
    Vrp {
        prefix: Prefix::parse(prefix).unwrap(),
        asn,
        max_len,
    }
}

fn ipv4(asn: u32) -> Vrp {
    vrp("192.0.2.0/24", 28, asn)
}

fn valid_until() -> Deadlines {
    let now = super::super::now();
    Deadlines {
        next: now + 300,
        limit: now + 86400,
    }
}

fn expired() -> Deadlines {
    let now = super::super::now();
    Deadlines {
        next: now,
        limit: now,
    }
}

fn current(cache: &Cache) -> Arc<Publication> {
    cache.current.borrow().clone().unwrap()
}

#[test]
fn deduplicate_and_bound_differences_including_wraparound() {
    let cache = Cache::new(Intervals::default());
    let rows = vec![ipv4(1), ipv4(1)];
    let old = Aspas::from([(5, vec![2, 1, 2, 0]), (10, vec![0])]);
    cache.update(rows.clone(), old.clone(), valid_until());
    assert_eq!(current(&cache).rows, [ipv4(1)]);
    assert_eq!(current(&cache).aspas[&5], [1, 2]);
    cache.update(rows.clone(), old.clone(), valid_until());
    assert_eq!(current(&cache).serial, 0);
    assert!(current(&cache).history.is_empty());

    cache
        .current
        .send_modify(|v| Arc::get_mut(v.as_mut().unwrap()).unwrap().serial = u32::MAX);
    cache.update(
        vec![ipv4(2)],
        Aspas::from([(5, vec![3]), (9, vec![4])]),
        valid_until(),
    );
    assert_eq!(current(&cache).serial, 0);
    assert_eq!(current(&cache).history[0].keys(), 5);
    cache.update(rows, old, valid_until());
    assert_eq!(current(&cache).serial, 1);
    assert_eq!(current(&cache).history[1].keys(), 0);
    assert_eq!(current(&cache).history[1].provider_count, 0);
    for asn in 2..=MAX_HISTORY as u32 + 8 {
        cache.update(vec![ipv4(asn)], Aspas::new(), valid_until());
    }
    assert_eq!(current(&cache).history.len(), MAX_HISTORY);
    let huge = (1..=MAX_KEYS as u32 + 2).map(ipv4).collect();
    cache.update(huge, Aspas::new(), valid_until());
    assert!(current(&cache).history.is_empty());
}

#[test]
fn fail_closed_when_expired_empty_or_corrupt_and_rotate_sessions_on_recovery() {
    let cache = Cache::new(Intervals::default());
    let rows = vec![ipv4(1)];
    cache.update(rows.clone(), Aspas::new(), valid_until());
    let initial = current(&cache);
    cache.update(rows.clone(), Aspas::new(), expired());
    assert!(cache.current.borrow().is_none());
    cache.update(rows.clone(), Aspas::new(), valid_until());
    assert_ne!(initial.seed, current(&cache).seed);
    cache.update(vec![], Aspas::from([(5, vec![1])]), valid_until());
    assert!(cache.current.borrow().is_none());
    cache.update(
        rows.clone(),
        Aspas::from([(5, (1..=wire::MAX_PROVIDERS as u32 + 1).collect())]),
        valid_until(),
    );
    assert!(cache.current.borrow().is_none());
    cache.update(
        vec![vrp("192.0.2.0/24", 33, 1)],
        Aspas::new(),
        valid_until(),
    );
    assert!(cache.current.borrow().is_none());
    cache.update(rows, Aspas::from([(5, vec![])]), valid_until());
    assert!(cache.current.borrow().is_none());
}

struct Lab {
    cache: Arc<Cache>,
    addr: String,
    cancel: CancellationToken,
}

impl Drop for Lab {
    fn drop(&mut self) {
        self.cancel.cancel();
    }
}

impl Lab {
    async fn start() -> Self {
        let cache = Cache::new(Intervals::default());
        let cancel = CancellationToken::new();
        let addr = TcpListener::bind("127.0.0.1:0")
            .await
            .unwrap()
            .local_addr()
            .unwrap()
            .to_string();
        serve(
            cache.clone(),
            std::slice::from_ref(&addr),
            64,
            16,
            cancel.clone(),
        )
        .await
        .unwrap();
        Self {
            cache,
            addr,
            cancel,
        }
    }

    async fn client(&self) -> TcpStream {
        TcpStream::connect(&self.addr).await.unwrap()
    }
}

async fn packet(client: &mut TcpStream) -> Vec<u8> {
    timeout(Duration::from_secs(2), async {
        let mut bytes = vec![0; 8];
        client.read_exact(&mut bytes).await.unwrap();
        let len = u32::from_be_bytes(bytes[4..].try_into().unwrap()) as usize;
        assert!((8..=65535).contains(&len));
        bytes.resize(len, 0);
        client.read_exact(&mut bytes[8..]).await.unwrap();
        bytes
    })
    .await
    .expect("expected a complete response")
}

async fn closed(client: &mut TcpStream) {
    let mut bytes = [0; 32];
    assert_eq!(
        timeout(Duration::from_secs(2), client.read(&mut bytes))
            .await
            .unwrap()
            .unwrap(),
        0
    );
}

fn reset(version: u8) -> [u8; 8] {
    [version, 2, 0, 0, 0, 0, 0, 8]
}

fn serial(version: u8, session: u16, n: u32) -> Vec<u8> {
    let [a, b] = session.to_be_bytes();
    let mut bytes = vec![version, 1, a, b, 0, 0, 0, 12];
    bytes.extend(n.to_be_bytes());
    bytes
}

#[tokio::test]
async fn reset_serial_and_noop_have_exact_wire_layout_for_each_version() {
    let lab = Lab::start().await;
    let ip6 = vrp("2001:db8::/32", 48, 65536);
    lab.cache.update(
        vec![ip6, ipv4(255), ipv4(255)],
        Aspas::from([(7, vec![0])]),
        valid_until(),
    );
    let view = current(&lab.cache);
    for version in 0..=2 {
        let mut client = lab.client().await;
        let session = view.session(version);
        let [a, b] = session.to_be_bytes();
        let response = [version, 3, a, b, 0, 0, 0, 8];
        client.write_all(&reset(version)).await.unwrap();
        assert_eq!(packet(&mut client).await, response);
        assert_eq!(
            packet(&mut client).await,
            [
                version, 4, 0, 0, 0, 0, 0, 20, 1, 24, 28, 0, 192, 0, 2, 0, 0, 0, 0, 255
            ]
        );
        assert_eq!(
            packet(&mut client).await,
            [
                version, 6, 0, 0, 0, 0, 0, 32, 1, 32, 48, 0, 0x20, 1, 13, 184, 0, 0, 0, 0, 0, 0, 0,
                0, 0, 0, 0, 0, 0, 1, 0, 0
            ]
        );
        if version == 2 {
            assert_eq!(
                packet(&mut client).await,
                [2, 11, 1, 0, 0, 0, 0, 16, 0, 0, 0, 7, 0, 0, 0, 0]
            );
        }
        let mut end = vec![version, 7, a, b, 0, 0, 0, 12, 0, 0, 0, 0];
        if version != 0 {
            end[7] = 24;
            end.extend([0, 0, 14, 16, 0, 0, 2, 88, 0, 0, 28, 32]);
        }
        assert_eq!(packet(&mut client).await, end);
        client
            .write_all(&serial(version, session, 0))
            .await
            .unwrap();
        assert_eq!(packet(&mut client).await, response);
        assert_eq!(packet(&mut client).await, end);
        client
            .write_all(&serial(version, session, 1))
            .await
            .unwrap();
        assert_eq!(packet(&mut client).await, [version, 8, 0, 0, 0, 0, 0, 8]);
        client
            .write_all(&serial(version, session.wrapping_add(1), 1))
            .await
            .unwrap();
        assert_eq!(&packet(&mut client).await[..4], &[version, 10, 0, 0]);
        closed(&mut client).await;
        let mut fresh = lab.client().await;
        fresh
            .write_all(&serial(version, session.wrapping_add(1), 1))
            .await
            .unwrap();
        assert_eq!(packet(&mut fresh).await, [version, 8, 0, 0, 0, 0, 0, 8]);
    }
    assert_ne!(view.session(0), view.session(1));
    assert_ne!(view.session(0), view.session(2));
    assert_ne!(view.session(1), view.session(2));
}

#[tokio::test]
async fn missed_serials_are_one_ordered_delta_with_complete_aspa_replacement() {
    let lab = Lab::start().await;
    let ip6 = vrp("2001:db8::/32", 48, 12);
    lab.cache.update(
        vec![ipv4(8), ipv4(7), ip6],
        Aspas::from([(1, vec![2]), (9, vec![4])]),
        valid_until(),
    );
    let session = current(&lab.cache).session(2);
    lab.cache.update(
        vec![ipv4(99)],
        Aspas::from([(9, vec![8]), (2, vec![123])]),
        valid_until(),
    );
    lab.cache.update(
        vec![ipv4(1), ipv4(3)],
        Aspas::from([(9, vec![5, 2]), (3, vec![0])]),
        valid_until(),
    );

    let mut client = lab.client().await;
    client.write_all(&serial(2, session, 0)).await.unwrap();
    assert_eq!(packet(&mut client).await[1], 3);
    for (kind, flag, asn) in [(4, 1, 3), (4, 1, 1), (4, 0, 7), (4, 0, 8), (6, 0, 12)] {
        let bytes = packet(&mut client).await;
        assert_eq!(
            (bytes[1], bytes[8], *bytes.last().unwrap()),
            (kind, flag, asn)
        );
    }
    assert_eq!(
        packet(&mut client).await,
        [2, 11, 1, 0, 0, 0, 0, 16, 0, 0, 0, 3, 0, 0, 0, 0]
    );
    assert_eq!(
        packet(&mut client).await,
        [2, 11, 1, 0, 0, 0, 0, 20, 0, 0, 0, 9, 0, 0, 0, 2, 0, 0, 0, 5]
    );
    assert_eq!(
        packet(&mut client).await,
        [2, 11, 0, 0, 0, 0, 0, 12, 0, 0, 0, 1]
    );
    let end = packet(&mut client).await;
    assert_eq!((end[1], end[11]), (7, 2));
}

#[tokio::test]
async fn reject_malformed_requests_negotiate_versions_and_do_not_reflect_errors() {
    let lab = Lab::start().await;
    for (frame, code) in [
        ([2, 1, 0, 0, 255, 255, 255, 255], 0),
        ([1, 2, 0, 0, 0, 0, 0, 0], 0),
        ([0, 7, 0, 0, 0, 0, 0, 8], 3),
        ([2, 88, 0, 0, 0, 0, 0, 8], 5),
    ] {
        let mut client = lab.client().await;
        client.write_all(&frame).await.unwrap();
        let error = packet(&mut client).await;
        assert_eq!(&error[..4], &[frame[0], 10, 0, code]);
        assert_eq!(&error[8..12], &[0, 0, 0, 8]);
        assert_eq!(&error[12..20], &frame);
        closed(&mut client).await;
    }
    let mut client = lab.client().await;
    client
        .write_all(&[255, 10, 0, 0, 255, 255, 255, 255])
        .await
        .unwrap();
    closed(&mut client).await;

    let mut client = lab.client().await;
    client.write_all(&reset(3)).await.unwrap();
    assert_eq!(&packet(&mut client).await[..4], &[2, 10, 0, 4]);
    client.write_all(&reset(2)).await.unwrap();
    assert_eq!(&packet(&mut client).await[..4], &[2, 10, 0, 2]);
    lab.cache.update(vec![ipv4(1)], Aspas::new(), valid_until());
    client.write_all(&reset(2)).await.unwrap();
    for kind in [3, 4, 7] {
        assert_eq!(packet(&mut client).await[1], kind);
    }
    client.write_all(&reset(1)).await.unwrap();
    assert_eq!(&packet(&mut client).await[..4], &[2, 10, 0, 8]);
    closed(&mut client).await;
}

#[tokio::test]
async fn notify_preserves_an_incomplete_query_and_shutdown_is_graceful() {
    let lab = Lab::start().await;
    let mut client = lab.client().await;
    lab.cache.update(vec![ipv4(1)], Aspas::new(), valid_until());
    client.write_all(&reset(2)).await.unwrap();
    for kind in [3, 4, 7] {
        assert_eq!(packet(&mut client).await[1], kind);
    }
    let session = current(&lab.cache).session(2);
    let query = serial(2, session, 0);
    client.write_all(&query[..10]).await.unwrap();
    tokio::task::yield_now().await;
    lab.cache.update(vec![ipv4(2)], Aspas::new(), valid_until());
    let [a, b] = session.to_be_bytes();
    assert_eq!(
        packet(&mut client).await,
        [2, 0, a, b, 0, 0, 0, 12, 0, 0, 0, 1]
    );
    // An immediate further publication is coalesced per §5.2. A query
    // still gets the newest data, even before another Notify is allowed.
    lab.cache.update(vec![ipv4(3)], Aspas::new(), valid_until());
    client.write_all(&query[10..]).await.unwrap();
    for kind in [3, 4, 4, 7] {
        let data = packet(&mut client).await;
        assert_eq!(data[1], kind);
        if kind == 7 {
            assert_eq!(data[11], 2);
        }
    }
    lab.cancel.cancel();
    assert_eq!(&packet(&mut client).await[..4], &[2, 10, 0, 13]);
    closed(&mut client).await;
}

#[tokio::test]
async fn invalidation_during_a_blocked_write_cannot_complete_a_publication() {
    let cache = Cache::new(Intervals::default());
    cache.update(vec![ipv4(1)], Aspas::new(), valid_until());
    let pinned = current(&cache);
    let views = cache.current.subscribe();
    let (mut client, mut writer) = tokio::io::duplex(8);
    let send = tokio::spawn(async move {
        wire::Transfer {
            version: 1,
            intervals: Intervals::default(),
            view: &pinned,
            views: &views,
        }
        .send(&mut writer, wire::Response::Full)
        .await
    });
    let mut response = [0; 8];
    client.read_exact(&mut response).await.unwrap();
    assert_eq!(response[1], 3);
    cache.update(vec![], Aspas::new(), valid_until());
    let mut data = Vec::new();
    client.read_to_end(&mut data).await.unwrap();
    assert!(send.await.unwrap().is_err());
    assert_eq!(data.len(), 20);
    assert_eq!(data[1], 4);
}

#[tokio::test]
async fn partial_expiry_waits_for_a_pending_withdrawal_but_never_returns_the_expired_row() {
    let lab = Lab::start().await;
    lab.cache
        .update(vec![ipv4(1), ipv4(2)], Aspas::new(), valid_until());
    let session = current(&lab.cache).session(1);
    lab.cache.current.send_modify(|entry| {
        Arc::get_mut(entry.as_mut().unwrap())
            .unwrap()
            .deadlines
            .next = super::super::now()
    });
    let mut client = lab.client().await;
    client.write_all(&serial(1, session, 0)).await.unwrap();
    tokio::time::sleep(Duration::from_millis(30)).await;
    lab.cache.update(vec![ipv4(2)], Aspas::new(), valid_until());
    assert_eq!(packet(&mut client).await[1], 3);
    let withdrawal = packet(&mut client).await;
    assert_eq!((withdrawal[1], withdrawal[8], withdrawal[19]), (4, 0, 1));
    let end = packet(&mut client).await;
    assert_eq!((end[1], end[11]), (7, 1));
}

#[test]
fn direct_withdrawal_matches_a_full_update() {
    let full = Cache::new(Intervals::default());
    let direct = Cache::new(Intervals::default());
    let ip6 = vrp("2001:db8::/32", 48, 12);
    let start = vec![ipv4(1), ip6, ipv4(2), ipv4(3)];
    let providers = Aspas::from([(1, vec![2]), (9, vec![4, 5])]);
    for cache in [&full, &direct] {
        cache.update(start.clone(), providers.clone(), valid_until());
    }
    let steps = [
        (vec![ipv4(3)], vec![ipv4(1), ipv4(2), ip6], vec![4]),
        (vec![], vec![ipv4(1), ipv4(2), ip6], vec![4]),
        (vec![ip6, ipv4(1)], vec![ipv4(2)], vec![4]),
    ];
    for (removed, rows, list) in steps {
        let aspas = Aspas::from([(9, list)]);
        full.update(rows, aspas.clone(), valid_until());
        assert!(direct.withdraw(removed, &aspas, valid_until()));
        let (a, b) = (current(&full), current(&direct));
        assert_eq!(
            (a.serial, a.ipv4_end, &a.rows),
            (b.serial, b.ipv4_end, &b.rows)
        );
        assert_eq!(a.aspas, b.aspas);
        assert_eq!(a.history.len(), b.history.len());
        for (a, b) in a.history.iter().zip(b.history.iter()) {
            assert_eq!((&a.prefixes, &a.providers), (&b.prefixes, &b.providers));
        }
    }
    assert_eq!(current(&direct).serial, 2);
    // A mismatched base must fall back to a complete update.
    assert!(!direct.withdraw(vec![ipv4(3)], &Aspas::new(), valid_until()));
    assert!(!direct.withdraw(vec![ipv4(2)], &Aspas::new(), valid_until()));
    direct.update(vec![], Aspas::new(), valid_until());
    assert!(!direct.withdraw(vec![], &Aspas::new(), valid_until()));
}

#[test]
fn timers_follow_the_publication_age_limit() {
    let timers = |left| {
        let t = Intervals::default().remaining(left);
        (t.refresh, t.retry, t.expire)
    };
    assert_eq!(timers(86400), (3600, 600, 7200));
    assert_eq!(timers(7200), (3600, 600, 7200));
    assert_eq!(timers(1800), (900, 450, 1800));
    assert_eq!(timers(600), (300, 150, 600)); // RFC 8210 allows no less.
    assert_eq!(timers(-5), (300, 150, 600));
}

#[test]
fn transfer_time_scales_with_the_response() {
    let cache = Cache::new(Intervals::default());
    cache.update(
        (1..=50_000).map(ipv4).collect(),
        Aspas::new(),
        valid_until(),
    );
    let view = current(&cache);
    let limit = |r: wire::Response| r.limit(&view).as_secs();
    assert_eq!(limit(wire::Response::Unchanged), 60);
    assert_eq!(limit(wire::Response::Full), 60 + 1_000_000 / 65_536);
}

#[tokio::test]
async fn withdrawal_of_the_publication_disconnects_an_idle_router() {
    let lab = Lab::start().await;
    lab.cache.update(vec![ipv4(1)], Aspas::new(), valid_until());
    let mut client = lab.client().await;
    client.write_all(&reset(1)).await.unwrap();
    for kind in [3, 4, 7] {
        assert_eq!(packet(&mut client).await[1], kind);
    }
    lab.cache.update(vec![], Aspas::new(), expired());
    closed(&mut client).await;
    let mut fresh = lab.client().await;
    fresh.write_all(&reset(1)).await.unwrap();
    assert_eq!(&packet(&mut fresh).await[..4], &[1, 10, 0, 2]);
}
