//! Run the reload loop, row expiry and the RTR listener together. After every
//! step a router built only from deltas must agree with the query snapshot.
use super::*;
use std::collections::BTreeSet;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
    time::{sleep, timeout},
};

type Row = (Vec<u8>, u32);

struct Router {
    stream: TcpStream,
    state: Option<([u8; 2], u32)>,
    rows: BTreeSet<Row>,
    // Refresh, retry and expire from the last End of Data.
    timers: [u32; 3],
}

impl Router {
    async fn connect(addr: SocketAddr) -> Result<Self> {
        Ok(Self {
            stream: TcpStream::connect(addr).await?,
            state: None,
            rows: BTreeSet::new(),
            timers: [0; 3],
        })
    }

    async fn pdu(&mut self) -> Result<Vec<u8>> {
        timeout(Duration::from_secs(5), async {
            let mut data = vec![0; 8];
            self.stream.read_exact(&mut data).await?;
            let size = u32::from_be_bytes(data[4..8].try_into()?) as usize;
            data.resize(size, 0);
            self.stream.read_exact(&mut data[8..]).await?;
            Ok(data)
        })
        .await?
    }

    /// Returns the serial after one complete response.
    async fn sync(&mut self) -> Result<u32> {
        let mut query = vec![1, 2, 0, 0, 0, 0, 0, 8];
        if let Some(([a, b], serial)) = self.state {
            query = vec![1, 1, a, b, 0, 0, 0, 12];
            query.extend(serial.to_be_bytes());
        }
        self.stream.write_all(&query).await?;
        loop {
            let data = self.pdu().await?;
            let word = |at: usize| u32::from_be_bytes(data[at..at + 4].try_into().unwrap());
            match data[1] {
                0 => {} // An interleaved Serial Notify.
                3 => {
                    let session = [data[2], data[3]];
                    ensure!(self.state.is_none_or(|(old, _)| old == session));
                    self.state.get_or_insert((session, 0));
                }
                4 | 6 => {
                    let end = data.len() - 4;
                    let row = (data[9..end].to_vec(), word(end));
                    // RFC 8210 forbids duplicate announcements and unknown withdrawals.
                    ensure!(if data[8] == 1 {
                        self.rows.insert(row)
                    } else {
                        self.rows.remove(&row)
                    });
                }
                7 => {
                    self.timers = [word(12), word(16), word(20)];
                    self.state.as_mut().context("missing Cache Response")?.1 = word(8);
                    return Ok(word(8));
                }
                kind => anyhow::bail!("RTR PDU {kind} code {}", data[3]),
            }
        }
    }

    fn agrees(&self, view: &Snapshot) -> bool {
        let rows: BTreeSet<Row> = view
            .rtr_values()
            .iter()
            .map(|v| {
                let mut key = vec![v.prefix.len, v.max_len, 0];
                match v.prefix.ip_addr() {
                    std::net::IpAddr::V4(ip) => key.extend(ip.octets()),
                    std::net::IpAddr::V6(ip) => key.extend(ip.octets()),
                }
                (key, v.asn)
            })
            .collect();
        rows == self.rows
    }
}

struct Lab {
    dir: tempfile::TempDir,
    store: Arc<Store>,
    cfg: Config,
    stop: watch::Sender<bool>,
    task: tokio::task::JoinHandle<Result<()>>,
}

impl Lab {
    async fn start(age: u32) -> Result<Self> {
        let dir = tempfile::tempdir()?;
        let socket = std::net::TcpListener::bind("127.0.0.1:0")?;
        let addr = socket.local_addr()?;
        drop(socket);
        let mut cfg: Config = toml::from_str("export = 'vrps.json'\nreload_seconds = 1")?;
        cfg.export = dir.path().join("vrps.json");
        cfg.slurm = Some(dir.path().join("slurm.json"));
        cfg.rtr_listen = Some(addr);
        cfg.max_age_seconds = age;
        let store = Arc::new(Store::open(&dir.path().join("db"))?.with_rpki(true));
        let (stop, stopped) = watch::channel(false);
        let task = tokio::spawn(serve(cfg.clone(), store.clone(), stopped));
        let lab = Self {
            dir,
            store,
            cfg,
            stop,
            task,
        };
        lab.slurm(&[])?;
        Ok(lab)
    }

    fn put(&self, name: &str, text: &str) -> Result<()> {
        let next = self.dir.path().join("next");
        std::fs::write(&next, text)?;
        Ok(std::fs::rename(next, self.dir.path().join(name))?)
    }

    fn slurm(&self, asns: &[u32]) -> Result<()> {
        let filters: Vec<_> = asns.iter().map(|asn| json!({"asn":asn})).collect();
        let rules = json!({"slurmVersion":1,
            "validationOutputFilters":{"prefixFilters":filters,"bgpsecFilters":[]},
            "locallyAddedAssertions":{"prefixAssertions":[],"bgpsecAssertions":[]}});
        self.put("slurm.json", &rules.to_string())
    }

    /// One VRP per origin, with an optional lifetime.
    fn publish(&self, rows: impl IntoIterator<Item = (u32, Option<i64>)>) -> Result<()> {
        self.put("vrps.json", &Self::export(now(), rows))
    }

    fn export(built: i64, rows: impl IntoIterator<Item = (u32, Option<i64>)>) -> String {
        let roas: Vec<_> = rows
            .into_iter()
            .map(|(n, expires)| {
                let prefix = if n % 2 == 0 {
                    format!("10.0.{n}.0/24")
                } else {
                    format!("2001:db8:{n:x}::/48")
                };
                json!({"prefix":prefix,"asn":n,"ta":"test","expires":expires,
                    "maxLength":if n % 2 == 0 {24} else {48}})
            })
            .collect();
        json!({"metadata":{"generated":built},"roas":roas}).to_string()
    }

    async fn until(&self, check: impl Fn(&Self) -> bool) -> Result<()> {
        timeout(Duration::from_secs(10), async {
            while !check(self) {
                sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .context("publication never converged")
    }

    fn vrps(&self) -> usize {
        self.store.current_rpki().map_or(0, |s| s.vrps)
    }

    // Queries can switch just before the RTR delta is published.
    async fn converge(&self, router: &mut Router) -> Result<u32> {
        for _ in 0..200 {
            let serial = router.sync().await?;
            if router.agrees(&*self.store.current_rpki().context("no view")?) {
                return Ok(serial);
            }
            sleep(Duration::from_millis(10)).await;
        }
        anyhow::bail!("router and query view differ")
    }

    async fn finish(self) -> Result<()> {
        self.stop.send_replace(true);
        self.task.await?
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn reload_rejection_expiry_and_local_policy_keep_queries_and_rtr_consistent() -> Result<()> {
    let lab = Lab::start(3600).await?;
    lab.publish((0..10).map(|n| (n, None)))?;
    lab.until(|l| l.vrps() == 10).await?;
    let mut router = Router::connect(lab.cfg.rtr_listen.unwrap()).await?;
    assert_eq!(lab.converge(&mut router).await?, 0);
    assert!(router.timers[2] > 3000 && router.timers[2] <= 3600);
    let session = router.state.unwrap().0;

    // A valid replacement is one serial. An unchanged file is none.
    lab.publish((1..11).map(|n| (n, None)))?;
    lab.until(|l| l.store.validate_origin("10.0.10.0/24", 10) == Some("valid"))
        .await?;
    assert_eq!(lab.converge(&mut router).await?, 1);
    sleep(Duration::from_millis(1300)).await;
    assert_eq!(lab.converge(&mut router).await?, 1);

    // The coverage gate refuses a loss once, without decoding it every second.
    // Loads before the lab has written its files also count as failures.
    let before = lab.store.rpki_reloads.failures();
    lab.publish((1..6).map(|n| (n, None)))?;
    lab.until(|l| l.store.rpki_reloads.rejected() == Some("coverage_loss"))
        .await?;
    sleep(Duration::from_millis(2300)).await;
    assert_eq!(lab.store.rpki_reloads.failures(), before + 1);
    assert_eq!((lab.vrps(), lab.converge(&mut router).await?), (10, 1));

    // Two nearby deadlines share one successor, even with a corrupt export.
    let t = now();
    lab.publish((1..11).map(|n| (n, (n <= 2).then_some(t + 5 + i64::from(n)))))?;
    lab.until(|l| {
        let next = l
            .store
            .current_rpki()
            .map(|s| s.report()["valid_until"].clone());
        next == Some(json!(t + 6)) && l.store.rpki_reloads.rejected().is_none()
    })
    .await?;
    assert_eq!(lab.converge(&mut router).await?, 1); // Only lifetimes changed.
    lab.put("vrps.json", "{broken")?;
    lab.until(|l| l.vrps() == 8).await?;
    assert!(now() >= t + 6);
    assert_eq!(lab.converge(&mut router).await?, 2);
    assert_eq!(lab.store.rpki_reloads.rejected(), Some("invalid"));

    // Local filters may hide half the table. This is not upstream data loss.
    lab.publish((1..11).map(|n| (n, None)))?;
    lab.until(|l| l.vrps() == 10).await?;
    assert_eq!(lab.converge(&mut router).await?, 3);
    lab.slurm(&[1, 2, 3, 4, 5, 6])?;
    lab.until(|l| l.vrps() == 4).await?;
    assert_eq!(lab.converge(&mut router).await?, 4);
    lab.slurm(&[])?;
    lab.until(|l| l.vrps() == 10).await?;
    assert_eq!(lab.converge(&mut router).await?, 5);
    assert_eq!(router.state.unwrap().0, session);
    let mut fresh = Router::connect(lab.cfg.rtr_listen.unwrap()).await?;
    assert_eq!(lab.converge(&mut fresh).await?, 5);
    lab.finish().await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn age_out_disconnects_synchronized_routers_and_recovers_in_a_new_session() -> Result<()> {
    let lab = Lab::start(6).await?;
    lab.publish((0..4).map(|n| (n, None)))?;
    lab.until(|l| l.vrps() == 4).await?;
    let mut router = Router::connect(lab.cfg.rtr_listen.unwrap()).await?;
    lab.converge(&mut router).await?;
    assert_eq!(router.timers, [300, 150, 600]);
    lab.until(|l| l.store.current_rpki().is_none()).await?;
    let mut rest = Vec::new();
    let read = router.stream.read_to_end(&mut rest);
    assert_eq!(timeout(Duration::from_secs(3), read).await??, 0);
    let mut waiting = Router::connect(lab.cfg.rtr_listen.unwrap()).await?;
    let error = waiting.sync().await.unwrap_err();
    assert_eq!(error.to_string(), "RTR PDU 10 code 2");
    lab.publish((0..4).map(|n| (n, None)))?;
    lab.until(|l| l.vrps() == 4).await?;
    // The error is not fatal, so the same connection can retry.
    lab.converge(&mut waiting).await?;
    assert_ne!(waiting.state.unwrap().0, router.state.unwrap().0);
    lab.finish().await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn accepted_coverage_loss_reaches_queries_and_routers_once() -> Result<()> {
    let lab = Lab::start(3600).await?;
    let built = now() - 10;
    let rows = |n| (0..n).map(|n| (n, None));
    let full = Lab::export(built, rows(10));
    lab.put("vrps.json", &full)?;
    lab.until(|l| l.vrps() == 10).await?;
    let mut router = Router::connect(lab.cfg.rtr_listen.unwrap()).await?;
    assert_eq!(lab.converge(&mut router).await?, 0);
    lab.publish(rows(5))?;
    lab.until(|l| l.store.rpki_reloads.rejected() == Some("coverage_loss"))
        .await?;
    lab.put("vrps.json", &full)?;
    lab.until(|l| l.store.rpki_reloads.rejected().is_none())
        .await?;
    assert_eq!(lab.converge(&mut router).await?, 0);

    let mut cfg = lab.cfg.clone();
    cfg.accept_coverage_loss = true;
    let refresh = || {
        let data = Lab::export(now(), rows(5)).into_bytes();
        let publication = prepare_publication(&cfg, data, json!({}))?;
        replace_export(&cfg, lab.dir.path(), publication)
    };
    // Without a recorded acknowledgement the server would refuse the export.
    let note = accepted_loss_path(&cfg);
    std::fs::create_dir(&note)?;
    assert!(refresh().is_err());
    assert_eq!(std::fs::read_to_string(&cfg.export)?, full);
    std::fs::remove_dir(&note)?;
    #[cfg(unix)]
    let mode = {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&cfg.export, std::fs::Permissions::from_mode(0o640))?;
        |path: &Path| path.metadata().map(|m| m.permissions().mode() & 0o777)
    };
    assert_eq!(refresh()?["accepted_coverage_loss"], built);
    assert_eq!(std::fs::read_to_string(&note)?, built.to_string());
    #[cfg(unix)]
    assert_eq!(mode(&note)?, 0o640);
    lab.until(|l| l.vrps() == 5 && l.store.rpki_reloads.rejected().is_none())
        .await?;
    assert_eq!(lab.converge(&mut router).await?, 1);

    // The acknowledgement does not cover the next loss.
    lab.publish(rows(2))?;
    lab.until(|l| l.store.rpki_reloads.rejected() == Some("coverage_loss"))
        .await?;
    assert_eq!((lab.vrps(), lab.converge(&mut router).await?), (5, 1));
    lab.finish().await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn startup_retries_an_untimely_export_as_soon_as_the_clock_permits() -> Result<()> {
    let lab = Lab::start(3600).await?;
    let built = now() + 304;
    lab.put("vrps.json", &Lab::export(built, (0..4).map(|n| (n, None))))?;
    lab.until(|l| l.store.rpki_reloads.rejected() == Some("invalid"))
        .await?;
    assert_eq!(lab.vrps(), 0);
    // Nothing is served and the file stays the same. Only the time changes.
    lab.until(|l| l.vrps() == 4).await?;
    assert!(now() >= built - 300);
    lab.finish().await
}
