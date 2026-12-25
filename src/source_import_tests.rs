use std::{
    collections::BTreeMap,
    io::{BufRead, BufReader, Write},
    net::{SocketAddr, TcpListener},
    time::Instant,
};

use super::*;
use crate::nrtm3::{Kind, Operation};

fn object(number: u64, name: &str) -> String {
    format!("aut-num: AS{number}\nas-name: {name}\nsource: TEST\n\n")
}

fn objects(count: u64, name: &str) -> String {
    (0..count)
        .map(|index| object(64512 + index, name))
        .collect()
}

/// Answer every connection from one request line, on its own thread.
fn answer(reply: impl Fn(&str) -> Vec<u8> + Send + 'static) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    std::thread::spawn(move || {
        for socket in listener.incoming() {
            let mut socket = socket.unwrap();
            let mut input = BufReader::new(socket.try_clone().unwrap());
            let mut line = String::new();
            let _ = input.read_line(&mut line);
            let mut header = line.clone();
            // The rest of an HTTP request; an NRTM request is one line.
            while line.starts_with("GET ") && !matches!(header.as_str(), "\r\n" | "") {
                header.clear();
                let _ = input.read_line(&mut header);
            }
            let _ = socket.write_all(&reply(&line));
        }
    });
    address
}

#[derive(Default)]
struct Upstream {
    /// Snapshot files by path; others are missing.
    files: BTreeMap<String, Vec<u8>>,
    /// Paths requested so far.
    requests: Vec<String>,
    /// The journal it holds. Every change adds the object of its serial.
    journal: (u64, u64),
}

impl Upstream {
    fn http(&mut self, line: &str) -> Vec<u8> {
        let path = line.split(' ').nth(1).unwrap_or_default().to_owned();
        let body = self.files.get(&path).cloned();
        self.requests.push(path);
        let Some(body) = body else {
            return b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                .to_vec();
        };
        let mut reply = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        )
        .into_bytes();
        reply.extend(body);
        reply
    }

    fn nrtm(&self, line: &str) -> String {
        let start: u64 = line.trim().rsplit(':').next().unwrap()[..]
            .strip_suffix("-LAST")
            .unwrap()
            .parse()
            .unwrap();
        let (first, last) = self.journal;
        if start == last + 1 {
            return "% Warning: there are no newer updates available\n".into();
        }
        if start < first || start > last {
            return format!("%ERROR:401: invalid range: Not within {first}-{last}\n");
        }
        let changes: String = (start..=last)
            .map(|serial| format!("ADD {serial}\n\n{}", object(serial, "JOURNAL")))
            .collect();
        format!("%START Version: 3 TEST {start}-{last}\n\n{changes}%END TEST\n")
    }
}

struct Lab {
    dir: tempfile::TempDir,
    upstream: Arc<Mutex<Upstream>>,
    store: Arc<Store>,
    config: crate::config::Config,
}

impl Lab {
    /// A mirror at serial 9 with 40 objects, whose upstream starts at 100.
    fn new(import: &str, extra: &str) -> Result<Self> {
        let upstream = Arc::new(Mutex::new(Upstream {
            journal: (101, 102),
            ..Default::default()
        }));
        let state = upstream.clone();
        let http = answer(move |line| state.lock().unwrap().http(line));
        let state = upstream.clone();
        let nrtm = answer(move |line| state.lock().unwrap().nrtm(line).into_bytes());
        let dir = tempfile::tempdir()?;
        let store = Arc::new(Store::open_compact(&dir.path().join("registry.redb"))?);
        let old = objects(40, "OLD");
        store.replace_source("TEST", old.split_terminator("\n\n").map(parse))?;
        store.apply_nrtm3("TEST", (9, 9), Some(8), [Ok(change(9))])?;
        let lab = Self {
            config: Self::load(dir.path(), http, nrtm, import, extra)?,
            dir,
            upstream,
            store,
        };
        lab.publish("100", &objects(40, "NEW"));
        Ok(lab)
    }

    fn load(
        dir: &Path,
        http: SocketAddr,
        nrtm: SocketAddr,
        import: &str,
        extra: &str,
    ) -> Result<crate::config::Config> {
        let file = dir.join("irrd.toml");
        fs::write(
            &file,
            format!(
                "database='registry.redb'\nsources=['TEST']\nlisten='127.0.0.1:0'\n\
                 max_connections=4\nio_timeout_seconds=2\nmax_snapshot_bytes=1048576\n\
                 snapshot_control_reserve_bytes=1048576\n\
                 [nrtm3_sync.TEST]\nendpoint='localhost:{}'\ninterval_seconds=1\n\
                 [imports.TEST]\nurls=['https://example.net/data']\n\
                 serial_url='https://example.net/serial'\n{import}\n{extra}\n",
                nrtm.port()
            ),
        )?;
        let mut config = crate::config::Config::load(&file)?;
        // Only a test may use plain HTTP, which the configuration refuses.
        let import = config.imports.get_mut("TEST").unwrap();
        import.urls = vec![format!("http://{http}/data")];
        import.serial_url = Some(format!("http://{http}/serial"));
        Ok(config)
    }

    fn publish(&self, serial: &str, data: &str) {
        self.publish_bytes(serial, data.as_bytes());
    }

    fn publish_bytes(&self, serial: &str, data: &[u8]) {
        let mut upstream = self.upstream.lock().unwrap();
        upstream.files.insert("/serial".into(), serial.into());
        upstream.files.insert("/data".into(), data.into());
    }

    fn downloads(&self) -> usize {
        let upstream = self.upstream.lock().unwrap();
        upstream.requests.iter().filter(|p| *p == "/data").count()
    }

    fn importer(&self) -> Result<Arc<Importer>> {
        let (_, live) = watch::channel(Arc::new(self.config.reloadable()));
        Ok(Importer::new(
            &self.config,
            "TEST",
            self.config.imports.get("TEST").context("no such import")?,
            self.store.clone(),
            live,
            Arc::new(Semaphore::new(1)),
        ))
    }

    /// As after a start of the daemon, until the condition holds.
    fn follow(&self, done: impl Fn(&Self, &Status) -> bool) -> Result<Status> {
        tokio::runtime::Runtime::new()?.block_on(self.follow_worker(done))
    }

    async fn follow_worker(&self, done: impl Fn(&Self, &Status) -> bool) -> Result<Status> {
        let (stop, stopped) = watch::channel(false);
        let mirror = self.config.nrtm3_sync["TEST"].clone();
        let worker = tokio::spawn(crate::mirror_worker::run(
            self.store.clone(),
            "TEST".into(),
            mirror,
            1 << 20,
            Duration::from_secs(2),
            Arc::new(Semaphore::new(1)),
            Some(self.importer()?),
            stopped,
        ));
        let limit = Instant::now() + Duration::from_secs(60);
        let status = loop {
            tokio::time::sleep(Duration::from_millis(20)).await;
            if let Some(status) = self.store.mirror_status().get("TEST")
                && done(self, status)
            {
                break status.clone();
            }
            ensure!(!worker.is_finished(), "the worker stopped");
            ensure!(Instant::now() < limit, "the condition never held");
        };
        stop.send(true)?;
        worker.await??;
        Ok(status)
    }

    fn name(&self, number: u64) -> Option<String> {
        let key = format!("AS{number}");
        let found = self.store.first("aut-num", &key, &["TEST".into()]).unwrap();
        found.map(|object| {
            let line = object.text.lines().nth(1).unwrap();
            line.split_whitespace().last().unwrap().to_owned()
        })
    }
}

fn parse(text: &str) -> Result<crate::rpsl::Object> {
    crate::rpsl::parse(&format!("{text}\n")).map_err(anyhow::Error::msg)
}

fn change(serial: u64) -> Operation {
    Operation {
        kind: Kind::Add,
        serial,
        object: parse(object(serial, "JOURNAL").trim_end()).unwrap(),
    }
}

#[test]
fn an_expired_journal_reloads_the_mirror_once_and_the_stream_continues() -> Result<()> {
    let lab = Lab::new("", "")?;
    let status = lab.follow(|_, status| status.serial == Some(102))?;
    assert_eq!((status.state, status.last_error), ("following", None));
    assert_eq!(lab.name(64512).as_deref(), Some("NEW"));
    assert_eq!(lab.name(9), None);
    assert_eq!(lab.name(102).as_deref(), Some("JOURNAL"));
    assert_eq!(lab.downloads(), 1);
    // A snapshot which is behind the journal again must wait for the interval.
    lab.upstream.lock().unwrap().journal = (201, 202);
    lab.publish("150", &objects(40, "LATER"));
    let status = lab.follow(|_, status| status.consecutive_failures >= 3)?;
    assert_eq!(status.last_error, Some("server-error"));
    assert_eq!((status.serial, lab.downloads()), (Some(102), 1));
    assert!(!lab.dir.path().join("registry.redb.imports/TEST").exists());
    Ok(())
}

#[test]
fn a_bootstrap_checks_only_its_own_source() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let store = Store::open_compact(&dir.path().join("registry.redb"))?;
    assert!(store.source_is_empty("TEST")?);
    for name in ["TES", "TEST-OTHER", "TEST"] {
        let record = object(64512, "CHECK").replace("source: TEST", &format!("source: {name}"));
        store.replace_source(name, [parse(&record)])?;
        assert_eq!(store.source_is_empty("TEST")?, name != "TEST");
    }
    store.replace_source("TEST", [])?;
    assert!(store.source_is_empty("TEST")?);
    assert!(!store.source_is_empty("TEST-OTHER")?);
    Ok(())
}

#[test]
fn an_empty_mirror_starts_from_its_snapshot() -> Result<()> {
    let mut lab = Lab::new("", "")?;
    lab.store = Arc::new(Store::open_compact(&lab.dir.path().join("empty.redb"))?);
    lab.follow(|_, status| status.serial == Some(102))?;
    assert_eq!((lab.store.object_count()?, lab.downloads()), (42, 1));
    Ok(())
}

#[test]
fn a_bad_snapshot_keeps_the_data_and_is_not_downloaded_again_soon() -> Result<()> {
    let shrunk = objects(20, "NEW");
    let broken = format!("{}no colon here\nsource: TEST\n", objects(40, "NEW"));
    let other = objects(40, "NEW").replace("source: TEST", "source: OTHER");
    let mut cut = Vec::new();
    {
        let mut gzip = flate2::write::GzEncoder::new(&mut cut, Default::default());
        gzip.write_all(objects(40, "NEW").as_bytes())?;
        gzip.finish()?;
    }
    cut.truncate(cut.len() - 9);
    for bad in [
        shrunk.as_bytes(),
        broken.as_bytes(),
        other.as_bytes(),
        cut.as_slice(),
        b"",
    ] {
        let lab = Lab::new("", "")?;
        lab.publish_bytes("100", bad);
        // Twice, as before and after a restart.
        for _ in 0..2 {
            lab.follow(|lab, status| lab.downloads() == 1 && status.consecutive_failures >= 2)?;
            assert_eq!(lab.downloads(), 1);
            assert_eq!(lab.importer()?.failures(), 1);
            assert_eq!(lab.name(64512).as_deref(), Some("OLD"));
            assert_eq!(lab.store.source_serial("TEST")?, Some(9));
            assert_eq!(lab.store.nrtm3_journal_bounds("TEST")?, Some((9, 9)));
            assert_eq!(lab.store.object_count()?, 41);
        }
    }
    Ok(())
}

#[test]
fn later_polls_keep_the_reason_of_a_failed_reload() -> Result<()> {
    let lab = Lab::new("", "")?;
    lab.publish("100", &objects(20, "NEW"));
    // The import counts one failure, so three are from polls after it.
    let status = lab.follow(|_, status| status.consecutive_failures >= 3)?;
    assert_eq!(status.last_error, Some("snapshot-rejected"));
    assert_eq!((status.state, lab.downloads()), ("error", 1));
    Ok(())
}

#[test]
fn a_failed_import_is_repeated_after_its_delay() -> Result<()> {
    let lab = Lab::new("interval_seconds=1", "")?;
    lab.publish("100", &objects(2, "NEW"));
    lab.follow(|lab, _| lab.downloads() >= 2)?;
    assert_eq!(lab.name(64512).as_deref(), Some("OLD"));
    lab.publish("100", &objects(40, "NEW"));
    lab.follow(|_, status| status.serial == Some(102))?;
    assert_eq!(lab.importer()?.failures(), 0);
    Ok(())
}

#[test]
fn only_a_lasting_restart_of_the_upstream_lowers_the_serial() -> Result<()> {
    let lab = Lab::new("", "")?;
    lab.upstream.lock().unwrap().journal = (4, 6);
    lab.publish("5", &objects(40, "NEW"));
    // Two polls at most fit in the time, whatever they say.
    lab.follow(|_, status| status.consecutive_failures == 2)?;
    assert_eq!((lab.downloads(), lab.name(64512)), (0, Some("OLD".into())));
    lab.follow(|_, status| status.serial == Some(6))?;
    assert_eq!((lab.downloads(), lab.name(64512)), (1, Some("NEW".into())));
    Ok(())
}

#[test]
fn a_lower_serial_never_reaches_downstream_mirrors() -> Result<()> {
    let root = if cfg!(windows) { "C:/" } else { "/" };
    let publish = &format!("[nrtm4_publish.TEST]\ndirectory='{root}feed'\nprivate_key='{root}key'");
    for (extra, refused) in [
        ("", false),
        ("[nrtm3_serve]\nTEST=['127.0.0.1']", true),
        (publish, true),
    ] {
        let lab = Lab::new("", extra)?;
        lab.publish("5", &objects(40, "NEW"));
        let importer = lab.importer()?;
        // Not proven yet: refused for everyone.
        let error = importer.load(false, &|| false).unwrap_err();
        assert!(error.is::<Outdated>(), "{error:#}");
        let result = importer.load(true, &|| false);
        assert_eq!(result.is_err(), refused, "{extra}");
        assert_eq!(lab.downloads(), usize::from(!refused));
        let serial = if refused { 9 } else { 5 };
        assert_eq!(lab.store.source_serial("TEST")?, Some(serial));
    }
    Ok(())
}

#[test]
fn an_import_interrupted_anywhere_changes_nothing() -> Result<()> {
    let lab = Lab::new("", "")?;
    lab.publish("100", &objects(1000, "NEW"));
    let importer = lab.importer()?;
    let mut limit = 1;
    loop {
        let calls = std::sync::atomic::AtomicU64::new(0);
        let stopped = || calls.fetch_add(1, std::sync::atomic::Ordering::Relaxed) >= limit;
        if importer.load(false, &stopped).is_ok() {
            break;
        }
        assert_eq!(lab.store.source_serial("TEST")?, Some(9));
        assert_eq!(lab.store.nrtm3_journal_bounds("TEST")?, Some((9, 9)));
        assert_eq!(lab.store.verify()?, 41);
        limit += 97;
    }
    assert!(limit > 97 * 10);
    assert_eq!(lab.store.source_serial("TEST")?, Some(100));
    assert_eq!(lab.store.nrtm3_journal_bounds("TEST")?, None);
    assert_eq!(lab.store.verify()?, 1000);
    // A client which followed serial 9 is told that it cannot continue.
    let error = lab.store.nrtm3_journal("TEST", 10, None, 8, 4096);
    let error = error.unwrap_err().to_string();
    assert_eq!(error, "Serials 10 - 101 do not exist");
    lab.store
        .apply_nrtm3("TEST", (101, 101), None, [Ok(change(101))])?;
    assert!(lab.store.nrtm3_journal("TEST", 10, None, 8, 4096).is_err());
    let next = lab.store.nrtm3_journal("TEST", 101, None, 8, 4096)?;
    assert_eq!(next.unwrap().1.len(), 1);
    Ok(())
}

#[test]
fn a_change_during_the_import_wins() -> Result<()> {
    let lab = Lab::new("", "")?;
    let classes = HashSet::new();
    let cursor = ImportCursor {
        serial: 100,
        previous: Some(9),
        classes: &classes,
    };
    let limits = ImportLimits {
        min_objects: 1,
        max_shrink_percent: 20,
        scratch: lab.dir.path(),
        reserve: 1,
    };
    let text = objects(40, "NEW");
    let mut applied = false;
    let result = lab.store.import_snapshot(
        "TEST",
        text.split_terminator("\n\n").map(parse),
        Some(cursor),
        limits,
        || {
            if !std::mem::replace(&mut applied, true) {
                let store = lab.store.clone();
                let write = move || store.apply_nrtm3("TEST", (10, 10), None, [Ok(change(10))]);
                std::thread::spawn(write).join().unwrap().unwrap();
            }
            true
        },
    );
    assert!(result.unwrap_err().to_string().contains("source changed"));
    assert_eq!(lab.store.source_serial("TEST")?, Some(10));
    // The same without room for the staged pages.
    let full = ImportLimits {
        reserve: u64::MAX,
        ..limits
    };
    let cursor = ImportCursor {
        previous: Some(10),
        ..cursor
    };
    let text = text.split_terminator("\n\n").map(parse);
    let result = lab
        .store
        .import_snapshot("TEST", text, Some(cursor), full, || true);
    assert!(result.unwrap_err().to_string().contains("free-space"));
    Ok(())
}

#[test]
fn a_filtered_mirror_keeps_only_its_classes() -> Result<()> {
    let mut lab = Lab::new("", "")?;
    let mirror = lab.config.nrtm3_sync.get_mut("TEST").unwrap();
    mirror.object_class_filter = ["mntner".to_owned()].into();
    lab.publish(
        "100",
        &format!("{}mntner: A-MNT\nsource: TEST\n", objects(40, "NEW")),
    );
    // Dropping a class on purpose is not a shrunken snapshot.
    lab.importer()?.load(false, &|| false)?;
    assert_eq!(lab.store.object_count()?, 1);
    let filter = lab.store.mirror_class_filter("TEST")?;
    assert_eq!(filter, Some(vec!["mntner".to_owned()]));
    Ok(())
}

#[test]
fn delays_double_up_to_the_interval_and_survive_a_wrong_clock() {
    let interval = Duration::from_secs(3600);
    let wait = |at, failures, retry_after, needed, now| {
        let attempts = Attempts {
            at,
            failures,
            retry_after,
        };
        attempts.wait(interval, needed, now).as_secs()
    };
    let short = Attempts {
        at: 1109,
        failures: 1,
        retry_after: 0,
    };
    let short = |now| short.wait(Duration::from_secs(2), false, now);
    assert_eq!(short(1110), Duration::from_secs(1));
    assert_eq!(short(1111), Duration::ZERO);
    // Multiples of eleven have no jitter.
    assert_eq!(wait(0, 0, 0, false, 1100), 0);
    assert_eq!(wait(1100, 0, 0, false, 1100), 3600);
    assert_eq!(wait(1100, 0, 0, true, 1100), 0);
    assert_eq!(wait(1100, 1, 0, true, 1100), 300);
    assert_eq!(wait(1100, 1, 0, true, 1300), 100);
    assert_eq!(wait(1100, 2, 0, true, 1100), 600);
    assert_eq!(wait(1100, 60, 0, false, 1100), 3600);
    assert_eq!(wait(1101, 1, 0, true, 1101), 303);
    assert_eq!(wait(1100, 1, 7200, true, 1100), 7200);
    assert_eq!(wait(1100, 1, u64::MAX, true, 1100), MAX_RETRY_AFTER);
    assert_eq!(wait(9999, 1, 0, true, 1100), 0);
}

#[test]
fn configuration_errors_are_found_at_start() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let file = dir.path().join("irrd.toml");
    let check = |text: &str| {
        fs::write(
            &file,
            format!(
                "database='db.redb'\nsources=['TEST','OWN','NEXT']\n\
                 authoritative_sources=['OWN']\nlisten='127.0.0.1:0'\nmax_connections=4\n\
                 io_timeout_seconds=2\nmax_snapshot_bytes=4096\n\
                 [nrtm3_sync.NEXT]\nendpoint='nrtm.example.net:43'\ninterval_seconds=60\n{text}"
            ),
        )
        .unwrap();
        crate::config::Config::load(&file).map(|_| ())
    };
    let url = "urls=['https://example.net/a.gz','file:///C:/b.gz']";
    check("")?;
    check(&format!("[imports.TEST]\n{url}"))?;
    check(
        "[imports.TEST]\nurls=['ftp://example.net/a','http://example.net/a']\nallow_plaintext=true",
    )?;
    check(&format!(
        "[imports.TEST]\n{url}\nencoding='latin-1'\nobject_class_filter=['route']"
    ))?;
    check(&format!(
        "[imports.NEXT]\n{url}\nserial_url='file:///C:/serial'"
    ))?;
    for wrong in [
        format!("[imports.OTHER]\n{url}"),
        format!("[imports.OWN]\n{url}"),
        format!("[imports.NEXT]\n{url}"),
        format!("[imports.NEXT]\n{url}\nserial_url='file:///C:/s'\nencoding='latin-1'"),
        format!("[imports.TEST]\n{url}\nserial_url='file:///C:/s'"),
        format!("[imports.TEST]\n{url}\ninterval_seconds=0"),
        format!("[imports.TEST]\n{url}\ntimeout_seconds=0"),
        format!("[imports.TEST]\n{url}\nmin_objects=0"),
        format!("[imports.TEST]\n{url}\nmax_shrink_percent=101"),
        format!("[imports.TEST]\n{url}\nobject_class_filter=['nonsense']"),
        "[imports.TEST]\nurls=[]".into(),
        "[imports.TEST]\nurls=['ftp://example.net/a']".into(),
        "[imports.TEST]\nurls=['http://example.net/a']".into(),
        "[imports.TEST]\nurls=['ftp://example.net/a/']\nallow_plaintext=true".into(),
        "[imports.TEST]\nurls=['file://relative']".into(),
        "[imports.TEST]\nurls=['https://user:pass@example.net/a']".into(),
    ] {
        assert!(check(&wrong).is_err(), "{wrong}");
    }
    Ok(())
}
