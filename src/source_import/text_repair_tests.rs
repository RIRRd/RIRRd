use std::time::Instant;

use super::*;

const LATER: &str = "2026-12-23T10:00:00Z";
const EARLIER: &str = "2026-12-22T10:00:00Z";

fn object(number: u64, name: &str, modified: &str) -> String {
    format!(
        "aut-num: AS{number}\nas-name: TEST\ndescr: {name}\nlast-modified: {modified}\nsource: TEST\n"
    )
}

fn unchanged() -> crate::nrtm3::Operation {
    crate::nrtm3::Operation {
        kind: crate::nrtm3::Kind::Add,
        serial: 9,
        object: crate::rpsl::parse(&object(64496, "K?opotek", LATER)).unwrap(),
    }
}

struct Lab {
    dir: tempfile::TempDir,
    store: Arc<Store>,
    config: crate::config::Config,
}

fn config(dir: &Path, table: &str) -> Result<crate::config::Config> {
    let file = dir.join("irrd.toml");
    fs::write(
        &file,
        format!(
            "database='registry.redb'\nsources=['TEST']\nlisten='127.0.0.1:0'\n\
             max_connections=4\nio_timeout_seconds=2\nmax_snapshot_bytes=1048576\n\
             snapshot_control_reserve_bytes=1048576\n\
             [nrtm3_sync.TEST]\nendpoint='localhost:9'\ninterval_seconds=60\n{table}"
        ),
    )?;
    crate::config::Config::load(&file)
}

impl Lab {
    fn new(compact: bool, stored: &[String], snapshot: &[u8]) -> Result<Self> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("registry.redb");
        let store = if compact {
            Store::open_compact(&path)?
        } else {
            Store::open(&path)?
        };
        store.replace_source(
            "TEST",
            stored
                .iter()
                .map(|text| crate::rpsl::parse(text).map_err(anyhow::Error::msg)),
        )?;
        let data = dir.path().join("data");
        fs::write(&data, snapshot)?;
        let prefix = if cfg!(windows) { "file:///" } else { "file://" };
        let url = format!("{prefix}{}", data.display()).replace('\\', "/");
        let table =
            format!("encoding='iso-8859-1'\nbase_serial=5\n[text_repair.TEST]\nurls=['{url}']\n");
        Ok(Self {
            config: config(dir.path(), &table)?,
            store: Arc::new(store),
            dir,
        })
    }

    fn repair(&self) -> Arc<Repair> {
        let (_, live) = watch::channel(Arc::new(self.config.reloadable()));
        Repair::new(
            &self.config,
            "TEST",
            &self.config.text_repair["TEST"],
            self.store.clone(),
            live,
            Arc::new(Semaphore::new(1)),
        )
    }

    fn text(&self, number: u64) -> Option<String> {
        self.store
            .first("aut-num", &format!("AS{number}"), &["TEST".into()])
            .unwrap()
            .map(|object| object.text)
    }
}

#[test]
fn only_lost_characters_of_the_same_version_come_back() -> Result<()> {
    for compact in [false, true] {
        let stored = [
            object(64496, "K?opotek", LATER),
            object(64497, "K?opotek", LATER),
            object(64498, "caf\u{e9}?", LATER),
            object(64499, "K?opotek", EARLIER),
        ];
        let snapshot = [
            object(64496, "Kłopotek", LATER),
            // The mirror has a later version than the snapshot.
            object(64497, "Kłopotek", EARLIER),
            // A question mark which is really one.
            object(64498, "caf\u{e9}?", LATER),
            // A record no mirror accepts does not stop the others.
            "aut-num: none\ndescr: ł\nsource: TEST\n".into(),
            object(64499, "Kłopotek", EARLIER).replace("source: TEST", "source: OTHER"),
            // Unknown here: deleted since, or left out by a filter.
            object(64500, "Kłopotek", LATER),
        ]
        .join("\n");
        let lab = Lab::new(compact, &stored, snapshot.as_bytes())?;
        assert_eq!(lab.repair().load(&|| false)?, 1);
        assert_eq!(lab.text(64496), Some(object(64496, "Kłopotek", LATER)));
        for (number, before) in [(64497, 1), (64498, 2), (64499, 3)] {
            assert_eq!(lab.text(number).as_ref(), Some(&stored[before]));
        }
        assert_eq!(lab.text(64500), None);
        assert_eq!(lab.store.verify()?, 4);
        // Nothing is left to do, and nothing is left behind.
        assert_eq!(lab.repair().load(&|| false)?, 0);
        assert!(
            !lab.dir
                .path()
                .join("registry.redb.imports/TEST~text")
                .exists()
        );
    }
    Ok(())
}

#[test]
fn many_objects_are_repaired_and_the_mirror_keeps_its_serial_and_journal() -> Result<()> {
    let numbers = 64512..64612;
    let stored: Vec<_> = numbers.clone().map(|n| object(n, "?", LATER)).collect();
    let snapshot: Vec<_> = numbers.clone().map(|n| object(n, "ş", LATER)).collect();
    let lab = Lab::new(true, &stored, snapshot.join("\n").as_bytes())?;
    let change = crate::nrtm3::Operation {
        kind: crate::nrtm3::Kind::Add,
        serial: 9,
        object: crate::rpsl::parse(&stored[0]).map_err(anyhow::Error::msg)?,
    };
    lab.store
        .apply_nrtm3("TEST", (9, 9), Some(8), [Ok(change)])?;
    assert_eq!(lab.repair().load(&|| false)?, 100);
    assert!(
        numbers
            .zip(&snapshot)
            .all(|(n, text)| lab.text(n).as_ref() == Some(text))
    );
    assert_eq!(lab.store.source_serial("TEST")?, Some(9));
    assert_eq!(lab.store.nrtm3_journal_bounds("TEST")?, Some((9, 9)));
    assert_eq!(lab.store.verify()?, 100);
    Ok(())
}

#[test]
fn a_change_after_the_comparison_is_kept() -> Result<()> {
    let lab = Lab::new(true, &[object(64496, "K?opotek", LATER)], b"")?;
    let original = crate::rpsl::parse(&object(64496, "Kłopotek", LATER)).unwrap();
    let found = lab.store.repairable("TEST", vec![original])?;
    assert_eq!(found.len(), 1);
    let newer = object(64496, "renamed", LATER);
    lab.store.replace_source(
        "TEST",
        [crate::rpsl::parse(&newer).map_err(anyhow::Error::msg)],
    )?;
    assert_eq!(lab.store.repair_text("TEST", &found)?, 0);
    assert_eq!(lab.text(64496), Some(newer));
    Ok(())
}

#[test]
fn a_damaged_snapshot_changes_nothing() -> Result<()> {
    use std::io::Write;
    let mut gzip = flate2::write::GzEncoder::new(Vec::new(), Default::default());
    gzip.write_all(object(64496, "Kłopotek", LATER).as_bytes())?;
    let mut damaged = gzip.finish()?;
    let last = damaged.len() - 1;
    damaged[last] ^= 1;
    for snapshot in [damaged.as_slice(), b""] {
        let lab = Lab::new(true, &[object(64496, "K?opotek", LATER)], snapshot)?;
        assert!(lab.repair().load(&|| false).is_err());
        assert_eq!(lab.text(64496), Some(object(64496, "K?opotek", LATER)));
    }
    Ok(())
}

#[tokio::test]
async fn the_job_runs_once_an_interval_also_across_restarts() -> Result<()> {
    let original = object(64496, "Kłopotek", LATER);
    let lab = Lab::new(
        true,
        &[object(64496, "K?opotek", LATER)],
        original.as_bytes(),
    )?;
    let record = lab.dir.path().join("registry.redb.imports/TEST~text.json");
    let recorded = || {
        fs::read(&record)
            .ok()
            .and_then(|bytes| serde_json::from_slice::<Attempts>(&bytes).ok())
    };
    let (stop, stopped) = watch::channel(false);
    let job = tokio::spawn(run(lab.repair(), stopped));
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(recorded().is_none(), "the mirror has no serial yet");
    let store = lab.store.clone();
    tokio::task::spawn_blocking(move || {
        store.apply_nrtm3("TEST", (9, 9), Some(8), [Ok(unchanged())])
    })
    .await??;
    let limit = Instant::now() + Duration::from_secs(30);
    while !recorded().is_some_and(|attempts| attempts.failures == 0) {
        ensure!(Instant::now() < limit, "the repair never ended");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(lab.text(64496), Some(original));
    stop.send(true)?;
    tokio::time::timeout(Duration::from_secs(5), job).await???;
    let wait = lab.repair().0.wait(false);
    assert!(wait > Duration::from_secs(86_000), "{wait:?}");
    Ok(())
}

#[test]
fn only_a_latin1_mirror_without_downstream_journals_is_accepted() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let repair = "[text_repair.TEST]\nurls=['https://example.net/data']\n";
    let latin1 = "encoding='iso-8859-1'\n";
    let check = |table: String| {
        config(dir.path(), &table)
            .map(|_| ())
            .map_err(|error| format!("{error:#}"))
    };
    assert_eq!(check(format!("{latin1}{repair}")), Ok(()));
    for (table, reason) in [
        (repair.to_owned(), "requires nrtm3_sync.TEST with encoding"),
        (
            format!("{latin1}{}", repair.replace("https", "http")),
            "only https://",
        ),
        (
            format!("{latin1}{repair}interval_seconds=60\n"),
            "between 3600 and 604800",
        ),
        (
            format!("{latin1}[nrtm3_serve]\nTEST=['127.0.0.1']\n{repair}"),
            "cannot be combined with nrtm3_serve",
        ),
    ] {
        let error = check(table).unwrap_err();
        assert!(error.contains(reason), "{error}");
    }
    Ok(())
}
