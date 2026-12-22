//! Scheduled RPSL exports from the real daemon: pairing of data and serial,
//! redaction, concurrent writes, interruption and restart.
#![cfg(unix)]
use std::fmt::Write as _;
use std::fs::{self, File};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

use flate2::read::GzDecoder;
use serde_json::{Value, json};

const DEADLINE: Duration = Duration::from_secs(120);
const PASSWORD: &str = "export test secret";
/// Enough incompressible text to keep an export running while the test acts.
const LARGE: usize = 1000;

struct Registry {
    root: tempfile::TempDir,
    config: PathBuf,
}

impl Registry {
    fn new(settings: &str, large: usize) -> Self {
        let root = tempfile::tempdir().unwrap();
        for name in ["public", "private"] {
            fs::create_dir(root.path().join(name)).unwrap();
        }
        let config = root.path().join("irrd.toml");
        let settings = settings.replace("ROOT", root.path().to_str().unwrap());
        fs::write(
            &config,
            format!(
                r#"database = "{}/registry.redb"
sources = ["TEST", "EMPTY"]
authoritative_sources = ["TEST"]
listen = "127.0.0.1:0"
http_listen = "127.0.0.1:0"
http_authoritative_updates = true
status_access_list = ["127.0.0.1"]
max_connections = 8
io_timeout_seconds = 10
max_snapshot_bytes = 268435456
{settings}"#,
                root.path().display()
            ),
        )
        .unwrap();
        let hash = bcrypt::hash_with_salt(PASSWORD, 4, [3; 16]).unwrap();
        let mut objects =
            format!("mntner: TEST-MNT\nauth: BCRYPT-PW {hash}\nmnt-by: TEST-MNT\nsource: TEST\n\n");
        let mut state = 0x9e37_79b9_7f4a_7c15_u64;
        for index in 0..large {
            write!(objects, "aut-num: AS{}\nremarks: ", 100_000 + index).unwrap();
            for _ in 0..1000 {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                write!(objects, "{state:016x}").unwrap();
            }
            objects.push_str("\nmnt-by: TEST-MNT\nsource: TEST\n\n");
        }
        let fixture = root.path().join("fixture.rpsl");
        fs::write(&fixture, objects).unwrap();
        let registry = Self { root, config };
        let output = registry
            .cli()
            .args(["import", "snapshot", "--source", "TEST"])
            .args(["--authoritative-restore", "--serial-floor", "40", "--file"])
            .arg(&fixture)
            .output()
            .unwrap();
        assert!(output.status.success(), "{}", errors(&output));
        registry
    }

    fn cli(&self) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_rust-irrd"));
        command
            .arg("--config")
            .arg(&self.config)
            .env_remove("RUST_LOG");
        command
    }

    fn path(&self, name: &str) -> PathBuf {
        self.root.path().join(name)
    }

    fn data(&self, directory: &str) -> String {
        let mut text = String::new();
        GzDecoder::new(File::open(self.path(directory).join("test.db.gz")).unwrap())
            .read_to_string(&mut text)
            .unwrap();
        assert!(text.ends_with("\n\n# EOF\n"));
        text
    }

    fn serial(&self, directory: &str) -> u64 {
        fs::read_to_string(self.path(directory).join("TEST.CURRENTSERIAL"))
            .unwrap()
            .trim()
            .parse()
            .unwrap()
    }

    fn files(&self, directory: &str) -> Vec<String> {
        let mut names: Vec<_> = fs::read_dir(self.path(directory))
            .unwrap()
            .map(|entry| entry.unwrap().file_name().into_string().unwrap())
            .collect();
        names.sort_unstable();
        names
    }

    fn start(&self) -> Server {
        let mut child = self
            .cli()
            .arg("server")
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let stderr = child.stderr.take().unwrap();
        let (sender, logs) = mpsc::channel();
        thread::spawn(move || {
            for line in BufReader::new(stderr).lines().map_while(Result::ok) {
                if let Ok(log) = serde_json::from_str::<Value>(&line) {
                    let _ = sender.send(log["fields"].clone());
                }
            }
        });
        let mut server = Server {
            child,
            logs,
            seen: Vec::new(),
            whois: None,
            http: None,
        };
        let address = |fields: Value| fields["address"].as_str().unwrap().parse().unwrap();
        server.whois = Some(address(server.log("WHOIS listening")));
        server.http = Some(address(server.log("GraphQL listening")));
        server
    }
}

fn errors(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

struct Server {
    child: Child,
    logs: mpsc::Receiver<Value>,
    seen: Vec<Value>,
    whois: Option<SocketAddr>,
    http: Option<SocketAddr>,
}

impl Server {
    /// Take the first event starting with this message; others stay available.
    fn log(&mut self, message: &str) -> Value {
        let deadline = Instant::now() + DEADLINE;
        loop {
            let found = self.seen.iter().position(|fields| {
                fields["message"]
                    .as_str()
                    .is_some_and(|text| text.starts_with(message))
            });
            if let Some(index) = found {
                return self.seen.remove(index);
            }
            let left = deadline.saturating_duration_since(Instant::now());
            match self.logs.recv_timeout(left) {
                Ok(fields) => self.seen.push(fields),
                Err(_) => panic!("no log event {message:?} in {:?}", self.seen),
            }
        }
    }

    fn whois(&self, query: &str) -> String {
        exchange(self.whois.unwrap(), query.as_bytes())
    }

    fn post(&self, path: &str, body: Value) -> Value {
        let body = body.to_string();
        let request = format!(
            "POST {path} HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        let response = exchange(self.http.unwrap(), request.as_bytes());
        let (_, body) = response.split_once("\r\n\r\n").unwrap();
        serde_json::from_str(body).unwrap_or_else(|_| panic!("{response}"))
    }

    /// Create one object, which takes one serial.
    fn create(&self, handle: &str) {
        let person = format!(
            "person: Example Operator\naddress: Example Road\nphone: +1 202 555 0100\ne-mail: noc@example.net\nnic-hdl: {handle}\nmnt-by: TEST-MNT\nsource: TEST\n"
        );
        let report = self.post(
            "/v1/submit/",
            json!({"objects":[{"object_text":person}],"passwords":[PASSWORD]}),
        );
        assert_eq!(report["summary"]["successful"], 1, "{report}");
        let query = format!("!mperson,{handle}\n");
        assert!(self.whois(&query).contains("Example Operator"));
    }

    /// The export serial as `!j`, `!J` and GraphQL report it.
    fn reported(&self) -> Option<u64> {
        let short = || -> Option<u64> {
            let short = self.whois("!jTEST\n");
            let line = short.lines().nth(1).unwrap();
            let serial = line.strip_prefix("TEST:Y:-").unwrap().strip_prefix(':');
            serial.map(|serial| serial.parse().unwrap())
        };
        // An export may finish between the queries; compare a quiet moment.
        loop {
            let before = short();
            let others = self.reported_as_json();
            if short() == before {
                assert_eq!(others, [json!(before), json!(before)]);
                return before;
            }
        }
    }

    fn reported_as_json(&self) -> [Value; 2] {
        let long = self.whois("!JTEST\n");
        let (_, long) = long.split_once('\n').unwrap();
        let long: Value = serde_json::from_str(long.strip_suffix("C\n").unwrap()).unwrap();
        let graphql = self.post(
            "/graphql/",
            json!({"query":"{databaseStatus(sources:[\"TEST\"]){serialLastExport}}"}),
        );
        [
            long["TEST"]["serial_last_export"].clone(),
            graphql["data"]["databaseStatus"][0]["serialLastExport"].clone(),
        ]
    }

    fn status_page(&self) -> String {
        exchange(
            self.http.unwrap(),
            b"GET /v1/status/ HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        )
    }

    fn signal(&self, name: &str) {
        let status = Command::new("kill")
            .args([format!("-{name}"), self.child.id().to_string()])
            .status()
            .unwrap();
        assert!(status.success());
    }

    fn stop(&mut self) -> Duration {
        let started = Instant::now();
        self.signal("TERM");
        assert!(self.child.wait().unwrap().success());
        started.elapsed()
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn exchange(address: SocketAddr, request: &[u8]) -> String {
    let mut socket = TcpStream::connect(address).unwrap();
    socket.set_read_timeout(Some(DEADLINE)).unwrap();
    socket.write_all(request).unwrap();
    if request.starts_with(b"!") {
        socket.shutdown(std::net::Shutdown::Write).unwrap();
    }
    let mut response = String::new();
    socket.read_to_string(&mut response).unwrap();
    response
}

/// Wait until an export has written some of its temporary file.
fn exporting(partial: &Path) {
    let started = Instant::now();
    while fs::metadata(partial).map_or(0, |file| file.len()) == 0 {
        assert!(started.elapsed() < DEADLINE, "no export started");
        thread::sleep(Duration::from_millis(1));
    }
}

#[test]
fn both_variants_follow_the_interval_and_the_serial_survives_restart() {
    let settings = "[exports.TEST]\ndestination = \"ROOT/public\"\ndestination_unfiltered = \"ROOT/private\"\ninterval_seconds = 1\n[exports.EMPTY]\ndestination = \"ROOT/public\"\n";
    let registry = Registry::new(settings, 0);
    let mut server = registry.start();
    let first = server.log("RPSL export published");
    server.log("RPSL export published");
    let page = server.status_page();
    let line = page
        .lines()
        .find(|line| line.starts_with(" TEST "))
        .unwrap();
    let serial = first["serial"].as_u64().unwrap();
    assert!(line.trim_end().ends_with(&format!("  {serial}")), "{page}");
    assert!(page.contains(&format!("Last export at serial number: {serial}\n")));
    assert!(page.contains("Last export at serial number: None\n"));
    assert_eq!(
        (&first["source"], &first["objects"]),
        (&json!("TEST"), &json!(1))
    );
    let serial = registry.serial("public");
    assert!(serial > 40);
    assert_eq!(first["serial"], serial);
    assert_eq!(server.reported(), Some(serial));
    server.log("RPSL export skipped");
    assert_eq!(
        registry.files("public"),
        ["TEST.CURRENTSERIAL", "test.db.gz"]
    );
    let (public, private) = (registry.data("public"), registry.data("private"));
    assert!(!public.contains("auth:") && !public.contains("BCRYPT-PW"));
    assert!(private.contains("auth: BCRYPT-PW $2"));
    for (directory, mode) in [("public", 0o644), ("private", 0o640)] {
        for name in ["TEST.CURRENTSERIAL", "test.db.gz"] {
            let file = fs::metadata(registry.path(directory).join(name)).unwrap();
            assert_eq!(file.permissions().mode() & 0o777, mode);
        }
    }

    server.create("ONE-TEST");
    let started = Instant::now();
    while registry.serial("public") < serial + 1 || registry.serial("private") < serial + 1 {
        assert!(started.elapsed() < DEADLINE);
        thread::sleep(Duration::from_millis(20));
    }
    for directory in ["public", "private"] {
        assert!(registry.data(directory).contains("nic-hdl: ONE-TEST\n"));
    }

    // An unavailable directory delays exports and nothing else.
    fs::rename(registry.path("public"), registry.path("unmounted")).unwrap();
    server.log("RPSL export failed; retrying at the next interval");
    assert!(server.whois("!mperson,ONE-TEST\n").contains("Example"));
    fs::rename(registry.path("unmounted"), registry.path("public")).unwrap();
    server.create("TWO-TEST");
    let started = Instant::now();
    while server.reported() != Some(serial + 2) {
        assert!(started.elapsed() < DEADLINE);
        thread::sleep(Duration::from_millis(20));
    }
    server.stop();

    // Before this start's own export: the schedule is gone, the record is not.
    let text = fs::read_to_string(&registry.config).unwrap();
    let blocked = registry.path("public").join(".test.db.gz.partial");
    fs::create_dir(&blocked).unwrap();
    let mut server = registry.start();
    server.log("RPSL export failed; retrying at the next interval");
    assert_eq!(server.reported(), Some(serial + 2));
    server.stop();
    fs::remove_dir(&blocked).unwrap();

    // Without a schedule nothing is written or reported.
    fs::write(&registry.config, text.split_once("[exports").unwrap().0).unwrap();
    fs::remove_file(registry.path("public").join("test.db.gz")).unwrap();
    let mut server = registry.start();
    assert_eq!(server.reported(), None);
    server.stop();
    assert_eq!(registry.files("public"), ["TEST.CURRENTSERIAL"]);
}

#[test]
fn writes_and_interruptions_during_a_long_export_keep_data_and_serial_paired() {
    let settings = "[exports.TEST]\ndestination = \"ROOT/public\"\n";
    let registry = Registry::new(settings, LARGE);
    let partial = registry.path("public").join(".test.db.gz.partial");
    let mut server = registry.start();
    exporting(&partial);
    assert_eq!(server.reported(), None);
    server.create("ONE-TEST");
    assert!(partial.exists(), "the export ended before the write");
    let report = server.log("RPSL export published");
    let serial = registry.serial("public");
    assert_eq!(report["serial"], serial);
    assert_eq!(report["objects"], LARGE + 1);
    let before = registry.data("public");
    assert_eq!(before.matches("aut-num:").count(), LARGE);
    assert!(!before.contains("ONE-TEST") && !before.contains("BCRYPT-PW"));
    drop(before);
    server.stop();

    // A killed export leaves the previous pair and is reported as such.
    let mut server = registry.start();
    exporting(&partial);
    assert_eq!(server.reported(), Some(serial));
    server.signal("KILL");
    server.child.wait().unwrap();
    assert!(partial.exists());
    assert_eq!(registry.serial("public"), serial);
    assert!(!registry.data("public").contains("ONE-TEST"));

    // Shutdown cancels the scan instead of finishing it.
    let mut server = registry.start();
    exporting(&partial);
    let elapsed = server.stop();
    assert!(elapsed < Duration::from_secs(5), "{elapsed:?}");
    assert_eq!(
        registry.files("public"),
        ["TEST.CURRENTSERIAL", "test.db.gz"]
    );
    assert_eq!(registry.serial("public"), serial);

    let mut server = registry.start();
    server.log("RPSL export published");
    assert_eq!(server.reported(), Some(serial + 1));
    assert_eq!(registry.serial("public"), serial + 1);
    assert!(registry.data("public").contains("nic-hdl: ONE-TEST\n"));
    server.stop();
}

#[test]
fn an_export_which_would_use_the_reserve_is_refused_while_serving() {
    let settings = "[exports.TEST]\ndestination = \"ROOT/public\"\ninterval_seconds = 1\nmin_free_bytes = 1125899906842624\n";
    let registry = Registry::new(settings, 0);
    let mut server = registry.start();
    for _ in 0..2 {
        let failure = server.log("RPSL export failed; retrying at the next interval");
        assert!(
            failure["error"]
                .as_str()
                .unwrap()
                .contains("min_free_bytes")
        );
    }
    assert!(server.whois("!mmntner,TEST-MNT\n").contains("TEST-MNT"));
    assert_eq!(server.reported(), None);
    server.stop();
    assert!(registry.files("public").is_empty());
}

#[test]
fn unusable_destinations_are_refused_before_serving() {
    let registry = Registry::new("", 0);
    let base = fs::read_to_string(&registry.config).unwrap();
    let root = registry.root.path().display();
    for (settings, reason) in [
        (
            format!("[exports.TEST]\ndestination = \"{root}/absent\"\n"),
            "absent",
        ),
        (
            format!(
                "[exports.TEST]\ndestination = \"{root}/public\"\ndestination_unfiltered = \"{root}/public\"\n"
            ),
            "outside every filtered",
        ),
        (
            format!("[exports.OTHER]\ndestination = \"{root}/public\"\n"),
            "unknown export source",
        ),
        (
            format!("[exports.TEST]\ndestination = \"{root}/public\"\ntimer = 5\n"),
            "unknown field",
        ),
        (
            "[exports.TEST]\ninterval_seconds = 5\n".into(),
            "requires destination",
        ),
    ] {
        fs::write(&registry.config, format!("{base}{settings}")).unwrap();
        for command in [&["config", "check"][..], &["server"]] {
            let output = registry.cli().args(command).output().unwrap();
            assert!(!output.status.success());
            assert!(errors(&output).contains(reason), "{}", errors(&output));
        }
    }
}
