//! Scheduled snapshot imports by the real daemon: first load, scratch files,
//! a killed import and the refused storage format.
#![cfg(unix)]
use std::fmt::Write as _;
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

const DEADLINE: Duration = Duration::from_secs(120);

struct Lab {
    root: tempfile::TempDir,
}

struct Server {
    child: Child,
    logs: mpsc::Receiver<String>,
    whois: SocketAddr,
}

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl Lab {
    fn new() -> Self {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().display();
        fs::write(
            root.path().join("irrd.toml"),
            format!(
                "database = \"{path}/registry.redb\"\nsources = [\"TEST\"]\n\
                 listen = \"127.0.0.1:0\"\nmax_connections = 8\nio_timeout_seconds = 10\n\
                 max_snapshot_bytes = 268435456\nsnapshot_control_reserve_bytes = 1048576\n\
                 [imports.TEST]\nurls = [\"file://{path}/snapshot\"]\ninterval_seconds = 2\n"
            ),
        )
        .unwrap();
        Self { root }
    }

    fn path(&self, name: &str) -> PathBuf {
        self.root.path().join(name)
    }

    fn publish(&self, count: usize, name: &str) {
        let mut text = String::new();
        for index in 0..count {
            write!(
                text,
                "aut-num: AS{}\nas-name: {name}\nsource: TEST\n\n",
                100_000 + index
            )
            .unwrap();
        }
        fs::write(self.path("new"), text).unwrap();
        fs::rename(self.path("new"), self.path("snapshot")).unwrap();
    }

    fn command(&self) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_rust-irrd"));
        command
            .arg("--config")
            .arg(self.path("irrd.toml"))
            .arg("server")
            // Nothing may depend on a temporary directory, which can be in memory.
            .env("TMPDIR", "/nonexistent")
            .env_remove("RUST_LOG");
        command
    }

    fn start(&self) -> Server {
        let mut child = self
            .command()
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let stderr = child.stderr.take().unwrap();
        let (sender, logs) = mpsc::channel();
        thread::spawn(move || {
            for line in BufReader::new(stderr).lines().map_while(Result::ok) {
                let _ = sender.send(line);
            }
        });
        let mut server = Server {
            child,
            logs,
            whois: ([127, 0, 0, 1], 0).into(),
        };
        let line = server.log("WHOIS listening");
        let log: serde_json::Value = serde_json::from_str(&line).unwrap();
        let address = log["fields"]["address"].as_str().unwrap();
        server.whois = address.parse().unwrap();
        server
    }

    /// What the daemon says when it does not start.
    fn refusal(&self) -> String {
        let mut child = self.command().stderr(Stdio::piped()).spawn().unwrap();
        let end = Instant::now() + DEADLINE;
        while child.try_wait().unwrap().is_none() {
            if Instant::now() > end {
                let _ = child.kill();
                panic!("the daemon started");
            }
            thread::sleep(Duration::from_millis(20));
        }
        let output = child.wait_with_output().unwrap();
        assert!(!output.status.success());
        String::from_utf8_lossy(&output.stderr).into_owned()
    }

    fn failures(&self) -> u64 {
        let record = fs::read(self.path("registry.redb.imports/TEST.json")).unwrap();
        let record: serde_json::Value = serde_json::from_slice(&record).unwrap();
        record["failures"].as_u64().unwrap()
    }
}

impl Server {
    fn log(&self, message: &str) -> String {
        let end = Instant::now() + DEADLINE;
        loop {
            let left = end.saturating_duration_since(Instant::now());
            let line = self.logs.recv_timeout(left).expect(message);
            if line.contains(message) {
                return line;
            }
        }
    }

    fn name(&self) -> String {
        let mut socket = TcpStream::connect(self.whois).unwrap();
        socket.set_read_timeout(Some(DEADLINE)).unwrap();
        socket.write_all(b"!maut-num,AS100000\n").unwrap();
        let mut reply = String::new();
        socket.read_to_string(&mut reply).unwrap();
        let line = reply.lines().find(|line| line.starts_with("as-name:"));
        line.map_or("", |line| line[8..].trim()).to_owned()
    }
}

#[test]
fn a_killed_import_leaves_the_old_data_and_waits_before_the_next() {
    let lab = Lab::new();
    lab.publish(100, "FIRST");
    let server = lab.start();
    server.log("snapshot imported");
    assert_eq!(server.name(), "FIRST");
    assert_eq!(lab.failures(), 0);
    drop(server);

    // Large enough to be killed in the middle.
    lab.publish(60_000, "SECOND");
    let server = lab.start();
    let end = Instant::now() + DEADLINE;
    while !lab.path("registry.redb.imports/TEST").exists() {
        assert!(Instant::now() < end);
        thread::sleep(Duration::from_millis(5));
    }
    assert_eq!(server.name(), "FIRST");
    drop(server);
    assert_eq!(lab.failures(), 1);

    let server = lab.start();
    let started = Instant::now();
    assert_eq!(server.name(), "FIRST");
    server.log("snapshot imported");
    assert!(started.elapsed() > Duration::from_secs(1));
    assert_eq!(server.name(), "SECOND");
    assert!(!lab.path("registry.redb.imports/TEST").exists());
    assert_eq!(lab.failures(), 0);
}

#[test]
fn a_database_which_is_not_compact_is_refused_at_start() {
    let lab = Lab::new();
    lab.publish(10, "FIRST");
    let status = Command::new(env!("CARGO_BIN_EXE_rust-irrd"))
        .arg("--config")
        .arg(lab.path("irrd.toml"))
        .args(["import", "snapshot", "--source", "TEST", "--file"])
        .arg(lab.path("snapshot"))
        .stdout(Stdio::null())
        .status()
        .unwrap();
    assert!(status.success());
    let text = lab.refusal();
    assert!(
        text.contains("[imports] requires a compact database"),
        "{text}"
    );
    // A missing one is created.
    fs::remove_file(lab.path("registry.redb")).unwrap();
    let server = lab.start();
    server.log("snapshot imported");
    assert_eq!(server.name(), "FIRST");
}

#[test]
fn a_missing_database_with_other_sources_is_not_replaced_by_an_empty_one() {
    let lab = Lab::new();
    lab.publish(10, "FIRST");
    let config = fs::read_to_string(lab.path("irrd.toml")).unwrap();
    for (sources, more) in [
        ("[\"TEST\", \"OWN\"]", "authoritative_sources = [\"OWN\"]\n"),
        ("[\"TEST\", \"OWN\"]", ""),
    ] {
        let changed = config.replace(
            "sources = [\"TEST\"]\n",
            &format!("sources = {sources}\n{more}"),
        );
        assert_ne!(changed, config);
        fs::write(lab.path("irrd.toml"), changed).unwrap();
        let text = lab.refusal();
        assert!(text.contains("[imports] cannot load OWN"), "{text}");
        assert!(!lab.path("registry.redb").exists());
    }
}
