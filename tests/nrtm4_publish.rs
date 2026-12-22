//! Scheduled NRTMv4 publication from the real daemon: timer, status, kill,
//! restart, reload, and the offline client as a reader.
#![cfg(unix)]
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use p256::ecdsa::SigningKey;
use p256::pkcs8::{EncodePrivateKey, EncodePublicKey, LineEnding};
use serde_json::{Value, json};

const DEADLINE: Duration = Duration::from_secs(180);
const PASSWORD: &str = "publication test secret";

struct Lab {
    root: tempfile::TempDir,
    config: PathBuf,
}

fn command(config: &Path) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_rust-irrd"));
    command.arg("--config").arg(config).env_remove("RUST_LOG");
    command
}

fn successful(command: &mut Command) -> String {
    let output: Output = command.output().unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout).unwrap()
}

impl Lab {
    fn new() -> Self {
        let root = tempfile::tempdir().unwrap();
        let path = root.path();
        fs::create_dir(path.join("feed")).unwrap();
        // A throwaway key.
        let key = SigningKey::from_slice(&[7; 32]).unwrap();
        let private = path.join("active.pem");
        fs::write(&private, key.to_pkcs8_pem(LineEnding::LF).unwrap()).unwrap();
        fs::set_permissions(&private, fs::Permissions::from_mode(0o600)).unwrap();
        let public = key.verifying_key().to_public_key_pem(LineEnding::LF);
        fs::write(path.join("active.pub"), public.unwrap()).unwrap();
        let config = path.join("irrd.toml");
        let text = r#"database = "ROOT/registry.redb"
sources = ["TEST"]
authoritative_sources = ["TEST"]
listen = "127.0.0.1:0"
http_listen = "127.0.0.1:0"
http_authoritative_updates = true
status_access_list = ["127.0.0.1"]
max_connections = 8
io_timeout_seconds = 10
max_snapshot_bytes = 1048576
[nrtm4_publish.TEST]
directory = "ROOT/feed"
private_key = "ROOT/active.pem"
min_free_bytes = 1048576
"#;
        fs::write(&config, text.replace("ROOT", path.to_str().unwrap())).unwrap();
        fs::write(
            path.join("client.toml"),
            "database = \"client.redb\"\nsources = [\"TEST\"]\nlisten = \"127.0.0.1:0\"\nmax_connections = 4\nio_timeout_seconds = 5\nmax_snapshot_bytes = 1048576\n",
        )
        .unwrap();
        let lab = Self { root, config };
        lab.load();
        lab
    }

    /// Load the authority as a whole, which its journal does not describe.
    fn load(&self) {
        let hash = bcrypt::hash_with_salt(PASSWORD, 4, [3; 16]).unwrap();
        let fixture = self.path("fixture.rpsl");
        fs::write(
            &fixture,
            format!("mntner: TEST-MNT\nauth: BCRYPT-PW {hash}\nmnt-by: TEST-MNT\nsource: TEST\n"),
        )
        .unwrap();
        successful(
            command(&self.config)
                .args(["import", "snapshot", "--source", "TEST"])
                .args(["--authoritative-restore", "--file"])
                .arg(&fixture),
        );
    }

    fn path(&self, name: &str) -> PathBuf {
        self.root.path().join(name)
    }

    fn notification(&self) -> Value {
        let text = fs::read(self.path("feed/public/update-notification-file.jose")).unwrap();
        let body = text.split(|byte| *byte == b'.').nth(1).unwrap();
        serde_json::from_slice(&URL_SAFE_NO_PAD.decode(body).unwrap()).unwrap()
    }

    /// Let the offline client follow, and return all it holds.
    fn follow(&self) -> String {
        let client = self.path("client.toml");
        let status = if self.path("client.redb").exists() {
            let mut status = command(&client);
            successful(status.args(["source", "status", "--source", "TEST"]))
        } else {
            "{}".into()
        };
        let status: Value = serde_json::from_str(&status).unwrap();
        let current = self.notification();
        let mut apply = command(&client);
        apply
            .args([
                "source",
                "apply-nrtm4",
                "--source",
                "TEST",
                "--notification",
            ])
            .arg(self.path("feed/public/update-notification-file.jose"));
        let file = |reference: &Value| {
            let name = reference["url"].as_str().unwrap();
            let path = self.path("feed/public").join(name);
            assert_eq!(
                fs::metadata(&path).unwrap().permissions().mode() & 0o777,
                0o644
            );
            path
        };
        let known = &status["nrtm4"];
        let mut version = known["version"].as_u64().unwrap_or(0);
        if known.is_null() {
            apply.arg("--public-key").arg(self.path("active.pub"));
        }
        if known["session_id"] != current["session_id"] {
            apply.arg("--file").arg(file(&current["snapshot"]));
            version = current["snapshot"]["version"].as_u64().unwrap();
        }
        for delta in current["deltas"].as_array().unwrap() {
            if delta["version"].as_u64().unwrap() > version {
                apply.arg("--file").arg(file(delta));
            }
        }
        successful(&mut apply);
        self.export(&client)
    }

    fn export(&self, config: &Path) -> String {
        let file = self.path("export.rpsl");
        let _ = fs::remove_file(&file);
        successful(
            command(config)
                .args([
                    "export", "snapshot", "--source", "TEST", "--public", "--file",
                ])
                .arg(&file),
        );
        fs::read_to_string(file).unwrap()
    }

    fn start(&self) -> Server {
        let mut child = command(&self.config)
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

    fn get(&self, path: &str) -> String {
        exchange(
            self.http.unwrap(),
            format!("GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
                .as_bytes(),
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

#[test]
fn a_reader_follows_the_daemon_across_kill_restart_and_reload() {
    let lab = Lab::new();
    successful(command(&lab.config).args(["config", "check"]));
    let mut server = lab.start();
    let first = server.log("NRTMv4 publication updated");
    assert_eq!(
        (&first["version"], &first["snapshot_objects"]),
        (&json!(1), &json!(1))
    );
    let held = lab.follow();
    assert!(held.contains("TEST-MNT") && !held.contains("auth:"));
    let mode = |name: &str| fs::metadata(lab.path(name)).unwrap().permissions().mode() & 0o777;
    assert_eq!(
        (mode("feed/public"), mode("feed/publisher.json")),
        (0o755, 0o600)
    );

    // Published by the timer, and reported everywhere.
    server.create("ONE-TEST");
    let second = server.log("NRTMv4 publication updated");
    assert_eq!(
        (&second["version"], &second["changes"]),
        (&json!(2), &json!(1))
    );
    let session = first["session"].as_str().unwrap();
    assert_eq!(second["session"], session);
    let long = server.whois("!JTEST\n");
    let (_, long) = long.split_once('\n').unwrap();
    let long: Value = serde_json::from_str(long.strip_suffix("C\n").unwrap()).unwrap();
    let long = &long["TEST"];
    let graphql = server.post(
        "/graphql/",
        json!({"query":"{databaseStatus(sources:[\"TEST\"]){nrtm4ServerSessionId nrtm4ServerVersion nrtm4ServerLastSnapshotVersion nrtm4ServerLastUpdateNotificationFileUpdate}}"}),
    );
    let graphql = &graphql["data"]["databaseStatus"][0];
    let updated = &long["nrtm4_server_last_update_notification_file_update"];
    assert!(updated.as_str().unwrap().ends_with("+00:00"), "{updated}");
    for (name, field, value) in [
        (
            "nrtm4_server_session_id",
            "nrtm4ServerSessionId",
            json!(session),
        ),
        ("nrtm4_server_version", "nrtm4ServerVersion", json!(2)),
        (
            "nrtm4_server_last_snapshot_version",
            "nrtm4ServerLastSnapshotVersion",
            json!(1),
        ),
        (
            "nrtm4_server_last_update_notification_file_update",
            "nrtm4ServerLastUpdateNotificationFileUpdate",
            updated.clone(),
        ),
    ] {
        assert_eq!((&long[name], &graphql[field]), (&value, &value), "{name}");
    }
    let page = server.get("/v1/status/");
    for line in [
        format!("NRTMv4 server: current session: {session}\n"),
        "NRTMv4 server: current version: 2\n".into(),
        "NRTMv4 server: number of deltas: 1\n".into(),
        "NRTMv4 server: state: published\n".into(),
        "NRTMv4 server: last error: None\n".into(),
    ] {
        assert!(page.contains(&line), "{page}");
    }
    let metrics = server.get("/metrics");
    assert!(
        metrics.contains("rirrd_nrtm4_server_version{source=\"TEST\"} 2\n"),
        "{metrics}"
    );

    // A key which could not start the daemon is refused by a reload as well.
    let text = fs::read_to_string(&lab.config).unwrap();
    fs::write(&lab.config, text.replace("active.pem", "absent.pem")).unwrap();
    server.signal("HUP");
    let refused = server.log("configuration reload rejected");
    assert!(refused["error"].as_str().unwrap().contains("nrtm4_publish"));
    fs::write(&lab.config, text).unwrap();

    server.create("TWO-TEST");
    server.signal("KILL");
    server.child.wait().unwrap();
    // The session goes on with exactly the change nobody has seen yet.
    let mut server = lab.start();
    let third = server.log("NRTMv4 publication updated");
    assert_eq!(
        (&third["version"], &third["changes"]),
        (&json!(3), &json!(1))
    );
    assert_eq!(third["session"], session);
    let elapsed = server.stop();
    assert!(elapsed < Duration::from_secs(10), "{elapsed:?}");
    assert_eq!(lab.follow(), lab.export(&lab.config));

    // Loaded again as a whole: the reader is told to start over.
    lab.load();
    let mut server = lab.start();
    server.log("NRTMv4 session could not continue");
    let fourth = server.log("NRTMv4 publication updated");
    assert_eq!(fourth["version"], 1);
    assert_ne!(fourth["session"], session);
    server.stop();
    let held = lab.follow();
    assert_eq!(held, lab.export(&lab.config));
    assert!(!held.contains("ONE-TEST"));

    // An unusable key stops the start, and is not quoted.
    fs::set_permissions(lab.path("active.pem"), fs::Permissions::from_mode(0o644)).unwrap();
    let output = command(&lab.config).arg("server").output().unwrap();
    assert!(!output.status.success());
    let error = String::from_utf8_lossy(&output.stderr);
    assert!(
        error.contains("owner-only") && !error.contains("BEGIN"),
        "{error}"
    );
}
