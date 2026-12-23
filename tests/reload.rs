//! Changes to sources and their scheduled workers applied by SIGHUP to the
//! real daemon.
#![cfg(unix)]
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
    mpsc,
};
use std::thread;
use std::time::{Duration, Instant};

use p256::ecdsa::SigningKey;
use p256::pkcs8::{EncodePrivateKey, EncodePublicKey, LineEnding};
use serde_json::{Value, json};

const DEADLINE: Duration = Duration::from_secs(120);
/// How long a worker waits for a peer which does not answer.
const IO_SECONDS: u64 = 6;

fn until(what: &str, mut done: impl FnMut() -> bool) {
    let end = Instant::now() + DEADLINE;
    while !done() {
        assert!(Instant::now() < end, "{what}");
        thread::sleep(Duration::from_millis(20));
    }
}

/// An NRTMv3 server without news, or one which never answers.
struct Peer {
    address: SocketAddr,
    requests: Arc<AtomicUsize>,
}

impl Peer {
    fn new(answers: bool) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let requests = Arc::new(AtomicUsize::new(0));
        let seen = requests.clone();
        thread::spawn(move || {
            let mut held = Vec::new();
            for socket in listener.incoming() {
                let mut socket = socket.unwrap();
                let mut line = String::new();
                let _ = BufReader::new(socket.try_clone().unwrap()).read_line(&mut line);
                assert!(line.contains(":3:42-LAST"), "{line}");
                seen.fetch_add(1, Ordering::SeqCst);
                if answers {
                    let _ =
                        socket.write_all(b"% Warning: there are no newer updates available\n\n");
                } else {
                    held.push(socket);
                }
            }
        });
        Self { address, requests }
    }

    fn requests(&self) -> usize {
        self.requests.load(Ordering::SeqCst)
    }

    /// The mirror table of `source`. It asks once, then waits for an hour.
    fn mirror(&self, source: &str) -> String {
        format!(
            "[nrtm3_sync.{source}]\nendpoint = \"{}\"\ninterval_seconds = 3600\nbase_serial = 41\n",
            self.address
        )
    }
}

struct Lab {
    root: tempfile::TempDir,
}

struct Server {
    child: Child,
    logs: mpsc::Receiver<Value>,
    whois: SocketAddr,
    http: SocketAddr,
}

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl Lab {
    /// A compact registry with one object in each of these sources.
    fn new(sources: &[&str]) -> Self {
        let lab = Self {
            root: tempfile::tempdir().unwrap(),
        };
        lab.configure(sources, "", "");
        for source in sources {
            let file = lab.path("fixture");
            fs::write(&file, format!("aut-num: AS64496\nsource: {source}\n")).unwrap();
            let import = Command::new(env!("CARGO_BIN_EXE_rust-irrd"))
                .arg("--config")
                .arg(lab.path("irrd.toml"))
                .args(["import", "snapshot", "--compact", "--source", source])
                .arg("--file")
                .arg(&file)
                .output()
                .unwrap();
            let error = String::from_utf8_lossy(&import.stderr);
            assert!(import.status.success(), "{error}");
        }
        lab
    }

    fn path(&self, name: &str) -> PathBuf {
        self.root.path().join(name)
    }

    fn configure(&self, sources: &[&str], keys: &str, tables: &str) {
        let path = self.root.path().display();
        let text = format!(
            "database = \"{path}/registry.redb\"\nsources = {sources:?}\n\
             listen = \"127.0.0.1:0\"\nhttp_listen = \"127.0.0.1:0\"\n\
             status_access_list = [\"127.0.0.1\"]\nmax_connections = 8\n\
             io_timeout_seconds = {IO_SECONDS}\nmax_snapshot_bytes = 268435456\n\
             snapshot_control_reserve_bytes = 1048576\n{keys}\n{tables}"
        );
        fs::write(self.path("irrd.toml"), text).unwrap();
    }

    fn objects(&self, name: &str, count: usize) {
        let text: String = (0..count)
            .map(|index| {
                format!(
                    "aut-num: AS{}\nas-name: {name}\nsource: TEST\n\n",
                    64496 + index
                )
            })
            .collect();
        fs::write(self.path(name), text).unwrap();
    }

    fn import(&self, name: &str) -> String {
        format!(
            "[imports.TEST]\nurls = [\"file://{}\"]\n",
            self.path(name).display()
        )
    }

    fn start(&self) -> Server {
        let mut child = Command::new(env!("CARGO_BIN_EXE_rust-irrd"))
            .arg("--config")
            .arg(self.path("irrd.toml"))
            .arg("server")
            .env_remove("RUST_LOG")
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
        let unknown = ([127, 0, 0, 1], 0).into();
        let mut server = Server {
            child,
            logs,
            whois: unknown,
            http: unknown,
        };
        // The two listeners start in either order.
        while server.whois == unknown || server.http == unknown {
            let fields = server.logs.recv_timeout(DEADLINE).unwrap();
            let address = || fields["address"].as_str().unwrap().parse().unwrap();
            match fields["message"].as_str() {
                Some("WHOIS listening") => server.whois = address(),
                Some("GraphQL listening") => server.http = address(),
                _ => {}
            }
        }
        server
    }
}

impl Server {
    /// The next log event with this message, and the messages before it.
    fn log(&self, message: &str) -> (Value, Vec<String>) {
        let end = Instant::now() + DEADLINE;
        let mut before = Vec::new();
        loop {
            let left = end.saturating_duration_since(Instant::now());
            let fields = self
                .logs
                .recv_timeout(left)
                .unwrap_or_else(|_| panic!("no {message:?} after {before:?}"));
            if fields["message"] == message {
                return (fields, before);
            }
            before.push(fields["message"].as_str().unwrap_or_default().to_owned());
        }
    }

    fn signal(&self, name: &str) {
        let status = Command::new("kill")
            .args([format!("-{name}"), self.child.id().to_string()])
            .status()
            .unwrap();
        assert!(status.success());
    }

    fn reload(&self) {
        self.signal("HUP");
        self.log("configuration reloaded");
    }

    fn refused(&self) -> String {
        self.signal("HUP");
        let (fields, _) = self.log("configuration reload rejected; running settings retained");
        fields["error"].as_str().unwrap().to_owned()
    }

    fn whois(&self, query: &str) -> String {
        let mut socket = TcpStream::connect(self.whois).unwrap();
        socket.set_read_timeout(Some(DEADLINE)).unwrap();
        writeln!(socket, "{query}").unwrap();
        let mut reply = String::new();
        socket.read_to_string(&mut reply).unwrap();
        reply
    }

    fn http(&self, head: &str, body: &str) -> String {
        let mut socket = TcpStream::connect(self.http).unwrap();
        socket.set_read_timeout(Some(DEADLINE)).unwrap();
        write!(
            socket,
            "{head} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\
             Content-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        )
        .unwrap();
        let mut reply = String::new();
        socket.read_to_string(&mut reply).unwrap();
        reply.split_once("\r\n\r\n").unwrap().1.to_owned()
    }

    fn get(&self, path: &str) -> String {
        self.http(&format!("GET {path}"), "")
    }

    fn status(&self, source: &str) -> Value {
        let mirrors: Value = serde_json::from_str(&self.get("/ui/mirrors.json")).unwrap();
        mirrors["sources"][source].clone()
    }

    /// The answers of every interface about which sources there are.
    fn sources(&self) -> [String; 4] {
        let query = json!({"query": "{databaseStatus{source}}"}).to_string();
        let reply: Value = serde_json::from_str(&self.http("POST /graphql", &query)).unwrap();
        let rows = reply["data"]["databaseStatus"].as_array().unwrap();
        let names: Vec<_> = rows
            .iter()
            .map(|row| row["source"].as_str().unwrap())
            .collect();
        let whois = self.whois("!s-lc");
        let meta: Value = serde_json::from_str(&self.get("/ui/meta.json")).unwrap();
        [
            whois.lines().nth(1).unwrap().to_owned(),
            self.get("/v1/whois/?q=!s-lc"),
            names.join(","),
            meta["sources"].to_string(),
        ]
    }

    fn stopped(&mut self, within: Duration) {
        let end = Instant::now() + within;
        loop {
            if let Some(status) = self.child.try_wait().unwrap() {
                assert!(status.success(), "{status}");
                return;
            }
            assert!(Instant::now() < end, "still running");
            thread::sleep(Duration::from_millis(20));
        }
    }
}

#[test]
fn a_mirror_is_added_changed_and_removed_while_another_keeps_its_connection() {
    let lab = Lab::new(&["TEST", "OTHER"]);
    let (other, first, second) = (Peer::new(true), Peer::new(true), Peer::new(true));
    let kept = other.mirror("OTHER");
    lab.configure(&["TEST", "OTHER"], "", &kept);
    let mut server = lab.start();
    until("the first mirror", || {
        server.status("OTHER")["state"] == "following"
    });
    let before = server.status("OTHER");

    lab.configure(
        &["TEST", "OTHER"],
        "",
        &(kept.clone() + &first.mirror("TEST")),
    );
    server.reload();
    until("the added mirror", || {
        server.status("TEST")["state"] == "following"
    });
    assert_eq!(first.requests(), 1);
    assert!(
        server
            .get("/v1/status/")
            .contains(&format!("port {}", first.address.port()))
    );
    let metrics = server.get("/metrics");
    assert!(metrics.contains("rirrd_mirror_following{source=\"TEST\"} 1"));

    // Nothing of a file with a mistake or a restart-only key is applied.
    let changed = kept.clone() + &second.mirror("TEST");
    lab.configure(&["TEST", "OTHER"], "log_level = \"loud\"", &changed);
    assert!(server.refused().contains("log_level"));
    lab.configure(&["TEST", "OTHER"], "worker_threads = 3", &changed);
    assert_eq!(
        server.refused(),
        "restart required for changed keys: worker_threads"
    );

    lab.configure(&["TEST", "OTHER"], "", &changed);
    server.reload();
    until("the changed mirror", || second.requests() == 1);
    assert_eq!(first.requests(), 1);
    assert!(
        server
            .get("/v1/status/")
            .contains(&format!("port {}", second.address.port()))
    );

    server.log("worker started");
    lab.configure(&["TEST", "OTHER"], "", &kept);
    server.signal("HUP");
    server.log("worker stopped");
    assert!(server.status("TEST").is_null());
    let metrics = server.get("/metrics");
    assert!(!metrics.contains("rirrd_mirror_following{source=\"TEST\"}"));
    assert!(metrics.contains("rirrd_source_objects{source=\"TEST\"} 1"));
    assert!(server.whois("!maut-num,AS64496").contains("source:"));

    // The other mirror neither asked again nor started over.
    assert_eq!(other.requests(), 1);
    assert_eq!(server.status("OTHER"), before);
    server.signal("TERM");
    // Idle workers end at once, well before the drain is cut short.
    server.stopped(Duration::from_secs(IO_SECONDS));
}

#[test]
fn a_slow_stop_holds_up_neither_queries_nor_other_sources_nor_later_reloads() {
    let lab = Lab::new(&["TEST", "OTHER"]);
    let (silent, skipped) = (Peer::new(false), Peer::new(true));
    let (last, other) = (Peer::new(true), Peer::new(true));
    lab.configure(&["TEST", "OTHER"], "", &silent.mirror("TEST"));
    let mut server = lab.start();
    until("the first request", || silent.requests() == 1);
    let asked = Instant::now();

    // Two reloads while the first worker still waits for its peer.
    lab.configure(&["TEST", "OTHER"], "", &skipped.mirror("TEST"));
    server.reload();
    let tables = last.mirror("TEST") + &other.mirror("OTHER");
    lab.configure(&["TEST", "OTHER"], "", &tables);
    server.reload();
    until("the other source", || other.requests() == 1);
    assert!(server.whois("!maut-num,AS64496").contains("source:"));
    // The replacement waits for its predecessor.
    assert!(asked.elapsed() < Duration::from_secs(IO_SECONDS - 2));
    assert_eq!(last.requests(), 0);
    let (_, before) = server.log("worker stopped");
    assert!(!before.contains(&"worker started".into()), "{before:?}");
    until("the last file", || last.requests() == 1);
    assert_eq!((silent.requests(), skipped.requests()), (1, 0));

    // A stop during a reload is as bounded as any other.
    lab.configure(&["TEST", "OTHER"], "", &silent.mirror("TEST"));
    server.reload();
    until("the silent peer again", || silent.requests() == 2);
    lab.configure(&["TEST", "OTHER"], "", &skipped.mirror("TEST"));
    server.signal("HUP");
    server.log("worker stopping");
    server.signal("TERM");
    server.stopped(Duration::from_secs(IO_SECONDS * 2 + 5));
    assert_eq!(skipped.requests(), 0);
}

#[test]
fn a_reload_during_an_import_rolls_it_back_before_the_next_one() {
    let lab = Lab::new(&["TEST"]);
    // Large enough to be stopped in the middle.
    lab.objects("LARGE", 60_000);
    lab.objects("SMALL", 10);
    let mut server = lab.start();
    lab.configure(&["TEST"], "", &lab.import("LARGE"));
    server.reload();
    let workspace = lab.path("registry.redb.imports/TEST");
    until("the import", || workspace.exists());
    assert_eq!(server.status("TEST")["state"], "importing");

    lab.configure(&["TEST"], "", &lab.import("SMALL"));
    server.reload();
    let (_, before) = server.log("snapshot imported");
    assert!(!before.contains(&"snapshot imported".into()));
    let order: Vec<_> = before.iter().filter(|m| m.starts_with("worker")).collect();
    assert_eq!(order, ["worker stopped", "worker started"]);
    assert!(server.whois("!maut-num,AS64496").contains("SMALL"));
    let metrics = server.get("/metrics");
    assert!(metrics.contains("rirrd_source_objects{source=\"TEST\"} 10"));

    // The interval did not change, so nothing starts.
    server.reload();
    lab.configure(&["TEST"], "", "");
    server.signal("HUP");
    let (_, before) = server.log("worker stopped");
    assert!(!before.contains(&"worker started".into()), "{before:?}");
    assert!(server.status("TEST").is_null());
    assert!(server.whois("!maut-num,AS64496").contains("SMALL"));
    server.signal("TERM");
    // Idle workers end at once, well before the drain is cut short.
    server.stopped(Duration::from_secs(IO_SECONDS));
}

#[test]
fn an_import_over_ftp_needs_consent_and_is_not_called_authenticated() {
    let lab = Lab::new(&["TEST"]);
    lab.configure(&["TEST"], "", "");
    let server = lab.start();
    let table = "[imports.TEST]\nurls = [\"ftp://127.0.0.1:1/data\"]\n";
    lab.configure(&["TEST"], "", table);
    assert!(server.refused().contains("allow_plaintext"));
    lab.configure(&["TEST"], "", &format!("{table}allow_plaintext = true\n"));
    server.reload();
    until("the import", || !server.status("TEST").is_null());
    assert_eq!(server.status("TEST")["transport_authenticated"], false);
}

#[test]
fn exports_follow_the_file_and_startup_checks_are_repeated() {
    let lab = Lab::new(&["TEST"]);
    let server = lab.start();
    let export = |name: &str| {
        let path = lab.path(name);
        format!("[exports.TEST]\ndestination = {path:?}\nmin_free_bytes = 1048576\n")
    };
    lab.configure(&["TEST"], "", &export("one"));
    assert!(server.refused().contains("exports.TEST directory"));
    for name in ["one", "two"] {
        fs::create_dir(lab.path(name)).unwrap();
        lab.configure(&["TEST"], "", &export(name));
        server.reload();
        let file = lab.path(name).join("test.db.gz");
        until("the export", || file.exists());
    }
    server.log("worker started");
    fs::remove_file(lab.path("one/test.db.gz")).unwrap();
    lab.configure(&["TEST"], "", "");
    server.signal("HUP");
    server.log("worker stopped");
    assert!(lab.path("two/test.db.gz").exists());
    assert!(!lab.path("one/test.db.gz").exists());

    // A first NRTMv4 synchronisation needs a trusted key.
    let table = "[nrtm4_sync.TEST]\nnotification_url = \"https://127.0.0.1:9/unf.jose\"\ninterval_seconds = 60\n";
    lab.configure(&["TEST"], "", table);
    assert!(server.refused().contains("needs an independently trusted"));
    let key = SigningKey::from_slice(&[7; 32]).unwrap();
    let public = key.verifying_key().to_public_key_pem(LineEnding::LF);
    fs::write(lab.path("peer.pem"), public.unwrap()).unwrap();
    lab.configure(
        &["TEST"],
        "",
        &format!("{table}public_key = \"peer.pem\"\n"),
    );
    server.reload();
    until("the NRTMv4 mirror", || {
        server.status("TEST")["state"] == "error"
    });
    lab.configure(&["TEST"], "", "");
    server.signal("HUP");
    server.log("worker stopped");
    assert!(server.status("TEST").is_null());
}

#[test]
fn nrtm4_replaces_an_nrtm3_mirror_only_after_it_ended() {
    let lab = Lab::new(&["TEST"]);
    let silent = Peer::new(false);
    lab.configure(&["TEST"], "", &silent.mirror("TEST"));
    let server = lab.start();
    until("the first request", || silent.requests() == 1);
    let key = SigningKey::from_slice(&[7; 32]).unwrap();
    let public = key.verifying_key().to_public_key_pem(LineEnding::LF);
    fs::write(lab.path("peer.pem"), public.unwrap()).unwrap();
    let nrtm4 = format!(
        "[nrtm4_sync.TEST]\nnotification_url = \"https://127.0.0.1:9/unf.jose\"\ninterval_seconds = 60\npublic_key = {:?}\n",
        lab.path("peer.pem")
    );
    lab.configure(&["TEST"], "", &nrtm4);
    assert!(server.refused().contains("remove nrtm3_sync.TEST"));

    // Told to stop, but it still waits for its peer and could commit.
    lab.configure(&["TEST"], "", "");
    server.signal("HUP");
    server.log("worker stopping");
    lab.configure(&["TEST"], "", &nrtm4);
    assert!(server.refused().contains("remove nrtm3_sync.TEST"));

    server.log("worker stopped");
    server.reload();
    until("the NRTMv4 mirror", || {
        server.status("TEST")["state"] == "error"
    });

    // Its session may be committed at any moment, and NRTMv3 cannot continue it.
    for tables in [
        silent.mirror("TEST"),
        format!(
            "[imports.TEST]\nurls = [\"file://{}\"]\n",
            lab.path("none").display()
        ),
    ] {
        lab.configure(&["TEST"], "", &tables);
        assert!(server.refused().contains("cannot take over from NRTMv4"));
    }
}

#[test]
fn a_publication_starts_and_ends_with_its_table() {
    let lab = Lab::new(&["TEST"]);
    let peer = Peer::new(true);
    lab.configure(&["TEST"], "", &peer.mirror("TEST"));
    let server = lab.start();
    until("the mirror", || {
        server.status("TEST")["state"] == "following"
    });
    fs::create_dir(lab.path("feed")).unwrap();
    let key = SigningKey::from_slice(&[7; 32]).unwrap();
    let private = lab.path("active.pem");
    fs::write(&private, key.to_pkcs8_pem(LineEnding::LF).unwrap()).unwrap();
    fs::set_permissions(&private, fs::Permissions::from_mode(0o600)).unwrap();
    let publish = format!(
        "[nrtm4_publish.TEST]\ndirectory = {:?}\nprivate_key = {private:?}\nmin_free_bytes = 1048576\n",
        lab.path("feed")
    );
    lab.configure(&["TEST"], "", &(peer.mirror("TEST") + &publish));
    server.reload();
    until("the publication", || {
        server.get("/metrics").contains("rirrd_nrtm4_server_")
    });
    lab.configure(&["TEST"], "", &peer.mirror("TEST"));
    server.signal("HUP");
    server.log("worker stopped");
    assert!(!server.get("/metrics").contains("rirrd_nrtm4_server_"));
    // The mirror of the same source is another worker.
    assert_eq!(peer.requests(), 1);
}

#[test]
fn sources_and_the_default_selection_change_on_every_interface() {
    let lab = Lab::new(&["TEST", "OTHER"]);
    lab.configure(&["TEST"], "", "");
    let server = lab.start();
    let same = |names: &str, http: &str| {
        let list = names.split(',').collect::<Vec<_>>();
        [
            names.into(),
            http.into(),
            names.into(),
            json!(list).to_string(),
        ]
    };
    assert_eq!(server.sources(), same("TEST", "TEST"));
    let mut session = TcpStream::connect(server.whois).unwrap();
    session.set_read_timeout(Some(DEADLINE)).unwrap();
    session.write_all(b"!!\n!s-lc\n").unwrap();
    let mut reply = [0; b"A5\nTEST\nC\n".len()];
    session.read_exact(&mut reply).unwrap();

    lab.configure(&["OTHER", "TEST"], "", "");
    server.reload();
    assert_eq!(server.sources(), same("OTHER,TEST", "OTHER,TEST"));
    assert!(server.whois("-s OTHER AS64496").contains("OTHER"));
    // An open session keeps the sources it started with.
    session.write_all(b"!s-lc\n").unwrap();
    session.read_exact(&mut reply).unwrap();
    assert_eq!(&reply, b"A5\nTEST\nC\n");

    let keys = "sources_default = [\"PAIR\"]\nhttp_whois_sources = [\"OTHER\"]\n";
    let tables = "[source_aliases]\nPAIR = [\"OTHER\"]\n";
    lab.configure(&["OTHER", "TEST"], keys, tables);
    server.reload();
    assert_eq!(server.whois("!s-lc"), "A5\nPAIR\nC\n");
    let query = json!({"query": "{rpslObjects(rpslPk:\"AS64496\"){source}}"}).to_string();
    let reply: Value = serde_json::from_str(&server.http("POST /graphql", &query)).unwrap();
    assert_eq!(reply["data"]["rpslObjects"], json!([{"source": "OTHER"}]));
    assert_eq!(server.get("/v1/whois/?q=!s-lc"), "PAIR");

    // Removal hides the source and keeps its data.
    lab.configure(&["TEST"], "", "");
    server.reload();
    assert_eq!(server.sources(), same("TEST", "TEST"));
    assert!(!server.whois("AS64496").contains("OTHER"));
    assert!(!server.get("/metrics").contains("OTHER"));
    let console: Value = serde_json::from_str(&server.get("/ui/mirrors.json")).unwrap();
    assert!(console["class_counts"]["OTHER"].is_null());
    assert_eq!(console["total_objects"], 1);
    lab.configure(&["TEST", "OTHER"], "", "");
    server.reload();
    assert!(server.whois("AS64496").contains("OTHER"));

    // The private console also counts what HTTP queries do not show.
    lab.configure(&["TEST", "OTHER"], "http_sources = [\"TEST\"]", "");
    server.reload();
    let console: Value = serde_json::from_str(&server.get("/ui/mirrors.json")).unwrap();
    assert_eq!(console["total_objects"], 2);
    lab.configure(&["TEST", "OTHER"], "", "");
    server.reload();

    // The event stream numbers the changes of a fixed list of sources.
    lab.configure(&["TEST"], "event_stream_access_list = [\"127.0.0.1\"]", "");
    assert!(server.refused().contains("changed keys: sources"));
    assert_eq!(server.sources(), same("TEST,OTHER", "TEST,OTHER"));
}
