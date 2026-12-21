//! Every command opens the same database in a new process. Only the first
//! import selects a format. All later readers and writers must detect it.
use serde_json::{Value, json};
use std::{
    fs,
    io::{BufRead, BufReader, Read, Write},
    net::{SocketAddr, TcpListener, TcpStream},
    process::{Child, Command, Output, Stdio},
    sync::mpsc,
    thread,
    time::{Duration, Instant},
};

const TIMEOUT: Duration = Duration::from_secs(15);
const MIRROR: &str = "aut-num: AS64496\nmnt-by: OLD-MNT\nsource: MIRROR\n\n\
    route: 192.0.2.0/24\norigin: AS64496\nmnt-by: OLD-MNT\nsource: MIRROR\n\n\
    as-set: AS-ROOT\nmembers: AS64496\nsource: MIRROR\n";

fn bootstrap() -> String {
    let hash = bcrypt::hash_with_salt("operator proof", 4, [5; 16]).unwrap();
    format!("mntner: LOCAL-MNT\nauth: BCRYPT-PW {hash}\nmnt-by: LOCAL-MNT\nsource: LOCAL\n")
}

fn ok(output: Output) -> Value {
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    serde_json::from_slice(&output.stdout).unwrap()
}

fn rejected(output: Output) {
    assert!(
        output
            .status
            .code()
            .is_some_and(|code| code != 0 && code != 101),
        "{output:?}"
    );
}

struct Registry(tempfile::TempDir);
impl Registry {
    fn new(sources: &[&str], settings: &str) -> Self {
        let root = tempfile::tempdir().unwrap();
        fs::write(
            root.path().join("irrd.toml"),
            format!(
                r#"database="registry.redb"
sources={sources:?}
listen="127.0.0.1:0"
max_connections=4
io_timeout_seconds=5
max_snapshot_bytes=1048576
{settings}
"#
            ),
        )
        .unwrap();
        Self(root)
    }

    fn cli(&self, args: &[&str]) -> Command {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_rust-irrd"));
        cmd.current_dir(self.0.path())
            .arg("--config")
            .arg(self.0.path().join("irrd.toml"))
            .args(args)
            .env("RUST_LOG", "info")
            .stdin(Stdio::null());
        cmd
    }

    fn run(&self, args: &[&str]) -> Value {
        ok(self.cli(args).output().unwrap())
    }

    fn import(&self, source: &str, text: &str, flags: &[&str]) -> Output {
        fs::write(self.0.path().join("input"), text).unwrap();
        self.cli(&["import", "snapshot", "--source", source, "--file", "input"])
            .args(flags)
            .output()
            .unwrap()
    }

    fn status(&self, source: &str) -> Value {
        self.run(&["source", "status", "--source", source])
    }

    fn counts(&self, expected: u64) -> Value {
        assert_eq!(self.run(&["database", "verify"])["objects"], expected);
        let result = self.run(&["database", "count", "--by-class"]);
        assert_eq!(result["objects"], expected);
        result["class_counts"].clone()
    }

    fn export(&self, source: &str, expected: u64, serial: Option<u64>) -> String {
        let output = self.0.path().join("public.rpsl");
        let report = self.run(&[
            "export",
            "snapshot",
            "--source",
            source,
            "--public",
            "--file",
            "public.rpsl",
        ]);
        assert_eq!(report["objects"], expected);
        assert_eq!(report["serial"], json!(serial));
        let result = fs::read_to_string(&output).unwrap();
        fs::remove_file(output).unwrap();
        assert!(!result.contains("BCRYPT-PW"));
        result
    }

    fn update(&self, body: &str, proof: &str, delete: bool) -> Output {
        fs::write(self.0.path().join("submission"), body).unwrap();
        let mut cmd = self.cli(&["update", "--source", "LOCAL", "--file", "submission"]);
        if delete {
            cmd.arg("--delete");
        }
        let mut child = cmd
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        writeln!(child.stdin.take().unwrap(), "{proof}").unwrap();
        child.wait_with_output().unwrap()
    }

    fn server(&self) -> Server {
        let mut child = self
            .cli(&["server"])
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let logs = child.stderr.take().unwrap();
        let (tx, rx) = mpsc::channel();
        thread::spawn(move || {
            for line in BufReader::new(logs).lines().map_while(Result::ok) {
                let Ok(log) = serde_json::from_str::<Value>(&line) else {
                    continue;
                };
                if log["fields"]["message"] == "WHOIS listening" {
                    let _ = tx.send(log["fields"]["address"].as_str().unwrap().parse().unwrap());
                }
            }
        });
        match rx.recv_timeout(TIMEOUT) {
            Ok(address) => Server { child, address },
            Err(error) => {
                let _ = child.kill();
                let _ = child.wait();
                panic!("WHOIS startup failed: {error}")
            }
        }
    }
}

struct Server {
    child: Child,
    address: SocketAddr,
}

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl Server {
    fn query(&self, query: &str) -> String {
        let mut client = TcpStream::connect_timeout(&self.address, TIMEOUT).unwrap();
        client.set_read_timeout(Some(TIMEOUT)).unwrap();
        client.set_write_timeout(Some(TIMEOUT)).unwrap();
        writeln!(client, "{query}").unwrap();
        let mut answer = String::new();
        client.read_to_string(&mut answer).unwrap();
        answer
    }
}

#[test]
fn first_import_is_atomic_and_conversion_preserves_the_offline_database() {
    let target = Registry::new(&["MIRROR", "LOCAL"], r#"authoritative_sources=["LOCAL"]"#);
    let wrong_source = format!("{MIRROR}\naut-num: AS64497\nsource: OTHER\n");
    rejected(target.import("MIRROR", &wrong_source, &["--compact"]));
    assert!(!target.0.path().join("registry.redb").exists());
    assert_eq!(fs::read_dir(target.0.path()).unwrap().count(), 2);

    let native = Registry::new(&["MIRROR", "LOCAL"], r#"authoritative_sources=["LOCAL"]"#);
    ok(native.import("MIRROR", MIRROR, &[]));
    ok(native.import("LOCAL", &bootstrap(), &["--authoritative-restore"]));
    rejected(native.import("MIRROR", MIRROR, &["--compact"]));
    assert_eq!(native.run(&["database", "stats"])["compact"], false);
    let path = target.0.path().join("registry.redb");
    let convert = || {
        native
            .cli(&["database", "to-compact", "--file"])
            .arg(&path)
            .output()
            .unwrap()
    };
    let report = ok(convert());
    assert_eq!(report["objects"], 4);
    assert_eq!(report["sources"], 2);
    rejected(convert());
    assert_eq!(target.run(&["database", "stats"])["compact"], true);
    assert_eq!(target.counts(4), native.counts(4));
    assert_eq!(
        target.export("MIRROR", 3, None),
        native.export("MIRROR", 3, None)
    );
    assert_eq!(target.status("LOCAL"), native.status("LOCAL"));
    assert_eq!(
        target.export("LOCAL", 1, Some(0)),
        native.export("LOCAL", 1, Some(0))
    );
    ok(target.import(
        "MIRROR",
        "aut-num: AS64497\nsource: MIRROR\n",
        &["--compact"],
    ));
    assert_eq!(target.counts(2)["MIRROR"], json!({"aut-num":1}));
    assert_eq!(native.counts(4)["MIRROR"]["route"], 1);
}

#[test]
fn all_21_sources_survive_replacement_reconciliation_and_purge() {
    let names: Vec<_> = (1..=19).map(|n| format!("DB{n:02}")).collect();
    let mut sources = vec!["MIRROR", "LOCAL"];
    sources.extend(names.iter().map(String::as_str));
    let db = Registry::new(&sources, r#"authoritative_sources=["LOCAL"]"#);
    let first = ok(db.import("MIRROR", MIRROR, &["--compact"]));
    assert_eq!(first["objects"], 3);
    assert_eq!(db.run(&["database", "stats"])["compact"], true);
    assert_eq!(
        ok(db.import("LOCAL", &bootstrap(), &["--authoritative-restore"]))["objects"],
        1
    );
    // Deliberately collide on the same class and key in every feed.
    for name in &names {
        let row = format!("aut-num: AS64496\ndescr: feed {name}\nsource: {name}\n");
        assert_eq!(ok(db.import(name, &row, &[]))["objects"], 1);
    }
    let counts = db.counts(23);
    assert_eq!(db.run(&["database", "stats"])["compact"], true);
    assert_eq!(counts.as_object().unwrap().len(), 21);
    for name in &names {
        assert_eq!(counts[name.as_str()], json!({"aut-num":1}));
    }
    let new = "aut-num: AS64498\nsource: DB01\n";
    rejected(db.import("DB01", &format!("{new}\n{new}"), &[]));
    assert!(db.export("DB01", 1, None).contains("descr: feed DB01"));
    assert_eq!(ok(db.import("DB01", new, &[]))["objects"], 1);
    let extra =
        "aut-num: AS64498\nsource: DB01\n\nroute: 203.0.113.0/24\norigin: AS64498\nsource: DB01\n";
    let changes = ok(db.import("DB01", extra, &["--reconcile"]));
    assert_eq!(changes["unchanged"], 1);
    assert_eq!(changes["inserted"], 1);
    assert_eq!(db.counts(24)["DB01"], json!({"aut-num":1,"route":1}));
    assert!(db.export("DB19", 1, None).contains("descr: feed DB19"));
    assert!(db.export("MIRROR", 3, None).contains("OLD-MNT"));
    assert!(db.export("LOCAL", 1, Some(0)).contains("mntner: LOCAL-MNT"));
    let server = db.server();
    assert!(server.query("!gAS64498").contains("203.0.113.0/24"));
    assert_eq!(server.query("!!\n!sDB01\n!maut-num,AS64496\n!q"), "C\nD\n");
    drop(server);
    db.run(&["source", "purge", "--source", "DB01", "--yes"]);
    assert_eq!(db.counts(22).as_object().unwrap().len(), 20);
    assert_eq!(db.server().query("!gAS64498"), "D\n");
}

#[test]
fn nrtm3_rollback_keeps_indexes_cursor_and_journal_in_step() {
    let db = Registry::new(&["MIRROR"], "[nrtm3_serve]\nMIRROR=[\"127.0.0.1\"]");
    ok(db.import("MIRROR", MIRROR, &["--compact"]));
    let file = db.0.path().join("changes");
    let apply = [
        "source",
        "apply-nrtm3",
        "--source",
        "MIRROR",
        "--file",
        "changes",
    ];
    fs::write(
        &file,
        "%START Version: 3 MIRROR 41-44\n\n\
        ADD 41\n\naut-num: AS64496\nmnt-by: NEW-MNT\nsource: MIRROR\n\n\
        DEL 42\n\nroute: 192.0.2.0/24\norigin: AS64496\nsource: MIRROR\n\n\
        ADD 43\n\nroute6: 2001:db8::/32\norigin: AS64497\nsource: MIRROR\n\n\
        ADD 44\n\nas-set: AS-ROOT\nmembers: AS64497\nsource: MIRROR\n\n%END MIRROR\n",
    )
    .unwrap();
    assert_eq!(
        ok(db
            .cli(&apply)
            .args(["--base-serial", "40"])
            .output()
            .unwrap())["serial"],
        44
    );
    let before = db.export("MIRROR", 3, Some(44));
    // The bad trailer is encountered only after the deletion has been parsed.
    fs::write(
        &file,
        "%START Version: 3 MIRROR 45-45\n\nDEL 45\n\n\
        route6: 2001:db8::/32\norigin: AS64497\nsource: MIRROR\n\n%END OTHER\n",
    )
    .unwrap();
    rejected(db.cli(&apply).output().unwrap());
    assert_eq!(db.status("MIRROR")["serial"], 44);
    assert_eq!(db.export("MIRROR", 3, Some(44)), before);
    let peer = TcpListener::bind("127.0.0.1:0").unwrap();
    let endpoint = peer.local_addr().unwrap().to_string();
    peer.set_nonblocking(true).unwrap();
    let sender = thread::spawn(move || {
        let deadline = Instant::now() + TIMEOUT;
        let mut socket = loop {
            match peer.accept() {
                Ok((client, _)) => break client,
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    assert!(Instant::now() < deadline, "mirror client did not connect");
                    thread::sleep(Duration::from_millis(10));
                }
                Err(e) => panic!("{e}"),
            }
        };
        socket.set_nonblocking(false).unwrap();
        socket.set_read_timeout(Some(TIMEOUT)).unwrap();
        let mut query = String::new();
        BufReader::new(&socket).read_line(&mut query).unwrap();
        assert_eq!(query, "-g MIRROR:3:45-45\n");
        socket
            .write_all(
                b"%START Version: 3 MIRROR 45-45\n\nADD 45\n\n\
            route: 198.51.100.0/24\norigin: AS64497\nsource: MIRROR\n\n%END MIRROR\n",
            )
            .unwrap();
    });
    let synced = db.run(&[
        "source",
        "sync-nrtm3",
        "--source",
        "MIRROR",
        "--endpoint",
        &endpoint,
        "--end-serial",
        "45",
    ]);
    sender.join().unwrap();
    assert_eq!(synced["serial"], 45);
    assert_eq!(db.status("MIRROR")["serial"], 45);
    assert_eq!(
        db.counts(4)["MIRROR"],
        json!({"as-set":1,"aut-num":1,"route":1,"route6":1})
    );
    let records = db.export("MIRROR", 4, Some(45));
    assert!(!records.contains("OLD-MNT") && !records.contains("192.0.2.0"));
    let server = db.server();
    for query in ["!gAS64496", "!r192.0.2.0/24,o", "!oOLD-MNT"] {
        assert_eq!(server.query(query), "D\n", "{query}");
    }
    assert!(server.query("!oNEW-MNT").contains("aut-num: AS64496"));
    assert_eq!(server.query("!iAS-ROOT,1"), "A8\nAS64497\nC\n");
    assert!(server.query("!a4AS-ROOT").contains("198.51.100.0/24"));
    assert!(server.query("!6AS64497").contains("2001:db8::/32"));
    let journal = server.query("-g MIRROR:3:41-LAST");
    assert!(
        journal.starts_with("%START Version: 3 MIRROR 41-45\n"),
        "{journal}"
    );
    assert!(journal.contains("DEL 42\n\nroute: 192.0.2.0/24"));
    assert!(journal.contains("ADD 45\n\nroute: 198.51.100.0/24"));
    assert!(!journal.contains("DEL 45"));
}

#[test]
fn authoritative_restore_authentication_audit_and_rebase_survive_reopen() {
    let db = Registry::new(
        &["LOCAL"],
        "authoritative_sources=[\"LOCAL\"]\n[nrtm3_serve]\nLOCAL=[\"127.0.0.1\"]",
    );
    let initial = bootstrap();
    ok(db.import("LOCAL", &initial, &["--compact", "--authoritative-restore"]));
    assert_eq!(db.run(&["database", "stats"])["compact"], true);
    let history = ["source", "history", "--source", "LOCAL"];
    let person = "person: Example Operator\naddress: Example Road\nphone: +1 202 555 0100\ne-mail: noc@example.net\nnic-hdl: OPER-TEST\nmnt-by: LOCAL-MNT\nsource: LOCAL\n";
    rejected(db.update(person, "wrong proof", false));
    assert_eq!(db.status("LOCAL")["local_serial"], 0);
    assert_eq!(db.run(&history), json!([]));
    let proof = "operator proof";
    assert_eq!(ok(db.update(person, proof, false))["changed"], 1);
    let next = person.replace("Example Operator", "Current Operator");
    let invalid = person
        .replace("OPER-TEST", "OTHER-TEST")
        .replace("LOCAL-MNT", "ABSENT-MNT");
    rejected(db.update(&format!("{next}\n{invalid}"), proof, false));
    assert_eq!(db.status("LOCAL")["local_serial"], 1);
    assert!(
        db.export("LOCAL", 2, Some(1))
            .contains("person: Example Operator")
    );
    ok(db.update(&next, proof, false));
    assert_eq!(db.counts(2)["LOCAL"], json!({"person":1,"mntner":1}));
    ok(db.update(
        "person: Delete Request\nnic-hdl: OPER-TEST\nsource: LOCAL\n",
        proof,
        true,
    ));
    assert_eq!(db.status("LOCAL")["local_serial"], 3);
    let log = db.run(&history);
    let entries = log.as_array().unwrap();
    assert_eq!(entries.len(), 3);
    for (row, action) in entries.iter().zip(["delete", "update", "create"]) {
        assert_eq!(row["action"], action);
        assert_eq!(row["key"], "OPER-TEST");
    }
    let server = db.server();
    let journal = server.query("-g LOCAL:3:1-LAST");
    assert!(
        journal.starts_with("%START Version: 3 LOCAL 1-3\n"),
        "{journal}"
    );
    assert!(journal.contains("ADD 1\n\nperson: Example Operator"));
    assert!(journal.contains("DEL 3\n\nperson: Current Operator"));
    assert!(!journal.contains("Delete Request") && !journal.contains(proof));
    assert_eq!(server.query("!mperson,OPER-TEST"), "D\n");
    drop(server);
    ok(db.import(
        "LOCAL",
        &initial,
        &["--authoritative-restore", "--serial-floor", "50"],
    ));
    assert_eq!(db.status("LOCAL")["local_serial"], 51);
    assert_eq!(db.counts(1)["LOCAL"], json!({"mntner":1}));
    assert!(
        db.server()
            .query("-g LOCAL:3:1-LAST")
            .contains("range is unavailable")
    );
}
