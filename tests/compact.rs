//! Exercise the standalone image through the CLI and both public listeners.
use flate2::{Compression, write::GzEncoder};
use serde_json::{Value, json};
use std::{
    fs,
    io::{BufRead, BufReader, Read, Write},
    net::{SocketAddr, TcpStream},
    path::Path,
    process::{Child, Command, Output, Stdio},
    sync::mpsc,
    thread,
    time::{Duration, Instant},
};

const CONFIG: &str = r#"database = "registry.redb"
sources = ["TEST"]
listen = "127.0.0.1:0"
http_listen = "127.0.0.1:0"
max_connections = 8
io_timeout_seconds = 4
max_snapshot_bytes = 4194304
"#;
const IMPORT: &[&str] = &["import", "snapshot", "--source", "TEST", "--file", "input"];
const VERIFY: &[&str] = &["database", "verify"];
const IMAGE: &str = "registry.redb";
const OBJECTS: &str = "aut-num: AS64496\ndescr: Café\nlast-modified: 1999-01-01T00:00:00Z\nsource: TEST\n\n\
    as-set: AS-ROOT\nmembers: AS-CHILD, AS64496\nsource: TEST\n\n\
    as-set: AS-CHILD\nmembers: AS64497\nsource: TEST\n\n\
    route: 192.0.2.0/24\norigin: AS64496\nmnt-by: TEST-MNT\nsource: TEST\n\n\
    route: 192.0.2.0/24\norigin: AS64497\nsource: TEST\n\n\
    route6: 2001:db8::/32\norigin: AS64497\nsource: TEST\n\n\
    as-block: AS64496 - AS64511\nsource: TEST\n\n\
    inetnum: 198.51.100.1 - 198.51.100.200\nsource: TEST\n\n\
    mntner: TEST-MNT\nauth: BCRYPT-PW hidden-value\n+ hidden-continuation\nsource: TEST\n\n";

fn cli(root: &Path) -> Command {
    let mut c = Command::new(env!("CARGO_BIN_EXE_rust-irrd"));
    c.current_dir(root)
        .args(["--config", "irrd.toml"])
        .env("RUST_LOG", "info")
        .stdin(Stdio::null());
    c
}

fn import(root: &Path) -> Output {
    cli(root)
        .args(IMPORT)
        .arg("--compact-read-only")
        .output()
        .unwrap()
}

fn count(output: Output) -> u64 {
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    serde_json::from_slice::<Value>(&output.stdout).unwrap()["objects"]
        .as_u64()
        .unwrap()
}

fn refused(output: Output) {
    assert!(
        !output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stdout)
    );
    assert!(
        output.status.code().is_some()
            && !String::from_utf8_lossy(&output.stderr).contains("panicked"),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
}

fn check_files(root: &Path, names: &[&str]) {
    let mut files: Vec<_> = fs::read_dir(root)
        .unwrap()
        .map(|file| file.unwrap().file_name().into_string().unwrap())
        .collect();
    files.sort();
    assert_eq!(files, names);
}

struct Server(Child);
impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn start(root: &Path) -> (Server, SocketAddr, SocketAddr) {
    let mut server = Server(
        cli(root)
            .arg("server")
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap(),
    );
    let logs = server.0.stderr.take().unwrap();
    let (tx, rx) = mpsc::channel();
    thread::spawn(move || {
        for line in BufReader::new(logs).lines().map_while(Result::ok) {
            let Ok(record) = serde_json::from_str::<Value>(&line) else {
                continue;
            };
            let fields = &record["fields"];
            let whois = match fields["message"].as_str() {
                Some("WHOIS listening") => true,
                Some("GraphQL listening") => false,
                _ => continue,
            };
            let address = fields["address"]
                .as_str()
                .unwrap()
                .parse::<SocketAddr>()
                .unwrap();
            let _ = tx.send((whois, address));
        }
    });
    let (mut tcp, mut http) = (None, None);
    for _ in 0..2 {
        let (whois, address) = rx
            .recv_timeout(Duration::from_secs(15))
            .expect("listener did not start");
        if whois {
            tcp = Some(address)
        } else {
            http = Some(address)
        }
    }
    (server, tcp.unwrap(), http.unwrap())
}

fn request(address: SocketAddr, query: &str) -> String {
    let timeout = Duration::from_secs(5);
    let mut socket = TcpStream::connect_timeout(&address, timeout).unwrap();
    socket.set_read_timeout(Some(timeout)).unwrap();
    socket.set_write_timeout(Some(timeout)).unwrap();
    socket.write_all(query.as_bytes()).unwrap();
    let mut answer = String::new();
    socket.read_to_string(&mut answer).unwrap();
    assert!(!answer.contains("hidden-"), "{answer}");
    answer
}

fn graphql(http: SocketAddr) -> Value {
    let body=json!({"query":r#"{
      exact:rpslObjects(rpslPk:["AS64496"],sources:["TEST"],objectClass:["aut-num"]){rpslPk source updated}
      selected:rpslObjects(mntBy:["TEST-MNT"],objectClass:["route"],recordLimit:1){rpslPk updated}
      covering:rpslObjects(ipLessSpecificOneLevel:"192.0.2.7",origin:"AS64497"){rpslPk}
      block:rpslObjects(textSearch:"AS64498",objectClass:"as-block"){rpslPk}
      allocation:rpslObjects(textSearch:"198.51.100.5",objectClass:"inetnum"){rpslPk}
      secret:rpslObjects(rpslPk:["TEST-MNT"]){objectText}
    }"#}).to_string();
    let answer = request(
        http,
        &format!(
            "POST /graphql/ HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        ),
    );
    assert!(answer.starts_with("HTTP/1.1 200 "), "{answer}");
    let (_, body) = answer.split_once("\r\n\r\n").unwrap();
    let reply: Value = serde_json::from_str(body).unwrap();
    assert!(reply.get("errors").is_none(), "{reply}");
    reply["data"].clone()
}

#[test]
fn compact_image_is_self_contained_and_serves_indexed_queries_after_restart() {
    let copy = tempfile::tempdir().unwrap();
    let root = copy.path();
    fs::write(root.join("irrd.toml"), CONFIG).unwrap();
    {
        let build = tempfile::tempdir().unwrap();
        let dir = build.path();
        fs::write(dir.join("irrd.toml"), CONFIG).unwrap();
        let mut gz = GzEncoder::new(
            fs::File::create(dir.join("input")).unwrap(),
            Compression::fast(),
        );
        gz.write_all(OBJECTS.as_bytes()).unwrap();
        for i in 0..4096 {
            writeln!(
                gz,
                "aut-num: AS{}\ndescr: numbered record {i}\nsource: TEST\n",
                4_200_000_000u32 + i
            )
            .unwrap();
        }
        gz.finish().unwrap();
        assert_eq!(count(import(dir)), 4105);
        check_files(dir, &["input", "irrd.toml", IMAGE]);
        fs::copy(dir.join(IMAGE), root.join(IMAGE)).unwrap();
    }
    // The input, original path, and any untracked build files are gone.
    let original = fs::read(root.join(IMAGE)).unwrap();
    assert_eq!(count(cli(root).args(VERIFY).output().unwrap()), 4105);
    let first = {
        let (_server, tcp, http) = start(root);
        assert!(request(tcp, "as64496\n").contains("descr: Café"));
        assert!(request(tcp, "AS4200004095\n").contains("numbered record 4095"));
        assert!(request(tcp, "TEST-MNT\n").contains("mntner: TEST-MNT"));
        for (query, body) in [
            ("!iAS-ROOT,1", "AS64496 AS64497"),
            ("!gAS64496", "192.0.2.0/24"),
            ("!6AS64497", "2001:db8::/32"),
            ("!r2001:db8::/32,o", "AS64497"),
            ("!a4AS-ROOT", "192.0.2.0/24"),
        ] {
            assert_eq!(
                request(tcp, &format!("{query}\n")),
                format!("A{}\n{body}\nC\n", body.len() + 1),
                "{query}"
            );
        }
        assert_eq!(request(tcp, "!gAS64500\n"), "D\n");
        assert!(request(tcp, "!r2001:db8:1::/48,l\n").contains("route6: 2001:db8::/32"));
        let inverse = request(tcp, "-i mnt-by TEST-MNT\n");
        assert!(
            inverse.contains("origin: AS64496") && !inverse.contains("origin: AS64497"),
            "{inverse}"
        );
        let data = graphql(http);
        let stamp = data["exact"][0]["updated"].as_str().unwrap();
        assert!(
            stamp.ends_with("+00:00") && !stamp.starts_with("1999"),
            "{stamp}"
        );
        assert_eq!(
            data["exact"],
            json!([{"rpslPk":"AS64496","source":"TEST","updated":stamp}])
        );
        assert_eq!(
            data["selected"],
            json!([{"rpslPk":"192.0.2.0/24AS64496","updated":stamp}])
        );
        assert_eq!(data["covering"], json!([{"rpslPk":"192.0.2.0/24AS64497"}]));
        assert_eq!(
            data["allocation"],
            json!([{"rpslPk":"198.51.100.1 - 198.51.100.200"}])
        );
        assert_eq!(data["block"], json!([{"rpslPk":"AS64496 - AS64511"}]));
        assert!(
            data["secret"][0]["objectText"]
                .as_str()
                .unwrap()
                .contains("mntner: TEST-MNT")
        );
        data
    };
    {
        let (_server, _, http) = start(root);
        assert_eq!(graphql(http), first);
    }
    assert_eq!(fs::read(root.join(IMAGE)).unwrap(), original);
    check_files(root, &["irrd.toml", IMAGE]);
}

#[test]
fn rejected_snapshots_leave_no_partial_files_or_overwrites() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    fs::write(root.join("irrd.toml"), CONFIG).unwrap();
    let mut prefix = OBJECTS.to_owned();
    for n in 0..2048 {
        prefix.push_str(&format!(
            "aut-num: AS{}\nsource: TEST\n\n",
            4_200_000_000u32 + n
        ));
    }
    for bad in [
        "aut-num: AS64496\ndescr: conflicting content\nsource: TEST\n",
        "aut-num: AS64498\nsource: OTHER\n",
        "route: 192.0.2.0/24\nsource: TEST\n",
    ] {
        fs::write(root.join("input"), format!("{prefix}{bad}")).unwrap();
        refused(import(root));
        check_files(root, &["input", "irrd.toml"]);
    }
    fs::write(root.join("input"), OBJECTS).unwrap();
    assert_eq!(count(import(root)), 9);
    let original = fs::read(root.join(IMAGE)).unwrap();
    fs::write(root.join("input"), "aut-num: AS64499\nsource: TEST\n").unwrap();
    for args in [
        &["--compact-read-only"][..],
        &["--compact"],
        &[],
        &["--reconcile"],
    ] {
        refused(cli(root).args(IMPORT).args(args).output().unwrap());
        assert_eq!(fs::read(root.join(IMAGE)).unwrap(), original);
    }
    refused(
        cli(root)
            .args(["source", "purge", "--source", "TEST", "--yes"])
            .output()
            .unwrap(),
    );
    for query in ["status", "history"] {
        let out = cli(root)
            .args(["source", query, "--source", "TEST"])
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        let answer = serde_json::from_slice::<Value>(&out.stdout).unwrap();
        if query == "history" {
            assert_eq!(answer, serde_json::json!([]));
        } else {
            assert!(answer["serial"].is_null());
        }
    }
    let account = cli(root)
        .args([
            "account",
            "challenge",
            "--user",
            "operator",
            "--request",
            "request.json",
        ])
        .output()
        .unwrap();
    assert!(String::from_utf8_lossy(&account.stderr).contains("local accounts disabled"));
    let independent = cli(root).args(["rpki", "status"]).output().unwrap();
    assert!(String::from_utf8_lossy(&independent.stderr).contains("configure [rpki] first"));
    // A copied image retains its original source even when another profile opens it.
    fs::write(root.join("irrd.toml"), CONFIG.replace("TEST", "OTHER")).unwrap();
    refused(cli(root).args(VERIFY).output().unwrap());
    fs::write(root.join("irrd.toml"), CONFIG).unwrap();
    assert_eq!(count(cli(root).args(VERIFY).output().unwrap()), 9);
    assert_eq!(fs::read(root.join(IMAGE)).unwrap(), original);
    check_files(root, &["input", "irrd.toml", IMAGE]);
}

#[test]
fn invalid_image_fails_verification_and_server_startup() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    fs::write(root.join("irrd.toml"), CONFIG).unwrap();
    fs::write(root.join("input"), OBJECTS).unwrap();
    assert_eq!(count(import(root)), 9);
    let path = root.join(IMAGE);
    let mut bytes = fs::read(&path).unwrap();
    let middle = bytes.len() / 2;
    bytes[middle] ^= 1;
    fs::write(&path, &bytes).unwrap();
    refused(cli(root).args(VERIFY).output().unwrap());
    let mut server = Server(
        cli(root)
            .arg("server")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap(),
    );
    let deadline = Instant::now() + Duration::from_secs(15);
    let status = loop {
        if let Some(status) = server.0.try_wait().unwrap() {
            break status;
        }
        assert!(Instant::now() < deadline, "damaged image kept serving");
        thread::sleep(Duration::from_millis(10));
    };
    assert!(
        status.code().is_some_and(|code| code != 0 && code != 101),
        "{status}"
    );
    assert_eq!(fs::read(&path).unwrap(), bytes);
    bytes[middle] ^= 1;
    bytes.pop();
    fs::write(&path, &bytes).unwrap();
    refused(cli(root).args(VERIFY).output().unwrap());
    assert_eq!(fs::read(path).unwrap(), bytes);
}
