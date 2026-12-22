//! Real-binary checks of the WHOIS and status page access lists.
#![cfg(unix)]
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

use serde_json::Value;

const IO_DEADLINE: Duration = Duration::from_secs(5);

struct Server {
    child: Child,
    logs: mpsc::Receiver<Value>,
}

impl Server {
    fn start(config: &Path) -> Self {
        let mut child = Command::new(env!("CARGO_BIN_EXE_rust-irrd"))
            .arg("--config")
            .arg(config)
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
        Self { child, logs }
    }

    /// The fields of the next log event with this message.
    fn log(&self, message: &str) -> Value {
        let deadline = Instant::now() + Duration::from_secs(15);
        loop {
            let left = deadline.saturating_duration_since(Instant::now());
            let fields = self
                .logs
                .recv_timeout(left)
                .unwrap_or_else(|_| panic!("no log event {message:?}"));
            if fields["message"] == message {
                return fields;
            }
        }
    }

    fn address(&self, listener: &str) -> SocketAddr {
        self.log(listener)["address"]
            .as_str()
            .unwrap()
            .parse()
            .unwrap()
    }

    fn signal(&self, name: &str) {
        let status = Command::new("kill")
            .args([format!("-{name}"), self.child.id().to_string()])
            .status()
            .unwrap();
        assert!(status.success());
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

const FIXTURE: &str = "aut-num: AS64496\nsource: TEST\n\n\
                       route: 192.0.2.0/24\norigin: AS64496\nsource: TEST\n";

fn settings(listen: &str, extra: &str) -> String {
    format!(
        "database = \"test.redb\"\nsources = [\"TEST\"]\nlisten = \"{listen}\"\n\
         http_listen = \"127.0.0.1:0\"\nmax_connections = 8\nio_timeout_seconds = 5\n\
         max_snapshot_bytes = 4096\n{extra}"
    )
}

fn workspace(settings: &str) -> (tempfile::TempDir, PathBuf) {
    let workspace = tempfile::tempdir().unwrap();
    let config = workspace.path().join("irrd.toml");
    fs::write(&config, settings).unwrap();
    let fixture = workspace.path().join("fixture.rpsl");
    fs::write(&fixture, FIXTURE).unwrap();
    let import = Command::new(env!("CARGO_BIN_EXE_rust-irrd"))
        .arg("--config")
        .arg(&config)
        .args(["import", "snapshot", "--source", "TEST", "--file"])
        .arg(&fixture)
        .output()
        .unwrap();
    assert!(
        import.status.success(),
        "{}",
        String::from_utf8_lossy(&import.stderr)
    );
    (workspace, config)
}

/// The status line and body of one request with the given extra headers.
fn get(address: SocketAddr, path: &str, headers: &str) -> (u16, String) {
    let mut connection = TcpStream::connect_timeout(&address, IO_DEADLINE).unwrap();
    connection.set_read_timeout(Some(IO_DEADLINE)).unwrap();
    write!(
        connection,
        "GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n{headers}\r\n"
    )
    .unwrap();
    let mut reply = String::new();
    connection.read_to_string(&mut reply).unwrap();
    let code = reply.split(' ').nth(1).unwrap().parse().unwrap();
    let body = reply.split_once("\r\n\r\n").unwrap().1.to_owned();
    (code, body)
}

/// What a client sees when it connects and, if served, asks for the version.
fn whois(address: SocketAddr) -> String {
    let mut connection = TcpStream::connect_timeout(&address, IO_DEADLINE).unwrap();
    connection.set_read_timeout(Some(IO_DEADLINE)).unwrap();
    // A refused socket may already be closed; the reply is what matters.
    let _ = connection.write_all(b"!v\n");
    let mut reply = String::new();
    let _ = connection.read_to_string(&mut reply);
    reply
}

fn served(address: SocketAddr) -> bool {
    let reply = whois(address);
    assert!(
        reply.starts_with('A') || reply == "%% Access denied",
        "{reply:?}"
    );
    reply.starts_with('A')
}

fn reload(server: &Server, config: &Path, contents: &str) {
    fs::write(config, contents).unwrap();
    server.signal("HUP");
    server.log("configuration reloaded");
}

fn client(address: &str) -> String {
    format!("X-RIRRd-Client: {address}\r\n")
}

#[test]
fn status_page_is_closed_until_listed_and_reports_sources() {
    let closed = settings("127.0.0.1:0", "");
    let (_workspace, config) = workspace(&closed);
    let server = Server::start(&config);
    let http = server.address("GraphQL listening");
    let denied = (403, "Access denied".to_owned());
    assert_eq!(get(http, "/v1/status/", ""), denied);

    let listed = settings("127.0.0.1:0", "status_access_list = [\"127.0.0.1\"]\n");
    reload(&server, &config, &listed);
    let (code, page) = get(http, "/v1/status/", "");
    assert_eq!(code, 200, "{page}");
    for expected in [
        concat!(
            "RIRRd version ",
            env!("CARGO_PKG_VERSION"),
            "\nListening on 127.0.0.1 port "
        ),
        " source    total obj    rt obj    aut-num obj    serial    last export \n",
        " TEST              2         1              1 ",
        " TOTAL             2         1              1 ",
        "    NRTMv4 server: number of deltas: 0\n",
        "Status for TEST\n-------------------\nLocal information:\n    Authoritative: No\n",
        "    Object class filter: None\n",
        "    Local journal kept: No\n",
        "    RPKI validation enabled: No\n",
        "Remote information:\n    No NRTM configured.\n",
    ] {
        assert!(page.contains(expected), "{expected:?} missing in:\n{page}");
    }
    // Without public queries there is no proxy contract to trust.
    assert_eq!(get(http, "/v1/status/", &client("127.0.0.1")), denied);
    // Other forwarding headers never name a client.
    let forwarded = "X-Forwarded-For: 192.0.2.9\r\nForwarded: for=192.0.2.9\r\n";
    assert_eq!(get(http, "/v1/status/", forwarded).0, 200);

    reload(&server, &config, &closed);
    assert_eq!(get(http, "/v1/status/", ""), denied);
}

#[test]
fn status_page_judges_the_client_the_public_proxy_names() {
    let config = settings(
        "127.0.0.1:0",
        "http_public_queries = true\nstatus_access_list = [\"192.0.2.0/24\", \"2001:db8::/32\"]\n",
    );
    let (_workspace, config) = workspace(&config);
    let server = Server::start(&config);
    let http = server.address("GraphQL listening");
    for (headers, expected) in [
        (client("192.0.2.9"), 200),
        (client("::ffff:192.0.2.9"), 200),
        (client("2001:db8::9"), 200),
        (client("198.51.100.1"), 403),
        // The proxy itself is not in the list.
        (String::new(), 403),
        ("X-Forwarded-For: 192.0.2.9\r\n".to_owned(), 403),
        (client("not-an-address"), 400),
        (client("192.0.2.9").repeat(2), 400),
    ] {
        assert_eq!(
            get(http, "/v1/status/", &headers).0,
            expected,
            "{headers:?}"
        );
    }
}

#[test]
fn whois_access_list_admits_only_listed_clients_and_reloads() {
    // Dual stack, so IPv4 clients arrive IPv4-mapped.
    let open = settings("[::]:0", "");
    let (_workspace, config) = workspace(&open);
    let server = Server::start(&config);
    let port = server.address("WHOIS listening").port();
    let http = server.address("GraphQL listening");
    let v4 = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
    let v6 = SocketAddr::from((Ipv6Addr::LOCALHOST, port));
    assert!(served(v4) && served(v6));

    for (list, four, six) in [
        ("\"127.0.0.0/8\"", true, false),
        ("\"::ffff:127.0.0.1\"", true, false),
        ("\"::1\"", false, true),
        ("\"192.0.2.0/24\", \"2001:db8::/32\"", false, false),
        ("\"0.0.0.0/0\", \"::/0\"", true, true),
    ] {
        let listed = settings("[::]:0", &format!("whois_access_list = [{list}]\n"));
        reload(&server, &config, &listed);
        assert_eq!((served(v4), served(v6)), (four, six), "{list}");
    }
    // The list guards TCP WHOIS only, as in IRRd.
    reload(
        &server,
        &config,
        &settings("[::]:0", "whois_access_list = [\"192.0.2.1\"]\n"),
    );
    assert_eq!(whois(v4), "%% Access denied");
    assert_eq!(get(http, "/v1/whois/?q=%21v", "").0, 200);
    let (_, metrics) = get(http, "/metrics", "");
    let refused = metrics
        .lines()
        .find_map(|line| line.strip_prefix("rirrd_whois_rejected_total{reason=\"access_list\"} "))
        .unwrap();
    assert!(refused.parse::<u64>().unwrap() >= 1);

    // An invalid list keeps the running one.
    fs::write(&config, settings("[::]:0", "whois_access_list = []\n")).unwrap();
    server.signal("HUP");
    server.log("configuration reload rejected; running settings retained");
    assert!(!served(v4));
    reload(&server, &config, &open);
    assert!(served(v4) && served(v6));
}
