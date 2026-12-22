//! Process-level behaviour: signals, configuration reload, WHOIS session
//! bounds and the shutdown drain.
#![cfg(unix)]
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::path::Path;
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

    /// Wait for a clean exit and return how long it took.
    fn stopped(&mut self, within: Duration) -> Duration {
        let started = Instant::now();
        while started.elapsed() < within {
            if let Some(status) = self.child.try_wait().unwrap() {
                assert!(status.success(), "{status}");
                return started.elapsed();
            }
            thread::sleep(Duration::from_millis(50));
        }
        panic!("server did not stop within {within:?}");
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn workspace(settings: &str) -> (tempfile::TempDir, std::path::PathBuf) {
    workspace_with(settings, "aut-num: AS64496\nsource: TEST\n", &[])
}

fn workspace_with(
    settings: &str,
    objects: &str,
    import_options: &[&str],
) -> (tempfile::TempDir, std::path::PathBuf) {
    let workspace = tempfile::tempdir().unwrap();
    let config = workspace.path().join("irrd.toml");
    fs::write(&config, settings).unwrap();
    let fixture = workspace.path().join("fixture.rpsl");
    fs::write(&fixture, objects).unwrap();
    let import = Command::new(env!("CARGO_BIN_EXE_rust-irrd"))
        .arg("--config")
        .arg(&config)
        .args(["import", "snapshot", "--source", "TEST", "--file"])
        .arg(&fixture)
        .args(import_options)
        .output()
        .unwrap();
    assert!(
        import.status.success(),
        "{}",
        String::from_utf8_lossy(&import.stderr)
    );
    (workspace, config)
}

fn connect(address: SocketAddr) -> TcpStream {
    let connection = TcpStream::connect_timeout(&address, IO_DEADLINE).unwrap();
    connection.set_read_timeout(Some(IO_DEADLINE)).unwrap();
    connection
}

/// A persistent session, once the server has answered its first command.
fn session(address: SocketAddr) -> Option<TcpStream> {
    let mut connection = connect(address);
    connection.write_all(b"!!\n!s-lc\n").unwrap();
    let mut reply = [0; b"A5\nTEST\nC\n".len()];
    match connection.read_exact(&mut reply) {
        Ok(()) if &reply == b"A5\nTEST\nC\n" => Some(connection),
        _ => None,
    }
}

fn base(extra: &str) -> String {
    format!(
        "database = \"test.redb\"\nsources = [\"TEST\"]\nlisten = \"127.0.0.1:0\"\nmax_connections = 4\nmax_snapshot_bytes = 4096\n{extra}"
    )
}

#[test]
fn sighup_reloads_validated_limits_and_sigusr1_is_harmless() {
    let limited =
        base("io_timeout_seconds = 30\nlog_level = \"info\"\nmax_connections_per_ip = 1\n");
    let (_workspace, config) = workspace(&limited);
    let mut server = Server::start(&config);
    let address = server.address("WHOIS listening");
    let _held = session(address).unwrap();
    let mut refused = String::new();
    connect(address).read_to_string(&mut refused).unwrap();
    assert_eq!(refused, "%% ERROR: Too many connections\n\n\n");

    // Neither signal ends the process; an invalid file changes nothing.
    server.signal("USR1");
    server.log("SIGUSR1 ignored");
    fs::write(&config, "max_connections = \n").unwrap();
    server.signal("HUP");
    server.log("configuration reload rejected; running settings retained");
    assert!(session(address).is_none());

    // A key outside the reloadable subset is refused as a whole.
    let raised = limited.replace("per_ip = 1", "per_ip = 2");
    fs::write(
        &config,
        raised.replace("max_connections = 4", "max_connections = 8"),
    )
    .unwrap();
    server.signal("HUP");
    let rejected = server.log("configuration reload rejected; running settings retained");
    assert_eq!(
        rejected["error"],
        "restart required for changed keys: max_connections"
    );
    assert!(session(address).is_none());

    fs::write(&config, &raised).unwrap();
    server.signal("HUP");
    server.log("configuration reloaded");
    // The session opened before the reload counts against the new limit.
    let _second = session(address).unwrap();
    assert!(session(address).is_none());
    // Reloads without a limit change grant nothing either.
    fs::write(
        &config,
        raised.replace("\"info\"", "\"warn,rust_irrd=info\""),
    )
    .unwrap();
    server.signal("HUP");
    server.log("configuration reloaded");
    assert!(session(address).is_none());

    // Open sessions do not hold a graceful stop.
    server.signal("TERM");
    assert!(server.stopped(Duration::from_secs(10)) < Duration::from_secs(5));
}

#[test]
fn whois_slots_expire_despite_reply_less_commands_and_session_activity() {
    let (_workspace, config) = workspace(&base(
        "io_timeout_seconds = 1\n[whois]\nidle_timeout_seconds = 1\nsession_seconds = 3\n",
    ));
    let server = Server::start(&config);
    let address = server.address("WHOIS listening");
    let closed_after = |command: &[u8]| {
        let mut connection = session(address).unwrap();
        connection
            .set_read_timeout(Some(Duration::from_millis(300)))
            .unwrap();
        let started = Instant::now();
        let mut reply = [0; 64];
        while started.elapsed() < Duration::from_secs(8) {
            if connection.write_all(command).is_err() {
                break;
            }
            match connection.read(&mut reply) {
                Ok(0) => break,
                Ok(_) => thread::sleep(Duration::from_millis(300)),
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {}
                Err(_) => break,
            }
        }
        started.elapsed()
    };
    // `!!` has no reply, so it cannot restart the one-second idle clock.
    let idle = closed_after(b"!!\n");
    assert!(idle < Duration::from_millis(2500), "{idle:?}");
    // Answered commands keep the session, up to its absolute lifetime.
    let active = closed_after(b"!s-lc\n");
    assert!(
        (Duration::from_millis(2500)..Duration::from_secs(6)).contains(&active),
        "{active:?}"
    );
}

#[test]
fn pipelined_queries_and_slow_readers_do_not_outlive_the_session() {
    let object = format!(
        "aut-num: AS64496\n{}source: TEST\n",
        "remarks: a reply large enough to fill the socket buffers\n".repeat(5000)
    );
    let settings =
        base("io_timeout_seconds = 30\nmax_connections_per_ip = 1\n[whois]\nsession_seconds = 1\n")
            .replace("bytes = 4096", "bytes = 1048576");
    let (_workspace, config) = workspace_with(&settings, &object, &[]);
    let server = Server::start(&config);
    let address = server.address("WHOIS listening");
    let pipeline = format!("!!\n{}", "!maut-num,AS64496\n".repeat(1000));

    // A client which reads nothing blocks a reply write. That write ends a
    // short grace after the lifetime, not after the 30-second I/O deadline.
    let mut stalled = connect(address);
    stalled.write_all(pipeline.as_bytes()).unwrap();
    let started = Instant::now();
    while session(address).is_none() {
        assert!(
            started.elapsed() < Duration::from_secs(15),
            "slot still held"
        );
        thread::sleep(Duration::from_millis(200));
    }
    assert!(started.elapsed() > Duration::from_secs(1));

    // Buffered queries are not served past the lifetime to a slow reader.
    thread::sleep(Duration::from_millis(1500));
    let mut slow = connect(address);
    slow.write_all(pipeline.as_bytes()).unwrap();
    let started = Instant::now();
    let mut reply = vec![0; 64 * 1024];
    while started.elapsed() < Duration::from_secs(20) {
        match slow.read(&mut reply) {
            Ok(0) | Err(_) => break,
            Ok(_) => thread::sleep(Duration::from_millis(20)),
        }
    }
    let served = started.elapsed();
    assert!(served < Duration::from_secs(10), "{served:?}");
}

#[test]
fn shutdown_is_bounded_with_a_stalled_http_request() {
    let (_workspace, config) = workspace(&base(
        "io_timeout_seconds = 1\nhttp_listen = \"127.0.0.1:0\"\n",
    ));
    let mut server = Server::start(&config);
    let http = server.address("GraphQL listening");
    let mut stalled = connect(http);
    stalled.write_all(b"GET /healthz HTTP/1.1\r\nhost").unwrap();
    let mut healthy = connect(http);
    healthy
        .write_all(
            format!("GET /healthz HTTP/1.1\r\nhost: {http}\r\nconnection: close\r\n\r\n")
                .as_bytes(),
        )
        .unwrap();
    let mut reply = String::new();
    healthy.read_to_string(&mut reply).unwrap();
    assert!(reply.starts_with("HTTP/1.1 200"), "{reply}");
    // The partial request would otherwise hold graceful shutdown for good.
    server.signal("TERM");
    server.log("shutdown drain cut short; aborting remaining services");
    assert!(server.stopped(Duration::from_secs(20)) < Duration::from_secs(12));
    drop(stalled);
}
