//! The event stream of the real daemon: hand-over from the initial download,
//! restart, reload, access, slow clients, redaction and shutdown.
#![cfg(unix)]
use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, mpsc};
use std::thread;
use std::time::{Duration, Instant};

use serde_json::{Value, json};
use tungstenite::{
    Message, WebSocket,
    client::IntoClientRequest,
    handshake::HandshakeError,
    http::{HeaderName, HeaderValue},
};

const DEADLINE: Duration = Duration::from_secs(120);
const PASSWORD: &str = "event test secret";
const ALLOWED: &str = "event_stream_access_list = [\"127.0.0.1\"]\n";
const PERSON: &str = "person: Example Operator\naddress: Example Road\nphone: +1 202 555 0100\ne-mail: noc@example.net\n";

/// Objects as a client holds them, by source, class and key.
type Copy = BTreeMap<(String, String, String), String>;

/// An NRTMv3 server which answers each poll with the next queued transcript.
struct Upstream {
    address: SocketAddr,
    transcripts: mpsc::Sender<String>,
}

impl Upstream {
    fn new() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let (transcripts, queue) = mpsc::channel::<String>();
        thread::spawn(move || {
            for stream in listener.incoming() {
                let mut stream = stream.unwrap();
                let mut request = String::new();
                if BufReader::new(&mut stream).read_line(&mut request).is_err() {
                    continue;
                }
                let reply = match queue.try_recv() {
                    Ok(transcript) => transcript,
                    Err(mpsc::TryRecvError::Empty) => {
                        "% Warning: there are no newer updates available\n".into()
                    }
                    Err(mpsc::TryRecvError::Disconnected) => return,
                };
                let _ = stream.write_all(reply.as_bytes());
            }
        });
        Self {
            address,
            transcripts,
        }
    }

    /// Queue additions of these objects under consecutive serials.
    fn add(&self, first: usize, objects: &[String]) {
        let last = first + objects.len() - 1;
        let mut text = format!("%START Version: 3 MIRROR {first}-{last}\n\n");
        for (serial, object) in (first..).zip(objects) {
            write!(text, "ADD {serial}\n\n{object}\n").unwrap();
        }
        text.push_str("%END MIRROR\n");
        self.transcripts.send(text).unwrap();
    }
}

fn aut_num(number: usize, remarks: &str) -> String {
    format!("aut-num: AS{number}\nas-name: N{number}\nremarks: {remarks}\nsource: MIRROR\n")
}

struct Registry {
    root: tempfile::TempDir,
    config: PathBuf,
    settings: String,
    upstream: Upstream,
}

impl Registry {
    /// TEST is authoritative with a password; MIRROR is at serial 10.
    fn new(settings: &str, mirrored: &[String]) -> Self {
        let root = tempfile::tempdir().unwrap();
        let registry = Self {
            config: root.path().join("irrd.toml"),
            root,
            settings: settings.to_owned(),
            upstream: Upstream::new(),
        };
        registry.configure(settings);
        let hash = bcrypt::hash_with_salt(PASSWORD, 4, [3; 16]).unwrap();
        registry.import(
            &[
                "--source",
                "TEST",
                "--authoritative-restore",
                "--serial-floor",
                "40",
            ],
            &format!("mntner: TEST-MNT\nauth: BCRYPT-PW {hash}\nmnt-by: TEST-MNT\nsource: TEST\n"),
        );
        let mut objects = vec![aut_num(1, "older")];
        objects.extend_from_slice(mirrored);
        registry.import(&["--source", "MIRROR"], &objects.join("\n"));
        let first = registry.root.path().join("first.txt");
        let object = aut_num(1, "base");
        let update = format!("%START Version: 3 MIRROR 10-10\n\nADD 10\n\n{object}\n%END MIRROR\n");
        fs::write(&first, update).unwrap();
        registry.run(
            registry
                .cli()
                .args(["source", "apply-nrtm3", "--source", "MIRROR"])
                .args(["--base-serial", "9", "--file"])
                .arg(&first),
        );
        registry
    }

    fn configure(&self, settings: &str) {
        fs::write(
            &self.config,
            format!(
                r#"database = "{}/registry.redb"
sources = ["TEST", "MIRROR"]
authoritative_sources = ["TEST"]
listen = "127.0.0.1:0"
http_listen = "127.0.0.1:0"
http_authoritative_updates = true
max_connections = 8
io_timeout_seconds = 5
max_snapshot_bytes = 268435456
{settings}
[nrtm3_sync.MIRROR]
endpoint = "{}"
interval_seconds = 1
base_serial = 9
"#,
                self.root.path().display(),
                self.upstream.address
            ),
        )
        .unwrap();
    }

    fn import(&self, arguments: &[&str], objects: &str) {
        let file = self.root.path().join("fixture.rpsl");
        fs::write(&file, objects).unwrap();
        self.run(
            self.cli()
                .args(["import", "snapshot"])
                .args(arguments)
                .arg("--file")
                .arg(&file),
        );
    }

    fn run(&self, command: &mut Command) {
        let output = command.output().unwrap();
        let errors = String::from_utf8_lossy(&output.stderr);
        assert!(output.status.success(), "{errors}");
    }

    fn cli(&self) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_rust-irrd"));
        command
            .arg("--config")
            .arg(&self.config)
            .env_remove("RUST_LOG");
        command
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
            logs: Mutex::new(logs),
            http: "127.0.0.1:0".parse().unwrap(),
        };
        let listening = server.log("GraphQL listening");
        server.http = listening["address"].as_str().unwrap().parse().unwrap();
        server
    }

    fn reload(&self, server: &Server, settings: &str) {
        self.configure(&format!("{settings}{}", self.settings));
        server.signal("HUP");
        server.log("configuration reloaded");
    }
}

struct Server {
    child: Child,
    logs: Mutex<mpsc::Receiver<Value>>,
    http: SocketAddr,
}

impl Server {
    /// The next event starting with this message.
    fn log(&self, message: &str) -> Value {
        let deadline = Instant::now() + DEADLINE;
        loop {
            let left = deadline.saturating_duration_since(Instant::now());
            let fields = self
                .logs
                .lock()
                .unwrap()
                .recv_timeout(left)
                .unwrap_or_else(|_| panic!("no log event {message:?}"));
            let text = fields["message"].as_str().unwrap_or_default();
            if text.starts_with(message) {
                return fields;
            }
        }
    }

    fn signal(&self, name: &str) {
        let status = Command::new("kill")
            .args([format!("-{name}"), self.child.id().to_string()])
            .status()
            .unwrap();
        assert!(status.success());
    }

    fn stop(mut self) {
        self.signal("TERM");
        assert!(self.child.wait().unwrap().success());
    }

    fn get(&self, path: &str, headers: &str) -> (u16, String) {
        let mut socket = connect(self.http);
        write!(
            socket,
            "GET {path} HTTP/1.1\r\nHost: localhost\r\n{headers}Connection: close\r\n\r\n"
        )
        .unwrap();
        let mut response = String::new();
        socket.read_to_string(&mut response).unwrap();
        let (head, body) = response.split_once("\r\n\r\n").unwrap();
        let status = head.split(' ').nth(1).unwrap().parse().unwrap();
        if !head.contains("transfer-encoding: chunked") {
            return (status, body.to_owned());
        }
        let (mut text, mut rest) = (String::new(), body);
        loop {
            let (size, tail) = rest.split_once("\r\n").expect("complete body");
            let size = usize::from_str_radix(size, 16).unwrap();
            if size == 0 {
                return (status, text);
            }
            text.push_str(&tail[..size]);
            rest = &tail[size + 2..];
        }
    }

    /// Header line and objects of an initial download.
    fn initial(&self, query: &str) -> (Value, Vec<Value>) {
        let (status, body) = self.get(&format!("/v1/event-stream/initial/{query}"), "");
        assert_eq!(status, 200, "{body}");
        let mut lines = body.lines().map(|line| serde_json::from_str(line).unwrap());
        (lines.next().unwrap(), lines.collect())
    }

    fn copy(&self) -> (u64, Copy) {
        let (header, rows) = self.initial("");
        let mut copy = Copy::new();
        for row in rows {
            assert!(copy.insert(id(&row), string(&row["object_text"])).is_none());
        }
        (header["max_serial_global"].as_u64().unwrap(), copy)
    }

    /// The status of a refused upgrade.
    fn try_open(&self, headers: &[(&'static str, &str)]) -> Result<Stream, (u16, String)> {
        let mut request = "ws://localhost/v1/event-stream/"
            .into_client_request()
            .unwrap();
        for (name, value) in headers {
            request.headers_mut().insert(
                HeaderName::from_static(name),
                HeaderValue::from_str(value).unwrap(),
            );
        }
        match tungstenite::client(request, connect(self.http)) {
            Ok((socket, _)) => Ok(Stream(socket)),
            Err(HandshakeError::Failure(tungstenite::Error::Http(response))) => {
                let body = response.body().clone().unwrap_or_default();
                Err((response.status().as_u16(), String::from_utf8(body).unwrap()))
            }
            Err(error) => panic!("{error}"),
        }
    }

    fn open(&self) -> Stream {
        let mut stream = self
            .try_open(&[])
            .unwrap_or_else(|error| panic!("{error:?}"));
        let status = stream.next();
        assert_eq!(status["message_type"], "stream_status");
        assert_eq!(status["streamed_sources"], json!(["TEST", "MIRROR"]));
        assert!(status["last_reload_times"]["TEST"].is_string());
        stream
    }

    fn submit(&self, method: &str, object: &str) {
        let body = json!({"objects":[{"object_text":object}],"passwords":[PASSWORD]}).to_string();
        let mut socket = connect(self.http);
        write!(
            socket,
            "{method} /v1/submit/ HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        )
        .unwrap();
        let mut response = String::new();
        socket.read_to_string(&mut response).unwrap();
        assert!(response.contains("\"successful\":1"), "{response}");
    }

    fn create(&self, handle: &str) {
        self.submit("POST", &person(handle));
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn person(handle: &str) -> String {
    format!("{PERSON}nic-hdl: {handle}\nmnt-by: TEST-MNT\nsource: TEST\n")
}

fn string(value: &Value) -> String {
    value.as_str().unwrap().to_owned()
}

fn id(row: &Value) -> (String, String, String) {
    let part = |name: &str| string(&row[name]);
    (part("source"), part("object_class"), part("pk"))
}

fn connect(address: SocketAddr) -> TcpStream {
    let socket = TcpStream::connect(address).unwrap();
    socket.set_read_timeout(Some(DEADLINE)).unwrap();
    socket
}

struct Stream(WebSocket<TcpStream>);

impl Stream {
    fn send(&mut self, text: &str) {
        self.0.send(Message::text(text)).unwrap();
    }

    fn subscribe(&mut self, after: u64) {
        self.send(&json!({"message_type":"subscribe","after_global_serial":after}).to_string());
    }

    fn next(&mut self) -> Value {
        loop {
            match self.0.read().unwrap() {
                Message::Text(text) => return serde_json::from_str(&text).unwrap(),
                Message::Ping(_) | Message::Pong(_) => {}
                other => panic!("{other:?}"),
            }
        }
    }

    /// Next message which carries data, skipping `journal_extended`.
    fn change(&mut self) -> Value {
        loop {
            let message = self.next();
            if message["event_data"]["operation"] != "journal_extended" {
                return message;
            }
        }
    }

    fn closed(&mut self) -> u16 {
        self.close_frame().code.into()
    }

    fn close_frame(&mut self) -> tungstenite::protocol::CloseFrame {
        loop {
            match self.0.read().unwrap() {
                Message::Close(frame) => return frame.unwrap(),
                Message::Ping(_) | Message::Pong(_) => {}
                other => panic!("{other:?}"),
            }
        }
    }

    /// The close code, whatever changes come first.
    fn closed_after_changes(&mut self) -> u16 {
        loop {
            if let Message::Close(frame) = self.0.read().unwrap() {
                return frame.unwrap().code.into();
            }
        }
    }

    /// Apply changes until this person object arrives. Serials have no gaps.
    fn follow(&mut self, mut serial: u64, copy: &mut Copy, last: &str) -> u64 {
        loop {
            let message = self.change();
            let data = &message["event_data"];
            assert_eq!(message["message_type"], "rpsl_journal", "{message}");
            assert_eq!(data["serial_global"], serial + 1);
            serial += 1;
            match data["operation"].as_str().unwrap() {
                "add_or_update" => copy.insert(id(data), string(&data["object_text"])),
                "delete" => copy.remove(&id(data)),
                other => panic!("{other}"),
            };
            if data["pk"] == last {
                return serial;
            }
        }
    }
}

#[test]
fn clients_joining_during_changes_end_with_the_same_registry() {
    let settings =
        format!("{ALLOWED}[event_stream]\nmax_connections_per_client = 16\nmax_downloads = 8\n");
    let registry = Registry::new(&settings, &[]);
    let server = registry.start();
    let batch: Vec<_> = (100..160).map(|n| aut_num(n, "mirrored")).collect();
    let writing = AtomicBool::new(true);
    let clients: Vec<_> = thread::scope(|scope| {
        let writer = scope.spawn(|| {
            for index in 0..60 {
                if index == 20 {
                    registry.upstream.add(11, &batch);
                }
                server.create(&format!("P{index}-TEST"));
                if index % 3 == 0 {
                    server.submit("DELETE", &person(&format!("P{index}-TEST")));
                }
            }
            writing.store(false, Ordering::Release);
        });
        let mut clients = Vec::new();
        while clients.len() < 12 && writing.load(Ordering::Acquire) {
            let (serial, copy) = server.copy();
            // More changes may commit before the subscription.
            let mut stream = server.open();
            stream.subscribe(serial);
            clients.push((stream, serial, copy));
        }
        writer.join().unwrap();
        clients
    });
    // The mirror may still be due.
    loop {
        let (_, copy) = server.copy();
        if copy.contains_key(&("MIRROR".into(), "aut-num".into(), "AS159".into())) {
            break;
        }
        thread::sleep(Duration::from_millis(100));
    }
    server.create("LAST-TEST");
    let (head, expected) = server.copy();
    assert!(!clients.is_empty());
    for (mut stream, serial, mut copy) in clients {
        assert_eq!(stream.follow(serial, &mut copy, "LAST-TEST"), head);
        assert_eq!(copy, expected);
    }
    server.stop();
}

#[test]
fn messages_have_the_irrd_fields_and_never_carry_credentials() {
    let registry = Registry::new(ALLOWED, &[]);
    let server = registry.start();
    server.create("OLD-TEST");
    let (header, rows) = server.initial("");
    let first = header["max_serial_global"].as_u64().unwrap();
    assert_eq!(header["data_type"], "irrd_event_stream_initial_download");
    assert_eq!(header["sources_filter"], json!([]));
    assert_eq!(header["last_change_timestamp"], Value::Null);
    assert!(header["generated_at"].is_string() && header["generated_on"].is_string());
    let sources: Vec<_> = rows.iter().map(|row| string(&row["source"])).collect();
    assert_eq!(sources, ["TEST", "TEST", "MIRROR"]);
    assert!(string(&rows[0]["updated"]).ends_with("+00"));
    assert_eq!(rows[0]["parsed_data"]["mntner"], "TEST-MNT");

    let mut stream = server.open();
    stream.subscribe(first);
    let mut early = server.open();
    early.send(r#"{"message_type":"subscribe"}"#);
    let maintainer = "mntner: TEST-MNT\ndescr: changed\nadmin-c: OLD-TEST\nupd-to: noc@example.net\nmnt-by: TEST-MNT\nsource: TEST\n";
    let hash = bcrypt::hash_with_salt(PASSWORD, 4, [5; 16]).unwrap();
    server.submit("POST", &format!("{maintainer}auth: BCRYPT-PW {hash}\n"));
    server.create("NEW-TEST");
    let event = stream.next();
    assert_eq!(event["message_type"], "event");
    assert!(event["event_id"].is_string());
    assert_eq!(
        event["event_data"],
        json!({"source": "TEST", "operation": "journal_extended"})
    );
    let change = stream.change();
    let data = &change["event_data"];
    assert_eq!(data["pk"], "TEST-MNT");
    assert_eq!(data["origin"], "auth_change");
    assert_eq!(data["serial_global"], first + 1);
    assert!(data["serial_nrtm"].as_u64().unwrap() > 40);
    assert_eq!(data["parsed_data"]["descr"], json!(["changed"]));
    let created = stream.change();
    assert_eq!(created["event_data"]["pk"], "NEW-TEST");
    let (_, rows) = server.initial("");
    for text in [json!(rows), change, created] {
        let text = text.to_string();
        assert!(!text.contains("BCRYPT") && !text.contains("$2"), "{text}");
        assert!(!text.contains("auth:") && !text.contains("\"auth\""));
    }

    let count = |query: &str| server.initial(query).1.len();
    assert_eq!(count("?sources=mirror"), 1);
    assert_eq!(count("?sources=TEST&object_classes=person"), 2);
    assert_eq!(count("?object_classes=mntner,aut-num"), 2);
    assert_eq!(count("?sources=NONE"), 0);
    assert_eq!(
        server.get("/v1/event-stream/initial/?source=TEST", ""),
        (400, "Unknown GET parameters: source".into())
    );

    // A second subscription is refused without ending the stream.
    stream.subscribe(first);
    let refusal = stream.next();
    assert_eq!(refusal["message_type"], "invalid_request");
    server.create("AFTER-TEST");
    assert_eq!(stream.change()["event_data"]["pk"], "AFTER-TEST");
    for invalid in ["[]", r#"{"message_type":"other"}"#] {
        let mut stream = server.open();
        stream.send(invalid);
        assert_eq!(stream.next()["message_type"], "invalid_request");
        assert_eq!(stream.closed(), 1003);
    }
    server.stop();
}

#[test]
fn a_finished_download_leaves_room_for_the_next() {
    let limits = "[event_stream]\nmax_connections_per_client = 1\nmax_downloads = 1\n";
    let registry = Registry::new(&format!("{ALLOWED}{limits}"), &[]);
    let server = registry.start();
    for _ in 0..300 {
        server.initial("");
    }
    server.stop();
}

#[test]
fn restart_and_reload_tell_the_client_to_start_again() {
    let registry = Registry::new(ALLOWED, &[]);
    let server = registry.start();
    let (serial, _) = server.copy();
    let mut stream = server.open();
    stream.subscribe(serial);
    // More changes in one transaction than the journal retains.
    let many: Vec<_> = (1000..6000).map(|n| aut_num(n, "bulk")).collect();
    registry.upstream.add(11, &many);
    let reload = stream.next();
    assert_eq!(reload["event_data"]["operation"], "full_reload", "{reload}");
    assert_eq!(reload["event_data"]["source"], "MIRROR");
    assert_eq!(reload["event_data"]["serial_global"], serial + 1);
    server.create("ONE-TEST");
    assert_eq!(stream.change()["event_data"]["pk"], "ONE-TEST");
    let (serial, _) = server.copy();
    server.stop();
    assert_eq!(stream.closed(), 1001);

    let server = registry.start();
    // Also a serial which no process has issued.
    for unavailable in [serial, serial - 1, 0, u64::MAX] {
        let mut stream = server.open();
        stream.subscribe(unavailable);
        let error = stream.next();
        assert_eq!(error["message_type"], "invalid_request");
        let text = string(&error["errors"][0]["msg"]);
        assert!(text.contains("reload it from /v1/event-stream/initial/"));
        assert_eq!(stream.closed(), 4000);
    }
    let (serial, mut copy) = server.copy();
    assert_eq!(copy.len(), 5003);
    let mut stream = server.open();
    stream.subscribe(serial);
    server.create("TWO-TEST");
    assert_eq!(stream.follow(serial, &mut copy, "TWO-TEST"), serial + 1);
}

#[test]
fn only_listed_clients_of_the_same_origin_are_admitted() {
    let registry = Registry::new("[event_stream]\nmax_connections_per_client = 2\n", &[]);
    let server = registry.start();
    let denied = (403, "Access denied".to_owned());
    let refused = |headers: &[(&'static str, &str)]| server.try_open(headers).err().unwrap();
    let initial = |headers: &str| server.get("/v1/event-stream/initial/?bad=1", headers);
    for list in ["", "event_stream_access_list = [\"192.0.2.0/24\"]\n"] {
        registry.reload(&server, list);
        assert_eq!(initial(""), denied);
        assert_eq!(refused(&[]), denied);
    }
    registry.reload(&server, ALLOWED);
    assert_eq!(initial("Origin: https://example.net\r\n"), denied);
    assert_eq!(refused(&[("origin", "https://example.net")]), denied);
    assert_eq!(refused(&[("origin", "null")]), denied);
    assert_eq!(refused(&[("x-rirrd-client", "127.0.0.1")]), denied);

    let mut streams = [
        server.open(),
        server.try_open(&[("origin", "http://localhost")]).unwrap(),
    ];
    streams[1].next();
    assert_eq!(refused(&[]).0, 503);
    assert_eq!(server.get("/v1/event-stream/initial/", "").0, 503);
    streams[0].send(r#"{"message_type":"subscribe"}"#);
    // Withdrawn access ends streams, subscribed or not.
    registry.reload(&server, "");
    for stream in &mut streams {
        assert_eq!(stream.closed(), 1008);
    }
    assert_eq!(refused(&[]), denied);
}

#[test]
fn the_proxy_forwards_only_when_told_and_the_client_address_decides() {
    let registry = Registry::new("", &[]);
    let configure = |policy: &str| {
        registry.configure(&format!(
            "event_stream_access_list = [\"192.0.2.1\"]\nhttp_public_queries = true\n{policy}"
        ));
        let text = fs::read_to_string(&registry.config).unwrap();
        // Public queries exclude authoritative updates.
        let text = text.replace("http_authoritative_updates = true\n", "");
        fs::write(&registry.config, text).unwrap();
    };
    configure("");
    let server = registry.start();
    let listed = "X-RIRRd-Client: 192.0.2.1\r\n";
    let closed = server.get("/v1/event-stream/initial/", listed);
    assert_eq!(closed.0, 404);
    configure("[http_public_policy]\nevent_stream = true\n");
    server.signal("HUP");
    server.log("configuration reloaded");
    let (status, body) = server.get("/v1/event-stream/initial/", listed);
    assert_eq!((status, body.lines().count()), (200, 3));
    let mut stream = server.try_open(&[("x-rirrd-client", "192.0.2.1")]).unwrap();
    assert_eq!(stream.next()["message_type"], "stream_status");
    let other = "X-RIRRd-Client: 192.0.2.2\r\n";
    assert_eq!(server.get("/v1/event-stream/initial/", other).0, 403);
}

#[test]
fn a_slow_reader_is_disconnected_and_a_download_is_cut_short() {
    // More than loopback sockets can hold.
    let remarks = "x".repeat(60_000);
    let large: Vec<_> = (100..900).map(|n| aut_num(n, &remarks)).collect();
    let settings =
        format!("{ALLOWED}[event_stream]\nsend_timeout_seconds = 1\ndownload_seconds = 2\n");
    let registry = Registry::new(&settings, &large);
    let server = registry.start();
    let (header, _) = server.initial("?sources=NONE");
    let serial = header["max_serial_global"].as_u64().unwrap();

    // The download gives up its snapshot although the client still reads.
    let mut stalled = connect(server.http);
    stalled
        .write_all(b"GET /v1/event-stream/initial/ HTTP/1.1\r\nHost: localhost\r\n\r\n")
        .unwrap();
    let mut received = Vec::new();
    let mut part = vec![0; 64 * 1024];
    while let Ok(size @ 1..) = stalled.read(&mut part) {
        received.extend_from_slice(&part[..size]);
        thread::sleep(Duration::from_millis(50));
    }
    let ended = server.log("event stream download ended early");
    let error = string(&ended["error"]);
    assert!(error.contains("event_stream.download_seconds"), "{error}");
    // What was sent does not look complete.
    assert!(received.starts_with(b"HTTP/1.1 200"));
    assert!(!received.ends_with(b"0\r\n\r\n"));

    let mut slow = server.open();
    slow.subscribe(serial);
    registry.upstream.add(11, &large);
    server.log("event stream client too slow");
    // Others are unaffected, and can still read everything.
    let mut reader = server.open();
    reader.subscribe(serial);
    for expected in 1..=large.len() as u64 {
        let change = reader.change();
        assert_eq!(change["event_data"]["serial_global"], serial + expected);
    }
    server.stop();
}

#[test]
fn silent_clients_are_disconnected_and_answering_ones_stay() {
    let settings = format!("{ALLOWED}[event_stream]\nidle_timeout_seconds = 2\n");
    let registry = Registry::new(&settings, &[]);
    let server = registry.start();
    let mut unsubscribed = server.open();
    let mut silent = server.open();
    silent.send(r#"{"message_type":"subscribe"}"#);
    let mut answering = server.open();
    answering.send(r#"{"message_type":"subscribe"}"#);
    // Reading answers pings; the last client does that throughout.
    let kept = thread::spawn(move || (answering.change(), answering));
    let frame = unsubscribed.close_frame();
    assert_eq!(u16::from(frame.code), 1008);
    assert_eq!(frame.reason.as_str(), "no subscription");
    // Both timers expire together. Independent close handshakes can finish
    // in either order, even on the same runtime.
    let mut reasons = [(); 2].map(|_| string(&server.log("event stream closed")["reason"]));
    reasons.sort_unstable();
    assert_eq!(reasons, ["no subscription", "ping timeout"]);
    server.create("STILL-TEST");
    let (change, _answering) = kept.join().unwrap();
    assert_eq!(change["event_data"]["pk"], "STILL-TEST");
}

#[test]
fn shutdown_does_not_wait_for_streams_or_downloads() {
    let remarks = "x".repeat(60_000);
    let large: Vec<_> = (100..900).map(|n| aut_num(n, &remarks)).collect();
    let registry = Registry::new(ALLOWED, &large);
    let server = registry.start();
    let mut stream = server.open();
    stream.send(r#"{"message_type":"subscribe"}"#);
    let mut waiting = server.open();
    let mut stalled = connect(server.http);
    stalled
        .write_all(b"GET /v1/event-stream/initial/ HTTP/1.1\r\nHost: localhost\r\n\r\n")
        .unwrap();
    // The download is running once its first bytes are here.
    stalled.read_exact(&mut [0; 12]).unwrap();
    server.signal("TERM");
    assert_eq!(stream.closed(), 1001);
    assert_eq!(waiting.closed(), 1001);
    server.log("event stream download ended early");
    server.stop();
}

#[test]
fn a_quiet_stream_outlives_the_http_deadline() {
    let registry = Registry::new(ALLOWED, &[]);
    let text = fs::read_to_string(&registry.config).unwrap();
    let text = text.replace("io_timeout_seconds = 5", "io_timeout_seconds = 1");
    fs::write(&registry.config, text).unwrap();
    let server = registry.start();
    let mut waiting = server.open();
    let mut stream = server.open();
    stream.send(r#"{"message_type":"subscribe"}"#);
    // Longer than the deadline, and much shorter than the ping interval.
    thread::sleep(Duration::from_secs(4));
    waiting.send(r#"{"message_type":"subscribe"}"#);
    server.create("LATE-TEST");
    assert_eq!(stream.change()["event_data"]["pk"], "LATE-TEST");
    server.stop();
    assert_eq!(waiting.closed_after_changes(), 1001);
}

#[test]
fn withdrawn_access_ends_a_running_download() {
    let remarks = "x".repeat(60_000);
    let large: Vec<_> = (100..900).map(|n| aut_num(n, &remarks)).collect();
    let registry = Registry::new("", &large);
    registry.configure(ALLOWED);
    let server = registry.start();
    let mut client = connect(server.http);
    client
        .write_all(b"GET /v1/event-stream/initial/ HTTP/1.1\r\nHost: localhost\r\n\r\n")
        .unwrap();
    client.read_exact(&mut [0; 12]).unwrap();
    registry.configure("");
    server.signal("HUP");
    let mut received = Vec::new();
    let mut part = vec![0; 64 * 1024];
    while let Ok(size @ 1..) = client.read(&mut part) {
        received.extend_from_slice(&part[..size]);
        thread::sleep(Duration::from_millis(20));
    }
    assert!(!received.ends_with(b"0\r\n\r\n"));
    let ended = server.log("event stream download ended early");
    assert_eq!(ended["error"], "access denied");
}

#[test]
fn changes_do_not_keep_a_vanished_client_connected() {
    let settings = format!("{ALLOWED}[event_stream]\nidle_timeout_seconds = 2\n");
    let registry = Registry::new(&settings, &[]);
    let server = registry.start();
    let mut vanished = server.open();
    vanished.send(r#"{"message_type":"subscribe"}"#);
    // The system accepts these few bytes for a client which never reads them.
    let closed = (0..100).find_map(|index| {
        server.create(&format!("V{index}-TEST"));
        thread::sleep(Duration::from_millis(100));
        let logs = server.logs.lock().unwrap();
        logs.try_iter()
            .find(|fields| fields["message"] == "event stream closed")
    });
    let closed = closed.expect("closed while changes continue");
    assert_eq!(closed["reason"], "ping timeout");
}
