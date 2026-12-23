use super::super::{Limits, Policy, fetch_inner, parse_uri, redirect_uri};
use super::*;
use std::{
    io::{BufRead, BufReader},
    net::TcpListener,
    sync::{Arc, Mutex},
    thread::JoinHandle,
};

const URL: &str = "/pub/test.db";

/// What the scripted server does; each session is one control connection.
#[derive(Clone, Copy, Default)]
struct Script {
    extended: bool,
    greeting: Option<&'static str>,
    size: Option<&'static str>,
    retrieve: Option<&'static str>,
    end: Option<&'static str>,
}

struct Server {
    endpoint: String,
    commands: Arc<Mutex<Vec<String>>>,
    task: JoinHandle<()>,
}

fn session(stream: TcpStream, script: Script, commands: &Mutex<Vec<String>>) {
    stream
        .set_read_timeout(Some(Duration::from_secs(20)))
        .unwrap();
    let mut input = BufReader::new(stream.try_clone().unwrap());
    let mut output = &stream;
    let mut listener = None;
    let _ = write!(
        output,
        "{}\r\n",
        script
            .greeting
            .unwrap_or("220-Welcome\r\n221 is only text here\r\n220 ready")
    );
    let mut line = String::new();
    while input.read_line(&mut line).is_ok_and(|read| read > 0) {
        let command = std::mem::take(&mut line).trim_end().to_owned();
        commands.lock().unwrap().push(command.clone());
        let mut open = || {
            let socket = TcpListener::bind("127.0.0.1:0").unwrap();
            let port = socket.local_addr().unwrap().port();
            listener = Some(socket);
            port
        };
        let reply = match command.split(' ').next().unwrap() {
            "USER" => "331 password".into(),
            "PASS" => "230 in".into(),
            "TYPE" => "200 binary".into(),
            "SIZE" => script.size.unwrap_or("213 4").into(),
            "EPSV" if script.extended => format!("229 passive (|||{}|)", open()),
            "EPSV" => "500 unknown".into(),
            // Another host, which the client must not contact.
            "PASV" => {
                let [high, low] = open().to_be_bytes();
                format!("227 passive (192,0,2,1,{high},{low})")
            }
            "RETR" => match script.retrieve {
                Some(refusal) => refusal.into(),
                None => {
                    write!(output, "150 opening\r\n").unwrap();
                    let (mut data, _) = listener.take().unwrap().accept().unwrap();
                    // A client may have ended at the announced size.
                    let _ = data.write_all(b"data");
                    let _ = data.shutdown(std::net::Shutdown::Write);
                    // Like ProFTPD, answer only after the client closed too.
                    data.set_read_timeout(Some(Duration::from_secs(10)))
                        .unwrap();
                    assert!(
                        !data.read(&mut [0]).is_err_and(|e| matches!(
                            e.kind(),
                            ErrorKind::WouldBlock | ErrorKind::TimedOut
                        )),
                        "the client kept the connection"
                    );
                    script.end.unwrap_or("226 done").into()
                }
            },
            _ => return,
        };
        if write!(output, "{reply}\r\n").is_err() {
            return;
        }
    }
}

fn serve(scripts: Vec<Script>) -> Server {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let endpoint = format!("ftp://{}", listener.local_addr().unwrap());
    let commands = Arc::new(Mutex::new(Vec::new()));
    let log = commands.clone();
    let task = std::thread::spawn(move || {
        for script in scripts {
            session(listener.accept().unwrap().0, script, &log);
        }
    });
    Server {
        endpoint,
        commands,
        task,
    }
}

fn fetch(
    endpoint: &str,
    max: u64,
    stopped: &(dyn Fn() -> bool + Sync),
) -> Result<(super::super::Report, Vec<u8>)> {
    let mut root = tempfile::Builder::new();
    root.prefix("ftp-test-");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        root.permissions(std::fs::Permissions::from_mode(0o700));
    }
    let root = root.tempdir().unwrap();
    let limits = Limits {
        max_file_bytes: max,
        max_total_bytes: 4096,
        timeout: Duration::from_secs(20),
        parallel: 1,
    };
    let target = root.path().join("out");
    let report = fetch_inner(
        &[format!("{endpoint}{URL}")],
        &target,
        limits,
        Policy::Plaintext,
        stopped,
    )?;
    Ok((report, std::fs::read(target.join("0.gz")).unwrap()))
}

#[test]
fn both_passive_modes_deliver_a_file_from_the_contacted_server_only() {
    for extended in [true, false] {
        let script = Script {
            extended,
            ..Default::default()
        };
        let server = serve(vec![script]);
        let (report, data) = fetch(&server.endpoint, 1024, &|| false).unwrap();
        server.task.join().unwrap();
        assert_eq!(data, b"data");
        let download = &report.downloads[0];
        assert_eq!((download.transport, download.bytes), ("ftp", 4));
        assert!(!download.transport_authenticated);
        let mut expected = vec![
            "USER anonymous",
            "PASS rirrd@",
            "TYPE I",
            "SIZE pub/test.db",
            "EPSV",
            "PASV",
            "RETR pub/test.db",
            "QUIT",
        ];
        expected.retain(|command| !extended || *command != "PASV");
        assert_eq!(*server.commands.lock().unwrap(), expected);
    }
}

#[test]
fn a_transfer_cut_short_is_repeated_and_never_accepted() {
    let good = Script {
        extended: true,
        ..Default::default()
    };
    let aborted = Script {
        end: Some("426 aborted"),
        size: Some("502 no SIZE"),
        ..good
    };
    let short = Script {
        size: Some("213 5"),
        ..good
    };
    let server = serve(vec![aborted, short, good]);
    let (report, data) = fetch(&server.endpoint, 1024, &|| false).unwrap();
    server.task.join().unwrap();
    assert_eq!((report.downloads[0].attempts, data), (3, b"data".to_vec()));
}

#[test]
fn refusals_limits_and_nonsense_end_the_download() {
    let base = Script {
        extended: true,
        ..Default::default()
    };
    for (script, max, code) in [
        (
            Script {
                retrieve: Some("550 no such file"),
                ..base
            },
            1024,
            "ftp_status",
        ),
        (
            Script {
                greeting: Some("530 closed"),
                ..base
            },
            1024,
            "refused",
        ),
        (
            Script {
                greeting: Some("HTTP/1.1 200 OK"),
                ..base
            },
            1024,
            "protocol",
        ),
        (base, 3, "file_byte_limit"),
        // The announced size is not trusted either.
        (
            Script {
                size: Some("502 no SIZE"),
                ..base
            },
            3,
            "file_byte_limit",
        ),
    ] {
        let server = serve(vec![script]);
        let error = fetch(&server.endpoint, max, &|| false).unwrap_err();
        server.task.join().unwrap();
        assert_eq!((error.code, error.retryable), (code, false));
    }
}

#[test]
fn a_silent_server_does_not_delay_a_stop() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let endpoint = format!("ftp://{}", listener.local_addr().unwrap());
    let start = Instant::now();
    let error = fetch(&endpoint, 1024, &|| {
        start.elapsed() > Duration::from_millis(200)
    })
    .unwrap_err();
    assert_eq!(error.code, "cancelled");
    assert!(start.elapsed() < Duration::from_secs(10));
}

#[test]
fn passive_replies_need_a_whole_port() {
    assert_eq!(extended_port("229 ok (|||6446|)"), Some(6446));
    assert_eq!(extended_port("229 ok (!!!6446!)"), Some(6446));
    for text in ["229 ok", "229 (|||6446)", "229 (|||70000|)", "229 ()"] {
        assert_eq!(extended_port(text), None, "{text}");
    }
    assert_eq!(passive_port("227 ok (10,0,0,1,4,1)."), Some(1025));
    assert_eq!(passive_port("227 ok 10,0,0,1,4,1"), Some(1025));
    for text in ["227", "227 (10,0,0,1,4)", "227 (10,0,0,1,4,256)"] {
        assert_eq!(passive_port(text), None, "{text}");
    }
}

#[test]
fn plaintext_accepts_plain_paths_and_never_weakens_https() {
    let parse = |url| parse_uri(url, Policy::Plaintext);
    for url in [
        "ftp://example.test/a",
        "ftp://[2001:db8::1]:2121/a/b.gz",
        "http://example.test/a?b",
        "https://example.test/a",
    ] {
        assert!(parse(url).is_ok(), "{url}");
        assert_eq!(
            parse_uri(url, Policy::Https).is_ok(),
            url.starts_with("https")
        );
    }
    for url in [
        "ftp://example.test/",
        "ftp://example.test/a/",
        "ftp://example.test//a",
        "ftp://example.test/../a",
        "ftp://example.test/a%0d%0aDELE%20b",
        "ftp://example.test/a?b",
        "ftp://user:secret@example.test/a",
        "gopher://example.test/a",
    ] {
        assert!(parse(url).is_err(), "{url}");
    }
    let redirect = |from, to| redirect_uri(&parse(from).unwrap(), to, Policy::Plaintext).is_ok();
    assert!(redirect("http://example.test/a", "/b"));
    assert!(redirect(
        "http://example.test/a",
        "https://cdn.example.test/b"
    ));
    assert!(redirect(
        "https://example.test/a",
        "https://cdn.example.test/b"
    ));
    for (from, to) in [
        ("https://example.test/a", "http://example.test/a"),
        ("https://example.test/a", "ftp://example.test/a"),
        ("http://example.test/a", "ftp://example.test/a"),
        ("http://example.test/a", "http://127.0.0.1/a"),
    ] {
        assert!(!redirect(from, to), "{from} {to}");
    }
}

#[test]
fn plain_http_needs_a_length_to_notice_a_cut_transfer() {
    for (response, code) in [
        ("HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\ndata", None),
        (
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n4\r\ndata\r\n0\r\n\r\n",
            None,
        ),
        ("HTTP/1.1 200 OK\r\n\r\nda", Some("protocol")),
        ("HTTP/1.0 200 OK\r\n\r\nda", Some("protocol")),
    ] {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let endpoint = format!("http://{}", listener.local_addr().unwrap());
        let task = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut input = BufReader::new(stream.try_clone().unwrap());
            let mut line = String::new();
            while input.read_line(&mut line).unwrap() > 2 {
                line.clear();
            }
            stream.write_all(response.as_bytes()).unwrap();
        });
        let result = fetch(&endpoint, 1024, &|| false);
        task.join().unwrap();
        match (result, code) {
            (Ok((report, data)), None) => {
                assert_eq!(data, b"data");
                let download = &report.downloads[0];
                assert_eq!(download.transport, "http");
                assert!(!download.transport_authenticated);
            }
            (Err(error), Some(code)) => assert_eq!(error.code, code),
            (result, _) => panic!("{response}: {result:?}"),
        }
    }
}

/// `RIRRD_TEST_FTP=ftp://HOST/PATH cargo test real_server -- --ignored --nocapture`
#[test]
#[ignore = "downloads a file from a public registry"]
fn a_real_server_delivers_its_file() {
    let url = std::env::var("RIRRD_TEST_FTP").unwrap();
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("file");
    let budget = Budget {
        stopped: &|| false,
        bytes: Default::default(),
        cancelled: Default::default(),
        limit: 1 << 28,
        deadline: Instant::now() + Duration::from_secs(120),
    };
    let limits = Limits {
        max_file_bytes: 1 << 28,
        max_total_bytes: 1 << 28,
        timeout: Duration::from_secs(120),
        parallel: 1,
    };
    let uri = parse_uri(&url, Policy::Plaintext).unwrap();
    let mut transfer = Transfer::start(&uri, &budget).unwrap();
    let size = transfer.size;
    let (bytes, sha256) = super::super::save(&path, limits, &budget, |buffer| {
        transfer.read(buffer, &budget)
    })
    .unwrap();
    transfer.finish(bytes, &budget).unwrap();
    println!("announced {size:?}, received {bytes}, SHA-256 {sha256}");
}
