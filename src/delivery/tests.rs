use super::*;
use base64::{Engine, engine::general_purpose::STANDARD};
use std::io::{BufRead, BufReader};
use std::net::TcpListener;

const ID: &str = "synthetic-message-00001";
const TO: &str = "recipient@example.net";
fn dir() -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
    }
    dir
}
fn settings(path: &Path, relay: SocketAddr) -> Options {
    Options {
        outbox: path.into(),
        relay,
        from: "registry@example.net".into(),
        once: true,
        interval: 1,
        release: None,
    }
}
fn listener(reply: &'static str) -> (SocketAddr, thread::JoinHandle<String>) {
    let server = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = server.local_addr().unwrap();
    let handle = thread::spawn(move || {
        let (mut conn, _) = server.accept().unwrap();
        conn.set_read_timeout(Some(Duration::from_secs(8))).unwrap();
        let mut reader = BufReader::new(conn.try_clone().unwrap());
        let mut wire = String::new();
        conn.write_all(b"220 lab\r\n").unwrap();
        for (input, output) in [
            ("EHLO ", "250-lab\r\n250 OK\r\n"),
            ("MAIL FROM:<registry@example.net>", "250 ok\r\n"),
            ("RCPT TO:<recipient@example.net>", "250 ok\r\n"),
            ("DATA", "354 continue\r\n"),
        ] {
            let mut line = String::new();
            reader.read_line(&mut line).unwrap();
            assert!(line.starts_with(input));
            conn.write_all(output.as_bytes()).unwrap();
        }
        loop {
            let mut line = String::new();
            assert!(reader.read_line(&mut line).unwrap() > 0);
            if line == ".\r\n" {
                break;
            }
            wire.push_str(&line);
        }
        if !reply.is_empty() {
            conn.write_all(reply.as_bytes()).unwrap();
        }
        wire
    });
    (addr, handle)
}

#[test]
fn accepts_once_and_retains_no_message_body_in_receipt() -> Result<()> {
    let dir = dir();
    let expires = now()? + 300;
    let send = || enqueue(dir.path(), ID, TO, "Confirm", "a\n.\nEnd", expires);
    send()?;
    send()?;
    let (addr, server) = listener("250 queued\r\n");
    let cfg = settings(dir.path(), addr);
    assert_eq!(pass(&cfg)?.accepted, 1);
    let wire = server.join().unwrap();
    assert!(wire.contains("Auto-Submitted: auto-generated\r\n"));
    assert!(wire.contains(&format!("Message-ID: <{ID}@example.net>")));
    let body = wire.split_once("\r\n\r\n").unwrap().1.replace("\r\n", "");
    assert_eq!(STANDARD.decode(body)?, b"a\r\n.\r\nEnd");
    send()?;
    assert_eq!(pass(&cfg)?.accepted, 0);
    assert!(!dir.path().join(format!("{ID}.json")).exists());
    let state = fs::read_to_string(dir.path().join(format!("{ID}.delivery")))?;
    assert!(!state.contains(TO) && !state.contains("Confirm"));
    Ok(())
}

#[test]
fn uncertain_and_rejected_delivery_require_operator_review() -> Result<()> {
    for reply in ["", "550 rejected\r\n", "451 try later\r\n"] {
        let dir = dir();
        enqueue(dir.path(), ID, TO, "Notice", "Text", now()? + 120)?;
        let (addr, server) = listener(reply);
        let mut cfg = settings(dir.path(), addr);
        let totals = pass(&cfg)?;
        server.join().unwrap();
        let state = dir.path().join(format!("{ID}.delivery"));
        let expected = match reply.as_bytes().first() {
            Some(b'4') => Status::Pending,
            Some(b'5') => Status::Rejected,
            _ => Status::Uncertain,
        };
        assert!(read::<Record>(&state)?.unwrap().state == expected);
        assert_eq!(totals.deferred, u32::from(expected == Status::Pending));
        let next = pass(&cfg)?;
        assert_eq!(next.held, u32::from(expected != Status::Pending));
        assert_eq!(read::<Record>(&state)?.unwrap().attempts, 1);
        let (addr, retry) = listener("250 queued\r\n");
        cfg.relay = addr;
        cfg.release = Some(ID.into());
        assert_eq!(pass(&cfg)?.accepted, 1);
        retry.join().unwrap();
    }
    Ok(())
}

#[test]
fn rejects_untrusted_recipient_headers_and_nonlocal_relays() -> Result<()> {
    let dir = dir();
    for (id, to, subject) in [
        (
            ID,
            "operator@example.net\r\nBcc: test@example.net",
            "Notice",
        ),
        (ID, TO, "Hi\nBcc: another@example.com"),
        ("../invalid/target", TO, "Notice"),
        (ID, "operator@domain.example,guest@example.org", "Notice"),
    ] {
        assert!(enqueue(dir.path(), id, to, subject, "test", now()? + 60).is_err());
    }
    assert!(enqueue(dir.path(), ID, TO, "Notice", "Test", now()? - 1).is_err());
    assert!(run(settings(dir.path(), "192.0.2.1:25".parse()?)).is_err());
    assert_eq!(fs::read_dir(dir.path())?.count(), 0);
    Ok(())
}

#[cfg(unix)]
#[test]
fn refuses_linked_input_and_world_readable_outboxes() -> Result<()> {
    use std::os::unix::fs::{PermissionsExt, symlink};
    let dir = dir();
    fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o755))?;
    assert!(check_directory(dir.path()).is_err());
    fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700))?;
    let path = dir.path().join(format!("{ID}.json"));
    let victim = dir.path().join("test");
    fs::write(&victim, b"unreadable")?;
    symlink(&victim, path)?;
    assert_eq!(
        pass(&settings(dir.path(), "127.0.0.1:1".parse()?))?.unreadable,
        1
    );
    assert_eq!(fs::read(victim)?, b"unreadable");
    Ok(())
}
