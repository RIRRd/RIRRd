use serde_json::Value;
use std::{
    fs,
    io::{BufRead, BufReader, Write},
    net::TcpListener,
    process::{Command, Output},
    thread,
    time::{Duration, Instant},
};

fn cli(config: &std::path::Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_rust-irrd"))
        .arg("--config")
        .arg(config)
        .args(args)
        .output()
        .unwrap()
}
fn succeeded(output: Output) -> Value {
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    serde_json::from_slice(&output.stdout).unwrap()
}
#[test]
fn same_serial_repair_requires_policy_cursor_acknowledgement_and_small_change_budget() {
    let directory = tempfile::tempdir().unwrap();
    let config = directory.path().join("irrd.toml");
    let snapshot = directory.path().join("snapshot.rpsl");
    let peer = TcpListener::bind("127.0.0.1:0").unwrap();
    peer.set_nonblocking(true).unwrap();
    let endpoint = peer.local_addr().unwrap();
    fs::write(&config,format!("database=\"registry.redb\"\nsources=[\"TEST\"]\nlisten=\"127.0.0.1:0\"\nmax_connections=4\nio_timeout_seconds=2\nmax_snapshot_bytes=1048576\n[nrtm3_sync.TEST]\nendpoint=\"{endpoint}\"\ninterval_seconds=60\nbase_serial=41\nobject_class_filter=[\"aut-num\"]\n")).unwrap();
    let original = "aut-num: AS64496\nremarks: original\nsource: TEST\n\naut-num: AS64497\nremarks: retained\nsource: TEST\n";
    fs::write(&snapshot, original).unwrap();
    succeeded(cli(
        &config,
        &[
            "import",
            "snapshot",
            "--source",
            "TEST",
            "--file",
            snapshot.to_str().unwrap(),
        ],
    ));
    let server = thread::spawn(move || {
        let deadline = Instant::now() + Duration::from_secs(10);
        let mut stream = loop {
            match peer.accept() {
                Ok((stream, _)) => break stream,
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                    assert!(Instant::now() < deadline);
                    thread::sleep(Duration::from_millis(5));
                }
                Err(error) => panic!("{error}"),
            }
        };
        stream.set_nonblocking(false).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let mut request = String::new();
        BufReader::new(&mut stream).read_line(&mut request).unwrap();
        assert_eq!(request, "-g TEST:3:42-LAST\n");
        stream
            .write_all(b"%ERROR:401: invalid range: Not within 1-41\n\n")
            .unwrap();
    });
    assert_eq!(
        succeeded(cli(
            &config,
            &[
                "source",
                "sync-nrtm3",
                "--source",
                "TEST",
                "--endpoint",
                &endpoint.to_string(),
                "--base-serial",
                "41"
            ]
        ))["serial"],
        41
    );
    server.join().unwrap();
    let base = [
        "import",
        "snapshot",
        "--source",
        "TEST",
        "--file",
        snapshot.to_str().unwrap(),
        "--reconcile",
        "--repair-nrtm3-serial",
        "41",
        "--repair-max-changes",
        "1",
    ];
    assert!(!cli(&config, &base).status.success());
    fs::write(
        &snapshot,
        original
            .replace("original", "fixed")
            .replace("retained", "also fixed"),
    )
    .unwrap();
    let mut repair = base.to_vec();
    repair.push("--acknowledge-same-serial-repair");
    assert!(!cli(&config, &repair).status.success()); // Two changes exceed the explicit budget.
    assert_eq!(
        succeeded(cli(&config, &["source", "status", "--source", "TEST"]))["serial"],
        41
    );
    fs::write(&snapshot, original.replace("original", "fixed")).unwrap();
    let mut stale = repair.clone();
    stale[8] = "40";
    assert!(!cli(&config, &stale).status.success());
    let result = succeeded(cli(&config, &repair));
    assert_eq!(result["objects"], 2);
    assert_eq!(result["modified"], 1);
    assert_eq!(result["unchanged"], 1);
    assert_eq!(result["repaired_serial"], 41);
    assert_eq!(
        succeeded(cli(&config, &["source", "status", "--source", "TEST"]))["serial"],
        41
    );
    let again = succeeded(cli(&config, &repair));
    assert_eq!(again["modified"], 0);
    assert_eq!(again["unchanged"], 2);
    assert_eq!(
        succeeded(cli(&config, &["database", "verify"]))["objects"],
        2
    );
    let output = directory.path().join("export.rpsl");
    succeeded(cli(
        &config,
        &[
            "export",
            "snapshot",
            "--source",
            "TEST",
            "--file",
            output.to_str().unwrap(),
            "--include-sensitive",
        ],
    ));
    let text = fs::read_to_string(output).unwrap();
    assert!(text.contains("remarks: fixed"));
    assert!(text.contains("remarks: retained"));
}
