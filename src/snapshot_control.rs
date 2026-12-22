//! Trusted local snapshot control. The public HTTP listener never exposes this protocol.
#[cfg(unix)]
use anyhow::{Context, Result, ensure};
#[cfg(unix)]
use serde::{Deserialize, Serialize};
#[cfg(unix)]
use sha2::{Digest, Sha256};
#[cfg(unix)]
use std::{
    io::{BufRead, BufReader, Read, Seek, Write},
    path::Path,
    time::{Duration, Instant},
};

#[cfg(unix)]
const MAX_HEADER: u64 = 8192;
#[cfg(unix)]
const MAX_REPLY: u64 = 65536;

#[cfg(unix)]
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    source: String,
    bytes: u64,
    sha256: String,
    timeout_seconds: u64,
}

#[cfg(unix)]
pub fn request(
    socket: &Path,
    source: &str,
    file: &Path,
    max_bytes: u64,
    timeout: Duration,
) -> Result<serde_json::Value> {
    use std::{fs::File, net::Shutdown, os::unix::net::UnixStream};
    let mut input = File::open(file).context("opening normalized snapshot")?;
    let metadata = input.metadata()?;
    ensure!(
        metadata.is_file() && metadata.len() > 0 && metadata.len() <= max_bytes,
        "snapshot must be a nonempty bounded regular file"
    );
    let mut hash = Sha256::new();
    let mut buffer = [0; 65536];
    let mut hashed = 0_u64;
    loop {
        let read = input.read(&mut buffer)?;
        if read == 0 {
            break;
        }
        hashed += read as u64;
        ensure!(hashed <= max_bytes, "snapshot exceeds byte limit");
        hash.update(&buffer[..read]);
    }
    ensure!(
        hashed == metadata.len(),
        "snapshot changed while being hashed"
    );
    let header = Request {
        source: source.into(),
        bytes: metadata.len(),
        sha256: hash
            .finalize()
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>(),
        timeout_seconds: timeout.as_secs(),
    };
    input.rewind()?;
    let mut stream = UnixStream::connect(socket).context("connecting private snapshot control")?;
    stream.set_write_timeout(Some(Duration::from_secs(30)))?;
    stream.set_read_timeout(Some(timeout + Duration::from_secs(30)))?;
    serde_json::to_writer(&mut stream, &header)?;
    stream.write_all(b"\n")?;
    let copied = std::io::copy(&mut input.take(metadata.len()), &mut stream)?;
    ensure!(
        copied == metadata.len(),
        "snapshot changed while being submitted"
    );
    stream.shutdown(Shutdown::Write)?;
    let mut reply = Vec::new();
    stream.take(MAX_REPLY + 1).read_to_end(&mut reply)?;
    ensure!(
        reply.len() as u64 <= MAX_REPLY,
        "snapshot control reply too large"
    );
    let value: serde_json::Value = serde_json::from_slice(&reply)?;
    ensure!(
        value.get("ok").and_then(|v| v.as_bool()) == Some(true),
        "snapshot reconciliation failed; serving source retained"
    );
    Ok(value)
}

#[cfg(not(unix))]
pub fn request(
    _: &std::path::Path,
    _: &str,
    _: &std::path::Path,
    _: u64,
    _: std::time::Duration,
) -> anyhow::Result<serde_json::Value> {
    anyhow::bail!("snapshot control requires Unix sockets")
}

#[cfg(unix)]
mod unix {
    use super::*;
    use crate::{
        import,
        storage::Store,
        whois::{ACCEPT_BACKOFF, ACCEPT_WARNING_INTERVAL, lost_connection},
    };
    use std::{
        fs,
        os::unix::{
            fs::{FileTypeExt, MetadataExt, PermissionsExt},
            net::UnixStream,
        },
        path::PathBuf,
        sync::Arc,
    };
    use tokio::{net::UnixListener, sync::watch};

    pub struct Listener {
        listener: UnixListener,
        path: PathBuf,
        inode: u64,
        owner: u32,
    }
    impl Drop for Listener {
        fn drop(&mut self) {
            if fs::symlink_metadata(&self.path).is_ok_and(|m| m.ino() == self.inode) {
                let _ = fs::remove_file(&self.path);
            }
        }
    }
    pub fn bind(path: &Path) -> Result<Listener> {
        let parent = path.parent().context("socket directory missing")?;
        let directory = fs::symlink_metadata(parent)?;
        ensure!(
            directory.is_dir() && directory.permissions().mode() & 0o077 == 0,
            "snapshot socket requires a private 0700 directory"
        );
        if let Ok(stale) = fs::symlink_metadata(path) {
            ensure!(
                stale.file_type().is_socket()
                    && stale.uid() == directory.uid()
                    && stale.permissions().mode() & 0o777 == 0o600,
                "existing snapshot socket path is not an owned private socket"
            );
            match UnixStream::connect(path) {
                Err(error) if error.kind() == std::io::ErrorKind::ConnectionRefused => {}
                _ => anyhow::bail!("snapshot socket is already active or cannot be proven stale"),
            }
            ensure!(
                fs::symlink_metadata(path)?.ino() == stale.ino(),
                "snapshot socket path changed"
            );
            fs::remove_file(path)?;
        }
        let listener = UnixListener::bind(path).context("binding private snapshot socket")?;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
        let metadata = fs::symlink_metadata(path)?;
        ensure!(
            directory.uid() == metadata.uid() || directory.uid() == 0,
            "snapshot socket directory has a different owner"
        );
        Ok(Listener {
            listener,
            path: path.into(),
            inode: metadata.ino(),
            owner: metadata.uid(),
        })
    }
    fn available(database: &Path, stage: &Path, reserve: u64) -> bool {
        [database, stage]
            .iter()
            .all(|path| fs2::available_space(path).is_ok_and(|bytes| bytes >= reserve))
    }
    fn receive(
        stream: &mut UnixStream,
        store: &Store,
        eligible: &impl Fn(&str) -> bool,
        database: &Path,
        max_bytes: u64,
        reserve: u64,
        stopped: &watch::Receiver<bool>,
    ) -> Result<serde_json::Value> {
        stream.set_read_timeout(Some(Duration::from_secs(10)))?;
        stream.set_write_timeout(Some(Duration::from_secs(10)))?;
        let mut input = BufReader::new(stream);
        let mut header = Vec::new();
        std::io::Read::by_ref(&mut input)
            .take(MAX_HEADER + 1)
            .read_until(b'\n', &mut header)?;
        ensure!(
            header.len() as u64 <= MAX_HEADER && header.ends_with(b"\n"),
            "invalid snapshot header"
        );
        let request: Request = serde_json::from_slice(&header)?;
        ensure!(
            eligible(&request.source),
            "source is not an eligible snapshot mirror"
        );
        ensure!(
            request.bytes > 0 && request.bytes <= max_bytes,
            "snapshot byte limit exceeded"
        );
        ensure!(
            (1..=7200).contains(&request.timeout_seconds),
            "invalid snapshot deadline"
        );
        ensure!(
            request.sha256.len() == 64 && request.sha256.bytes().all(|c| c.is_ascii_hexdigit()),
            "invalid snapshot digest"
        );
        let deadline = Instant::now() + Duration::from_secs(request.timeout_seconds);
        let mut stage = tempfile::NamedTempFile::new().context("staging trusted snapshot")?;
        ensure!(
            available(database, stage.path(), reserve),
            "snapshot free-space reserve unavailable"
        );
        let mut remaining = request.bytes;
        let mut hash = Sha256::new();
        let mut buffer = [0; 65536];
        while remaining > 0 {
            ensure!(
                !*stopped.borrow() && Instant::now() < deadline,
                "snapshot operation cancelled"
            );
            ensure!(
                available(database, stage.path(), reserve),
                "snapshot free-space reserve unavailable"
            );
            let size = buffer.len().min(remaining as usize);
            let read = input.read(&mut buffer[..size])?;
            ensure!(read > 0, "truncated snapshot payload");
            stage.write_all(&buffer[..read])?;
            hash.update(&buffer[..read]);
            remaining -= read as u64;
        }
        ensure!(input.read(&mut [0; 1])? == 0, "trailing snapshot payload");
        ensure!(
            hash.finalize()
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect::<String>()
                .eq_ignore_ascii_case(&request.sha256),
            "snapshot digest mismatch"
        );
        stage.flush()?;
        let objects = import::snapshot(stage.path(), max_bytes)?;
        let mut checks = 0_u64;
        let report = store.reconcile_snapshot_if(&request.source, objects, || {
            checks += 1;
            !*stopped.borrow()
                && eligible(&request.source)
                && Instant::now() < deadline
                && (checks != 1 && !checks.is_multiple_of(32)
                    || available(database, stage.path(), reserve))
        })?;
        let mut value = serde_json::to_value(report)?;
        value["ok"] = true.into();
        value["source"] = request.source.into();
        value["sha256"] = request.sha256.into();
        Ok(value)
    }
    pub async fn serve(
        listener: Listener,
        store: Arc<Store>,
        eligible: impl Fn(&str) -> bool + Clone + Send + 'static,
        database: PathBuf,
        max_bytes: u64,
        reserve: u64,
        mut stopped: watch::Receiver<bool>,
    ) -> Result<()> {
        let mut warned: Option<Instant> = None;
        loop {
            let accepted = tokio::select! {
                _ = stopped.changed() => return Ok(()),
                accepted = listener.listener.accept() => accepted,
            };
            let (stream, _) = match accepted {
                Ok(accepted) => accepted,
                Err(error) if lost_connection(&error) => continue,
                // Returning here would stop every service in the daemon.
                Err(error) => {
                    if warned.is_none_or(|last| last.elapsed() >= ACCEPT_WARNING_INTERVAL) {
                        tracing::warn!(%error, "snapshot control accept failed; retrying");
                        warned = Some(Instant::now());
                    }
                    tokio::select! {
                        _ = stopped.changed() => return Ok(()),
                        _ = tokio::time::sleep(ACCEPT_BACKOFF) => continue,
                    }
                }
            };
            let uid = stream.peer_cred()?.uid();
            if uid != 0 && uid != listener.owner {
                continue;
            }
            let mut stream = stream.into_std()?;
            stream.set_nonblocking(false)?;
            let store = store.clone();
            let eligible = eligible.clone();
            let database = database.clone();
            let shutdown = stopped.clone();
            // Up to the reconcile deadline; never on a query worker.
            let served = crate::runtime::dedicated("rirrd-snapshot", move || {
                let result = receive(
                    &mut stream,
                    &store,
                    &eligible,
                    &database,
                    max_bytes,
                    reserve,
                    &shutdown,
                );
                let reply = match result {
                    Ok(value) => {
                        tracing::info!(
                            source = value["source"].as_str(),
                            "trusted snapshot reconciled"
                        );
                        value
                    }
                    Err(error) => {
                        tracing::warn!(error = %error, "trusted snapshot reconciliation rejected");
                        serde_json::json!({"ok":false,"error":"snapshot reconciliation rejected; source retained"})
                    }
                };
                // A disconnected operator must not turn a committed reconciliation into a listener failure.
                let _ = serde_json::to_writer(&mut stream, &reply);
                let _ = stream.flush();
            });
            if served.await.is_err() {
                // The operator's connection closed without a reply.
                tracing::warn!("trusted snapshot reconciliation did not run");
            }
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use std::sync::atomic::{AtomicBool, Ordering::Relaxed};
        #[tokio::test]
        async fn socket_requires_private_directory_and_does_not_replace_files() -> Result<()> {
            let directory = tempfile::tempdir()?;
            let path = directory.path().join("control.sock");
            fs::set_permissions(directory.path(), fs::Permissions::from_mode(0o755))?;
            assert!(bind(&path).is_err());
            fs::set_permissions(directory.path(), fs::Permissions::from_mode(0o700))?;
            fs::write(&path, "retain")?;
            assert!(bind(&path).is_err());
            assert_eq!(fs::read_to_string(&path)?, "retain");
            fs::remove_file(&path)?;
            let socket = bind(&path)?;
            assert_eq!(fs::metadata(&path)?.permissions().mode() & 0o777, 0o600);
            assert!(bind(&path).is_err()); // A live listener is never unlinked.
            drop(socket);
            assert!(!path.exists());
            let stale = std::os::unix::net::UnixListener::bind(&path)?;
            fs::set_permissions(&path, fs::Permissions::from_mode(0o600))?;
            drop(stale); // Simulate SIGKILL leaving an owned socket inode.
            let recovered = bind(&path)?;
            drop(recovered);
            assert!(!path.exists());
            Ok(())
        }
        #[tokio::test]
        async fn six_snapshot_feeds_reconcile_over_private_socket_and_bad_digest_rolls_back()
        -> Result<()> {
            let directory = tempfile::tempdir()?;
            fs::set_permissions(directory.path(), fs::Permissions::from_mode(0o700))?;
            let database = directory.path().join("registry.redb");
            let store = Arc::new(Store::open(&database)?);
            let feeds = [
                "AFRINIC",
                "APNIC",
                "JPIRR",
                "LEVEL3",
                "REGISTROBR",
                "INTERNAL",
            ];
            let socket = directory.path().join("control.sock");
            let listener = bind(&socket)?;
            let mirrored = Arc::new(AtomicBool::new(false));
            let (stop, stopped) = watch::channel(false);
            let task = tokio::spawn(serve(
                listener,
                store.clone(),
                {
                    let mirrored = mirrored.clone();
                    move |source: &str| feeds.contains(&source) && !mirrored.load(Relaxed)
                },
                database,
                1024 * 1024,
                1024 * 1024,
                stopped,
            ));
            // Without a thread for it, one request goes unanswered and the
            // listener stays.
            crate::runtime::REFUSED_STARTS.set(1);
            let path = socket.clone();
            let unanswered = tokio::task::spawn_blocking(move || -> Result<String> {
                let mut reply = String::new();
                UnixStream::connect(path)?.read_to_string(&mut reply)?;
                Ok(reply)
            });
            assert_eq!(unanswered.await??, "");
            for source in feeds {
                let file = directory.path().join(format!("{source}.rpsl"));
                fs::write(
                    &file,
                    format!("aut-num: AS64496\nremarks: café\nsource: {source}\n"),
                )?;
                let path = socket.clone();
                let source = source.to_string();
                let report = tokio::task::spawn_blocking(move || {
                    request(&path, &source, &file, 1024 * 1024, Duration::from_secs(30))
                })
                .await??;
                assert_eq!(report["objects"], 1);
                assert_eq!(report["inserted"], 1);
            }
            let path = socket.clone();
            tokio::task::spawn_blocking(move || -> Result<()> {
                use std::net::Shutdown;
                let mut stream = UnixStream::connect(path)?;
                let data = b"aut-num: AS64497\nsource: APNIC\n";
                serde_json::to_writer(
                    &mut stream,
                    &Request {
                        source: "APNIC".into(),
                        bytes: data.len() as u64,
                        sha256: "0".repeat(64),
                        timeout_seconds: 10,
                    },
                )?;
                stream.write_all(b"\n")?;
                stream.write_all(data)?;
                stream.shutdown(Shutdown::Write)?;
                let mut reply = String::new();
                stream.read_to_string(&mut reply)?;
                assert_eq!(
                    serde_json::from_str::<serde_json::Value>(&reply)?["ok"],
                    false
                );
                Ok(())
            })
            .await??;
            assert_eq!(
                store
                    .first("aut-num", "AS64496", &["APNIC".into()])?
                    .unwrap()
                    .source,
                "APNIC"
            );
            assert!(
                store
                    .first("aut-num", "AS64497", &["APNIC".into()])?
                    .is_none()
            );
            // A reload can give a source to a mirror.
            mirrored.store(true, Relaxed);
            let file = directory.path().join("APNIC.rpsl");
            let refused = tokio::task::spawn_blocking(move || {
                request(
                    &socket,
                    "APNIC",
                    &file,
                    1024 * 1024,
                    Duration::from_secs(30),
                )
            });
            assert!(refused.await?.is_err());
            stop.send(true)?;
            task.await??;
            Ok(())
        }
    }
}
#[cfg(unix)]
pub use unix::{bind, serve};
