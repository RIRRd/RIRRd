use super::*;
use crate::{
    nrtm3::{Kind, Operation},
    nrtm4_apply, rpsl,
};
use flate2::read::GzDecoder;
use p256::{ecdsa::SigningKey, pkcs8::EncodePrivateKey};
use std::{fs, io::Read, path::Path};

const SOURCE: &str = "TEST";
const LIMIT: u64 = 65_536;
const FIRST: &str = "route: 192.0.2.0/24\norigin: AS64496\nsource: TEST\n";
const NEXT: &str = "route6: 2001:db8::/32\norigin: AS64497\nsource: TEST\n";
const SENSITIVE: &str = "mntner: TEST-MNT\nauth: BCRYPT-PW secret\n+ secret\nremarks: registro.br ownerid: secret\nrpki-ov-state: secret\n# secret\nsource: TEST\n";

struct Lab {
    dir: tempfile::TempDir,
    opts: Options,
    store: Store,
    start: SystemTime,
}

fn keypair(dir: &Path, name: &str, seed: u8) -> Result<()> {
    let key = SigningKey::from_slice(&[seed; 32])?;
    let pem = key.to_pkcs8_pem(LineEnding::LF)?;
    let path = dir.join(name);
    fs::write(&path, pem.as_bytes())?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600))?;
    }
    fs::write(
        dir.join(format!("{name}.pub")),
        key.verifying_key().to_public_key_pem(LineEnding::LF)?,
    )?;
    Ok(())
}

fn object(text: &str) -> rpsl::Object {
    rpsl::parse(text).unwrap()
}

fn operation(serial: u64, kind: Kind, text: &str) -> Result<Operation, String> {
    Ok(Operation {
        serial,
        kind,
        object: rpsl::parse(text)?,
    })
}

impl Lab {
    fn options(path: &Path) -> Options {
        let directory = path.join("feed");
        Options {
            source: SOURCE.into(),
            directory,
            private_key: path.join("a"),
            next_public_key: None,
            withdraw_next_key: false,
            refresh_snapshot: false,
            new_session: false,
            snapshot_interval_seconds: 14_400,
        }
    }

    fn new() -> Result<Self> {
        let dir = tempfile::tempdir()?;
        let path = dir.path();
        keypair(path, "a", 1)?;
        keypair(path, "b", 2)?;
        keypair(path, "c", 3)?;
        let opts = Self::options(path);
        fs::create_dir(&opts.directory)?;
        let store = Store::open_with_cache(&path.join("registry.redb"), 4 * 1024 * 1024)?;
        store.replace_source(SOURCE, [Ok(object(FIRST))])?;
        store.apply_nrtm3(
            SOURCE,
            (1, 1),
            Some(0),
            [operation(1, Kind::Add, SENSITIVE)],
        )?;
        Ok(Self {
            dir,
            opts,
            store,
            start: SystemTime::now(),
        })
    }

    fn publisher(&self) -> Publisher<'_> {
        Publisher {
            options: &self.opts,
            local: false,
            limit: LIMIT,
            daemon: None,
        }
    }

    fn at(&self, seconds: u64) -> SystemTime {
        self.start + Duration::from_secs(seconds)
    }

    fn publish(&self, seconds: u64) -> Result<Value> {
        self.publisher().publish(&self.store, self.at(seconds))
    }

    fn path(&self, file: &str) -> PathBuf {
        self.opts.directory.join("public").join(file)
    }

    fn data(&self) -> Result<Vec<u8>> {
        Ok(fs::read(self.path(files::UNF))?)
    }

    fn notification(&self, seconds: u64, key: &str) -> Result<Notification> {
        nrtm4::verify(
            &self.data()?,
            &fs::read_to_string(self.dir.path().join(key))?,
            SOURCE,
            self.at(seconds),
        )
    }

    fn advance(&self) -> Result<()> {
        self.store.apply_nrtm3(
            SOURCE,
            (2, 4),
            None,
            [
                operation(2, Kind::Add, NEXT),
                operation(3, Kind::Delete, FIRST),
                operation(
                    4,
                    Kind::Add,
                    &SENSITIVE.replace("BCRYPT-PW secret", "CRYPT-PW secret"),
                ),
            ],
        )?;
        Ok(())
    }
}

#[test]
fn signed_files_roundtrip_through_verified_rust_client_without_credentials() -> Result<()> {
    let lab = Lab::new()?;
    let client = Store::open_with_cache(&lab.dir.path().join("copy.redb"), 4 * 1024 * 1024)?;
    let key = lab.dir.path().join("a.pub");
    let unf = lab.path(files::UNF);
    let report = lab.publish(0)?;
    assert_eq!(report["snapshot_objects"], 2);
    let first = lab.notification(0, "a.pub")?;
    let snap = lab.path(&first.snapshot.url);
    nrtm4_apply::apply(
        &client,
        SOURCE,
        &unf,
        Some(&key),
        std::slice::from_ref(&snap),
        LIMIT,
    )?;
    lab.advance()?;
    assert_eq!(lab.publish(1)?["changes"], 3);
    let second = lab.notification(1, "a.pub")?;
    assert_eq!(second.session_id, first.session_id);
    assert_eq!(second.snapshot, first.snapshot);
    assert_eq!(second.version, 2);
    assert_eq!(second.deltas.len(), 1);
    let delta = lab.path(&second.deltas[0].url);
    nrtm4_apply::apply(
        &client,
        SOURCE,
        &unf,
        None,
        std::slice::from_ref(&delta),
        LIMIT,
    )?;
    assert_eq!(client.verify()?, 2);
    let mut expected = Vec::new();
    lab.store.export_public_source(SOURCE, &mut expected)?;
    let mut actual = Vec::new();
    client.export_public_source(SOURCE, &mut actual)?;
    assert_eq!(actual, expected);
    for file in [snap, delta] {
        let mut text = String::new();
        GzDecoder::new(fs::File::open(file)?).read_to_string(&mut text)?;
        assert!(text.starts_with('\u{1e}') && text.ends_with('\n'));
        assert!(!text.contains("secret") && !text.contains("auth:"));
    }
    assert!(
        !fs::read_to_string(lab.opts.directory.join("publisher.json"))?.contains("PRIVATE KEY")
    );
    assert_eq!(lab.publish(2)?["version"], 2);
    nrtm4_apply::apply(&client, SOURCE, &unf, None, &[], LIMIT)?;
    Ok(())
}

#[test]
fn announced_signer_survives_refresh_and_untrusted_or_retired_signers_fail() -> Result<()> {
    let mut lab = Lab::new()?;
    lab.opts.next_public_key = Some(lab.dir.path().join("b.pub"));
    lab.publish(0)?;
    lab.opts.next_public_key = None;
    lab.publish(1)?;
    let saved = lab.data()?;
    assert!(lab.notification(1, "a.pub")?.next_signing_key.is_some());
    lab.opts.private_key = lab.dir.path().join("c");
    lab.opts.new_session = true;
    assert!(lab.publish(2).is_err());
    assert_eq!(lab.data()?, saved);
    lab.opts.private_key = lab.dir.path().join("b");
    lab.opts.new_session = false;
    lab.publish(3)?;
    assert!(lab.notification(3, "b.pub")?.next_signing_key.is_none());
    let saved = lab.data()?;
    for attempted in ["a.pub", "b.pub"] {
        lab.opts.next_public_key = Some(lab.dir.path().join(attempted));
        assert!(lab.publish(4).is_err());
        assert_eq!(lab.data()?, saved);
    }
    lab.opts.next_public_key = None;
    lab.opts.private_key = lab.dir.path().join("a");
    assert!(lab.publish(5).is_err());
    assert_eq!(lab.data()?, saved);
    Ok(())
}

#[test]
fn interruption_before_and_after_checkpoint_never_exposes_partial_publication() -> Result<()> {
    let lab = Lab::new()?;
    lab.publish(0)?;
    let old = lab.data()?;
    lab.advance()?;
    let signer = writer::signing_key(&lab.opts.private_key, &lab.opts.directory)?;
    let pending = {
        let repo = Repo::open(&lab.opts.directory)?;
        assert!(Repo::open(&lab.opts.directory).is_err());
        let mut pending = lab.publisher().prepare(
            &lab.store.publication(SOURCE, false)?,
            &repo,
            &signer,
            lab.at(1),
        )?;
        pending.place(&repo, &mut Vec::new())?;
        pending
    };
    assert_eq!(lab.data()?, old);
    // Power loss before checkpoint. Retry must reuse the immutable data file.
    {
        let repo = Repo::open(&lab.opts.directory)?;
        let mut retry = lab.publisher().prepare(
            &lab.store.publication(SOURCE, false)?,
            &repo,
            &signer,
            lab.at(1),
        )?;
        assert_eq!(pending.state.compact, retry.state.compact);
        retry.commit(&repo)?;
    }
    assert_eq!(lab.data()?, old);
    // Power loss after checkpoint. Reopen completes the exact signed commit.
    {
        let repo = Repo::open(&lab.opts.directory)?;
        let public = fs::read_to_string(lab.dir.path().join("a.pub"))?;
        let repaired = Loaded::read(&repo, SOURCE, false, &public, false, None)?;
        repo.verify(
            &repaired.previous.unwrap().notification,
            &mut Verified::new(),
        )?;
        assert_eq!(lab.data()?, pending.state.compact.as_bytes());
    }
    let report = lab.publish(2)?;
    assert_eq!(report["version"], 2);
    assert_eq!(report["changes"], 0);
    fs::remove_file(lab.path(files::UNF))?;
    assert_eq!(lab.publish(3)?["version"], 2);
    Ok(())
}

#[test]
fn lagging_snapshot_refresh_and_retention_keep_a_bootstrap_path_and_reader_grace() -> Result<()> {
    let lab = Lab::new()?;
    lab.publish(0)?;
    let initial = lab.notification(0, "a.pub")?;
    lab.advance()?;
    lab.publish(1)?;
    let early = lab.notification(1, "a.pub")?;
    assert_eq!(early.snapshot, initial.snapshot);
    let first_delta = lab.path(&early.deltas[0].url);
    lab.store
        .apply_nrtm3(SOURCE, (5, 5), None, [operation(5, Kind::Add, FIRST)])?;
    lab.publish(2)?;
    lab.publish(14_400)?;
    let refreshed = lab.notification(14_400, "a.pub")?;
    assert_eq!(refreshed.snapshot.version, 3);
    assert_eq!(refreshed.deltas.len(), 2);
    assert_ne!(refreshed.snapshot, initial.snapshot);
    // Long idle interval. Reopen the expired private checkpoint and resign.
    let stale = DAY + 14_400;
    lab.publish(stale)?;
    let latest = lab.notification(stale, "a.pub")?;
    assert_eq!(latest.deltas.len(), 1);
    assert_eq!(latest.deltas[0].version, 3);
    assert!(lab.path(&initial.snapshot.url).exists() && first_delta.exists());
    assert_eq!(lab.publish(stale + 1)?["removed_files"], 1);
    assert!(!lab.path(&initial.snapshot.url).exists());
    assert!(first_delta.exists());
    assert_eq!(lab.publish(stale + DAY + 1)?["removed_files"], 1);
    assert!(!first_delta.exists());
    assert!(lab.path(&latest.snapshot.url).exists());
    assert!(lab.path(&latest.deltas[0].url).exists());
    Ok(())
}

#[test]
fn damage_fails_closed_and_explicit_session_reset_keeps_signer_history() -> Result<()> {
    let mut lab = Lab::new()?;
    lab.publish(0)?;
    let initial = lab.notification(0, "a.pub")?;
    let old = lab.data()?;
    fs::write(lab.path(&initial.snapshot.url), b"damaged")?;
    assert!(lab.publish(1).is_err());
    assert_eq!(lab.data()?, old);
    lab.opts.new_session = true;
    lab.publish(2)?;
    let replaced = lab.notification(2, "a.pub")?;
    assert_ne!(initial.session_id, replaced.session_id);
    assert_eq!(replaced.version, 1);
    lab.opts.new_session = false;
    fs::write(lab.path(files::UNF), b"unexpected notification")?;
    assert!(lab.publish(3).is_err());
    let checkpoint = lab.opts.directory.join("publisher.json");
    let mut data: Value = serde_json::from_slice(&fs::read(&checkpoint)?)?;
    data["state"]["serial"] = json!(947);
    fs::write(&checkpoint, serde_json::to_vec(&data)?)?;
    lab.opts.new_session = true;
    assert!(lab.publish(4).is_err());
    Ok(())
}

#[test]
fn authority_rebase_rolls_session_and_filtered_or_unserialled_sources_are_rejected() -> Result<()> {
    let lab = Lab::new()?;
    let store = Store::open_with_cache(&lab.dir.path().join("authority.redb"), 4 * 1024 * 1024)?;
    store.replace_authoritative_source(SOURCE, [Ok(object(FIRST))], None)?;
    let publisher = Publisher {
        local: true,
        ..lab.publisher()
    };
    assert!(lab.publisher().publish(&store, lab.at(0)).is_err());
    let initial = publisher.publish(&store, lab.at(0))?;
    assert_eq!(initial["serial"], 0);
    store.replace_authoritative_source(SOURCE, [Ok(object(NEXT))], Some(30))?;
    let rebase = publisher.publish(&store, lab.at(1))?;
    assert_ne!(rebase["session_id"], initial["session_id"]);
    assert_eq!(rebase["version"], 1);
    assert_eq!(rebase["serial"], 31);
    assert!(lab.publish(2).is_err());

    lab.store.replace_source(SOURCE, [Ok(object(FIRST))])?;
    assert!(lab.store.publication(SOURCE, false).is_err());
    lab.store.apply_nrtm3_filtered_if(
        SOURCE,
        (1, 1),
        Some(0),
        [operation(1, Kind::Add, FIRST)],
        Some(&["route".to_owned()].into_iter().collect()),
        || true,
    )?;
    assert!(lab.store.publication(SOURCE, false).is_err());
    Ok(())
}

#[test]
fn limits_rollback_and_unknown_output_files_preserve_the_public_pointer() -> Result<()> {
    let lab = Lab::new()?;
    lab.publish(0)?;
    lab.advance()?;
    let initial = lab.data()?;
    let publisher = Publisher {
        limit: 32,
        ..lab.publisher()
    };
    assert!(publisher.publish(&lab.store, lab.at(1)).is_err());
    assert_eq!(initial, lab.data()?);
    fs::write(lab.path("foreign.txt"), b"untouched")?;
    assert!(lab.publish(1).is_err());
    assert_eq!(initial, lab.data()?);
    assert_eq!(fs::read(lab.path("foreign.txt"))?, b"untouched");
    fs::remove_file(lab.path("foreign.txt"))?;
    lab.publish(2)?;
    let published = lab.data()?;
    assert!(lab.publish(1).is_err());
    lab.store.replace_source(SOURCE, [Ok(object(NEXT))])?;
    lab.store
        .apply_nrtm3(SOURCE, (1, 1), Some(0), [operation(1, Kind::Add, FIRST)])?;
    assert!(lab.publish(3).is_err());
    assert_eq!(published, lab.data()?);
    Ok(())
}

#[cfg(unix)]
#[test]
fn private_key_modes_symlinks_and_public_directory_escape_fail_closed() -> Result<()> {
    use std::os::unix::fs::{PermissionsExt, symlink};
    let mut lab = Lab::new()?;
    fs::set_permissions(&lab.opts.private_key, fs::Permissions::from_mode(0o644))?;
    assert!(lab.publish(0).is_err());
    fs::set_permissions(&lab.opts.private_key, fs::Permissions::from_mode(0o600))?;
    let linked = lab.dir.path().join("linked");
    symlink(&lab.opts.private_key, &linked)?;
    lab.opts.private_key = linked;
    assert!(lab.publish(0).is_err());
    lab.opts.private_key = lab.dir.path().join("a");
    let other = lab.dir.path().join("other");
    fs::create_dir(&other)?;
    let public = lab.opts.directory.join("public");
    symlink(&other, &public)?;
    assert!(lab.publish(0).is_err());
    assert_eq!(fs::read_dir(other)?.count(), 0);
    fs::remove_file(public)?;
    lab.publish(0)?;
    let snapshot = lab.notification(0, "a.pub")?.snapshot;
    fs::remove_file(lab.path(&snapshot.url))?;
    symlink(&lab.opts.private_key, lab.path(&snapshot.url))?;
    assert!(lab.publish(1).is_err());
    assert!(lab.opts.private_key.exists());
    Ok(())
}

#[test]
fn reused_mirror_serial_needs_a_reset_and_disjoint_history_rolls_over() -> Result<()> {
    let lab = Lab::new()?;
    let original = lab.publish(0)?;
    let unf = lab.data()?;
    lab.store.replace_source(SOURCE, [Ok(object(NEXT))])?;
    lab.store
        .apply_nrtm3(SOURCE, (1, 1), Some(0), [operation(1, Kind::Add, FIRST)])?;
    assert!(lab.publish(1).is_err());
    assert_eq!(lab.data()?, unf);
    lab.store
        .apply_nrtm3(SOURCE, (2, 2), None, [operation(2, Kind::Delete, FIRST)])?;
    let rebased = lab.publish(2)?;
    assert_ne!(rebased["session_id"], original["session_id"]);
    assert_eq!(rebased["snapshot_objects"], 1);
    assert_eq!(rebased["version"], 1);
    Ok(())
}

#[test]
fn withdrawn_successor_cannot_sign_and_invalid_first_announcement_leaves_no_files() -> Result<()> {
    let mut lab = Lab::new()?;
    lab.opts.next_public_key = Some(lab.dir.path().join("a.pub"));
    assert!(lab.publish(0).is_err());
    assert_eq!(fs::read_dir(lab.opts.directory.join("public"))?.count(), 0);
    lab.opts.next_public_key = Some(lab.dir.path().join("b.pub"));
    lab.publish(1)?;
    lab.opts.next_public_key = Some(lab.dir.path().join("c.pub"));
    assert!(lab.publish(2).is_err());
    lab.opts.next_public_key = None;
    lab.opts.withdraw_next_key = true;
    lab.publish(3)?;
    assert!(lab.notification(3, "a.pub")?.next_signing_key.is_none());
    lab.opts.private_key = lab.dir.path().join("b");
    assert!(lab.publish(4).is_err());
    Ok(())
}

#[test]
fn publication_uses_one_read_snapshot_even_if_the_source_advances() -> Result<()> {
    let lab = Lab::new()?;
    let before = lab.store.publication(SOURCE, false)?;
    lab.advance()?;
    let mut records = Vec::new();
    before.snapshot(|text| {
        records.push(text.to_owned());
        Ok(())
    })?;
    assert_eq!(before.serial, 1);
    assert_eq!(records.len(), 2);
    assert!(records.contains(&FIRST.to_owned()));
    assert!(!records.contains(&NEXT.to_owned()));
    assert_eq!(lab.store.publication(SOURCE, false)?.serial, 4);
    Ok(())
}

#[test]
fn process_exit_at_publication_boundaries_recovers_on_reopen() -> Result<()> {
    use std::{env, process::Command};
    const BOUNDARY: &str = "RIRRD_TEST_NRTM4_PUBLICATION_BOUNDARY";
    if let Ok(phase) = env::var(BOUNDARY) {
        // This process intentionally skips destructors. All files are in a
        // dedicated test directory and the parent retains its TempDir guard.
        let dir = env::current_dir()?;
        ensure!(
            fs::read(dir.join("disposable-test"))? == b"publisher-boundary",
            "missing test marker"
        );
        let opts = Lab::options(&dir);
        let publisher = Publisher {
            options: &opts,
            local: false,
            limit: LIMIT,
            daemon: None,
        };
        let store = Store::open_existing_with_cache(&dir.join("registry.redb"), 4 * 1024 * 1024)?;
        let repo = Repo::open(&opts.directory)?;
        let signer = writer::signing_key(&opts.private_key, &opts.directory)?;
        let mut pending = publisher.prepare(
            &store.publication(SOURCE, false)?,
            &repo,
            &signer,
            SystemTime::now(),
        )?;
        if phase == "checkpoint" {
            pending.commit(&repo)?;
        } else {
            pending.place(&repo, &mut Vec::new())?;
        }
        let _partial = repo.stage()?;
        std::process::exit(77);
    }
    let lab = Lab::new()?;
    lab.publish(0)?;
    lab.advance()?;
    let old = lab.data()?;
    let Lab {
        dir, opts, store, ..
    } = lab;
    drop(store);
    fs::write(dir.path().join("disposable-test"), b"publisher-boundary")?;
    for phase in ["data", "checkpoint"] {
        let output = Command::new(env::current_exe()?)
            .args([
                "--exact",
                "nrtm4_publish::tests::process_exit_at_publication_boundaries_recovers_on_reopen",
            ])
            .env(BOUNDARY, phase)
            .current_dir(dir.path())
            .output()?;
        assert_eq!(
            output.status.code(),
            Some(77),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert_eq!(
            fs::read(opts.directory.join("public").join(files::UNF))?,
            old
        );
    }
    let store =
        Store::open_existing_with_cache(&dir.path().join("registry.redb"), 4 * 1024 * 1024)?;
    let publisher = Publisher {
        options: &opts,
        local: false,
        limit: LIMIT,
        daemon: None,
    };
    let report = publisher.publish(&store, SystemTime::now())?;
    assert_eq!(report["version"], 2);
    assert_eq!(report["changes"], 0);
    assert_eq!(report["deltas"], 1);
    assert_eq!(store.verify()?, 2);
    assert!(!fs::read_dir(&opts.directory)?.any(|entry| {
        entry
            .unwrap()
            .file_name()
            .to_string_lossy()
            .starts_with(".publishing-")
    }));
    Ok(())
}

#[test]
fn a_checkpoint_which_cannot_be_written_leaves_no_data_files() -> Result<()> {
    let lab = Lab::new()?;
    let signer = writer::signing_key(&lab.opts.private_key, &lab.opts.directory)?;
    let repo = Repo::open(&lab.opts.directory)?;
    let files = || {
        fs::read_dir(lab.opts.directory.join("public"))
            .unwrap()
            .count()
    };
    for _ in 0..3 {
        let view = lab.store.publication(SOURCE, false)?;
        let mut pending = lab.publisher().prepare(&view, &repo, &signer, lab.at(0))?;
        // Larger than a checkpoint may be.
        for number in 0..300_000 {
            pending.state.retired.insert(format!("{number:0>120}"), 0);
        }
        assert!(pending.commit(&repo).is_err());
        assert_eq!(files(), 0);
    }
    Ok(())
}

#[cfg(unix)]
#[test]
fn the_command_never_replaces_the_publication_of_a_copied_state() -> Result<()> {
    let lab = Lab::new()?;
    lab.publish(0)?;
    let state = lab.opts.directory.join("publisher.json");
    let copy = lab.dir.path().join("copy.json");
    fs::copy(&state, &copy)?;
    lab.advance()?;
    lab.publish(1)?;
    let newer = lab.data()?;
    fs::rename(&copy, &state)?;
    for notification in [newer.as_slice(), b"foreign"] {
        fs::write(lab.path(files::UNF), notification)?;
        let error = lab.publish(2).unwrap_err().to_string();
        assert!(
            error.contains("copied or restored") && error.contains("--new-session"),
            "{error}"
        );
        assert_eq!(lab.data()?, notification);
    }
    Ok(())
}
