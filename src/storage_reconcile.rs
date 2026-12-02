//! Atomic source refreshes that keep unchanged object and index pages intact.
use super::*;

const SEEN: TableDefinition<(&str, &str), ()> = TableDefinition::new("seen");
const SEEN_CACHE_BYTES: usize = 2 * 1024 * 1024;
const MAX_IDENTITIES: u64 = 10_000_000;
const MAX_IDENTITY_BYTES: u64 = 512 * 1024 * 1024;
const MAX_CHANGED_OBJECT_BYTES: u64 = 1024 * 1024 * 1024;

impl Store {
    /// Refresh a snapshot-only mirror in one commit, retaining unchanged rows.
    /// Input uses the same parsed canonical identities as ordinary imports.
    /// The caller bounds and validates the complete snapshot stream. This path
    /// additionally caps 10M identities, 512 MiB of identity bytes and 1 GiB of
    /// changed object text. A private disk-backed key set uses a 2 MiB cache.
    /// These logical limits exclude redb page/index overhead. An error, including
    /// cancellation, rolls back every object, index and count update.
    pub fn reconcile_snapshot(
        &self,
        source: &str,
        objects: impl IntoIterator<Item = Result<Object>>,
    ) -> Result<ReconcileReport> {
        self.reconcile_snapshot_if(source, objects, || true)
    }

    pub(crate) fn reconcile_snapshot_if(
        &self,
        source: &str,
        objects: impl IntoIterator<Item = Result<Object>>,
        mut should_continue: impl FnMut() -> bool,
    ) -> Result<ReconcileReport> {
        let source = canonical_source(source)?;
        let _gate = self.query_gate.blocking_write();
        ensure!(should_continue(), "snapshot reconciliation cancelled");
        let seen_file = tempfile::tempfile().context("creating snapshot identity spool")?;
        let seen_db = Database::builder()
            .set_cache_size(SEEN_CACHE_BYTES)
            .create_file(seen_file)
            .context("opening snapshot identity spool")?;
        let mut seen_write = seen_db.begin_write()?;
        seen_write.set_durability(Durability::None);
        let mut write = self.db.begin_write()?;
        write.set_durability(Durability::Immediate);
        let mut report = ReconcileReport::default();
        let mut skipped_lookup_values = 0;
        let mut identity_bytes = 0_u64;
        let mut changed_bytes = 0_u64;
        {
            reject_nrtm4_source(&write, &source)?;
            reject_authoritative_source(&write, &source)?;
            ensure!(
                write.open_table(SERIALS)?.get(source.as_str())?.is_none()
                    && write
                        .open_table(MIRROR_FILTERS)?
                        .get(source.as_str())?
                        .is_none(),
                "snapshot reconciliation requires a source without an NRTM cursor"
            );
            let mut seen = seen_write.open_table(SEEN)?;
            let mut records = write.open_table(OBJECTS)?;
            let mut indexes = WriteIndexes::open(&write)?;
            for object in objects {
                ensure!(should_continue(), "snapshot reconciliation cancelled");
                let object = object?;
                let identity = validate_identity(&source, &object)?;
                report.objects += 1;
                identity_bytes = identity_bytes
                    .checked_add((object.class.len() + object.key.len()) as u64)
                    .context("snapshot identity byte count overflow")?;
                ensure!(
                    report.objects <= MAX_IDENTITIES && identity_bytes <= MAX_IDENTITY_BYTES,
                    "snapshot reconciliation identity limit exceeded"
                );
                ensure!(
                    seen.insert((object.class.as_str(), object.key.as_str()), ())?
                        .is_none(),
                    "duplicate {} object {} in {}",
                    object.class,
                    object.key,
                    source
                );
                let previous = records.get(identity)?;
                if previous
                    .as_ref()
                    .is_some_and(|text| text.value() == object.text)
                {
                    report.unchanged += 1;
                    continue;
                }
                drop(previous);
                changed_bytes = changed_bytes
                    .checked_add(object.text.len() as u64)
                    .context("snapshot changed byte count overflow")?;
                ensure!(
                    changed_bytes <= MAX_CHANGED_OBJECT_BYTES,
                    "snapshot reconciliation changed object byte limit exceeded"
                );
                let (modified, skipped) =
                    upsert_object(&mut records, &mut indexes, identity, &object)?;
                skipped_lookup_values += skipped;
                if modified {
                    report.modified += 1;
                } else {
                    report.inserted += 1;
                }
            }
            ensure!(report.objects > 0, "snapshot has no objects");
            let next_source = format!("{source}\0");
            let seen_error = RefCell::new(None);
            let cancelled = std::cell::Cell::new(false);
            let removed = records.extract_from_if(
                (source.as_str(), "", "")..(next_source.as_str(), "", ""),
                |(_, class, key), _| {
                    if !should_continue() {
                        cancelled.set(true);
                        return true;
                    }
                    match seen.get((class, key)) {
                        Ok(entry) => entry.is_none(),
                        Err(error) => {
                            seen_error.replace(Some(error));
                            true
                        }
                    }
                },
            )?;
            for entry in removed {
                ensure!(!cancelled.get(), "snapshot reconciliation cancelled");
                if let Some(error) = seen_error.borrow_mut().take() {
                    return Err(error).context("reading snapshot identity spool");
                }
                let (identity, text) = entry?;
                indexes.remove(identity.value(), text.value())?;
                report.deleted += 1;
            }
            ensure!(should_continue(), "snapshot reconciliation cancelled");
        }
        ensure!(should_continue(), "snapshot reconciliation cancelled");
        write.commit()?;
        warn_skipped_lookup_values(&source, skipped_lookup_values);
        Ok(report)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(text: &str) -> Object {
        crate::rpsl::parse(text).unwrap()
    }

    fn seed(store: &Store) -> Result<Vec<Object>> {
        let old = vec![
            parse("aut-num: AS64496\nsource: TEST\n"),
            parse("route: 192.0.2.0/24\norigin: AS64496\nmnt-by: OLD-MNT\nsource: TEST\n"),
            parse("inetnum: 198.51.100.0 - 198.51.100.255\nsource: TEST\n"),
            parse("as-block: AS64500 - AS64599\nsource: TEST\n"),
        ];
        store.replace_source("TEST", old.iter().cloned().map(Ok))?;
        store.replace_source("OTHER", [Ok(parse("aut-num: AS64496\nsource: OTHER\n"))])?;
        Ok(old)
    }

    #[test]
    fn reconciliation_updates_only_differences_and_all_indexes() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let store = Store::open(&dir.path().join("registry.redb"))?;
        let old = seed(&store)?;
        let incoming = [
            old[0].clone(),
            parse("route: 192.0.2.0/24\norigin: AS64496\nmnt-by: NEW-MNT\nsource: TEST\n"),
            parse("route6: 2001:db8::/32\norigin: AS64497\nsource: TEST\n"),
        ];
        let report = store.reconcile_snapshot("test", incoming.iter().cloned().map(Ok))?;
        assert_eq!(
            report,
            ReconcileReport {
                objects: 3,
                unchanged: 1,
                modified: 1,
                inserted: 1,
                deleted: 2
            }
        );
        assert_eq!(store.verify()?, 4);
        assert_eq!(store.class_counts()?["TEST"]["aut-num"], 1);
        assert_eq!(store.class_counts()?["TEST"]["route"], 1);
        assert_eq!(store.class_counts()?["TEST"]["route6"], 1);
        assert_eq!(
            store.first("route", &incoming[1].key, &["TEST".into()])?,
            Some(incoming[1].clone())
        );
        assert_eq!(store.exact("AS64496", &["OTHER".into()], 2)?.len(), 1);
        let unchanged = store.reconcile_snapshot("TEST", incoming.iter().cloned().map(Ok))?;
        assert_eq!(
            unchanged,
            ReconcileReport {
                objects: 3,
                unchanged: 3,
                ..ReconcileReport::default()
            }
        );
        assert_eq!(store.verify()?, 4);
        Ok(())
    }

    #[test]
    fn reconciliation_rolls_back_terminal_errors_duplicates_and_mixed_sources() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let store = Store::open(&dir.path().join("registry.redb"))?;
        let old = seed(&store)?;
        let changed = parse("aut-num: AS64496\nas-name: CHANGED\nsource: TEST\n");
        let attempts = [
            vec![
                Ok(changed.clone()),
                Err(anyhow::anyhow!("truncated snapshot")),
            ],
            vec![
                Ok(changed.clone()),
                Ok(parse("aut-num: as64496\nsource: TEST\n")),
            ],
            vec![
                Ok(changed.clone()),
                Ok(parse("aut-num: AS64497\nsource: OTHER\n")),
            ],
            vec![],
        ];
        for input in attempts {
            assert!(store.reconcile_snapshot("TEST", input).is_err());
            assert_eq!(
                store.first("aut-num", "AS64496", &["TEST".into()])?,
                Some(old[0].clone())
            );
            assert_eq!(store.verify()?, 5);
        }
        // The callback becomes false in pruning, after rows have been changed.
        let mut checks = 0;
        assert!(
            store
                .reconcile_snapshot_if("TEST", [Ok(changed)], || {
                    checks += 1;
                    checks < 4
                })
                .is_err()
        );
        assert_eq!(
            store.first("aut-num", "AS64496", &["TEST".into()])?,
            Some(old[0].clone())
        );
        assert_eq!(store.verify()?, 5);
        Ok(())
    }

    #[test]
    fn reconciliation_rejects_all_cursor_and_authoritative_modes() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let store = Store::open(&dir.path().join("registry.redb"))?;
        let object = parse("aut-num: AS64496\nsource: TEST\n");
        store.replace_source("TEST", [Ok(object.clone())])?;
        store.confirm_mirror_base("TEST", 0, &["aut-num".into()].into())?;
        assert!(
            store
                .reconcile_snapshot("TEST", [Ok(object.clone())])
                .is_err()
        );
        assert_eq!(store.source_serial("TEST")?, Some(0));
        store.replace_source("TEST", [Ok(object.clone())])?;
        store.replace_authoritative_source("TEST", [Ok(object.clone())], None)?;
        let serial = store.source_local_serial("TEST")?;
        assert!(store.reconcile_snapshot("TEST", [Ok(object)]).is_err());
        assert_eq!(store.source_local_serial("TEST")?, serial);
        let state =
            crate::nrtm4_state::fixture_state("FOUR", "52bfd73d-3309-43ee-93c7-3d28698284f0", 1);
        let write = store.db.begin_write()?;
        write
            .open_table(NRTM4_STATE)?
            .insert("FOUR", serde_json::to_string(&state)?.as_str())?;
        write.commit()?;
        assert!(
            store
                .reconcile_snapshot("FOUR", [Ok(parse("aut-num: AS64496\nsource: FOUR\n"))])
                .is_err()
        );
        assert_eq!(store.nrtm4_state("FOUR")?, Some(state));
        Ok(())
    }

    #[test]
    #[ignore = "subprocess helper for process_exit_rolls_back_reconciliation"]
    fn crash_reconciliation_child() -> Result<()> {
        let path = std::env::var_os("RIRRD_RECONCILE_CRASH_TEST_PATH")
            .context("missing reconciliation crash fixture")?;
        let store = Store::open(Path::new(&path))?;
        let changed = parse("aut-num: AS64496\nas-name: UNCOMMITTED\nsource: TEST\n");
        let exit_without_dropping = std::iter::from_fn(|| std::process::exit(74));
        store.reconcile_snapshot(
            "TEST",
            [Ok(changed)].into_iter().chain(exit_without_dropping),
        )?;
        anyhow::bail!("crash helper unexpectedly returned")
    }

    #[test]
    fn process_exit_rolls_back_reconciliation() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("registry.redb");
        let store = Store::open(&path)?;
        let old = seed(&store)?;
        drop(store);
        let child = std::process::Command::new(std::env::current_exe()?)
            .args([
                "--exact",
                "storage::reconcile::tests::crash_reconciliation_child",
                "--ignored",
            ])
            .env("RIRRD_RECONCILE_CRASH_TEST_PATH", &path)
            .output()?;
        assert_eq!(child.status.code(), Some(74));
        let reopened = Store::open(&path)?;
        assert_eq!(reopened.verify()?, 5);
        assert_eq!(
            reopened.first("aut-num", "AS64496", &["TEST".into()])?,
            Some(old[0].clone())
        );
        assert_eq!(reopened.source_serial("TEST")?, None);
        assert_eq!(std::fs::read_dir(dir.path())?.count(), 1);
        Ok(())
    }

    #[test]
    fn public_reads_continue_while_reconciliation_is_staged() -> Result<()> {
        use std::sync::mpsc::sync_channel;
        let dir = tempfile::tempdir()?;
        let store = Store::open(&dir.path().join("registry.redb"))?;
        let old = seed(&store)?;
        let fresh = parse("aut-num: AS64496\nas-name: NEW\nsource: TEST\n");
        let (staged, staging) = sync_channel(1);
        let (resume, resumed) = sync_channel(1);
        let (observed, observation) = sync_channel(1);
        std::thread::scope(|scope| -> Result<()> {
            let writer_store = &store;
            let writer = scope.spawn(move || {
                let finish = std::iter::from_fn(|| {
                    staged.send(()).unwrap();
                    resumed.recv().unwrap();
                    None
                });
                writer_store.reconcile_snapshot("TEST", [Ok(fresh)].into_iter().chain(finish))
            });
            staging.recv_timeout(Duration::from_secs(5))?;
            let reader = scope.spawn(|| -> Result<()> {
                let result = store.query_view()?.run(|| -> Result<_> {
                    Ok((
                        store.object_count()?,
                        store.first("aut-num", "AS64496", &["TEST".into()])?,
                    ))
                });
                observed.send(result)?;
                Ok(())
            });
            // Release the writer even if a future regression blocks public reads.
            let result = observation.recv_timeout(Duration::from_secs(2));
            resume.send(())?;
            writer.join().unwrap()?;
            reader.join().unwrap()?;
            let (count, object) = result??;
            assert_eq!(count, 5);
            assert_eq!(object, Some(old[0].clone()));
            Ok(())
        })?;
        assert_eq!(store.verify()?, 2);
        Ok(())
    }

    #[test]
    fn reconciliation_preserves_pinned_queries_until_the_commit_is_visible() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let store = Store::open(&dir.path().join("registry.redb"))?;
        let old = seed(&store)?;
        let view = store.query_view()?;
        let fresh = parse("aut-num: AS64496\nas-name: NEW\nsource: TEST\n");
        let report = store.reconcile_snapshot("TEST", [Ok(fresh.clone())])?;
        assert_eq!(report.deleted, 3);
        view.run(|| -> Result<()> {
            assert_eq!(
                store.first("aut-num", "AS64496", &["TEST".into()])?,
                Some(old[0].clone())
            );
            assert_eq!(store.object_count()?, 5);
            Ok(())
        })?;
        assert_eq!(
            store.first("aut-num", "AS64496", &["TEST".into()])?,
            Some(fresh)
        );
        assert_eq!(store.verify()?, 2);
        Ok(())
    }
}
