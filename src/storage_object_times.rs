//! UTC write times for the local IRR. Never derive metadata from untrusted
//! RPSL attributes, file mtimes or the time of a query or schema upgrade.
use super::*;

pub(super) const TABLE: TableDefinition<IdentityKey, u64> =
    TableDefinition::new("object_updated_us_v1");
// A streamed replacement publishes every row in one commit. Keep that
// commit's local timestamp once per source. Later edits override it in TABLE.
pub(super) const DEFAULTS: TableDefinition<&str, u64> =
    TableDefinition::new("source_imported_us_v1");
type Defaults = redb::ReadOnlyTable<&'static str, u64>;
type ReadTimes = redb::ReadOnlyTable<IdentityKey, u64>;

pub(super) fn read(transaction: &ReadTransaction) -> Result<Option<ReadTimes>> {
    match transaction.open_table(TABLE) {
        Ok(table) => Ok(Some(table)),
        Err(redb::TableError::TableDoesNotExist(_)) => Ok(None),
        Err(error) => Err(error.into()),
    }
}

fn defaults(transaction: &ReadTransaction) -> Result<Option<Defaults>> {
    match transaction.open_table(DEFAULTS) {
        Ok(table) => Ok(Some(table)),
        Err(redb::TableError::TableDoesNotExist(_)) => Ok(None),
        Err(error) => Err(error.into()),
    }
}

/// When the source was last imported as a whole, for objects without a row.
pub(super) fn imported(transaction: &ReadTransaction, source: &str) -> Result<Option<u64>> {
    Ok(match defaults(transaction)? {
        Some(table) => table.get(source)?.map(|value| value.value()),
        None => None,
    })
}

pub(super) fn verify_defaults(transaction: &ReadTransaction) -> Result<()> {
    if let Some(table) = defaults(transaction)? {
        for row in table.iter()? {
            let (source, value) = row?;
            ensure!(
                canonical_source(source.value())? == source.value(),
                "invalid timestamp source"
            );
            validate(value.value())?;
        }
    }
    Ok(())
}

// Python datetime and the GraphQL wire format both end at year 9999.
pub(super) fn validate(micros: u64) -> Result<()> {
    ensure!(
        micros <= 253_402_300_799_999_999,
        "invalid registry object timestamp"
    );
    Ok(())
}

pub(super) fn now() -> Result<u64> {
    let micros = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .context("system time before Unix epoch")?
        .as_micros()
        .try_into()?;
    validate(micros)?;
    Ok(micros)
}

/// The timestamp table is sparse on upgraded databases. Open it lazily:
/// a mirror cursor update or an empty reconciliation cannot create it.
pub(super) struct Writer<'a> {
    transaction: &'a WriteTransaction,
    streaming: bool,
    table: Option<Table<'a, IdentityKey, u64>>,
}

impl<'a> Writer<'a> {
    pub(super) fn new(transaction: &'a WriteTransaction) -> Self {
        Self {
            transaction,
            table: None,
            streaming: false,
        }
    }

    fn table(&mut self) -> Result<&mut Table<'a, IdentityKey, u64>> {
        if self.table.is_none() {
            self.table = Some(self.transaction.open_table(TABLE)?);
        }
        Ok(self.table.as_mut().expect("timestamp table initialized"))
    }

    pub(super) fn begin_replacement(&mut self, source: &str, streaming: bool) -> Result<()> {
        self.streaming = streaming;
        if !streaming
            && self
                .transaction
                .list_tables()?
                .any(|t| t.name() == DEFAULTS.name())
        {
            self.transaction.open_table(DEFAULTS)?.remove(source)?;
        }
        Ok(())
    }

    pub(super) fn finish_replacement(&self, source: &str, populated: bool) -> Result<()> {
        if self.streaming {
            let mut table = self.transaction.open_table(DEFAULTS)?;
            if populated {
                table.insert(source, now()?)?;
            } else {
                table.remove(source)?;
            }
        }
        Ok(())
    }

    pub(super) fn upsert(&mut self, identity: Identity<'_>) -> Result<()> {
        if !self.streaming {
            self.table()?.insert(identity, now()?)?;
        }
        Ok(())
    }

    pub(super) fn clear_source(&mut self, source: &str) -> Result<()> {
        if self
            .transaction
            .list_tables()?
            .any(|t| t.name() == TABLE.name())
        {
            let upper = format!("{source}\0");
            self.table()?
                .retain_in((source, "", "")..(upper.as_str(), "", ""), |_, _| false)?;
        }
        Ok(())
    }

    pub(super) fn remove(&mut self, identity: Identity<'_>) -> Result<()> {
        self.table()?.remove(identity)?;
        Ok(())
    }
}

#[derive(Default)]
pub(crate) struct Reader {
    overrides: Option<ReadTimes>,
    base: Option<(Defaults, Arc<ObjectReader>)>,
}

impl Store {
    pub(crate) fn graphql_times(&self, requested: bool) -> Result<Reader> {
        if !requested {
            return Ok(Reader::default());
        }
        let txn = self.read_transaction()?;
        let base = match defaults(&txn)? {
            Some(table) => Some((table, self.object_reader(&txn)?)),
            None => None,
        };
        Ok(Reader {
            overrides: read(&txn)?,
            base,
        })
    }
}

impl Reader {
    pub(crate) fn updated(&self, object: &Object) -> Result<Option<String>> {
        check_query_deadline()?;
        let id = (
            object.source.as_str(),
            object.class.as_str(),
            object.key.as_str(),
        );
        if let Some(table) = &self.overrides
            && let Some(value) = table.get(id)?
        {
            return render(value.value()).map(Some);
        }
        // Synthetic or removed objects must not inherit a source timestamp.
        if let Some((table, objects)) = &self.base
            && let Some(value) = table.get(id.0)?
            && objects.get(id)?.is_some()
        {
            return render(value.value()).map(Some);
        }
        Ok(None)
    }
}

/// Match Python's str(datetime) in UTC. The fractional part is omitted at
/// exact seconds, otherwise always six digits, including trailing zeroes.
pub(super) fn render(micros: u64) -> Result<String> {
    validate(micros)?;
    let time = time::OffsetDateTime::from_unix_timestamp_nanos(i128::from(micros) * 1000)?;
    let mut text = format!(
        "{} {:02}:{:02}:{:02}",
        time.date(),
        time.hour(),
        time.minute(),
        time.second()
    );
    if time.microsecond() != 0 {
        use std::fmt::Write;
        write!(&mut text, ".{:06}", time.microsecond())?;
    }
    text.push_str("+00:00");
    Ok(text)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn aut(source: &str, number: u32, label: &str) -> Result<Object> {
        crate::rpsl::parse(&format!(
            "aut-num: AS{number}\nas-name: {label}\nsource: {source}\n"
        ))
        .map_err(anyhow::Error::msg)
    }

    fn stamp(store: &Store, row: &Object) -> Result<Option<String>> {
        store.graphql_times(true)?.updated(row)
    }

    fn mark(store: &Store, id: Identity<'_>, value: u64) -> Result<()> {
        let txn = store.db.begin_write()?;
        txn.open_table(TABLE)?.insert(id, value)?;
        txn.commit()?;
        Ok(())
    }

    const FIRST: Identity<'static> = ("TEST", "aut-num", "AS64496");
    const ORIGINAL: u64 = 1_700_000_000_123_400;

    #[test]
    fn streamed_import_preserves_time_through_edits_repack_and_rebase() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("shared.redb");
        let store = Store::open(&path)?;
        let first = aut("TEST", 64496, "OLD")?;
        let second = aut("TEST", 64497, "STABLE")?;
        let load = || [Ok(first.clone()), Ok(second.clone())].into_iter();
        crate::import::replace(&store, "TEST", load())?;
        let base = stamp(&store, &first)?.context("missing import time")?;
        assert_eq!(stamp(&store, &second)?.as_ref(), Some(&base));
        assert!(read(&store.db.begin_read()?)?.is_none());
        assert!(stamp(&store, &aut("TEST", 64498, "ABSENT")?)?.is_none());
        let pinned = store.graphql_times(true)?;
        assert!(
            crate::import::replace(
                &store,
                "TEST",
                load().chain([Err(anyhow::anyhow!("truncated"))])
            )
            .is_err()
        );
        assert_eq!(stamp(&store, &first)?.as_ref(), Some(&base));
        let changed = aut("TEST", 64496, "NEW")?;
        store.reconcile_snapshot("TEST", [Ok(changed.clone()), Ok(second.clone())])?;
        let edited = stamp(&store, &changed)?.context("missing change time")?;
        assert_eq!(read(&store.db.begin_read()?)?.unwrap().len()?, 1);
        assert_eq!(pinned.updated(&first)?.as_ref(), Some(&base));
        assert_eq!(stamp(&store, &second)?.as_ref(), Some(&base));
        drop(pinned);
        let copy = dir.path().join("compact.redb");
        store.repack(&copy, 4 * 1024 * 1024)?;
        let packed = Store::open_existing(&copy)?;
        assert_eq!(stamp(&packed, &changed)?, Some(edited));
        assert_eq!(stamp(&packed, &second)?, Some(base));
        store.replace_authoritative_source("TEST", [Ok(first.clone())], None)?;
        assert!(defaults(&store.db.begin_read()?)?.unwrap().is_empty()?);
        assert!(stamp(&store, &second)?.is_none());
        assert!(stamp(&store, &first)?.is_some());
        assert_eq!(store.verify()?, 1);
        Ok(())
    }

    #[test]
    fn invalid_import_defaults_fail_verification() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let store = Store::open(&dir.path().join("malformed.redb"))?;
        let txn = store.db.begin_write()?;
        txn.open_table(DEFAULTS)?.insert("TEST", u64::MAX)?;
        txn.commit()?;
        assert!(store.verify().is_err());
        Ok(())
    }

    #[test]
    fn utc_strings_have_python_precision_and_validate_ranges() -> Result<()> {
        assert_eq!(render(0)?, "1970-01-01 00:00:00+00:00");
        assert_eq!(render(1)?, "1970-01-01 00:00:00.000001+00:00");
        assert_eq!(render(ORIGINAL)?, "2023-11-14 22:13:20.123400+00:00");
        assert_eq!(
            render(253_402_300_799_999_999)?,
            "9999-12-31 23:59:59.999999+00:00"
        );
        assert!(render(u64::MAX).is_err());
        Ok(())
    }

    #[test]
    fn legacy_open_verify_repack_and_reads_do_not_invent_or_write_times() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("old.redb");
        let store = Store::open(&path)?;
        let first = aut("TEST", 64496, "OLD")?;
        let unchanged = aut("TEST", 64497, "STABLE")?;
        store.replace_source("TEST", [Ok(first.clone()), Ok(unchanged.clone())])?;
        let txn = store.db.begin_write()?;
        assert!(txn.delete_table(TABLE)?);
        txn.commit()?;
        drop(store);

        let store = Store::open_existing(&path)?;
        assert_eq!(store.verify()?, 2);
        assert!(stamp(&store, &first)?.is_none());
        let copy = dir.path().join("legacy-packed.redb");
        store.repack(&copy, 4 * 1024 * 1024)?;
        let packed = Store::open_existing(&copy)?;
        assert!(read(&packed.db.begin_read()?)?.is_none());
        drop(store);
        let store = Store::open_for_service(&path)?;
        assert!(stamp(&store, &unchanged)?.is_none());
        assert!(read(&store.db.begin_read()?)?.is_none());
        // A cursor-only change, or a reconciliation that sees an unchanged
        // object, is not a write of that object.
        let no_change =
            store.reconcile_snapshot("TEST", [Ok(first.clone()), Ok(unchanged.clone())])?;
        assert_eq!(no_change.unchanged, 2);
        assert!(read(&store.db.begin_read()?)?.is_none());
        let failure = store.replace_source(
            "TEST",
            [Ok(first.clone()), Err(anyhow::anyhow!("terminal failure"))],
        );
        assert!(failure.is_err());
        assert!(read(&store.db.begin_read()?)?.is_none());

        let changed = aut("TEST", 64496, "NEW")?;
        let update =
            store.reconcile_snapshot("TEST", [Ok(changed.clone()), Ok(unchanged.clone())])?;
        assert_eq!(update.modified, 1);
        let known = stamp(&store, &changed)?.context("new timestamp missing")?;
        assert!(stamp(&store, &unchanged)?.is_none());
        assert_eq!(store.verify()?, 2);
        let copy = dir.path().join("partial-packed.redb");
        store.repack(&copy, 4 * 1024 * 1024)?;
        let packed = Store::open_existing(&copy)?;
        assert_eq!(stamp(&packed, &changed)?.as_deref(), Some(known.as_str()));
        assert!(stamp(&packed, &unchanged)?.is_none());
        store.replace_source("TEST", [Ok(changed.clone()), Ok(unchanged.clone())])?;
        assert!(stamp(&store, &unchanged)?.is_some());
        store.replace_source("TEST", [])?;
        assert_eq!(store.verify()?, 0);
        assert!(stamp(&store, &changed)?.is_none());
        assert!(stamp(&store, &unchanged)?.is_none());
        Ok(())
    }

    #[test]
    fn snapshot_and_nrtm3_keep_row_identity_rollback_and_pinned_time() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("changes.redb");
        let store = Store::open(&path)?;
        let original = aut("TEST", 64496, "ORIGINAL")?;
        let second = aut("TEST", 64497, "SECOND")?;
        let duplicate = aut("OTHER", 64496, "OTHER")?;
        let changed = aut("TEST", 64496, "CURRENT")?;
        store.replace_source("TEST", [Ok(original.clone()), Ok(second.clone())])?;
        store.replace_source("OTHER", [Ok(duplicate.clone())])?;
        let other_time = stamp(&store, &duplicate)?.context("missing other row time")?;
        mark(&store, FIRST, ORIGINAL)?;
        let old = stamp(&store, &original)?;
        assert_eq!(old, Some(render(ORIGINAL)?));
        let pinned = store.public_query_view()?;
        let change = || {
            Ok(Operation {
                kind: Kind::Add,
                serial: 11,
                object: changed.clone(),
            })
        };
        assert!(
            store
                .apply_nrtm3(
                    "TEST",
                    (11, 12),
                    Some(10),
                    [change(), Err("late error".to_owned())]
                )
                .is_err()
        );
        assert_eq!(stamp(&store, &changed)?, old);
        let before = now()?;
        store.apply_nrtm3(
            "TEST",
            (11, 12),
            Some(10),
            [
                change(),
                Ok(Operation {
                    kind: Kind::Delete,
                    serial: 12,
                    object: second.clone(),
                }),
            ],
        )?;
        let after = now()?;
        let current = store
            .db
            .begin_read()?
            .open_table(TABLE)?
            .get(FIRST)?
            .unwrap()
            .value();
        assert!((before..=after).contains(&current));
        assert_eq!(pinned.run(|| stamp(&store, &original))?, old);
        assert!(pinned.run(|| stamp(&store, &second))?.is_some());
        assert!(stamp(&store, &second)?.is_none());
        assert_ne!(stamp(&store, &changed)?, old);
        assert_eq!(
            stamp(&store, &duplicate)?.as_deref(),
            Some(other_time.as_str())
        );
        assert_eq!(store.verify()?, 2);
        drop(pinned);
        drop(store);
        let reopened = Store::open_existing(&path)?;
        assert_eq!(stamp(&reopened, &changed)?, Some(render(current)?));
        assert_eq!(stamp(&reopened, &duplicate)?, Some(other_time));
        Ok(())
    }

    #[test]
    fn nrtm4_snapshots_deltas_and_metadata_only_commits_are_distinct() -> Result<()> {
        exercise_nrtm4(false)
    }

    #[test]
    fn compact_nrtm4_snapshots_deltas_and_rollback_survive_reopen() -> Result<()> {
        exercise_nrtm4(true)
    }

    fn exercise_nrtm4(compact: bool) -> Result<()> {
        use crate::nrtm4_state::fixture_state;
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("mirror.redb");
        let store = if compact {
            Store::open_compact(&path)?
        } else {
            Store::open(&path)?
        };
        let sources = [String::from("TEST")];
        let first = aut("TEST", 64496, "ORIGINAL")?;
        let changed = aut("TEST", 64496, "UPDATED")?;
        let second = aut("TEST", 64497, "SECOND")?;
        let session = "c86f0f62-447e-4bdf-8cb6-18f861bc3532";
        let a = fixture_state("TEST", session, 1);
        let b = fixture_state("TEST", session, 2);
        store.apply_nrtm4(
            "TEST",
            None,
            &a,
            true,
            [
                Ok(Nrtm4Record::Snapshot(first.clone())),
                Ok(Nrtm4Record::Snapshot(second.clone())),
            ],
        )?;
        drop(store);
        let store = Store::open_existing(&path)?;
        assert_eq!(store.is_compact(), compact);
        assert_eq!(store.nrtm4_state("TEST")?.as_ref(), Some(&a));
        assert!(stamp(&store, &second)?.is_some());
        mark(&store, FIRST, ORIGINAL)?;
        store.apply_nrtm4("TEST", Some(&a), &a, false, [])?;
        assert_eq!(stamp(&store, &first)?, Some(render(ORIGINAL)?));
        assert!(
            store
                .apply_nrtm4(
                    "TEST",
                    Some(&a),
                    &b,
                    false,
                    [
                        Ok(Nrtm4Record::AddModify(changed.clone())),
                        Ok(Nrtm4Record::Delete {
                            class: second.class.clone(),
                            key: second.key.clone(),
                        }),
                        Err(anyhow::anyhow!("late failure"))
                    ]
                )
                .is_err()
        );
        drop(store);
        let store = Store::open_existing(&path)?;
        assert_eq!(store.nrtm4_state("TEST")?.as_ref(), Some(&a));
        assert_eq!(store.verify()?, 2);
        assert_eq!(
            store.exact(&first.key, &sources, 2)?,
            std::slice::from_ref(&first)
        );
        assert_eq!(
            store.exact(&second.key, &sources, 2)?,
            std::slice::from_ref(&second)
        );
        assert_eq!(stamp(&store, &first)?, Some(render(ORIGINAL)?));
        store.apply_nrtm4(
            "TEST",
            Some(&a),
            &b,
            false,
            [
                Ok(Nrtm4Record::AddModify(changed.clone())),
                Ok(Nrtm4Record::Delete {
                    class: second.class.clone(),
                    key: second.key.clone(),
                }),
            ],
        )?;
        drop(store);
        let store = Store::open_existing(&path)?;
        assert_eq!(store.nrtm4_state("TEST")?.as_ref(), Some(&b));
        assert_eq!(
            store.exact(&first.key, &sources, 2)?,
            std::slice::from_ref(&changed)
        );
        assert!(store.exact(&second.key, &sources, 2)?.is_empty());
        assert_ne!(
            stamp(&store, &changed)?.context("missing delta time")?,
            render(ORIGINAL)?
        );
        assert!(stamp(&store, &second)?.is_none());
        // A failed session replacement must also roll back the source clear.
        let next = fixture_state("TEST", "a63e738c-d269-4772-a4e3-bf7ce2f1843d", 1);
        assert!(
            store
                .apply_nrtm4(
                    "TEST",
                    Some(&b),
                    &next,
                    true,
                    [
                        Ok(Nrtm4Record::Snapshot(second.clone())),
                        Err(anyhow::anyhow!("incomplete snapshot")),
                    ]
                )
                .is_err()
        );
        drop(store);
        let store = Store::open_existing(&path)?;
        assert_eq!(store.nrtm4_state("TEST")?.as_ref(), Some(&b));
        assert_eq!(store.exact(&first.key, &sources, 2)?, [changed]);
        assert!(store.exact(&second.key, &sources, 2)?.is_empty());
        assert_eq!(store.verify()?, 1);
        Ok(())
    }

    #[test]
    fn authenticated_updates_stamp_only_accepted_writes() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let store = Store::open(&dir.path().join("writer.redb"))?;
        let parse = |text: &str| crate::rpsl::parse(text).map_err(anyhow::Error::msg);
        let proof = ["test owner proof".to_owned()];
        let hash = bcrypt::hash(&proof[0], 4)?;
        let owner = parse(&format!(
            "mntner: TEST-MNT\nauth: BCRYPT-PW {hash}\nmnt-by: TEST-MNT\nsource: TEST\n"
        ))?;
        store.replace_authoritative_source("TEST", [Ok(owner.clone())], Some(100))?;
        let owner_time = stamp(&store, &owner)?.context("missing owner's timestamp")?;
        let person = |name: &str| {
            parse(&format!(
                "person: {name}\naddress: Office\nphone: +1 555 0100\ne-mail: operator@example.net\nnic-hdl: EO1-TEST\nmnt-by: TEST-MNT\nsource: TEST\n"
            ))
        };
        let first = person("First Person")?;
        let updated = person("Current Person")?;
        store.apply_authoritative("TEST", vec![Change::Upsert(first.clone())], &proof)?;
        assert!(stamp(&store, &first)?.is_some());
        mark(&store, ("TEST", "person", "EO1-TEST"), ORIGINAL)?;
        let change = || vec![Change::Upsert(updated.clone())];
        assert!(
            store
                .apply_authoritative("TEST", change(), &["incorrect".into()])
                .is_err()
        );
        assert_eq!(stamp(&store, &first)?, Some(render(ORIGINAL)?));
        store.apply_authoritative("TEST", change(), &proof)?;
        assert_ne!(
            stamp(&store, &updated)?.context("missing current time")?,
            render(ORIGINAL)?
        );
        store.apply_authoritative("TEST", vec![Change::Delete(updated.clone())], &proof)?;
        assert!(stamp(&store, &updated)?.is_none());
        assert_eq!(stamp(&store, &owner)?, Some(owner_time));
        assert_eq!(store.verify()?, 1);
        Ok(())
    }

    #[test]
    fn public_projection_records_its_own_local_changes_only() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let mut cfg: crate::config::Config = toml::from_str(
            r#"
            database="input.redb"
            listen="127.0.0.1:19443"
            sources=["TEST"]
            max_connections=8
            io_timeout_seconds=5
            max_snapshot_bytes=10485760
        "#,
        )?;
        cfg.database = dir.path().join("input");
        let path = dir.path().join("projection");
        let first = aut("TEST", 64496, "ORIGINAL")?;
        let input = Store::open(&cfg.database)?;
        input.replace_source("TEST", [Ok(first.clone())])?;
        mark(&input, FIRST, ORIGINAL)?;
        drop(input);
        let project = || projection::project(&cfg, &path, false);
        assert_eq!(project()?["TEST"]["add"], 1);
        let output = Store::open_existing(&path)?;
        let local = stamp(&output, &first)?.context("missing projection time")?;
        assert_ne!(local, render(ORIGINAL)?);
        drop(output);
        assert_eq!(project()?["TEST"]["add"], 0);
        assert_eq!(stamp(&Store::open_existing(&path)?, &first)?, Some(local));
        Store::open(&cfg.database)?.replace_source("TEST", [])?;
        assert_eq!(project()?["TEST"]["del"], 1);
        assert!(stamp(&Store::open_existing(&path)?, &first)?.is_none());
        Ok(())
    }

    #[test]
    fn verification_and_repack_reject_orphans_and_invalid_values() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let store = Store::open(&dir.path().join("corrupt.redb"))?;
        let first = aut("TEST", 64496, "ORIGINAL")?;
        store.replace_source("TEST", [Ok(first.clone())])?;
        mark(&store, FIRST, u64::MAX)?;
        assert!(stamp(&store, &first).is_err());
        assert!(store.graphql_times(false)?.updated(&first)?.is_none());
        assert!(store.verify().is_err());
        mark(&store, FIRST, ORIGINAL)?;
        mark(&store, ("TEST", "aut-num", "AS64500"), ORIGINAL)?;
        assert!(store.verify().is_err());
        let copy = dir.path().join("invalid.redb");
        assert!(store.repack(&copy, 4 * 1024 * 1024).is_err());
        assert!(!copy.exists());
        Ok(())
    }
}
