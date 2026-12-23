//! Atomic source refreshes with comparison outside the registry writer gate.
use super::*;

type SnapshotKey = (&'static str, &'static str);
const SEEN: TableDefinition<SnapshotKey, ()> = TableDefinition::new("seen");
const PUTS: TableDefinition<SnapshotKey, &str> = TableDefinition::new("puts");
const DELETES: TableDefinition<SnapshotKey, ()> = TableDefinition::new("deletes");
const SEEN_CACHE_BYTES: usize = 2 * 1024 * 1024;
const MAX_IDENTITIES: u64 = 10_000_000;
const MAX_IDENTITY_BYTES: u64 = 512 * 1024 * 1024;
const MAX_CHANGED_OBJECT_BYTES: u64 = 1024 * 1024 * 1024;

/// A daemon import with more changes prepares whole pages before it takes the
/// writer lock, so that other writers never wait for its single edits.
/// One edit takes about 5 ms on a source of 500,000 objects.
const MAX_POINT_CHANGES: u64 = 256;

/// What a scheduled import must satisfy before it may replace a source.
#[derive(Clone, Copy)]
pub(crate) struct ImportLimits<'a> {
    pub min_objects: u64,
    /// Largest accepted net loss, of the objects the source holds now.
    pub max_shrink_percent: u8,
    /// Private directory beside the database for the comparison files.
    pub scratch: &'a Path,
    /// Free space which must remain there.
    pub reserve: u64,
}

/// A loss this small passes whatever the percentage, for small sources.
const FREE_LOSS: u64 = 10;

/// The cursor which an imported snapshot gives its NRTMv3 mirror.
#[derive(Clone, Copy)]
pub(crate) struct ImportCursor<'a> {
    pub serial: u64,
    /// The committed serial the decision to import was based on.
    pub previous: Option<u64>,
    /// Empty for a mirror which keeps every class and a journal.
    pub classes: &'a HashSet<String>,
}

#[derive(Clone, Copy)]
enum ReconcileMode<'a> {
    SnapshotOnly,
    Import {
        cursor: Option<ImportCursor<'a>>,
        limits: ImportLimits<'a>,
    },
    RepairNrtm3 {
        serial: u64,
        classes: &'a HashSet<String>,
        max_changes: u64,
    },
}

impl<'a> ReconcileMode<'a> {
    fn check_changes(self, report: &ReconcileReport) -> Result<()> {
        if let Self::RepairNrtm3 { max_changes, .. } = self {
            ensure!(
                report.inserted + report.modified + report.deleted <= max_changes,
                "same-serial repair exceeds the acknowledged change limit"
            );
        }
        Ok(())
    }

    fn check_cursor(self, serial: Option<u64>, policy: Option<String>) -> Result<()> {
        match self {
            Self::Import {
                cursor: Some(cursor),
                ..
            } => ensure!(
                serial == cursor.previous,
                "mirror serial changed during the snapshot import"
            ),
            Self::SnapshotOnly | Self::Import { cursor: None, .. } => ensure!(
                serial.is_none() && policy.is_none(),
                "snapshot reconciliation requires a source without an NRTM cursor"
            ),
            Self::RepairNrtm3 {
                serial: expected,
                classes,
                ..
            } => {
                ensure!(
                    !classes.is_empty()
                        && classes.len() <= 22
                        && classes
                            .iter()
                            .all(|class| crate::rpsl::supported_class(class)),
                    "same-serial repair requires an explicit supported class filter"
                );
                ensure!(
                    serial == Some(expected),
                    "same-serial repair cursor changed or is absent"
                );
                let mut expected = classes.iter().map(String::as_str).collect::<Vec<_>>();
                expected.sort_unstable();
                ensure!(
                    policy.as_deref() == Some(expected.join(",").as_str()),
                    "same-serial repair class policy changed or is absent"
                );
            }
        }
        Ok(())
    }

    fn check_class(self, class: &str) -> Result<()> {
        if let Self::RepairNrtm3 { classes, .. } = self {
            ensure!(
                classes.contains(class),
                "same-serial repair source contains a class outside its policy"
            );
        }
        Ok(())
    }

    fn cursor(self) -> Option<ImportCursor<'a>> {
        match self {
            Self::Import { cursor, .. } => cursor,
            _ => None,
        }
    }

    fn limits(self) -> Option<ImportLimits<'a>> {
        match self {
            Self::Import { limits, .. } => Some(limits),
            _ => None,
        }
    }

    /// Refuse a complete but implausibly small snapshot.
    fn check_size(self, report: &ReconcileReport, excluded: u64) -> Result<()> {
        let Some(limits) = self.limits() else {
            return Ok(());
        };
        ensure!(
            report.objects >= limits.min_objects,
            "snapshot has {} objects, fewer than min_objects = {}",
            report.objects,
            limits.min_objects
        );
        // Objects of a class the mirror no longer retains are not a loss.
        let held = report.unchanged + report.modified + report.deleted - excluded;
        let lost = held.saturating_sub(report.objects);
        ensure!(
            lost <= FREE_LOSS || lost * 100 <= held * u64::from(limits.max_shrink_percent),
            "snapshot has {} objects instead of {held}, a loss above max_shrink_percent = {}",
            report.objects,
            limits.max_shrink_percent
        );
        Ok(())
    }
}

struct Comparison<'a> {
    store: &'a Store,
    source: String,
    changed: Arc<AtomicBool>,
    read: Option<ReadTransaction>,
}

impl Drop for Comparison<'_> {
    fn drop(&mut self) {
        self.store
            .snapshot_comparisons
            .lock()
            .unwrap_or_else(|poison| poison.into_inner())
            .remove(&self.source);
    }
}

struct PreparedDiff {
    spool: Database,
    report: ReconcileReport,
    // Present when the spool also contains a complete set of compressed
    // tables for this source. Value counts malformed lookup attributes.
    bulk_skipped: Option<usize>,
}

// Repeated point edits decompress and recompress a leaf for each index of
// each changed object. For dense changes, sort and compress once, outside
// the registry writer gate. Reuse the original read view and the private
// spool so unchanged text does not need a second uncompressed copy.
fn stage_compact_source(
    read: &ReadTransaction,
    spool: &Database,
    source: &str,
    expected: u64,
    scratch: Option<&Path>,
    should_continue: &mut impl FnMut() -> bool,
) -> Result<usize> {
    let diff = spool.begin_read()?;
    let seen = diff.open_table(SEEN)?;
    let puts = diff.open_table(PUTS)?;
    let previous = leaf::read_table(read, OBJECTS)?;
    let rows = seen.iter()?.map(|entry| -> Result<SnapshotRecord> {
        ensure!(should_continue(), "snapshot reconciliation cancelled");
        let (key, _) = entry?;
        let (class, key) = key.value();
        let text = match puts.get((class, key))? {
            Some(text) => text.value().to_owned(),
            None => previous
                .get((source, class, key))?
                .context("missing unchanged snapshot object")?
                .value()
                .to_owned(),
        };
        Ok(Object {
            source: source.into(),
            class: class.into(),
            key: key.into(),
            text,
        }
        .into())
    });
    let mut staged = spool.begin_write()?;
    staged.set_durability(Durability::None);
    let (count, skipped) = leaf::builder::build_in(&staged, source, rows, scratch)?;
    ensure!(count == expected, "incomplete staged snapshot");
    ensure!(should_continue(), "snapshot reconciliation cancelled");
    staged.commit()?;
    Ok(skipped)
}

fn publish_compact_source(
    write: &WriteTransaction,
    diff: &ReadTransaction,
    source: &str,
    report: &ReconcileReport,
    should_continue: &mut impl FnMut() -> bool,
) -> Result<crate::sets::cache::Changes> {
    leaf::replace_pages(write, diff, source, should_continue)?;
    let mut counts = write.open_table(CLASS_COUNTS)?;
    let upper = format!("{source}\0");
    counts.retain_in((source, "")..(upper.as_str(), ""), |_, _| false)?;
    for entry in diff.open_table(CLASS_COUNTS)?.iter()? {
        let (key, count) = entry?;
        ensure!(key.value().0 == source, "unexpected staged count source");
        counts.insert(key.value(), count.value())?;
    }
    let mut updated = object_times::Writer::new(write);
    if report.unchanged == 0 {
        // All remaining objects changed, including any with old overrides.
        updated.clear_source(source)?;
        updated.begin_replacement(source, true)?;
        updated.finish_replacement(source, true)?;
    } else {
        // Retain both explicit timestamps and inherited source defaults for
        // unchanged objects, including unknown timestamps on legacy data.
        for entry in diff.open_table(PUTS)?.iter()? {
            ensure!(should_continue(), "snapshot reconciliation cancelled");
            let (key, _) = entry?;
            let (class, key) = key.value();
            updated.upsert((source, class, key))?;
        }
        for entry in diff.open_table(DELETES)?.iter()? {
            ensure!(should_continue(), "snapshot reconciliation cancelled");
            let (key, _) = entry?;
            let (class, key) = key.value();
            updated.remove((source, class, key))?;
        }
    }
    let mut changes = crate::sets::cache::Changes::default();
    changes.touch("as-set");
    changes.touch("route");
    Ok(changes)
}

impl Store {
    fn register_comparison(&self, source: &str) -> Result<Comparison<'_>> {
        let mut comparisons = self
            .snapshot_comparisons
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        ensure!(
            comparisons
                .get(source)
                .and_then(std::sync::Weak::upgrade)
                .is_none(),
            "snapshot comparison already in progress for {source}"
        );
        let read = self.db.begin_read()?;
        let changed = Arc::new(AtomicBool::new(false));
        comparisons.insert(source.into(), Arc::downgrade(&changed));
        Ok(Comparison {
            store: self,
            source: source.into(),
            changed,
            read: Some(read),
        })
    }

    // Registration captures its read snapshot under this same small mutex.
    // Keeping it through commit/invalidation closes the gap even for legacy
    // synchronous source replacements that do not acquire the Tokio gate.
    pub(super) fn commit_source_write(
        &self,
        source: &str,
        write: WriteTransaction,
        changes: crate::sets::cache::Changes,
    ) -> Result<()> {
        self.commit_source(source, write, changes, self.events.get().map(|log| &**log))
    }

    /// `commit_source_write` for restored characters. An event stream has no
    /// serial for them, and clients should not load a whole source again.
    pub(super) fn commit_source_text(
        &self,
        source: &str,
        write: WriteTransaction,
        changes: crate::sets::cache::Changes,
    ) -> Result<()> {
        self.commit_source(source, write, changes, None)
    }

    fn commit_source(
        &self,
        source: &str,
        write: WriteTransaction,
        changes: crate::sets::cache::Changes,
        events: Option<&events::Log>,
    ) -> Result<()> {
        let comparisons = self
            .snapshot_comparisons
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        let observed = events.and_then(|log| log.observe(&write, source));
        let committed = self.set_cache.commit(changes, || self.publish_write(write));
        if let Some(log) = events {
            log.settle(source, observed, committed.is_ok());
        }
        committed?;
        if let Some(changed) = comparisons.get(source).and_then(std::sync::Weak::upgrade) {
            changed.store(true, AtomicOrdering::Release);
        }
        Ok(())
    }

    /// Compare one coherent source snapshot without the writer gate, then commit
    /// only changed rows. A source-local conflict rejects the whole operation.
    /// Scratch uses a 2 MiB cache, at most 10M incoming/deleted identities each,
    /// 512 MiB of combined identity bytes, and 1 GiB of changed object text.
    /// These logical bounds exclude redb page/index overhead. The caller bounds
    /// the complete input and supplies cancellation/free-space admission.
    pub fn reconcile_snapshot(
        &self,
        source: &str,
        objects: impl IntoIterator<Item = Result<Object>>,
    ) -> Result<ReconcileReport> {
        self.reconcile_snapshot_if(source, objects, || true)
    }

    /// Repair independently verified same-serial drift on an inactive filtered
    /// mirror, preserving its exact cursor and retained class policy.
    pub fn repair_nrtm3_snapshot(
        &self,
        source: &str,
        expected_serial: u64,
        classes: &HashSet<String>,
        max_changes: u64,
        objects: impl IntoIterator<Item = Result<Object>>,
    ) -> Result<ReconcileReport> {
        ensure!(
            (1..=4096).contains(&max_changes),
            "same-serial repair change limit must be between 1 and 4096"
        );
        self.reconcile_inner(
            source,
            objects,
            ReconcileMode::RepairNrtm3 {
                serial: expected_serial,
                classes,
                max_changes,
            },
            || true,
        )
    }

    pub(crate) fn reconcile_snapshot_if(
        &self,
        source: &str,
        objects: impl IntoIterator<Item = Result<Object>>,
        should_continue: impl FnMut() -> bool,
    ) -> Result<ReconcileReport> {
        self.reconcile_inner(
            source,
            objects,
            ReconcileMode::SnapshotOnly,
            should_continue,
        )
    }

    /// As `reconcile_snapshot_if` for a scheduled import, which can also give
    /// a mirror its new cursor. Objects, serial, class filter and the removal
    /// of the journal commit together, so downstream mirrors must reload.
    pub(crate) fn import_snapshot(
        &self,
        source: &str,
        objects: impl IntoIterator<Item = Result<Object>>,
        cursor: Option<ImportCursor<'_>>,
        limits: ImportLimits<'_>,
        should_continue: impl FnMut() -> bool,
    ) -> Result<ReconcileReport> {
        let mode = ReconcileMode::Import { cursor, limits };
        self.reconcile_inner(source, objects, mode, should_continue)
    }

    fn reconcile_inner(
        &self,
        source: &str,
        objects: impl IntoIterator<Item = Result<Object>>,
        mode: ReconcileMode<'_>,
        mut should_continue: impl FnMut() -> bool,
    ) -> Result<ReconcileReport> {
        let source = canonical_source(source)?;
        let mut comparison = self.register_comparison(&source)?;
        let prepared =
            self.prepare_snapshot_diff(&mut comparison, objects, mode, &mut should_continue)?;
        self.commit_snapshot_diff(&comparison, prepared, mode, &mut should_continue)
    }

    fn prepare_snapshot_diff(
        &self,
        comparison: &mut Comparison<'_>,
        objects: impl IntoIterator<Item = Result<Object>>,
        mode: ReconcileMode<'_>,
        should_continue: &mut impl FnMut() -> bool,
    ) -> Result<PreparedDiff> {
        let source = comparison.source.as_str();
        ensure!(should_continue(), "snapshot reconciliation cancelled");
        let limits = mode.limits();
        let file = match limits {
            Some(limits) => tempfile::tempfile_in(limits.scratch),
            None => tempfile::tempfile(),
        }
        .context("creating snapshot diff spool")?;
        let spool = Database::builder()
            .set_cache_size(SEEN_CACHE_BYTES)
            .create_file(file.try_clone()?)?;
        let mut staged = spool.begin_write()?;
        staged.set_durability(Durability::None);
        let mut report = ReconcileReport::default();
        let mut identity_bytes = 0_u64;
        let mut changed_bytes = 0_u64;
        let read = comparison
            .read
            .take()
            .context("snapshot comparison already consumed")?;
        {
            ensure!(
                read.open_table(NRTM4_STATE)?.get(source)?.is_none(),
                "source has committed NRTMv4 state"
            );
            ensure!(
                read_serial(&read, AUTH_NRTM3_SERIALS, source)?.is_none()
                    && read
                        .open_table(AUTH_AUDIT)?
                        .range((source, 0)..=(source, u64::MAX))?
                        .next()
                        .transpose()?
                        .is_none(),
                "source has authoritative history or local publication state"
            );
            mode.check_cursor(
                read_serial(&read, SERIALS, source)?,
                read.open_table(MIRROR_FILTERS)?
                    .get(source)?
                    .map(|value| value.value().to_owned()),
            )?;
            ensure!(
                mode.cursor().is_some()
                    || read
                        .open_table(JOURNAL)?
                        .range((source, 0)..=(source, u64::MAX))?
                        .next()
                        .transpose()?
                        .is_none(),
                "snapshot reconciliation cannot retain a downstream journal"
            );
            let records = super::leaf::read_table(&read, OBJECTS)?;
            let mut seen = staged.open_table(SEEN)?;
            let mut puts = staged.open_table(PUTS)?;
            let mut deletes = staged.open_table(DELETES)?;
            for object in objects {
                ensure!(should_continue(), "snapshot reconciliation cancelled");
                let object = object?;
                let identity = validate_identity(source, &object)?;
                mode.check_class(&object.class)?;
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
                changed_bytes = changed_bytes
                    .checked_add(object.text.len() as u64)
                    .context("snapshot changed byte count overflow")?;
                // An import is bounded by its input and free space instead: the
                // first one can hold a whole registry.
                ensure!(
                    limits.is_some() || changed_bytes <= MAX_CHANGED_OBJECT_BYTES,
                    "snapshot reconciliation changed object byte limit exceeded"
                );
                if previous.is_some() {
                    report.modified += 1;
                } else {
                    report.inserted += 1;
                }
                mode.check_changes(&report)?;
                puts.insert(
                    (object.class.as_str(), object.key.as_str()),
                    object.text.as_str(),
                )?;
            }
            ensure!(report.objects > 0, "snapshot has no objects");
            let upper = format!("{source}\0");
            let mut existing = false;
            let mut excluded = 0;
            for entry in records.range((source, "", "")..(upper.as_str(), "", ""))? {
                ensure!(should_continue(), "snapshot reconciliation cancelled");
                let (identity, _) = entry?;
                let (_, class, key) = identity.value();
                existing = true;
                mode.check_class(class)?;
                if seen.get((class, key))?.is_none() {
                    report.deleted += 1;
                    excluded += u64::from(mode.cursor().is_some_and(|cursor| {
                        !cursor.classes.is_empty() && !cursor.classes.contains(class)
                    }));
                    identity_bytes = identity_bytes
                        .checked_add((class.len() + key.len()) as u64)
                        .context("snapshot identity byte count overflow")?;
                    ensure!(
                        report.deleted <= MAX_IDENTITIES && identity_bytes <= MAX_IDENTITY_BYTES,
                        "snapshot reconciliation identity limit exceeded"
                    );
                    mode.check_changes(&report)?;
                    deletes.insert((class, key), ())?;
                }
            }
            mode.check_size(&report, excluded)?;
            if matches!(mode, ReconcileMode::RepairNrtm3 { .. }) {
                ensure!(
                    existing,
                    "same-serial repair requires an existing nonempty mirror"
                );
            }
        }
        ensure!(should_continue(), "snapshot reconciliation cancelled");
        staged.commit()?;
        let changes = report.inserted + report.modified + report.deleted;
        let bulk = match mode {
            ReconcileMode::SnapshotOnly => {
                changes >= 512 && changes * 3 >= report.objects + report.deleted
            }
            ReconcileMode::Import { .. } => changes > MAX_POINT_CHANGES,
            ReconcileMode::RepairNrtm3 { .. } => false,
        };
        let bulk_skipped = if self.leaf && bulk {
            Some(stage_compact_source(
                &read,
                &spool,
                source,
                report.objects,
                limits.map(|limits| limits.scratch),
                should_continue,
            )?)
        } else {
            None
        };
        // The registry grows by at most what is staged. Running out of space
        // in its transaction would stop every later write.
        if let Some(limits) = limits {
            ensure!(
                fs2::available_space(limits.scratch)?
                    >= limits.reserve.saturating_add(file.metadata()?.len()),
                "snapshot free-space reserve unavailable"
            );
        }
        // Release the old MVCC view before waiting for writer ordering.
        Ok(PreparedDiff {
            spool,
            report,
            bulk_skipped,
        })
    }

    fn commit_snapshot_diff(
        &self,
        comparison: &Comparison<'_>,
        prepared: PreparedDiff,
        mode: ReconcileMode<'_>,
        should_continue: &mut impl FnMut() -> bool,
    ) -> Result<ReconcileReport> {
        let _gate = self.query_gate.blocking_write();
        ensure!(should_continue(), "snapshot reconciliation cancelled");
        let mut write = self.db.begin_write()?;
        {
            // A legacy replacement may have committed immediately before this
            // write transaction acquired its lock. Wait for its invalidation.
            let _commits = self
                .snapshot_comparisons
                .lock()
                .unwrap_or_else(|poison| poison.into_inner());
            ensure!(
                !comparison.changed.load(AtomicOrdering::Acquire),
                "source changed during snapshot comparison; retry the complete snapshot"
            );
        }
        let source = comparison.source.as_str();
        let PreparedDiff {
            spool,
            report,
            bulk_skipped,
        } = prepared;
        if report.inserted + report.modified + report.deleted == 0 && mode.cursor().is_none() {
            return Ok(report);
        }
        let diff = spool.begin_read()?;
        write.set_durability(Durability::Immediate);
        let mut skipped_lookup_values = 0;
        let set_changes;
        {
            reject_nrtm4_source(&write, source)?;
            reject_authoritative_source(&write, source)?;
            mode.check_cursor(
                write
                    .open_table(SERIALS)?
                    .get(source)?
                    .map(|value| value.value()),
                write
                    .open_table(MIRROR_FILTERS)?
                    .get(source)?
                    .map(|value| value.value().to_owned()),
            )?;
            let mut journal = write.open_table(JOURNAL)?;
            if let Some(cursor) = mode.cursor() {
                journal.retain_in((source, 0)..=(source, u64::MAX), |_, _| false)?;
                write.open_table(SERIALS)?.insert(source, cursor.serial)?;
                let mut filters = write.open_table(MIRROR_FILTERS)?;
                if cursor.classes.is_empty() {
                    filters.remove(source)?;
                } else {
                    let mut classes: Vec<_> = cursor.classes.iter().map(String::as_str).collect();
                    classes.sort_unstable();
                    filters.insert(source, classes.join(",").as_str())?;
                }
            } else {
                ensure!(
                    journal
                        .range((source, 0)..=(source, u64::MAX))?
                        .next()
                        .transpose()?
                        .is_none(),
                    "snapshot reconciliation cannot retain a downstream journal"
                );
            }
        }
        if let Some(skipped) = bulk_skipped {
            skipped_lookup_values = skipped;
            set_changes = publish_compact_source(&write, &diff, source, &report, should_continue)?;
        } else {
            let mut records = super::WriteTable::open(&write, OBJECTS)?;
            let mut indexes = WriteIndexes::open(&write)?;
            for entry in diff.open_table(PUTS)?.iter()? {
                ensure!(should_continue(), "snapshot reconciliation cancelled");
                let (key, text) = entry?;
                let (class, key) = key.value();
                let object = Object {
                    source: source.into(),
                    class: class.into(),
                    key: key.into(),
                    text: text.value().into(),
                };
                let (_, skipped) =
                    upsert_object(&mut records, &mut indexes, (source, class, key), &object)?;
                skipped_lookup_values += skipped;
            }
            for entry in diff.open_table(DELETES)?.iter()? {
                ensure!(should_continue(), "snapshot reconciliation cancelled");
                let (key, _) = entry?;
                let (class, key) = key.value();
                ensure!(
                    delete_object(&mut records, &mut indexes, (source, class, key))?,
                    "source changed during snapshot comparison"
                );
            }
            set_changes = indexes.changes;
        }
        ensure!(should_continue(), "snapshot reconciliation cancelled");
        self.commit_source_write(source, write, set_changes)?;
        warn_skipped_lookup_values(source, skipped_lookup_values);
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

    fn bulk_objects(label: &str) -> Vec<Object> {
        (64512..65032)
            .map(|asn| {
                parse(&format!(
                    "aut-num: AS{asn}\nas-name: {label}\nsource: TEST\n"
                ))
            })
            .collect()
    }

    #[test]
    fn dense_compact_reconciliation_preserves_unchanged_times_and_neighbor() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("registry.redb");
        let store = Store::open_compact(&path)?;
        let mut old = bulk_objects("OLD");
        old.push(parse(
            "route: 192.0.2.0/24\norigin: AS64512\nsource: TEST\n",
        ));
        store.replace_source("TEST", old.iter().cloned().map(Ok))?;
        store.replace_source("TEST2", [Ok(parse("aut-num: AS64512\nsource: TEST2\n"))])?;
        let classes = ["aut-num".into()].into();
        store.confirm_mirror_base("TEST2", 1234, &classes)?;
        let write = store.db.begin_write()?;
        write
            .open_table(object_times::DEFAULTS)?
            .insert("TEST", 10)?;
        for i in [1, 2, 520] {
            let obj = &old[i];
            write
                .open_table(object_times::TABLE)?
                .insert(("TEST", obj.class.as_str(), obj.key.as_str()), 20)?;
        }
        write.commit()?;
        let mut next = bulk_objects("NEXT");
        next[..2].clone_from_slice(&old[..2]);
        next.push(parse(
            "route6: 2001:db8::/32\norigin: AS64513\nsource: TEST\n",
        ));
        let mut comparison = store.register_comparison("TEST")?;
        let prepared = store.prepare_snapshot_diff(
            &mut comparison,
            next.iter().rev().cloned().map(Ok),
            ReconcileMode::SnapshotOnly,
            &mut || true,
        )?;
        assert_eq!(prepared.bulk_skipped, Some(0));
        let report = store.commit_snapshot_diff(
            &comparison,
            prepared,
            ReconcileMode::SnapshotOnly,
            &mut || true,
        )?;
        drop(comparison);
        assert_eq!(
            report,
            ReconcileReport {
                objects: 521,
                inserted: 1,
                modified: 518,
                deleted: 1,
                unchanged: 2
            }
        );
        assert_eq!(store.verify()?, 522);
        assert_eq!(store.class_counts()?["TEST"]["route6"], 1);
        assert!(!store.class_counts()?["TEST"].contains_key("route"));
        let times = store.graphql_times(true)?;
        assert_eq!(
            times.updated(&old[0])?,
            Some("1970-01-01 00:00:00.000010+00:00".into())
        );
        assert_eq!(
            times.updated(&old[1])?,
            Some("1970-01-01 00:00:00.000020+00:00".into())
        );
        assert!(times.updated(&old[2])?.unwrap() > times.updated(&old[1])?.unwrap());
        assert!(times.updated(&old[520])?.is_none());
        drop(times);
        let fresh = bulk_objects("FRESH");
        let report = store.reconcile_snapshot("TEST", fresh.iter().cloned().map(Ok))?;
        assert_eq!(report.modified, 520);
        assert_eq!(report.deleted, 1);
        let overrides = store.db.begin_read()?.open_table(object_times::TABLE)?;
        assert_eq!(overrides.len()?, 0);
        drop(overrides);
        drop(store);
        let store = Store::open_existing(&path)?;
        assert_eq!(store.verify()?, 521);
        assert_eq!(store.source_serial("TEST2")?, Some(1234));
        let times = store.graphql_times(true)?;
        assert!(times.updated(&fresh[0])?.is_some());
        assert_eq!(times.updated(&fresh[0])?, times.updated(&fresh[1])?);
        assert_eq!(
            store.first("aut-num", "AS64512", &["TEST".into()])?,
            Some(fresh[0].clone())
        );
        Ok(())
    }

    #[test]
    fn a_daemon_import_never_makes_many_single_edits_under_the_writer_lock() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let store = Store::open_compact(&dir.path().join("registry.redb"))?;
        let old: Vec<_> = (0..2000)
            .map(|index| parse(&format!("aut-num: AS{}\nsource: TEST\n", 64512 + index)))
            .collect();
        store.replace_source("TEST", old.iter().cloned().map(Ok))?;
        let limits = ImportLimits {
            min_objects: 1,
            max_shrink_percent: 20,
            scratch: dir.path(),
            reserve: 1,
        };
        let import = ReconcileMode::Import {
            cursor: None,
            limits,
        };
        for (mode, changes, bulk) in [
            (import, 256, false),
            (import, 257, true),
            // Offline, nobody waits.
            (ReconcileMode::SnapshotOnly, 600, false),
        ] {
            let next = old.iter().enumerate().map(|(index, object)| {
                Ok(if index < changes {
                    parse(&format!("{}remarks: new\n", object.text))
                } else {
                    object.clone()
                })
            });
            let mut comparison = store.register_comparison("TEST")?;
            let prepared =
                store.prepare_snapshot_diff(&mut comparison, next, mode, &mut || true)?;
            assert_eq!(prepared.report.modified, changes as u64);
            assert_eq!(prepared.bulk_skipped.is_some(), bulk, "{changes}");
        }
        Ok(())
    }

    #[test]
    fn dense_compact_reconciliation_rolls_back_cancellation_and_rejects_new_cursor() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let store = Store::open_compact(&dir.path().join("registry.redb"))?;
        let old = bulk_objects("OLD");
        store.replace_source("TEST", old.iter().cloned().map(Ok))?;
        for cancel in [true, false] {
            let mut comparison = store.register_comparison("TEST")?;
            let prepared = store.prepare_snapshot_diff(
                &mut comparison,
                bulk_objects("NEXT").into_iter().map(Ok),
                ReconcileMode::SnapshotOnly,
                &mut || true,
            )?;
            assert_eq!(prepared.bulk_skipped, Some(0));
            if !cancel {
                store.confirm_mirror_base("TEST", 1234, &["aut-num".into()].into())?;
            }
            let mut checks = 0;
            let err = store
                .commit_snapshot_diff(
                    &comparison,
                    prepared,
                    ReconcileMode::SnapshotOnly,
                    &mut || {
                        checks += 1;
                        // Stop after removing the old object pages, before publishing.
                        !cancel || checks < 3
                    },
                )
                .unwrap_err();
            assert!(err.to_string().contains(if cancel {
                "cancelled"
            } else {
                "source changed"
            }));
            assert_eq!(store.source_serial("TEST")?, (!cancel).then_some(1234));
            assert_eq!(store.verify()?, 520);
            assert_eq!(
                store.first("aut-num", "AS64512", &["TEST".into()])?,
                Some(old[0].clone())
            );
        }
        assert!(
            store
                .reconcile_snapshot("TEST", bulk_objects("NEW").into_iter().map(Ok))
                .is_err()
        );
        Ok(())
    }

    fn repair_fixture(store: &Store) -> Result<(Vec<Object>, HashSet<String>)> {
        let objects = seed(store)?;
        let classes = ["aut-num", "route", "inetnum", "as-block", "as-set"]
            .into_iter()
            .map(String::from)
            .collect();
        store.confirm_mirror_base("TEST", 565865, &classes)?;
        Ok((objects, classes))
    }

    #[test]
    fn same_serial_repair_preserves_policy_cursors_and_unrelated_rows() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let store = Store::open(&dir.path().join("registry.redb"))?;
        let (mut objects, classes) = repair_fixture(&store)?;
        store.apply_nrtm3(
            "OTHER",
            (1, 1),
            Some(0),
            [Ok(Operation {
                kind: Kind::Add,
                serial: 1,
                object: parse("aut-num: AS64497\nsource: OTHER\n"),
            })],
        )?;
        let other = store.first("aut-num", "AS64497", &["OTHER".into()])?;
        let before_policy = store
            .db
            .begin_read()?
            .open_table(MIRROR_FILTERS)?
            .get("TEST")?
            .unwrap()
            .value()
            .to_owned();
        objects.push(parse("as-set: AS-REPAIR\nmembers: AS64497\nsource: TEST\n"));
        let report = store.repair_nrtm3_snapshot(
            "test",
            565865,
            &classes,
            1,
            objects.iter().cloned().map(Ok),
        )?;
        assert_eq!(
            report,
            ReconcileReport {
                objects: 5,
                inserted: 1,
                unchanged: 4,
                ..ReconcileReport::default()
            }
        );
        assert_eq!(store.source_serial("TEST")?, Some(565865));
        assert_eq!(store.source_serial("OTHER")?, Some(1));
        assert_eq!(store.first("aut-num", "AS64497", &["OTHER".into()])?, other);
        let read = store.db.begin_read()?;
        assert_eq!(
            read.open_table(MIRROR_FILTERS)?
                .get("TEST")?
                .unwrap()
                .value(),
            before_policy
        );
        assert_eq!(read.open_table(JOURNAL)?.len()?, 1);
        assert!(read.open_table(JOURNAL)?.get(("OTHER", 1))?.is_some());
        assert_eq!(store.verify()?, 7);
        let retry = store.repair_nrtm3_snapshot(
            "TEST",
            565865,
            &classes,
            1,
            objects.iter().cloned().map(Ok),
        )?;
        assert_eq!(
            retry,
            ReconcileReport {
                objects: 5,
                unchanged: 5,
                ..ReconcileReport::default()
            }
        );
        assert!(
            store
                .reconcile_snapshot("TEST", objects.into_iter().map(Ok))
                .is_err()
        );
        assert_eq!(store.source_serial("TEST")?, Some(565865));
        Ok(())
    }

    #[test]
    fn same_serial_repair_pins_cursor_filter_and_change_acknowledgement() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let store = Store::open(&dir.path().join("registry.redb"))?;
        let (old, classes) = repair_fixture(&store)?;
        assert!(
            store
                .repair_nrtm3_snapshot("TEST", 565864, &classes, 1, old.iter().cloned().map(Ok))
                .is_err()
        );
        let mut other_policy = classes.clone();
        other_policy.insert("route6".into());
        assert!(
            store
                .repair_nrtm3_snapshot(
                    "TEST",
                    565865,
                    &other_policy,
                    1,
                    old.iter().cloned().map(Ok)
                )
                .is_err()
        );
        for limit in [0, 4097] {
            assert!(
                store
                    .repair_nrtm3_snapshot(
                        "TEST",
                        565865,
                        &classes,
                        limit,
                        old.iter().cloned().map(Ok)
                    )
                    .is_err()
            );
        }
        let asset = parse("as-set: AS-REPAIR\nmembers: AS64497\nsource: TEST\n");
        let mut too_many = old.clone();
        too_many[0] = parse("aut-num: AS64496\nas-name: CHANGED\nsource: TEST\n");
        too_many.push(asset.clone());
        assert!(
            store
                .repair_nrtm3_snapshot("TEST", 565865, &classes, 1, too_many.into_iter().map(Ok))
                .is_err()
        );
        let mut with_deletion = old[..3].to_vec();
        with_deletion.push(asset);
        assert!(
            store
                .repair_nrtm3_snapshot(
                    "TEST",
                    565865,
                    &classes,
                    1,
                    with_deletion.into_iter().map(Ok)
                )
                .is_err()
        );
        assert_eq!(store.verify()?, 5);
        assert_eq!(
            store.first("aut-num", "AS64496", &["TEST".into()])?,
            Some(old[0].clone())
        );
        assert!(
            store
                .first("as-set", "AS-REPAIR", &["TEST".into()])?
                .is_none()
        );
        assert_eq!(store.source_serial("TEST")?, Some(565865));
        Ok(())
    }

    #[test]
    fn same_serial_repair_rolls_back_terminal_errors_and_forbidden_input() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let store = Store::open(&dir.path().join("registry.redb"))?;
        let (old, classes) = repair_fixture(&store)?;
        let asset = parse("as-set: AS-REPAIR\nsource: TEST\n");
        let cases = [
            vec![
                Ok(asset.clone()),
                Err(anyhow::anyhow!("truncated snapshot")),
            ],
            vec![
                Ok(asset.clone()),
                Ok(parse("as-set: as-repair\nsource: TEST\n")),
            ],
            vec![
                Ok(asset.clone()),
                Ok(parse("aut-num: AS64497\nsource: OTHER\n")),
            ],
            vec![
                Ok(asset),
                Ok(parse(
                    "route6: 2001:db8::/32\norigin: AS64497\nsource: TEST\n",
                )),
            ],
            vec![],
        ];
        for objects in cases {
            assert!(
                store
                    .repair_nrtm3_snapshot("TEST", 565865, &classes, 1, objects)
                    .is_err()
            );
            assert_eq!(store.verify()?, 5);
            assert_eq!(
                store.first("aut-num", "AS64496", &["TEST".into()])?,
                Some(old[0].clone())
            );
            assert!(
                store
                    .first("as-set", "AS-REPAIR", &["TEST".into()])?
                    .is_none()
            );
            assert_eq!(store.source_serial("TEST")?, Some(565865));
        }
        Ok(())
    }

    #[test]
    fn same_serial_repair_rejects_downstream_journals_and_absent_policy() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let store = Store::open(&dir.path().join("registry.redb"))?;
        let (old, classes) = repair_fixture(&store)?;
        let write = store.db.begin_write()?;
        write.open_table(JOURNAL)?.insert(
            ("TEST", 565865),
            (true, "aut-num", "AS64496", old[0].text.as_str()),
        )?;
        write.commit()?;
        let error = store
            .repair_nrtm3_snapshot("TEST", 565865, &classes, 1, old.iter().cloned().map(Ok))
            .unwrap_err();
        assert!(error.to_string().contains("downstream journal"));
        assert!(
            store
                .db
                .begin_read()?
                .open_table(JOURNAL)?
                .get(("TEST", 565865))?
                .is_some()
        );
        let write = store.db.begin_write()?;
        write.open_table(JOURNAL)?.remove(("TEST", 565865))?;
        write.open_table(MIRROR_FILTERS)?.remove("TEST")?;
        write.commit()?;
        let error = store
            .repair_nrtm3_snapshot("TEST", 565865, &classes, 1, old.into_iter().map(Ok))
            .unwrap_err();
        assert!(error.to_string().contains("class policy"));
        assert_eq!(store.verify()?, 5);
        assert_eq!(store.source_serial("TEST")?, Some(565865));
        Ok(())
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
        // The callback becomes false while the coherent deletion diff is staged.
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
        assert!(
            store
                .repair_nrtm3_snapshot(
                    "TEST",
                    565865,
                    &["aut-num".into()].into(),
                    1,
                    [Ok(parse("aut-num: AS64496\nsource: TEST\n"))]
                )
                .unwrap_err()
                .to_string()
                .contains("authoritative")
        );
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
        assert!(
            store
                .repair_nrtm3_snapshot(
                    "FOUR",
                    565865,
                    &["aut-num".into()].into(),
                    1,
                    [Ok(parse("aut-num: AS64496\nsource: FOUR\n"))]
                )
                .unwrap_err()
                .to_string()
                .contains("NRTMv4")
        );
        Ok(())
    }

    #[test]
    #[ignore = "subprocess helper for process_exit_rolls_back_reconciliation"]
    fn crash_reconciliation_child() -> Result<()> {
        let path = std::env::var_os("RIRRD_RECONCILE_CRASH_TEST_PATH")
            .context("missing reconciliation crash fixture")?;
        let store = Store::open(Path::new(&path))?;
        let changed = parse("aut-num: AS64496\nas-name: UNCOMMITTED\nsource: TEST\n");
        let mut comparison = store.register_comparison("TEST")?;
        let prepared = store.prepare_snapshot_diff(
            &mut comparison,
            [Ok(changed)],
            ReconcileMode::SnapshotOnly,
            &mut || true,
        )?;
        let mut checks = 0;
        store.commit_snapshot_diff(
            &comparison,
            prepared,
            ReconcileMode::SnapshotOnly,
            &mut || {
                checks += 1;
                // The first put has modified the uncommitted registry transaction.
                if checks == 3 {
                    std::process::exit(74);
                }
                true
            },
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
    fn unrelated_nrtm_writer_advances_during_large_snapshot_comparison() -> Result<()> {
        use std::sync::mpsc::sync_channel;
        let dir = tempfile::tempdir()?;
        let store = Store::open(&dir.path().join("registry.redb"))?;
        store.replace_source(
            "TEST",
            (0..3000).map(|index| {
                Ok(parse(&format!(
                    "aut-num: AS{}\nsource: TEST\n",
                    64496 + index,
                )))
            }),
        )?;
        store.replace_source("OTHER", [Ok(parse("aut-num: AS64496\nsource: OTHER\n"))])?;
        let (staged, staging) = sync_channel(1);
        let (resume, resumed) = sync_channel(1);
        let (advanced, advancement) = sync_channel(1);
        std::thread::scope(|scope| -> Result<()> {
            let comparing_store = &store;
            let comparing = scope.spawn(move || {
                let input = (0..3000).map(|index| {
                    if index == 1000 {
                        staged.send(()).unwrap();
                        resumed.recv().unwrap();
                    }
                    Ok(parse(&format!(
                        "aut-num: AS{}\nsource: TEST\n",
                        64496 + index
                    )))
                });
                comparing_store.reconcile_snapshot("TEST", input)
            });
            staging.recv_timeout(Duration::from_secs(5))?;
            let writer = scope.spawn(|| -> Result<()> {
                let result = store.apply_nrtm3(
                    "OTHER",
                    (1, 1),
                    Some(0),
                    [Ok(Operation {
                        kind: Kind::Add,
                        serial: 1,
                        object: parse("aut-num: AS64497\nsource: OTHER\n"),
                    })],
                );
                advanced.send(result)?;
                Ok(())
            });
            let committed = advancement.recv_timeout(Duration::from_secs(2));
            resume.send(())?;
            let report = comparing.join().unwrap()?;
            writer.join().unwrap()?;
            assert_eq!(committed??, 1);
            assert_eq!(report.objects, 3000);
            assert_eq!(report.unchanged, 3000);
            Ok(())
        })?;
        assert_eq!(store.source_serial("OTHER")?, Some(1));
        assert_eq!(store.verify()?, 3002);
        Ok(())
    }

    #[test]
    fn same_source_replacement_invalidates_a_prepared_snapshot_without_overwrite() -> Result<()> {
        use std::sync::mpsc::sync_channel;
        let dir = tempfile::tempdir()?;
        let store = Store::open(&dir.path().join("registry.redb"))?;
        let old = seed(&store)?;
        let replacement = parse("aut-num: AS64500\nsource: TEST\n");
        let (staged, staging) = sync_channel(1);
        let (resume, resumed) = sync_channel(1);
        std::thread::scope(|scope| -> Result<()> {
            let comparing_store = &store;
            let comparing_objects = old.clone();
            let comparing = scope.spawn(move || {
                let finish = std::iter::from_fn(|| {
                    staged.send(()).unwrap();
                    resumed.recv().unwrap();
                    None
                });
                comparing_store
                    .reconcile_snapshot("TEST", comparing_objects.into_iter().map(Ok).chain(finish))
            });
            staging.recv_timeout(Duration::from_secs(5))?;
            assert!(
                store
                    .reconcile_snapshot("TEST", old.iter().cloned().map(Ok))
                    .unwrap_err()
                    .to_string()
                    .contains("already in progress")
            );
            store.replace_source("TEST", [Ok(replacement.clone())])?;
            resume.send(())?;
            let error = comparing.join().unwrap().unwrap_err();
            assert!(
                error
                    .to_string()
                    .contains("source changed during snapshot comparison")
            );
            Ok(())
        })?;
        assert_eq!(
            store.first("aut-num", "AS64500", &["TEST".into()])?,
            Some(replacement.clone())
        );
        assert!(
            store
                .first("aut-num", "AS64496", &["TEST".into()])?
                .is_none()
        );
        assert_eq!(store.verify()?, 2);
        assert_eq!(
            store
                .reconcile_snapshot("TEST", [Ok(replacement)])?
                .unchanged,
            1
        );
        Ok(())
    }

    #[test]
    fn mirror_cursor_transition_rejects_even_an_unchanged_prepared_snapshot() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let store = Store::open(&dir.path().join("registry.redb"))?;
        let old = seed(&store)?;
        let mut comparison = store.register_comparison("TEST")?;
        let prepared = store.prepare_snapshot_diff(
            &mut comparison,
            old.iter().cloned().map(Ok),
            ReconcileMode::SnapshotOnly,
            &mut || true,
        )?;
        assert_eq!(prepared.report.unchanged, 4);
        store.confirm_mirror_base(
            "TEST",
            565865,
            &["aut-num", "route", "inetnum", "as-block"]
                .into_iter()
                .map(String::from)
                .collect(),
        )?;
        let error = store
            .commit_snapshot_diff(
                &comparison,
                prepared,
                ReconcileMode::SnapshotOnly,
                &mut || true,
            )
            .unwrap_err();
        assert!(
            error
                .to_string()
                .contains("source changed during snapshot comparison")
        );
        assert_eq!(store.source_serial("TEST")?, Some(565865));
        assert_eq!(store.verify()?, 5);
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
