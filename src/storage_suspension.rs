//! A private archive distinct from active objects and the public mirror journal.
//! The authority, archive, indexes and audit advance in one transaction.
use super::*;
use crate::authoritative_validation::maintainers;
use std::collections::BTreeSet;

pub(super) const ARCHIVE: TableDefinition<Identity<'static>, &str> =
    TableDefinition::new("suspended_objects_v1");
const MAX_RECORDS: usize = 100_000;
const MAX_BYTES: usize = 128 * 1024 * 1024;

#[derive(Clone, Copy, serde::Deserialize, serde::Serialize)]
#[serde(rename_all = "lowercase")]
pub(crate) enum Action {
    Suspend,
    Reactivate,
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Request {
    pub source: String,
    pub mntner: String,
    pub request_type: Action,
}

#[derive(serde::Serialize)]
pub(crate) struct Report {
    mntner: String,
    source: String,
    request_type: Action,
    pub changed: usize,
    pub skipped: usize,
    pub serial: u64,
}

fn check_identity(id: Identity<'_>, text: &str) -> Result<Object> {
    let object = crate::rpsl::parse_snapshot(text).map_err(anyhow::Error::msg)?;
    ensure!(
        validate_identity(id.0, &object)? == id,
        "suspension identity mismatch"
    );
    Ok(object)
}

pub(super) fn verify(read: &ReadTransaction, cancel: Option<&AtomicBool>) -> Result<()> {
    let archive = match read.open_table(ARCHIVE) {
        Ok(t) => t,
        Err(redb::TableError::TableDoesNotExist(_)) => return Ok(()),
        Err(e) => return Err(e.into()),
    };
    check_capacity(&archive)?;
    let active = super::leaf::read_table(read, OBJECTS)?;
    for row in archive.iter()? {
        maintenance::check_cancelled(cancel)?;
        let (key, text) = row?;
        let id = key.value();
        let _ = check_identity(id, text.value())?;
        ensure!(
            read_serial(read, AUTH_NRTM3_SERIALS, id.0)?.is_some(),
            "orphaned suspended object"
        );
        if id.1 == "mntner" {
            ensure!(active.get(id)?.is_none(), "duplicate suspended maintainer");
        }
    }
    Ok(())
}

// Bound cumulative suspensions as well as individual requests. A sequence
// of small suspensions must never make a single restore exceed the scan or
// materialization budget.
fn check_capacity(archive: &impl ReadableTableMetadata) -> Result<()> {
    ensure!(
        archive.len()? <= MAX_RECORDS as u64 && archive.stats()?.stored_bytes() <= MAX_BYTES as u64,
        "suspension archive limit exceeded"
    );
    Ok(())
}

fn exists(write: &WriteTransaction) -> Result<bool> {
    for table in write.list_tables()? {
        if table.name() == ARCHIVE.name() {
            return Ok(true);
        }
    }
    Ok(false)
}
pub(super) fn check_name(write: &WriteTransaction, id: Identity<'_>) -> Result<()> {
    let (source, class, key) = id;
    if matches!(class, "mntner" | "person" | "role" | "key-cert") && exists(write)? {
        let archive = write.open_table(ARCHIVE)?;
        let reserved = if matches!(class, "person" | "role") {
            archive.get((source, "person", key))?.is_some()
                || archive.get((source, "role", key))?.is_some()
        } else {
            archive.get(id)?.is_some()
        };
        ensure!(!reserved, "identity is suspended");
    }
    Ok(())
}
pub(super) fn check_rebase(write: &WriteTransaction, source: &str) -> Result<()> {
    if exists(write)? {
        let end = format!("{source}\0");
        ensure!(
            write
                .open_table(ARCHIVE)?
                .range((source, "", "")..(end.as_str(), "", ""))?
                .next()
                .transpose()?
                .is_none(),
            "resolve suspended objects before replacing the source"
        );
    }
    Ok(())
}

impl Store {
    pub(crate) fn with_suspension(mut self, hash: Option<String>) -> Self {
        self.suspension_hash = hash.map(zeroize::Zeroizing::new);
        self
    }
    pub(crate) fn suspension_enabled(&self) -> bool {
        self.suspension_hash.is_some()
    }
    pub(crate) fn check_suspension_password(&self, password: &str) -> bool {
        (15..=72).contains(&password.len())
            && !password.trim().is_empty()
            && !password.chars().any(char::is_control)
            && self
                .suspension_hash
                .as_ref()
                .is_some_and(|h| bcrypt::verify(password, h).unwrap_or(false))
    }
    pub(crate) fn change_suspension(
        &self,
        requests: &[Request],
        guard: &OwnedRwLockWriteGuard<()>,
    ) -> Result<Vec<Report>> {
        self.require_write_guard(guard)?;
        ensure!(
            self.suspension_enabled() && (1..=32).contains(&requests.len()),
            "suspension unavailable or invalid batch size"
        );
        let source = canonical_source(&requests[0].source)?;
        let src = source.as_str();
        let mut write = self.db.begin_write()?;
        write.set_durability(Durability::Immediate);
        let mut output = Vec::new();
        let mut admission = None;
        let mut budget = MAX_BYTES;
        let mut records_left = MAX_RECORDS;
        let changes;
        {
            reject_nrtm4_source(&write, src)?;
            ensure!(
                write.open_table(SERIALS)?.get(src)?.is_none(),
                "source is mirrored"
            );
            let mut serials = write.open_table(AUTH_NRTM3_SERIALS)?;
            let mut serial = serials
                .get(src)?
                .context("source has no authoritative baseline")?
                .value();
            let mut records = super::WriteTable::open(&write, OBJECTS)?;
            let mut archive = write.open_table(ARCHIVE)?;
            let mut indexes = WriteIndexes::open(&write)?;
            let mut journal = write.open_table(JOURNAL)?;
            let mut audit = write.open_table(AUTH_AUDIT)?;
            let mut sequence = audit
                .range((src, 0)..=(src, u64::MAX))?
                .next_back()
                .transpose()?
                .map_or(0, |(id, _)| id.value().1);
            let timestamp = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
            for request in requests {
                let name = request.mntner.to_ascii_uppercase();
                ensure!(
                    request.source.eq_ignore_ascii_case(src)
                        && crate::authoritative_validation::valid_name(&name),
                    "invalid suspension target"
                );
                let target = (src, "mntner", name.as_str());
                let restoring = matches!(request.request_type, Action::Reactivate);
                let mut selected = BTreeSet::from([("mntner".to_string(), name.clone())]);
                if restoring {
                    ensure!(
                        archive.get(target)?.is_some() && records.get(target)?.is_none(),
                        "suspended maintainer not found"
                    );
                    let end = format!("{src}\0");
                    for row in archive.range((src, "", "")..(end.as_str(), "", ""))? {
                        let (k, t) = row?;
                        let id = k.value();
                        records_left = records_left
                            .checked_sub(1)
                            .context("suspension record limit")?;
                        let object = check_identity(id, t.value())?;
                        if id.1 != "mntner" && maintainers(&object)?.contains(&name) {
                            selected.insert((id.1.to_string(), id.2.to_string()));
                        }
                    }
                } else {
                    ensure!(
                        records.get(target)?.is_some() && archive.get(target)?.is_none(),
                        "active maintainer not found"
                    );
                    let end = format!("{name}\0");
                    let lo = (src, "mnt-by", name.as_str(), "", "");
                    let hi = (src, "mnt-by", end.as_str(), "", "");
                    for row in indexes.inverse.range(lo..hi)? {
                        records_left = records_left
                            .checked_sub(1)
                            .context("suspension record limit")?;
                        let (key, _) = row?;
                        let (_, _, _, class, pk) = key.value();
                        let id = (src, class, pk);
                        if id == target {
                            continue;
                        }
                        let obj = read_object(&records, src, class, pk)?
                            .context("missing inverse owner record")?;
                        let owners = maintainers(&obj)?;
                        ensure!(owners.contains(&name), "stale owner index");
                        let mut shared = false;
                        for owner in &owners {
                            if owner != &name
                                && records.get((src, "mntner", owner.as_str()))?.is_some()
                            {
                                shared = true;
                                break;
                            }
                        }
                        if !shared {
                            ensure!(
                                class != "mntner",
                                "suspend dependent maintainer explicitly first"
                            );
                            selected.insert((class.to_owned(), pk.to_owned()));
                        }
                    }
                }
                let mut changed = 0;
                let mut skipped = 0;
                for (class, key) in selected {
                    let id = (src, class.as_str(), key.as_str());
                    let object = if restoring {
                        let raw = archive.remove(id)?.context("suspended object missing")?;
                        if records.get(id)?.is_some() {
                            ensure!(class != "mntner", "conflicting maintainer");
                            skipped += 1;
                            continue;
                        }
                        let object = check_identity(id, raw.value())?;
                        self.admit_route(src, &object, &mut admission)?;
                        if class == "key-cert" {
                            key_lifecycle::check_existing(&write, &object)?;
                        }
                        let (updated, invalid) =
                            upsert_object(&mut records, &mut indexes, id, &object)?;
                        ensure!(!updated && invalid == 0, "cannot restore invalid object");
                        object
                    } else {
                        let object = read_object(&records, src, &class, &key)?
                            .context("missing active object")?;
                        ensure!(
                            archive.insert(id, object.text.as_str())?.is_none(),
                            "suspended identity already occupied"
                        );
                        ensure!(
                            delete_object(&mut records, &mut indexes, id)?,
                            "object disappeared"
                        );
                        object
                    };
                    budget = budget
                        .checked_sub(object.text.len())
                        .context("suspension byte limit")?;
                    serial = serial
                        .checked_add(1)
                        .context("publication serial exhausted")?;
                    sequence = sequence.checked_add(1).context("audit serial exhausted")?;
                    let action = if restoring { "reactivate" } else { "suspend" };
                    audit.insert(
                        (src, sequence),
                        (timestamp, class.as_str(), key.as_str(), action),
                    )?;
                    ensure!(
                        journal
                            .insert(
                                (src, serial),
                                (
                                    restoring,
                                    class.as_str(),
                                    key.as_str(),
                                    object.public_text().as_ref()
                                )
                            )?
                            .is_none(),
                        "duplicate local serial"
                    );
                    changed += 1;
                }
                output.push(Report {
                    source: source.clone(),
                    mntner: name,
                    request_type: request.request_type,
                    changed,
                    skipped,
                    serial,
                });
            }
            check_capacity(&archive)?;
            journal.retain_in(
                (src, 0)..=(src, serial.saturating_sub(NRTM3_RETAINED_OPERATIONS)),
                |_, _| false,
            )?;
            serials.insert(src, serial)?;
            changes = indexes.changes;
        }
        self.check_admission(admission)?;
        self.commit_source_write(src, write, changes)?;
        Ok(output)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    const A: &str = "A-MNT";
    const B: &str = "B-MNT";

    fn fixture() -> impl Iterator<Item = Result<Object>> {
        [
            "mntner: A-MNT\nmnt-by: A-MNT\nauth: PGPKEY-12345678\n",
            "mntner: B-MNT\nmnt-by: B-MNT\nauth: PGPKEY-12345678\n",
            "route: 192.0.2.0/24\norigin: AS64496\nmnt-by: A-MNT\n",
            "route: 198.51.100.0/24\norigin: AS64496\nmnt-by: A-MNT, B-MNT\n",
        ]
        .into_iter()
        .map(|s| crate::rpsl::parse(&format!("{s}source: TEST\n")).map_err(anyhow::Error::msg))
    }
    fn request(mntner: &str, request_type: Action) -> Request {
        Request {
            source: "TEST".into(),
            mntner: mntner.into(),
            request_type,
        }
    }
    fn call(store: &Store, batch: &[Request]) -> Result<Vec<Report>> {
        let guard = store.query_gate().clone().try_write_owned()?;
        store.change_suspension(batch, &guard)
    }
    fn seeded(path: &Path) -> Result<Store> {
        let db = Store::open(path)?.with_suspension(Some("unused".into()));
        db.replace_authoritative_source("TEST", fixture(), None)?;
        Ok(db)
    }
    #[test]
    fn multi_owner_order_restore_journal_and_repack() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let orig = tmp.path().join("origin");
        let db = seeded(&orig)?;
        assert_eq!(db.verify()?, 4);
        assert_eq!(call(&db, &[request(A, Action::Suspend)])?[0].changed, 2);
        assert_eq!(db.verify()?, 2);
        assert!(
            db.first("route", "198.51.100.0/24AS64496", &["TEST".into()])?
                .is_some()
        );
        assert!(
            db.replace_authoritative_source("TEST", fixture(), None)
                .is_err()
        );
        assert!(call(&db, &[request(A, Action::Suspend)]).is_err());
        let packed = tmp.path().join("packed");
        db.repack(&packed, 1024 * 1024)?;
        let other = Store::open_existing(&packed)?.with_suspension(Some("unused".into()));
        assert_eq!(call(&other, &[request(B, Action::Suspend)])?[0].changed, 2);
        assert_eq!(other.verify()?, 0);
        assert_eq!(
            call(&other, &[request(A, Action::Reactivate)])?[0].changed,
            3
        );
        assert_eq!(
            call(&other, &[request(B, Action::Reactivate)])?[0].changed,
            1
        );
        assert_eq!(other.verify()?, 4);
        assert_eq!(other.source_local_serial("TEST")?, Some(8));
        let read = other.db.begin_read()?;
        let journal = read.open_table(JOURNAL)?;
        for serial in 1..=8 {
            let row = journal.get(("TEST", serial))?.unwrap();
            assert_eq!(row.value().0, serial > 4);
            assert!(!row.value().3.contains("PGPKEY-12345678"));
        }
        assert_eq!(other.source_history("TEST", 50)?.len(), 8);
        Ok(())
    }
    #[test]
    fn restoration_checks_current_scope_and_requires_a_live_validator() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let db = seeded(&tmp.path().join("store"))?;
        call(&db, &[request(A, Action::Suspend)])?;
        let mut config: crate::config::Config = toml::from_str(
            r#"
            database = "registry.redb"
            listen = "127.0.0.1:0"
            sources = ["TEST"]
            authoritative_sources = ["TEST"]
            max_connections = 8
            io_timeout_seconds = 5
            max_snapshot_bytes = 65536
        "#,
        )?;
        config.authoritative_scope = Some(toml::from_str("prefixes=['192.0.2.0/24']")?);
        let db = db.with_route_policy(crate::route_policy::RoutePolicy::load(&config)?);
        let restore = || [request(A, Action::Reactivate)];
        assert!(
            call(&db, &restore())
                .err()
                .unwrap()
                .to_string()
                .contains("scope")
        );
        config.authoritative_scope = None;
        config.authoritative_rpki_sources.insert("TEST".into());
        let db = db.with_route_policy(crate::route_policy::RoutePolicy::load(&config)?);
        assert!(
            call(&db, &restore())
                .err()
                .unwrap()
                .to_string()
                .contains("RPKI")
        );
        assert_eq!(db.source_local_serial("TEST")?, Some(2));
        assert_eq!(db.verify()?, 2);
        let db = db.with_route_policy(crate::route_policy::RoutePolicy::default());
        assert_eq!(call(&db, &restore())?[0].changed, 2);
        assert_eq!(db.verify()?, 4);
        Ok(())
    }

    #[test]
    fn suspended_identity_reserves_both_contact_classes_and_certificates() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let db = seeded(&tmp.path().join("store"))?;
        let tx = db.db.begin_write()?;
        {
            let mut archive = tx.open_table(ARCHIVE)?;
            for class in ["person", "role", "key-cert"] {
                archive.insert(("TEST", class, class), "reserved")?;
            }
        }
        for target in ["person", "role"] {
            for key in ["person", "role"] {
                assert!(check_name(&tx, ("TEST", target, key)).is_err());
            }
        }
        assert!(check_name(&tx, ("TEST", "key-cert", "key-cert")).is_err());
        check_name(&tx, ("OTHER", "key-cert", "key-cert"))?;
        check_name(&tx, ("TEST", "mntner", "role"))?;
        Ok(())
    }

    #[test]
    fn cross_owned_maintainers_require_explicit_restoration() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let db = Store::open(&tmp.path().join("store"))?.with_suspension(Some("unused".into()));
        let rows = [
            "mntner: A-MNT\nmnt-by: A-MNT\n",
            "mntner: B-MNT\nmnt-by: A-MNT, B-MNT\n",
            "route: 192.0.2.0/24\norigin: AS64496\nmnt-by: B-MNT\n",
        ];
        db.replace_authoritative_source(
            "TEST",
            rows.into_iter().map(|text| {
                crate::rpsl::parse(&format!("{text}source: TEST\n")).map_err(anyhow::Error::msg)
            }),
            None,
        )?;
        assert_eq!(call(&db, &[request(A, Action::Suspend)])?[0].changed, 1);
        assert_eq!(call(&db, &[request(B, Action::Suspend)])?[0].changed, 2);
        assert_eq!(call(&db, &[request(A, Action::Reactivate)])?[0].changed, 1);
        assert_eq!(db.verify()?, 1);
        assert_eq!(call(&db, &[request(B, Action::Reactivate)])?[0].changed, 2);
        assert_eq!(db.verify()?, 3);
        Ok(())
    }

    #[test]
    fn late_failure_reverts_record_indexes_archive_and_serial() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let db = seeded(&tmp.path().join("db"))?;
        assert!(
            call(
                &db,
                &[
                    request(A, Action::Suspend),
                    request("MISSING-MNT", Action::Suspend)
                ]
            )
            .is_err()
        );
        assert_eq!(db.verify()?, 4);
        assert_eq!(db.source_local_serial("TEST")?, Some(0));
        assert!(db.source_history("TEST", 30)?.is_empty());
        assert_eq!(call(&db, &[request(A, Action::Suspend)])?[0].changed, 2);
        let tx = db.db.begin_write()?;
        assert!(check_name(&tx, ("TEST", "mntner", A)).is_err());
        drop(tx);
        let obj = crate::rpsl::parse(
            "route: 192.0.2.0/24\norigin: AS64496\nmnt-by: B-MNT\nsource: TEST\n",
        )
        .unwrap();
        let tx = db.db.begin_write()?;
        {
            let mut objects = WriteTable::open(&tx, OBJECTS)?;
            let mut indexes = WriteIndexes::open(&tx)?;
            upsert_object(
                &mut objects,
                &mut indexes,
                validate_identity("TEST", &obj)?,
                &obj,
            )?;
        }
        tx.commit()?;
        let restore = call(&db, &[request(A, Action::Reactivate)])?;
        assert_eq!((restore[0].changed, restore[0].skipped), (1, 1));
        assert_eq!(db.first("route", &obj.key, &["TEST".into()])?, Some(obj));
        assert_eq!(db.verify()?, 4);
        Ok(())
    }
}
