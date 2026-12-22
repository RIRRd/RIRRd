//! Generate a separate, public-only IRR with its own local serials.
//! Offline operation. The raw upstream database is never changed.
use super::*;
use crate::{backup, config::Config, rov_filter::Visibility, rpki};
use serde_json::{Value, json};

pub(super) const MARKER: TableDefinition<&str, &str> = TableDefinition::new("public_projection_v1");
const SYNTHETIC: &str = "RPKI";

pub(crate) fn project(config: &Config, file: &Path, include_rpki: bool) -> Result<Value> {
    let cache = config.database_cache_bytes();
    let input = Store::open_existing_with_cache(&config.database, cache)?
        .with_query_policy(policy::Policy::load(config)?)
        .with_rpki_filter(config.rpki_rov_filter)
        .with_rpki_excluded(config.rpki_excluded_sources.clone());
    ensure!(
        !include_rpki || !config.sources.iter().any(|s| s == SYNTHETIC),
        "RPKI already in source catalog"
    );
    if include_rpki || config.rpki_rov_filter {
        let snapshot =
            rpki::read_snapshot(config.rpki.as_ref().context("RPKI publication required")?)?;
        input.publish_rpki(Some(Arc::new(snapshot)));
    }
    let mut sources = config.sources.clone();
    if include_rpki {
        sources.push(SYNTHETIC.into());
    }
    use sha2::{Digest, Sha256};
    use std::fmt::Write as _;
    let identity_bytes =
        serde_json::to_vec(&(config.database.canonicalize()?, &sources, include_rpki))?;
    let mut identity = String::with_capacity(64);
    for byte in Sha256::digest(identity_bytes) {
        write!(&mut identity, "{byte:02x}")?;
    }

    let mut stage = None;
    let output = if file.try_exists()? {
        ensure!(
            file.symlink_metadata()?.is_file(),
            "projection must be a regular file"
        );
        let output = Store::open_existing_with_cache(file, cache)?;
        let read = output.db.begin_read()?;
        ensure!(
            read.open_table(MARKER)
                .context("refusing to replace a normal registry")?
                .get("input")?
                .is_some_and(|s| s.value() == identity),
            "projection belongs to another database or source catalog"
        );
        output
    } else {
        let tmp = backup::stage_for(file)?;
        let db = Database::builder()
            .set_cache_size(cache)
            .create_file(tmp.as_file().try_clone()?)?;
        stage = Some(tmp);
        Store::initialize(db)?
    };
    let report = refresh(&input, &output, &identity, &sources, include_rpki)?;
    drop(output);
    if let Some(tmp) = stage {
        backup::publish(tmp, file)?;
    }
    Ok(report)
}

struct Changes<'a> {
    objects: ObjectWriteTable<'a>,
    indexes: WriteIndexes<'a>,
    journal: Table<'a, JournalKey, JournalValue>,
    serial: u64,
    additions: u64,
    deletions: u64,
}
impl Changes<'_> {
    fn record(&mut self, id: Identity<'_>, add: bool, text: &str) -> Result<()> {
        let (source, class, key) = id;
        self.serial = self
            .serial
            .checked_add(1)
            .context("projection serial exhausted")?;
        if self.serial > NRTM3_RETAINED_OPERATIONS {
            self.journal
                .remove((source, self.serial - NRTM3_RETAINED_OPERATIONS))?;
        }
        ensure!(
            self.journal
                .insert((source, self.serial), (add, class, key, text))?
                .is_none(),
            "projection serial collision"
        );
        Ok(())
    }
    fn add(&mut self, id: Identity<'_>, text: &str) -> Result<()> {
        let text = crate::rpsl::public_text(text);
        if self.objects.get(id)?.is_some_and(|row| row.value() == text) {
            return Ok(());
        }
        let (source, class, key) = id;
        let obj = Object {
            source: source.into(),
            class: class.into(),
            key: key.into(),
            text: text.into_owned(),
        };
        upsert_object(&mut self.objects, &mut self.indexes, id, &obj)?;
        self.additions += 1;
        self.record(id, true, &obj.text)
    }
    fn remove(&mut self, id: Identity<'_>, text: &str) -> Result<()> {
        ensure!(
            delete_object(&mut self.objects, &mut self.indexes, id)?,
            "missing projected object"
        );
        self.deletions += 1;
        self.record(id, false, text)
    }
}

fn refresh(
    input: &Store,
    output: &Store,
    identity: &str,
    sources: &[String],
    include_rpki: bool,
) -> Result<Value> {
    let view = input.public_query_view()?;
    view.visibility.require_snapshot()?;
    let raw = input.objects_table(&view.transaction)?;
    let old = output.objects_table(&output.db.begin_read()?)?;
    let mut write = output.db.begin_write()?;
    write.set_durability(Durability::Immediate);
    write.open_table(MARKER)?.insert("input", identity)?;
    let mut report = serde_json::Map::new();
    {
        let mut serials = write.open_table(AUTH_NRTM3_SERIALS)?;
        let mut delta = Changes {
            objects: super::WriteTable::open(&write, OBJECTS)?,
            indexes: WriteIndexes::open(&write)?,
            journal: write.open_table(JOURNAL)?,
            serial: 0,
            additions: 0,
            deletions: 0,
        };
        for source in sources {
            let source = source.as_str();
            ensure!(
                read_serial(&output.db.begin_read()?, SERIALS, source)?.is_none(),
                "mirror serial in projection"
            );
            delta.serial = serials.get(source)?.map_or(0, |s| s.value());
            delta.additions = 0;
            delta.deletions = 0;
            let end = format!("{source}\0");
            let range = (source, "", "")..(end.as_str(), "", "");
            let pseudo = if include_rpki && source == SYNTHETIC {
                Some(
                    view.rpki
                        .as_ref()
                        .context("missing validated RPKI publication")?,
                )
            } else {
                None
            };
            // The query budget applies per bounded chunk of this offline
            // scan. Every chunk still pins the same two immutable inputs.
            let mut visibility = Visibility::default();
            let mut scanned = 0u64;
            let mut visible = |id: Identity<'_>| -> Result<bool> {
                // Even 256 higher sources * 129 IPv6 probes * 48 rows
                // fit in the 2,000,000-probe query allowance.
                if scanned.is_multiple_of(48) {
                    visibility = if input.rpki_rov_filter && pseudo.is_none() {
                        Visibility::filtered(view.rpki.clone(), input.rpki_excluded.clone())
                    } else {
                        Visibility::default()
                    };
                    if let Some(p) = &input.query_policy {
                        visibility.1 = Some(Arc::new(policy::Pinned::new(
                            p.clone(),
                            view.transaction.clone(),
                            false,
                            false,
                        )));
                    }
                }
                scanned += 1;
                visibility.object_at(id.0, id.1, id.2)
            };
            for entry in old.range(range.clone())? {
                let (id, text) = entry?;
                let id = id.value();
                let exists = if let Some(snapshot) = pseudo {
                    snapshot.has_pseudo(id.2)?
                } else {
                    raw.get(id)?.is_some()
                };
                if !exists || !visible(id)? {
                    delta.remove(id, text.value())?;
                }
            }
            if let Some(snapshot) = pseudo {
                snapshot.pseudo_routes(|object| {
                    let id = validate_identity(source, &object)?;
                    if visible(id)? {
                        delta.add(id, &object.text)?;
                    }
                    Ok(())
                })?;
            } else {
                for entry in raw.range(range)? {
                    let (id, text) = entry?;
                    let id = id.value();
                    if visible(id)? {
                        delta.add(id, text.value())?;
                    }
                }
            }
            serials.insert(source, delta.serial)?;
            report.insert(
                source.to_owned(),
                json!({"serial":delta.serial,"add":delta.additions,"del":delta.deletions}),
            );
        }
    }
    ensure!(
        view.rpki.as_ref().is_none_or(|s| s.current()),
        "RPKI publication expired before commit"
    );
    write.commit()?;
    Ok(Value::Object(report))
}

#[cfg(test)]
mod tests {
    use super::*;
    fn setup(root: &Path) -> Result<Config> {
        let mut cfg: Config = toml::from_str(
            r#"
            database="input.redb"
            listen="127.0.0.1:19443"
            sources=["LOW","HIGH"]
            max_connections=8
            io_timeout_seconds=5
            max_snapshot_bytes=10485760
            [route_object_preference]
            LOW=1
            HIGH=9
        "#,
        )?;
        cfg.database = root.join("source");
        Ok(cfg)
    }
    fn replace(cfg: &Config, source: &str, items: &[&str]) -> Result<()> {
        let input = Store::open(&cfg.database)?;
        input.replace_source(
            source,
            items.iter().map(|s| {
                crate::rpsl::parse(&format!("{s}\nsource: {source}\n")).map_err(anyhow::Error::msg)
            }),
        )?;
        Ok(())
    }
    #[test]
    fn policy_reveals_and_retracts_only_the_derived_journal() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let mut cfg = setup(dir.path())?;
        let path = dir.path().join("output");
        let low = "route: 192.0.2.0/24\norigin: AS64496";
        let high = "route: 192.0.2.0/25\norigin: AS64497";
        replace(&cfg, "LOW", &[low])?;
        assert_eq!(project(&cfg, &path, false)?["LOW"]["add"], 1);
        assert_eq!(project(&cfg, &path, false)?["LOW"]["serial"], 1);
        replace(&cfg, "HIGH", &[high])?;
        let change = project(&cfg, &path, false)?;
        assert_eq!(change["LOW"]["del"], 1);
        assert_eq!(change["HIGH"]["add"], 1);
        replace(&cfg, "HIGH", &[])?;
        assert_eq!(project(&cfg, &path, false)?["LOW"]["add"], 1);
        cfg.query_scope = Some(toml::from_str("prefixes=['192.0.2.128/25']")?);
        assert_eq!(project(&cfg, &path, false)?["LOW"]["del"], 1);
        let public = Store::open_existing(&path)?;
        assert_eq!(public.verify()?, 0);
        let (_, events) = public.nrtm3_journal("LOW", 1, None, 10, 5000)?.unwrap();
        assert_eq!(
            events.into_iter().map(|e| e.kind).collect::<Vec<_>>(),
            [Kind::Add, Kind::Delete, Kind::Add, Kind::Delete]
        );
        let raw = Store::open_existing(&cfg.database)?;
        assert_eq!(raw.verify()?, 1);
        assert_eq!(raw.nrtm3_journal_bounds("LOW")?, None);
        let repack = dir.path().join("repacked");
        public.repack(&repack, 64 * 1024 * 1024)?;
        assert_eq!(public.publication("LOW", false)?.serial, 4);
        assert!(!public.publication("LOW", false)?.empty_projection);
        assert!(public.publication("LOW", true).is_err());
        drop(public);
        drop(raw);
        let report = project(&cfg, &repack, false)?;
        assert_eq!(report["LOW"]["serial"], 4);
        assert_eq!(report["LOW"]["add"], 0);
        assert_eq!(report["LOW"]["del"], 0);
        let other = dir.path().join("other");
        drop(Store::open(&other)?);
        assert!(project(&cfg, &other, false).is_err());
        cfg.sources.reverse();
        assert!(project(&cfg, &path, false).is_err());
        Ok(())
    }

    #[test]
    fn projection_masks_auth_and_tracks_roa_withdrawals_and_max_lengths() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let mut cfg = setup(dir.path())?;
        let file = dir.path().join("output");
        replace(
            &cfg,
            "LOW",
            &[
                "route: 192.0.2.0/24\norigin: AS64496",
                "mntner: TEST-MNT\nauth: BCRYPT-PW secret",
            ],
        )?;
        cfg.rpki_rov_filter = true;
        let mut rc: rpki::Config = toml::from_str("export='test'")?;
        let vrps = dir.path().join("vrps");
        rc.export = vrps.clone();
        cfg.rpki = Some(rc);
        let data = |asn| {
            json!({"metadata":{"generated":SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs()},
            "roas":[{"prefix":"192.0.2.0/24","asn":asn,"maxLength":24,"ta":"test"},
             {"prefix":"192.0.2.0/24","asn":asn,"maxLength":26,"ta":"test"},
             {"prefix":"2001:db8::/32","asn":64498,"maxLength":48,"ta":"test"}]})
        };
        std::fs::write(&vrps, data(64496).to_string())?;
        let result = project(&cfg, &file, true)?;
        assert_eq!(result["LOW"]["add"], 2);
        assert_eq!(result[SYNTHETIC]["add"], 2);
        {
            let public = Store::open_existing(&file)?;
            assert_eq!(public.verify()?, 4);
            let route = public
                .first("route", "192.0.2.0/24AS64496", &[SYNTHETIC.into()])?
                .unwrap();
            assert!(route.text.contains("/ML24") && route.text.contains("/ML26"));
            let (_, changes) = public.nrtm3_journal("LOW", 1, None, 8, 5000)?.unwrap();
            assert!(changes.iter().all(|e| !e.object.text.contains("secret")));
        }
        std::fs::write(&vrps, data(64497).to_string())?;
        let result = project(&cfg, &file, true)?;
        assert_eq!(result[SYNTHETIC]["del"], 1);
        assert_eq!(result[SYNTHETIC]["add"], 1);
        assert_eq!(result["LOW"]["del"], 1);
        std::fs::write(&vrps, "{}")?;
        assert!(project(&cfg, &file, true).is_err());
        assert_eq!(Store::open_existing(&file)?.verify()?, 3);
        Ok(())
    }
    #[test]
    fn publication_distinguishes_initially_empty_from_retracted_sources() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let mut cfg = setup(dir.path())?;
        cfg.sources = vec!["RIPE".into(), "OTHER".into()];
        cfg.route_object_preference.clear();
        let raw = format!(
            "as-set: AS-LARGE\nremarks: {}\nsource: RIPE\n",
            "R".repeat(130000)
        );
        Store::open(&cfg.database)?
            .replace_source("RIPE", [Ok(crate::rpsl::parse_snapshot(&raw).unwrap())])?;
        let path = dir.path().join("public");
        project(&cfg, &path, false)?;
        let public = Store::open_existing(&path)?;
        assert!(public.publication("OTHER", false)?.empty_projection);
        let view = public.publication("RIPE", false)?;
        assert!(!view.empty_projection);
        let mut seen = 0;
        view.snapshot(|text| {
            assert_eq!(text, raw);
            seen += 1;
            Ok(())
        })?;
        assert_eq!(seen, 1);
        Ok(())
    }
}
