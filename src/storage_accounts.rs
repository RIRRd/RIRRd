//! Transactional link validation. Restores advance the local serial and clear
//! journal history. Every ordinary authoritative write appends one audit row.
use super::{
    AUTH_AUDIT, AUTH_NRTM3_SERIALS, JOURNAL, NRTM3_RETAINED_OPERATIONS, OBJECTS, ObjectWriteTable,
    Store, Submission, read_object, read_serial,
};
use crate::{
    accounts::{Access, Binding, Config, digest},
    authoritative::Change,
    maintainer_auth::{AuthBudget, authenticates_existing},
};
use anyhow::{Context, Result, ensure};
use redb::{ReadableTable, WriteTransaction};
use std::path::Path;
use tokio::sync::OwnedRwLockWriteGuard;

impl Store {
    pub(crate) fn with_accounts(mut self, config: Option<Config>, database: &Path) -> Self {
        self.accounts = config.map(|c| (c, database.to_path_buf()));
        self
    }

    pub(crate) fn accounts_enabled(&self) -> bool {
        self.accounts.is_some()
    }

    /// Admin migration and the private account portal prove control against an existing
    /// registry. No ACL, password or synthetic auth marker enters the database.
    pub(crate) fn account_binding(
        &self,
        source: &str,
        maintainer: &str,
        password: &String,
        legacy_md5: bool,
    ) -> Result<Binding> {
        let read = self.read_transaction()?;
        let serial = read_serial(&read, AUTH_NRTM3_SERIALS, source)?
            .context("missing authoritative source serial")?;
        let object = read_object(&read.open_table(OBJECTS)?, source, "mntner", maintainer)?
            .context("missing source maintainer")?;
        ensure!(
            authenticates_existing(
                &object,
                std::slice::from_ref(password),
                &mut AuthBudget::default(),
                legacy_md5
            )?,
            "maintainer password proof failed"
        );
        Ok(Binding {
            serial,
            digest: digest(&object.text),
        })
    }

    pub(crate) fn portal_serial(&self, object: &crate::rpsl::Object, action: &str) -> Result<u64> {
        let read = self.read_transaction()?;
        let current = read_object(
            &read.open_table(OBJECTS)?,
            &object.source,
            &object.class,
            &object.key,
        )?;
        match action {
            "create" => ensure!(current.is_none(), "object already exists"),
            "modify" => ensure!(current.is_some(), "missing object"),
            "delete" => ensure!(
                current.is_some_and(|old| old.text.trim() == object.text.trim()),
                "delete requires current object"
            ),
            _ => anyhow::bail!("unknown operation"),
        }
        read_serial(&read, AUTH_NRTM3_SERIALS, &object.source)?.context("missing serial")
    }

    pub(crate) fn portal_apply(
        &self,
        change: Change,
        access: Access,
        action: &str,
        serial: u64,
    ) -> Result<&'static str> {
        // An HTTP token writer may already hold this gate while waiting for the
        // ACL lock. Never wait on the gate while the portal owns that lock.
        let guard = self
            .query_gate()
            .clone()
            .try_write_owned()
            .context("registry busy")?;
        self.require_write_guard(&guard)?;
        ensure!(
            self.portal_serial(change.object(), action)? == serial,
            "registry changed since signing"
        );
        let source = change.object().source.clone();
        self.apply_authoritative_report_inner(
            &source,
            Submission::Token {
                changes: vec![change],
                access: &access,
            },
        )?
        .into_iter()
        .next()
        .context("no registry result")
    }

    pub(crate) fn apply_token_report_with_guard(
        &self,
        source: &str,
        changes: Vec<Change>,
        token: &str,
        guard: &OwnedRwLockWriteGuard<()>,
    ) -> Result<Vec<&'static str>> {
        self.require_write_guard(guard)?;
        let (config, database) = self.accounts.as_ref().context("account tokens disabled")?;
        let access = Access::open(config, database, token)?;
        self.apply_authoritative_report_inner(
            source,
            Submission::Token {
                changes,
                access: &access,
            },
        )
    }
}

pub(super) fn verify(
    write: &WriteTransaction,
    records: &ObjectWriteTable<'_>,
    source: &str,
    changes: &[Change],
    access: &Access,
) -> Result<()> {
    let (maintainer, binding) = access.binding(source)?;
    let object =
        read_object(records, source, "mntner", maintainer)?.context("linked maintainer missing")?;
    ensure!(
        digest(&object.text) == binding.digest,
        "linked maintainer changed"
    );
    let serial = write
        .open_table(AUTH_NRTM3_SERIALS)?
        .get(source)?
        .context("missing authoritative serial")?
        .value();
    let distance = serial
        .checked_sub(binding.serial)
        .context("account migration is ahead of source")?;
    ensure!(
        distance <= NRTM3_RETAINED_OPERATIONS,
        "account migration has left the journal window"
    );
    if distance > 0 {
        ensure!(
            write
                .open_table(JOURNAL)?
                .get((source, binding.serial + 1))?
                .is_some(),
            "source rebased after account migration"
        );
        let audit = write.open_table(AUTH_AUDIT)?;
        let mut history = audit.range((source, 0)..=(source, u64::MAX))?.rev();
        for _ in 0..distance {
            let (_, entry) = history
                .next()
                .transpose()?
                .context("incomplete migration audit history")?;
            let (_, class, key, _) = entry.value();
            ensure!(
                class != "mntner" || key != maintainer,
                "maintainer superseded after account migration"
            );
        }
    }
    for change in changes {
        let object = change.object();
        let operation = match change {
            Change::Delete(_) => "delete",
            Change::Upsert(_)
                if records
                    .get((source, object.class.as_str(), object.key.as_str()))?
                    .is_some() =>
            {
                "modify"
            }
            Change::Upsert(_) => "create",
        };
        access.check(&object.class, operation)?;
    }
    Ok(())
}
