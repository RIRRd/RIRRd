//! Transactional link validation. Restores advance the local serial and clear
//! journal history. Every ordinary authoritative write appends one audit row.
use super::{
    AUTH_AUDIT, AUTH_NRTM3_SERIALS, JOURNAL, NRTM3_RETAINED_OPERATIONS, OBJECTS, ObjectWriteTable,
    Store, Submission, read_object, read_serial,
};
use crate::{
    accounts::{Access, Binding, Config, digest},
    authoritative::Change,
    maintainer_auth::{AuthBudget, authenticates},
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
    ) -> Result<Binding> {
        let read = self.read_transaction()?;
        let serial = read_serial(&read, AUTH_NRTM3_SERIALS, source)?
            .context("missing authoritative source serial")?;
        let object = read_object(
            &super::leaf::read_table(&read, OBJECTS)?,
            source,
            "mntner",
            maintainer,
        )?
        .context("missing source maintainer")?;
        ensure!(
            authenticates(
                &object,
                std::slice::from_ref(password),
                &mut AuthBudget::default(),
                self.auth_policy(source),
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
            &super::leaf::read_table(&read, OBJECTS)?,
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
        self.apply_http_submission(
            &source,
            Submission::Token {
                changes: vec![change],
                access: &access,
            },
            &mut Default::default(),
        )?
        .into_iter()
        .next()
        .context("no registry result")
    }

    pub(super) fn token_access(&self, token: &str) -> Result<Access> {
        let (config, database) = self.accounts.as_ref().context("account tokens disabled")?;
        Access::open(config, database, token)
    }

    pub(crate) fn apply_token_report_with_guard(
        &self,
        source: &str,
        changes: Vec<Change>,
        token: &str,
        guard: &OwnedRwLockWriteGuard<()>,
    ) -> Result<Vec<&'static str>> {
        self.require_write_guard(guard)?;
        let access = self.token_access(token)?;
        self.apply_http_submission(
            source,
            Submission::Token {
                changes,
                access: &access,
            },
            &mut Default::default(),
        )
    }
}

pub(super) fn verify(
    write: &WriteTransaction,
    records: &ObjectWriteTable<'_>,
    source: &str,
    changes: &[Change],
    access: &Access,
    attempt: &mut crate::authoritative::Attempt,
) -> Result<()> {
    let serial = write
        .open_table(AUTH_NRTM3_SERIALS)?
        .get(source)?
        .context("missing authoritative serial")?
        .value();
    if let Some((maintainer, binding)) = check_binding(records, source, serial, access)? {
        verify_history(
            source,
            maintainer,
            binding,
            serial,
            &write.open_table(JOURNAL)?,
            &write.open_table(AUTH_AUDIT)?,
        )?;
    }
    for (index, change) in changes.iter().enumerate() {
        attempt.at = Some(index);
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
    attempt.at = None;
    Ok(())
}

/// Use the same maintainer identity and uninterrupted history for the editor
/// lookup and the eventual transaction. The caller holds the ACL lock.
fn check_binding<'a>(
    records: &impl super::ObjectLookup,
    source: &str,
    serial: u64,
    access: &'a Access,
) -> Result<Option<(&'a str, &'a Binding)>> {
    let (maintainer, binding) = access.binding(source)?;
    let object =
        read_object(records, source, "mntner", maintainer)?.context("linked maintainer missing")?;
    ensure!(
        digest(&object.text) == binding.digest,
        "linked maintainer changed"
    );
    ensure!(
        serial >= binding.serial,
        "account migration is ahead of source"
    );
    Ok((serial > binding.serial).then_some((maintainer, binding)))
}

fn verify_history(
    source: &str,
    maintainer: &str,
    binding: &Binding,
    serial: u64,
    journal: &impl ReadableTable<super::JournalKey, super::JournalValue>,
    audit: &impl ReadableTable<super::JournalKey, super::AuditValue>,
) -> Result<()> {
    let distance = serial
        .checked_sub(binding.serial)
        .context("account migration is ahead of source")?;
    ensure!(
        distance <= NRTM3_RETAINED_OPERATIONS,
        "account migration has left the journal window"
    );
    if distance > 0 {
        ensure!(
            journal.get((source, binding.serial + 1))?.is_some(),
            "source rebased after account migration"
        );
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
    Ok(())
}

impl Store {
    /// One exact, editable record from a single consistent snapshot.
    pub(crate) fn editor_record(
        &self,
        source: &str,
        class: &str,
        key: &str,
        operation: &str,
        access: &Access,
    ) -> Result<(u64, String)> {
        ensure!(
            matches!(operation, "modify" | "delete") && !matches!(class, "mntner" | "key-cert"),
            "not an editable record"
        );
        access.check(class, operation)?;
        ensure!(
            !key.is_empty() && key.len() <= 512 && !key.chars().any(char::is_control),
            "invalid lookup key"
        );
        let read = self.read_transaction()?;
        let records = super::leaf::read_table(&read, OBJECTS)?;
        let serial =
            read_serial(&read, AUTH_NRTM3_SERIALS, source)?.context("missing source serial")?;
        if let Some((maintainer, binding)) = check_binding(&records, source, serial, access)? {
            verify_history(
                source,
                maintainer,
                binding,
                serial,
                &read.open_table(JOURNAL)?,
                &read.open_table(AUTH_AUDIT)?,
            )?;
        }
        let object = read_object(&records, source, class, key)?.context("unknown object")?;
        ensure!(
            object.text.len() <= 7600
                && object.public_text() == object.text
                && crate::authoritative_validation::maintainers(&object)?
                    .iter()
                    .any(|m| access.authorizes(m)),
            "not editable with this grant"
        );
        access.require_current()?;
        Ok((serial, object.text))
    }
}
