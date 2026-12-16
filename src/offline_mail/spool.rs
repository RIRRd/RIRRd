//! An operator-only file spool. No SMTP client or automatic forwarding.
//! Stage before committing and publish only after a successful database commit.
use anyhow::{Context, Result, ensure};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeSet,
    fs,
    io::Write,
    path::{Path, PathBuf},
};

use super::{Message, mailbox};
use crate::{
    authoritative::{Change, Denial},
    authoritative_validation::{maintainers, notice_addresses},
    rpsl::Object,
};

pub(crate) struct Notice {
    directory: PathBuf,
    digest: String,
    submitter: String,
    serial: u64,
}

impl Message {
    pub(crate) fn notice(&self, directory: &Path, serial: u64) -> Result<Notice> {
        let meta = directory.symlink_metadata()?;
        ensure!(meta.is_dir(), "expected a private spool directory");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            ensure!(
                meta.permissions().mode() & 0o077 == 0,
                "spool directory must be private"
            );
        }
        Ok(Notice {
            directory: directory.canonicalize()?,
            digest: URL_SAFE_NO_PAD.encode(Sha256::digest(&self.document)),
            submitter: self.from.clone(),
            serial,
        })
    }
}

#[derive(Serialize)]
struct Report<'a> {
    version: u8,
    request: &'a str,
    source: &'a str,
    class: &'a str,
    action: &'static str,
    status: &'static str,
    base_serial: u64,
    submitter: &'a str,
    notifications: BTreeSet<String>,
}

impl Notice {
    pub(crate) fn stage(
        self,
        change: &Change,
        error: Option<&anyhow::Error>,
        lookup: impl Fn(&str, &str) -> Result<Option<Object>>,
    ) -> Result<Staged> {
        let proposed = change.object();
        let prior = lookup(&proposed.class, &proposed.key)?;
        let action = match change {
            Change::Delete(_) => "delete",
            _ if prior.is_some() => "modify",
            _ => "create",
        };
        let mut recipients = BTreeSet::new();
        let mut add = |object: &Object, field: &str| -> Result<()> {
            for address in notice_addresses(object, field)? {
                ensure!(mailbox(&address), "unsupported notification address");
                if !address.eq_ignore_ascii_case(&self.submitter) {
                    recipients.insert(address);
                }
                ensure!(
                    recipients.len() <= 64,
                    "notification recipient limit exceeded"
                );
            }
            Ok(())
        };
        let (status, owners, field) = if let Some(error) = error {
            if let Some(denial) = error.downcast_ref::<Denial>() {
                ("authorization_failed", denial.maintainers.clone(), "upd-to")
            } else {
                ("rejected", Vec::new(), "")
            }
        } else {
            if let Some(old) = &prior {
                add(old, "notify")?;
            }
            (
                "accepted",
                maintainers(prior.as_ref().unwrap_or(proposed))?,
                "mnt-nfy",
            )
        };
        for owner in owners {
            if let Some(record) = lookup("mntner", &owner)? {
                add(&record, field)?;
            }
        }
        let report = Report {
            version: 1,
            request: &self.digest,
            source: &proposed.source,
            class: &proposed.class,
            action,
            status,
            base_serial: self.serial,
            submitter: &self.submitter,
            notifications: recipients,
        };
        let pending = self.directory.join(format!("{}.pending", self.digest));
        let final_path = self.directory.join(format!("{}.json", self.digest));
        ensure!(!final_path.try_exists()?, "mail report already exists");
        let mut tmp = tempfile::NamedTempFile::new_in(&self.directory)?;
        serde_json::to_writer(&mut tmp, &report)?;
        tmp.write_all(b"\n")?;
        tmp.as_file().sync_all()?;
        tmp.persist_noclobber(&pending)
            .context("staging signed mail report")?;
        let staged = Staged {
            pending,
            final_path,
            preserve: false,
        };
        sync_directory(&self.directory)?;
        Ok(staged)
    }
}

#[cfg(unix)]
fn sync_directory(dir: &Path) -> Result<()> {
    fs::File::open(dir)?.sync_all()?;
    Ok(())
}
#[cfg(not(unix))]
fn sync_directory(_dir: &Path) -> Result<()> {
    Ok(())
}

pub(crate) struct Staged {
    pending: PathBuf,
    final_path: PathBuf,
    preserve: bool,
}

impl Staged {
    /// Keep the pending report for operator reconciliation if commit outcome
    /// is uncertain or the process exits between commit and publication.
    pub(crate) fn preserve_for_commit(&mut self) {
        self.preserve = true;
    }

    pub(crate) fn publish(mut self) -> Result<()> {
        // Link in the same directory, with no overwrite of an existing batch.
        fs::hard_link(&self.pending, &self.final_path)?;
        let dir = self
            .final_path
            .parent()
            .context("missing spool directory")?;
        sync_directory(dir)?;
        fs::remove_file(&self.pending)?;
        self.preserve = true;
        sync_directory(dir)?;
        Ok(())
    }
}
impl Drop for Staged {
    fn drop(&mut self) {
        if !self.preserve {
            let _ = fs::remove_file(&self.pending);
        }
    }
}
