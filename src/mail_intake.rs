//! Unattended local Maildir intake and durable notifications. All accepted
//! writes use the normal authoritative transaction and its query gate.
use anyhow::{Context, Result, ensure};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeSet,
    fs,
    path::PathBuf,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use tokio::sync::watch;
use zeroize::Zeroizing;

use crate::{
    authoritative::{Change, MAX_CHANGES},
    config::Config,
    delivery::mailbox,
    offline_mail::Message,
    signed_update::Delegation,
    storage::Store,
};

mod files;
mod parse;
mod transfer;

#[derive(Clone, clap::Args)]
#[group(id = "mail_intake", multiple = true)]
pub(crate) struct Options {
    /// Private Maildir root with existing new, cur and tmp directories.
    #[arg(long)]
    pub(crate) mail_inbox: Option<PathBuf>,
    /// Private notification outbox. Required with any mail options.
    #[arg(long)]
    pub(crate) mail_outbox: Option<PathBuf>,
    /// One physical authoritative source to process.
    #[arg(long)]
    pub(crate) mail_source: Option<String>,
    /// Exact address of the dedicated inbound mailbox.
    #[arg(long)]
    pub(crate) mail_recipient: Option<String>,
    /// Also allow bounded text/plain password submissions on this mailbox.
    #[arg(long)]
    pub(crate) mail_allow_passwords: bool,
    /// Maximum input files per polling cycle, 1 to 128. Default 32.
    #[arg(long)]
    pub(crate) mail_limit: Option<usize>,
    /// Confirm one address for prior-object notify fields. Repeat as needed.
    #[arg(long)]
    pub(crate) mail_verified_contact: Vec<String>,
}

pub(crate) fn check(config: &Config, options: &Options) -> Result<()> {
    let source = options
        .mail_source
        .as_ref()
        .context("mail requires --mail-source")?;
    ensure!(
        config.authoritative_sources.contains(source),
        "mail source must be authoritative"
    );
    let outbox = options
        .mail_outbox
        .as_ref()
        .context("mail requires --mail-outbox")?;
    crate::delivery::check_directory(outbox)?;
    ensure!(
        options.mail_verified_contact.len() <= 64
            && options.mail_verified_contact.iter().all(|a| mailbox(a)),
        "invalid verified contact list"
    );
    ensure!(
        (1..=128).contains(&options.mail_limit.unwrap_or(32)),
        "invalid mail processing limit"
    );
    match (&options.mail_inbox, &options.mail_recipient) {
        (Some(root), Some(recipient)) => {
            ensure!(
                mailbox(recipient)
                    && (options.mail_allow_passwords
                        || config
                            .signed_cli_delegations
                            .iter()
                            .any(|g| g.permits_mail(source, recipient))),
                "mail requires a configured signing delegation or explicit password opt-in"
            );
            files::check(root, outbox)?;
        }
        (None, None) => ensure!(
            config.http_authoritative_updates && !options.mail_allow_passwords,
            "mail outbox alone requires HTTP updates"
        ),
        _ => anyhow::bail!("mail intake requires both --mail-inbox and --mail-recipient"),
    }
    Ok(())
}

// RFC 5321 section 2.4. Only the destination domain is case-insensitive.
// An operator's confirmation of one mailbox must never authorize another.
pub(crate) fn mailbox_key(address: &str) -> String {
    match address.rsplit_once('@') {
        Some((local, domain)) => format!("{local}@{}", domain.to_ascii_lowercase()),
        None => address.to_owned(),
    }
}

pub(crate) struct Settings {
    pub(crate) source: String,
    pub(crate) grants: Vec<Delegation>,
    pub(crate) max_object: usize,
    pub(crate) outbox: PathBuf,
    pub(crate) verified: BTreeSet<String>,
    inbox: Option<PathBuf>,
    recipient: Option<String>,
    allow_passwords: bool,
    limit: usize,
    pub(crate) dirty: AtomicBool,
}

impl Settings {
    fn load(config: &Config, options: Options) -> Result<Self> {
        check(config, &options)?;
        let source = options.mail_source.context("missing mail source")?;
        let grants = config
            .signed_cli_delegations
            .iter()
            .filter(|g| g.source == source)
            .cloned()
            .collect();
        Ok(Self {
            source,
            grants,
            max_object: config
                .max_snapshot_bytes
                .min(crate::rpsl::MAX_OBJECT_BYTES as u64) as usize,
            outbox: options
                .mail_outbox
                .context("missing outbox")?
                .canonicalize()?,
            verified: options
                .mail_verified_contact
                .iter()
                .map(|a| mailbox_key(a))
                .collect(),
            inbox: options.mail_inbox.map(fs::canonicalize).transpose()?,
            recipient: options.mail_recipient,
            allow_passwords: options.mail_allow_passwords,
            limit: options.mail_limit.unwrap_or(32),
            dirty: AtomicBool::new(true),
        })
    }
}

pub(crate) fn now() -> Result<u64> {
    Ok(SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs())
}
fn digest(data: impl AsRef<[u8]>) -> String {
    URL_SAFE_NO_PAD.encode(Sha256::digest(data))
}
pub(crate) fn valid_id(id: &str) -> bool {
    id.len() == 44
        && id.starts_with(['s', 'p', 'h'])
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
}

pub(crate) struct Envelope {
    pub(crate) id: String,
    pub(crate) signed_sender: Option<String>,
    pub(crate) deadline: u64,
}
impl Envelope {
    pub(crate) fn http() -> Result<Self> {
        let mut seed = [0u8; 32];
        getrandom::fill(&mut seed).map_err(|_| anyhow::anyhow!("OS randomness unavailable"))?;
        Ok(Self {
            id: format!("h{}", digest(seed)),
            signed_sender: None,
            deadline: now()? + 86_400,
        })
    }
}
pub(crate) enum Payload {
    Signed(Box<Message>),
    Password {
        changes: Vec<Change>,
        secrets: Zeroizing<Vec<String>>,
    },
}
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Outcome {
    Accepted,
    Rejected,
    Replay,
    Deferred,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Batch {
    pub(crate) recipients: Vec<String>,
    pub(crate) serial: u64,
    pub(crate) created: usize,
    pub(crate) modified: usize,
    pub(crate) deleted: usize,
}
impl Batch {
    pub(crate) fn parse(raw: &str) -> Result<Self> {
        ensure!(raw.len() <= 32768, "oversized mail plan");
        let batch: Self =
            serde_json::from_str(raw).map_err(|_| anyhow::anyhow!("invalid mail plan"))?;
        batch.validate()?;
        Ok(batch)
    }
    pub(crate) fn validate(&self) -> Result<()> {
        ensure!(
            self.serial > 0
                && (1..=64).contains(&self.recipients.len())
                && self.recipients.iter().all(|a| mailbox(a))
                && (1..=MAX_CHANGES).contains(
                    &self
                        .created
                        .saturating_add(self.modified)
                        .saturating_add(self.deleted)
                ),
            "invalid mail plan"
        );
        Ok(())
    }
    fn enqueue(&self, settings: &Settings, id: &str, deadline: u64) -> Result<()> {
        let source = &settings.source;
        let text = format!(
            "An authenticated registry update was committed.\nSource {source}\nLast serial {}\nCreated {}\nModified {}\nDeleted {}\n",
            self.serial, self.created, self.modified, self.deleted
        );
        for address in &self.recipients {
            let key = digest(format!("rirrd-accepted-v1\n{source}\n{id}\n{address}"));
            crate::delivery::enqueue(
                &settings.outbox,
                &key,
                address,
                "RIRRd update accepted",
                &text,
                deadline,
            )?;
        }
        Ok(())
    }
}

pub(crate) fn denied(settings: &Settings, address: &str) -> Result<()> {
    let source = &settings.source;
    let hour = now()? / 3600;
    let key = digest(format!(
        "rirrd-denial-v1\n{source}\n{hour}\n{}",
        mailbox_key(address)
    ));
    let body = format!(
        "A registry update failed maintainer authentication.\nSource {source}\nAdditional failures this hour are suppressed.\n"
    );
    crate::delivery::enqueue(
        &settings.outbox,
        &key,
        address,
        "RIRRd authorization failed",
        &body,
        (hour + 24) * 3600,
    )
}

async fn drain(store: &Arc<Store>, settings: &Arc<Settings>, cleanup: bool) -> Result<()> {
    if !settings.dirty.swap(false, Ordering::AcqRel) && !cleanup {
        return Ok(());
    }
    let s = settings.clone();
    let db = store.clone();
    let (processed, again, deferred) = tokio::task::spawn_blocking(move || -> Result<_> {
        let pending = db.pending_mail(&s.source, s.limit)?;
        let again = pending.len() == s.limit;
        let mut processed = Vec::new();
        let mut deferred = false;
        for (id, deadline, batch) in pending {
            if deadline <= now()? || batch.enqueue(&s, &id, deadline).is_ok() {
                processed.push((id, deadline));
            } else {
                deferred = true;
            }
        }
        Ok((processed, again, deferred))
    })
    .await??;
    if again || deferred {
        settings.dirty.store(true, Ordering::Release);
    }
    if deferred {
        tracing::warn!("Mail outbox deferred one or more committed batches");
    }
    if !processed.is_empty() || cleanup {
        let gate = store.query_gate().clone().write_owned().await;
        let db = store.clone();
        let source = settings.source.clone();
        tokio::task::spawn_blocking(move || {
            db.acknowledge_mail(&source, processed, cleanup, &gate)
        })
        .await??;
    }
    Ok(())
}

/// Acquire all needed settings before spawning. No copy of the global config
/// or second registry handle is held by the mail worker.
pub(crate) fn serve(
    config: &Config,
    store: Arc<Store>,
    options: Options,
    mut stopped: watch::Receiver<bool>,
) -> impl Future<Output = Result<()>> + Send + 'static + use<> {
    let setup = Settings::load(config, options).and_then(|settings| {
        let settings = Arc::new(settings);
        let lock = settings.inbox.as_deref().map(files::lock).transpose()?;
        store
            .mail
            .set(settings.clone())
            .map_err(|_| anyhow::anyhow!("mail worker already active"))?;
        Ok((settings, lock))
    });
    async move {
        let (settings, _lock) = setup?;
        let mut cleanup = Instant::now();
        while !*stopped.borrow() {
            let due = Instant::now() >= cleanup;
            if let Err(_error) = drain(&store, &settings, due).await {
                settings.dirty.store(true, Ordering::Release);
                tracing::warn!("Mail outbox recovery deferred");
            } else if due {
                cleanup = Instant::now() + Duration::from_secs(900);
            }
            if settings.inbox.is_some()
                && files::process(&store, &settings, &stopped).await.is_err()
            {
                tracing::warn!("Mail intake deferred due to local storage failure");
            }
            tokio::select! {
                _=stopped.changed()=>break,
                _=tokio::time::sleep(Duration::from_secs(2))=>{}
            }
        }
        Ok(())
    }
}
