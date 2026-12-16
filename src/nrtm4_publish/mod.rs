//! Opt-in, offline downstream publication. The private checkpoint doubles as
//! a write-ahead record for the atomic public notification replacement.

mod files;
#[cfg(test)]
mod tests;
mod writer;

use std::{
    collections::BTreeMap,
    path::PathBuf,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use anyhow::{Context, Result, ensure};
use p256::pkcs8::{EncodePublicKey, LineEnding};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use time::{OffsetDateTime, format_description::well_known::Rfc3339};

use crate::{
    config::Config,
    nrtm4::{self, Notification},
    nrtm4_state::{self, CommittedState, Trust},
    storage::Store,
};

use files::Repo;
use writer::Writer;

const DAY: u64 = 86_400;
// A fresh local bootstrap is limited to 64 files. The remote client accepts
// up to 512, including the snapshot. Expiry never breaks the bootstrap chain.
const MAX_TAIL: usize = 63;
const MAX_DELTAS: usize = 511;

#[derive(clap::Args)]
pub(crate) struct Options {
    #[arg(long)]
    source: String,
    /// Existing dedicated private root. Serve only its public subdirectory.
    #[arg(long)]
    directory: PathBuf,
    /// Owner-only P-256 PKCS#8 PEM outside the publication root.
    #[arg(long)]
    private_key: PathBuf,
    /// Announce the next P-256 SPKI PEM. Its private key is not required yet.
    #[arg(long, conflicts_with = "withdraw_next_key")]
    next_public_key: Option<PathBuf>,
    /// Cancel a pending successor announcement.
    #[arg(long)]
    withdraw_next_key: bool,
    /// Rebuild a lagging snapshot even before its interval expires.
    #[arg(long)]
    refresh_snapshot: bool,
    /// Force a new session after a rebase, restore, or damaged data file.
    #[arg(long)]
    new_session: bool,
    #[arg(long, default_value_t = 14400, value_parser = clap::value_parser!(u64).range(3600..=86400))]
    snapshot_interval_seconds: u64,
}

pub(crate) fn run(config: &Config, options: Options) -> Result<Value> {
    ensure!(
        config.sources.contains(&options.source),
        "source is not configured"
    );
    ensure!(
        !config.nrtm4_sync.contains_key(&options.source)
            && config
                .nrtm3_sync
                .get(&options.source)
                .is_none_or(|m| m.object_class_filter.is_empty()),
        "publication requires a local authority or unfiltered NRTMv3 source"
    );
    ensure!(
        !config
            .database
            .canonicalize()?
            .starts_with(options.directory.canonicalize()?),
        "keep the database outside the publication root"
    );
    let store = Store::open_existing_with_cache(&config.database, config.database_cache_bytes())?;
    let publisher = Publisher {
        options: &options,
        local: config.authoritative_sources.contains(&options.source),
        limit: config.max_snapshot_bytes,
    };
    publisher.publish(&store, SystemTime::now())
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Metadata {
    created: u64,
    bytes: u64,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct State {
    serial: u64,
    anchor: Option<[u8; 32]>,
    local: bool,
    nanos: u64,
    trust: CommittedState,
    compact: String,
    previous_hash: Option<[u8; 32]>,
    files: BTreeMap<String, Metadata>,
    retired: BTreeMap<String, u64>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Checkpoint<T> {
    state: T,
    sha256: [u8; 32],
}

impl State {
    fn checksum(&self) -> Result<[u8; 32]> {
        Ok(Sha256::digest(serde_json::to_vec(self)?).into())
    }

    fn encode(&self) -> Result<Vec<u8>> {
        Ok(serde_json::to_vec(&Checkpoint {
            state: self,
            sha256: self.checksum()?,
        })?)
    }

    fn decode(bytes: &[u8]) -> Result<Self> {
        let checkpoint: Checkpoint<Self> = serde_json::from_slice(bytes)?;
        ensure!(
            checkpoint.state.checksum()? == checkpoint.sha256,
            "damaged publisher state"
        );
        Ok(checkpoint.state)
    }

    fn at(&self) -> Result<SystemTime> {
        UNIX_EPOCH
            .checked_add(Duration::from_nanos(self.nanos))
            .context("invalid publisher time")
    }
}

struct Previous {
    state: State,
    notification: Notification,
}

impl Previous {
    fn load(repo: &Repo, source: &str, local: bool, reset: bool) -> Result<Option<Self>> {
        let visible = repo.read_unf()?;
        let Some(bytes) = repo.read_state()? else {
            ensure!(
                visible.is_none(),
                "public notification exists without private state"
            );
            return Ok(None);
        };
        let state = State::decode(&bytes)?;
        ensure!(
            state.trust.source == source && state.local == local,
            "publisher root belongs to another source or mode"
        );
        let signed = state.compact.as_bytes();
        // Verify an expired local checkpoint at its original publication time.
        // External clients still enforce their normal 24-hour freshness limit.
        let replay = nrtm4_state::plan(Trust::Established(&state.trust), signed, state.at()?)?;
        ensure!(
            replay.next_state == state.trust,
            "publisher checkpoint differs from its signed notification"
        );
        let notification = replay.notification;
        ensure!(
            files::references(&notification).all(|r| state.files.contains_key(&r.url)),
            "incomplete publication file metadata"
        );
        if !reset {
            repo.verify(&notification)
                .context("damaged publication, inspect it before using --new-session")?;
            if visible.as_deref() != Some(signed) {
                ensure!(
                    visible.as_ref().is_none_or(
                        |bytes| Some(Sha256::digest(bytes).into()) == state.previous_hash
                    ),
                    "unexpected public notification, investigate a possible rollback"
                );
                // A power loss after checkpoint rename can leave the previous
                // notification visible. Complete that exact commit first.
                repo.expose(&state.compact)?;
            }
        }
        Ok(Some(Self {
            state,
            notification,
        }))
    }
}

struct Pending {
    state: State,
    remove: Vec<PathBuf>,
    report: Value,
}

struct Publisher<'a> {
    options: &'a Options,
    local: bool,
    limit: u64,
}

impl Publisher<'_> {
    fn publish(&self, store: &Store, now: SystemTime) -> Result<Value> {
        let signer = writer::signing_key(&self.options.private_key, &self.options.directory)?;
        let repo = Repo::open(&self.options.directory)?;
        let pending = self.prepare(store, &repo, &signer, now)?;
        // All immutable data and its directory are durable before this point.
        repo.commit(&pending.state.encode()?)?;
        repo.expose(&pending.state.compact)
            .context("publication checkpoint ready, rerun to finish notification")?;
        repo.prune(pending.remove)
            .context("published, but old-file cleanup failed")?;
        Ok(pending.report)
    }

    fn prepare(
        &self,
        store: &Store,
        repo: &Repo,
        signer: &p256::ecdsa::SigningKey,
        now: SystemTime,
    ) -> Result<Pending> {
        let opts = self.options;
        let source = opts.source.as_str();
        let view = store.publication(source, self.local)?;
        let previous = Previous::load(repo, source, self.local, opts.new_session)?;
        let prior = previous.as_ref();
        let public = signer.verifying_key().to_public_key_pem(LineEnding::LF)?;
        let mut nanos = u64::try_from(now.duration_since(UNIX_EPOCH)?.as_nanos())?;
        let mut next_key = opts
            .next_public_key
            .as_deref()
            .map(writer::successor)
            .transpose()?;
        if let Some(old) = prior {
            ensure!(nanos >= old.state.nanos, "publisher clock moved backwards");
            if nanos == old.state.nanos {
                nanos = nanos.checked_add(1).context("timestamp overflow")?;
            }
            let announced = old.notification.next_signing_key.as_ref();
            if announced != Some(&public) {
                nrtm4::verify(
                    old.state.compact.as_bytes(),
                    &public,
                    source,
                    old.state.at()?,
                )
                .context("signer must be the current or announced key")?;
                if let Some(key) = announced
                    && !opts.withdraw_next_key
                {
                    ensure!(
                        next_key.as_ref().is_none_or(|candidate| candidate == key),
                        "withdraw the pending key before replacing it"
                    );
                    next_key = Some(key.clone());
                }
            }
        }
        let seconds = nanos / 1_000_000_000;
        let timestamp =
            OffsetDateTime::from_unix_timestamp_nanos(nanos.into())?.format(&Rfc3339)?;
        let anchor = view.anchor(view.serial)?;
        ensure!(
            self.local || view.empty_projection || anchor.is_some(),
            "unfiltered mirror lacks the final journal entry"
        );
        let mut reset = opts.new_session || prior.is_none();
        let mut change_from = None;
        if !reset && let Some(old) = prior {
            ensure!(
                view.serial >= old.state.serial,
                "publication serial moved backwards, inspect the source before using --new-session"
            );
            let overlap = view.anchor(old.state.serial)?;
            if view.serial == old.state.serial {
                ensure!(
                    old.state.anchor == overlap,
                    "publication serial reused, inspect source before using --new-session"
                );
            } else if old.state.anchor.is_some() && old.state.anchor != overlap {
                reset = true;
            } else {
                let start = old.state.serial + 1;
                if view.covers(start)? {
                    change_from = Some(start);
                } else {
                    reset = true;
                }
            }
        }
        let continuing = prior.filter(|_| !reset);
        let (session, version) = if let Some(old) = continuing {
            (
                old.notification.session_id.clone(),
                old.notification
                    .version
                    .checked_add(u64::from(change_from.is_some()))
                    .context("version exhausted")?,
            )
        } else {
            (writer::session_id()?, 1)
        };
        let writer = Writer {
            repo,
            view: &view,
            source,
            session: &session,
            version,
            limit: self.limit,
        };
        let mut staged = Vec::new();
        let mut meta = continuing
            .map(|old| old.state.files.clone())
            .unwrap_or_default();
        let mut deltas = continuing
            .map(|old| old.notification.deltas.clone())
            .unwrap_or_default();
        let snapshot = continuing.map(|old| old.notification.snapshot.clone());
        let mut changes = 0;
        if change_from.is_some() {
            let delta = writer.write(change_from)?;
            changes = delta.records;
            meta.insert(
                delta.reference.url.clone(),
                Metadata {
                    created: seconds,
                    bytes: delta.bytes,
                },
            );
            staged.push((delta.staged, delta.reference.clone()));
            deltas.push(delta.reference);
        }
        let mut objects = None;
        let snapshot = match snapshot {
            Some(base) if !self.refresh(&base, &deltas, &meta, seconds)? => base,
            _ => {
                let fresh = writer.write(None)?;
                objects = Some(fresh.records);
                meta.insert(
                    fresh.reference.url.clone(),
                    Metadata {
                        created: seconds,
                        bytes: fresh.bytes,
                    },
                );
                staged.push((fresh.staged, fresh.reference.clone()));
                fresh.reference
            }
        };
        // Keep at least the newest delta for IRRd 4.5.6. With no advertised
        // deltas its existing clients may skip a newer same-session snapshot.
        let expire = deltas
            .iter()
            .take_while(|d| {
                d.version <= snapshot.version
                    && d.version < version
                    && seconds.saturating_sub(meta[&d.url].created) > DAY
            })
            .count()
            .max(deltas.len().saturating_sub(MAX_DELTAS));
        deltas.drain(..expire);
        let mut payload = json!({
            "nrtm_version": 4, "type": "notification", "source": source,
            "session_id": session, "version": version, "timestamp": timestamp,
            "snapshot": snapshot, "deltas": deltas,
        });
        if let Some(next) = next_key {
            payload["next_signing_key"] = Value::String(next);
        }
        let compact = writer::sign(signer, &payload)?;
        let trust = prior.map_or(
            Trust::Initial {
                source,
                key_pem: &public,
            },
            |old| Trust::Established(&old.state.trust),
        );
        let transition = nrtm4_state::plan(trust, compact.as_bytes(), now)?;
        let current = &transition.notification;
        let mut retired = prior
            .map(|old| old.state.retired.clone())
            .unwrap_or_default();
        let remove = repo.inventory(current, &mut retired, seconds)?;
        let files = files::references(current)
            .map(|r| {
                Ok((
                    r.url.clone(),
                    meta.remove(&r.url)
                        .context("missing publication metadata")?,
                ))
            })
            .collect::<Result<_>>()?;
        let report = json!({
            "source": source, "serial": view.serial, "session_id": session, "version": version,
            "new_session": reset, "snapshot_version": current.snapshot.version,
            "snapshot_objects": objects, "changes": changes, "deltas": current.deltas.len(),
            "retired_files": retired.len(), "removed_files": remove.len(),
            "notification": repo.public.join(files::UNF),
        });
        let state = State {
            serial: view.serial,
            anchor,
            local: self.local,
            nanos,
            trust: transition.next_state,
            compact,
            files,
            retired,
            previous_hash: repo
                .read_unf()?
                .as_deref()
                .map(|b| Sha256::digest(b).into()),
        };
        // Admit every record and validate the signed transition before placing
        // even an unreferenced data file under the web root.
        for (file, reference) in staged {
            repo.store(file, &reference)?;
        }
        Ok(Pending {
            state,
            remove,
            report,
        })
    }

    fn refresh(
        &self,
        base: &nrtm4::FileReference,
        deltas: &[nrtm4::FileReference],
        meta: &BTreeMap<String, Metadata>,
        seconds: u64,
    ) -> Result<bool> {
        let file = &meta[&base.url];
        ensure!(
            file.bytes <= self.limit,
            "existing snapshot exceeds max_snapshot_bytes"
        );
        let mut size = file.bytes;
        let mut count = 0;
        for delta in deltas.iter().filter(|d| d.version > base.version) {
            count += 1;
            size = size.saturating_add(meta[&delta.url].bytes);
        }
        Ok(count > 0
            && (self.options.refresh_snapshot
                || count > MAX_TAIL
                || size > self.limit
                || seconds.saturating_sub(file.created) >= self.options.snapshot_interval_seconds))
    }
}
