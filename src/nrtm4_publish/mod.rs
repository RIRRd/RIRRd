//! Opt-in downstream publication, by the offline command or on a timer by the
//! running daemon (`schedule`). The private checkpoint doubles as a write-ahead
//! record for the atomic public notification replacement.

mod files;
pub(crate) mod schedule;
#[cfg(test)]
mod tests;
mod writer;

use std::{
    cell::RefCell,
    collections::BTreeMap,
    path::PathBuf,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use anyhow::{Context, Result, ensure};
use p256::pkcs8::{EncodePublicKey, LineEnding};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tempfile::NamedTempFile;
use time::{OffsetDateTime, format_description::well_known::Rfc3339};

use crate::{
    config::Config,
    nrtm4::{self, Notification},
    nrtm4_state::{self, CommittedState, Trust},
    rpsl_export::Space,
    storage::{
        Store,
        publication::{Discontinuity, History, Publication},
    },
};

use files::{Identity, Repo, Verified};
use writer::{Content, KeyList, KeyReader, KeyWriter, Writer};

const DAY: u64 = 86_400;
// A fresh local bootstrap is limited to 64 files. The remote client accepts
// up to 512, including the snapshot. Expiry never breaks the bootstrap chain.
const MAX_TAIL: usize = 63;
const MAX_DELTAS: usize = 511;
// The daemon publishes at most once a minute, and keeps every delta for a day
// as IRRd does, plus those a delayed snapshot does not cover yet.
const DAEMON_TAIL: usize = 1600;
const DAEMON_DELTAS: usize = 2880;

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
        daemon: None,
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
    // Absent in a checkpoint of an earlier release. Skipped when absent, so
    // that the checksum of such a checkpoint still matches.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    file: Option<Identity>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    history: Option<History>,
    /// Set if objects which policy hides are left out.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    published: Option<KeyList>,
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
        let damaged = Discontinuity("damaged publisher state");
        let Ok(checkpoint) = serde_json::from_slice::<Checkpoint<Self>>(bytes) else {
            return Err(damaged.into());
        };
        ensure!(checkpoint.state.checksum()? == checkpoint.sha256, damaged);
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

/// What the publication root holds.
#[derive(Default)]
struct Loaded {
    previous: Option<Previous>,
    /// Time of the newest notification readers can have seen, in nanoseconds.
    newest: u64,
    /// The private state was copied back, for example from a backup.
    copied: bool,
}

/// The time a notification claims, and only that: nothing is verified.
fn claimed_time(compact: &[u8]) -> Result<(u64, SystemTime)> {
    use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
    let body = compact.split(|byte| *byte == b'.').nth(1);
    let body: Value = serde_json::from_slice(&URL_SAFE_NO_PAD.decode(body.unwrap_or_default())?)?;
    let time = body["timestamp"].as_str().context("missing timestamp")?;
    let nanos = OffsetDateTime::parse(time, &Rfc3339)?.unix_timestamp_nanos();
    let nanos = u64::try_from(nanos)?;
    let at = UNIX_EPOCH.checked_add(Duration::from_nanos(nanos));
    Ok((nanos, at.context("invalid notification time")?))
}

impl Loaded {
    fn read(
        repo: &Repo,
        source: &str,
        local: bool,
        public: &str,
        reset: bool,
        daemon: Option<&Daemon<'_>>,
    ) -> Result<Self> {
        // Only the daemon replaces what it cannot continue without being told.
        let recover = reset && daemon.is_some();
        let visible = repo.read_unf()?;
        // The time of the public notification, if this publisher signed it.
        let ours = |trust: Option<&CommittedState>| {
            let bytes = visible.as_deref()?;
            let (nanos, at) = claimed_time(bytes).ok()?;
            let signed = nrtm4::verify(bytes, public, source, at).is_ok()
                || trust.is_some_and(|trust| {
                    nrtm4_state::plan(Trust::Established(trust), bytes, at).is_ok()
                });
            signed.then_some(nanos)
        };
        let state = match repo.read_state()? {
            Some(bytes) => match State::decode(&bytes) {
                Err(_) if recover => None,
                state => Some(state?),
            },
            None => {
                ensure!(
                    visible.is_none() || recover,
                    Discontinuity("public notification exists without private state")
                );
                None
            }
        };
        let Some(state) = state else {
            let newest = match visible {
                Some(_) => ours(None).context(
                    "the public notification is not signed by the configured key, so readers could not follow a new session",
                )?,
                None => 0,
            };
            return Ok(Self {
                newest,
                ..Self::default()
            });
        };
        ensure!(
            state.trust.source == source,
            "publisher root belongs to another source or mode"
        );
        ensure!(
            state.local == local || recover,
            Discontinuity("publisher root belongs to another source or mode")
        );
        let copied = !repo.wrote(state.file)?;
        // Readers may know a newer version than this copy does.
        ensure!(
            !copied || reset || daemon.is_some(),
            "the publisher state was copied or restored, inspect the publication before using --new-session"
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
        let expected = visible.as_ref().is_none_or(|bytes| {
            bytes == signed || Some(Sha256::digest(bytes).into()) == state.previous_hash
        });
        let newest = state.nanos.max(ours(Some(&state.trust)).unwrap_or(0));
        if reset || copied {
            ensure!(
                daemon.is_none() || expected || ours(Some(&state.trust)).is_some(),
                "unexpected public notification, investigate a possible rollback"
            );
        } else {
            let mut unknown = Verified::new();
            match daemon {
                Some(daemon) => repo.verify(&notification, &mut daemon.verified.borrow_mut()),
                None => repo.verify(&notification, &mut unknown),
            }
            .context("damaged publication, inspect it before using --new-session")?;
            if visible.as_deref() != Some(signed) {
                let message = "unexpected public notification, investigate a possible rollback";
                if !expected && ours(Some(&state.trust)).is_some() {
                    return Err(Discontinuity(message).into());
                }
                ensure!(expected, message);
                // A power loss after checkpoint rename can leave the previous
                // notification visible. Complete that exact commit first.
                repo.expose(&state.compact)?;
            }
        }
        Ok(Self {
            previous: Some(Previous {
                state,
                notification,
            }),
            newest,
            copied,
        })
    }
}

struct Pending {
    state: State,
    remove: Vec<PathBuf>,
    report: Value,
    /// Why an existing session could not continue.
    reason: Option<&'static str>,
    snapshot_due: bool,
    /// Versions which can follow before a new snapshot is required.
    versions_left: usize,
    /// Complete data files, not yet placed under the web root.
    staged: Vec<(NamedTempFile, nrtm4::FileReference)>,
    keys: Option<(NamedTempFile, String)>,
}

impl Pending {
    /// Place the data files, then commit the checkpoint which names them.
    fn commit(&mut self, repo: &Repo) -> Result<()> {
        let mut placed = Vec::new();
        let done = self
            .place(repo, &mut placed)
            .and_then(|()| repo.commit(&mut self.state));
        if done.is_err() {
            repo.discard(&placed, &self.state.compact);
        }
        done
    }

    fn place(&mut self, repo: &Repo, placed: &mut Vec<PathBuf>) -> Result<()> {
        if let Some((file, name)) = self.keys.take() {
            repo.store_keys(file, &name, placed)?;
        }
        for (file, reference) in self.staged.drain(..) {
            repo.store(file, &reference, placed)?;
        }
        Ok(())
    }
}

/// Only a new snapshot, which can take long, lets the publication go on.
#[derive(Debug)]
struct SnapshotRequired;

impl std::fmt::Display for SnapshotRequired {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("a new snapshot is required")
    }
}

impl std::error::Error for SnapshotRequired {}

/// What a publication by the running daemon does differently.
struct Daemon<'a> {
    space: Space<'a>,
    /// Announce exactly this successor, or none.
    next_key: Option<String>,
    /// Leave a due snapshot to a publication of its own, and stop with
    /// `SnapshotRequired` where there is no way without one.
    defer_snapshot: bool,
    /// Neither the source nor the policy which hides objects has changed
    /// since the last publication.
    unchanged: bool,
    /// Files this process has already checked.
    verified: RefCell<&'a mut Verified>,
}

struct Publisher<'a> {
    options: &'a Options,
    local: bool,
    limit: u64,
    daemon: Option<Daemon<'a>>,
}

impl Publisher<'_> {
    fn publish(&self, store: &Store, now: SystemTime) -> Result<Value> {
        let view = store.publication(&self.options.source, self.local)?;
        Ok(self.publish_view(&view, now)?.report)
    }

    fn publish_view(&self, view: &Publication<'_>, now: SystemTime) -> Result<Pending> {
        let signer = writer::signing_key(&self.options.private_key, &self.options.directory)?;
        let repo = Repo::open(&self.options.directory)?;
        let mut pending = self.prepare(view, &repo, &signer, now)?;
        // All immutable data and its directory are durable before this point.
        pending.commit(&repo)?;
        repo.expose(&pending.state.compact)
            .context("publication checkpoint ready, rerun to finish notification")?;
        let keys = pending.state.published.as_ref();
        repo.prune(std::mem::take(&mut pending.remove))
            .and_then(|()| repo.prune_keys(keys.map(|keys| keys.file.as_str())))
            .context("published, but old-file cleanup failed")?;
        Ok(pending)
    }

    fn prepare(
        &self,
        view: &Publication<'_>,
        repo: &Repo,
        signer: &p256::ecdsa::SigningKey,
        now: SystemTime,
    ) -> Result<Pending> {
        let opts = self.options;
        let daemon = self.daemon.as_ref();
        let source = opts.source.as_str();
        let public = signer.verifying_key().to_public_key_pem(LineEnding::LF)?;
        let loaded = Loaded::read(repo, source, self.local, &public, opts.new_session, daemon)?;
        let prior = loaded.previous.as_ref();
        let mut nanos = u64::try_from(now.duration_since(UNIX_EPOCH)?.as_nanos())?;
        ensure!(nanos >= loaded.newest, "publisher clock moved backwards");
        if nanos == loaded.newest {
            nanos = nanos.checked_add(1).context("timestamp overflow")?;
        }
        let mut next_key = match daemon {
            // The active key itself can stay configured after a rotation.
            Some(daemon) => daemon.next_key.clone().filter(|key| *key != public),
            None => opts
                .next_public_key
                .as_deref()
                .map(writer::successor)
                .transpose()?,
        };
        if let Some(old) = prior {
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
                    && daemon.is_none()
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
            self.local
                || view.empty_projection
                || anchor.is_some()
                || (daemon.is_some() && view.unchanged_since_load()?),
            "unfiltered mirror lacks the final journal entry"
        );
        let history = view.history()?;
        let mut reset = opts.new_session || prior.is_none();
        let mut reason = None;
        let mut change_from = None;
        if !reset && let Some(old) = prior {
            ensure!(
                daemon.is_some() || old.state.published.is_none(),
                "the daemon leaves out hidden objects here, --new-session publishes the complete source instead"
            );
            ensure!(
                view.serial >= old.state.serial,
                Discontinuity(
                    "publication serial moved backwards, inspect the source before using --new-session"
                )
            );
            let overlap = view.anchor(old.state.serial)?;
            let same = match &old.state.history {
                Some(known) => view.continues(known, &history, old.state.serial)?,
                None => true,
            };
            let start = old.state.serial.checked_add(1).context("serial overflow")?;
            if view.serial == old.state.serial {
                ensure!(
                    old.state.anchor == overlap,
                    Discontinuity(
                        "publication serial reused, inspect source before using --new-session"
                    )
                );
            }
            reason = if loaded.copied {
                Some("the publisher state was copied or restored")
            } else if old.state.published.is_some() != view.filtered() {
                Some("the policy for hidden objects was switched on or off")
            } else if !same || (old.state.anchor.is_some() && old.state.anchor != overlap) {
                Some("the source was reloaded, restored or replaced")
            } else if view.serial > old.state.serial && !view.covers(start)? {
                Some("the journal no longer reaches the last publication")
            } else {
                None
            };
            reset = reason.is_some();
            change_from = (!reset && view.serial > old.state.serial).then_some(start);
        }
        let continuing = prior.filter(|_| !reset);
        let defer = daemon.is_some_and(|daemon| daemon.defer_snapshot);
        ensure!(continuing.is_some() || !defer, SnapshotRequired);
        let writer = Writer {
            repo,
            view,
            source,
            limit: self.limit,
            space: daemon.map(|daemon| &daemon.space),
        };
        let mut staged = Vec::new();
        let mut meta = continuing
            .map(|old| old.state.files.clone())
            .unwrap_or_default();
        let mut deltas = continuing
            .map(|old| old.notification.deltas.clone())
            .unwrap_or_default();
        let mut published = continuing.and_then(|old| old.state.published.clone());
        let mut changes = 0;
        let mut key_file = None;
        let (session, version) = if let Some(old) = continuing {
            let session = old.notification.session_id.clone();
            let next = old
                .notification
                .version
                .checked_add(1)
                .context("version exhausted")?;
            let mut keys = None;
            let delta = match (&published, change_from) {
                // Policy can change what is visible without a journal entry.
                (Some(list), start)
                    if start.is_some() || daemon.is_none_or(|daemon| !daemon.unchanged) =>
                {
                    let start = start.unwrap_or(view.serial.saturating_add(1));
                    let mut touched = view.touched(start)?;
                    writer.write(
                        &session,
                        next,
                        Content::Visible {
                            start,
                            touched: &mut touched,
                            published: &mut KeyReader::open(&repo.root, list)?,
                            keys: keys.insert(KeyWriter::new(repo)?),
                        },
                    )?
                }
                (None, Some(start)) => writer.write(&session, next, Content::Journal(start))?,
                _ => None,
            };
            if let Some(delta) = delta {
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
                if let Some(keys) = keys {
                    let (file, list) = keys.finish(files::keys_name(&session, next))?;
                    key_file = Some((file, list.file.clone()));
                    published = Some(list);
                }
                (session, next)
            } else {
                (session, old.notification.version)
            }
        } else {
            let session = writer::session_id()?;
            if view.filtered() {
                let (file, list) = writer.keys()?.finish(files::keys_name(&session, 1))?;
                key_file = Some((file, list.file.clone()));
                published = Some(list);
            }
            (session, 1)
        };
        let base = continuing.map(|old| old.notification.snapshot.clone());
        let (refresh, versions_left) = match &base {
            Some(base) => self.refresh(base, &deltas, &meta, seconds)?,
            None => (Refresh::Required, 0),
        };
        ensure!(refresh != Refresh::Required || !defer, SnapshotRequired);
        let snapshot_due = refresh == Refresh::Due;
        let deferred = defer && snapshot_due;
        let mut objects = None;
        let snapshot = match base {
            Some(base) if refresh == Refresh::Current || deferred => base,
            _ => {
                if let Some(daemon) = daemon {
                    let old = prior.map(|old| repo.public.join(&old.notification.snapshot.url));
                    let size = old
                        .and_then(|path| path.metadata().ok())
                        .map_or(0, |m| m.len());
                    daemon
                        .space
                        .require(size.max(daemon.space.step))
                        .context("not enough free space for a snapshot")?;
                }
                let fresh = writer
                    .write(&session, version, Content::Snapshot)?
                    .context("missing snapshot")?;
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
        let limit = if daemon.is_some() {
            DAEMON_DELTAS
        } else {
            MAX_DELTAS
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
            .max(deltas.len().saturating_sub(limit));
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
        let mut known = prior.map(|old| old.state.trust.clone());
        if let Some(known) = &mut known
            && continuing.is_none()
            && known.retired_sessions.len() >= nrtm4_state::MAX_RETIRED_SESSIONS
        {
            // Readers need this list to refuse a replay. The publisher made
            // these random identifiers itself and never uses one again.
            known.retired_sessions.clear();
        }
        let trust = known.as_ref().map_or(
            Trust::Initial {
                source,
                key_pem: &public,
            },
            Trust::Established,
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
            file: None,
            history: Some(history),
            published,
        };
        // Every record is admitted and the signed transition valid before even
        // an unreferenced data file is placed under the web root.
        Ok(Pending {
            state,
            remove,
            report,
            reason,
            snapshot_due,
            versions_left,
            staged,
            keys: key_file,
        })
    }

    fn refresh(
        &self,
        base: &nrtm4::FileReference,
        deltas: &[nrtm4::FileReference],
        meta: &BTreeMap<String, Metadata>,
        seconds: u64,
    ) -> Result<(Refresh, usize)> {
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
        let tail = if self.daemon.is_some() {
            DAEMON_TAIL
        } else {
            MAX_TAIL
        };
        let age = seconds.saturating_sub(file.created);
        let refresh = if count == 0 {
            Refresh::Current
        } else if count > tail || size > self.limit {
            Refresh::Required
        } else if self.options.refresh_snapshot || age >= self.options.snapshot_interval_seconds {
            Refresh::Due
        } else {
            Refresh::Current
        };
        Ok((refresh, tail.saturating_sub(count)))
    }
}

#[derive(Clone, Copy, PartialEq)]
enum Refresh {
    Current,
    /// Old enough to replace.
    Due,
    /// Readers could not bootstrap from the present one for much longer.
    Required,
}
