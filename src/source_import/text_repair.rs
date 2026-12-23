//! Restore characters which an NRTMv3 journal in ISO-8859-1 cannot carry. The
//! publisher sends `?` for each; its UTF-8 snapshot has the original. Only an
//! object which is otherwise the same, version and all, takes text from there.

use super::*;
use crate::rpsl::Object;

/// Text of the candidates held until the snapshot has been read to its end.
const MAX_CANDIDATE_BYTES: usize = 64 * 1024 * 1024;
/// Objects looked up, or changed at most, between two looks at a stop signal.
const BATCH: usize = 32;
/// Time between two looks for the first data of a mirror.
const EMPTY_RETRY: Duration = Duration::from_secs(if cfg!(test) { 1 } else { 60 });

fn default_interval_seconds() -> u64 {
    86_400
}

/// Repair of one NRTMv3 mirror, keyed by its name under `[text_repair]`.
#[derive(Clone, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Config {
    /// `https://` or `file://` URLs of the UTF-8 snapshot.
    pub urls: Vec<String>,
    #[serde(default = "default_interval_seconds")]
    pub interval_seconds: u64,
    /// For downloading all files.
    #[serde(default = "default_timeout_seconds")]
    pub timeout_seconds: u64,
}

pub fn validate(config: &crate::config::Config) -> Result<()> {
    for (source, repair) in &config.text_repair {
        ensure!(
            config
                .nrtm3_sync
                .get(source)
                .is_some_and(|mirror| mirror.encoding == Encoding::Latin1),
            "text_repair.{source} requires nrtm3_sync.{source} with encoding = \"iso-8859-1\""
        );
        // Neither journal has a serial for a change which the upstream never made.
        ensure!(
            !config.nrtm3_serve.contains_key(source) && !config.nrtm4_publish.contains_key(source),
            "text_repair.{source} cannot be combined with nrtm3_serve or nrtm4_publish of the same source"
        );
        ensure!(
            (1..=64).contains(&repair.urls.len()),
            "text_repair.{source}.urls requires 1 to 64 URLs"
        );
        for url in &repair.urls {
            check_url(url, false).with_context(|| format!("text_repair.{source}"))?;
        }
        ensure!(
            (3600..=604_800).contains(&repair.interval_seconds),
            "text_repair.{source}.interval_seconds must be between 3600 and 604800"
        );
        ensure!(
            (1..=3600).contains(&repair.timeout_seconds),
            "text_repair.{source}.timeout_seconds must be between 1 and 3600"
        );
    }
    Ok(())
}

/// Downloads and records of its attempts are those of an import.
pub struct Repair(Importer);

impl Repair {
    pub fn new(
        config: &crate::config::Config,
        source: &str,
        repair: &Config,
        store: Arc<Store>,
        live: watch::Receiver<Arc<Reloadable>>,
        admission: Arc<Semaphore>,
    ) -> Arc<Self> {
        let files = super::Config {
            urls: repair.urls.clone(),
            allow_plaintext: false,
            serial_url: None,
            interval_seconds: Some(repair.interval_seconds),
            timeout_seconds: repair.timeout_seconds,
            min_objects: default_min_objects(),
            max_shrink_percent: default_max_shrink_percent(),
            encoding: None,
            object_class_filter: HashSet::new(),
        };
        Arc::new(Self(Importer::named(
            config,
            source,
            // No source name has a tilde, so these files are its own.
            format!("{source}~text"),
            &files,
            store,
            live,
            admission,
        )))
    }

    /// Repaired objects.
    fn load(&self, stopped: &(dyn Fn() -> bool + Sync)) -> Result<usize> {
        let importer = &self.0;
        let workspace = Workspace::new(importer.directory.join(&importer.name))?;
        let halted = || stopped() || !importer.space();
        ensure!(importer.space(), "snapshot free-space reserve unavailable");
        let files = importer.files(
            &importer.config.urls,
            &workspace.0.join("data"),
            importer.max_bytes.min(MAX_TOTAL_BYTES),
            &halted,
        )?;
        let (mut batch, mut candidates, mut bytes) = (Vec::new(), Vec::new(), 0);
        let mut keep = |batch: &mut Vec<Object>| -> Result<()> {
            let found = importer
                .store
                .repairable(&importer.source, std::mem::take(batch))?;
            for object in found {
                bytes += object.text.len();
                if bytes <= MAX_CANDIDATE_BYTES {
                    candidates.push(object);
                }
            }
            Ok(())
        };
        crate::import::wide_records(files, importer.max_bytes, &halted, |object| {
            if object.source == importer.source {
                batch.push(object);
            }
            if batch.len() == BATCH {
                keep(&mut batch)?;
            }
            Ok(())
        })?;
        keep(&mut batch)?;
        if bytes > MAX_CANDIDATE_BYTES {
            tracing::info!(source = %importer.source, "more objects to repair than fit in one run; the next one continues");
        }
        // The archive is complete and its checksum was right. Release its space.
        drop(workspace);
        let mut repaired = 0;
        for batch in candidates.chunks(BATCH) {
            ensure!(!stopped(), "text repair cancelled");
            ensure!(importer.space(), "snapshot free-space reserve unavailable");
            repaired += importer.store.repair_text(&importer.source, batch)?;
        }
        Ok(repaired)
    }
}

/// Repair one mirror until shutdown. Its own status stays that of the mirror.
pub async fn run(repair: Arc<Repair>, mut shutdown: watch::Receiver<bool>) -> Result<()> {
    let importer = &repair.0;
    loop {
        let permit = tokio::select! {
            biased;
            _ = shutdown.wait_for(|stopped| *stopped) => return Ok(()),
            permit = async {
                tokio::time::sleep(importer.wait(false)).await;
                // A new mirror first loads its data, with the same admission.
                while !importer.store.source_serial(&importer.source).is_ok_and(|s| s.is_some()) {
                    tokio::time::sleep(EMPTY_RETRY).await;
                }
                importer.admission.clone().acquire_owned().await
            } => permit?,
        };
        let before = *importer.attempts();
        let mut attempts = Attempts {
            at: timestamp(),
            failures: before.failures.saturating_add(1),
            retry_after: 0,
        };
        let result = match importer.record(attempts) {
            Ok(()) => {
                let (this, signal) = (repair.clone(), shutdown.clone());
                crate::runtime::dedicated("rirrd-repair", move || {
                    let _permit = permit;
                    this.load(&|| stopped(&signal))
                })
                .await
                .unwrap_or_else(|_| Err(anyhow::anyhow!("text repair did not run")))
            }
            Err(error) => Err(error),
        };
        if result.is_err() && stopped(&shutdown) {
            let _ = importer.record(before);
            return Ok(());
        }
        attempts.at = timestamp();
        match &result {
            Ok(_) => attempts.failures = 0,
            Err(error) => {
                attempts.retry_after = error
                    .downcast_ref::<Failure>()
                    .and_then(|failure| failure.retry_after_seconds)
                    .unwrap_or(0);
            }
        }
        if let Err(error) = importer.record(attempts) {
            tracing::warn!(source = %importer.source, error = %format!("{error:#}"), "text repair not recorded; a restart may repeat it");
        }
        match result {
            Ok(objects) => {
                tracing::info!(source = %importer.source, objects, "text repaired from the UTF-8 snapshot");
            }
            Err(error) => {
                tracing::warn!(source = %importer.source, reason = %format!("{error:#}"),
                    failures = attempts.failures, retry_seconds = importer.wait(false).as_secs(),
                    "text repair failed; present data kept");
            }
        }
    }
}

#[cfg(test)]
#[path = "text_repair_tests.rs"]
mod tests;
