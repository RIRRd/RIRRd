//! The scheduled jobs of each source: mirrors, imports, exports and NRTMv4
//! publications. A reload stops and starts only those whose settings changed.

use std::{
    collections::{BTreeMap, HashMap},
    sync::Arc,
    time::Duration,
};

use anyhow::{Result, ensure};
use tokio::{
    sync::{Semaphore, watch},
    task::{Id, JoinSet},
};

use crate::{
    config::{Config, Mirror4Config, MirrorConfig, Reloadable},
    mirror_worker,
    nrtm4_publish::schedule,
    rpsl_export, source_import,
    storage::Store,
};

/// What a worker does for its source. One source has at most one of each, so
/// a mirror which becomes an import waits for the mirror to end.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
enum Role {
    /// Changes the objects of the source.
    Update,
    /// Restores characters which the mirror lost.
    Repair,
    Export,
    Publish,
}

type Key = (Role, String);

/// Every setting a reload can change for one worker.
#[derive(Clone, PartialEq)]
enum Task {
    Import(source_import::Config),
    Nrtm3(MirrorConfig, Option<source_import::Config>),
    Nrtm4(Mirror4Config),
    Repair(source_import::text_repair::Config),
    Export(rpsl_export::Config),
    Publish(schedule::Config),
}

impl Task {
    fn table(&self) -> &'static str {
        match self {
            Self::Import(_) => "imports",
            Self::Nrtm3(..) => "nrtm3_sync",
            Self::Nrtm4(_) => "nrtm4_sync",
            Self::Repair(_) => "text_repair",
            Self::Export(_) => "exports",
            Self::Publish(_) => "nrtm4_publish",
        }
    }
}

fn tasks(config: &Config) -> BTreeMap<Key, Task> {
    let mut tasks = BTreeMap::new();
    let mut add = |role, source: &String, task| tasks.insert((role, source.clone()), task);
    for (source, import) in &config.imports {
        if config.snapshot_only(source) {
            add(Role::Update, source, Task::Import(import.clone()));
        }
    }
    for (source, mirror) in &config.nrtm3_sync {
        let import = config.imports.get(source).cloned();
        add(Role::Update, source, Task::Nrtm3(mirror.clone(), import));
    }
    for (source, mirror) in &config.nrtm4_sync {
        add(Role::Update, source, Task::Nrtm4(mirror.clone()));
    }
    for (source, repair) in &config.text_repair {
        add(Role::Repair, source, Task::Repair(repair.clone()));
    }
    for (source, export) in &config.exports {
        add(Role::Export, source, Task::Export(export.clone()));
    }
    for (source, publish) in &config.nrtm4_publish {
        add(Role::Publish, source, Task::Publish(publish.clone()));
    }
    tasks
}

struct Worker {
    id: Id,
    task: Task,
    stop: watch::Sender<bool>,
}

/// Limits which the workers share, whatever is reloaded.
struct Admission {
    /// One download and load at a time, whatever the number of sources.
    imports: Arc<Semaphore>,
    /// A snapshot may be large. Admit one v4 download/verification/apply
    /// sequence globally, separately from the lighter v3 peer limits.
    nrtm4: Arc<Semaphore>,
    /// Two requests at a time for each NRTMv3 server.
    peers: HashMap<crate::nrtm_client::Endpoint, Arc<Semaphore>>,
    exports: Arc<Semaphore>,
    publications: schedule::Admission,
}

pub struct Workers {
    store: Arc<Store>,
    live: watch::Receiver<Arc<Reloadable>>,
    admission: Admission,
    config: Arc<Config>,
    /// What should run. `running` follows once stopped workers have ended.
    wanted: BTreeMap<Key, Task>,
    running: BTreeMap<Key, Worker>,
}

impl Workers {
    /// Start every worker of `config` in `services`, which the caller polls.
    pub fn start(
        config: Arc<Config>,
        store: Arc<Store>,
        live: watch::Receiver<Arc<Reloadable>>,
        services: &mut JoinSet<Result<()>>,
    ) -> Self {
        let mut workers = Self {
            store,
            live,
            admission: Admission {
                imports: Arc::new(Semaphore::new(1)),
                nrtm4: Arc::new(Semaphore::new(1)),
                peers: HashMap::new(),
                exports: Arc::new(Semaphore::new(1)),
                publications: schedule::Admission::new(),
            },
            wanted: tasks(&config),
            config,
            running: BTreeMap::new(),
        };
        for (key, task) in workers.wanted.clone() {
            workers.spawn(key, task, services);
        }
        workers
    }

    /// An NRTMv3 mirror can commit a serial until it has ended, also after the
    /// check that NRTMv4 finds none. Only then may NRTMv4 take the source over.
    /// Its session in turn stops every other worker which updates the source.
    pub fn check(&self, config: &Config) -> Result<()> {
        for source in config.nrtm4_sync.keys() {
            let running = self.running.get(&(Role::Update, source.clone()));
            ensure!(
                !running.is_some_and(|worker| matches!(worker.task, Task::Nrtm3(..))),
                "nrtm4_sync.{source} cannot replace a running NRTMv3 mirror: remove nrtm3_sync.{source}, reload, and add nrtm4_sync.{source} after the log shows `worker stopped`"
            );
        }
        for ((role, source), task) in tasks(config) {
            let running = self.running.get(&(role, source.clone()));
            if role != Role::Update
                || matches!(task, Task::Nrtm4(_))
                || running.is_some_and(|worker| !matches!(worker.task, Task::Nrtm4(_)))
            {
                continue;
            }
            ensure!(
                running.is_none() && self.store.nrtm4_state(&source)?.is_none(),
                "{}.{source} cannot take over from NRTMv4: the source follows an NRTMv4 session",
                task.table()
            );
        }
        Ok(())
    }

    /// Follow a new configuration without waiting for the workers it stops:
    /// `ended` starts their replacements.
    pub fn reload(&mut self, config: Arc<Config>, services: &mut JoinSet<Result<()>>) {
        self.wanted = tasks(&config);
        self.config = config;
        for (key, worker) in &self.running {
            if self.wanted.get(key) != Some(&worker.task) && !worker.stop.send_replace(true) {
                tracing::info!(source = %key.1, table = worker.task.table(), "worker stopping");
            }
        }
        for (key, task) in self.wanted.clone() {
            if !self.running.contains_key(&key) {
                tracing::info!(source = %key.1, table = task.table(), "worker started");
                self.spawn(key, task, services);
            }
        }
    }

    /// Whether the service `id`, which returned without an error, is a worker
    /// that was told to stop. Its replacement starts now.
    pub fn ended(&mut self, id: Id, services: &mut JoinSet<Result<()>>) -> bool {
        let Some(key) = self
            .running
            .iter()
            .find(|(_, worker)| worker.id == id && *worker.stop.borrow())
            .map(|(key, _)| key.clone())
        else {
            return false;
        };
        let Some(worker) = self.running.remove(&key) else {
            return false;
        };
        let next = self.wanted.get(&key).cloned();
        if next.is_none() {
            match key.0 {
                Role::Update => self.store.remove_mirror_status(&key.1),
                Role::Repair => {}
                Role::Export => self.store.set_export_serial(&key.1, None),
                Role::Publish => self.store.remove_nrtm4_server(&key.1),
            }
        }
        tracing::info!(source = %key.1, table = worker.task.table(), "worker stopped");
        if let Some(task) = next {
            tracing::info!(source = %key.1, table = task.table(), "worker started");
            self.spawn(key, task, services);
        }
        true
    }

    /// Tell every worker to stop, for good.
    pub fn stop(&self) {
        for worker in self.running.values() {
            worker.stop.send_replace(true);
        }
    }

    fn spawn(&mut self, key: Key, task: Task, services: &mut JoinSet<Result<()>>) {
        let (stop, stopped) = watch::channel(false);
        let (store, config, source) = (self.store.clone(), &self.config, key.1.clone());
        let importer = |import: &source_import::Config| {
            source_import::Importer::new(
                config,
                &source,
                import,
                store.clone(),
                self.live.clone(),
                self.admission.imports.clone(),
            )
        };
        let handle = match &task {
            Task::Import(import) => services.spawn(source_import::run(importer(import), stopped)),
            Task::Nrtm3(mirror, import) => {
                let peers = &mut self.admission.peers;
                // Only a worker holds a second reference.
                peers.retain(|_, slots| Arc::strong_count(slots) > 1);
                let slots = peers
                    .entry(mirror.endpoint.clone())
                    .or_insert_with(|| Arc::new(Semaphore::new(2)))
                    .clone();
                services.spawn(mirror_worker::run(
                    store.clone(),
                    source.clone(),
                    mirror.clone(),
                    config.max_snapshot_bytes,
                    Duration::from_secs(config.io_timeout_seconds),
                    slots,
                    import.as_ref().map(importer),
                    stopped,
                ))
            }
            Task::Nrtm4(mirror) => services.spawn(mirror_worker::v4::run(
                store,
                source,
                mirror.clone(),
                config.max_snapshot_bytes,
                Duration::from_secs(config.io_timeout_seconds.min(30)),
                self.admission.nrtm4.clone(),
                stopped,
            )),
            Task::Repair(repair) => services.spawn(source_import::text_repair::run(
                source_import::text_repair::Repair::new(
                    config,
                    &source,
                    repair,
                    store.clone(),
                    self.live.clone(),
                    self.admission.imports.clone(),
                ),
                stopped,
            )),
            Task::Export(export) => {
                rpsl_export::restore(&store, &source, export);
                services.spawn(rpsl_export::run(
                    store,
                    source,
                    export.clone(),
                    self.admission.exports.clone(),
                    stopped,
                ))
            }
            Task::Publish(publish) => {
                schedule::restore(&store, &source, publish);
                let source = schedule::Source {
                    local: config.authoritative_sources.contains(&source),
                    name: source,
                    config: publish.clone(),
                    max_bytes: config.max_snapshot_bytes,
                    #[cfg(test)]
                    broken_snapshots: Default::default(),
                };
                services.spawn(schedule::run(
                    store,
                    source,
                    self.admission.publications.clone(),
                    stopped,
                ))
            }
        };
        let id = handle.id();
        self.running.insert(key, Worker { id, task, stop });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const EXPORT: &str = if cfg!(windows) {
        "[exports.TEST]\ndestination = 'C:/nonexistent'\n"
    } else {
        "[exports.TEST]\ndestination = '/nonexistent'\n"
    };

    fn config(directory: &std::path::Path, tables: &str) -> Result<Arc<Config>> {
        let file = directory.join("irrd.toml");
        std::fs::write(
            &file,
            format!(
                "database='registry.redb'\nsources=['TEST']\nlisten='127.0.0.1:0'\n\
                 max_connections=4\nio_timeout_seconds=2\nmax_snapshot_bytes=4096\n{tables}"
            ),
        )?;
        Ok(Arc::new(Config::load(&file)?))
    }

    #[tokio::test]
    async fn only_a_worker_told_to_stop_may_end() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let store = Arc::new(Store::open(&directory.path().join("registry.redb"))?);
        let first = config(directory.path(), EXPORT)?;
        let (_live, live) = watch::channel(Arc::new(first.reloadable()));
        let mut services = JoinSet::new();
        let mut workers = Workers::start(first.clone(), store, live, &mut services);
        let key = (Role::Export, "TEST".to_owned());
        let id = workers.running[&key].id;

        // One which ends by itself is a failure of the daemon, as before.
        assert!(!workers.ended(id, &mut services));
        workers.reload(first.clone(), &mut services);
        assert_eq!((workers.running[&key].id, services.len()), (id, 1));

        // Changed and changed back before it ended: it was told to stop, so
        // it needs a replacement all the same, and exactly one.
        let second = config(
            directory.path(),
            &format!("{EXPORT}interval_seconds = 60\n"),
        )?;
        workers.reload(second, &mut services);
        workers.reload(first, &mut services);
        assert_eq!((workers.running[&key].id, services.len()), (id, 1));
        let (ended, result) = services.join_next_with_id().await.unwrap()?;
        result?;
        assert_eq!(ended, id);
        assert!(workers.ended(ended, &mut services));
        assert_eq!(services.len(), 1);
        assert_ne!(workers.running[&key].id, id);
        assert!(!workers.ended(ended, &mut services));

        workers.reload(config(directory.path(), "")?, &mut services);
        let (ended, result) = services.join_next_with_id().await.unwrap()?;
        result?;
        assert!(workers.ended(ended, &mut services));
        assert!(workers.running.is_empty() && services.is_empty());
        Ok(())
    }
}
