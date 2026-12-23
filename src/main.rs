#![forbid(unsafe_code)]

mod accounts;
mod authoritative;
mod authoritative_validation;
mod backup;
mod bgp;
mod config;
mod dashboard;
mod delivery;
mod event_stream;
mod graphql;
mod import;
mod irr_api;
mod legacy_crypt;
mod legacy_md5;
mod mail_intake;
mod maintainer_auth;
mod mirror_worker;
mod network_prefix;
mod nrtm3;
mod nrtm4;
mod nrtm4_apply;
mod nrtm4_local;
mod nrtm4_publish;
mod nrtm4_records;
mod nrtm4_remote;
mod nrtm4_state;
mod nrtm_client;
mod offline_mail;
mod operations;
mod prefix_lists;
mod public_http;
mod query_sources;
mod ris_history;
mod route_policy;
mod rov_filter;
mod rpki;
mod rpsl;
mod rpsl_export;
mod runtime;
mod scope;
mod sets;
mod signed_update;
mod snapshot_control;
mod source_fetch;
mod source_import;
mod status_page;
mod storage;
mod submission_http;
mod whois;
mod workers;

use std::{
    collections::HashSet,
    fs::{self, File},
    io::{self, BufRead, BufReader, BufWriter, IsTerminal, Read, Write},
    net::SocketAddr,
    path::{Path, PathBuf},
    sync::{Arc, OnceLock},
    time::{Duration, Instant},
};

use anyhow::{Context, Result, ensure};
use clap::{Parser, Subcommand};
use tokio::{net::TcpListener, sync::watch, task::JoinSet};
use tracing_subscriber::{EnvFilter, Registry, layer::SubscriberExt, util::SubscriberInitExt};
use zeroize::Zeroizing;

use crate::{
    config::{Config, Reloadable},
    route_policy::RoutePolicy,
    storage::Store,
};

#[derive(Parser)]
#[command(version, about)]
struct Cli {
    #[arg(long, global = true, default_value = "irrd.toml")]
    config: PathBuf,
    /// Optional independent RPKI settings for a managed IRR generation.
    #[arg(long, global = true)]
    rpki_config: Option<PathBuf>,
    #[command(subcommand)]
    command: Command,
}

fn database_file_usage(path: &Path) -> Result<serde_json::Value> {
    let metadata = fs::metadata(path)?;
    let allocated_bytes: Option<u64> = {
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            Some(metadata.blocks() * 512)
        }
        #[cfg(not(unix))]
        {
            None
        }
    };
    Ok(serde_json::json!({"apparent_bytes":metadata.len(),"allocated_bytes":allocated_bytes}))
}

#[derive(clap::Args)]
struct AuthorityServices {
    /// Private loopback account UI, on its own listener.
    #[arg(long, requires = "account_outbox")]
    account_listen: Option<SocketAddr>,
    /// Existing private directory for account verification messages.
    #[arg(long, requires = "account_listen")]
    account_outbox: Option<PathBuf>,
    #[command(flatten)]
    mail: Option<mail_intake::Options>,
}

impl AuthorityServices {
    fn check(&self, config: &Config) -> Result<()> {
        if let Some(options) = &self.mail {
            mail_intake::check(config, options)?;
        }
        if let Some(address) = self.account_listen {
            ensure!(
                address.ip().is_loopback()
                    && address.port() != 0
                    && config.accounts.is_some()
                    && config.http_authoritative_updates
                    && config
                        .http_listen
                        .is_some_and(|a| a.ip().is_loopback() && a != address)
                    && !config.http_public_queries,
                "account portal requires a dedicated loopback port, accounts and private updates"
            );
            let outbox = self
                .account_outbox
                .as_ref()
                .context("missing account outbox")?;
            delivery::check_directory(outbox)?;
            if let Some(inbox) = self.mail.as_ref().and_then(|m| m.mail_inbox.as_ref()) {
                let inbox = inbox.canonicalize()?;
                let outbox = outbox.canonicalize()?;
                ensure!(
                    !inbox.starts_with(&outbox) && !outbox.starts_with(inbox),
                    "separate incoming and outgoing mail directories required"
                );
            }
        }
        Ok(())
    }
}

#[derive(Subcommand)]
enum Command {
    #[cfg(target_os = "linux")]
    #[command(hide = true)]
    ValidationWorker {
        tal_dir: PathBuf,
        cache_dir: PathBuf,
        parallel: usize,
        #[arg(long)]
        allow_nonstandard_authorities: bool,
    },
    /// Inspect a local, digest-pinned RIPE RIS Live history against raw BGP UPDATEs.
    InspectRis(ris_history::Args),
    /// Manage optional private operator accounts and scoped HTTP credentials.
    Account {
        #[command(subcommand)]
        command: accounts::Command,
    },
    /// Maintain and query validated route origin data independently of IRR writes.
    Rpki {
        #[command(subcommand)]
        command: rpki::Command,
    },
    /// Transfer a private notification queue to a trusted local SMTP server.
    MailDeliver(delivery::Options),
    Server {
        #[command(flatten)]
        authority: Box<AuthorityServices>,
        /// Separate bcrypt file enabling private operator submissions.
        #[arg(long)]
        authoritative_override_hash_file: Option<PathBuf>,
        /// Private bcrypt override file for /v1/suspension/ only.
        #[arg(long)]
        suspension_hash_file: Option<PathBuf>,
        /// Enable native read-only HTTP prefix-list and AS-path generation.
        #[arg(long)]
        prefix_lists: bool,
        /// Suppress RPKI-invalid registrations in public read queries.
        #[arg(long)]
        rpki_rov_filter: bool,
        /// Build a separate verified candidate from a stable read snapshot while serving.
        #[arg(long)]
        repack_to: Option<PathBuf>,
        /// Destination cache budget for the optional maintenance job, in MiB.
        #[arg(long, requires = "repack_to", value_parser = clap::value_parser!(u64).range(1..=4096))]
        repack_cache_mib: Option<u64>,
    },
    Config {
        #[command(subcommand)]
        command: ConfigCommand,
    },
    Import {
        #[command(subcommand)]
        command: ImportCommand,
    },
    Database {
        #[command(subcommand)]
        command: DatabaseCommand,
    },
    Export {
        #[command(subcommand)]
        command: ExportCommand,
    },
    Source {
        #[command(subcommand)]
        command: SourceCommand,
    },
    /// Verify one offline PGP/MIME or inline signed update and spool local notification metadata.
    MailUpdate {
        #[arg(long)]
        source: String,
        #[arg(long)]
        file: PathBuf,
        /// Existing private directory. No messages are transmitted.
        #[arg(long)]
        spool: PathBuf,
        #[arg(long)]
        delete: bool,
    },
    /// Apply one offline update using an explicitly delegated OpenPGP signing key.
    SignedUpdate {
        #[arg(long)]
        source: String,
        /// Exact signed request including headers and one RPSL record.
        #[arg(long)]
        file: PathBuf,
        /// One binary detached v4 signature.
        #[arg(long)]
        signature: PathBuf,
        /// Require the signed action to be deletion.
        #[arg(long)]
        delete: bool,
    },
    /// Apply an offline, maintainer-authenticated RPSL submission.
    Update {
        #[arg(long)]
        source: String,
        #[arg(long)]
        file: PathBuf,
        /// Treat every record in the file as a deletion.
        #[arg(long)]
        delete: bool,
        /// Permanently revoke a single active key-cert using one binary OpenPGP revocation signature.
        #[arg(long, requires = "delete")]
        revocation: Option<PathBuf>,
    },
}

#[derive(Subcommand)]
enum SourceCommand {
    /// Publish signed redacted NRTMv4 files locally from an offline registry.
    PublishNrtm4(nrtm4_publish::Options),
    /// Fetch ordered public HTTPS snapshot pieces without opening a registry.
    FetchSnapshots {
        #[arg(long)]
        output: PathBuf,
        #[arg(long = "url", required = true)]
        urls: Vec<String>,
        #[arg(long, default_value_t = 268_435_456, value_parser = clap::value_parser!(u64).range(1..=1_073_741_824))]
        max_file_bytes: u64,
        #[arg(long, default_value_t = 1_073_741_824, value_parser = clap::value_parser!(u64).range(1..=17_179_869_184))]
        max_total_bytes: u64,
        #[arg(long, default_value_t = 900, value_parser = clap::value_parser!(u64).range(1..=3600))]
        timeout_seconds: u64,
        #[arg(long, default_value_t = 2, value_parser = clap::value_parser!(u8).range(1..=2))]
        parallel: u8,
    },

    /// Reconcile a trusted snapshot through the running daemon's private Unix socket.
    ReconcileSnapshot {
        #[arg(long)]
        source: String,
        #[arg(long)]
        file: PathBuf,
        #[arg(long, default_value_t = 3600, value_parser = clap::value_parser!(u64).range(1..=7200))]
        timeout_seconds: u64,
    },
    /// Apply a signed NRTMv4 snapshot or delta chain from local files.
    ApplyNrtm4 {
        #[arg(long)]
        source: String,
        #[arg(long)]
        notification: PathBuf,
        /// Independently trusted P-256 public key, required for the first apply.
        #[arg(long)]
        public_key: Option<PathBuf>,
        /// Supply each selected file in snapshot-then-delta order.
        #[arg(long = "file")]
        files: Vec<PathBuf>,
    },
    /// Fetch and apply a signed NRTMv4 update from a trusted HTTPS endpoint.
    SyncNrtm4 {
        #[arg(long)]
        source: String,
        #[arg(long)]
        notification_url: String,
        /// Independently trusted P-256 public key, required for the first sync.
        #[arg(long)]
        public_key: Option<PathBuf>,
        /// Overall download budget in seconds.
        #[arg(long, default_value_t = 1800, value_parser = clap::value_parser!(u64).range(1..=3600))]
        timeout_seconds: u64,
    },
    /// Read committed authoritative changes, newest first.
    History {
        #[arg(long)]
        source: String,
        #[arg(long, default_value_t = 50)]
        limit: usize,
    },
    /// Verify a signed NRTMv4 notification and optionally a referenced local file.
    VerifyNrtm4 {
        #[arg(long)]
        source: String,
        #[arg(long)]
        notification: PathBuf,
        #[arg(long)]
        public_key: PathBuf,
        #[arg(long, conflicts_with = "delta")]
        snapshot: Option<PathBuf>,
        #[arg(long, requires = "delta_version")]
        delta: Option<PathBuf>,
        #[arg(long, requires = "delta")]
        delta_version: Option<u64>,
    },
    /// Report the last committed incremental serial for one source.
    Status {
        #[arg(long)]
        source: String,
    },
    /// Apply a local NRTMv3 transcript to an offline registry.
    ApplyNrtm3 {
        #[arg(long)]
        source: String,
        #[arg(long)]
        file: PathBuf,
        /// Serial of the imported snapshot, required on the first apply.
        #[arg(long)]
        base_serial: Option<u64>,
    },
    /// Fetch and apply an unfiltered NRTMv3 update from a trusted endpoint.
    SyncNrtm3 {
        #[arg(long)]
        source: String,
        #[arg(long)]
        endpoint: nrtm_client::Endpoint,
        /// Serial of the imported snapshot, required on the first sync.
        #[arg(long)]
        base_serial: Option<u64>,
        /// Network-only deadline, separate from local indexing time.
        #[arg(long, value_parser = clap::value_parser!(u64).range(1..=300))]
        timeout_seconds: Option<u64>,
        /// Inclusive last serial for a bounded bootstrap batch.
        #[arg(long, value_parser = clap::value_parser!(u64).range(1..))]
        end_serial: Option<u64>,
    },
    /// Remove one source's stored objects and indexes.
    Purge {
        #[arg(long)]
        source: String,
        #[arg(long, required = true)]
        yes: bool,
    },
}

#[derive(Subcommand)]
enum ExportCommand {
    Snapshot {
        #[arg(long)]
        source: String,
        #[arg(long)]
        file: PathBuf,
        /// Acknowledge that the raw snapshot may contain maintainer credentials.
        #[arg(long, required_unless_present = "public", conflicts_with = "public")]
        include_sensitive: bool,
        /// Export redacted objects and report the matching NRTMv3 base serial.
        #[arg(long)]
        public: bool,
    },
}

#[derive(Subcommand)]
enum DatabaseCommand {
    Verify,
    /// Materialize a public, locally journalled view into a separate offline database.
    Project {
        #[arg(long)]
        file: PathBuf,
        /// Also derive the RPKI pseudo-source from the current validated export.
        #[arg(long)]
        include_rpki: bool,
    },
    /// Report offline storage use by table; does not replace integrity checks.
    Stats,
    /// Repack an offline registry into a new, verified file without replacing it.
    Repack {
        #[arg(long)]
        file: PathBuf,
    },
    /// Copy an offline registry into a new writable compact database.
    ToCompact {
        #[arg(long)]
        file: PathBuf,
    },
    /// Read the committed object count; this does not verify index integrity.
    Count {
        /// Include committed per-source/class counts; still not an integrity check.
        #[arg(long)]
        by_class: bool,
    },
    /// Write a private, versioned backup of the offline database.
    Backup {
        #[arg(long)]
        file: PathBuf,
    },
    /// Restore a verified backup into a new database path.
    Restore {
        #[arg(long)]
        file: PathBuf,
    },
    /// Reclaim unused space in the offline registry.
    Compact {
        #[arg(long, required = true)]
        yes: bool,
    },
}

#[derive(Subcommand)]
enum ConfigCommand {
    Check,
}

#[derive(Subcommand)]
enum ImportCommand {
    Snapshot {
        /// Create a writable compact registry or require an existing compact registry.
        #[arg(long, conflicts_with = "reconcile")]
        compact: bool,
        /// Create a standalone read-only image for a single static source.
        #[arg(long, conflicts_with_all = ["compact", "reconcile", "authoritative_restore"])]
        compact_read_only: bool,
        #[arg(long)]
        source: String,
        #[arg(long)]
        file: PathBuf,
        /// Acknowledge replacement of an authoritative source by a trusted operator.
        #[arg(long)]
        authoritative_restore: bool,
        /// Reconcile a snapshot-only source offline, retaining unchanged records.
        #[arg(long, conflicts_with = "authoritative_restore")]
        reconcile: bool,
        /// Keep this exact filtered NRTMv3 cursor during a bounded offline correction.
        #[arg(long, requires_all = ["reconcile", "repair_max_changes", "acknowledge_same_serial_repair"], value_parser = clap::value_parser!(u64).range(1..))]
        repair_nrtm3_serial: Option<u64>,
        /// Maximum inserted, modified and deleted objects in a same-serial correction.
        #[arg(long, requires = "repair_nrtm3_serial", value_parser = clap::value_parser!(u64).range(1..=4096))]
        repair_max_changes: Option<u64>,
        /// Acknowledge independently proven snapshot drift at an unchanged upstream cursor.
        #[arg(long, requires_all = ["reconcile", "repair_nrtm3_serial", "repair_max_changes"])]
        acknowledge_same_serial_repair: bool,
        /// Last serial published elsewhere, for rebuilding an older authoritative copy.
        #[arg(long, requires = "authoritative_restore")]
        serial_floor: Option<u64>,
    },
}

static LOG_FILTER: OnceLock<tracing_subscriber::reload::Handle<EnvFilter, Registry>> =
    OnceLock::new();

// RUST_LOG, then the validated `log_level` key, then info.
fn log_filter(level: Option<&str>) -> EnvFilter {
    EnvFilter::try_from_default_env()
        .ok()
        .or_else(|| level.and_then(|level| EnvFilter::try_new(level).ok()))
        .unwrap_or_else(|| EnvFilter::new("info"))
}

fn set_log_level(level: Option<&str>) {
    if let Some(handle) = LOG_FILTER.get() {
        let _ = handle.reload(log_filter(level));
    }
}

/// The file contents one validated configuration was built from.
struct Parsed {
    main: toml::Table,
    rpki: Option<toml::Table>,
}

fn load_config(path: &Path, rpki_config: Option<&Path>) -> Result<(Config, Parsed)> {
    let (mut config, main) = Config::load_with_table(path)?;
    let mut rpki = None;
    if let Some(path) = rpki_config {
        ensure!(
            config.rpki.is_none(),
            "specify either [rpki] or --rpki-config"
        );
        let contents = fs::read_to_string(path)?;
        let settings: rpki::Config = toml::from_str(&contents).context("invalid RPKI settings")?;
        settings.check(&config.database)?;
        config.rpki = Some(settings);
        rpki = Some(toml::from_str(&contents).context("invalid RPKI settings")?);
    }
    ensure!(
        config.authoritative_rpki_sources.is_empty() || config.rpki.is_some(),
        "authoritative_rpki_sources requires [rpki] or --rpki-config"
    );
    Ok((config, Parsed { main, rpki }))
}

/// The files a running server reads again on SIGHUP.
struct ConfigFiles {
    path: PathBuf,
    rpki: Option<PathBuf>,
    /// The contents the running configuration was loaded from: later reloads
    /// are compared with what is running, not with a later read of the files.
    started: Parsed,
    /// A compact database restricts some reloadable keys as well.
    compact: bool,
    /// `--prefix-lists` was given.
    prefix_lists: bool,
}

/// Startup checks of the configuration which depend on the registry.
fn check_store(config: &Config, store: &Store) -> Result<()> {
    // Without prepared pages, a large import would hold the writer lock for minutes.
    ensure!(
        config.imports.is_empty() || store.is_compact(),
        "[imports] requires a compact database: create a copy with `database to-compact`, or move the empty file away"
    );
    for (source, mirror) in &config.nrtm4_sync {
        mirror_worker::v4::validate_start(store, source, mirror)?;
    }
    Ok(())
}

impl ConfigFiles {
    /// Read and check the whole file. A file accepted here would also start
    /// the daemon, and changes nothing that needs a restart.
    fn read(&self, store: &Store, running: &Reloadable) -> Result<Config> {
        let (mut config, new) = load_config(&self.path, self.rpki.as_deref())?;
        if self.prefix_lists {
            config.prefix_lists.enabled = true;
            config.check_prefix_lists()?;
        }
        if self.compact {
            storage::compact::validate(&config, &config.sources[0])?;
        }
        rpsl_export::check_directories(&config.exports)?;
        nrtm4_publish::schedule::check_files(&config)?;
        let mut restart: Vec<_> = Config::changed_keys(&self.started.main, &new.main)
            .into_iter()
            .filter(|key| {
                // The file of a compact database is built for its one source.
                !config::RELOADABLE_KEYS.contains(&key.as_str())
                    || (self.compact && key == "sources")
            })
            .collect();
        if self.started.rpki != new.rpki {
            restart.push("--rpki-config".into());
        }
        ensure!(
            restart.is_empty(),
            "restart required for changed keys: {}",
            restart.join(", ")
        );
        check_store(&config, store)?;
        // The global order of changes is kept for a fixed list of sources.
        let streamed = store.events().is_some()
            || running.event_stream_access_list.is_some()
            || config.event_stream_access_list.is_some();
        ensure!(
            !streamed
                || running.http_sources()
                    == config.http_sources.as_ref().unwrap_or(&config.sources),
            "restart required for changed keys: {}, because the event stream is in use",
            if running.http_sources.is_some() || config.http_sources.is_some() {
                "http_sources"
            } else {
                "sources"
            }
        );
        Ok(config)
    }
}

/// The HTTP listener and the routes it serves at present.
struct Http {
    service: Arc<graphql::HttpService>,
    routes: watch::Sender<axum::routing::MethodRouter>,
    authoritative: HashSet<String>,
    whois: SocketAddr,
}

impl Http {
    fn view(
        live: &Arc<Reloadable>,
        authoritative: &HashSet<String>,
        whois: SocketAddr,
    ) -> graphql::HttpView {
        graphql::HttpView {
            sources: live.http_sources().to_vec(),
            source_aliases: live.source_aliases.clone(),
            whois_sources: live.http_whois_sources.clone(),
            whois: live.whois.clone(),
            status: status_page::Settings {
                live: Some(live.clone()),
                whois: Some(whois),
                authoritative: authoritative.clone(),
            },
        }
    }
}

/// Validate everything before applying anything. An invalid file, or a change
/// outside the reloadable keys, leaves every running setting alone. The
/// returned configuration is for the workers, the only part not yet applied.
fn reload(
    files: &ConfigFiles,
    store: &Store,
    live: &watch::Sender<Arc<Reloadable>>,
    http: Option<&Http>,
    workers: Option<&workers::Workers>,
) -> Result<Arc<Config>> {
    let config = files.read(store, &live.borrow())?;
    if let Some(workers) = workers {
        workers.check(&config)?;
    }
    let next = Arc::new(config.reloadable());
    let routes = http
        .map(|http| {
            let view = Http::view(&next, &http.authoritative, http.whois);
            http.service.routes(view)
        })
        .transpose()?;
    set_log_level(next.log_level.as_deref());
    public_http::reload(next.http_public_policy);
    live.send_replace(next);
    if let Some((http, routes)) = http.zip(routes) {
        let _ = http.routes.send_replace(routes);
    }
    Ok(Arc::new(config))
}

#[cfg_attr(not(unix), allow(dead_code))]
enum Signal {
    Stop,
    Reload,
    Ignored,
}

struct Signals {
    #[cfg(unix)]
    streams: [tokio::signal::unix::Signal; 4],
}

impl Signals {
    fn new() -> io::Result<Self> {
        #[cfg(unix)]
        {
            use tokio::signal::unix::{SignalKind, signal};
            // HUP and USR1 otherwise keep their default action and kill the
            // daemon when an operator or logrotate hook follows IRRd habits.
            Ok(Self {
                streams: [
                    signal(SignalKind::terminate())?,
                    signal(SignalKind::interrupt())?,
                    signal(SignalKind::hangup())?,
                    signal(SignalKind::user_defined1())?,
                ],
            })
        }
        #[cfg(not(unix))]
        Ok(Self {})
    }

    async fn next(&mut self) -> io::Result<Signal> {
        #[cfg(unix)]
        {
            let [terminate, interrupt, hangup, user1] = &mut self.streams;
            Ok(tokio::select! {
                _ = terminate.recv() => Signal::Stop,
                _ = interrupt.recv() => Signal::Stop,
                _ = hangup.recv() => Signal::Reload,
                _ = user1.recv() => Signal::Ignored,
            })
        }
        #[cfg(not(unix))]
        tokio::signal::ctrl_c().await.map(|()| Signal::Stop)
    }

    async fn stop(&mut self) {
        while !matches!(self.next().await, Ok(Signal::Stop) | Err(_)) {}
    }
}

/// The server's runtime with its signal streams already registered. A signal
/// which arrives before `serve` polls them stays pending.
fn service_runtime(
    workers: Option<usize>,
    blocking: Option<usize>,
) -> Result<(tokio::runtime::Runtime, Signals)> {
    let mut runtime = tokio::runtime::Builder::new_multi_thread();
    if let Some(threads) = workers {
        runtime.worker_threads(threads);
    }
    if let Some(threads) = blocking {
        runtime.max_blocking_threads(threads);
    }
    let runtime = runtime.enable_all().build()?;
    let signals = {
        let _context = runtime.enter();
        Signals::new().context("registering signal handlers")?
    };
    Ok((runtime, signals))
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    let (filter, handle) = tracing_subscriber::reload::Layer::new(log_filter(None));
    tracing_subscriber::registry()
        .with(filter)
        .with(
            tracing_subscriber::fmt::layer()
                .json()
                .with_writer(std::io::stderr),
        )
        .init();
    let _ = LOG_FILTER.set(handle);
    #[cfg(target_os = "linux")]
    if let Command::ValidationWorker {
        tal_dir,
        cache_dir,
        parallel,
        allow_nonstandard_authorities,
    } = &cli.command
    {
        return rpki::collector::worker(
            tal_dir,
            cache_dir,
            *parallel,
            *allow_nonstandard_authorities,
        );
    }
    if let Command::MailDeliver(options) = cli.command {
        return delivery::run(options);
    }
    if let Command::Source {
        command:
            SourceCommand::FetchSnapshots {
                output,
                urls,
                max_file_bytes,
                max_total_bytes,
                timeout_seconds,
                parallel,
            },
    } = &cli.command
    {
        let report = source_fetch::fetch(
            urls,
            output,
            source_fetch::Limits {
                max_file_bytes: *max_file_bytes,
                max_total_bytes: *max_total_bytes,
                timeout: Duration::from_secs(*timeout_seconds),
                parallel: usize::from(*parallel),
            },
        );
        return match report {
            Ok(report) => {
                println!("{}", serde_json::to_string(&report)?);
                Ok(())
            }
            Err(error) => {
                eprintln!("{}", serde_json::to_string(&error)?);
                Err(error.into())
            }
        };
    }
    let (mut config, started) = load_config(&cli.config, cli.rpki_config.as_deref())?;
    set_log_level(config.log_level.as_deref());
    // Before the database opens: recovery or a large image can take minutes,
    // and until the handlers exist a reload would kill the starting daemon.
    let service = matches!(cli.command, Command::Server { .. })
        .then(|| service_runtime(config.worker_threads, config.max_blocking_threads))
        .transpose()?;
    if matches!(cli.command, Command::Config { .. }) {
        ensure!(
            !config.rpki_rov_filter || config.rpki.is_some(),
            "rpki_rov_filter requires [rpki] or --rpki-config"
        );
    }
    // Independent tools (notably the RPKI scheduler) may run under a
    // different account with no access to the registry at all. Account
    // commands use a separate ACL while the server owns the Windows file
    // lock. Only actions which actually need a store should open it.
    let packed = !matches!(
        &cli.command,
        Command::Config { .. }
            | Command::Rpki { .. }
            | Command::InspectRis(_)
            | Command::Account { .. }
            | Command::Source {
                command: SourceCommand::VerifyNrtm4 { .. }
                    | SourceCommand::ReconcileSnapshot { .. }
            }
    ) && storage::compact::detected(&config.database)?;
    if packed {
        ensure!(
            matches!(
                &cli.command,
                Command::Server {
                    repack_to: None,
                    ..
                } | Command::Database {
                    command: DatabaseCommand::Verify | DatabaseCommand::Count { .. }
                } | Command::Export {
                    command: ExportCommand::Snapshot { .. }
                } | Command::Source {
                    command: SourceCommand::Status { .. } | SourceCommand::History { .. }
                }
            ),
            "compact database is read-only, use a new file to import a replacement"
        );
    }
    match cli.command {
        Command::MailDeliver(_) => unreachable!(),
        Command::Account { command } => accounts::run(&config, command)?,
        Command::Source {
            command: SourceCommand::FetchSnapshots { .. },
        } => {
            anyhow::bail!("snapshot fetch dispatch was not completed")
        }

        Command::InspectRis(args) => {
            println!("{}", ris_history::inspect(args, config.rpki.as_ref())?)
        }
        #[cfg(target_os = "linux")]
        Command::ValidationWorker { .. } => unreachable!(),
        Command::Rpki { command } => rpki::execute(
            config.rpki.as_ref().context("configure [rpki] first")?,
            command,
        )?,

        Command::Source {
            command:
                SourceCommand::ReconcileSnapshot {
                    source,
                    file,
                    timeout_seconds,
                },
        } => {
            ensure!(
                config.snapshot_only(&source),
                "online snapshots require a configured snapshot-only mirror source"
            );
            let socket = config
                .snapshot_control_socket
                .as_deref()
                .context("snapshot_control_socket is not configured")?;
            let report = snapshot_control::request(
                socket,
                &source,
                &file,
                config.max_snapshot_bytes,
                Duration::from_secs(timeout_seconds),
            )?;
            println!("{report}");
        }
        Command::Source {
            command: SourceCommand::PublishNrtm4(options),
        } => {
            println!("{}", nrtm4_publish::run(&config, options)?);
        }
        Command::Source {
            command:
                SourceCommand::ApplyNrtm4 {
                    source,
                    notification,
                    public_key,
                    files,
                },
        } => {
            let store = open_nrtm4_source(&config, &source)?;
            let result = nrtm4_apply::apply(
                &store,
                &source,
                &notification,
                public_key.as_deref(),
                &files,
                config.max_snapshot_bytes,
            )?;
            println!("{result}");
        }
        Command::Source {
            command:
                SourceCommand::SyncNrtm4 {
                    source,
                    notification_url,
                    public_key,
                    timeout_seconds,
                },
        } => {
            let store = open_nrtm4_source(&config, &source)?;
            let public_key = public_key
                .as_deref()
                .map(|path| nrtm4_local::read_small(path, nrtm4::MAX_PUBLIC_KEY_BYTES))
                .transpose()?;
            let fetcher = nrtm4_remote::Fetcher::new(
                &notification_url,
                Duration::from_secs(config.io_timeout_seconds.min(30)),
                Duration::from_secs(timeout_seconds),
            )?;
            let compact = fetcher.notification()?;
            let result = nrtm4_apply::apply_remote(
                &store,
                &source,
                &compact,
                public_key.as_deref(),
                config.max_snapshot_bytes,
                |reference, remaining| fetcher.file(reference, remaining),
            )?;
            println!("{result}");
        }
        Command::Source {
            command:
                SourceCommand::VerifyNrtm4 {
                    source,
                    notification,
                    public_key,
                    snapshot,
                    delta,
                    delta_version,
                },
        } => {
            ensure!(config.sources.contains(&source), "source is not configured");
            let selected = snapshot
                .as_deref()
                .map(nrtm4_local::SelectedFile::Snapshot)
                .or_else(|| {
                    delta
                        .as_deref()
                        .zip(delta_version)
                        .map(|(path, version)| nrtm4_local::SelectedFile::Delta(path, version))
                });
            let result = nrtm4_local::verify(
                &source,
                &notification,
                &public_key,
                selected,
                config.max_snapshot_bytes,
            )?;
            println!("{result}");
        }
        Command::Config {
            command: ConfigCommand::Check,
        } => {
            RoutePolicy::load(&config)?;
            rpsl_export::check_directories(&config.exports)?;
            nrtm4_publish::schedule::check_files(&config)?;
            println!("configuration valid");
        }
        Command::Database {
            command: DatabaseCommand::Project { file, include_rpki },
        } => {
            println!(
                "{}",
                storage::projection::project(&config, &file, include_rpki)?
            );
        }
        Command::Database {
            command: DatabaseCommand::Verify,
        } => {
            let objects = if packed {
                storage::compact::verify(&config)?
            } else {
                Store::open_existing_with_cache(&config.database, config.database_cache_bytes())?
                    .verify()?
            };
            println!("{}", serde_json::json!({ "objects": objects }));
        }
        Command::Database {
            command: DatabaseCommand::Stats,
        } => {
            let store =
                Store::open_existing_with_cache(&config.database, config.database_cache_bytes())?;
            let mut usage = serde_json::to_value(store.storage_usage()?)?;
            usage["file"] = database_file_usage(&config.database)?;
            println!("{usage}");
        }
        Command::Database {
            command: DatabaseCommand::Repack { file },
        } => {
            backup::require_absent(&file)?;
            let store =
                Store::open_existing_with_cache(&config.database, config.database_cache_bytes())?;
            let before = database_file_usage(&config.database)?;
            let started = Instant::now();
            let mut report =
                serde_json::to_value(store.repack(&file, config.database_cache_bytes())?)?;
            report["source_file"] = before;
            report["output_file"] = database_file_usage(&file)?;
            report["elapsed_seconds"] = started.elapsed().as_secs_f64().into();
            println!("{report}");
        }
        Command::Database {
            command: DatabaseCommand::ToCompact { file },
        } => {
            backup::require_absent(&file)?;
            let store =
                Store::open_existing_with_cache(&config.database, config.database_cache_bytes())?;
            let (objects, sources) = store.to_compact(&file)?;
            println!(
                "{}",
                serde_json::json!({"objects": objects, "sources": sources})
            );
        }
        Command::Database {
            command: DatabaseCommand::Count { by_class },
        } => {
            let store = if packed {
                storage::compact::open(&config)?
            } else {
                Store::open_existing_with_cache(&config.database, config.database_cache_bytes())?
            };
            let mut report =
                serde_json::json!({"objects": store.object_count()?, "integrity_verified": false});
            if by_class {
                report["class_counts"] = serde_json::to_value(store.class_counts()?)?;
            }
            println!("{report}");
        }
        Command::Database {
            command: DatabaseCommand::Backup { file },
        } => {
            let bytes = backup::create(&config.database, &file, config.database_cache_bytes())?;
            println!("{}", serde_json::json!({ "database_bytes": bytes }));
        }
        Command::Database {
            command: DatabaseCommand::Restore { file },
        } => {
            let bytes = backup::restore(&file, &config.database, config.database_cache_bytes())?;
            println!("{}", serde_json::json!({ "database_bytes": bytes }));
        }
        Command::Database {
            command: DatabaseCommand::Compact { yes },
        } => {
            ensure!(yes, "database compact requires --yes");
            let before = fs::metadata(&config.database)?.len();
            let mut store = Store::open_for_service_with_cache(
                &config.database,
                config.database_cache_bytes(),
            )?;
            let compacted = store.compact()?;
            // Closing redb can write allocator state and resize the file.
            drop(store);
            let after = fs::metadata(&config.database)?.len();
            println!(
                "{}",
                serde_json::json!({
                    "compacted": compacted, "file_bytes_before": before, "file_bytes_after": after,
                })
            );
        }
        Command::Import {
            command:
                ImportCommand::Snapshot {
                    compact,
                    compact_read_only,
                    source,
                    file,
                    authoritative_restore,
                    reconcile,
                    repair_nrtm3_serial,
                    repair_max_changes,
                    acknowledge_same_serial_repair,
                    serial_floor,
                },
        } => {
            ensure!(config.sources.contains(&source), "source is not configured");
            ensure!(
                !config.nrtm4_sync.contains_key(&source),
                "scheduled NRTMv4 sources cannot import generic snapshots"
            );
            ensure!(
                config.authoritative_sources.contains(&source) == authoritative_restore,
                "authoritative sources require --authoritative-restore for snapshot replacement"
            );
            let repair_classes = if repair_nrtm3_serial.is_some() {
                ensure!(
                    acknowledge_same_serial_repair && reconcile,
                    "same-serial repair requires explicit acknowledgement and reconciliation"
                );
                ensure!(
                    !config.nrtm3_serve.contains_key(&source),
                    "same-serial repair cannot alter a source serving downstream NRTM"
                );
                let mirror = config
                    .nrtm3_sync
                    .get(&source)
                    .context("same-serial repair requires a configured filtered mirror")?;
                ensure!(
                    !mirror.object_class_filter.is_empty(),
                    "same-serial repair requires explicit configured retained classes"
                );
                Some(mirror.object_class_filter.clone())
            } else {
                None
            };
            let start = Instant::now();
            let records = import::snapshot(&file, config.max_snapshot_bytes)?;
            if compact_read_only {
                let objects = storage::compact::create(&config, &source, records)?;
                println!(
                    "{}",
                    serde_json::json!({"source":source,"objects":objects,"elapsed_seconds":start.elapsed().as_secs_f64(),"format":"compact-v1"})
                );
                return Ok(());
            }
            // Publish the first compact import only after the transaction commits.
            let stage = if compact && !config.database.try_exists()? {
                backup::require_absent(&config.database)?;
                Some(backup::stage_for(&config.database)?)
            } else {
                None
            };
            let store = if let Some(file) = &stage {
                Store::create_compact(file.as_file().try_clone()?, config.database_cache_bytes())?
            } else if compact || repair_nrtm3_serial.is_some() {
                let store = Store::open_existing_with_cache(
                    &config.database,
                    config.database_cache_bytes(),
                )?;
                ensure!(
                    !compact || store.is_compact(),
                    "existing database is not compact, use database to-compact to create a separate copy"
                );
                store
            } else {
                Store::open_with_cache(&config.database, config.database_cache_bytes())?
            };
            let mut changes = None;
            let objects = if let Some(serial) = repair_nrtm3_serial {
                let report = store.repair_nrtm3_snapshot(
                    &source,
                    serial,
                    repair_classes
                        .as_ref()
                        .context("missing repair source policy")?,
                    repair_max_changes.context("missing repair change budget")?,
                    records,
                )?;
                let objects = report.objects;
                changes = Some(report);
                objects
            } else if authoritative_restore {
                store.replace_authoritative_source(&source, records, serial_floor)?
            } else if reconcile {
                let report = store.reconcile_snapshot(&source, records)?;
                let objects = report.objects;
                changes = Some(report);
                objects
            } else {
                import::replace(&store, &source, records)?
            };
            drop(store);
            if let Some(file) = stage {
                backup::publish(file, &config.database).context("publishing compact registry")?;
            }
            let mut result = serde_json::json!({
                "source": source, "objects": objects, "elapsed_seconds": start.elapsed().as_secs_f64()
            });
            if let Some(report) = changes {
                let values = serde_json::to_value(report)?;
                result
                    .as_object_mut()
                    .context("invalid reconciliation result")?
                    .extend(
                        values
                            .as_object()
                            .context("invalid reconciliation report")?
                            .clone(),
                    );
            }
            if let Some(serial) = repair_nrtm3_serial {
                result["repaired_serial"] = serial.into();
            }
            println!("{result}");
        }

        Command::Server {
            authority,
            authoritative_override_hash_file,
            suspension_hash_file,
            prefix_lists,
            rpki_rov_filter,
            repack_to,
            repack_cache_mib,
        } => {
            authority.check(&config)?;
            let suspension = if let Some(file) = suspension_hash_file {
                ensure!(
                    config.http_authoritative_updates
                        && !config.http_public_queries
                        && config.http_listen.is_some_and(|a| a.ip().is_loopback()),
                    "suspension requires private authoritative HTTP"
                );
                Some(submission_http::load_hash(&file)?)
            } else {
                None
            };
            let operator = submission_http::load_operator(
                &config,
                authoritative_override_hash_file.as_deref(),
                suspension.as_deref(),
            )?;
            config.rpki_rov_filter |= rpki_rov_filter;
            ensure!(
                !config.rpki_rov_filter || config.rpki.is_some(),
                "rpki_rov_filter requires [rpki] or --rpki-config"
            );
            if prefix_lists {
                config.prefix_lists.enabled = true;
                config.check_prefix_lists()?;
            }
            rpsl_export::check_directories(&config.exports)?;
            nrtm4_publish::schedule::check_files(&config)?;
            let maintenance = repack_to
                .map(|path| -> Result<_> {
                    backup::require_absent(&path)?;
                    let cache = usize::try_from(
                        repack_cache_mib.unwrap_or(config.database_cache_mib as u64),
                    )?
                    .checked_mul(1024 * 1024)
                    .context("maintenance cache budget overflow")?;
                    Ok((path, cache))
                })
                .transpose()?;
            let route_policy = RoutePolicy::load(&config)?;
            // The daemon loads the first snapshot itself, so there may be no file yet.
            // The file can also be absent because its volume is not mounted: a new
            // one is right only if every source can be downloaded again.
            if !config.imports.is_empty() && !config.database.try_exists()? {
                let kept: Vec<_> = config
                    .sources
                    .iter()
                    .filter(|source| !config.imports.contains_key(*source))
                    .map(String::as_str)
                    .collect();
                ensure!(
                    kept.is_empty(),
                    "database {} is missing, and [imports] cannot load {}: mount or restore it, or create it with `import snapshot --compact`",
                    config.database.display(),
                    kept.join(", ")
                );
                let stage = backup::stage_for(&config.database)?;
                Store::create_compact(stage.as_file().try_clone()?, config.database_cache_bytes())?;
                backup::publish(stage, &config.database).context("creating the registry")?;
            }
            let store = Arc::new(
                if packed {
                    storage::compact::open(&config)?
                } else {
                    Store::open_for_service_with_cache(
                        &config.database,
                        config.database_cache_bytes(),
                    )?
                }
                .with_suspension(suspension)
                .with_authoritative_override(operator)
                .with_accounts(config.accounts.clone(), &config.database)
                .with_key_lifecycle(config.key_lifecycle_sources.clone())
                .with_auth_policies(config.auth_policies())
                .with_query_policy(crate::storage::policy::Policy::load(&config)?)
                .with_route_policy(route_policy)
                .with_rpki(config.rpki.is_some())
                .with_rpki_filter(config.rpki_rov_filter)
                .with_rpki_excluded(config.rpki_excluded_sources.clone())
                .with_replies(storage::Replies::new(
                    config.whois.reply_memory_bytes,
                    config.max_blocking_threads,
                )),
            );
            let files = ConfigFiles {
                started,
                path: cli.config,
                rpki: cli.rpki_config,
                compact: packed,
                prefix_lists,
            };
            check_store(&config, &store)?;
            let (runtime, signals) = service.context("server runtime was not started")?;
            let result = runtime.block_on(serve(
                config,
                store,
                maintenance,
                *authority,
                files,
                signals,
            ));
            // An implicit drop waits for every blocking job and detached
            // connection task; the drain inside serve was already bounded.
            runtime.shutdown_timeout(Duration::from_secs(5));
            result?;
        }
        Command::Export {
            command:
                ExportCommand::Snapshot {
                    source,
                    file,
                    include_sensitive: _,
                    public,
                },
        } => {
            ensure!(config.sources.contains(&source), "source is not configured");
            let store = if packed {
                storage::compact::open(&config)?
            } else {
                Store::open_existing_with_cache(&config.database, config.database_cache_bytes())?
            };
            let report = if public {
                let (objects, serial) =
                    export(&file, |output| store.export_public_source(&source, output))?;
                serde_json::json!({ "source": source, "objects": objects, "serial": serial })
            } else {
                let objects = export(&file, |output| store.export_source(&source, output))?;
                serde_json::json!({ "source": source, "objects": objects })
            };
            println!("{report}");
        }
        Command::Source {
            command: SourceCommand::Purge { source, yes },
        } => {
            ensure!(yes, "source purge requires --yes");
            let store = open_source(&config, &source)?;
            if config.authoritative_sources.contains(&source) {
                store.replace_authoritative_source(&source, std::iter::empty(), None)?;
            } else {
                store.replace_source(&source, std::iter::empty())?;
            }
            println!(
                "{}",
                serde_json::json!({ "source": source, "purged": true })
            );
        }
        Command::Source {
            command: SourceCommand::Status { source },
        } => {
            let store = open_source_metadata(&config, &source, packed)?;
            let serial = store.source_serial(&source)?;
            let local_serial = store.source_local_serial(&source)?;
            let nrtm4 = store.nrtm4_state(&source)?.map(|state| {
                serde_json::json!({
                    "session_id": state.session_id, "version": state.version,
                })
            });
            println!(
                "{}",
                serde_json::json!({ "source": source, "serial": serial, "local_serial": local_serial, "nrtm4": nrtm4 })
            );
        }
        Command::Source {
            command: SourceCommand::History { source, limit },
        } => {
            let store = open_source_metadata(&config, &source, packed)?;
            let history = store.source_history(&source, limit)?;
            println!("{}", serde_json::to_string(&history)?);
        }
        Command::Source {
            command:
                SourceCommand::ApplyNrtm3 {
                    source,
                    file,
                    base_serial,
                },
        } => {
            ensure!(
                !config.authoritative_sources.contains(&source),
                "source is authoritative"
            );
            ensure!(
                !config.nrtm4_sync.contains_key(&source),
                "scheduled NRTMv4 sources cannot receive NRTMv3 updates"
            );
            let store = open_source(&config, &source)?;
            let input = BufReader::new(File::open(file).context("opening NRTMv3 transcript")?);
            let serial = apply_nrtm3(
                &store,
                &source,
                base_serial,
                input,
                config.max_snapshot_bytes,
            )?;
            print_serial(&source, Some(serial));
        }
        Command::Source {
            command:
                SourceCommand::SyncNrtm3 {
                    source,
                    endpoint,
                    base_serial,
                    timeout_seconds,
                    end_serial,
                },
        } => {
            ensure!(
                !config.authoritative_sources.contains(&source),
                "source is authoritative"
            );
            ensure!(
                !config.nrtm4_sync.contains_key(&source),
                "scheduled NRTMv4 sources cannot receive NRTMv3 updates"
            );
            let store = open_source(&config, &source)?;
            let committed = store.source_serial(&source)?;
            let base = match (committed, base_serial) {
                (Some(base), None) | (None, Some(base)) => base,
                (Some(_), Some(_)) => anyhow::bail!("source already has a committed serial"),
                (None, None) => anyhow::bail!("first sync requires --base-serial"),
            };
            let start = base
                .checked_add(1)
                .context("source serial cannot advance")?;
            let mirror = config
                .nrtm3_sync
                .get(&source)
                .filter(|mirror| mirror.endpoint == endpoint);
            let encoding = mirror.map(|mirror| mirror.encoding).unwrap_or_default();
            let filter = mirror
                .filter(|mirror| !mirror.object_class_filter.is_empty())
                .map(|mirror| &mirror.object_class_filter);
            let timeout = Duration::from_secs(timeout_seconds.unwrap_or(config.io_timeout_seconds));
            let response = match end_serial {
                Some(end) => nrtm_client::fetch_staged_until(
                    &endpoint,
                    &source,
                    start,
                    Some(end),
                    timeout,
                    config.max_snapshot_bytes,
                ),
                None => nrtm_client::fetch_staged(
                    &endpoint,
                    &source,
                    start,
                    timeout,
                    config.max_snapshot_bytes,
                ),
            }?;
            match response {
                Some(input) => {
                    let transcript = nrtm3::Reader::with_encoding(
                        input,
                        &source,
                        config.max_snapshot_bytes,
                        encoding,
                        filter.is_some(),
                    )
                    .map_err(anyhow::Error::msg)?;
                    ensure!(
                        end_serial.is_none_or(|end| transcript.range().1 <= end),
                        "NRTMv3 response exceeds requested end serial"
                    );
                    let serial = if let Some(classes) = filter {
                        store.apply_nrtm3_filtered_if(
                            &source,
                            transcript.range(),
                            base_serial,
                            transcript,
                            Some(classes),
                            || true,
                        )?
                    } else {
                        store.apply_nrtm3(&source, transcript.range(), base_serial, transcript)?
                    };
                    print_serial(&source, Some(serial));
                }
                None => {
                    if let Some(classes) = filter {
                        store.confirm_mirror_base(&source, base, classes)?;
                    }
                    println!(
                        "{}",
                        serde_json::json!({
                            "source":source, "serial":store.source_serial(&source)?, "up_to_date":true,
                        })
                    );
                }
            }
        }
        Command::MailUpdate {
            source,
            file,
            spool,
            delete,
        } => {
            let request =
                signed_update::Request::read_mail(&config, &source, &file, &spool, delete)?;
            let store =
                open_update_store(&config, &source, std::slice::from_ref(request.change()))?;
            store.apply_signed_update(request)?;
            println!(
                "{}",
                serde_json::json!({"source":source,"changed":1,"spooled":true})
            );
        }
        Command::SignedUpdate {
            source,
            file,
            signature,
            delete,
        } => {
            let request =
                signed_update::Request::read(&config, &source, &file, &signature, delete)?;
            let store =
                open_update_store(&config, &source, std::slice::from_ref(request.change()))?;
            store.apply_signed_update(request)?;
            println!("{}", serde_json::json!({ "source": source, "changed": 1 }));
        }
        Command::Update {
            source,
            file,
            delete,
            revocation,
        } => {
            ensure!(
                config.authoritative_sources.contains(&source),
                "source is not authoritative"
            );
            let mut changes = Vec::new();
            for object in import::snapshot(&file, config.max_snapshot_bytes.min(2 * 1024 * 1024))? {
                ensure!(
                    changes.len() < authoritative::MAX_CHANGES,
                    "too many authoritative changes"
                );
                let object = object?;
                changes.push(if delete {
                    authoritative::Change::Delete(object)
                } else {
                    authoritative::Change::Upsert(object)
                });
            }
            let passwords = read_update_passwords()?;
            let store = open_update_store(&config, &source, &changes)?;
            let changed = if let Some(path) = revocation {
                let signature = signed_update::read_bounded(&path, 2048)?;
                store.apply_key_revocation(&source, changes, &passwords, &signature)?;
                1
            } else {
                store.apply_authoritative(&source, changes, &passwords)?
            };
            println!(
                "{}",
                serde_json::json!({ "source": source, "changed": changed })
            );
        }
    }
    Ok(())
}

fn open_update_store(
    config: &Config,
    source: &str,
    changes: &[authoritative::Change],
) -> Result<Store> {
    let route_policy = RoutePolicy::load(config)?;
    let store = open_source(config, source)?.with_route_policy(route_policy);
    if config.authoritative_rpki_sources.contains(source)
        && changes.iter().any(|change| {
            matches!(change, authoritative::Change::Upsert(object)
            if matches!(object.class.as_str(),"route"|"route6"))
        })
    {
        let cfg = config
            .rpki
            .as_ref()
            .context("missing authoritative RPKI configuration")?;
        store.publish_rpki(Some(Arc::new(rpki::read_snapshot(cfg)?)));
    }
    Ok(store)
}

fn read_update_passwords() -> Result<Zeroizing<Vec<String>>> {
    const LIMIT: u64 = 2048;
    let stdin = io::stdin();
    ensure!(
        !stdin.is_terminal(),
        "pipe one password per line to standard input"
    );
    let mut input = Zeroizing::new(String::new());
    stdin
        .lock()
        .take(LIMIT + 1)
        .read_to_string(&mut input)
        .context("reading submission credentials")?;
    ensure!(
        input.len() as u64 <= LIMIT,
        "submission credentials exceed byte limit"
    );
    let passwords = Zeroizing::new(input.lines().map(str::to_owned).collect::<Vec<_>>());
    ensure!(
        (1..=20).contains(&passwords.len()),
        "provide between 1 and 20 passwords"
    );
    Ok(passwords)
}

fn open_nrtm4_source(config: &Config, source: &str) -> Result<Store> {
    ensure!(
        !config.authoritative_sources.contains(source),
        "source is authoritative"
    );
    ensure!(
        config.sources.iter().any(|name| name == source),
        "source is not configured"
    );
    if config.database.exists() {
        Store::open_for_service_with_cache(&config.database, config.database_cache_bytes())
    } else {
        Store::open_with_cache(&config.database, config.database_cache_bytes())
    }
}

fn open_source_metadata(config: &Config, source: &str, packed: bool) -> Result<Store> {
    if packed {
        ensure!(config.snapshot_only(source), "source is not configured");
        storage::compact::open(config)
    } else {
        open_source(config, source)
    }
}

fn open_source(config: &Config, source: &str) -> Result<Store> {
    ensure!(
        config.sources.iter().any(|configured| configured == source),
        "source is not configured"
    );
    Ok(
        Store::open_for_service_with_cache(&config.database, config.database_cache_bytes())?
            .with_key_lifecycle(config.key_lifecycle_sources.clone())
            .with_auth_policies(config.auth_policies()),
    )
}

fn apply_nrtm3(
    store: &Store,
    source: &str,
    base_serial: Option<u64>,
    input: impl BufRead,
    max_bytes: u64,
) -> Result<u64> {
    let transcript = nrtm3::Reader::new(input, source, max_bytes).map_err(anyhow::Error::msg)?;
    store.apply_nrtm3(source, transcript.range(), base_serial, transcript)
}

fn print_serial(source: &str, serial: Option<u64>) {
    println!(
        "{}",
        serde_json::json!({ "source": source, "serial": serial })
    );
}

async fn serve(
    config: Config,
    store: Arc<Store>,
    maintenance: Option<(PathBuf, usize)>,
    authority: AuthorityServices,
    files: ConfigFiles,
    mut signals: Signals,
) -> Result<()> {
    let config = Arc::new(config);
    let (reloaded, live) = watch::channel(Arc::new(config.reloadable()));
    let whois = whois::listen(config.listen).context("binding WHOIS")?;
    let http = match config.http_listen {
        Some(address) => Some(
            TcpListener::bind(address)
                .await
                .context("binding GraphQL HTTP")?,
        ),
        None => None,
    };
    #[cfg(unix)]
    let snapshot_listener = config
        .snapshot_control_socket
        .as_deref()
        .map(snapshot_control::bind)
        .transpose()?;
    let bgp_cancel = tokio_util::sync::CancellationToken::new();
    let _bgp_guard = bgp_cancel.clone().drop_guard();
    if let Some(collector) = &config.bgp {
        collector.start(&store, bgp_cancel.clone())?;
    }
    let (stop, stopped) = watch::channel(false);
    let mut services = JoinSet::new();
    if let Some((address, outbox)) = authority.account_listen.zip(authority.account_outbox) {
        services.spawn(accounts::serve_portal(
            &config,
            store.clone(),
            address,
            outbox,
            stopped.clone(),
        ));
    }
    if let Some(options) = authority.mail {
        services.spawn(mail_intake::serve(
            &config,
            store.clone(),
            options,
            stopped.clone(),
        ));
    }
    if let Some(rpki) = config.rpki.clone() {
        services.spawn(crate::rpki::serve(rpki, store.clone(), stopped.clone()));
    }
    #[cfg(unix)]
    if let Some(listener) = snapshot_listener {
        let live = live.clone();
        services.spawn(snapshot_control::serve(
            listener,
            store.clone(),
            move |source: &str| live.borrow().snapshot_sources.contains(source),
            config.database.clone(),
            config.max_snapshot_bytes,
            config.snapshot_control_reserve_bytes,
            stopped.clone(),
        ));
    }
    let mut workers =
        workers::Workers::start(config.clone(), store.clone(), live.clone(), &mut services);
    let http = if let Some(http) = http {
        let update_sources = config
            .http_authoritative_updates
            .then(|| config.authoritative_sources.clone());
        let timeout = Duration::from_secs(config.io_timeout_seconds);
        let mut stopped = stopped.clone();
        // For receiving a request and for a stalled response write. A
        // running handler is not timed here (`runtime::in_flight`).
        let http = runtime::Listener::new(
            http,
            config.http_max_connections,
            timeout * 2 + Duration::from_secs(10),
        );
        let settings = graphql::HttpServiceConfig {
            authoritative_sources: config.authoritative_sources.clone(),
            update_sources,
            partial_submissions: config.http_partial_submissions,
            timeout,
            public_queries: config.http_public_queries,
            resident_lookups: config.graphql_resident_lookups,
            journal_sources: config.graphql_journal_sources.clone(),
            public_policy: config.http_public_policy,
            prefix_lists: config.prefix_lists.clone(),
            event_stream: Some(event_stream::Settings {
                config: config.event_stream,
                live: live.clone(),
                shutdown: stopped.clone(),
                authoritative: config.authoritative_sources.clone(),
                generated_on: config.node.name.clone(),
            }),
            dashboard: dashboard::Metadata {
                mode: "live",
                version: env!("CARGO_PKG_VERSION"),
                node: config.node.clone(),
                sources: Vec::new(),
                whois_listen: whois.local_addr()?.to_string(),
                max_connections: config.max_connections,
                database_cache_mib: config.database_cache_mib,
            },
        };
        let service = Arc::new(graphql::HttpService::new(
            store.clone(),
            settings,
            axum::serve::Listener::local_addr(&http)?,
        ));
        let authoritative = config.authoritative_sources.clone();
        let whois = whois.local_addr()?;
        let address = service.address();
        let view = Http::view(&live.borrow(), &authoritative, whois);
        let (routes, current) = watch::channel(service.routes(view)?);
        // Both sockets are bound. Always in this order, for whoever reads the log.
        tracing::info!(address = %whois, "WHOIS listening");
        tracing::info!(%address, "GraphQL listening");
        services.spawn(graphql::serve_reloadable(
            http,
            service.clone(),
            current,
            async move {
                let _ = stopped.changed().await;
            },
        ));
        Some(Http {
            service,
            routes,
            authoritative,
            whois,
        })
    } else {
        tracing::info!(address = %whois.local_addr()?, "WHOIS listening");
        None
    };
    let cancel = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let maintenance = maintenance.map(|(path, cache)| {
        let store = store.clone();
        let cancel = cancel.clone();
        // Minutes of scanning; never on a query worker.
        runtime::dedicated("rirrd-repack", move || {
            let started = Instant::now();
            match store.repack_with_cancel(&path, cache, Some(&cancel)) {
                Ok(report) => {
                    let mut report = serde_json::to_value(report)?;
                    report["output_file"] = database_file_usage(&path)?;
                    report["elapsed_seconds"] = started.elapsed().as_secs_f64().into();
                    tracing::info!(report = %report, "Online repack completed; candidate is inactive");
                    Ok(())
                }
                Err(error) => {
                    tracing::warn!(error = %error, "Online repack did not publish a candidate; serving database retained");
                    Err(error)
                }
            }
        })
    });
    // At most 20 s, so the packaged TimeoutStopSec=30s is never reached.
    let drain = Duration::from_secs((config.io_timeout_seconds * 2).min(20));
    services.spawn({
        let store = store.clone();
        async move { whois::serve_reloadable(whois, &config, store, stopped, live).await }
    });
    let mut result = loop {
        tokio::select! {
            signal = signals.next() => match signal {
                Ok(Signal::Stop) => break Ok(()),
                Ok(Signal::Reload) => match reload(&files, &store, &reloaded, http.as_ref(), Some(&workers)) {
                    Ok(config) => {
                        workers.reload(config, &mut services);
                        tracing::info!("configuration reloaded");
                    }
                    Err(error) => tracing::error!(error = %format!("{error:#}"), "configuration reload rejected; running settings retained"),
                },
                // Logs go to stderr; there is no file to reopen.
                Ok(Signal::Ignored) => tracing::info!("SIGUSR1 ignored"),
                Err(error) => break Err(error).context("waiting for shutdown"),
            },
            service = services.join_next_with_id() => match service {
                Some(Ok((id, Ok(())))) if workers.ended(id, &mut services) => {}
                Some(Ok((_, Err(error)))) => break Err(error),
                Some(Err(error)) => break Err(error.into()),
                _ => break Err(anyhow::anyhow!("a listener stopped unexpectedly")),
            },
        }
    };
    cancel.store(true, std::sync::atomic::Ordering::Relaxed);
    bgp_cancel.cancel();
    let _ = stop.send(true);
    workers.stop();
    // Fixed, unlike the drain: a commit does not get faster with io_timeout.
    let settle_by = tokio::time::Instant::now() + Duration::from_secs(20);
    let mut forced = false;
    let drained = async {
        let mut outcome = Ok(());
        while let Some(service) = services.join_next().await {
            outcome = outcome.and_then(|()| service?);
        }
        outcome
    };
    let drained = tokio::select! {
        drained = tokio::time::timeout(drain, drained) => drained.ok(),
        _ = signals.stop() => {
            forced = true;
            None
        }
    };
    if let Some(outcome) = drained {
        result = result.and(outcome);
    } else {
        // A stalled peer or a second signal must not hold the process until
        // the supervisor kills it. Committed data is already durable.
        tracing::warn!("shutdown drain cut short; aborting remaining services");
        services.abort_all();
        while services.join_next().await.is_some() {}
    }
    // A mirror apply or snapshot reconcile runs on its own thread, which the
    // abort above and runtime shutdown do not wait for. Let it commit or roll
    // back rather than exit with its write transaction open.
    let settled = forced
        || tokio::select! {
            settled = runtime::settled(settle_by) => settled,
            _ = signals.stop() => true,
        };
    if !settled {
        tracing::warn!("a maintenance job is still running; exiting without its commit");
    }
    // The repack writer must close cleanly before runtime shutdown.
    // Cancellation is checked in scans; engine compaction/fsync must finish.
    if let Some(maintenance) = maintenance {
        let _ = maintenance.await;
    }
    result
}

fn export<T>(path: &Path, write_snapshot: impl FnOnce(&mut dyn Write) -> Result<T>) -> Result<T> {
    let directory = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let mut file =
        tempfile::NamedTempFile::new_in(directory).context("creating export temporary file")?;
    let objects = {
        let mut output = BufWriter::new(file.as_file_mut());
        let objects = write_snapshot(&mut output)?;
        output.flush().context("flushing snapshot")?;
        objects
    };
    file.as_file().sync_all().context("syncing snapshot")?;
    file.persist_noclobber(path)
        .context("publishing snapshot")?;
    Ok(objects)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(unix)]
    #[test]
    fn a_hangup_before_serving_stays_pending_instead_of_ending_the_process() {
        let (runtime, mut signals) = service_runtime(Some(1), None).unwrap();
        // Nothing polls the streams yet, as while the database is opening.
        let sent = std::process::Command::new("kill")
            .args(["-HUP", &std::process::id().to_string()])
            .status()
            .unwrap();
        assert!(sent.success());
        std::thread::sleep(Duration::from_millis(100));
        let next = runtime
            .block_on(async { tokio::time::timeout(Duration::from_secs(5), signals.next()).await });
        assert!(matches!(next, Ok(Ok(Signal::Reload))));
    }

    #[test]
    fn reload_repeats_store_checks_and_reports_the_rpki_file() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("irrd.toml");
        let rpki = dir.path().join("rpki.toml");
        let base = "database = \"db.redb\"\nsources = [\"TEST\"]\nlisten = \"127.0.0.1:0\"\nmax_connections = 4\nio_timeout_seconds = 5\nmax_snapshot_bytes = 4096\n";
        let export = format!("export = {:?}\n", dir.path().join("vrps.json"));
        fs::write(&path, base)?;
        fs::write(&rpki, &export)?;
        let files = |compact| -> Result<_> {
            Ok(ConfigFiles {
                started: load_config(&path, Some(&rpki))?.1,
                path: path.clone(),
                rpki: Some(rpki.clone()),
                compact,
                prefix_lists: false,
            })
        };
        let store = Store::open(&dir.path().join("db.redb"))?;
        let (live, applied) = watch::channel(Arc::new(Config::load(&path)?.reloadable()));
        let (compact, redb) = (files(true)?, files(false)?);
        let rejected = |files: &ConfigFiles| {
            format!(
                "{:#}",
                reload(files, &store, &live, None, None).err().unwrap()
            )
        };

        // A compact database cannot start with NRTMv3 serving, so the file is
        // refused although the key itself is reloadable.
        fs::write(
            &path,
            format!("{base}[nrtm3_serve]\nTEST = [\"127.0.0.1\"]\n"),
        )?;
        assert!(rejected(&compact).starts_with("compact databases require"));
        assert!(applied.borrow().nrtm3_serve.is_empty());
        reload(&redb, &store, &live, None, None)?;
        assert!(applied.borrow().nrtm3_serve.contains_key("TEST"));

        // Only one with prepared pages can load snapshots, and the other
        // compact format is built for its one source.
        fs::write(
            &path,
            format!("{base}[imports.TEST]\nurls = [\"file:///C:/snapshot\"]\n"),
        )?;
        assert!(rejected(&redb).starts_with("[imports] requires a compact database"));
        fs::write(&path, base.replace("TEST", "OTHER"))?;
        assert_eq!(
            rejected(&compact),
            "restart required for changed keys: sources"
        );

        // The RPKI service does not follow its file; say so instead of
        // reporting a reload.
        fs::write(&path, base)?;
        reload(&compact, &store, &live, None, None)?;
        fs::write(&rpki, format!("{export}max_age_seconds = 3600\n"))?;
        assert_eq!(
            rejected(&redb),
            "restart required for changed keys: --rpki-config"
        );
        Ok(())
    }
}
