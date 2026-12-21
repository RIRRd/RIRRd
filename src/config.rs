use std::{
    collections::{HashMap, HashSet},
    fs,
    net::{IpAddr, SocketAddr},
    path::{Path, PathBuf},
};

use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};

pub const DEFAULT_DATABASE_CACHE_MIB: usize = 64;

fn default_snapshot_reserve_bytes() -> u64 {
    2 * 1024 * 1024 * 1024
}

fn default_database_cache_mib() -> usize {
    DEFAULT_DATABASE_CACHE_MIB
}

fn default_http_max_connections() -> usize {
    256
}

/// Top-level keys applied by SIGHUP; a change to any other needs a restart.
pub const RELOADABLE_KEYS: [&str; 5] = [
    "max_connections_per_ip",
    "connection_limit_exempt_ips",
    "nrtm3_serve",
    "http_public_policy",
    "log_level",
];

/// The validated subset of the configuration which a running server follows.
#[derive(Clone)]
pub struct Reloadable {
    pub connections_per_ip: usize,
    /// The derived default does not apply to loopback peers.
    pub per_ip_explicit: bool,
    pub connection_limit_exempt_ips: HashSet<IpAddr>,
    pub nrtm3_serve: HashMap<String, HashSet<IpAddr>>,
    pub http_public_policy: PublicHttpPolicy,
    pub log_level: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub accounts: Option<crate::accounts::Config>,
    pub bgp: Option<crate::bgp::Config>,
    pub rpki: Option<crate::rpki::Config>,
    #[serde(default)]
    pub rpki_rov_filter: bool,
    pub query_scope: Option<ScopeConfig>,
    #[serde(default)]
    pub route_object_preference: HashMap<String, i32>,
    #[serde(default)]
    pub prefix_lists: crate::prefix_lists::Config,
    #[serde(default)]
    pub node: NodeConfig,
    pub database: PathBuf,
    /// Private Unix control socket for trusted online snapshot reconciliation.
    pub snapshot_control_socket: Option<PathBuf>,
    #[serde(default = "default_snapshot_reserve_bytes")]
    pub snapshot_control_reserve_bytes: u64,
    #[serde(default = "default_database_cache_mib")]
    pub database_cache_mib: usize,
    pub worker_threads: Option<usize>,
    pub max_blocking_threads: Option<usize>,
    pub sources: Vec<String>,
    /// Ordered query groups; alias members must be configured physical sources.
    #[serde(default)]
    pub source_aliases: crate::query_sources::SourceAliases,
    /// Optional HTTP query subset for source-specific distribution policies.
    pub http_sources: Option<Vec<String>>,
    /// Optional raw HTTP WHOIS service scope, independently of GraphQL exports.
    pub http_whois_sources: Option<Vec<String>>,
    #[serde(default)]
    pub authoritative_sources: HashSet<String>,
    /// Opt-in offline detached signatures, independent of all HTTP interfaces.
    #[serde(default)]
    pub signed_cli_delegations: Vec<crate::signed_update::Delegation>,
    /// Require a current RPKI view and reject invalid route upserts for these writers.
    #[serde(default)]
    pub authoritative_rpki_sources: HashSet<String>,
    #[serde(default)]
    pub legacy_md5_sources: HashSet<String>,
    /// Pin authenticated primary key identities and accept verified revocations.
    #[serde(default)]
    pub key_lifecycle_sources: HashSet<String>,
    pub authoritative_scope: Option<ScopeConfig>,
    pub listen: SocketAddr,
    pub http_listen: Option<SocketAddr>,
    /// Concurrent connections on the loopback HTTP listener.
    #[serde(default = "default_http_max_connections")]
    pub http_max_connections: usize,
    /// Public reverse-proxy admission; the native listener remains loopback-only.
    #[serde(default)]
    pub http_public_queries: bool,
    /// Private GraphQL journal ACL. Only local, HTTP-visible authorities.
    #[serde(default)]
    pub graphql_journal_sources: Vec<String>,
    /// Finite admission budgets for requests forwarded by the trusted proxy.
    #[serde(default)]
    pub http_public_policy: PublicHttpPolicy,
    /// Session budgets for the TCP WHOIS listener.
    #[serde(default)]
    pub whois: WhoisConfig,
    #[serde(default)]
    pub http_authoritative_updates: bool,
    pub max_connections: usize,
    /// Defaults to a quarter of `max_connections` for non-loopback peers.
    pub max_connections_per_ip: Option<usize>,
    /// `tracing` filter directives; `RUST_LOG` takes precedence when set.
    pub log_level: Option<String>,
    #[serde(default)]
    pub connection_limit_exempt_ips: HashSet<IpAddr>,
    #[serde(default)]
    pub nrtm3_serve: HashMap<String, HashSet<IpAddr>>,
    #[serde(default)]
    pub nrtm3_sync: HashMap<String, MirrorConfig>,
    #[serde(default)]
    pub nrtm4_sync: HashMap<String, Mirror4Config>,
    pub io_timeout_seconds: u64,
    pub max_snapshot_bytes: u64,
}

#[derive(Clone, Copy, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct WhoisConfig {
    /// Wait for the next complete line, before any `!t` in the session.
    pub idle_timeout_seconds: u64,
    /// Ceiling for `!t`, which IRRd accepts up to 1000 seconds.
    pub max_idle_timeout_seconds: u64,
    /// Absolute lifetime of one connection; no query is read after it.
    pub session_seconds: u64,
    pub max_session_queries: u32,
    /// Slowest average reader that still receives a complete reply.
    pub min_write_bytes_per_second: u32,
    /// Budgets for each object-returning WHOIS reply over TCP and HTTP.
    pub max_objects: usize,
    pub max_object_bytes: usize,
}

impl Default for WhoisConfig {
    fn default() -> Self {
        Self {
            idle_timeout_seconds: 30,
            max_idle_timeout_seconds: 1000,
            session_seconds: 600,
            // One !i reply can name 262,144 members to follow up one by one.
            max_session_queries: 1_000_000,
            min_write_bytes_per_second: 64 * 1024,
            max_objects: 262_144,
            max_object_bytes: 96 * 1024 * 1024,
        }
    }
}

impl WhoisConfig {
    pub(crate) fn object_limits(self) -> crate::storage::ObjectLimits {
        crate::storage::ObjectLimits {
            objects: self.max_objects,
            bytes: self.max_object_bytes,
        }
    }

    fn validate(self) -> Result<()> {
        ensure!(
            (1..=1000).contains(&self.max_idle_timeout_seconds),
            "whois.max_idle_timeout_seconds must be between 1 and 1000"
        );
        ensure!(
            (1..=self.max_idle_timeout_seconds).contains(&self.idle_timeout_seconds),
            "whois.idle_timeout_seconds must be between 1 and max_idle_timeout_seconds"
        );
        ensure!(
            (1..=86_400).contains(&self.session_seconds),
            "whois.session_seconds must be between 1 and 86400"
        );
        ensure!(
            self.max_session_queries > 0,
            "whois.max_session_queries must be positive"
        );
        ensure!(
            (1024..=1024 * 1024 * 1024).contains(&self.min_write_bytes_per_second),
            "whois.min_write_bytes_per_second must be between 1024 and 1073741824"
        );
        ensure!(
            (1..=4_000_000).contains(&self.max_objects),
            "whois.max_objects must be between 1 and 4000000"
        );
        ensure!(
            (64 * 1024..=512 * 1024 * 1024).contains(&self.max_object_bytes),
            "whois.max_object_bytes must be between 65536 and 536870912"
        );
        Ok(())
    }
}

#[derive(Clone, Copy, Deserialize, PartialEq)]
#[serde(default, deny_unknown_fields)]
pub struct PublicHttpPolicy {
    pub rate_per_second: u32,
    pub burst: u32,
    pub max_active: usize,
    pub max_response_bytes: usize,
    pub max_response_buffer_bytes: usize,
}

impl Default for PublicHttpPolicy {
    fn default() -> Self {
        Self {
            rate_per_second: 2,
            burst: 20,
            max_active: 16,
            // Large transit-prefix lists allow 96 MiB plus JSON framing.
            // Their shared heavy-query lease also bounds retained work.
            max_response_bytes: 128 * 1024 * 1024,
            max_response_buffer_bytes: 256 * 1024 * 1024,
        }
    }
}

impl PublicHttpPolicy {
    fn validate(self) -> Result<()> {
        ensure!(
            (1..=10_000).contains(&self.rate_per_second),
            "http_public_policy.rate_per_second must be between 1 and 10000"
        );
        ensure!(
            (1..=10_000).contains(&self.burst),
            "http_public_policy.burst must be between 1 and 10000"
        );
        ensure!(
            (1..=16).contains(&self.max_active),
            "http_public_policy.max_active must be between 1 and 16"
        );
        ensure!(
            (1024..=128 * 1024 * 1024).contains(&self.max_response_bytes),
            "http_public_policy.max_response_bytes must be between 1024 and 134217728"
        );
        ensure!(
            (self.max_response_bytes..=512 * 1024 * 1024).contains(&self.max_response_buffer_bytes),
            "http_public_policy.max_response_buffer_bytes must cover max_response_bytes and be at most 536870912"
        );
        Ok(())
    }
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct NodeConfig {
    #[serde(default = "default_node_name")]
    pub name: String,
    pub location: Option<String>,
    pub sponsor: Option<String>,
}
fn default_node_name() -> String {
    "Local RIRRd".into()
}
impl Default for NodeConfig {
    fn default() -> Self {
        Self {
            name: default_node_name(),
            location: None,
            sponsor: None,
        }
    }
}

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MirrorConfig {
    pub endpoint: SocketAddr,
    pub interval_seconds: u64,
    pub base_serial: Option<u64>,
    /// Character set of this specific upstream peer; UTF-8 remains strict by default.
    #[serde(default)]
    pub encoding: crate::nrtm3::Encoding,
    /// Retain these classes while consuming every upstream serial.
    #[serde(default)]
    pub object_class_filter: HashSet<String>,
}

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Mirror4Config {
    pub notification_url: String,
    pub interval_seconds: u64,
    #[serde(default = "default_v4_timeout_seconds")]
    pub timeout_seconds: u64,
    /// Path relative to the configuration file. Only used on first trust.
    pub public_key: Option<PathBuf>,
    #[serde(skip)]
    pub(crate) bootstrap: Option<Vec<u8>>,
    /// Only the loopback interoperability test can select its isolated CA.
    #[cfg(test)]
    #[serde(skip)]
    pub(crate) loopback_tls_fixture: bool,
}

fn default_v4_timeout_seconds() -> u64 {
    600
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScopeConfig {
    #[serde(default)]
    pub prefixes: Vec<String>,
    #[serde(default)]
    pub asns: Vec<String>,
    #[serde(default)]
    pub exempt_sources: HashSet<String>,
}

impl Config {
    pub fn database_cache_bytes(&self) -> usize {
        self.database_cache_mib * 1024 * 1024
    }

    pub fn check_prefix_lists(&self) -> Result<()> {
        ensure!(
            !self.prefix_lists.enabled || self.http_listen.is_some(),
            "prefix lists require an HTTP listener"
        );
        self.prefix_lists
            .validate(self.http_sources.as_deref().unwrap_or(&self.sources))
    }

    pub fn reloadable(&self) -> Reloadable {
        Reloadable {
            connections_per_ip: self
                .max_connections_per_ip
                .unwrap_or((self.max_connections / 4).max(1)),
            per_ip_explicit: self.max_connections_per_ip.is_some(),
            connection_limit_exempt_ips: self.connection_limit_exempt_ips.clone(),
            nrtm3_serve: self.nrtm3_serve.clone(),
            http_public_policy: self.http_public_policy,
            log_level: self.log_level.clone(),
        }
    }

    /// The file's top-level keys whose values differ between two parses.
    pub fn changed_keys(old: &toml::Table, new: &toml::Table) -> Vec<String> {
        let mut keys: Vec<_> = old
            .keys()
            .chain(new.keys())
            .filter(|key| old.get(*key) != new.get(*key))
            .cloned()
            .collect();
        keys.sort_unstable();
        keys.dedup();
        keys
    }

    pub fn snapshot_only(&self, source: &str) -> bool {
        self.sources.iter().any(|name| name == source)
            && !self.authoritative_sources.contains(source)
            && !self.nrtm3_sync.contains_key(source)
            && !self.nrtm4_sync.contains_key(source)
    }

    #[cfg(test)]
    pub fn load(path: &Path) -> Result<Self> {
        Ok(Self::load_with_table(path)?.0)
    }

    /// As `load`, with the same file contents as a table, for comparing a
    /// reload with the configuration that is running.
    pub fn load_with_table(path: &Path) -> Result<(Self, toml::Table)> {
        let contents = fs::read_to_string(path)
            .with_context(|| format!("reading config {}", path.display()))?;
        let mut config: Self = toml::from_str(&contents).context("invalid configuration")?;
        let table = toml::from_str(&contents).context("invalid configuration")?;
        config.http_public_policy.validate()?;
        config.whois.validate()?;
        crate::storage::policy::Policy::load(&config)?;
        if let Some(bgp) = &config.bgp {
            bgp.checked()?;
            ensure!(
                config.http_listen.is_some(),
                "BGP observations require the local HTTP listener"
            );
        }
        config.check_prefix_lists()?;
        if let Some(rpki) = &config.rpki {
            rpki.check(&config.database)?;
        }
        if let Some(sources) = &config.http_whois_sources {
            ensure!(
                !sources.is_empty() && sources.iter().all(|s| config.sources.contains(s)),
                "HTTP WHOIS sources must be configured sources"
            );
        }
        for label in std::iter::once(&config.node.name)
            .chain(config.node.location.iter())
            .chain(config.node.sponsor.iter())
        {
            ensure!(
                !label.trim().is_empty()
                    && label.len() <= 128
                    && !label.chars().any(char::is_control),
                "node labels must contain 1–128 bytes without control characters"
            );
        }
        ensure!(
            !config.database.as_os_str().is_empty(),
            "database path is empty"
        );
        ensure!(
            (1..=65536).contains(&config.database_cache_mib),
            "database_cache_mib must be between 1 and 65536"
        );
        if let Some(threads) = config.worker_threads {
            ensure!(
                (1..=64).contains(&threads),
                "worker_threads must be between 1 and 64"
            );
        }
        if let Some(threads) = config.max_blocking_threads {
            ensure!(
                (2..=256).contains(&threads),
                "max_blocking_threads must be between 2 and 256"
            );
        }
        ensure!(
            (1..=4096).contains(&config.http_max_connections),
            "http_max_connections must be between 1 and 4096"
        );
        if let Some(level) = &config.log_level {
            ensure!(
                level.len() <= 256 && tracing_subscriber::EnvFilter::try_new(level).is_ok(),
                "log_level must be valid tracing filter directives of at most 256 bytes"
            );
            // A bare word which is not a level is read as a target name, and
            // naming a target turns every other one off.
            ensure!(
                level.split(',').map(str::trim).all(|directive| {
                    directive.is_empty()
                        || directive.contains('=')
                        || ["off", "error", "warn", "info", "debug", "trace"]
                            .iter()
                            .any(|name| name.eq_ignore_ascii_case(directive))
                }),
                "log_level directives without '=' must be off, error, warn, info, debug or trace"
            );
        }
        if let Some(http) = config.http_listen {
            ensure!(
                http.ip().to_canonical().is_loopback(),
                "http_listen must use a loopback address"
            );
            ensure!(
                http.port() == 0 || http != config.listen,
                "WHOIS and HTTP must use distinct addresses"
            );
        }
        ensure!(
            (1..=256).contains(&config.sources.len()),
            "between 1 and 256 sources are required"
        );
        let mut seen = HashSet::new();
        for source in &config.sources {
            ensure!(
                source.len() <= 32
                    && crate::rpsl::generic_name(source)
                    && !source.bytes().any(|byte| byte.is_ascii_lowercase()),
                "invalid configured source {source:?}"
            );
            ensure!(seen.insert(source), "duplicate configured source {source}");
        }
        crate::query_sources::validate(&config.sources, &config.source_aliases)?;
        if let Some(sources) = &config.http_sources {
            let unique: HashSet<_> = sources.iter().collect();
            ensure!(
                !sources.is_empty()
                    && unique.len() == sources.len()
                    && sources.iter().all(|source| seen.contains(source)),
                "http_sources must be a nonempty unique subset of configured sources"
            );
        }
        ensure!(
            config
                .authoritative_sources
                .iter()
                .all(|source| seen.contains(source)),
            "authoritative_sources must be configured in sources"
        );
        ensure!(
            config
                .authoritative_rpki_sources
                .is_subset(&config.authoritative_sources),
            "authoritative_rpki_sources must be authoritative sources"
        );
        crate::graphql::journal::validate(
            &config.graphql_journal_sources,
            config.http_sources.as_deref().unwrap_or(&config.sources),
            &config.authoritative_sources,
            config.http_listen,
            config.http_public_queries,
        )?;
        ensure!(
            !config.http_public_queries
                || (config.http_listen.is_some() && !config.http_authoritative_updates),
            "http_public_queries requires a loopback HTTP listener and disabled HTTP updates"
        );
        ensure!(
            !config.http_authoritative_updates
                || (config.http_listen.is_some() && !config.authoritative_sources.is_empty()),
            "HTTP updates require http_listen and at least one authoritative source"
        );
        ensure!(
            config
                .legacy_md5_sources
                .is_subset(&config.authoritative_sources),
            "legacy_md5_sources must be authoritative"
        );
        ensure!(
            config
                .key_lifecycle_sources
                .is_subset(&config.authoritative_sources),
            "key_lifecycle_sources must be authoritative sources"
        );
        crate::signed_update::validate_delegations(
            &config.signed_cli_delegations,
            &config.authoritative_sources,
        )?;
        if let Some(scope) = &config.authoritative_scope {
            ensure!(
                scope
                    .exempt_sources
                    .is_subset(&config.authoritative_sources),
                "scope exemptions must be authoritative sources"
            );
        }
        for (source, peers) in &mut config.nrtm3_serve {
            ensure!(
                seen.contains(source),
                "unknown NRTMv3 export source {source}"
            );
            ensure!(
                (1..=256).contains(&peers.len()),
                "NRTMv3 export requires 1–256 peers per source"
            );
            *peers = std::mem::take(peers)
                .into_iter()
                .map(|address| address.to_canonical())
                .collect();
        }
        ensure!(
            config.nrtm3_sync.len() + config.nrtm4_sync.len() <= 16,
            "at most 16 scheduled mirrors are supported"
        );
        for (source, mirror) in &config.nrtm3_sync {
            ensure!(
                seen.contains(source) && !config.authoritative_sources.contains(source),
                "scheduled NRTMv3 source must be configured and non-authoritative"
            );
            ensure!(
                !mirror.endpoint.ip().is_unspecified() && mirror.endpoint.port() != 0,
                "NRTMv3 mirror endpoint must specify a peer IP and port"
            );
            ensure!(
                (1..=86_400).contains(&mirror.interval_seconds),
                "NRTMv3 mirror interval must be between 1 and 86400 seconds"
            );
            ensure!(
                mirror.object_class_filter.len() <= 22
                    && mirror
                        .object_class_filter
                        .iter()
                        .all(|class| crate::rpsl::supported_class(class)),
                "invalid NRTMv3 object class filter"
            );
            ensure!(
                mirror.object_class_filter.is_empty() || !config.nrtm3_serve.contains_key(source),
                "a filtered NRTMv3 mirror cannot serve a complete upstream journal"
            );
        }
        ensure!(
            (1..=4096).contains(&config.max_connections),
            "max_connections must be between 1 and 4096"
        );
        if let Some(limit) = config.max_connections_per_ip {
            ensure!(
                (1..=config.max_connections).contains(&limit),
                "max_connections_per_ip must be between 1 and max_connections"
            );
        }
        ensure!(
            config.connection_limit_exempt_ips.len() <= 256,
            "connection_limit_exempt_ips supports at most 256 addresses"
        );
        config.connection_limit_exempt_ips = config
            .connection_limit_exempt_ips
            .into_iter()
            .map(|address| address.to_canonical())
            .collect();
        ensure!(
            (1..=300).contains(&config.io_timeout_seconds),
            "io_timeout_seconds must be between 1 and 300"
        );
        ensure!(
            (1..=64 * 1024 * 1024 * 1024).contains(&config.max_snapshot_bytes),
            "max_snapshot_bytes must be between 1 byte and 64 GiB"
        );
        if let Some(socket) = &config.snapshot_control_socket {
            ensure!(cfg!(unix), "snapshot control requires Unix sockets");
            ensure!(
                socket.is_absolute() && socket.as_os_str().len() <= 100,
                "snapshot control socket must be an absolute path of at most 100 bytes"
            );
        }
        ensure!(
            (1024 * 1024..=16 * 1024 * 1024 * 1024)
                .contains(&config.snapshot_control_reserve_bytes),
            "snapshot control reserve must be between 1 MiB and 16 GiB"
        );
        let directory = path.parent().unwrap_or_else(|| Path::new("."));
        for (source, mirror) in &mut config.nrtm4_sync {
            ensure!(
                seen.contains(source) && !config.authoritative_sources.contains(source),
                "scheduled NRTMv4 source must be configured and non-authoritative"
            );
            ensure!(
                !config.nrtm3_sync.contains_key(source) && !config.nrtm3_serve.contains_key(source),
                "scheduled NRTMv4 source cannot sync or serve NRTMv3"
            );
            ensure!(
                (1..=86_400).contains(&mirror.interval_seconds),
                "NRTMv4 mirror interval must be between 1 and 86400 seconds"
            );
            ensure!(
                (1..=3600).contains(&mirror.timeout_seconds),
                "NRTMv4 download timeout must be between 1 and 3600 seconds"
            );
            crate::nrtm4_remote::parse_notification_uri(&mirror.notification_url)?;
            if let Some(path) = &mirror.public_key {
                let path = directory.join(path);
                ensure!(
                    path.is_file(),
                    "NRTMv4 bootstrap key must be a regular file"
                );
                let key =
                    crate::nrtm4_local::read_small(&path, crate::nrtm4::MAX_PUBLIC_KEY_BYTES)?;
                crate::nrtm4::parse_public_key(std::str::from_utf8(&key)?)?;
                mirror.bootstrap = Some(key);
            }
        }
        if let Some(accounts) = &mut config.accounts {
            ensure!(
                !config.authoritative_sources.is_empty()
                    && !accounts.directory.as_os_str().is_empty(),
                "accounts require authoritative sources and a private directory"
            );
            if accounts.directory.is_relative() {
                accounts.directory = directory.join(&accounts.directory);
            }
        }
        if config.database.is_relative() {
            config.database = directory.join(&config.database);
        }
        Ok((config, table))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reloadable_subset_derives_the_per_ip_default_and_names_changed_keys() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("irrd.toml");
        let base = "database = \"db.redb\"\nsources = [\"TEST\"]\nlisten = \"127.0.0.1:0\"\nio_timeout_seconds = 5\nmax_snapshot_bytes = 4096\n";
        fs::write(&path, format!("{base}max_connections = 64\n"))?;
        let (live, old) = Config::load_with_table(&path)?;
        let live = live.reloadable();
        assert_eq!((live.connections_per_ip, live.per_ip_explicit), (16, false));
        fs::write(
            &path,
            format!(
                "{base}max_connections = 2\nmax_connections_per_ip = 2\nlog_level = \"warn\"\n[nrtm3_serve]\nTEST = [\"::ffff:192.0.2.1\"]\n"
            ),
        )?;
        let live = Config::load(&path)?.reloadable();
        assert_eq!((live.connections_per_ip, live.per_ip_explicit), (2, true));
        assert!(live.nrtm3_serve["TEST"].contains(&"192.0.2.1".parse()?));
        assert_eq!(
            Config::changed_keys(&old, &Config::load_with_table(&path)?.1),
            [
                "log_level",
                "max_connections",
                "max_connections_per_ip",
                "nrtm3_serve"
            ]
        );
        fs::write(&path, format!("{base}max_connections = 3\n"))?;
        assert_eq!(Config::load(&path)?.reloadable().connections_per_ip, 1);
        Ok(())
    }
}
