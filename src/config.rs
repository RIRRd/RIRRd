use std::{
    collections::{BTreeMap, HashMap, HashSet},
    fs,
    net::{IpAddr, SocketAddr},
    path::{Path, PathBuf},
};

use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};

use crate::maintainer_auth::{AuthPolicy, Hasher, Hashers};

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
pub const RELOADABLE_KEYS: [&str; 19] = [
    "sources",
    "source_aliases",
    "sources_default",
    "http_sources",
    "http_whois_sources",
    "nrtm3_sync",
    "nrtm4_sync",
    "imports",
    "text_repair",
    "exports",
    "nrtm4_publish",
    "whois_access_list",
    "status_access_list",
    "event_stream_access_list",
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
    pub nrtm3_serve: HashMap<String, HashSet<PeerNet>>,
    pub http_public_policy: PublicHttpPolicy,
    pub log_level: Option<String>,
    pub whois_access_list: Option<HashSet<PeerNet>>,
    pub status_access_list: Option<HashSet<PeerNet>>,
    pub event_stream_access_list: Option<HashSet<PeerNet>>,
    pub sources: Vec<String>,
    pub source_aliases: crate::query_sources::SourceAliases,
    pub http_sources: Option<Vec<String>>,
    pub http_whois_sources: Option<Vec<String>>,
    pub whois: crate::whois::Settings,
    /// Sources which the snapshot control socket may replace.
    #[cfg_attr(not(unix), allow(dead_code))] // Read by the control socket.
    pub snapshot_sources: HashSet<String>,
    /// Sources with a scheduled NRTMv4 publication.
    pub nrtm4_published: HashSet<String>,
    /// What the status page says about the upstream of each source.
    pub remotes: HashMap<String, String>,
}

impl Reloadable {
    /// The sources of GraphQL and every other HTTP endpoint but HTTP WHOIS.
    pub fn http_sources(&self) -> &[String] {
        self.http_sources.as_deref().unwrap_or(&self.sources)
    }

    /// IRRd `server.whois.access_list`: without a list every client is served.
    pub fn permits_whois(&self, client: IpAddr) -> bool {
        self.whois_access_list
            .as_ref()
            .is_none_or(|list| list.iter().any(|net| net.contains(client)))
    }

    /// IRRd `server.http.status_access_list`: without a list nobody is served.
    pub fn permits_status(&self, client: IpAddr) -> bool {
        self.status_access_list
            .as_ref()
            .is_some_and(|list| list.iter().any(|net| net.contains(client)))
    }

    /// IRRd `server.http.event_stream_access_list`: as for the status page.
    pub fn permits_event_stream(&self, client: IpAddr) -> bool {
        self.event_stream_access_list
            .as_ref()
            .is_some_and(|list| list.iter().any(|net| net.contains(client)))
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub accounts: Option<crate::accounts::Config>,
    pub bgp: Option<crate::bgp::Config>,
    pub rpki: Option<crate::rpki::Config>,
    #[serde(default)]
    pub rpki_rov_filter: bool,
    /// Sources whose routes are never origin validated (IRRd `rpki_excluded`).
    #[serde(default)]
    pub rpki_excluded_sources: HashSet<String>,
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
    /// WHOIS sources, in order, until a client selects its own (IRRd `sources_default`).
    #[serde(default)]
    pub sources_default: Vec<String>,
    #[serde(default)]
    pub compatibility: Compatibility,
    /// Opt-in offline detached signatures, independent of all HTTP interfaces.
    #[serde(default)]
    pub signed_cli_delegations: Vec<crate::signed_update::Delegation>,
    /// Require a current RPKI view and reject invalid route upserts for these writers.
    #[serde(default)]
    pub authoritative_rpki_sources: HashSet<String>,
    #[serde(default)]
    pub legacy_md5_sources: HashSet<String>,
    /// IRRd's `auth.password_hashers` for every authoritative source.
    #[serde(default)]
    pub password_hashers: Hashers,
    /// Sources where `auth: PGPKEY-` lines authorize signed CLI updates.
    #[serde(default)]
    pub pgpkey_auth: HashMap<String, crate::signed_update::KeyAuth>,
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
    /// Answer small GraphQL lookups from memory on runtime threads.
    #[serde(default)]
    pub graphql_resident_lookups: bool,
    /// Finite admission budgets for requests forwarded by the trusted proxy.
    #[serde(default)]
    pub http_public_policy: PublicHttpPolicy,
    /// Session budgets for the TCP WHOIS listener.
    #[serde(default)]
    pub whois: WhoisConfig,
    #[serde(default)]
    pub http_authoritative_updates: bool,
    /// Like IRRd, commit the acceptable objects of an HTTP submission when
    /// others are refused. Otherwise one refused object refuses them all.
    #[serde(default)]
    pub http_partial_submissions: bool,
    pub max_connections: usize,
    /// Defaults to a quarter of `max_connections` for non-loopback peers.
    pub max_connections_per_ip: Option<usize>,
    /// `tracing` filter directives; `RUST_LOG` takes precedence when set.
    pub log_level: Option<String>,
    #[serde(default)]
    pub connection_limit_exempt_ips: HashSet<IpAddr>,
    /// Clients admitted to TCP WHOIS: addresses or CIDR prefixes. Unset admits all.
    pub whois_access_list: Option<HashSet<PeerNet>>,
    /// Clients admitted to `/v1/status/`. Unset admits nobody.
    pub status_access_list: Option<HashSet<PeerNet>>,
    /// Clients admitted to `/v1/event-stream/`. Unset admits nobody.
    pub event_stream_access_list: Option<HashSet<PeerNet>>,
    /// Budgets of the event stream.
    #[serde(default)]
    pub event_stream: crate::event_stream::Config,
    /// Per-source NRTMv3 export peers: addresses or CIDR prefixes.
    #[serde(default)]
    pub nrtm3_serve: HashMap<String, HashSet<PeerNet>>,
    #[serde(default)]
    pub nrtm3_sync: HashMap<String, MirrorConfig>,
    #[serde(default)]
    pub nrtm4_sync: HashMap<String, Mirror4Config>,
    /// Snapshots the daemon loads itself, off unless a source is listed.
    #[serde(default)]
    pub imports: BTreeMap<String, crate::source_import::Config>,
    /// Characters restored in an ISO-8859-1 mirror, off unless it is listed.
    #[serde(default)]
    pub text_repair: BTreeMap<String, crate::source_import::text_repair::Config>,
    /// Scheduled RPSL exports per source, off unless a source is listed.
    #[serde(default)]
    pub exports: BTreeMap<String, crate::rpsl_export::Config>,
    /// Scheduled NRTMv4 publication per source, off unless a source is listed.
    #[serde(default)]
    pub nrtm4_publish: BTreeMap<String, crate::nrtm4_publish::schedule::Config>,
    pub io_timeout_seconds: u64,
    pub max_snapshot_bytes: u64,
}

/// One access list entry: an address, or a prefix without host bits.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Deserialize)]
#[serde(try_from = "String")]
pub struct PeerNet {
    network: IpAddr,
    length: u8,
}

impl PeerNet {
    fn bits(address: IpAddr) -> (u128, u8) {
        match address {
            IpAddr::V4(address) => (u128::from(u32::from(address)), 32),
            IpAddr::V6(address) => (u128::from(address), 128),
        }
    }

    /// `peer` must already be canonical, as every accepted connection is.
    pub fn contains(&self, peer: IpAddr) -> bool {
        let ((network, width), (peer, peer_width)) = (Self::bits(self.network), Self::bits(peer));
        // A zero-length prefix admits its whole family and only that family.
        width == peer_width && (self.length == 0 || (network ^ peer) >> (width - self.length) == 0)
    }
}

impl TryFrom<String> for PeerNet {
    type Error = String;

    fn try_from(text: String) -> Result<Self, String> {
        let (address, length) = match text.split_once('/') {
            Some((address, length)) => (address, Some(length)),
            None => (text.as_str(), None),
        };
        let address: IpAddr = address
            .parse()
            .map_err(|_| format!("invalid access list entry {text}"))?;
        let width = Self::bits(address).1;
        let length = match length {
            Some(length) => length
                .parse::<u8>()
                .ok()
                .filter(|bits| *bits <= width && !length.starts_with('+'))
                .ok_or_else(|| format!("invalid access list prefix length in {text}"))?,
            None => width,
        };
        // Peers are compared in canonical form, so an IPv4-mapped entry must be too.
        let (network, length) = match address.to_canonical() {
            mapped @ IpAddr::V4(_) if address.is_ipv6() => {
                if length < 96 {
                    return Err(format!(
                        "IPv4-mapped access list prefix {text} is too short"
                    ));
                }
                (mapped, length - 96)
            }
            _ => (address, length),
        };
        let (bits, width) = Self::bits(network);
        if length < width && bits << (128 - width + length) != 0 {
            return Err(format!("access list prefix {text} has host bits set"));
        }
        Ok(Self { network, length })
    }
}

/// Switches named after IRRd's `compatibility` settings.
#[derive(Clone, Copy, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Compatibility {
    /// Leave IPv6 prefixes out of `!i` replies.
    pub ipv4_only_route_set_members: bool,
    /// Accept `AS65536.1`-style numbers. IRRd defaults to false; RIRRd has
    /// always accepted them and keeps doing so unless this is false.
    pub asdot_queries: bool,
}

impl Default for Compatibility {
    fn default() -> Self {
        Self {
            ipv4_only_route_set_members: false,
            asdot_queries: true,
        }
    }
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
    /// Memory which the larger WHOIS replies of all clients share.
    pub reply_memory_bytes: usize,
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
            reply_memory_bytes: 256 * 1024 * 1024,
        }
    }
}

impl WhoisConfig {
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
        ensure!(
            (16 * 1024 * 1024..=64 * 1024 * 1024 * 1024).contains(&self.reply_memory_bytes),
            "whois.reply_memory_bytes must be between 16777216 and 68719476736"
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
    /// Forward the event stream too. Its own access list still decides.
    pub event_stream: bool,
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
            event_stream: false,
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

#[derive(Clone, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct MirrorConfig {
    /// `address:port` or `hostname:port`; a name is resolved for every request.
    pub endpoint: crate::nrtm_client::Endpoint,
    pub interval_seconds: u64,
    pub base_serial: Option<u64>,
    /// Character set of this specific upstream peer; UTF-8 remains strict by default.
    #[serde(default)]
    pub encoding: crate::nrtm3::Encoding,
    /// Retain these classes while consuming every upstream serial.
    #[serde(default)]
    pub object_class_filter: HashSet<String>,
    /// Accept increasing serials with omissions, as IRRd does. No downstream
    /// journal is kept, because an omission cannot be told from a lost update.
    #[serde(default)]
    pub allow_serial_gaps: bool,
}

#[derive(Clone, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Mirror4Config {
    pub notification_url: String,
    pub interval_seconds: u64,
    #[serde(default = "default_v4_timeout_seconds")]
    pub timeout_seconds: u64,
    /// Snapshot and delta files one signed plan may apply. The download byte
    /// budget and timeout still bound the work.
    #[serde(default = "default_v4_max_files")]
    pub max_files: usize,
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
    1800
}

fn default_v4_max_files() -> usize {
    crate::nrtm4_apply::DEFAULT_REMOTE_FILES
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
    /// Accepted maintainer credentials for each authoritative source.
    pub fn auth_policies(&self) -> HashMap<String, AuthPolicy> {
        let policy = |source: &String| {
            let mut hashers = self.password_hashers;
            if self.legacy_md5_sources.contains(source) {
                hashers.md5 = hashers.md5.max(Hasher::Legacy);
            }
            AuthPolicy {
                hashers,
                pgpkey: self.pgpkey_auth.contains_key(source),
            }
        };
        self.authoritative_sources
            .iter()
            .map(|source| (source.clone(), policy(source)))
            .collect()
    }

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
            whois_access_list: self.whois_access_list.clone(),
            status_access_list: self.status_access_list.clone(),
            event_stream_access_list: self.event_stream_access_list.clone(),
            sources: self.sources.clone(),
            source_aliases: self.source_aliases.clone(),
            http_sources: self.http_sources.clone(),
            http_whois_sources: self.http_whois_sources.clone(),
            whois: crate::whois::Settings::new(self),
            snapshot_sources: self
                .sources
                .iter()
                .filter(|source| self.snapshot_only(source))
                .cloned()
                .collect(),
            nrtm4_published: self.nrtm4_publish.keys().cloned().collect(),
            remotes: crate::status_page::remotes(self),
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
        config.event_stream.validate()?;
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
        let mut defaults = HashSet::new();
        for source in &config.sources_default {
            ensure!(
                crate::query_sources::known(source, &config.sources, &config.source_aliases),
                "sources_default names unknown source {source:?}"
            );
            ensure!(
                defaults.insert(source),
                "duplicate sources_default entry {source}"
            );
        }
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
        ensure!(
            config
                .rpki_excluded_sources
                .iter()
                .all(|source| seen.contains(source)),
            "rpki_excluded_sources must be configured in sources"
        );
        ensure!(
            config
                .rpki_excluded_sources
                .is_disjoint(&config.authoritative_rpki_sources),
            "rpki_excluded_sources and authoritative_rpki_sources must not overlap"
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
            !config.http_partial_submissions || config.http_authoritative_updates,
            "http_partial_submissions requires http_authoritative_updates"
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
            &config.pgpkey_auth,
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
        for (source, peers) in &config.nrtm3_serve {
            ensure!(
                seen.contains(source),
                "unknown NRTMv3 export source {source}"
            );
            ensure!(
                (1..=256).contains(&peers.len()),
                "NRTMv3 export requires 1–256 peers per source"
            );
        }
        for (key, list) in [
            ("whois_access_list", &config.whois_access_list),
            ("status_access_list", &config.status_access_list),
            ("event_stream_access_list", &config.event_stream_access_list),
        ] {
            // An empty list is refused: IRRd reads it as open for WHOIS.
            ensure!(
                list.as_ref()
                    .is_none_or(|list| (1..=4096).contains(&list.len())),
                "{key} requires 1–4096 entries"
            );
        }
        ensure!(
            config.event_stream_access_list.is_none()
                || config.event_stream.max_connections + config.event_stream.max_downloads
                    < config.http_max_connections,
            "event_stream.max_connections and max_downloads must leave some of http_max_connections"
        );
        crate::rpsl_export::validate(&config.exports, &config.sources)?;
        ensure!(
            config.nrtm3_sync.len() + config.nrtm4_sync.len() <= 16,
            "at most 16 scheduled mirrors are supported"
        );
        for (source, mirror) in &mut config.nrtm3_sync {
            ensure!(
                seen.contains(source) && !config.authoritative_sources.contains(source),
                "scheduled NRTMv3 source must be configured and non-authoritative"
            );
            ensure!(
                mirror.endpoint.usable(),
                "NRTMv3 mirror endpoint must specify a peer address or host name and a port"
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
            ensure!(
                !mirror.allow_serial_gaps || !config.nrtm3_serve.contains_key(source),
                "an NRTMv3 mirror that allows serial gaps cannot serve its journal"
            );
            if mirror.allow_serial_gaps && mirror.object_class_filter.is_empty() {
                // The gap-tolerant profile is the filtered one, keeping every class.
                mirror.object_class_filter = crate::rpsl::SUPPORTED_CLASSES
                    .iter()
                    .map(|class| (*class).to_owned())
                    .collect();
            }
        }
        crate::source_import::validate(&config)?;
        crate::source_import::text_repair::validate(&config)?;
        crate::nrtm4_publish::schedule::validate(&config)?;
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
            ensure!(
                (1..=65_536).contains(&mirror.max_files),
                "NRTMv4 max_files must be between 1 and 65536"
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
        // An IPv4-mapped entry is stored, and matched, as IPv4.
        let peer = "192.0.2.1".parse()?;
        assert!(
            live.nrtm3_serve["TEST"]
                .iter()
                .any(|net| net.contains(peer))
        );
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

    fn load(extra: &str) -> Result<Config> {
        let dir = tempfile::tempdir()?;
        let file = dir.path().join("irrd.toml");
        fs::write(
            &file,
            format!(
                "database='registry.redb'\nsources=['TEST']\nlisten='127.0.0.1:0'\n\
                 max_connections=4\nio_timeout_seconds=2\nmax_snapshot_bytes=4096\n{extra}"
            ),
        )?;
        Config::load(&file)
    }

    #[test]
    fn resident_graphql_lookups_are_off_unless_set_and_need_a_restart() -> Result<()> {
        assert!(!load("")?.graphql_resident_lookups);
        assert!(load("graphql_resident_lookups = true")?.graphql_resident_lookups);
        assert!(load("graphql_resident_lookups = 1").is_err());
        let table = |text: &str| toml::from_str::<toml::Table>(text);
        let changed = Config::changed_keys(&table("")?, &table("graphql_resident_lookups=true")?);
        assert_eq!(changed, ["graphql_resident_lookups"]);
        assert!(!RELOADABLE_KEYS.contains(&changed[0].as_str()));
        Ok(())
    }

    #[test]
    fn nrtm3_export_peers_accept_addresses_and_prefixes_without_host_bits() -> Result<()> {
        let net = |text: &str| PeerNet::try_from(text.to_owned());
        let permits = |text: &str, peer: &str| net(text).unwrap().contains(peer.parse().unwrap());
        assert!(permits("192.0.2.7", "192.0.2.7"));
        assert!(!permits("192.0.2.7", "192.0.2.8"));
        assert!(permits("192.0.2.0/24", "192.0.2.255"));
        assert!(!permits("192.0.2.0/24", "192.0.3.0"));
        assert!(permits("2001:db8::/32", "2001:db8:ffff::1"));
        assert!(!permits("2001:db8::/32", "2001:db9::1"));
        assert!(permits("2001:db8::1", "2001:db8::1"));
        // Peers are canonical, so an IPv4-mapped entry is stored as IPv4.
        assert_eq!(net("::ffff:192.0.2.0/120"), net("192.0.2.0/24"));
        assert_eq!(net("::ffff:192.0.2.7"), net("192.0.2.7"));
        // Each family must be opened explicitly.
        assert!(permits("0.0.0.0/0", "203.0.113.9"));
        assert!(!permits("0.0.0.0/0", "2001:db8::1"));
        assert!(permits("::/0", "2001:db8::1"));
        assert!(!permits("::/0", "203.0.113.9"));
        for invalid in [
            "192.0.2.1/24",
            "2001:db8::1/32",
            "192.0.2.0/33",
            "2001:db8::/129",
            "192.0.2.0/",
            "192.0.2.0/+24",
            "::ffff:192.0.2.0/64",
            "example.net",
            "",
        ] {
            assert!(net(invalid).is_err(), "{invalid}");
        }
        let config = load("[nrtm3_serve]\nTEST=['192.0.2.0/24','2001:db8::/48','127.0.0.1']\n")?;
        assert_eq!(config.nrtm3_serve["TEST"].len(), 3);
        assert!(load("[nrtm3_serve]\nTEST=['192.0.2.9/24']\n").is_err());
        assert!(load("[nrtm3_serve]\nTEST=[]\n").is_err());
        Ok(())
    }

    #[test]
    fn whois_list_defaults_open_and_status_list_defaults_closed() -> Result<()> {
        let peer: IpAddr = "192.0.2.7".parse()?;
        let unset = load("")?.reloadable();
        assert!(unset.permits_whois(peer) && !unset.permits_status(peer));
        let set = load(
            "whois_access_list=['::ffff:192.0.2.0/120','2001:db8::/32']\n\
             status_access_list=['192.0.2.7']\n",
        )?
        .reloadable();
        for (client, whois, status) in [
            ("192.0.2.7", true, true),
            ("192.0.2.8", true, false),
            ("192.0.3.1", false, false),
            ("2001:db8::1", true, false),
            ("::1", false, false),
        ] {
            let client: IpAddr = client.parse()?;
            assert_eq!(
                (set.permits_whois(client), set.permits_status(client)),
                (whois, status),
                "{client}"
            );
        }
        for invalid in [
            "whois_access_list=[]",
            "status_access_list=[]",
            "whois_access_list=['192.0.2.1/24']",
            "status_access_list=['localhost']",
        ] {
            assert!(load(invalid).is_err(), "{invalid}");
        }
        Ok(())
    }

    #[test]
    fn event_stream_defaults_closed_and_keeps_http_connections_free() -> Result<()> {
        let client = "192.0.2.7".parse()?;
        assert!(!load("")?.reloadable().permits_event_stream(client));
        let listed = "event_stream_access_list=['192.0.2.0/24']\n";
        assert!(load(listed)?.reloadable().permits_event_stream(client));
        // Existing small listeners stay valid while the stream is closed.
        let small = "http_max_connections=34\n";
        assert!(load(small).is_ok());
        assert!(load(&format!("{listed}{small}")).is_err());
        assert!(
            load(&format!(
                "{listed}{small}[event_stream]\nmax_connections=8\n"
            ))
            .is_ok()
        );
        for invalid in [
            "event_stream_access_list=[]",
            "[event_stream]\nmax_downloads=0",
            "[event_stream]\nidle_timeout_seconds=3601",
            "[event_stream]\nunknown=1",
        ] {
            assert!(load(invalid).is_err(), "{invalid}");
        }
        Ok(())
    }

    #[test]
    fn serial_gaps_are_opt_in_and_never_combined_with_a_served_journal() -> Result<()> {
        let mirror = "[nrtm3_sync.TEST]\nendpoint='192.0.2.1:43'\ninterval_seconds=60\n";
        let strict = load(mirror)?;
        assert!(!strict.nrtm3_sync["TEST"].allow_serial_gaps);
        assert!(strict.nrtm3_sync["TEST"].object_class_filter.is_empty());
        // The gap-tolerant profile is the filtered one with every class kept.
        let gaps = load(&format!("{mirror}allow_serial_gaps=true\n"))?;
        let classes = &gaps.nrtm3_sync["TEST"].object_class_filter;
        assert_eq!(classes.len(), crate::rpsl::SUPPORTED_CLASSES.len());
        assert!(classes.contains("mntner") && classes.contains("route6"));
        let narrowed = load(&format!(
            "{mirror}allow_serial_gaps=true\nobject_class_filter=['route']\n"
        ))?;
        assert_eq!(narrowed.nrtm3_sync["TEST"].object_class_filter.len(), 1);
        assert!(
            load(&format!(
                "{mirror}allow_serial_gaps=true\n[nrtm3_serve]\nTEST=['127.0.0.1']\n"
            ))
            .is_err()
        );
        Ok(())
    }

    #[test]
    fn sources_default_must_name_each_known_source_once() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let file = directory.path().join("config.toml");
        let load = |extra: &str| {
            std::fs::write(
                &file,
                format!(
                    "database=\"a.redb\"\nsources=[\"TEST\"]\nlisten=\"127.0.0.1:0\"\n\
                     max_connections=1\nio_timeout_seconds=1\nmax_snapshot_bytes=1\n{extra}"
                ),
            )?;
            Config::load(&file)
        };
        let config = load("")?;
        assert!(config.sources_default.is_empty());
        assert!(config.compatibility.asdot_queries);
        assert!(!config.compatibility.ipv4_only_route_set_members);
        load("sources_default=[\"GROUP\",\"TEST\"]\n[source_aliases]\nGROUP=[\"TEST\"]\n")?;
        for entries in ["[\"MISSING\"]", "[\"TEST\",\"TEST\"]"] {
            assert!(load(&format!("sources_default={entries}\n")).is_err());
        }
        assert!(load("[compatibility]\nunknown=true\n").is_err());
        Ok(())
    }

    #[test]
    fn weak_hashers_and_pgpkey_auth_are_off_unless_set() -> Result<()> {
        let base = "authoritative_sources=['TEST']\n";
        let policy = |extra: &str| -> Result<AuthPolicy> {
            Ok(load(&format!("{base}{extra}"))?.auth_policies()["TEST"])
        };
        assert_eq!(policy("")?, AuthPolicy::default());
        assert_eq!(policy("")?.hashers.md5, Hasher::Disabled);
        assert_eq!(policy("[password_hashers]\n")?, AuthPolicy::default());
        assert!(load("")?.auth_policies().is_empty());
        let old = policy("legacy_md5_sources=['TEST']\n")?.hashers;
        assert_eq!((old.md5, old.crypt), (Hasher::Legacy, Hasher::Disabled));
        let set = policy("[password_hashers]\ncrypt-pw='legacy'\nmd5-pw='enabled'\n")?;
        assert_eq!(
            (set.hashers.md5, set.hashers.crypt, set.pgpkey),
            (Hasher::Enabled, Hasher::Legacy, false)
        );
        let context = "F6AA23D8AE6D73A2FA5D03520EFA44FD";
        let key = format!("[pgpkey_auth.TEST]\ncontext='{context}'\n");
        assert!(policy(&key)?.pgpkey);
        assert_eq!(policy(&key)?.hashers, Hashers::default());
        assert!(load(&key).is_err(), "source is not authoritative");
        for invalid in [
            "[password_hashers]\nbcrypt-pw='disabled'\n",
            "[password_hashers]\ncrypt-pw='on'\n",
            "[pgpkey_auth.TEST]\n",
            "[pgpkey_auth.TEST]\ncontext='f6aa23d8ae6d73a2fa5d03520efa44fd'\n",
            "[pgpkey_auth.TEST]\ncontext='00000000000000000000000000000000'\n",
        ] {
            assert!(policy(invalid).is_err(), "{invalid}");
        }
        let grant = format!(
            "[[signed_cli_delegations]]\nsource='TEST'\nmaintainer='A-MNT'\nfingerprint='{context}ABCDEF01'\ncontext='{context}'\nkey_serial=1\n"
        );
        assert!(policy(&grant).is_ok());
        assert!(policy(&format!("{grant}{key}")).is_err(), "shared context");
        Ok(())
    }
}
