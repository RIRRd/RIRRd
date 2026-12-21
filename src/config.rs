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
    /// Public reverse-proxy admission; the native listener remains loopback-only.
    #[serde(default)]
    pub http_public_queries: bool,
    /// Private GraphQL journal ACL. Only local, HTTP-visible authorities.
    #[serde(default)]
    pub graphql_journal_sources: Vec<String>,
    /// Finite admission budgets for requests forwarded by the trusted proxy.
    #[serde(default)]
    pub http_public_policy: PublicHttpPolicy,
    #[serde(default)]
    pub http_authoritative_updates: bool,
    pub max_connections: usize,
    pub max_connections_per_ip: Option<usize>,
    #[serde(default)]
    pub connection_limit_exempt_ips: HashSet<IpAddr>,
    /// Per-source NRTMv3 export peers: addresses or CIDR prefixes.
    #[serde(default)]
    pub nrtm3_serve: HashMap<String, HashSet<PeerNet>>,
    #[serde(default)]
    pub nrtm3_sync: HashMap<String, MirrorConfig>,
    #[serde(default)]
    pub nrtm4_sync: HashMap<String, Mirror4Config>,
    pub io_timeout_seconds: u64,
    pub max_snapshot_bytes: u64,
}

/// One export peer entry: an address, or a prefix without host bits.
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
            .map_err(|_| format!("invalid NRTMv3 export peer {text}"))?;
        let width = Self::bits(address).1;
        let length = match length {
            Some(length) => length
                .parse::<u8>()
                .ok()
                .filter(|bits| *bits <= width && !length.starts_with('+'))
                .ok_or_else(|| format!("invalid NRTMv3 export prefix length in {text}"))?,
            None => width,
        };
        // Peers are compared in canonical form, so an IPv4-mapped entry must be too.
        let (network, length) = match address.to_canonical() {
            mapped @ IpAddr::V4(_) if address.is_ipv6() => {
                if length < 96 {
                    return Err(format!(
                        "IPv4-mapped NRTMv3 export prefix {text} is too short"
                    ));
                }
                (mapped, length - 96)
            }
            _ => (address, length),
        };
        let (bits, width) = Self::bits(network);
        if length < width && bits << (128 - width + length) != 0 {
            return Err(format!("NRTMv3 export prefix {text} has host bits set"));
        }
        Ok(Self { network, length })
    }
}

#[derive(Clone, Copy, Deserialize)]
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
    /// Accept increasing serials with omissions, as IRRd does. No downstream
    /// journal is kept, because an omission cannot be told from a lost update.
    #[serde(default)]
    pub allow_serial_gaps: bool,
}

#[derive(Clone, Deserialize)]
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
    600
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

    pub fn snapshot_only(&self, source: &str) -> bool {
        self.sources.iter().any(|name| name == source)
            && !self.authoritative_sources.contains(source)
            && !self.nrtm3_sync.contains_key(source)
            && !self.nrtm4_sync.contains_key(source)
    }

    pub fn load(path: &Path) -> Result<Self> {
        let contents = fs::read_to_string(path)
            .with_context(|| format!("reading config {}", path.display()))?;
        let mut config: Self = toml::from_str(&contents).context("invalid configuration")?;
        config.http_public_policy.validate()?;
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
                (1..=256).contains(&threads),
                "max_blocking_threads must be between 1 and 256"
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
        Ok(config)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
}
