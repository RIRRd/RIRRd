//! A separately provisioned, non-delegable proof for direct private HTTP.
//! Only this module can create an approval. The write path consumes it once.
use super::*;
use std::{
    fs::OpenOptions,
    io::Read,
    net::{IpAddr, SocketAddr},
    path::Path,
};

use crate::{
    config::Config,
    maintainer_auth::{AuthBudget, AuthPolicy, authenticates, dummy_update, validate_new},
    rpsl::Object,
};
use axum::{extract::ConnectInfo, http::uri::Authority};

pub(crate) struct Operator {
    hash: Zeroizing<String>,
    sources: HashSet<String>,
}

impl Operator {
    pub(super) fn matches(&self, password: &str) -> bool {
        bcrypt::verify(password.as_bytes(), &self.hash).unwrap_or(false)
    }
}

pub(crate) fn load_operator(
    config: &Config,
    file: Option<&Path>,
    suspension: Option<&str>,
) -> Result<Option<Operator>> {
    let Some(path) = file else { return Ok(None) };
    ensure!(
        config.http_authoritative_updates
            && !config.http_public_queries
            && config
                .http_listen
                .is_some_and(|a| a.ip().to_canonical().is_loopback())
            && !config.authoritative_sources.is_empty()
            && config
                .authoritative_sources
                .iter()
                .all(|s| config.sources.contains(s)),
        "authoritative override requires private authoritative HTTP"
    );
    let hash = load_hash(path)?;
    ensure!(
        suspension.is_none_or(|other| other.get(4..) != Some(&hash[4..])),
        "authoritative override and suspension require separate credentials"
    );
    Ok(Some(Operator {
        hash: Zeroizing::new(hash),
        sources: config.authoritative_sources.clone(),
    }))
}

/// A loopback listener alone cannot distinguish a direct request from a
/// forwarded one. Require the socket peer and local authority, and reject
/// proxy, browser and alternate credential metadata. Never proxy this route.
pub(super) fn direct(req: &Request) -> bool {
    let headers = req.headers();
    if !req
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .is_some_and(|peer| peer.0.ip().to_canonical().is_loopback())
        || req.uri().authority().is_some()
        || req.uri().query().is_some()
        || headers.keys().any(|name| {
            let name = name.as_str();
            name.starts_with("x-forwarded")
                || name.starts_with("x-auth-")
                || matches!(
                    name,
                    "forwarded"
                        | "via"
                        | "x-rirrd-client"
                        | "x-real-ip"
                        | "x-client-ip"
                        | "true-client-ip"
                        | "cf-connecting-ip"
                        | "x-original-forwarded-for"
                        | "authorization"
                        | "proxy-authorization"
                        | "x-api-key"
                        | "cookie"
                        | "origin"
                        | "referer"
                        | "sec-fetch-site"
                )
        })
    {
        return false;
    }
    let mut hosts = headers.get_all("host").iter();
    let Some(host) = hosts
        .next()
        .and_then(|h| h.to_str().ok())
        .and_then(|s| s.parse::<Authority>().ok())
    else {
        return false;
    };
    if hosts.next().is_some() || host.as_str().contains('@') {
        return false;
    }
    let name = host.host();
    if host.as_str() != name && host.port_u16().is_none_or(|port| port == 0) {
        return false;
    }
    let ip = name
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(name);
    let local = name.eq_ignore_ascii_case("localhost")
        || ip
            .parse::<IpAddr>()
            .is_ok_and(|address| address.to_canonical().is_loopback());
    let mut types = headers.get_all("content-type").iter();
    local
        && types
            .next()
            .and_then(|v| v.to_str().ok())
            .is_some_and(|ty| {
                ty.split(';')
                    .next()
                    .is_some_and(|t| t.trim().eq_ignore_ascii_case("application/json"))
            })
        && types.next().is_none()
}

pub(crate) struct Approval {
    operator: Arc<Operator>,
    source: String,
    password: Zeroizing<String>,
}

impl Approval {
    pub(super) fn authenticate(
        store: &Store,
        source: String,
        password: Zeroizing<String>,
    ) -> Option<Self> {
        let operator = store.operator()?;
        if !operator.sources.contains(&source)
            || !(15..=MAX_PASSWORD_BYTES).contains(&password.len())
            || password.trim().is_empty()
            || password.chars().any(char::is_control)
            || !bcrypt::verify(password.as_bytes(), &operator.hash).ok()?
            // Reject a reused suspension secret even under a different salt.
            || store.check_suspension_password(&password)
        {
            return None;
        }
        Some(Self {
            operator: operator.clone(),
            source,
            password,
        })
    }

    pub(crate) fn require_grant(&self, store: &Store, source: &str) -> Result<()> {
        ensure!(
            source == self.source
                && store
                    .operator()
                    .is_some_and(|op| Arc::ptr_eq(&self.operator, op)),
            "invalid authoritative override scope"
        );
        Ok(())
    }

    pub(crate) fn check_object(
        &self,
        object: &Object,
        budget: &mut AuthBudget,
        policy: AuthPolicy,
    ) -> Result<()> {
        ensure!(
            object.source == self.source
                && !object.text.contains(self.password.as_str())
                && !object.text.contains(self.operator.hash.as_str()),
            "invalid authoritative override object"
        );
        if object.class == "mntner" {
            ensure!(
                !dummy_update(object)?,
                "operator cannot supply placeholder credentials"
            );
            validate_new(object, policy)?;
            ensure!(
                !authenticates(
                    object,
                    std::slice::from_ref(&*self.password),
                    budget,
                    policy
                )?,
                "maintainer and operator credentials must be independent"
            );
        }
        Ok(())
    }
}

#[cfg(test)]
#[path = "submission_operator_tests.rs"]
mod tests;

pub(crate) fn load_hash(path: &Path) -> Result<String> {
    ensure!(
        path.symlink_metadata()?.is_file(),
        "invalid administrative file"
    );
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let file = options.open(path)?;
    let meta = file.metadata()?;
    ensure!(
        meta.is_file() && (60..=62).contains(&meta.len()),
        "invalid administrative file"
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        ensure!(
            meta.mode() & 0o077 == 0 && meta.nlink() == 1,
            "administrative file must be private"
        );
    }
    let mut bytes = Zeroizing::new(Vec::with_capacity(63));
    file.take(63).read_to_end(&mut bytes)?;
    let data = std::str::from_utf8(&bytes).map_err(|_| anyhow!("invalid administrative hash"))?;
    let hash = data
        .strip_suffix("\r\n")
        .or_else(|| data.strip_suffix('\n'))
        .unwrap_or(data);
    ensure!(
        hash.len() == 60
            && hash.is_ascii()
            && matches!(&hash[..4], "$2b$" | "$2y$" | "$2a$")
            && hash[4..6].bytes().all(|b| b.is_ascii_digit())
            && hash.as_bytes()[6] == b'$',
        "invalid administrative hash"
    );
    let parsed: bcrypt::HashParts = hash
        .parse()
        .map_err(|_| anyhow!("invalid administrative bcrypt hash"))?;
    ensure!(
        (10..=14).contains(&parsed.get_cost()),
        "unsupported administrative hash work factor"
    );
    Ok(hash.to_owned())
}
