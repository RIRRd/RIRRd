//! Optional local operator accounts. The ACL lives outside the public registry,
//! backups, RPSL and journals. Only a locked, checked Access can authorize writes.
use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    fs::File,
    path::PathBuf,
    time::{SystemTime, UNIX_EPOCH},
};

use anyhow::{Context, Result, ensure};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

mod admin;
mod files;
#[path = "account_portal.rs"]
mod portal;
pub(crate) use admin::{Command, run};
pub(crate) use portal::serve_portal;

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Config {
    pub directory: PathBuf,
}

fn now() -> Result<u64> {
    Ok(SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs())
}

fn random<const N: usize>() -> Result<String> {
    let mut data = [0; N];
    getrandom::fill(&mut data).map_err(|_| anyhow::anyhow!("OS randomness unavailable"))?;
    Ok(URL_SAFE_NO_PAD.encode(data))
}

pub(super) fn digest(value: impl AsRef<[u8]>) -> String {
    URL_SAFE_NO_PAD.encode(Sha256::digest(value))
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct State {
    version: u8,
    database: PathBuf,
    instance: String,
    admin: String,
    revision: u64,
    users: BTreeMap<String, User>,
    grants: BTreeMap<String, Grant>,
    tokens: BTreeMap<String, Token>,
    audit: VecDeque<Audit>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct User {
    enrollment: String,
    public_key: String,
    password_hash: String,
    disabled: bool,
    pending: Option<Challenge>,
    /// Set only after mailbox verification. Existing CLI records have no address.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    email: Option<String>,
    /// Prevent sessions from reviving after disable / enable.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    session_epoch: Option<String>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Challenge {
    nonce: String,
    revision: u64,
    issued: u64,
    request_digest: String,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Audit {
    time: u64,
    revision: u64,
    actor: String,
    enrollment: String,
    action: String,
    target: String,
}

#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct Binding {
    pub serial: u64,
    pub digest: String,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Grant {
    user: String,
    source: String,
    maintainer: String,
    parent: Option<String>,
    binding: Binding,
    scope: Scope,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Token {
    grant: String,
    hash: String,
    scope: Scope,
}

#[derive(Serialize, Deserialize, Clone)]
#[serde(deny_unknown_fields)]
struct Scope {
    classes: BTreeSet<String>,
    operations: BTreeSet<String>,
    expires: u64,
}

impl Scope {
    fn check(&self, parent: Option<&Self>, max_days: u64, time: u64) -> Result<()> {
        ensure!(
            self.expires > time && self.expires - time <= max_days * 86_400,
            "invalid or expired account scope"
        );
        ensure!(
            !self.classes.is_empty()
                && self.classes.iter().all(|c| crate::rpsl::supported_class(c)
                    && !matches!(c.as_str(), "mntner" | "key-cert"))
                && !self.operations.is_empty()
                && self
                    .operations
                    .iter()
                    .all(|a| matches!(a.as_str(), "create" | "modify" | "delete")),
            "unsupported account scope"
        );
        if let Some(parent) = parent {
            ensure!(
                self.expires <= parent.expires
                    && self.classes.is_subset(&parent.classes)
                    && self.operations.is_subset(&parent.operations),
                "account scope exceeds parent"
            );
        }
        Ok(())
    }
}

impl State {
    fn active(&self, user: &str) -> Result<&User> {
        self.users
            .get(user)
            .filter(|u| !u.disabled)
            .context("inactive or missing account")
    }

    fn grant(&self, id: &str, time: u64) -> Result<&Grant> {
        let grant = self.grants.get(id).context("missing account grant")?;
        self.active(&grant.user)?;
        let parent = if let Some(parent) = &grant.parent {
            let parent = self.grants.get(parent).context("missing parent grant")?;
            self.active(&parent.user)?;
            ensure!(
                parent.parent.is_none()
                    && parent.user != grant.user
                    && parent.source == grant.source
                    && parent.maintainer == grant.maintainer
                    && parent.binding == grant.binding,
                "invalid parent grant"
            );
            parent.scope.check(None, 365, time)?;
            Some(&parent.scope)
        } else {
            None
        };
        grant.scope.check(parent, 365, time)?;
        Ok(grant)
    }

    fn prune(&mut self, time: u64) {
        self.grants.retain(|_, g| {
            g.scope.expires > time && self.users.get(&g.user).is_some_and(|u| !u.disabled)
        });
        let roots: BTreeSet<_> = self
            .grants
            .iter()
            .filter(|(_, g)| g.parent.is_none())
            .map(|(id, _)| id.clone())
            .collect();
        self.grants
            .retain(|_, g| g.parent.as_ref().is_none_or(|p| roots.contains(p)));
        self.tokens
            .retain(|_, t| t.scope.expires > time && self.grants.contains_key(&t.grant));
    }
}

fn check_component(text: &str, length: usize) -> bool {
    text.len() == length
        && text
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_'))
}

/// Upstream IRRd parses HTTP API credentials as UUIDs. Keep the public
/// management identifier unrelated to the random UUIDv4 bearer secret.
fn new_credential() -> Result<zeroize::Zeroizing<String>> {
    let mut data = zeroize::Zeroizing::new([0u8; 16]);
    getrandom::fill(data.as_mut()).map_err(|_| anyhow::anyhow!("OS randomness unavailable"))?;
    data[6] = (data[6] & 0x0f) | 0x40;
    data[8] = (data[8] & 0x3f) | 0x80;
    let mut text = zeroize::Zeroizing::new(String::with_capacity(36));
    use std::fmt::Write;
    for (index, byte) in data.iter().enumerate() {
        if matches!(index, 4 | 6 | 8 | 10) {
            text.push('-');
        }
        write!(text, "{byte:02x}")?;
    }
    Ok(text)
}

pub(crate) fn valid_token(token: &str) -> bool {
    token.len() == 36
        && token.bytes().enumerate().all(|(i, c)| match i {
            8 | 13 | 18 | 23 => c == b'-',
            14 => c == b'4',
            19 => matches!(c, b'8' | b'9' | b'a' | b'b'),
            _ => c.is_ascii_hexdigit() && !c.is_ascii_uppercase(),
        })
}

/// Keep the shared ACL lock until after the database commit. A successful
/// revocation never races with a pending write authenticated by a stale token.
pub(crate) struct Access {
    _lock: File,
    source: String,
    maintainer: String,
    binding: Binding,
    scope: Scope,
}

impl Access {
    pub(crate) fn open(config: &Config, database: &std::path::Path, token: &str) -> Result<Self> {
        ensure!(valid_token(token), "invalid account token");
        let lock = config.lock(false)?;
        let state = config.load(database)?;
        let hash = digest(token);
        let mut matched = None;
        for entry in state.tokens.values() {
            if bool::from(entry.hash.as_bytes().ct_eq(hash.as_bytes())) {
                ensure!(matched.replace(entry).is_none(), "duplicate account token");
            }
        }
        let credential = matched.context("unknown account token")?;
        let time = now()?;
        let grant = state.grant(&credential.grant, time)?;
        credential.scope.check(Some(&grant.scope), 90, time)?;
        Ok(Self {
            _lock: lock,
            source: grant.source.clone(),
            maintainer: grant.maintainer.clone(),
            binding: grant.binding.clone(),
            scope: credential.scope.clone(),
        })
    }

    pub(crate) fn binding(&self, source: &str) -> Result<(&str, &Binding)> {
        ensure!(self.source == source, "account token source denied");
        Ok((&self.maintainer, &self.binding))
    }

    pub(crate) fn check(&self, class: &str, action: &str) -> Result<()> {
        ensure!(
            self.scope.classes.contains(class) && self.scope.operations.contains(action),
            "account token scope denied"
        );
        Ok(())
    }

    pub(crate) fn authorizes(&self, maintainer: &str) -> bool {
        self.maintainer == maintainer
    }

    pub(crate) fn require_current(&self) -> Result<()> {
        ensure!(self.scope.expires > now()?, "account token expired");
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn grant_and_token_lifetimes_fail_closed() -> Result<()> {
        let scope = Scope {
            classes: ["person".to_owned()].into(),
            operations: ["create".to_owned()].into(),
            expires: 123456,
        };
        scope.check(None, 365, 123455)?;
        assert!(scope.check(None, 365, 123456).is_err());
        let mut child = scope.clone();
        child.expires += 1;
        assert!(child.check(Some(&scope), 90, 123455).is_err());
        child.expires = 123455 + 90 * 86400 + 1;
        assert!(child.check(None, 90, 123455).is_err());
        for class in ["mntner", "key-cert", "unknown"] {
            child = scope.clone();
            child.classes.insert(class.to_owned());
            assert!(child.check(None, 90, 123455).is_err());
        }
        Ok(())
    }

    #[test]
    fn generated_credential_uses_the_canonical_uuid_v4_format() -> Result<()> {
        let one = new_credential()?;
        assert!(valid_token(&one));
        assert!(*one != *new_credential()?);
        let mut data = one.to_string();
        data.replace_range(14..15, "1");
        assert!(!valid_token(&data));
        Ok(())
    }
}
