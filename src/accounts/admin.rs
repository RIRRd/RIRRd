//! Offline administration. Passwords arrive only via stdin. The second factor
//! signs an instance-, revision-, actor- and action-specific challenge.
use std::{
    io::{self, IsTerminal, Read, Write},
    path::{Path, PathBuf},
};

use anyhow::{Context, Result, ensure};
use clap::Subcommand;
use p256::{
    ecdsa::{Signature, VerifyingKey, signature::Verifier},
    pkcs8::{EncodePublicKey, LineEnding},
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use zeroize::Zeroizing;

use super::{Audit, Challenge, Grant, Scope, State, Token, User, digest, now, random};
use crate::{config::Config, signed_update::read_bounded, storage::Store};

#[derive(Subcommand)]
pub(crate) enum Command {
    /// Bootstrap a private ACL once. Pipe the administrator password via stdin.
    Init {
        #[arg(long)]
        user: String,
        #[arg(long)]
        public_key: PathBuf,
    },
    /// Print the exact bytes for an external P-256 / SHA-256 signature.
    Challenge {
        #[arg(long)]
        user: String,
        #[arg(long)]
        request: PathBuf,
    },
    /// Consume a challenge and apply one signed request. Pipe passwords via stdin.
    Apply {
        #[arg(long)]
        user: String,
        #[arg(long)]
        request: PathBuf,
        #[arg(long)]
        signature: PathBuf,
    },
}

#[derive(Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
pub(super) enum Action {
    CreateUser {
        user: String,
        public_key: String,
    },
    Disable {
        user: String,
    },
    Enable {
        user: String,
    },
    RemoveUser {
        user: String,
    },
    ResetUser {
        user: String,
        public_key: String,
    },
    ChangePassword {},
    ChangeKey {
        public_key: String,
    },
    Migrate {
        user: String,
        source: String,
        maintainer: String,
        scope: Scope,
    },
    Delegate {
        grant: String,
        user: String,
        scope: Scope,
    },
    IssueToken {
        grant: String,
        scope: Scope,
    },
    RevokeGrant {
        grant: String,
    },
    RevokeToken {
        token_id: String,
    },
    List {},
}

pub(super) fn validate_user(id: &str) -> Result<()> {
    ensure!(
        (1..=48).contains(&id.len())
            && id
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'-' | b'_')),
        "invalid account identifier"
    );
    Ok(())
}

pub(super) fn public_key(pem: &str) -> Result<String> {
    ensure!(
        pem.starts_with("-----BEGIN PUBLIC KEY-----")
            && pem.trim_end().ends_with("-----END PUBLIC KEY-----")
            && !pem.contains("PRIVATE"),
        "expected a public key"
    );
    crate::nrtm4::parse_public_key(pem)?
        .to_public_key_pem(LineEnding::LF)
        .context("invalid public key")
}

fn passwords(count: usize) -> Result<Zeroizing<Vec<String>>> {
    let stdin = io::stdin();
    ensure!(!stdin.is_terminal(), "pipe account passwords to stdin");
    let mut input = Zeroizing::new(String::new());
    stdin
        .lock()
        .take(149)
        .read_to_string(&mut input)
        .context("invalid password input")?;
    let values = Zeroizing::new(input.lines().map(str::to_owned).collect::<Vec<_>>());
    ensure!(
        input.len() <= 148
            && values.len() == count
            && values
                .iter()
                .all(|p| (1..=72).contains(&p.len()) && !p.contains(['\0', '\r'])),
        "invalid account password input"
    );
    Ok(values)
}

pub(super) fn hash(password: &str) -> Result<String> {
    ensure!(
        password.chars().count() >= 15 && password.chars().any(|c| !c.is_whitespace()),
        "operator password must contain at least 15 characters"
    );
    bcrypt::hash(password, bcrypt::DEFAULT_COST)
        .map_err(|_| anyhow::anyhow!("operator password hashing failed"))
}

impl Action {
    fn load(path: &Path) -> Result<Self> {
        let data = read_bounded(path, 8192)?;
        let request: Self = serde_json::from_slice(&data)
            .map_err(|_| anyhow::anyhow!("invalid account request"))?;
        request.validate()
    }

    pub(super) fn validate(self) -> Result<Self> {
        let mut request = self;
        match &mut request {
            Self::CreateUser {
                public_key: key, ..
            }
            | Self::ResetUser {
                public_key: key, ..
            }
            | Self::ChangeKey { public_key: key } => *key = public_key(key)?,
            _ => {}
        }
        match &request {
            Self::Migrate {
                user,
                source,
                maintainer,
                ..
            } => {
                validate_user(user)?;
                ensure!(
                    !source.is_empty()
                        && source.len() <= 64
                        && source.bytes().all(|c| c.is_ascii_uppercase()
                            || c.is_ascii_digit()
                            || matches!(c, b'-' | b'_'))
                        && maintainer.len() <= 128
                        && crate::rpsl::generic_name(maintainer)
                        && !maintainer.bytes().any(|b| b.is_ascii_lowercase()),
                    "invalid account authority"
                );
            }
            Self::CreateUser { user, .. }
            | Self::ResetUser { user, .. }
            | Self::Enable { user }
            | Self::Disable { user }
            | Self::RemoveUser { user }
            | Self::Delegate { user, .. } => validate_user(user)?,
            _ => {}
        }
        match &request {
            Self::IssueToken { grant, .. }
            | Self::Delegate { grant, .. }
            | Self::RevokeGrant { grant }
            | Self::RevokeToken { token_id: grant } => ensure!(
                super::check_component(grant, 22),
                "invalid account reference"
            ),
            _ => {}
        }
        match &request {
            Self::Migrate { scope, .. } | Self::Delegate { scope, .. } => {
                scope.check(None, 365, now()?)?
            }
            Self::IssueToken { scope, .. } => scope.check(None, 90, now()?)?,
            _ => {}
        }
        Ok(request)
    }

    fn password_count(&self) -> usize {
        match self {
            Self::CreateUser { .. }
            | Self::ResetUser { .. }
            | Self::ChangePassword {}
            | Self::Migrate { .. } => 2,
            _ => 1,
        }
    }
}

impl Challenge {
    pub(super) fn message(&self, instance: &str, user: &str, request: &[u8]) -> Vec<u8> {
        let mut result = format!(
            "RIRRd-Account-v1\ninstance: {instance}\nuser: {user}\nrevision: {}\nissued: {}\nnonce: {}\n\n",
            self.revision,self.issued,self.nonce
        ).into_bytes();
        result.extend_from_slice(request);
        result.push(b'\n');
        result
    }

    pub(super) fn verify(
        &self,
        state: &State,
        user: &str,
        request: &[u8],
        signature: &[u8],
        password: &str,
    ) -> Result<()> {
        let account = state.active(user)?;
        self.verify_key(state, user, request, signature, &account.public_key)?;
        ensure!(
            bcrypt::verify(password, &account.password_hash).ok() == Some(true),
            "account authentication failed"
        );
        Ok(())
    }

    pub(super) fn verify_key(
        &self,
        state: &State,
        user: &str,
        request: &[u8],
        signature: &[u8],
        key: &str,
    ) -> Result<()> {
        ensure!(
            self.revision == state.revision
                && self.request_digest == digest(request)
                && now()?
                    .checked_sub(self.issued)
                    .is_some_and(|age| age <= 300),
            "stale account challenge"
        );
        let key = VerifyingKey::from(crate::nrtm4::parse_public_key(key)?);
        key.verify(
            &self.message(&state.instance, user, request),
            &Signature::from_der(signature).map_err(|_| anyhow::anyhow!("invalid signature"))?,
        )
        .map_err(|_| anyhow::anyhow!("account authentication failed"))
    }
}

/// A CLI migration opens its own database. The portal must reuse the active
/// writer's handle so a live link can never reopen a different registry.
pub(super) struct Authority {
    pub database: PathBuf,
    pub authoritative_sources: std::collections::HashSet<String>,
    legacy_md5_sources: std::collections::HashSet<String>,
    cache: usize,
    pub(super) store: Option<std::sync::Arc<Store>>,
}

impl Authority {
    /// A saved link can outlive the source's authority configuration. Keep it
    /// visible and revocable, but never turn it into write access while retired.
    pub(super) fn current_grant<'a>(
        &self,
        state: &'a State,
        id: &str,
        time: u64,
    ) -> Result<&'a Grant> {
        let grant = state.grant(id, time)?;
        ensure!(
            self.authoritative_sources.contains(&grant.source),
            "source is not currently authoritative"
        );
        Ok(grant)
    }

    pub(super) fn new(config: &Config, store: Option<std::sync::Arc<Store>>) -> Self {
        Self {
            database: config.database.clone(),
            authoritative_sources: config.authoritative_sources.clone(),
            legacy_md5_sources: config.legacy_md5_sources.clone(),
            cache: config.database_cache_bytes(),
            store,
        }
    }
}

pub(crate) fn run(config: &Config, command: Command) -> Result<()> {
    let acl = config
        .accounts
        .as_ref()
        .context("local accounts disabled")?;
    match command {
        Command::Init {
            user,
            public_key: path,
        } => {
            validate_user(&user)?;
            let key = public_key(std::str::from_utf8(&read_bounded(&path, 4096)?)?)?;
            let operator = User {
                enrollment: random::<16>()?,
                public_key: key,
                password_hash: hash(&passwords(1)?[0])?,
                disabled: false,
                pending: None,
                email: None,
                session_epoch: None,
            };
            let _lock = acl.lock(true)?;
            acl.save(
                &State {
                    version: 1,
                    database: config.database.canonicalize()?,
                    instance: random::<16>()?,
                    admin: user.clone(),
                    revision: 0,
                    users: [(user, operator)].into(),
                    grants: Default::default(),
                    tokens: Default::default(),
                    audit: Default::default(),
                },
                true,
            )?;
        }
        Command::Challenge { user, request } => {
            validate_user(&user)?;
            let request = serde_json::to_vec(&Action::load(&request)?)?;
            let _lock = acl.lock(true)?;
            let mut state = acl.load(&config.database)?;
            state.active(&user)?;
            let challenge = Challenge {
                nonce: random::<32>()?,
                revision: state.revision,
                issued: now()?,
                request_digest: digest(&request),
            };
            let message = challenge.message(&state.instance, &user, &request);
            state
                .users
                .get_mut(&user)
                .context("account missing")?
                .pending = Some(challenge);
            acl.save(&state, false)?;
            io::stdout().lock().write_all(&message)?;
        }
        Command::Apply {
            user,
            request,
            signature,
        } => {
            validate_user(&user)?;
            let request = Action::load(&request)?;
            let signature = read_bounded(&signature, 128)?;
            let secrets = passwords(request.password_count())?;
            let result = {
                let _lock = acl.lock(true)?;
                let mut state = acl.load(&config.database)?;
                let challenge = state
                    .users
                    .get_mut(&user)
                    .and_then(|u| u.pending.take())
                    .context("no account challenge")?;
                // Persist single-use consumption before attempting either factor.
                acl.save(&state, false)?;
                challenge.verify(
                    &state,
                    &user,
                    &serde_json::to_vec(&request)?,
                    &signature,
                    &secrets[0],
                )?;
                let time = now()?;
                state.prune(time);
                let output = state.apply(
                    &Authority::new(config, None),
                    &user,
                    request,
                    secrets.get(1),
                    time,
                )?;
                state.prune(time);
                acl.save(&state, false)?;
                output
            };
            let mut out = io::stdout().lock();
            out.write_all(&result)?;
            out.write_all(b"\n")?;
        }
    }
    Ok(())
}

impl State {
    fn require_admin(&self, actor: &str, target: &str) -> Result<()> {
        ensure!(
            actor == self.admin && target != self.admin,
            "administrator role required or protected account"
        );
        Ok(())
    }

    pub(super) fn require_new_key(&self, key: &str) -> Result<()> {
        ensure!(
            !self.users.values().any(|u| u.public_key == key),
            "operator signing key already registered"
        );
        Ok(())
    }

    fn controls(&self, actor: &str, id: &str) -> bool {
        actor == self.admin
            || self.grants.get(id).is_some_and(|g| {
                g.user == actor
                    || g.parent
                        .as_ref()
                        .and_then(|p| self.grants.get(p))
                        .is_some_and(|p| p.user == actor)
            })
    }

    pub(super) fn list(&self, actor: &str) -> Value {
        let users: Vec<_> = self
            .users
            .iter()
            .filter(|(user, _)| actor == self.admin || *user == actor)
            .map(|(user, u)| {
                json!({"user":user,"disabled":u.disabled,"admin":user==&self.admin,
                       "key_digest":digest(&u.public_key)})
            })
            .collect();
        let grants: Vec<_> = self
            .grants
            .iter()
            .filter(|(id, _)| self.controls(actor, id))
            .map(|(id, g)| {
                json!({"grant":id,"user":g.user,"parent":g.parent,
                       "source":g.source,"maintainer":g.maintainer,
                       "scope":g.scope,"serial":g.binding.serial})
            })
            .collect();
        let tokens: Vec<_> = self
            .tokens
            .iter()
            .filter(|(_, t)| self.controls(actor, &t.grant))
            .map(|(id, t)| {
                json!({
                    "token_id":id,"grant":t.grant,"scope":t.scope
                })
            })
            .collect();
        let audit: Vec<_> = self
            .audit
            .iter()
            .filter(|a| {
                actor == self.admin
                    || (actor == a.actor
                        && self
                            .users
                            .get(actor)
                            .is_some_and(|u| u.enrollment == a.enrollment))
            })
            .collect();
        json!({"users":users,"grants":grants,"tokens":tokens,"audit":audit})
    }

    pub(super) fn apply(
        &mut self,
        config: &Authority,
        actor: &str,
        request: Action,
        secret: Option<&String>,
        time: u64,
    ) -> Result<Zeroizing<Vec<u8>>> {
        let mut issued = None;
        let mut result = json!({"ok":true});
        let action = serde_json::to_value(&request)?["action"]
            .as_str()
            .context("missing account action")?
            .to_owned();
        let reset = matches!(&request, Action::ResetUser { .. });
        let disabled = matches!(&request, Action::Disable { .. });
        let second = || secret.context("missing second password");
        let target = match request {
            Action::CreateUser { user, public_key } | Action::ResetUser { user, public_key } => {
                self.require_admin(actor, &user)?;
                self.require_new_key(&public_key)?;
                ensure!(
                    self.users.contains_key(&user) == reset,
                    "invalid account lifecycle transition"
                );
                let password_hash = hash(second()?)?;
                self.grants.retain(|_, g| g.user != user);
                self.users.insert(
                    user.clone(),
                    User {
                        enrollment: random::<16>()?,
                        password_hash,
                        public_key,
                        pending: None,
                        email: None,
                        session_epoch: None,
                        disabled: false,
                    },
                );
                user
            }
            Action::Disable { user } | Action::Enable { user } => {
                self.require_admin(actor, &user)?;
                let operator = self.users.get_mut(&user).context("account missing")?;
                ensure!(
                    operator.disabled != disabled,
                    "invalid account lifecycle transition"
                );
                operator.disabled = disabled;
                operator.session_epoch = Some(random::<16>()?);
                operator.pending = None;
                user
            }
            Action::RemoveUser { user } => {
                self.require_admin(actor, &user)?;
                self.users.remove(&user).context("account missing")?;
                user
            }
            Action::ChangePassword {} => {
                let password_hash = hash(second()?)?;
                self.users
                    .get_mut(actor)
                    .context("account missing")?
                    .password_hash = password_hash;
                self.grants.retain(|_, g| g.user != actor);
                actor.to_owned()
            }
            Action::ChangeKey { public_key } => {
                self.require_new_key(&public_key)?;
                let account = self.users.get_mut(actor).context("account missing")?;
                account.public_key = public_key;
                // Restoring the old key must not revive a pre-rotation session.
                account.session_epoch = Some(random::<16>()?);
                self.grants.retain(|_, g| g.user != actor);
                actor.to_owned()
            }
            Action::Migrate {
                user,
                source,
                maintainer,
                scope,
            } => {
                ensure!(
                    actor == self.admin && config.authoritative_sources.contains(&source),
                    "migration denied"
                );
                self.active(&user)?;
                scope.check(None, 365, time)?;
                ensure!(
                    !self
                        .grants
                        .values()
                        .any(|g| g.source == source && g.maintainer == maintainer),
                    "revoke existing link before migration"
                );
                let offline;
                let store = match config.store.as_deref() {
                    Some(store) => store,
                    None => {
                        offline = Store::open_existing_with_cache(&config.database, config.cache)?;
                        &offline
                    }
                };
                let binding = store.account_binding(
                    &source,
                    &maintainer,
                    second()?,
                    config.legacy_md5_sources.contains(&source),
                )?;
                let grant = random::<16>()?;
                let target = format!("{grant} {user} {source} {maintainer}");
                let link = Grant {
                    user,
                    source,
                    maintainer,
                    scope,
                    parent: None,
                    binding,
                };
                ensure!(
                    self.grants.insert(grant.clone(), link).is_none(),
                    "account reference collision"
                );
                result = json!({"grant":grant});
                target
            }
            Action::Delegate { grant, user, scope } => {
                let parent = config.current_grant(self, &grant, time)?;
                ensure!(
                    parent.parent.is_none() && parent.user == actor && user != actor,
                    "delegation denied"
                );
                self.active(&user)?;
                scope.check(Some(&parent.scope), 365, time)?;
                let child = Grant {
                    user: user.clone(),
                    scope,
                    parent: Some(grant.clone()),
                    ..parent.clone()
                };
                let id = random::<16>()?;
                ensure!(
                    self.grants.insert(id.clone(), child).is_none(),
                    "account reference collision"
                );
                result = json!({"grant":id});
                format!("{id} {user} {grant}")
            }
            Action::IssueToken { grant, scope } => {
                let owner = config.current_grant(self, &grant, time)?;
                ensure!(
                    owner.user == actor,
                    "only the grant holder may issue a token"
                );
                scope.check(Some(&owner.scope), 90, time)?;
                let id = random::<16>()?;
                let token = super::new_credential()?;
                let record = Token {
                    grant: grant.clone(),
                    hash: digest(token.as_str()),
                    scope,
                };
                ensure!(
                    self.tokens.insert(id.clone(), record).is_none(),
                    "account reference collision"
                );
                #[derive(Serialize)]
                struct Issued<'a> {
                    token_id: &'a str,
                    api_key: &'a str,
                }
                issued = Some(Zeroizing::new(serde_json::to_vec(&Issued {
                    token_id: &id,
                    api_key: &token,
                })?));
                format!("{id} {grant}")
            }
            Action::RevokeGrant { grant } => {
                ensure!(self.controls(actor, &grant), "grant revocation denied");
                self.grants.remove(&grant).context("grant missing")?;
                grant
            }
            Action::RevokeToken { token_id } => {
                let token = self.tokens.get(&token_id).context("token missing")?;
                ensure!(
                    self.controls(actor, &token.grant),
                    "token revocation denied"
                );
                self.tokens.remove(&token_id);
                token_id
            }
            Action::List {} => return Ok(Zeroizing::new(serde_json::to_vec(&self.list(actor))?)),
        };
        self.record(actor, action, target, time)?;
        match issued {
            Some(bytes) => Ok(bytes),
            None => Ok(Zeroizing::new(serde_json::to_vec(&result)?)),
        }
    }

    pub(super) fn record(
        &mut self,
        actor: &str,
        action: String,
        target: String,
        time: u64,
    ) -> Result<()> {
        self.revision = self
            .revision
            .checked_add(1)
            .context("account revision exhausted")?;
        self.audit.push_back(Audit {
            time,
            revision: self.revision,
            actor: actor.to_owned(),
            enrollment: self.active(actor)?.enrollment.clone(),
            action,
            target,
        });
        if self.audit.len() > 128 {
            self.audit.pop_front();
        }
        Ok(())
    }
}
