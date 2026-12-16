//! Opt-in account control plane. It shares authority policy with the CLI, but
//! owns a separate loopback listener, a private mailbox queue, and no public routes.
use super::{
    Challenge, Config, State, User,
    admin::{self, Action, Authority},
    digest, now, random,
};
use crate::{config, storage::Store};
use anyhow::{Context, Result, ensure};
use base64::{Engine, engine::general_purpose::STANDARD};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{collections::BTreeMap, net::SocketAddr, path::PathBuf, sync::Arc};
use subtle::ConstantTimeEq;
use tokio::sync::watch;

#[path = "account_portal/http.rs"]
mod http;
#[path = "account_portal/mail.rs"]
mod mail;

const SESSION_LIMIT: usize = 64;
const IDLE: u64 = 600;
const ABSOLUTE: u64 = 1800;
const CHALLENGE: u64 = 300;
const WINDOW: u64 = 60;

/// Extract only the private settings. No application router or proxy can
/// accidentally expose the account routes on the query listener.
pub(crate) fn serve_portal(
    config: &config::Config,
    store: Arc<Store>,
    listen: SocketAddr,
    outbox: PathBuf,
    stopped: watch::Receiver<bool>,
) -> impl Future<Output = Result<()>> + Send + 'static + use<> {
    let settings = config.accounts.clone();
    let authority = Authority::new(config, Some(store));
    async move {
        ensure!(
            listen.ip().is_loopback(),
            "account portal requires a loopback listener"
        );
        let acl = settings.context("account portal requires [accounts]")?;
        let instance = {
            let _lock = acl.lock(false)?;
            acl.load(&authority.database)?.instance
        };
        let portal = Portal {
            mail: mail::Outbox::new(outbox, &acl.directory, &authority.database)?,
            acl,
            authority,
            instance,
            sessions: BTreeMap::new(),
            attempts: Vec::new(),
        };
        http::serve(portal, listen, stopped).await
    }
}

struct Portal {
    acl: Config,
    authority: Authority,
    instance: String,
    mail: mail::Outbox,
    sessions: BTreeMap<String, Session>,
    attempts: Vec<(u64, String)>,
}

struct Session {
    issued: u64,
    seen: u64,
    csrf: String,
    operator: Option<Operator>,
    pending: Option<Pending>,
}

impl Session {
    fn current(&self, time: u64) -> bool {
        time.checked_sub(self.issued)
            .is_some_and(|age| age < ABSOLUTE)
            && time.checked_sub(self.seen).is_some_and(|age| age < IDLE)
    }
}

struct Operator {
    user: String,
    /// Tied to this enrollment and both current factors, including CLI changes.
    binding: String,
}

impl Operator {
    fn new(state: &State, user: &str) -> Result<Self> {
        let u = state.active(user)?;
        let binding = digest(serde_json::to_vec(&(
            &state.instance,
            &u.enrollment,
            &u.password_hash,
            &u.public_key,
            &u.session_epoch,
        ))?);
        Ok(Self {
            user: user.to_owned(),
            binding,
        })
    }

    fn check(&self, state: &State) -> Result<()> {
        ensure!(
            self.binding == Self::new(state, &self.user)?.binding,
            "changed account"
        );
        Ok(())
    }
}

fn publication(
    grant: &super::Grant,
    actor: &str,
    action: &str,
    text: &str,
) -> Result<crate::authoritative::Change> {
    use crate::authoritative::Change;
    ensure!(
        grant.user == actor && grant.scope.operations.contains(action),
        "operation denied"
    );
    ensure!(
        !text
            .lines()
            .any(|line| crate::submission_http::inline_metadata(line)
                || line
                    .trim_start_matches(['+', ' ', '\t'])
                    .split_once(':')
                    .is_some_and(|(name, _)| name.trim().eq_ignore_ascii_case("auth"))),
        "credentials or metadata in editor"
    );
    let object =
        crate::rpsl::parse(text).map_err(|_| anyhow::anyhow!("invalid registry object"))?;
    ensure!(
        object.source == grant.source && grant.scope.classes.contains(&object.class),
        "object outside grant"
    );
    Ok(if action == "delete" {
        Change::Delete(object)
    } else {
        Change::Upsert(object)
    })
}

struct Pending {
    intent: Intent,
    actor: String,
    challenge: Challenge,
    code_hash: Option<String>,
}

#[derive(Serialize, Deserialize)]
#[serde(tag = "operation", rename_all = "snake_case", deny_unknown_fields)]
enum Intent {
    Publish {
        grant: String,
        action: String,
        object_text: String,
        #[serde(default)]
        serial: Option<u64>,
    },
    Login {
        user: String,
    },
    Enroll {
        user: String,
        public_key: String,
    },
    EnrollKey {
        user: String,
        public_key: String,
    },
    InviteKey {
        user: String,
        public_key: String,
    },
    Recover {
        user: String,
    },
    Invite {
        user: String,
        email: String,
    },
    Address {
        email: String,
    },
    CancelInvite {
        user: String,
    },
    Manage {
        request: Action,
    },
}

// No password, proof, token secret or code is stored in a pending challenge.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Proof {
    signature: String,
    #[serde(default)]
    password: String,
    #[serde(default)]
    secret: String,
    #[serde(default)]
    code: String,
}
impl Drop for Proof {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        self.password.zeroize();
        self.secret.zeroize();
        self.code.zeroize();
        self.signature.zeroize();
    }
}

fn password(text: &str) -> Result<()> {
    ensure!(
        (1..=72).contains(&text.len()) && !text.contains(['\0', '\r', '\n']),
        "invalid password"
    );
    Ok(())
}

fn check_code(code: &str, expected: Option<&str>) -> Result<()> {
    let expected = expected.context("no verification offered")?;
    ensure!(
        bool::from(digest(code).as_bytes().ct_eq(expected.as_bytes())),
        "incorrect verification"
    );
    Ok(())
}

impl Portal {
    fn prune(&mut self, time: u64) {
        self.sessions.retain(|_, s| {
            if s.pending
                .as_ref()
                .is_some_and(|p| time.saturating_sub(p.challenge.issued) >= CHALLENGE)
            {
                s.pending = None;
            }
            s.current(time)
        });
        self.attempts
            .retain(|(start, _)| time.saturating_sub(*start) < WINDOW);
        self.mail.prune(time);
    }

    fn open(&mut self, operator: Option<Operator>, time: u64) -> Result<http::Reply> {
        if self.sessions.len() >= SESSION_LIMIT {
            // Reclaim an idle guest first. Never evict an operator or an active proof.
            if let Some(old) = self
                .sessions
                .iter()
                .filter(|(_, s)| s.operator.is_none() && s.pending.is_none())
                .min_by_key(|(_, s)| s.seen)
                .map(|(k, _)| k.clone())
            {
                self.sessions.remove(&old);
            }
        }
        ensure!(self.sessions.len() < SESSION_LIMIT, "session limit");
        let id = random::<32>()?;
        let csrf = random::<32>()?;
        let reply = http::Reply {
            data: json!({"csrf":csrf}),
            cookie: Some(id.clone()),
        };
        self.sessions.insert(
            digest(&id),
            Session {
                issued: time,
                seen: time,
                csrf,
                operator,
                pending: None,
            },
        );
        Ok(reply)
    }

    fn view(&self, state: &State, session: &Session) -> Result<Value> {
        let Some(operator) = &session.operator else {
            return Ok(json!({"operator":null}));
        };
        let user = &operator.user;
        let mut data = state.list(user);
        data["operator"] = json!(user);
        data["administrator"] = json!(user == &state.admin);
        data["email"] = json!(state.active(user)?.email);
        data["expires"] = json!(session.issued + ABSOLUTE);
        if user == &state.admin {
            let mut sources: Vec<_> = self.authority.authoritative_sources.iter().collect();
            sources.sort();
            data["sources"] = json!(sources);
            data["invitations"] = json!(self.mail.invitations());
        }
        Ok(data)
    }

    fn start(
        &mut self,
        state: &State,
        session: &mut Session,
        mut intent: Intent,
        time: u64,
    ) -> Result<Value> {
        session.pending = None;
        let actor = match (&session.operator, &mut intent) {
            (
                None,
                Intent::Login { user }
                | Intent::Recover { user }
                | Intent::Enroll { user, .. }
                | Intent::EnrollKey { user, .. },
            ) => {
                admin::validate_user(user)?;
                user.clone()
            }
            (Some(op), Intent::InviteKey { user, public_key }) => {
                ensure!(
                    op.user == state.admin && !state.users.contains_key(user),
                    "administrator and new name required"
                );
                admin::validate_user(user)?;
                *public_key = admin::public_key(public_key)?;
                state.require_new_key(public_key)?;
                op.user.clone()
            }
            (Some(op), Intent::Invite { user, email }) => {
                ensure!(
                    op.user == state.admin && !state.users.contains_key(user),
                    "not permitted"
                );
                admin::validate_user(user)?;
                mail::validate(email)?;
                op.user.clone()
            }
            (Some(op), Intent::CancelInvite { user }) => {
                ensure!(op.user == state.admin, "administrator required");
                admin::validate_user(user)?;
                op.user.clone()
            }
            (Some(op), Intent::Address { email }) => {
                mail::validate(email)?;
                op.user.clone()
            }
            (
                Some(op),
                Intent::Publish {
                    grant,
                    action,
                    object_text,
                    serial,
                },
            ) => {
                let grant = self.authority.current_grant(state, grant, time)?;
                let change = publication(grant, &op.user, action, object_text)?;
                let store = self
                    .authority
                    .store
                    .as_ref()
                    .context("no active registry")?;
                let current = store.portal_serial(change.object(), action)?;
                ensure!(
                    serial.is_none_or(|base| base == current),
                    "registry changed since loading"
                );
                *serial = Some(current);
                op.user.clone()
            }
            (Some(op), Intent::Manage { .. }) => op.user.clone(),
            _ => anyhow::bail!("invalid account operation"),
        };
        ensure!(
            self.attempts.len() < 48
                && self.attempts.iter().filter(|(_, id)| id == &actor).count() < 12,
            "challenge limit"
        );
        self.attempts.push((time, actor.clone()));
        let mut code_hash = None;
        match &mut intent {
            Intent::Enroll { public_key, .. } | Intent::EnrollKey { public_key, .. } => {
                *public_key = admin::public_key(public_key)?
            }
            Intent::Recover { .. } => {
                // Issue the same challenge whether the account is missing, disabled,
                // lacks a verified address, or delivery cannot be staged.
                if let Some(email) = state.active(&actor).ok().and_then(|u| u.email.as_deref()) {
                    code_hash = self
                        .mail
                        .send(email, &actor, mail::Purpose::Recovery, time, CHALLENGE)
                        .ok();
                }
            }
            Intent::Address { email } => {
                code_hash =
                    Some(
                        self.mail
                            .send(email, &actor, mail::Purpose::Address, time, CHALLENGE)?,
                    )
            }
            Intent::Manage { request } => {
                // Operator registration is invitation-only. Replacement of a lost
                // second factor remains an offline, administrator-signed reset.
                ensure!(
                    !matches!(
                        request,
                        Action::CreateUser { .. } | Action::ResetUser { .. } | Action::List {}
                    ),
                    "offline operation"
                );
                let checked = std::mem::replace(request, Action::List {}).validate()?;
                *request = checked;
            }
            _ => {}
        }
        let bytes = serde_json::to_vec(&intent)?;
        ensure!(bytes.len() <= 8192, "request too large");
        let challenge = Challenge {
            nonce: random::<32>()?,
            revision: state.revision,
            issued: time,
            request_digest: digest(&bytes),
        };
        let message = String::from_utf8(challenge.message(&state.instance, &actor, &bytes))?;
        let mut reply = json!({"message":message,"expires":time+CHALLENGE});
        if let Intent::InviteKey { public_key, .. } | Intent::EnrollKey { public_key, .. } = &intent
        {
            reply["key_digest"] = json!(digest(public_key));
        }
        session.pending = Some(Pending {
            intent,
            actor,
            challenge,
            code_hash,
        });
        Ok(reply)
    }
}

impl Portal {
    /// Operations are serialized by the private HTTP admission gate. Take the
    /// challenge before parsing the proof, so all failed finishes consume it.
    fn handle(&mut self, path: &str, cookie: &str, csrf: &str, body: &[u8]) -> Result<http::Reply> {
        let time = now()?;
        self.prune(time);
        if path == "/api/open" {
            return self.open(None, time);
        }
        let key = digest(cookie);
        let current = self.sessions.get(&key).context("session required")?;
        ensure!(
            bool::from(current.csrf.as_bytes().ct_eq(csrf.as_bytes())),
            "bad session proof"
        );
        let mut session = self.sessions.remove(&key).context("session required")?;
        if path == "/api/logout" {
            return Ok(http::Reply::close(json!({"ok":true})));
        }
        let finish = path == "/api/finish";
        let pending = if finish { session.pending.take() } else { None };
        let mut replace = false;
        let result = (|| {
            let _lock = self.acl.lock(finish)?;
            let mut state = self.acl.load(&self.authority.database)?;
            ensure!(state.instance == self.instance, "ACL replaced");
            if let Some(operator) = &session.operator {
                operator.check(&state)?;
            }
            state.prune(time);
            let data = match path {
                "/api/view" => self.view(&state, &session)?,
                "/api/object" => {
                    #[derive(Deserialize)]
                    #[serde(deny_unknown_fields)]
                    struct Lookup {
                        grant: String,
                        class: String,
                        key: String,
                        action: String,
                    }
                    let lookup: Lookup = serde_json::from_slice(body)?;
                    let op = session.operator.as_ref().context("login required")?;
                    let grant = self.authority.current_grant(&state, &lookup.grant, time)?;
                    ensure!(op.user == grant.user, "not your grant");
                    let access = super::Access {
                        _lock,
                        source: grant.source.clone(),
                        maintainer: grant.maintainer.clone(),
                        binding: grant.binding.clone(),
                        scope: grant.scope.clone(),
                    };
                    let store = self
                        .authority
                        .store
                        .as_ref()
                        .context("no active registry")?;
                    let (serial, text) = store.editor_record(
                        &grant.source,
                        &lookup.class,
                        &lookup.key,
                        &lookup.action,
                        &access,
                    )?;
                    ensure!(
                        !text.lines().any(crate::submission_http::inline_metadata),
                        "unsafe metadata"
                    );
                    json!({"serial":serial,"object_text":text})
                }
                "/api/start" => {
                    self.start(&state, &mut session, serde_json::from_slice(body)?, time)?
                }
                "/api/finish" => {
                    let Pending {
                        intent,
                        actor,
                        challenge,
                        code_hash,
                    } = pending.context("no challenge")?;
                    let proof: Proof = serde_json::from_slice(body)?;
                    ensure!(proof.signature.len() <= 180, "proof too large");
                    let signature = STANDARD.decode(&proof.signature)?;
                    let bytes = serde_json::to_vec(&intent)?;
                    match &intent {
                        Intent::Enroll { public_key, .. }
                        | Intent::EnrollKey { public_key, .. } => {
                            challenge.verify_key(&state, &actor, &bytes, &signature, public_key)?;
                        }
                        Intent::Recover { .. } => {
                            check_code(&proof.code, code_hash.as_deref())?;
                            challenge.verify_key(
                                &state,
                                &actor,
                                &bytes,
                                &signature,
                                &state.active(&actor)?.public_key,
                            )?;
                        }
                        _ => {
                            password(&proof.password)?;
                            challenge.verify(
                                &state,
                                &actor,
                                &bytes,
                                &signature,
                                &proof.password,
                            )?;
                        }
                    }
                    if matches!(intent, Intent::Login { .. }) {
                        replace = true;
                        return self.open(Some(Operator::new(&state, &actor)?), now()?);
                    }
                    let time = now()?;
                    let key_enrollment = matches!(&intent, Intent::EnrollKey { .. });
                    let enrolling = key_enrollment || matches!(&intent, Intent::Enroll { .. });
                    let mut invitation = None;
                    let data = match intent {
                        Intent::Login { .. } => unreachable!(),
                        Intent::Publish {
                            grant,
                            action,
                            object_text,
                            serial,
                        } => {
                            let grant = self.authority.current_grant(&state, &grant, time)?;
                            let change = publication(grant, &actor, &action, &object_text)?;
                            let store = self
                                .authority
                                .store
                                .as_ref()
                                .context("no active registry")?;
                            // Move the ACL lock into the same access check used by tokens.
                            // No nested lock, no durable token and no ACL mutation.
                            let access = super::Access {
                                _lock,
                                source: grant.source.clone(),
                                maintainer: grant.maintainer.clone(),
                                binding: grant.binding.clone(),
                                scope: grant.scope.clone(),
                            };
                            let outcome = store.portal_apply(
                                change,
                                access,
                                &action,
                                serial.context("unsigned source version")?,
                            )?;
                            return Ok(http::Reply {
                                data: json!({"published":outcome}),
                                cookie: None,
                            });
                        }
                        Intent::Enroll { public_key, .. }
                        | Intent::EnrollKey { public_key, .. } => {
                            ensure!(!state.users.contains_key(&actor), "operator exists");
                            let email = if key_enrollment {
                                ensure!(proof.code.is_empty(), "unexpected verification code");
                                self.mail
                                    .verify_key_invite(&state, &actor, &public_key, time)?;
                                None
                            } else {
                                Some(
                                    self.mail
                                        .verified_email(&state, &actor, &proof.code, time)?,
                                )
                            };
                            state.require_new_key(&public_key)?;
                            password(&proof.secret)?;
                            state.users.insert(
                                actor.clone(),
                                User {
                                    public_key,
                                    password_hash: admin::hash(&proof.secret)?,
                                    enrollment: random::<16>()?,
                                    disabled: false,
                                    pending: None,
                                    email,
                                    session_epoch: None,
                                },
                            );
                            state.record(
                                &actor,
                                if key_enrollment {
                                    "enroll_key"
                                } else {
                                    "enroll"
                                }
                                .into(),
                                actor.clone(),
                                time,
                            )?;
                            json!({"ok":true})
                        }
                        Intent::InviteKey { user, public_key } => {
                            ensure!(
                                actor == state.admin && !state.users.contains_key(&user),
                                "invitation denied"
                            );
                            state.require_new_key(&public_key)?;
                            let staged = self.mail.prepare_key(&state, &user, public_key, time)?;
                            invitation = Some((user.clone(), staged));
                            state.record(&actor, "invite_key".into(), user, time)?;
                            json!({"ok":true})
                        }
                        Intent::Invite { user, email } => {
                            ensure!(
                                actor == state.admin && !state.users.contains_key(&user),
                                "invitation denied"
                            );
                            let staged = self.mail.prepare_invite(&state, &user, &email, time)?;
                            invitation = Some((user.clone(), staged));
                            state.record(&actor, "invite".into(), user, time)?;
                            json!({"ok":true})
                        }
                        Intent::CancelInvite { user } => {
                            ensure!(actor == state.admin, "administrator required");
                            self.mail.cancel(&user)?;
                            state.record(&actor, "cancel_invite".into(), user, time)?;
                            json!({"ok":true})
                        }
                        Intent::Address { email } => {
                            check_code(&proof.code, code_hash.as_deref())?;
                            let account =
                                state.users.get_mut(&actor).context("inactive operator")?;
                            account.email = Some(email);
                            account.session_epoch = Some(random::<16>()?);
                            state.record(&actor, "verify_address".into(), actor.clone(), time)?;
                            json!({"ok":true})
                        }
                        Intent::Recover { .. } => {
                            password(&proof.secret)?;
                            let account =
                                state.users.get_mut(&actor).context("inactive operator")?;
                            account.password_hash = admin::hash(&proof.secret)?;
                            account.pending = None;
                            state.grants.retain(|_, g| g.user != actor);
                            state.record(&actor, "recover".into(), actor.clone(), time)?;
                            json!({"ok":true})
                        }
                        Intent::Manage { request } => {
                            let secret = if matches!(
                                request,
                                Action::Migrate { .. } | Action::ChangePassword {}
                            ) {
                                password(&proof.secret)?;
                                Some(&proof.secret)
                            } else {
                                None
                            };
                            let raw =
                                state.apply(&self.authority, &actor, request, secret, time)?;
                            serde_json::from_slice(&raw)?
                        }
                    };
                    state.prune(time);
                    self.acl.save(&state, false)?;
                    // A failed proof always consumes the challenge. A failed
                    // enrollment must not consume the invitation as well.
                    if enrolling {
                        self.mail.cancel(&actor)?;
                    }
                    // Failed ACL commits may have queued mail but never activate a code.
                    if let Some((user, staged)) = invitation {
                        self.mail.activate(user, staged);
                    }
                    if session
                        .operator
                        .as_ref()
                        .is_none_or(|o| o.check(&state).is_err())
                    {
                        replace = true;
                        return Ok(http::Reply::close(data));
                    }
                    data
                }
                _ => anyhow::bail!("invalid account path"),
            };
            Ok(http::Reply { data, cookie: None })
        })();
        if !replace {
            if result.is_ok() {
                session.seen = time;
            }
            self.sessions.insert(key, session);
        }
        result
    }
}

#[cfg(test)]
#[path = "account_portal/tests.rs"]
mod tests;
