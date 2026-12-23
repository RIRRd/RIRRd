//! Authorization for explicitly enabled authoritative sources.

use std::collections::{HashMap, HashSet};

use anyhow::{Context, Result, ensure};

use crate::{
    authoritative_validation::{contacts, maintainers, set_creation_asn, validate_with},
    maintainer_auth::{
        AuthBudget, AuthPolicy, authenticates, authorize_dummy_update, dummy_update, validate_new,
    },
    rpsl::Object,
};

pub const MAX_CHANGES: usize = 32;

#[derive(Clone)]
pub enum Change {
    Upsert(Object),
    Delete(Object),
}

impl Change {
    pub fn object(&self) -> &Object {
        match self {
            Self::Upsert(object) | Self::Delete(object) => object,
        }
    }
}

#[derive(Clone, Copy)]
pub(crate) enum Credentials<'a> {
    Passwords(&'a [String]),
    // The proof is checked only on direct, private HTTP. It can never be
    // reused as a replacement password or as a maintainer credential.
    Operator(&'a crate::submission_http::Approval),
    Token(&'a crate::accounts::Access),
    Signature(&'a crate::signed_update::Verified),
}

impl<'a> Credentials<'a> {
    pub(crate) fn passwords(self) -> Result<&'a [String]> {
        match self {
            Self::Passwords(passwords) => Ok(passwords),
            Self::Operator(_) => anyhow::bail!("operator proof is not a maintainer password"),
            Self::Token(_) => anyhow::bail!("account tokens cannot manage credentials"),
            Self::Signature(_) => anyhow::bail!("signed requests cannot manage credentials"),
        }
    }
}

/// What several tries at one submission share: a single budget, so that trying
/// again costs no more password checks than a single try may.
#[derive(Default)]
pub(crate) struct Attempt {
    budget: AuthBudget,
    /// Results by the exact text of the maintainer.
    checked: HashMap<String, bool>,
    /// Maintainers whose replacement password hash is paid for.
    replaced: HashSet<String>,
    /// The change being examined, so an error can be traced to it.
    pub(crate) at: Option<usize>,
}

impl Attempt {
    /// One attempt always has the same passwords, so the text is enough to
    /// find an earlier result.
    pub(crate) fn authenticates(
        &mut self,
        maintainer: &Object,
        passwords: &[String],
        policy: AuthPolicy,
    ) -> Result<bool> {
        if let Some(passed) = self.checked.get(&maintainer.text) {
            return Ok(*passed);
        }
        let passed = authenticates(maintainer, passwords, &mut self.budget, policy)?;
        self.checked.insert(maintainer.text.clone(), passed);
        Ok(passed)
    }

    fn authorize_replacement(&mut self, maintainer: &Object, passwords: &[String]) -> Result<()> {
        if !self.replaced.contains(&maintainer.text) {
            authorize_dummy_update(passwords, &mut self.budget)?;
            self.replaced.insert(maintainer.text.clone());
        }
        Ok(())
    }
}

/// What a submitter may learn about a refused object. Everything else stays
/// "submission rejected", such as a name which is suspended.
pub(crate) fn reason(error: &anyhow::Error) -> Option<&'static str> {
    const MISSING: &str = "object to delete does not exist";
    const PUBLIC: [&str; 9] = [
        "object still has strong references",
        "referenced maintainer does not exist",
        "referenced contact does not exist",
        "new maintainers require operator provisioning",
        "no covering AS-block in this source",
        "parent object would be deleted by this submission",
        "duplicate authoritative object identity in submission",
        "route is outside the authoritative scope policy",
        "route conflicts with the authoritative RPKI policy",
    ];
    let message = error.to_string();
    // One answer for both, as an object can exist without being public.
    if error.is::<Denial>() || message == MISSING {
        return Some("authorization failed, or the object to delete does not exist");
    }
    PUBLIC.into_iter().find(|public| *public == message)
}

/// Preserve the exact failing authority for local mail reporting. The error
/// display contains no maintainer names or addresses.
#[derive(Debug)]
pub(crate) struct Denial {
    pub(crate) maintainers: Vec<String>,
    parent: bool,
    pub(crate) stored: bool,
}
impl std::fmt::Display for Denial {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if self.parent {
            f.write_str("parent ")?;
        }
        f.write_str("maintainer authentication failed")
    }
}
impl std::error::Error for Denial {}

#[allow(clippy::too_many_arguments)]
pub fn authorize(
    source: &str,
    changes: &[Change],
    credentials: Credentials<'_>,
    policy: AuthPolicy,
    existing: impl Fn(&str, &str) -> Result<Option<Object>>,
    referenced: impl Fn(&str, &str) -> Result<bool>,
    allocation_parent: impl Fn(&Object) -> Result<Option<Object>>,
    attempt: &mut Attempt,
) -> Result<HashMap<String, bool>> {
    ensure!(
        (1..=MAX_CHANGES).contains(&changes.len()),
        "invalid number of authoritative changes"
    );
    let operator = matches!(credentials, Credentials::Operator(_));
    let mut pending = HashMap::new();
    for (index, change) in changes.iter().enumerate() {
        attempt.at = Some(index);
        let object = change.object();
        ensure!(
            object.source == source,
            "authoritative object source mismatch"
        );
        ensure!(
            matches!(
                object.class.as_str(),
                "person"
                    | "key-cert"
                    | "role"
                    | "mntner"
                    | "route"
                    | "route6"
                    | "as-set"
                    | "route-set"
                    | "aut-num"
                    | "organisation"
                    | "filter-set"
                    | "peering-set"
                    | "rtr-set"
                    | "inet-rtr"
                    | "as-block"
                    | "domain"
                    | "inetnum"
                    | "inet6num"
                    | "irt"
            ),
            "unsupported authoritative object class"
        );
        ensure!(
            pending
                .insert((object.class.as_str(), object.key.as_str()), change)
                .is_none(),
            "duplicate authoritative object identity in submission"
        );
        if let Credentials::Operator(proof) = credentials {
            // A key transfer requires the ordinary old and new owner proofs.
            // Keep every key operation on its existing authenticated path.
            ensure!(
                object.class != "key-cert",
                "operator cannot manage key certificates"
            );
            validate_with(object, policy)?;
            proof.check_object(object, attempt, policy)?;
        } else if matches!(change, Change::Upsert(_)) {
            validate_with(object, policy)?;
            if object.class == "mntner" && !dummy_update(object)? {
                validate_new(object, policy)?;
            }
        }
    }
    let exists_after = |class: &str, key: &str| -> Result<bool> {
        match pending.get(&(class, key)) {
            Some(Change::Upsert(_)) => Ok(true),
            Some(Change::Delete(_)) => Ok(false),
            None => Ok(existing(class, key)?.is_some()),
        }
    };
    let mut authenticated = HashMap::new();
    for (index, change) in changes.iter().enumerate() {
        attempt.at = Some(index);
        let object = change.object();
        let previous = existing(&object.class, &object.key)?;
        if !operator && let Some(previous) = &previous {
            ensure!(
                any_maintainer(
                    previous,
                    &existing,
                    credentials,
                    policy,
                    attempt,
                    &mut authenticated,
                )?,
                Denial {
                    maintainers: maintainers(previous)?,
                    stored: true,
                    parent: false
                }
            );
        }
        if matches!(change, Change::Delete(_)) {
            ensure!(previous.is_some(), "object to delete does not exist");
            ensure!(
                !referenced(&object.class, &object.key)?,
                "object still has strong references"
            );
            continue;
        }

        if object.class == "mntner" && !operator {
            ensure!(
                previous.is_some(),
                "new maintainers require operator provisioning"
            );
            if dummy_update(object)? {
                attempt.authorize_replacement(object, credentials.passwords()?)?;
            } else {
                ensure!(
                    attempt.authenticates(object, credentials.passwords()?, policy)?,
                    "proposed maintainer authentication failed"
                );
            }
        }
        ensure!(
            operator
                || any_maintainer(
                    object,
                    &existing,
                    credentials,
                    policy,
                    attempt,
                    &mut authenticated,
                )?,
            Denial {
                maintainers: maintainers(previous.as_ref().unwrap_or(object))?,
                stored: previous.is_some(),
                parent: false
            }
        );
        // A missing contact can still have inbound references after an operator
        // snapshot restore. Do not let an ordinary update claim that identity:
        // the pinned upstream protected-name check covers these references even
        // when no deletion tombstone exists.
        if previous.is_none() && matches!(object.class.as_str(), "person" | "role" | "mntner") {
            ensure!(
                !referenced(&object.class, &object.key)?,
                "authoritative object name is protected by existing references"
            );
        }
        let parent = if previous.is_some() {
            None
        } else {
            match object.class.as_str() {
                "route" | "route6" => allocation_parent(object)?,
                "aut-num" => Some(
                    allocation_parent(object)?.context("no covering AS-block in this source")?,
                ),
                "as-set" | "route-set" | "filter-set" | "peering-set" | "rtr-set" => {
                    let asn = set_creation_asn(object)?;
                    existing("aut-num", &format!("AS{asn}"))?
                }
                _ => None,
            }
        };
        if let Some(parent) = parent {
            ensure!(
                exists_after(&parent.class, &parent.key)?,
                "parent object would be deleted by this submission"
            );
            ensure!(
                operator
                    || any_maintainer(
                        &parent,
                        &existing,
                        credentials,
                        policy,
                        attempt,
                        &mut authenticated,
                    )?,
                Denial {
                    maintainers: maintainers(&parent)?,
                    stored: true,
                    parent: true
                }
            );
        }
        for maintainer in maintainers(object)? {
            ensure!(
                exists_after("mntner", &maintainer)?,
                "referenced maintainer does not exist"
            );
        }
        for contact in contacts(object)? {
            ensure!(
                exists_after("person", &contact)? || exists_after("role", &contact)?,
                "referenced contact does not exist"
            );
        }
    }
    attempt.at = None;
    // Only genuinely authenticated maintainers can receive unattended mail notices.
    Ok(authenticated)
}

fn any_maintainer(
    object: &Object,
    lookup: impl Fn(&str, &str) -> Result<Option<Object>>,
    credentials: Credentials<'_>,
    policy: AuthPolicy,
    attempt: &mut Attempt,
    authenticated: &mut HashMap<String, bool>,
) -> Result<bool> {
    for key in maintainers(object).context("invalid maintainer references")? {
        let Some(maintainer) = lookup("mntner", &key)? else {
            continue;
        };
        let passed = match authenticated.get(&key) {
            Some(passed) => *passed,
            None => {
                let passed = match credentials {
                    Credentials::Passwords(passwords) => {
                        attempt.authenticates(&maintainer, passwords, policy)?
                    }
                    Credentials::Operator(_) => anyhow::bail!("operator is not a maintainer"),
                    Credentials::Token(access) => access.authorizes(&key),
                    Credentials::Signature(verified) => verified.authorizes(&key),
                };
                authenticated.insert(key, passed);
                passed
            }
        };
        if passed {
            return Ok(true);
        }
    }
    Ok(false)
}
