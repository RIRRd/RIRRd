//! Authorization for explicitly enabled authoritative sources.

use std::collections::HashMap;

use anyhow::{Context, Result, ensure};

use crate::{
    authoritative_validation::{contacts, maintainers, set_creation_asn, validate},
    maintainer_auth::{
        AuthBudget, authenticates, authenticates_existing, authorize_dummy_update, dummy_update,
        validate_new,
    },
    rpsl::Object,
};

pub const MAX_CHANGES: usize = 32;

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
    Passwords {
        passwords: &'a [String],
        legacy_md5: bool,
    },
    Token(&'a crate::accounts::Access),
    Signature(crate::signed_update::Verified<'a>),
}

impl<'a> Credentials<'a> {
    pub(crate) fn passwords(self) -> Result<&'a [String]> {
        match self {
            Self::Passwords { passwords, .. } => Ok(passwords),
            Self::Token(_) => anyhow::bail!("account tokens cannot manage credentials"),
            Self::Signature(_) => anyhow::bail!("signed requests cannot manage credentials"),
        }
    }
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

pub fn authorize(
    source: &str,
    changes: &[Change],
    credentials: Credentials<'_>,
    existing: impl Fn(&str, &str) -> Result<Option<Object>>,
    referenced: impl Fn(&str, &str) -> Result<bool>,
    allocation_parent: impl Fn(&Object) -> Result<Option<Object>>,
) -> Result<HashMap<String, bool>> {
    ensure!(
        (1..=MAX_CHANGES).contains(&changes.len()),
        "invalid number of authoritative changes"
    );
    let mut pending = HashMap::new();
    for change in changes {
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
        if matches!(change, Change::Upsert(_)) {
            validate(object)?;
            if object.class == "mntner" && !dummy_update(object)? {
                validate_new(object)?;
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
    let mut budget = AuthBudget::default();
    let mut authenticated = HashMap::new();
    for change in changes {
        let object = change.object();
        let previous = existing(&object.class, &object.key)?;
        if let Some(previous) = &previous {
            ensure!(
                any_maintainer(
                    previous,
                    &existing,
                    credentials,
                    &mut budget,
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

        if object.class == "mntner" {
            ensure!(
                previous.is_some(),
                "new maintainers require operator provisioning"
            );
            if dummy_update(object)? {
                authorize_dummy_update(credentials.passwords()?, &mut budget)?;
            } else {
                ensure!(
                    authenticates(object, credentials.passwords()?, &mut budget)?,
                    "proposed maintainer authentication failed"
                );
            }
        }
        ensure!(
            any_maintainer(
                object,
                &existing,
                credentials,
                &mut budget,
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
                any_maintainer(
                    &parent,
                    &existing,
                    credentials,
                    &mut budget,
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
    // Only genuinely authenticated maintainers can receive unattended mail notices.
    Ok(authenticated)
}

fn any_maintainer(
    object: &Object,
    lookup: impl Fn(&str, &str) -> Result<Option<Object>>,
    credentials: Credentials<'_>,
    budget: &mut AuthBudget,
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
                    Credentials::Passwords {
                        passwords,
                        legacy_md5,
                    } => authenticates_existing(&maintainer, passwords, budget, legacy_md5)?,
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
