//! Verification messages leave this process only via an operator-owned queue.
//! Keep only random code digests in memory. Restarts invalidate pending proofs.
use super::{BTreeMap, Operator, State, check_code, digest, random};
use anyhow::{Context, Result, ensure};
use std::path::{Path, PathBuf};

const INVITE_SECONDS: u64 = 900;

pub(super) enum Purpose {
    Enrollment,
    Recovery,
    Address,
}

pub(super) struct Invite {
    revision: u64,
    proof: InvitationProof,
    admin: Operator,
    expires: u64,
}

enum InvitationProof {
    Mail { email: String, code_hash: String },
    Key { public_key: String },
}

pub(super) struct Outbox {
    directory: PathBuf,
    sent: Vec<(u64, String)>,
    invitations: BTreeMap<String, Invite>,
}

pub(super) fn validate(email: &str) -> Result<()> {
    let (local, domain) = email.split_once('@').context("missing mailbox domain")?;
    ensure!(
        email.len() <= 254
            && (1..=64).contains(&local.len())
            && !local.starts_with('.')
            && !local.ends_with('.')
            && !local.contains("..")
            && local
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"+_-.".contains(&b))
            && domain.contains('.')
            && domain
                .split('.')
                .all(|label| (1..=63).contains(&label.len())
                    && !label.starts_with('-')
                    && !label.ends_with('-')
                    && label
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'-')),
        "invalid mailbox"
    );
    Ok(())
}

impl Outbox {
    pub(super) fn new(directory: PathBuf, accounts: &Path, database: &Path) -> Result<Self> {
        let meta = directory.symlink_metadata()?;
        ensure!(meta.is_dir(), "outbox must be a regular directory");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            ensure!(
                meta.permissions().mode() & 0o777 == 0o700,
                "account outbox must have mode 0700"
            );
        }
        let directory = directory.canonicalize()?;
        let accounts = accounts.canonicalize()?;
        ensure!(
            !directory.starts_with(&accounts)
                && !accounts.starts_with(&directory)
                && !database.canonicalize()?.starts_with(&directory),
            "use a dedicated verification queue"
        );
        Ok(Self {
            directory,
            sent: Vec::new(),
            invitations: BTreeMap::new(),
        })
    }

    pub(super) fn prune(&mut self, time: u64) {
        self.sent
            .retain(|(start, _)| time.saturating_sub(*start) < 3600);
        self.invitations.retain(|_, entry| time < entry.expires);
    }

    pub(super) fn send(
        &mut self,
        email: &str,
        user: &str,
        purpose: Purpose,
        time: u64,
        lifetime: u64,
    ) -> Result<String> {
        validate(email)?;
        let mailbox = digest(email.to_ascii_lowercase());
        ensure!(
            self.sent.len() < 48
                && !self
                    .sent
                    .iter()
                    .any(|(at, id)| id == &mailbox && time.saturating_sub(*at) < 60),
            "mail quota"
        );
        let action = match purpose {
            Purpose::Enrollment => "accept an invitation",
            Purpose::Recovery => "recover your password",
            Purpose::Address => "verify your address",
        };
        let code = zeroize::Zeroizing::new(random::<24>()?);
        let text = zeroize::Zeroizing::new(format!(
            "Use this code to {action} for the RIRRd operator {user}.\n\n{}\n\nIt expires in {} minutes. Enter the code only in your private operator portal.\nIf you did not request this, ignore this message.\n",
            code.as_str(),
            lifetime / 60
        ));
        crate::delivery::enqueue(
            &self.directory,
            &random::<16>()?,
            email,
            "RIRRd operator verification",
            &text,
            time + lifetime,
        )?;
        self.sent.push((time, mailbox));
        Ok(digest(code.as_str()))
    }

    pub(super) fn prepare_invite(
        &mut self,
        state: &State,
        user: &str,
        email: &str,
        time: u64,
    ) -> Result<Invite> {
        ensure!(
            state.users.len() + self.invitations.len() < 64 || self.invitations.contains_key(user),
            "invitation quota"
        );
        let admin = Operator::new(state, &state.admin)?;
        let code_hash = self.send(email, user, Purpose::Enrollment, time, INVITE_SECONDS)?;
        Self::prepare(
            state,
            admin,
            InvitationProof::Mail {
                email: email.to_owned(),
                code_hash,
            },
            time,
        )
    }

    /// The administrator approves the canonical public key through a trusted
    /// channel. No shared secret or asserted mailbox belongs to this flow.
    pub(super) fn prepare_key(
        &self,
        state: &State,
        user: &str,
        public_key: String,
        time: u64,
    ) -> Result<Invite> {
        ensure!(
            state.users.len() + self.invitations.len() < 64 || self.invitations.contains_key(user),
            "invitation quota"
        );
        let admin = Operator::new(state, &state.admin)?;
        Self::prepare(state, admin, InvitationProof::Key { public_key }, time)
    }

    fn prepare(
        state: &State,
        admin: Operator,
        proof: InvitationProof,
        time: u64,
    ) -> Result<Invite> {
        Ok(Invite {
            revision: state
                .revision
                .checked_add(1)
                .context("revision exhausted")?,
            admin,
            proof,
            expires: time + INVITE_SECONDS,
        })
    }

    pub(super) fn activate(&mut self, user: String, invitation: Invite) {
        self.invitations.insert(user, invitation);
    }

    pub(super) fn invitations(&self) -> Vec<serde_json::Value> {
        self.invitations
            .iter()
            .map(|(user, invite)| {
                serde_json::json!({
                    "user":user,"expires":invite.expires,"key_bound": matches!(&invite.proof,InvitationProof::Key { .. })
                })
            })
            .collect()
    }

    pub(super) fn cancel(&mut self, user: &str) -> Result<()> {
        self.invitations
            .remove(user)
            .context("invitation missing")?;
        Ok(())
    }

    /// Validate without consuming the invitation. The portal serializes requests
    /// and removes it only after the account has been durably saved.
    pub(super) fn verified_email(
        &self,
        state: &State,
        user: &str,
        code: &str,
        time: u64,
    ) -> Result<String> {
        let InvitationProof::Mail { email, code_hash } =
            self.active_invitation(state, user, time)?
        else {
            anyhow::bail!("mail invitation required")
        };
        check_code(code, Some(code_hash))?;
        Ok(email.clone())
    }

    pub(super) fn verify_key_invite(
        &self,
        state: &State,
        user: &str,
        key: &str,
        time: u64,
    ) -> Result<()> {
        ensure!(
            matches!(self.active_invitation(state,user,time)?,InvitationProof::Key { public_key } if public_key==key),
            "key not invited"
        );
        Ok(())
    }

    fn active_invitation(&self, state: &State, user: &str, time: u64) -> Result<&InvitationProof> {
        let invite = self.invitations.get(user).context("missing invitation")?;
        let action = match &invite.proof {
            InvitationProof::Mail { .. } => "invite",
            InvitationProof::Key { .. } => "invite_key",
        };
        ensure!(
            time < invite.expires && invite.admin.user == state.admin,
            "expired invitation"
        );
        invite.admin.check(state)?;
        // An offline create/remove cycle must retire an outstanding invitation
        // even if no browser request observed the intermediate account.
        ensure!(
            state
                .audit
                .iter()
                .rev()
                .find(|entry| entry.target == user)
                .is_some_and(|entry| entry.revision == invite.revision
                    && entry.action == action
                    && entry.actor == state.admin),
            "invitation superseded"
        );
        Ok(&invite.proof)
    }
}
