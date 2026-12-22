//! Offline, single-object detached signatures. All signed bytes, including
//! identity and operation, come from one bounded read of the request file.
use std::{
    borrow::Cow,
    collections::{HashMap, HashSet},
    fs::File,
    io::Read,
    path::Path,
};

use anyhow::{Context, Result, anyhow, ensure};
use pgp::{
    composed::{Deserializable, DetachedSignature},
    crypto::hash::HashAlgorithm,
    packet::{PacketHeader, SignatureType, SignatureVersion, SubpacketData},
    ser::Serialize,
    types::{KeyDetails, PacketLength, Tag},
};
use serde::Deserialize;
use zeroize::Zeroizing;

use crate::{
    authoritative::Change,
    authoritative_validation::{key_cert::signing_key, valid_name},
    config::Config,
    rpsl::{self, MAX_OBJECT_BYTES, Object},
};

const MAX_AGE: u64 = 300;
const MAX_SIGNATURE_BYTES: usize = 1024;
const MAX_HEADER_BYTES: usize = 1024;
const MAGIC: &str = "RIRRd-Signed-Update-v1";

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Delegation {
    pub(crate) source: String,
    pub(crate) maintainer: String,
    fingerprint: String,
    pub(crate) key_serial: u64,
    context: String,
    /// Both fields are required to opt into the offline mail transport.
    mail_from: Option<String>,
    mail_to: Option<String>,
}

/// Honour `auth: PGPKEY-` in one source. The context stops a request signed
/// for another installation from being replayed here.
#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct KeyAuth {
    context: String,
}

fn hex(value: &str, size: usize) -> bool {
    value.len() == size
        && value
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_lowercase())
        && value.bytes().any(|b| b != b'0')
}

pub(crate) fn validate_delegations(
    grants: &[Delegation],
    key_auth: &HashMap<String, KeyAuth>,
    authoritative: &HashSet<String>,
) -> Result<()> {
    ensure!(grants.len() <= 32, "too many signed CLI delegations");
    let mut contexts = HashSet::new();
    let mut bindings = HashSet::new();
    for (source, auth) in key_auth {
        ensure!(
            authoritative.contains(source)
                && hex(&auth.context, 32)
                && contexts.insert(&auth.context),
            "pgpkey_auth requires authoritative sources with unique 32-digit uppercase hex contexts"
        );
    }
    for grant in grants {
        match (&grant.mail_from, &grant.mail_to) {
            (None, None) => (),
            (Some(from), Some(to))
                if crate::offline_mail::mailbox(from)
                    && crate::offline_mail::mailbox(to)
                    && !from.eq_ignore_ascii_case(to) => {}
            _ => anyhow::bail!("mail_from and mail_to require distinct plain addresses"),
        }
        ensure!(
            authoritative.contains(&grant.source)
                && grant.well_formed()
                && hex(&grant.context, 32)
                && grant.key_serial > 0
                && contexts.insert(&grant.context)
                && bindings.insert((&grant.source, &grant.fingerprint)),
            "invalid or duplicate signed CLI delegation"
        );
    }
    Ok(())
}

impl Delegation {
    fn well_formed(&self) -> bool {
        self.maintainer.len() <= 64
            && valid_name(&self.maintainer)
            && self.maintainer == self.maintainer.to_ascii_uppercase()
            && hex(&self.fingerprint, 40)
    }
    /// The signer names its own maintainer and full fingerprint. Both are
    /// claims until `verify` finds them in the current registry.
    fn from_registry(source: &str, auth: &KeyAuth, text: &str) -> Option<Self> {
        let mut lines = text.lines().skip(3);
        let grant = Self {
            source: source.to_owned(),
            maintainer: lines.next()?.strip_prefix("maintainer: ")?.to_owned(),
            fingerprint: lines.next()?.strip_prefix("fingerprint: ")?.to_owned(),
            key_serial: 0,
            context: auth.context.clone(),
            mail_from: None,
            mail_to: None,
        };
        grant.well_formed().then_some(grant)
    }
    /// Configured delegations never have key serial zero.
    pub(crate) fn uses_registry(&self) -> bool {
        self.key_serial == 0
    }
    pub(crate) fn permits_mail(&self, source: &str, recipient: &str) -> bool {
        self.source == source && self.mail_to.as_deref() == Some(recipient)
    }
    pub(crate) fn key_id(&self) -> String {
        format!("PGPKEY-{}", &self.fingerprint[32..])
    }
    fn header(&self, delete: bool) -> String {
        let action = if delete { "delete" } else { "upsert" };
        format!(
            "{MAGIC}\ncontext: {}\nsource: {}\nmaintainer: {}\nfingerprint: {}\nkey-serial: {}\naction: {action}\nserial: ",
            self.context, self.source, self.maintainer, self.fingerprint, self.key_serial,
        )
    }
}

pub(crate) struct Request<'a> {
    grant: Cow<'a, Delegation>,
    serial: u64,
    document: Zeroizing<Vec<u8>>,
    signature: Zeroizing<Vec<u8>>,
    change: Change,
    mail: Option<crate::offline_mail::Format>,
    notice: Option<crate::offline_mail::Notice>,
}

/// Only a successful check of both the request and registered primary key can
/// construct this proof. Authorization still resolves the live maintainer.
pub(crate) struct Verified(String);

impl Verified {
    pub(crate) fn authorizes(&self, maintainer: &str) -> bool {
        self.0 == maintainer
    }
}

pub(crate) fn read_bounded(path: &Path, max: usize) -> Result<Zeroizing<Vec<u8>>> {
    let metadata = path.metadata()?;
    ensure!(
        metadata.is_file() && metadata.len() <= max as u64,
        "invalid signed update file type or length"
    );
    let file = File::open(path)?;
    ensure!(
        file.metadata()?.is_file(),
        "expected regular signed update file"
    );
    let mut data = Zeroizing::new(Vec::new());
    file.take(max as u64 + 1).read_to_end(&mut data)?;
    ensure!(
        !data.is_empty() && data.len() <= max,
        "invalid signed update file length"
    );
    Ok(data)
}

impl<'a> Request<'a> {
    pub(crate) fn read(
        config: &'a Config,
        source: &str,
        file: &Path,
        signature: &Path,
        delete: bool,
    ) -> Result<Self> {
        let key_auth = config.pgpkey_auth.get(source);
        ensure!(
            config.authoritative_sources.contains(source)
                && (key_auth.is_some()
                    || config
                        .signed_cli_delegations
                        .iter()
                        .any(|g| g.source == source)),
            "signed CLI updates disabled for this source"
        );
        let limit = config.max_snapshot_bytes.min(MAX_OBJECT_BYTES as u64) as usize;
        let document = read_bounded(file, MAX_HEADER_BYTES + limit)?;
        let signature = read_bounded(signature, MAX_SIGNATURE_BYTES)?;
        let text = std::str::from_utf8(&document).context("expected UTF-8 signed update")?;
        let grants = &config.signed_cli_delegations;
        let (grant, serial, change) = Self::parse(grants, key_auth, source, text, delete, limit)?;
        Ok(Self {
            grant,
            serial,
            document,
            signature,
            change,
            mail: None,
            notice: None,
        })
    }

    pub(crate) fn read_mail(
        config: &'a Config,
        source: &str,
        file: &Path,
        spool: &Path,
        delete: bool,
    ) -> Result<Self> {
        ensure!(
            config.authoritative_sources.contains(source)
                && config
                    .signed_cli_delegations
                    .iter()
                    .any(|g| g.source == source && g.mail_from.is_some()),
            "signed mail disabled for this source"
        );
        let raw = read_bounded(file, crate::offline_mail::MAX_BYTES)?;
        let message = crate::offline_mail::parse(&raw)?;
        Self::from_message(
            &config.signed_cli_delegations,
            source,
            message,
            Some(spool),
            delete,
            config.max_snapshot_bytes.min(MAX_OBJECT_BYTES as u64) as usize,
        )
    }

    pub(crate) fn from_message(
        grants: &'a [Delegation],
        source: &str,
        message: crate::offline_mail::Message,
        spool: Option<&Path>,
        delete: bool,
        limit: usize,
    ) -> Result<Self> {
        let (grant, serial, change) =
            Self::parse(grants, None, source, &message.request, delete, limit)?;
        ensure!(
            grant.mail_from.as_deref() == Some(message.from.as_str())
                && grant.mail_to.as_deref() == Some(message.to.as_str()),
            "mail addresses not delegated"
        );
        let notice = spool.map(|dir| message.notice(dir, serial)).transpose()?;
        Ok(Self {
            grant,
            serial,
            document: Zeroizing::new(message.document),
            signature: Zeroizing::new(message.signature),
            change,
            mail: Some(message.format),
            notice,
        })
    }

    fn parse(
        grants: &'a [Delegation],
        key_auth: Option<&KeyAuth>,
        source: &str,
        text: &str,
        delete: bool,
        limit: usize,
    ) -> Result<(Cow<'a, Delegation>, u64, Change)> {
        ensure!(
            text.ends_with('\n') && !text.contains('\r'),
            "signed updates require LF line endings"
        );
        let registry = key_auth.and_then(|auth| Delegation::from_registry(source, auth, text));
        let (grant, rest) = grants
            .iter()
            .filter(|g| g.source == source)
            .map(Cow::Borrowed)
            .chain(registry.map(Cow::Owned))
            .find_map(|g| {
                let rest = text.strip_prefix(&g.header(delete))?;
                Some((g, rest))
            })
            .context("signed update does not match an active delegation or action")?;
        let (serial_text, payload) = rest.split_once("\n\n").context("missing signed object")?;
        let serial = serial_text
            .parse::<u64>()
            .context("invalid signed serial")?;
        ensure!(
            serial.to_string() == serial_text && serial >= grant.key_serial,
            "invalid signed serial"
        );
        ensure!(
            payload.len() <= limit && !payload.contains("\n\n"),
            "expected one bounded signed object"
        );
        let object = rpsl::parse(payload).map_err(|_| anyhow!("invalid signed object"))?;
        ensure!(
            object.source == source && !matches!(object.class.as_str(), "mntner" | "key-cert"),
            "signed object source or class is outside this profile"
        );
        let change = if delete {
            Change::Delete(object)
        } else {
            Change::Upsert(object)
        };
        Ok((grant, serial, change))
    }
    pub(crate) fn grant(&self) -> &Delegation {
        &self.grant
    }
    pub(crate) fn serial(&self) -> u64 {
        self.serial
    }
    pub(crate) fn change(&self) -> &Change {
        &self.change
    }

    pub(crate) fn verify(
        self,
        key: &Object,
        last_change: u64,
        now: u64,
    ) -> Result<(Change, Verified, Option<crate::offline_mail::Notice>)> {
        self.verify_signature(key, last_change, now)
            .map_err(|_| anyhow!("invalid or stale signed CLI update"))?;
        let maintainer = self.grant.into_owned().maintainer;
        Ok((self.change, Verified(maintainer), self.notice))
    }

    fn verify_signature(&self, key: &Object, last_change: u64, now: u64) -> Result<()> {
        ensure!(
            key.source == self.grant.source && key.key == self.grant.key_id(),
            "key identity mismatch"
        );
        let cert = signing_key(key, &self.grant.fingerprint, &self.grant.maintainer, now)?;
        // No message, embedded certificate, compressed data, second packet,
        // partial lengths or implicit line-ending normalization.
        let mut body = self.signature.as_slice();
        let header = PacketHeader::try_from_reader(&mut body)?;
        ensure!(
            header.tag() == Tag::Signature
                && matches!(header.packet_length(),PacketLength::Fixed(size) if size as usize==body.len())
                && body.first() == Some(&4),
            "expected one v4 signature packet"
        );
        let detached = DetachedSignature::from_bytes(self.signature.as_slice())?;
        ensure!(
            detached.to_bytes()? == *self.signature,
            "invalid signature framing"
        );
        let signature = &detached.signature;
        let cfg = signature.config().context("missing signature metadata")?;
        // Cleartext signatures cover the canonical text only. Binary signatures
        // remain valid solely for the existing file and exact MIME profiles.
        let allowed_type = match self.mail {
            None => cfg.typ == SignatureType::Binary,
            Some(crate::offline_mail::Format::PgpMime) => {
                matches!(cfg.typ, SignatureType::Binary | SignatureType::Text)
            }
            Some(crate::offline_mail::Format::Cleartext) => cfg.typ == SignatureType::Text,
        };
        ensure!(
            signature.version() == SignatureVersion::V4
                && allowed_type
                && (self.mail.is_none() || cfg.hash_alg == HashAlgorithm::Sha256)
                && cfg.pub_alg == cert.algorithm()
                && matches!(
                    cfg.hash_alg,
                    HashAlgorithm::Sha256 | HashAlgorithm::Sha384 | HashAlgorithm::Sha512
                ),
            "unsupported signature algorithm"
        );
        // Exactly two *hashed* subpackets, with no duplicates or additions.
        // The optional issuer ID is only a consistency check.
        ensure!(cfg.hashed_subpackets.len()==2
            && cfg.hashed_subpackets.iter().any(|s|matches!(&s.data,SubpacketData::IssuerFingerprint(fp) if fp==&cert.fingerprint()))
            && cfg.hashed_subpackets.iter().any(|s|matches!(s.data,SubpacketData::SignatureCreationTime(_)))
            && cfg.unhashed_subpackets.len()<=1
            && cfg.unhashed_subpackets.iter().all(|s|matches!(&s.data,SubpacketData::IssuerKeyId(id) if id==&cert.legacy_key_id())),
            "unsupported signature metadata");
        let created = u64::from(
            signature
                .created()
                .context("missing signature creation time")?
                .as_secs(),
        );
        ensure!(
            created >= last_change
                && created >= u64::from(cert.created_at().as_secs())
                && created <= now
                && now - created <= MAX_AGE,
            "signature creation time outside accepted interval"
        );
        detached.verify(&cert, self.document.as_slice())?;
        Ok(())
    }
}
