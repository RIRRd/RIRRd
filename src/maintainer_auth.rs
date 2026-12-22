//! Bounded password authentication for authoritative maintainer objects.

use anyhow::{Context, Result, bail, ensure};
use bcrypt::HashParts;
use serde::Deserialize;

use crate::rpsl::{MAX_OBJECT_BYTES, Object};

pub const MAX_PASSWORDS: usize = 20;
const MAX_PASSWORD_BYTES: usize = 72;
const MAX_AUTH_FIELDS: usize = 16;
const MAX_COST: u32 = 16;
const MAX_ATTEMPTS: usize = 64;
const MAX_WORK: u32 = 1 << 17;

/// IRRd's `auth.password_hashers` modes. `legacy` verifies stored hashes and
/// refuses them in submitted maintainers.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Hasher {
    #[default]
    Disabled,
    Legacy,
    Enabled,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Hashers {
    #[serde(rename = "md5-pw")]
    pub md5: Hasher,
    #[serde(rename = "crypt-pw")]
    pub crypt: Hasher,
}

/// What one authoritative source accepts beyond BCRYPT-PW. The default is nothing.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AuthPolicy {
    pub hashers: Hashers,
    pub pgpkey: bool,
}

/// One budget for an entire submission, shared across its maintainer checks.
pub struct AuthBudget {
    attempts_left: usize,
    work_left: u32,
}

impl Default for AuthBudget {
    fn default() -> Self {
        Self {
            attempts_left: MAX_ATTEMPTS,
            work_left: MAX_WORK,
        }
    }
}

impl AuthBudget {
    fn charge(&mut self, cost: u32) -> Result<()> {
        let work = 1 << cost;
        ensure!(
            self.attempts_left > 0 && work <= self.work_left,
            "maintainer authentication work limit exceeded"
        );
        self.attempts_left -= 1;
        self.work_left -= work;
        Ok(())
    }
}

/// Validate authentication attributes before publishing a new maintainer version.
/// Other object classes do not carry maintainer password rules.
pub fn validate_new(object: &Object, policy: AuthPolicy) -> Result<()> {
    if object.class != "mntner" {
        return Ok(());
    }
    let auth = auth_values(object)?;
    ensure!(
        !auth.is_empty(),
        "maintainer requires a BCRYPT-PW auth attribute"
    );
    for value in auth {
        let value =
            value.ok_or_else(|| anyhow::anyhow!("folded maintainer auth is unsupported"))?;
        if !optional_auth(value, policy) {
            bcrypt_hash(value)?;
        }
    }
    Ok(())
}

/// A new auth value which is acceptable only because the policy opts in.
pub(crate) fn optional_auth(value: &str, policy: AuthPolicy) -> bool {
    if pgpkey(value).is_some() {
        return policy.pgpkey;
    }
    legacy_hash(value, policy.hashers).is_some_and(|hash| hash.mode == Hasher::Enabled)
}

/// The key-cert name in a `PGPKEY-` auth value.
fn pgpkey(value: &str) -> Option<&str> {
    let mut fields = value.split_ascii_whitespace();
    let name = fields.next().filter(|_| fields.next().is_none())?;
    let (prefix, id) = name.split_at_checked(7)?;
    (prefix.eq_ignore_ascii_case("PGPKEY-")
        && id.len() == 8
        && id.bytes().all(|byte| byte.is_ascii_hexdigit()))
    .then_some(name)
}

/// Whether a stored maintainer names this key-cert in an auth attribute.
pub(crate) fn lists_key(object: &Object, key: &str) -> Result<bool> {
    Ok(object.class == "mntner"
        && auth_values(object)?
            .into_iter()
            .flatten()
            .filter_map(pgpkey)
            .any(|name| name.eq_ignore_ascii_case(key)))
}

struct LegacyHash<'a> {
    hash: &'a str,
    mode: Hasher,
    verify: fn(&str, &str) -> bool,
}

fn legacy_hash(value: &str, hashers: Hashers) -> Option<LegacyHash<'_>> {
    let mut fields = value.split_ascii_whitespace();
    let scheme = fields.next()?;
    let hash = fields.next().filter(|_| fields.next().is_none())?;
    let (valid, legacy) = if scheme.eq_ignore_ascii_case("MD5-PW") {
        let legacy = LegacyHash {
            hash,
            mode: hashers.md5,
            verify: crate::legacy_md5::verify,
        };
        (crate::legacy_md5::valid_hash(hash), legacy)
    } else if scheme.eq_ignore_ascii_case("CRYPT-PW") {
        let legacy = LegacyHash {
            hash,
            mode: hashers.crypt,
            verify: crate::legacy_crypt::verify,
        };
        (crate::legacy_crypt::valid_hash(hash), legacy)
    } else {
        return None;
    };
    valid.then_some(legacy)
}

/// The placeholder IRRd renders in place of every password hash, whatever its scheme.
pub(crate) fn dummy_auth(value: &str) -> bool {
    let mut fields = value.split_ascii_whitespace();
    fields.next().is_some_and(|scheme| {
        ["BCRYPT-PW", "MD5-PW", "CRYPT-PW"]
            .iter()
            .any(|known| scheme.eq_ignore_ascii_case(known))
    }) && fields.next() == Some("DummyValue")
        && fields.next().is_none()
}

/// Recognise the pinned upstream dummy-hash replacement profile. Every
/// password field must be a dummy; mixed real/dummy credentials fail closed.
/// `PGPKEY-` fields are not passwords and are kept, as in IRRd. A legacy scheme is accepted only as a placeholder: the replacement
/// is always one fresh bcrypt hash.
pub fn dummy_update(object: &Object) -> Result<bool> {
    if object.class != "mntner" {
        return Ok(false);
    }
    let mut values = auth_values(object)?;
    values.retain(|value| value.and_then(pgpkey).is_none());
    let is_dummy = |value: Option<&str>| value.is_some_and(dummy_auth);
    let any = values.iter().any(|value| is_dummy(*value));
    ensure!(
        !any || values.iter().all(|value| is_dummy(*value)),
        "mixed dummy and real maintainer credentials"
    );
    Ok(any)
}

/// Charge replacement hashing to the same work budget as password verification.
/// This is called only after the stored object's maintainers have authenticated.
pub fn authorize_dummy_update(passwords: &[String], budget: &mut AuthBudget) -> Result<()> {
    let password = passwords
        .first()
        .context("dummy maintainer credentials require a password")?;
    ensure!(
        passwords.iter().all(|candidate| candidate == password),
        "dummy maintainer credentials require exactly one distinct password"
    );
    valid_replacement_password(password)?;
    budget.charge(bcrypt::DEFAULT_COST)
}

fn valid_replacement_password(password: &str) -> Result<()> {
    ensure!(
        !password.is_empty()
            && password.len() <= MAX_PASSWORD_BYTES
            && !password.as_bytes().contains(&0),
        "invalid replacement password"
    );
    Ok(())
}

/// Materialise an already authorised dummy update before any object is stored.
/// Failed hashing or parsing aborts the enclosing registry transaction.
pub fn materialize_dummy_update(object: &Object, password: &str) -> Result<Object> {
    ensure!(
        dummy_update(object)?,
        "maintainer does not contain dummy credentials"
    );
    valid_replacement_password(password)?;
    let hash = bcrypt::hash(password, bcrypt::DEFAULT_COST)
        .map_err(|_| anyhow::anyhow!("maintainer replacement hashing failed"))?;
    let mut text = String::with_capacity(object.text.len() + hash.len());
    let mut inserted = false;
    for line in object.text.split_inclusive('\n') {
        if line.split_once(':').is_some_and(|(name, value)| {
            name.eq_ignore_ascii_case("auth")
                && pgpkey(value.split('#').next().unwrap_or_default()).is_none()
        }) {
            if !inserted {
                text.push_str(&format!("auth: BCRYPT-PW {hash}\n"));
                inserted = true;
            }
        } else {
            text.push_str(line);
        }
    }
    let result =
        crate::rpsl::parse(&text).map_err(|_| anyhow::anyhow!("invalid replacement maintainer"))?;
    ensure!(
        result.class == object.class && result.source == object.source && result.key == object.key,
        "replacement maintainer identity changed"
    );
    Ok(result)
}

/// Verify supplied candidates against the supported hashes of one stored
/// maintainer. A disabled or unusable hash contributes no authentication method.
pub fn authenticates(
    object: &Object,
    passwords: &[String],
    budget: &mut AuthBudget,
    policy: AuthPolicy,
) -> Result<bool> {
    if object.class != "mntner" || passwords.is_empty() {
        return Ok(false);
    }
    let mut candidates = Vec::new();
    for password in passwords {
        ensure!(
            !password.is_empty()
                && password.len() <= MAX_PASSWORD_BYTES
                && !password.as_bytes().contains(&0),
            "invalid maintainer password length or encoding"
        );
        let candidate = password.as_str();
        if !candidates.contains(&candidate) {
            ensure!(
                candidates.len() < MAX_PASSWORDS,
                "too many distinct maintainer passwords"
            );
            candidates.push(candidate);
        }
    }

    let mut checked = Vec::new();
    for value in auth_values(object)?.into_iter().flatten() {
        let (hash, cost, legacy) = match bcrypt_hash(value) {
            Ok((hash, cost)) => (hash, cost, None),
            Err(_) => match legacy_hash(value, policy.hashers) {
                Some(legacy) if legacy.mode >= Hasher::Legacy => {
                    (legacy.hash, 4, Some(legacy.verify))
                }
                _ => continue,
            },
        };
        if checked.contains(&hash) {
            continue;
        }
        checked.push(hash);
        for password in &candidates {
            budget.charge(cost)?;
            // The length check above guarantees that bcrypt does not discard
            // password bytes. At 72 bytes, bcrypt omits only the implicit NUL,
            // which is necessary to verify hashes generated by existing tools.
            let passed = match legacy {
                Some(verify) => verify(password, hash),
                None => bcrypt::verify(password, hash)
                    .map_err(|_| anyhow::anyhow!("maintainer password verification failed"))?,
            };
            if passed {
                return Ok(true);
            }
        }
    }
    Ok(false)
}

fn auth_values(object: &Object) -> Result<Vec<Option<&str>>> {
    ensure!(
        object.text.len() <= MAX_OBJECT_BYTES,
        "maintainer object exceeds auth input limit"
    );
    let mut lines = object
        .text
        .lines()
        .filter(|line| !line.starts_with(['#', '%']))
        .peekable();
    let mut values = Vec::new();
    while let Some(line) = lines.next() {
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        if !name.eq_ignore_ascii_case("auth") {
            continue;
        }
        ensure!(
            values.len() < MAX_AUTH_FIELDS,
            "too many maintainer auth attributes"
        );
        let folded = lines
            .peek()
            .is_some_and(|line| line.starts_with([' ', '\t', '+']));
        values.push((!folded).then(|| value.split('#').next().unwrap_or_default()));
    }
    Ok(values)
}

fn bcrypt_hash(value: &str) -> Result<(&str, u32)> {
    let mut parts = value.split_ascii_whitespace();
    if !parts
        .next()
        .is_some_and(|scheme| scheme.eq_ignore_ascii_case("BCRYPT-PW"))
    {
        bail!("unsupported maintainer authentication scheme");
    }
    let Some(hash) = parts.next().filter(|_| parts.next().is_none()) else {
        bail!("invalid maintainer bcrypt hash");
    };
    ensure!(
        hash.starts_with("$2a$") || hash.starts_with("$2b$") || hash.starts_with("$2y$"),
        "unsupported maintainer bcrypt version"
    );
    ensure!(
        hash.as_bytes()
            .get(4..6)
            .is_some_and(|cost| cost.iter().all(u8::is_ascii_digit)),
        "invalid maintainer bcrypt hash"
    );
    let parsed: HashParts = hash
        .parse()
        .map_err(|_| anyhow::anyhow!("invalid maintainer bcrypt hash"))?;
    let cost = parsed.get_cost();
    ensure!(
        (4..=MAX_COST).contains(&cost),
        "maintainer bcrypt cost must be between 4 and {MAX_COST}"
    );
    Ok((hash, cost))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn validate_new(object: &Object) -> Result<()> {
        super::validate_new(object, AuthPolicy::default())
    }

    fn authenticates(
        object: &Object,
        passwords: &[String],
        budget: &mut AuthBudget,
    ) -> Result<bool> {
        super::authenticates(object, passwords, budget, AuthPolicy::default())
    }

    fn hash(password: &str) -> Result<String> {
        Ok(bcrypt::hash_with_salt(password, 4, [7; 16])?.to_string())
    }

    fn maintainer(auth: &str) -> Result<Object> {
        crate::rpsl::parse(&format!("mntner: TEST-MNT\n{auth}\nsource: TEST\n"))
            .map_err(anyhow::Error::msg)
    }

    #[test]
    fn validates_and_verifies_supported_bcrypt_variants() -> Result<()> {
        let encoded = hash("correct secret")?;
        for version in ["$2a$", "$2b$", "$2y$"] {
            let auth = format!(
                "AUTH: bcrypt-pw {} # description",
                encoded.replacen("$2b$", version, 1)
            );
            let object = maintainer(&auth)?;
            validate_new(&object)?;
            let mut budget = AuthBudget::default();
            assert!(!authenticates(&object, &["wrong".into()], &mut budget)?);
            assert!(authenticates(
                &object,
                &["wrong".into(), "correct secret".into()],
                &mut budget
            )?);
        }
        Ok(())
    }

    #[test]
    fn rejects_unusable_new_hashes_and_skips_unusable_existing_auth() -> Result<()> {
        let encoded = hash("valid password")?;
        for invalid in [
            "auth: MD5-PW legacy".to_owned(),
            "auth: PGPKEY-ABCDEF01".to_owned(),
            "auth: BCRYPT-PW DummyValue".to_owned(),
            "auth: BCRYPT-PW $2b$04$malformed".to_owned(),
            format!("auth: BCRYPT-PW {}", encoded.replacen("$04$", "$31$", 1)),
            format!("auth: BCRYPT-PW {}", encoded.replacen("$2b$", "$2x$", 1)),
            format!("auth: BCRYPT-PW {encoded}\n# comment\n+ continuation"),
        ] {
            let object = maintainer(&invalid)?;
            assert!(validate_new(&object).is_err());
            let mut budget = AuthBudget::default();
            assert!(!authenticates(
                &object,
                &["valid password".into()],
                &mut budget
            )?);
            assert_eq!(budget.attempts_left, MAX_ATTEMPTS);
        }
        let mixed = maintainer(&format!("auth: MD5-PW legacy\nauth: BCRYPT-PW {encoded}"))?;
        assert!(validate_new(&mixed).is_err());
        assert!(authenticates(
            &mixed,
            &["valid password".into()],
            &mut AuthBudget::default(),
        )?);
        assert!(validate_new(&maintainer("remarks: no auth")?).is_err());
        Ok(())
    }

    #[test]
    fn legacy_schemes_follow_the_configured_hasher_mode() -> Result<()> {
        // Hashes from perl crypt() and `openssl passwd -1`.
        for (auth, password, crypt) in [
            ("crypt-pw aBLwHEldJBVIg", "legacy crypt secret", true),
            (
                "MD5-PW $1$abcdefgh$8cfnBa.34nukJ3Uut4VcE/",
                "legacy md5 secret",
                false,
            ),
        ] {
            let object = maintainer(&format!("auth: {auth} # note"))?;
            for mode in [Hasher::Disabled, Hasher::Legacy, Hasher::Enabled] {
                let mut policy = AuthPolicy::default();
                *(if crypt {
                    &mut policy.hashers.crypt
                } else {
                    &mut policy.hashers.md5
                }) = mode;
                let check = |password: &str, budget: &mut AuthBudget| {
                    super::authenticates(&object, &[password.to_owned()], budget, policy)
                };
                let mut budget = AuthBudget::default();
                assert_eq!(check(password, &mut budget)?, mode != Hasher::Disabled);
                assert!(!check("wrong secret", &mut budget)?);
                let checks = if mode == Hasher::Disabled { 0 } else { 2 };
                assert_eq!(budget.attempts_left, MAX_ATTEMPTS - checks);
                assert_eq!(budget.work_left, MAX_WORK - 16 * checks as u32);
                assert_eq!(
                    super::validate_new(&object, policy).is_ok(),
                    mode == Hasher::Enabled
                );
                let schema = object.text.replace(
                    "source:",
                    "admin-c: CT1-TEST\nupd-to: noc@example.net\nmnt-by: TEST-MNT\nsource:",
                );
                let schema = crate::rpsl::parse(&schema).map_err(anyhow::Error::msg)?;
                assert_eq!(
                    crate::authoritative_validation::validate_with(&schema, policy).is_ok(),
                    mode == Hasher::Enabled
                );
                // The other legacy scheme stays off.
                let (md5, crypt) = (policy.hashers.md5, policy.hashers.crypt);
                policy.hashers = Hashers {
                    md5: crypt,
                    crypt: md5,
                };
                let mut budget = AuthBudget::default();
                assert!(!super::authenticates(
                    &object,
                    &[password.into()],
                    &mut budget,
                    policy
                )?);
                assert!(super::validate_new(&object, policy).is_err());
            }
        }
        Ok(())
    }

    #[test]
    fn legacy_schemes_share_the_attempt_limit_and_reject_malformed_values() -> Result<()> {
        let policy = AuthPolicy {
            hashers: Hashers {
                md5: Hasher::Enabled,
                crypt: Hasher::Enabled,
            },
            pgpkey: false,
        };
        let auth = ["ab", "cd", "ef", "gh"]
            .map(|salt| format!("auth: CRYPT-PW {salt}JnggxhB/yWI"))
            .join("\n");
        let passwords = (0..MAX_PASSWORDS)
            .map(|index| format!("wrong{index}"))
            .collect::<Vec<_>>();
        let error = super::authenticates(
            &maintainer(&auth)?,
            &passwords,
            &mut AuthBudget::default(),
            policy,
        )
        .unwrap_err();
        assert_eq!(
            error.to_string(),
            "maintainer authentication work limit exceeded"
        );
        for invalid in [
            "auth: CRYPT-PW abJnggxhB/yW",
            "auth: CRYPT-PW abJnggxhB/yWI extra",
            "auth: CRYPT-PW $1$salt$qJH7.N4xYta3aEG/dfqo/0",
            "auth: MD5-PW abJnggxhB/yWI",
            "auth: DES-PW abJnggxhB/yWI",
            "auth: CRYPT-PW abJnggxhB/yWI\n+ continuation",
            "auth: PGPKEY-ABCDEF01",
        ] {
            let object = maintainer(invalid)?;
            let error = super::validate_new(&object, policy)
                .unwrap_err()
                .to_string();
            assert!(!error.contains("yW"), "{error}");
            let password = ["password".to_owned()];
            let mut budget = AuthBudget::default();
            assert!(!super::authenticates(
                &object,
                &password,
                &mut budget,
                policy
            )?);
        }
        Ok(())
    }

    #[test]
    fn pgpkey_values_are_opt_in_and_never_match_a_password() -> Result<()> {
        let object = maintainer("auth: pgpkey-aaaaaa01 # signer")?;
        assert!(lists_key(&object, "PGPKEY-AAAAAA01")?);
        assert!(!lists_key(&object, "PGPKEY-AAAAAA02")?);
        assert!(validate_new(&object).is_err());
        let policy = AuthPolicy {
            pgpkey: true,
            ..AuthPolicy::default()
        };
        super::validate_new(&object, policy)?;
        for password in ["PGPKEY-AAAAAA01", "pgpkey-aaaaaa01"] {
            let mut budget = AuthBudget::default();
            assert!(!super::authenticates(
                &object,
                &[password.into()],
                &mut budget,
                policy
            )?);
        }
        for invalid in [
            "auth: PGPKEY-AAAAAA0",
            "auth: PGPKEY-AAAAAA012",
            "auth: PGPKEY-AAAAAAGH",
            "auth: PGPKEY-AAAAAA01 x",
            "auth: PGPKEY-AAAAAA01\n+ x",
            "remarks: PGPKEY-AAAAAA01",
        ] {
            let object = maintainer(invalid)?;
            assert!(!lists_key(&object, "PGPKEY-AAAAAA01")?, "{invalid}");
            assert!(super::validate_new(&object, policy).is_err(), "{invalid}");
        }
        Ok(())
    }

    #[test]
    fn checks_password_byte_length_and_nuls_before_bcrypt() -> Result<()> {
        let password = "é".repeat(36);
        let object = maintainer(&format!("auth: BCRYPT-PW {}", hash(&password)?))?;
        let mut budget = AuthBudget::default();
        assert!(authenticates(
            &object,
            std::slice::from_ref(&password),
            &mut budget
        )?);
        for invalid in [format!("{password}x"), "valid\0ignored".into()] {
            assert!(authenticates(&object, &[invalid], &mut budget).is_err());
        }
        assert_eq!(budget.attempts_left, MAX_ATTEMPTS - 1);
        Ok(())
    }

    #[test]
    fn deduplicates_candidates_and_charges_one_submission_budget() -> Result<()> {
        let encoded = hash("correct password")?;
        let object = maintainer(&format!(
            "auth: BCRYPT-PW {encoded}\nauth: BCRYPT-PW {encoded}"
        ))?;
        let mut budget = AuthBudget {
            attempts_left: 2,
            work_left: 32,
        };
        let repeated_wrong = vec!["wrong".into(); 30];
        assert!(!authenticates(&object, &repeated_wrong, &mut budget)?);
        assert_eq!(budget.attempts_left, 1);
        assert!(authenticates(
            &object,
            &["correct password".into()],
            &mut budget
        )?);
        assert!(authenticates(&object, &["correct password".into()], &mut budget).is_err());

        let passwords = (0..=MAX_PASSWORDS)
            .map(|index| index.to_string())
            .collect::<Vec<_>>();
        assert!(authenticates(&object, &passwords, &mut AuthBudget::default()).is_err());
        let mut budget = AuthBudget::default();
        budget.charge(MAX_COST)?;
        budget.charge(MAX_COST)?;
        assert!(budget.charge(4).is_err());
        assert_eq!(budget.attempts_left, MAX_ATTEMPTS - 2);
        Ok(())
    }
}

#[cfg(test)]
mod dummy_tests {
    use super::*;

    fn validate_new(object: &Object) -> Result<()> {
        super::validate_new(object, AuthPolicy::default())
    }

    fn authenticates(
        object: &Object,
        passwords: &[String],
        budget: &mut AuthBudget,
    ) -> Result<bool> {
        super::authenticates(object, passwords, budget, AuthPolicy::default())
    }

    #[test]
    fn dummy_replacements_are_bounded_complete_and_materialised() -> Result<()> {
        let object = crate::rpsl::parse("mntner: TEST-MNT\nauth: BCRYPT-PW DummyValue\nAUTH: bcrypt-pw DummyValue # filtered\nmnt-by: TEST-MNT\nsource: TEST\n").map_err(anyhow::Error::msg)?;
        assert!(dummy_update(&object)?);
        assert!(authorize_dummy_update(&[], &mut AuthBudget::default()).is_err());
        assert!(
            authorize_dummy_update(&["one".into(), "two".into()], &mut AuthBudget::default())
                .is_err()
        );
        authorize_dummy_update(&["correct secret".into()], &mut AuthBudget::default())?;
        let result = materialize_dummy_update(&object, "correct secret")?;
        validate_new(&result)?;
        assert_eq!(result.text.matches("auth:").count(), 1);
        assert!(!result.text.contains("DummyValue") && !result.text.contains("correct secret"));
        assert!(authenticates(
            &result,
            &["correct secret".into()],
            &mut AuthBudget::default()
        )?);
        assert!(!authenticates(
            &result,
            &["wrong secret".into()],
            &mut AuthBudget::default()
        )?);
        let real = bcrypt::hash_with_salt("secret", 4, [14; 16])?;
        let mixed = crate::rpsl::parse(&format!("{}auth: BCRYPT-PW {real}\n", object.text))
            .map_err(anyhow::Error::msg)?;
        assert!(dummy_update(&mixed).is_err());
        assert!(materialize_dummy_update(&object, &"x".repeat(73)).is_err());
        let mut exhausted = AuthBudget {
            attempts_left: 1,
            work_left: 1,
        };
        assert!(authorize_dummy_update(&["secret".into()], &mut exhausted).is_err());
        Ok(())
    }

    #[test]
    fn fetched_maintainer_text_needs_the_placeholder_to_round_trip() -> Result<()> {
        use crate::authoritative::Change;
        let parse = |text: &str| crate::rpsl::parse(text).map_err(anyhow::Error::msg);
        for (scheme, auth, password) in [
            (
                "BCRYPT-PW",
                format!("BCRYPT-PW {}", bcrypt::hash("first secret", 4)?),
                "first secret",
            ),
            (
                "MD5-PW",
                "MD5-PW $1$abcdefgh$et/C4SixTmJ0J417I8DeX.".to_owned(),
                "legacy secret",
            ),
            (
                "CRYPT-PW",
                "CRYPT-PW aBLwHEldJBVIg".to_owned(),
                "legacy crypt secret",
            ),
        ] {
            let dir = tempfile::tempdir()?;
            let mut store = crate::storage::Store::open(&dir.path().join("auth.redb"))?;
            if scheme != "BCRYPT-PW" {
                let policy = AuthPolicy {
                    hashers: Hashers {
                        md5: Hasher::Legacy,
                        crypt: Hasher::Legacy,
                    },
                    pgpkey: false,
                };
                store = store.with_auth_policies([("TEST".to_owned(), policy)].into());
            }
            let sources = ["TEST".to_owned()];
            store.replace_authoritative_source(
                "TEST",
                [
                    parse(&format!("mntner: TEST-MNT\nadmin-c: CT1-TEST\nupd-to: noc@example.net\nauth: {auth}\nmnt-by: TEST-MNT\nsource: TEST\n")),
                    parse("person: Example Contact\naddress: Example Road\nphone: +1 202 555 0100\ne-mail: noc@example.net\nnic-hdl: CT1-TEST\nmnt-by: TEST-MNT\nsource: TEST\n"),
                ],
                Some(1),
            )?;
            let submit = |text: &str, password: &str| {
                store.apply_authoritative(
                    "TEST",
                    vec![Change::Upsert(parse(text)?)],
                    &[password.to_owned()],
                )
            };
            let current =
                || -> Result<Object> { Ok(store.first("mntner", "TEST-MNT", &sources)?.unwrap()) };
            // Documented difference: public text has no auth line at all, so
            // resubmitting it as fetched is refused, never read as a reset.
            let public = current()?.public_text().into_owned();
            assert!(!public.to_ascii_lowercase().contains("auth"));
            assert!(submit(&public, password).is_err());
            // With the placeholder IRRd renders, one password authorises the
            // edit and becomes the only, freshly hashed credential.
            let edited = public.replace(
                "mnt-by:",
                &format!(
                    "auth: {scheme} DummyValue  # Filtered for security\nremarks: edited\nmnt-by:"
                ),
            );
            assert!(submit(&edited, "wrong secret").is_err());
            assert_eq!(current()?.text.matches(&auth).count(), 1);
            submit(&edited, password)?;
            let stored = current()?;
            validate_new(&stored)?;
            assert!(stored.text.contains("remarks: edited"));
            assert!(!stored.text.contains("DummyValue") && !stored.text.contains(&auth));
            assert!(authenticates(
                &stored,
                &[password.to_owned()],
                &mut AuthBudget::default()
            )?);
            assert!(!current()?.public_text().contains("BCRYPT-PW"));
        }
        Ok(())
    }

    #[test]
    fn placeholder_updates_keep_pgpkey_lines() -> Result<()> {
        let object = crate::rpsl::parse("mntner: TEST-MNT\nauth: PGPKEY-AAAAAA01 # signer\nauth: MD5-PW DummyValue\nmnt-by: TEST-MNT\nsource: TEST\n").map_err(anyhow::Error::msg)?;
        assert!(dummy_update(&object)?);
        let result = materialize_dummy_update(&object, "correct secret")?;
        assert!(lists_key(&result, "PGPKEY-AAAAAA01")?);
        assert_eq!(result.text.matches("auth: BCRYPT-PW $2").count(), 1);
        assert!(!result.text.contains("DummyValue"));
        // Without a placeholder there is nothing to replace.
        let only = crate::rpsl::parse("mntner: TEST-MNT\nauth: PGPKEY-AAAAAA01\nsource: TEST\n")
            .map_err(anyhow::Error::msg)?;
        assert!(!dummy_update(&only)?);
        Ok(())
    }

    #[test]
    fn legacy_scheme_placeholders_are_replaced_by_one_bcrypt_hash() -> Result<()> {
        let parse = |auth: &str| {
            crate::rpsl::parse(&format!(
                "mntner: TEST-MNT\n{auth}mnt-by: TEST-MNT\nsource: TEST\n"
            ))
            .map_err(anyhow::Error::msg)
        };
        // The text IRRd shows for a maintainer with two legacy hashes.
        let object = parse(
            "auth: MD5-PW DummyValue  # Filtered for security\nauth: crypt-pw DummyValue  # Filtered for security\n",
        )?;
        assert!(dummy_update(&object)?);
        let result = materialize_dummy_update(&object, "correct secret")?;
        validate_new(&result)?;
        assert_eq!(result.text.matches("auth: BCRYPT-PW $2").count(), 1);
        assert!(!result.text.contains("MD5-PW") && !result.text.contains("DummyValue"));
        // A real legacy hash is never a placeholder, alone or beside one.
        let real = "auth: MD5-PW $1$abcdefgh$0123456789abcdefghijk.\n";
        assert!(!dummy_update(&parse(real)?)?);
        assert!(dummy_update(&parse(&format!("{real}auth: MD5-PW DummyValue\n"))?).is_err());
        for other in [
            "auth: PGPKEY-ABCDEF01 DummyValue\n",
            "auth: MD5-PW DummyValue x\n",
            "auth: MD5-PW dummyvalue\n",
        ] {
            assert!(!dummy_update(&parse(other)?)?, "{other}");
        }
        Ok(())
    }
}
