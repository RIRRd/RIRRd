//! Bounded diagnostics for the final outcome of each native repository.
//! A failed RRDP attempt followed by a successful rsync counts as synced.
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize, de};
use std::fmt;

pub(super) const MAX_FAILURES: usize = 32;

#[derive(Clone, Copy, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum Method {
    Rrdp,
    Rsync,
    Https,
    None,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum Category {
    Dns,
    NetworkUnreachable,
    ConnectionRefused,
    Timeout,
    Tls,
    NotFetched,
    Other,
}

#[derive(Clone, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(deny_unknown_fields)]
struct Failure {
    host: Option<String>,
    method: Method,
    category: Category,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Repositories {
    pub(super) total: u64,
    pub(super) synced: u64,
    #[serde(deserialize_with = "read_failures")]
    failures: Vec<Failure>,
    omitted: u64,
}

#[cfg(any(test, target_os = "linux"))]
impl Repositories {
    // Multiple publication points can share a host. Compare multiplicity,
    // independent of transport, error category and the order of the rows.
    fn failed_hosts(&self) -> Option<std::collections::BTreeMap<String, usize>> {
        if self.omitted != 0 {
            return None;
        }
        let mut hosts = std::collections::BTreeMap::new();
        for row in &self.failures {
            let name = row.host.as_deref()?.to_ascii_lowercase();
            *hosts.entry(name).or_default() += 1;
        }
        Some(hosts)
    }

    pub(super) fn newly_failing_host(&self, previous: &Self) -> bool {
        let (Some(current), Some(old)) = (self.failed_hosts(), previous.failed_hosts()) else {
            // Missing or truncated identities only support a count comparison.
            return false;
        };
        current
            .iter()
            .any(|(name, n)| *n > old.get(name).copied().unwrap_or_default())
    }
}

fn read_failures<'de, D: de::Deserializer<'de>>(input: D) -> Result<Vec<Failure>, D::Error> {
    struct Rows;
    impl<'de> de::Visitor<'de> for Rows {
        type Value = Vec<Failure>;

        fn expecting(&self, fmt: &mut fmt::Formatter<'_>) -> fmt::Result {
            write!(fmt, "up to {MAX_FAILURES} repository failures")
        }

        fn visit_seq<S: de::SeqAccess<'de>>(self, mut seq: S) -> Result<Self::Value, S::Error> {
            let mut failures = Vec::new();
            while let Some(row) = seq.next_element::<Failure>()? {
                if failures.len() >= MAX_FAILURES
                    || row.host.as_deref().is_some_and(|name| !valid_host(name))
                {
                    return Err(de::Error::custom("invalid repository diagnostics"));
                }
                failures.push(row);
            }
            Ok(failures)
        }
    }
    input.deserialize_seq(Rows)
}

// Only DNS hostnames. Never include full publication paths, raw transport
// errors, resolver answers, user information or a publisher-supplied URL.
fn valid_host(name: &str) -> bool {
    name.len() <= 253
        && name.contains('.')
        && name.parse::<std::net::IpAddr>().is_err()
        && name.split('.').all(|label| {
            (1..=63).contains(&label.len())
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || c == b'-')
        })
}

#[cfg(target_os = "linux")]
pub(super) fn repository_host(uri: &str) -> Option<String> {
    let uri = uri.parse::<ureq::http::Uri>().ok()?;
    let name = uri.host()?;
    if uri.authority()?.as_str().contains('@') || !valid_host(name) {
        return None;
    }
    Some(name.to_ascii_lowercase())
}

#[cfg(target_os = "linux")]
pub(super) fn category(method: Method, reason: Option<&str>) -> Category {
    let message = reason.unwrap_or_default().to_ascii_lowercase();
    if method == Method::None {
        Category::NotFetched
    } else if message.contains("dns error")
        || message.contains("name resolution")
        || message.contains("lookup address")
        || message.contains("failed to resolve")
        || message.contains("could not resolve host")
        || message.contains("name or service not known")
        || message.contains("servfail")
    {
        Category::Dns
    } else if message.contains("no route to host")
        || message.contains("network is unreachable")
        || message.contains("host is unreachable")
    {
        Category::NetworkUnreachable
    } else if message.contains("connection refused") {
        Category::ConnectionRefused
    } else if message.contains("timed out") || message.contains("timeout") {
        Category::Timeout
    } else if message.contains("certificate")
        || message.contains("tls")
        || message.contains("fatal alert")
    {
        Category::Tls
    } else {
        Category::Other
    }
}

#[cfg(target_os = "linux")]
impl Repositories {
    pub(super) fn from_fetch(fetch: &crate::rpki::collector::FetchStats) -> Result<Self> {
        let mut failures = Vec::new();
        let total = fetch.repos.len() as u64;
        for repo in &fetch.repos {
            if repo.outcome == "ok" {
                continue;
            }
            let method = match repo.method {
                "rrdp" => Method::Rrdp,
                "rsync" => Method::Rsync,
                "https" => Method::Https,
                _ => Method::None,
            };
            failures.push(Failure {
                host: repository_host(&repo.uri),
                method,
                category: category(method, repo.reason.as_deref()),
            });
        }
        let failed = failures.len() as u64;
        ensure!(
            failed == fetch.unsynced_repositories(),
            "inconsistent native repository totals"
        );
        failures.sort_unstable();
        failures.truncate(MAX_FAILURES);
        Ok(Self {
            total,
            synced: total - failed,
            omitted: failed - failures.len() as u64,
            failures,
        })
    }
}

// Unknown fields are ignored by standard JSON export consumers. Keep the
// count and the new details optional for older or third-party exports.
#[derive(Clone, Default, Deserialize)]
pub(super) struct Health {
    #[serde(rename = "rirrd_unsynced_repositories")]
    pub(super) unsynced: Option<u64>,
    #[serde(rename = "rirrd_repository_health")]
    pub(super) repositories: Option<Repositories>,
    // Validation outcomes. A repository can sync and still have its points
    // rejected, for example over a stale manifest.
    #[serde(rename = "rirrd_rejected_points")]
    pub(super) rejected_points: Option<u64>,
    #[serde(rename = "rirrd_outside_constraints")]
    pub(super) outside_constraints: Option<u64>,
}

impl Health {
    pub(super) fn check(&self, limit: Option<u64>) -> Result<()> {
        if let Some(repos) = &self.repositories {
            let count = self.unsynced.context("missing repository failure total")?;
            ensure!(
                repos.total.checked_sub(repos.synced) == Some(count)
                    && count.checked_sub(repos.omitted) == Some(repos.failures.len() as u64),
                "inconsistent RPKI repository health"
            );
        }
        if let Some(limit) = limit {
            let actual = self.unsynced.context("missing native repository health")?;
            ensure!(
                actual <= limit,
                "{actual} unsynced repositories exceed limit {limit}"
            );
        }
        Ok(())
    }
}

// Skips every payload. Loading a publication decodes both in one pass.
#[cfg(any(test, target_os = "linux"))]
pub(super) fn read(bytes: &[u8], limit: Option<u64>) -> Result<Health> {
    let health: Health = serde_json::from_slice(bytes)?;
    health.check(limit)?;
    Ok(health)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    #[cfg(target_os = "linux")]
    fn resolver_diagnostics_are_distinct_from_transport_failures() {
        for message in [
            "SERVFAIL",
            "rsync: failed to resolve host",
            "Name or service not known",
            "Could not resolve host",
        ] {
            assert_eq!(category(Method::Rsync, Some(message)), Category::Dns);
        }
        assert_eq!(
            category(Method::Rrdp, Some("connection refused")),
            Category::ConnectionRefused
        );
        assert_eq!(
            category(Method::Rsync, Some("No route to host")),
            Category::NetworkUnreachable
        );
    }

    #[test]
    fn reject_inconsistent_or_unbounded_details() -> Result<()> {
        let row = json!({"host":"rpki.example.org","method":"rsync","category":"dns"});
        let valid = json!({"rirrd_unsynced_repositories":1,
            "rirrd_repository_health":{"total":3,"synced":2,"omitted":0,"failures":[row]}});
        read(&serde_json::to_vec(&valid)?, Some(1))?;
        assert!(read(&serde_json::to_vec(&valid)?, Some(0)).is_err());
        for (key, value) in [
            ("synced", json!(4)),
            ("omitted", json!(2)),
            ("total", json!(1)),
            ("failures", json!([])),
        ] {
            let mut broken = valid.clone();
            broken["rirrd_repository_health"][key] = value;
            assert!(read(&serde_json::to_vec(&broken)?, None).is_err());
        }
        let many = json!({"rirrd_unsynced_repositories":33,
            "rirrd_repository_health":{"total":34,"synced":1,"omitted":0,"failures":vec![row; 33]}});
        assert!(read(&serde_json::to_vec(&many)?, None).is_err());
        for host in [
            "localhost",
            "192.0.2.1",
            "example.org/private",
            "<img>.example",
            "user@bad.example",
            "host..example",
            "bad\n.example",
        ] {
            let mut broken = valid.clone();
            broken["rirrd_repository_health"]["failures"][0]["host"] = host.into();
            assert!(read(&serde_json::to_vec(&broken)?, None).is_err());
        }
        Ok(())
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn transport_fallback_and_redaction() -> Result<()> {
        use crate::rpki::collector::{FetchStats, RepoOutcome};
        let mut fetch = FetchStats {
            rrdp_fails: 3,
            repos: vec![RepoOutcome {
                uri: "rsync://ok.example/repo".into(),
                method: "rsync",
                outcome: "ok",
                reason: None,
            }],
            ..Default::default()
        };
        fetch.by_method_outcome.insert(("rsync", "ok"), 1);
        fetch.by_method_outcome.insert(("rsync", "failed"), 2);
        fetch.by_method_outcome.insert(("none", "cache"), 1);
        fetch.repos.push(RepoOutcome {
            uri: "rsync://FAILED.example/private/path".into(),
            method: "rsync",
            outcome: "failed",
            reason: Some("connect: 192.0.2.1:873: Network is unreachable".into()),
        });
        fetch.repos.push(RepoOutcome {
            uri: "rsync://private@host.example/repo".into(),
            method: "rsync",
            outcome: "failed",
            reason: Some("connect: failed to lookup address information".into()),
        });
        fetch.repos.push(RepoOutcome {
            uri: "https://repo.example/name.xml".into(),
            method: "none",
            outcome: "cache",
            reason: None,
        });
        let summary = Repositories::from_fetch(&fetch)?;
        assert_eq!((summary.total, summary.synced, summary.omitted), (4, 1, 0));
        let public = serde_json::to_string(&summary)?;
        assert!(!public.contains("private") && !public.contains("192.0.2.1"));
        assert!(public.contains("failed.example"));
        assert_eq!(summary.failures[0].category, Category::Dns);
        assert_eq!(summary.failures[1].category, Category::NetworkUnreachable);
        assert_eq!(summary.failures[2].category, Category::NotFetched);
        fetch.by_method_outcome.clear();
        assert!(Repositories::from_fetch(&fetch).is_err());
        Ok(())
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn cap_rows_without_dropping_failure_counts() -> Result<()> {
        use crate::rpki::collector::{FetchStats, RepoOutcome};
        let mut fetch = FetchStats {
            repos: vec![
                RepoOutcome {
                    uri: "rsync://failed.example/repo".into(),
                    method: "rsync",
                    outcome: "failed",
                    reason: Some("operation timed out".into())
                };
                47
            ],
            ..Default::default()
        };
        fetch.by_method_outcome.insert(("rsync", "failed"), 47);
        let report = Repositories::from_fetch(&fetch)?;
        assert_eq!(report.omitted, 15);
        assert_eq!(report.failures.len(), MAX_FAILURES);
        assert_eq!(report.failures[0].category, Category::Timeout);
        Ok(())
    }
}
