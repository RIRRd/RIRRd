//! Decode local and HTTPS publications. Filter validated records before
//! applying local assertions, so a filter cannot remove its own replacement.
use std::{
    borrow::Cow,
    cmp::Reverse,
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
};

use anyhow::{Context, Result, ensure};
use rpki::{
    resources::{MaxLenPrefix, Prefix as Resource},
    rtr::payload::RouteOrigin,
    slurm::{PrefixFilter, SlurmFile},
};
use serde::Deserialize;
use time::{OffsetDateTime, format_description::well_known::Rfc3339};

use super::{
    Aspas,
    health::{Health, Repositories},
};

pub(super) const LOCAL: &str = "SLURM";
pub(super) struct RoaExport {
    pub built_unix: Option<i64>,
    pub roas: Vec<Authorization>,
    pub aspa_providers: ProviderLifetimes,
    // Local policy applied above. Retained to compare publications fairly
    // after the operator edits the SLURM file.
    pub filters: Vec<PrefixFilter>,
    pub filtered: Vec<Authorization>,
    pub local: usize,
    pub health: Health,
}

pub(super) fn dropped(filters: &[PrefixFilter], limit: MaxLenPrefix, asn: u32) -> bool {
    let origin = RouteOrigin::new(limit, asn.into());
    filters.iter().any(|filter| filter.drop_origin(origin))
}

// A provider remains authorized while any assertion for that pair survives.
// Keep AS0 in the source data in case the other providers expire first.
pub(super) type ProviderLifetimes = BTreeMap<u32, Vec<(u32, i64)>>;

pub(super) fn aspa_view(lifetimes: &ProviderLifetimes, instant: i64, expires: &mut i64) -> Aspas {
    let mut aspas = Aspas::new();
    for (&customer, records) in lifetimes {
        let mut providers = Vec::with_capacity(records.len());
        for &(provider, end) in records {
            if end > instant {
                providers.push(provider);
                *expires = (*expires).min(end);
            }
        }
        if providers.len() > 1 && providers[0] == 0 {
            providers.remove(0);
        }
        if !providers.is_empty() {
            aspas.insert(customer, providers);
        }
    }
    aspas
}

#[derive(Clone)]
pub(super) struct Authorization {
    pub limit: MaxLenPrefix,
    pub asn: u32,
    pub trust_anchor: Arc<str>,
    pub expires: Option<i64>,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum Number {
    Integer(u32),
    Text(String),
}
impl Number {
    fn asn(self) -> Result<u32> {
        match self {
            Self::Integer(n) => Ok(n),
            Self::Text(s) => {
                let n = s
                    .strip_prefix("AS")
                    .or_else(|| s.strip_prefix("as"))
                    .unwrap_or(&s);
                ensure!(n.bytes().all(|x| x.is_ascii_digit()), "invalid ASN");
                Ok(n.parse()?)
            }
        }
    }
}

#[derive(Deserialize)]
struct Metadata {
    generated: Option<i64>,
    buildtime: Option<String>,
}
#[derive(Deserialize)]
struct Record<'a> {
    #[serde(borrow)]
    prefix: Cow<'a, str>,
    asn: Number,
    #[serde(rename = "maxLength")]
    max_length: u8,
    #[serde(borrow)]
    ta: Cow<'a, str>,
    expires: Option<i64>,
}
#[derive(Deserialize)]
struct ProviderSet {
    #[serde(alias = "customer")]
    customer_asid: Number,
    providers: Vec<Number>,
    expires: Option<i64>,
}
#[derive(Deserialize)]
struct Publication {
    metadata: Metadata,
    #[serde(deserialize_with = "decode_roas")]
    roas: Vec<Authorization>,
    #[serde(default)]
    aspas: Vec<ProviderSet>,
    rirrd_unsynced_repositories: Option<u64>,
    rirrd_repository_health: Option<Repositories>,
    rirrd_rejected_points: Option<u64>,
    rirrd_outside_constraints: Option<u64>,
}

// Decode one record at a time so a million input strings never coexist
// with the validated table. Escaped JSON strings still use Serde's owned path.
fn decode_roas<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Vec<Authorization>, D::Error> {
    use serde::de::{Error, SeqAccess, Visitor};
    struct Records;
    impl<'de> Visitor<'de> for Records {
        type Value = Vec<Authorization>;
        fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("an array of route authorizations")
        }
        fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
            let mut names = BTreeSet::<Arc<str>>::new();
            let mut rows = Vec::new();
            while let Some(record) = seq.next_element::<Record<'de>>()? {
                let net = record
                    .prefix
                    .parse::<Resource>()
                    .map_err(A::Error::custom)?;
                let limit =
                    MaxLenPrefix::new(net, Some(record.max_length)).map_err(A::Error::custom)?;
                let asn = record.asn.asn().map_err(A::Error::custom)?;
                let trust_anchor = if let Some(name) = names.get(record.ta.as_ref()) {
                    Arc::clone(name)
                } else {
                    let name = Arc::<str>::from(record.ta.as_ref());
                    names.insert(Arc::clone(&name));
                    name
                };
                rows.push(Authorization {
                    limit,
                    asn,
                    trust_anchor,
                    expires: record.expires,
                });
            }
            Ok(rows)
        }
    }
    d.deserialize_seq(Records)
}

pub(super) fn load_export(bytes: &[u8], local: Option<&[u8]>, cutoff: i64) -> Result<RoaExport> {
    let Publication {
        metadata,
        roas,
        aspas,
        rirrd_unsynced_repositories: unsynced,
        rirrd_repository_health: repositories,
        rirrd_rejected_points: rejected_points,
        rirrd_outside_constraints: outside_constraints,
    } = serde_json::from_slice(bytes).context("malformed RPKI export")?;
    let date = metadata
        .buildtime
        .map(|s| OffsetDateTime::parse(&s, &Rfc3339).map(|t| t.unix_timestamp()))
        .transpose()?;
    if let (Some(a), Some(b)) = (metadata.generated, date) {
        ensure!(a == b, "conflicting RPKI generation times");
    }
    let policy = local
        .map(serde_json::from_slice::<SlurmFile>)
        .transpose()?
        .unwrap_or_default();
    ensure!(
        policy
            .filters
            .prefix
            .iter()
            .all(|f| f.asn.is_some() || f.prefix.is_some()),
        "empty SLURM prefix filter"
    );
    let mut out = RoaExport {
        built_unix: metadata.generated.or(date),
        roas,
        aspa_providers: BTreeMap::new(),
        filters: policy.filters.prefix,
        filtered: Vec::new(),
        local: policy.assertions.prefix.len(),
        health: Health {
            unsynced,
            repositories,
            rejected_points,
            outside_constraints,
        },
    };
    out.roas.retain(|row| {
        if row.expires.is_some_and(|end| end < cutoff) {
            return false;
        }
        let drop = dropped(&out.filters, row.limit, row.asn);
        if drop {
            out.filtered.push(row.clone());
        }
        !drop
    });
    for record in aspas {
        let customer = record.customer_asid.asn()?;
        ensure!(
            customer != 0 && !record.providers.is_empty(),
            "invalid ASPA customer or provider set"
        );
        if record.expires.is_some_and(|end| end < cutoff)
            || policy
                .filters
                .aspa
                .iter()
                .flatten()
                .any(|filter| filter.drop_aspa(customer.into()))
        {
            continue;
        }
        let list = out.aspa_providers.entry(customer).or_default();
        let end = record.expires.unwrap_or(i64::MAX);
        for item in record.providers {
            list.push((item.asn()?, end));
        }
    }
    for a in policy.assertions.prefix {
        out.roas.push(Authorization {
            limit: a.prefix,
            asn: a.asn.into_u32(),
            trust_anchor: LOCAL.into(),
            expires: None,
        });
    }
    for a in policy.assertions.aspa.into_iter().flatten() {
        let customer = a.customer_asn.into_u32();
        ensure!(customer != 0, "invalid SLURM customer");
        out.aspa_providers
            .entry(customer)
            .or_default()
            .extend(a.provider_asns.iter().map(|id| (id.into_u32(), i64::MAX)));
    }
    for providers in out.aspa_providers.values_mut() {
        providers.sort_unstable_by_key(|&(asn, end)| (asn, Reverse(end)));
        providers.dedup_by_key(|(asn, _)| *asn);
        let zero_count = providers.partition_point(|&(asn, _)| asn == 0);
        ensure!(
            !providers.is_empty() && providers.len() - zero_count <= 16380,
            "invalid ASPA size"
        );
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    #[test]
    fn expiry_local_replacement_and_merged_providers() -> Result<()> {
        let publication = serde_json::to_vec(
            &json!({"metadata":{"buildtime":"1970-01-01T00:01:00Z"},
          "roas":[{"prefix":"192.0.2.0/24","maxLength":26,"asn":"AS64496","ta":"a"},
          {"prefix":"::/0","maxLength":0,"asn":0,"ta":"b","expires":60}],
          "aspas":[{"customer":"AS64500","providers":[2,3],"expires":62},{"customer_asid":64500,"providers":[3,1],"expires":65}]}),
        )?;
        let rules = serde_json::to_vec(&json!({"slurmVersion":1,
           "validationOutputFilters":{"prefixFilters":[{"prefix":"192.0.0.0/16","asn":64496}],"bgpsecFilters":[]},
           "locallyAddedAssertions":{"prefixAssertions":[{"prefix":"192.0.2.0/24","asn":64497,"maxPrefixLength":25}],"bgpsecAssertions":[]}}))?;
        let data = load_export(&publication, Some(&rules), 61)?;
        assert_eq!(data.built_unix, Some(60));
        assert_eq!(data.roas.len(), 1);
        assert_eq!(
            (data.roas[0].asn, data.roas[0].limit.resolved_max_len()),
            (64497, 25)
        );
        assert_eq!(data.roas[0].trust_anchor.as_ref(), LOCAL);
        assert_eq!(data.aspa_providers[&64500], [(1, 65), (2, 62), (3, 65)]);
        Ok(())
    }
    #[test]
    fn malformed_authorizations_reject_whole_publication() {
        for (prefix, max, asn) in [
            ("192.0.2.1/24", 26, "1"),
            ("::/32", 31, "1"),
            ("::/0", 129, "1"),
            ("::/0", 0, "AS+1"),
        ] {
            let b = json!({"metadata":{"generated":4},"roas":[{"prefix":prefix,"maxLength":max,"asn":asn,"ta":"ta"}]});
            assert!(load_export(b.to_string().as_bytes(), None, 1).is_err());
        }
    }
}
