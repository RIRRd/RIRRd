//! Decode local and HTTPS publications. Filter validated records before
//! applying local assertions, so a filter cannot remove its own replacement.
use std::collections::BTreeMap;

use anyhow::{Context, Result, ensure};
use rpki::{
    resources::{MaxLenPrefix, Prefix as Resource},
    rtr::payload::RouteOrigin,
    slurm::SlurmFile,
};
use serde::Deserialize;
use time::{OffsetDateTime, format_description::well_known::Rfc3339};

use super::{Aspas, Prefix};

pub(super) const LOCAL: &str = "SLURM";
pub(super) struct RoaExport {
    pub built_unix: Option<i64>,
    pub roas: Vec<Authorization>,
    pub aspas: Aspas,
    pub aspa_expires: BTreeMap<u32, i64>,
}
pub(super) struct Authorization {
    pub prefix: Prefix,
    pub asn: u32,
    pub max_length: u8,
    pub trust_anchor: String,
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
struct Record {
    prefix: String,
    asn: Number,
    #[serde(rename = "maxLength")]
    max_length: u8,
    ta: String,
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
    roas: Vec<Record>,
    #[serde(default)]
    aspas: Vec<ProviderSet>,
}

pub(super) fn load_export(bytes: &[u8], local: Option<&[u8]>, cutoff: i64) -> Result<RoaExport> {
    let Publication {
        metadata,
        roas,
        aspas,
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
        roas: Vec::with_capacity(roas.len()),
        aspas: BTreeMap::new(),
        aspa_expires: BTreeMap::new(),
    };
    for record in roas {
        let net = record
            .prefix
            .parse::<Resource>()
            .context("invalid RPKI prefix")?;
        let limit = MaxLenPrefix::new(net, Some(record.max_length))?;
        let asn = record.asn.asn()?;
        if record.expires.is_some_and(|end| end < cutoff) {
            continue;
        }
        if policy
            .filters
            .prefix
            .iter()
            .any(|filter| filter.drop_origin(RouteOrigin::new(limit, asn.into())))
        {
            continue;
        }
        out.roas.push(Authorization {
            prefix: Prefix::from_address(net.addr(), net.len()),
            asn,
            max_length: record.max_length,
            trust_anchor: record.ta,
            expires: record.expires,
        });
    }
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
        let list = out.aspas.entry(customer).or_default();
        for item in record.providers {
            list.push(item.asn()?);
        }
        if let Some(date) = record.expires {
            out.aspa_expires
                .entry(customer)
                .and_modify(|end| *end = (*end).min(date))
                .or_insert(date);
        }
    }
    for a in policy.assertions.prefix {
        out.roas.push(Authorization {
            prefix: Prefix::from_address(a.prefix.addr(), a.prefix.prefix_len()),
            asn: a.asn.into_u32(),
            max_length: a.prefix.resolved_max_len(),
            trust_anchor: LOCAL.into(),
            expires: None,
        });
    }
    for a in policy.assertions.aspa.into_iter().flatten() {
        let customer = a.customer_asn.into_u32();
        ensure!(customer != 0, "invalid SLURM customer");
        out.aspas
            .entry(customer)
            .or_default()
            .extend(a.provider_asns.iter().map(|id| id.into_u32()));
    }
    for providers in out.aspas.values_mut() {
        providers.sort_unstable();
        providers.dedup();
        if providers.len() > 1 && providers[0] == 0 {
            providers.remove(0);
        }
        ensure!(
            !providers.is_empty() && providers.len() <= 16380,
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
        assert_eq!((data.roas[0].asn, data.roas[0].max_length), (64497, 25));
        assert_eq!(data.roas[0].trust_anchor, LOCAL);
        assert_eq!(data.aspas[&64500], [1, 2, 3]);
        assert_eq!(data.aspa_expires[&64500], 62);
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
