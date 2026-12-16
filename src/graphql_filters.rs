//! Validation for the optional IRRd resource filters and bounded paging.
use super::*;
use crate::storage::graphql::{Filters, IpRelation, IpSpan, TextSearch};

const MAX_PAGE: usize = 128;
const MAX_OFFSET: usize = 2048;

pub(super) fn arguments(mut field: Field) -> Field {
    for (name, kind) in [
        ("asn", TypeRef::named_nn_list("ASN")),
        (
            "scopeFilterStatus",
            TypeRef::named_nn_list("ScopeFilterStatus"),
        ),
        (
            "routePreferenceStatus",
            TypeRef::named_nn_list("RoutePreferenceStatus"),
        ),
        ("rpkiStatus", TypeRef::named_nn_list("RPKIStatus")),
        ("recordLimit", TypeRef::named(TypeRef::INT)),
        ("recordOffset", TypeRef::named(TypeRef::INT)),
        ("textSearch", TypeRef::named(TypeRef::STRING)),
        ("sqlTrace", TypeRef::named(TypeRef::BOOLEAN)),
    ] {
        field = field.argument(InputValue::new(name, kind));
    }
    for (name, _) in IP_FILTERS {
        field = field.argument(InputValue::new(name, TypeRef::named("IP")));
    }
    field
}

const IP_FILTERS: [(&str, IpRelation); 5] = [
    ("ipExact", IpRelation::Exact),
    ("ipLessSpecific", IpRelation::Cover),
    ("ipLessSpecificOneLevel", IpRelation::Nearest),
    ("ipMoreSpecific", IpRelation::Contained),
    ("ipAny", IpRelation::Any),
];

fn values<'a, T: PartialEq>(
    ctx: &'a ResolverContext<'_>,
    name: &str,
    parse: impl Fn(&'a Value) -> Option<T>,
) -> async_graphql::Result<Option<Vec<T>>> {
    let Some(value) = ctx.args.get(name).filter(|value| !value.is_null()) else {
        return Ok(None);
    };
    let list = input_sequence(value.as_value());
    if list.len() > MAX_FILTER_VALUES {
        return Err(query_error(
            QueryFailure::Limit,
            format!("Too many values for {name}."),
        ));
    }
    let mut out = Vec::with_capacity(list.len());
    for value in list {
        let item = parse(value).ok_or_else(|| Error::new(format!("Invalid value for {name}.")))?;
        if !out.contains(&item) {
            out.push(item);
        }
    }
    Ok(Some(out))
}

fn statuses(
    ctx: &ResolverContext<'_>,
    name: &str,
    permitted: &[&str],
) -> async_graphql::Result<Option<Vec<String>>> {
    values(ctx, name, |value| {
        let value = match value {
            Value::String(value) => value.as_str(),
            Value::Enum(name) => name.as_str(),
            _ => return None,
        };
        permitted.contains(&value).then(|| value.to_owned())
    })
}

fn bounded_number(
    ctx: &ResolverContext<'_>,
    name: &str,
    min: usize,
    max: usize,
) -> async_graphql::Result<Option<usize>> {
    let Some(value) = ctx.args.get(name).filter(|value| !value.is_null()) else {
        return Ok(None);
    };
    let number = usize::try_from(value.i64()?)
        .ok()
        .filter(|n| (min..=max).contains(n))
        .ok_or_else(|| {
            query_error(
                QueryFailure::Limit,
                format!("{name} must be between {min} and {max}."),
            )
        })?;
    Ok(Some(number))
}

pub(super) fn reject_trace(ctx: &ResolverContext<'_>) -> async_graphql::Result<()> {
    if ctx
        .args
        .get("sqlTrace")
        .filter(|value| !value.is_null())
        .map(|value| value.boolean())
        .transpose()?
        .unwrap_or(false)
    {
        return Err(Error::new("SQL tracing is unavailable."));
    }
    Ok(())
}

pub(super) fn parse(
    ctx: &ResolverContext<'_>,
    indexed: bool,
) -> async_graphql::Result<(Filters, usize)> {
    reject_trace(ctx)?;
    let limit = bounded_number(ctx, "recordLimit", 1, MAX_PAGE)?;
    let mut result = Filters {
        offset: bounded_number(ctx, "recordOffset", 0, MAX_OFFSET)?.unwrap_or_default(),
        rpki: statuses(ctx, "rpkiStatus", &["not_found", "valid", "invalid"])?,
        scope: statuses(
            ctx,
            "scopeFilterStatus",
            &["in_scope", "out_scope_as", "out_scope_prefix"],
        )?,
        preference: statuses(ctx, "routePreferenceStatus", &["visible", "suppressed"])?,
        asns: values(ctx, "asn", asn_value)?,
        ..Default::default()
    };
    for (name, relation) in IP_FILTERS {
        if let Some(value) = ctx.args.get(name).filter(|value| !value.is_null()) {
            let ip = value.string()?;
            if ip.len() > MAX_FILTER_BYTES || ip.chars().any(char::is_control) {
                return Err(Error::new(format!("Invalid value for {name}.")));
            }
            let span =
                IpSpan::parse(ip).map_err(|_| Error::new(format!("Invalid value for {name}.")))?;
            result.ip.push((relation, span));
        }
    }
    if let Some(value) = ctx.args.get("textSearch").filter(|value| !value.is_null()) {
        let text = value.string()?;
        if text.trim().is_empty()
            || text.len() > MAX_FILTER_BYTES
            || text.chars().any(char::is_control)
        {
            return Err(Error::new("Invalid value for textSearch."));
        }
        if let Ok(ip) = IpSpan::parse(text) {
            result.ip.push((IpRelation::Cover, ip));
        } else {
            result.text = Some(TextSearch::parse(text.trim()));
        }
    }
    if !indexed && limit.is_none() && !result.specific() {
        return Err(query_error(
            QueryFailure::Limit,
            "Your query must be more specific.",
        ));
    }
    Ok((result, limit.unwrap_or(MAX_RECORDS)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{Value as Json, json};

    fn fixture() -> Result<(tempfile::TempDir, Schema)> {
        let dir = tempfile::tempdir()?;
        let config: crate::config::Config = toml::from_str(
            r#"
            database = "graph.redb"
            sources = ["PRIMARY", "LOW"]
            listen = "127.0.0.1:0"
            max_connections = 8
            io_timeout_seconds = 2
            max_snapshot_bytes = 4194304
            [query_scope]
            prefixes = ["203.0.113.128/25"]
            asns = ["64510"]
            [route_object_preference]
            PRIMARY = 100
            LOW = 10
        "#,
        )?;
        let store = Arc::new(
            Store::open(&dir.path().join("graph.redb"))?
                .with_query_policy(crate::storage::policy::Policy::load(&config)?),
        );
        for (source, fixture) in [
            (
                "PRIMARY",
                include_str!("../tools/oracle/graphql-first.rpsl"),
            ),
            ("LOW", include_str!("../tools/oracle/graphql-second.rpsl")),
        ] {
            let mut records = fixture
                .split("\n\n")
                .map(|s| {
                    s.replace("QUERY-FIRST", "PRIMARY")
                        .replace("QUERY-SECOND", "LOW")
                })
                .collect::<Vec<_>>();
            if source == "LOW" {
                records.extend(
                    [
                        "as-block: AS64496 - AS64511",
                        "route: 192.0.2.0/24\norigin: AS64496",
                        "route: 192.0.2.0/25\norigin: AS64496",
                        "route: 192.0.2.0/25\norigin: AS64497",
                        "route6: 2001:db8::/32\norigin: AS4294967295",
                        "inetnum: 192.0.2.1 - 192.0.2.200",
                        "inet6num: 2001:db8:0:1234::/64",
                        "person: Test Contact\nnic-hdl: AB1-EXAMPLE",
                        "role: Test Admin\nnic-hdl: AB2-EXAMPLE",
                        "domain: 2.0.192.in-addr.arpa\nzone-c: AB1-EXAMPLE",
                        "rtr-set: RTRS-CHILD",
                        "rtr-set: RTRS-ROOT\nmp-members: RTRS-CHILD",
                    ]
                    .map(|v| format!("{v}\nsource: LOW")),
                );
                records.extend((64512..64650).map(|asn| format!("aut-num: AS{asn}\nsource: LOW")));
            }
            store.replace_source(
                source,
                records
                    .into_iter()
                    .map(|s| crate::rpsl::parse(&s).map_err(anyhow::Error::msg)),
            )?;
        }
        Ok((dir, make_schema(store, config.sources, HashSet::new())?))
    }

    async fn values(schema: &Schema, arguments: &str) -> Result<Vec<String>> {
        let query = format!("{{rpslObjects(sources:\"LOW\",{arguments}){{rpslPk}}}}");
        let response = schema.execute(&query).await;
        assert!(response.errors.is_empty(), "{query}: {:?}", response.errors);
        let mut result = response.data.into_json()?["rpslObjects"]
            .as_array()
            .unwrap()
            .iter()
            .map(|row| row["rpslPk"].as_str().unwrap().to_owned())
            .collect::<Vec<_>>();
        result.sort();
        Ok(result)
    }

    #[tokio::test]
    async fn resources_cover_addresses_irregular_ranges_and_nearest_ties() -> Result<()> {
        let (_dir, schema) = fixture()?;
        for (arguments, expected) in [
            (r#"ipExact:"192.0.2.0/24""#, vec!["192.0.2.0/24AS64496"]),
            (
                r#"ipLessSpecificOneLevel:"192.0.2.1""#,
                vec!["192.0.2.0/25AS64496", "192.0.2.0/25AS64497"],
            ),
            (
                r#"ipLessSpecificOneLevel:"192.0.2.0/25""#,
                vec!["192.0.2.0/24AS64496"],
            ),
            (
                r#"ipLessSpecificOneLevel:"192.0.2.1",origin:"AS64497""#,
                vec!["192.0.2.0/25AS64497"],
            ),
            (
                r#"ipLessSpecificOneLevel:"192.0.2.150""#,
                vec!["192.0.2.1 - 192.0.2.200"],
            ),
            (
                r#"ipMoreSpecific:"192.0.2.0/24""#,
                vec![
                    "192.0.2.0/25AS64496",
                    "192.0.2.0/25AS64497",
                    "192.0.2.1 - 192.0.2.200",
                ],
            ),
            (r#"ipAny:"192.0.2.128/25""#, vec!["192.0.2.0/24AS64496"]),
            (
                r#"ipAny:"192.0.2.0/24",ipLessSpecific:"192.0.2.0/25",asn:"64497""#,
                vec!["192.0.2.0/25AS64497"],
            ),
            (
                r#"ipMoreSpecific:"2001:db8::/32""#,
                vec!["2001:DB8:0:1234::/64"],
            ),
            (
                r#"ipLessSpecific:"2001:db8:0:1234::1",objectClass:"inet6num""#,
                vec!["2001:DB8:0:1234::/64"],
            ),
            (
                r#"asn:[4294967295,4294967295],routePreferenceStatus:suppressed"#,
                vec!["2001:DB8::/32AS4294967295"],
            ),
            (r#"textSearch:"As64497""#, vec!["AS64496 - AS64511"]),
            (
                r#"textSearch:"192.0.2.2",objectClass:"inetnum""#,
                vec!["192.0.2.1 - 192.0.2.200"],
            ),
            (r#"textSearch:"TEST""#, vec!["AB1-EXAMPLE", "AB2-EXAMPLE"]),
            (
                r#"textSearch:"cont",rpslPk:"AB1-EXAMPLE""#,
                vec!["AB1-EXAMPLE"],
            ),
            (r#"textSearch:"ab2-example""#, vec!["AB2-EXAMPLE"]),
            (r#"textSearch:"AB1""#, vec![]),
        ] {
            assert_eq!(values(&schema, arguments).await?, expected, "{arguments}");
        }
        Ok(())
    }

    #[tokio::test]
    async fn status_overrides_keep_other_pinned_policies_and_paging_in_force() -> Result<()> {
        let (_dir, schema) = fixture()?;
        let query = r#"query Status($scope:[ScopeFilterStatus!],$pref:[RoutePreferenceStatus!]){
            rpslObjects(sources:"LOW",mntBy:"LOW-MNT",scopeFilterStatus:$scope,
                routePreferenceStatus:$pref,rpkiStatus:[not_found],recordLimit:128){
                rpslPk ...on RPSLRoute{routePreferenceStatus} ...on RPSLRoute6{routePreferenceStatus}
            }
        }"#;
        for (scope, pref, count) in [
            (Json::Null, Json::Null, 1),
            (Json::Null, json!(["suppressed"]), 2),
            (json!(["out_scope_as"]), Json::Null, 2),
            (json!(["out_scope_prefix"]), Json::Null, 0),
            (json!(["out_scope_prefix"]), json!(["suppressed"]), 1),
            (
                json!(["in_scope", "out_scope_as", "out_scope_prefix"]),
                json!(["visible", "suppressed"]),
                6,
            ),
        ] {
            let request = Request::new(query).variables(async_graphql::Variables::from_json(
                json!({"scope":scope,"pref":pref}),
            ));
            let response = schema.execute(request).await;
            assert!(response.errors.is_empty(), "{:?}", response.errors);
            let data = response.data.into_json()?;
            let rows = data["rpslObjects"].as_array().unwrap();
            assert_eq!(rows.len(), count, "{data} for {scope} {pref}");
            if pref == json!(["suppressed"]) {
                assert!(
                    rows.iter()
                        .all(|row| row["routePreferenceStatus"] == "suppressed")
                );
            }
        }
        assert!(
            values(
                &schema,
                r#"ipExact:"198.51.100.0/24",scopeFilterStatus:in_scope"#
            )
            .await?
            .is_empty()
        );
        assert_eq!(
            values(
                &schema,
                r#"ipExact:"198.51.100.0/24",routePreferenceStatus:suppressed"#
            )
            .await?,
            ["198.51.100.0/24AS64508"]
        );
        assert_eq!(
            values(
                &schema,
                r#"asn:64510,scopeFilterStatus:out_scope_as,objectClass:"aut-num""#
            )
            .await?,
            ["AS64510"]
        );
        Ok(())
    }

    #[tokio::test]
    async fn pages_are_bounded_distinct_and_applied_after_visibility() -> Result<()> {
        let (_dir, schema) = fixture()?;
        let page = values(&schema, r#"objectClass:"aut-num",recordLimit:128"#).await?;
        let tail = values(
            &schema,
            r#"objectClass:"aut-num",recordOffset:128,recordLimit:128"#,
        )
        .await?;
        assert_eq!(page.len(), 128);
        assert_eq!(tail.len(), 10);
        assert_eq!(
            page.into_iter().chain(tail).collect::<Vec<_>>(),
            (64512..64650).map(|n| format!("AS{n}")).collect::<Vec<_>>()
        );
        assert_eq!(values(&schema,r#"asn:[64510,64512,64512,64513],objectClass:"aut-num",recordOffset:1,recordLimit:1"#).await?,["AS64513"]);
        for args in [
            "objectClass:\"route\"",
            "recordOffset:1",
            "recordLimit:null",
            "recordLimit:0",
            "recordLimit:129",
            "recordLimit:-1",
            "recordLimit:2,recordOffset:-1",
            "recordLimit:1,recordOffset:2049",
            "sqlTrace:true,asn:64496",
            "routePreferenceStatus:suppressed",
            "scopeFilterStatus:out_scope_as",
            "rpkiStatus:[not_found]",
            "textSearch:\" \"",
            "ipExact:\"192.0.2.1/24\"",
            "asn:[4294967296]",
        ] {
            let reply = schema
                .execute(format!("{{rpslObjects({args}){{rpslPk}}}}"))
                .await;
            assert!(!reply.errors.is_empty(), "{args}");
        }
        Ok(())
    }

    #[tokio::test]
    async fn unresolved_optional_fields_match_upstream_with_explicit_traversal_extensions()
    -> Result<()> {
        let (_dir, schema) = fixture()?;
        let response = schema
            .execute(
                r#"{
            d:rpslObjects(rpslPk:"2.0.192.IN-ADDR.ARPA"){...on RPSLDomain{
                zoneCObjs{__typename} resolvedZoneCObjs{... on RPSLContact{nicHdl}}
            }}
            r:rpslObjects(rpslPk:"RTRS-ROOT"){...on RPSLRtrSet{
                mpMembersObjs{rpslPk} resolvedMpMembersObjs{rpslPk}
            }}
        }"#,
            )
            .await;
        assert!(response.errors.is_empty(), "{:?}", response.errors);
        assert_eq!(
            response.data.into_json()?,
            json!({
                "d":[{"zoneCObjs":null,"resolvedZoneCObjs":[{"nicHdl":"AB1-EXAMPLE"}]}],
                "r":[{"mpMembersObjs":null,"resolvedMpMembersObjs":[{"rpslPk":"RTRS-CHILD"}]}]
            })
        );
        Ok(())
    }
    #[tokio::test]
    async fn page_aliases_share_a_root_budget_and_recover() -> Result<()> {
        let (_dir, schema) = fixture()?;
        let args = r#"sources:"LOW",objectClass:"aut-num",recordLimit:128"#;
        let aliases = (0..5)
            .map(|id| format!("a{id}:rpslObjects({args}){{rpslPk}}"))
            .collect::<Vec<_>>()
            .join(" ");
        let response = schema.execute(format!("{{{aliases}}}")).await;
        assert_eq!(response.data, Value::Null);
        assert!(
            response
                .errors
                .iter()
                .any(|e| query_failure(e) == Some(QueryFailure::Limit))
        );
        let response = schema
            .execute(format!("{{rpslObjects({args}){{rpslPk}}}}"))
            .await;
        assert!(response.errors.is_empty(), "{:?}", response.errors);
        assert_eq!(
            response.data.into_json()?["rpslObjects"]
                .as_array()
                .unwrap()
                .len(),
            128
        );
        Ok(())
    }
}
