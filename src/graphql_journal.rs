//! Journal permissions belong to the accepted HTTP connection, never the
//! serialized GraphQL request or an asserted client IP in a proxy header.

use std::{io, net::SocketAddr, sync::atomic::AtomicBool};

use super::*;
use crate::storage::graphql_journal::{Budget, Entry};
use axum::extract::ConnectInfo;

const TYPE: &str = "RPSLJournalEntry";
const MAX_RESPONSE_BYTES: usize = 2 * 1024 * 1024;
const DENIED: &str = "Journal access denied or unavailable.";

pub(crate) fn validate(
    requested: &[String],
    http_sources: &[String],
    authoritative: &HashSet<String>,
    listener: Option<SocketAddr>,
    public_queries: bool,
) -> Result<()> {
    if !requested.is_empty() {
        anyhow::ensure!(
            listener.is_some_and(|addr| addr.ip().to_canonical().is_loopback()) && !public_queries,
            "graphql_journal_sources requires private loopback HTTP with http_public_queries disabled"
        );
        let mut seen = HashSet::new();
        anyhow::ensure!(
            requested.iter().all(|source| seen.insert(source)
                && http_sources.contains(source)
                && authoritative.contains(source)),
            "graphql_journal_sources requires unique HTTP-visible authoritative physical sources"
        );
    }
    Ok(())
}

#[derive(Clone)]
pub(super) struct Access {
    sources: Arc<HashSet<String>>,
    budget: Arc<Budget>,
    used: Arc<AtomicBool>,
}

impl Access {
    pub(super) fn direct(req: &HttpRequest, sources: &Arc<HashSet<String>>) -> Option<Self> {
        if sources.is_empty()
            || !req
                .extensions()
                .get::<ConnectInfo<SocketAddr>>()?
                .0
                .ip()
                .to_canonical()
                .is_loopback()
            || req.headers().keys().any(|name| {
                let name = name.as_str();
                name.starts_with("x-forwarded")
                    || matches!(
                        name,
                        "forwarded"
                            | "via"
                            | "x-rirrd-client"
                            | "x-real-ip"
                            | "x-client-ip"
                            | "true-client-ip"
                            | "cf-connecting-ip"
                            | "x-original-forwarded-for"
                    )
            })
        {
            return None;
        }
        Some(Self {
            sources: sources.clone(),
            budget: Arc::new(Budget::default()),
            used: Arc::new(AtomicBool::new(false)),
        })
    }
}

fn denied() -> Error {
    query_error(QueryFailure::Journal, DENIED)
}

/// Resolve the physical source policy before probing any requested keys.
/// GraphQL aliases cannot rename the underlying field. Source aliases are
/// query groups, never journal permissions.
pub(super) fn request(
    ctx: &ResolverContext<'_>,
    sources: &[String],
    explicit_status: bool,
) -> async_graphql::Result<Option<(Arc<Budget>, usize)>> {
    let mut copies = 0;
    for child in ctx
        .field()
        .selection_set()
        .filter(|field| field.name() == "journal")
    {
        // Charge at least one copy per occurrence, including repeated payload
        // fields under different aliases. The final JSON is bounded separately.
        let mut text = 0;
        let mut key = 0;
        for field in child.selection_set() {
            match field.name() {
                "objectText" => text += 1,
                "rpslPk" => key += 1,
                _ => {}
            }
        }
        copies += 1.max(text).max(key);
    }
    if copies == 0 {
        return Ok(None);
    }
    let access = ctx.data_opt::<Access>().ok_or_else(denied)?;
    access.used.store(true, Ordering::Relaxed);
    if explicit_status
        || sources
            .iter()
            .any(|source| !access.sources.contains(source))
        || list_filter(ctx, "sources")?.is_some_and(|names| {
            names
                .iter()
                .any(|name| !access.sources.contains(&name.to_ascii_uppercase()))
        })
    {
        return Err(denied());
    }
    Ok(Some((access.budget.clone(), copies)))
}

pub(super) fn journal_type() -> TypeRef {
    TypeRef::named_list(TYPE)
}

pub(super) fn field() -> Field {
    Field::new("journal", journal_type(), |ctx| {
        let history = ctx
            .parent_value
            .try_downcast_ref::<VisibleObject>()
            .ok()
            .and_then(|parent| parent.journal.as_deref());
        match history {
            Some(history) => FieldFuture::Value(Some(FieldValue::list(
                history.iter().map(|entry| FieldValue::borrowed_any(entry)),
            ))),
            None => FieldFuture::new(async { Err::<Option<FieldValue<'_>>, _>(denied()) }),
        }
    })
}

pub(super) fn entry_type() -> GraphqlObject {
    let mut object = GraphqlObject::new(TYPE);
    for name in [
        "rpslPk",
        "source",
        "serialNrtm",
        "operation",
        "origin",
        "objectClass",
        "objectText",
        "timestamp",
    ] {
        let ty = match name {
            "serialNrtm" => TypeRef::named_nn(TypeRef::INT),
            "origin" => TypeRef::named(TypeRef::STRING),
            _ => TypeRef::named_nn(TypeRef::STRING),
        };
        object = object.field(Field::new(name, ty, move |ctx| {
            let entry = ctx
                .parent_value
                .downcast_ref::<Entry>()
                .expect("journal entry");
            let value = match name {
                "rpslPk" => FieldValue::value(entry.object.key.clone()),
                "source" => FieldValue::value(entry.object.source.clone()),
                "serialNrtm" => FieldValue::value(entry.serial),
                "operation" => FieldValue::value(entry.operation),
                "origin" => FieldValue::value(entry.origin),
                "objectClass" => FieldValue::value(entry.object.class.clone()),
                "objectText" => FieldValue::value(entry.object.text.clone()),
                "timestamp" => FieldValue::value(entry.timestamp.clone()),
                _ => unreachable!(),
            };
            FieldFuture::Value(Some(value))
        }));
    }
    object
}

struct Remaining(usize);
impl io::Write for Remaining {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0 = self
            .0
            .checked_sub(buf.len())
            .ok_or_else(|| io::Error::other("journal response limit"))?;
        Ok(buf.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

pub(super) fn bound_response(access: Option<&Access>, response: &mut async_graphql::Response) {
    if !access.is_some_and(|access| access.used.load(Ordering::Relaxed)) {
        return;
    }
    // All fields and aliases, including JSON escaping and any non-journal
    // siblings. Never send a partial history on any error or budget failure.
    if !response.errors.is_empty() {
        response.data = Value::Null;
    }
    if serde_json::to_writer(Remaining(MAX_RESPONSE_BYTES), &response).is_err() {
        *response = async_graphql::Response::from_errors(vec![server_query_error(
            QueryFailure::Limit,
            "Journal response exceeds resource limits.",
        )]);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        authoritative::Change,
        graphql::tests::{test_http_config, test_http_view, validator_snapshot},
    };
    use serde_json::{Value as Json, json};
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::TcpStream,
    };

    const QUERY: &str = r#"query { rpslObjects(rpslPk:["EO1-TEST"], sources:["TEST"]) {
        rpslPk journal { __typename rpslPk source serialNrtm operation origin objectClass objectText timestamp }
    } }"#;

    fn source() -> HashSet<String> {
        HashSet::from(["TEST".to_owned()])
    }

    fn access() -> Access {
        let mut req = HttpRequest::new(axum::body::Body::empty());
        req.extensions_mut().insert(ConnectInfo(
            "127.0.0.1:12345".parse::<SocketAddr>().unwrap(),
        ));
        Access::direct(&req, &Arc::new(source())).unwrap()
    }

    fn fixture() -> Result<(tempfile::TempDir, Arc<Store>)> {
        let dir = tempfile::tempdir()?;
        let store = Arc::new(Store::open(&dir.path().join("web.redb"))?);
        let parse = |text: &str| crate::rpsl::parse(text).map_err(anyhow::Error::msg);
        let password = "test journal";
        let hash = bcrypt::hash(password, 4)?;
        let mntner = parse(&format!(
            "mntner: TEST-MNT\nauth: BCRYPT-PW {hash}\nmnt-by: TEST-MNT\nsource: TEST\n"
        ))?;
        store.replace_authoritative_source("TEST", [Ok(mntner)], Some(100))?;
        for name in ["First Person", "Current Person"] {
            let person = parse(&format!(
                "person: {name}\naddress: Office\nphone: +1 555 0100\ne-mail: operator@example.net\nnic-hdl: EO1-TEST\nmnt-by: TEST-MNT\nsource: TEST\n"
            ))?;
            store.apply_authoritative(
                "TEST",
                vec![Change::Upsert(person)],
                &[password.to_owned()],
            )?;
        }
        let updated = parse(&format!(
            "mntner: TEST-MNT\nadmin-c: EO1-TEST\nupd-to: noc@example.net\nauth: BCRYPT-PW {hash}\nmnt-by: TEST-MNT\nsource: TEST\n"
        ))?;
        store.apply_authoritative(
            "TEST",
            vec![Change::Upsert(updated)],
            &[password.to_owned()],
        )?;
        Ok((dir, store))
    }

    #[test]
    fn journal_configuration_is_explicit_physical_and_private() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("irrd.toml");
        let load = |settings: &str| -> Result<crate::config::Config> {
            std::fs::write(
                &path,
                format!(
                    r#"database = "registry.redb"
sources = ["TEST", "OTHER", "MIRROR"]
authoritative_sources = ["TEST","OTHER"]
http_sources = ["TEST","MIRROR"]
source_aliases = {{ GROUP = ["TEST"] }}
listen = "127.0.0.1:0"
max_connections = 8
io_timeout_seconds = 2
max_snapshot_bytes = 4194304
{settings}"#
                ),
            )?;
            crate::config::Config::load(&path)
        };
        let enabled = "graphql_journal_sources = [\"TEST\"]";
        let local = "http_listen = \"[::1]:0\"";
        assert!(load(local)?.graphql_journal_sources.is_empty());
        assert_eq!(
            load(&format!("{local}\n{enabled}"))?.graphql_journal_sources,
            ["TEST"]
        );
        assert!(load(enabled).is_err());
        assert!(load(&format!("{local}\n{enabled}\nhttp_public_queries = true")).is_err());
        for invalid in [
            "\"OTHER\"",
            "\"MIRROR\"",
            "\"GROUP\"",
            "\"UNKNOWN\"",
            "\"test\"",
            "\"TEST\",\"TEST\"",
        ] {
            assert!(load(&format!("{local}\ngraphql_journal_sources = [{invalid}]")).is_err());
        }
        Ok(())
    }

    #[tokio::test]
    async fn journal_schema_history_order_and_credential_redaction_match_local_operations()
    -> Result<()> {
        let (_dir, store) = spawn_blocking(fixture).await??;
        let schema = make_schema(store.clone(), vec!["TEST".into()], source())?;
        let sdl = schema.sdl();
        assert_eq!(
            sdl.matches("journal: [RPSLJournalEntry]").count(),
            OBJECT_TYPES.len() + 1
        );
        let entry = sdl
            .split_once("type RPSLJournalEntry {")
            .unwrap()
            .1
            .split_once('}')
            .unwrap()
            .0;
        let fields = entry
            .lines()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .collect::<HashSet<_>>();
        assert_eq!(
            fields,
            HashSet::from([
                "rpslPk: String!",
                "source: String!",
                "serialNrtm: Int!",
                "operation: String!",
                "origin: String",
                "objectClass: String!",
                "objectText: String!",
                "timestamp: String!"
            ])
        );
        let response = schema.execute(Request::new(QUERY).data(access())).await;
        assert!(response.errors.is_empty(), "{:?}", response.errors);
        let data = response.data.into_json()?;
        let history = data["rpslObjects"][0]["journal"].as_array().unwrap();
        assert_eq!(history.len(), 2);
        for (index, row) in history.iter().enumerate() {
            assert_eq!(row["__typename"], "RPSLJournalEntry");
            assert_eq!(row["rpslPk"], "EO1-TEST");
            assert_eq!(row["source"], "TEST");
            assert_eq!(row["objectClass"], "person");
            assert_eq!(row["serialNrtm"], 102 + index);
            assert_eq!(row["origin"], "auth_change");
            assert_eq!(row["operation"], "add_or_update");
            assert!(
                row["objectText"]
                    .as_str()
                    .unwrap()
                    .contains(["First Person", "Current Person"][index])
            );
            assert!(row["timestamp"].as_str().unwrap().ends_with("+00:00"));
        }
        let response = schema
            .execute(
                Request::new(
                    r#"{rpslObjects(rpslPk:["TEST-MNT"]){
            ... on RPSLMntner { history:journal { text:objectText serialNrtm } }
        }}"#,
                )
                .data(access()),
            )
            .await;
        assert!(response.errors.is_empty(), "{:?}", response.errors);
        let result = response.data.into_json()?;
        let record = &result["rpslObjects"][0]["history"][0];
        assert_eq!(record["serialNrtm"], 104);
        let public = record["text"].as_str().unwrap();
        assert!(public.starts_with("mntner: TEST-MNT"));
        assert!(!public.contains("auth:") && !public.contains("BCRYPT-PW"));
        store.replace_authoritative_source("TEST", std::iter::empty(), None)?;
        let response = schema.execute(Request::new(QUERY).data(access())).await;
        assert!(response.errors.is_empty());
        assert_eq!(response.data.into_json()?, json!({"rpslObjects":[]}));
        Ok(())
    }

    #[tokio::test]
    async fn journal_denies_aliases_unauthorised_sources_and_status_overrides_without_partial_data()
    -> Result<()> {
        let (_dir, store) = spawn_blocking(fixture).await??;
        let schema = schema_builder(
            store,
            vec!["TEST".into(), "OTHER".into()],
            source(),
            lookup_slots(),
        )
        .data(SourceAliases::from([("GROUP".into(), vec!["TEST".into()])]))
        .finish()?;
        for request in [
            Request::new(QUERY),
            Request::new(QUERY.replace("sources:[\"TEST\"]", "sources:[\"GROUP\"]")).data(access()),
            Request::new(QUERY.replace("sources:[\"TEST\"]", "sources:[\"OTHER\"]")).data(access()),
            Request::new(QUERY.replace(", sources:[\"TEST\"]", "")).data(access()),
            Request::new(QUERY.replace(
                "sources:[\"TEST\"]",
                "sources:[\"TEST\"],rpkiStatus:[invalid]",
            ))
            .data(access()),
            Request::new(
                r#"query {
                good:rpslObjects(rpslPk:["EO1-TEST"],sources:["TEST"]){ journal {objectText} }
                bad:rpslObjects(rpslPk:["EO1-TEST"],sources:["GROUP"]){...History}
            } fragment History on RPSLObject { public:journal {objectText} }"#,
            )
            .data(access()),
        ] {
            let response = schema.execute(request).await;
            assert_eq!(response.data, Value::Null);
            assert!(
                response
                    .errors
                    .iter()
                    .any(|e| query_failure(e) == Some(QueryFailure::Journal)),
                "{:?}",
                response.errors
            );
            assert!(!serde_json::to_string(&response)?.contains("First Person"));
        }
        Ok(())
    }

    #[tokio::test]
    async fn journal_observes_current_route_visibility_and_final_json_byte_limit() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let store = Arc::new(
            Store::open(&dir.path().join("filter.redb"))?
                .with_rpki(true)
                .with_rpki_filter(true),
        );
        let route = crate::rpsl::parse("route: 192.0.2.0/24\norigin: AS64496\nsource: TEST")
            .map_err(anyhow::Error::msg)?;
        let bulk = crate::rpsl::parse_snapshot(&format!(
            "aut-num: AS64496\nremarks: {}\nsource: TEST",
            "a".repeat(MAX_RESPONSE_BYTES / 2)
        ))
        .map_err(anyhow::Error::msg)?;
        store.replace_authoritative_source("TEST", [Ok(route), Ok(bulk)], None)?;
        let schema = make_schema(store.clone(), vec!["TEST".into()], source())?;
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)?
            .as_secs();
        let query = QUERY.replace("EO1-TEST", "192.0.2.0/24AS64496");
        store.publish_rpki(Some(validator_snapshot(dir.path(), 64497, now)?));
        let response = schema
            .execute(Request::new(query.clone()).data(access()))
            .await;
        assert!(response.errors.is_empty());
        assert_eq!(response.data.into_json()?, json!({"rpslObjects":[]}));
        store.publish_rpki(Some(validator_snapshot(dir.path(), 64496, now)?));
        let response = schema
            .execute(Request::new(query.clone()).data(access()))
            .await;
        assert!(response.errors.is_empty());
        assert_eq!(
            response.data.into_json()?["rpslObjects"][0]["journal"],
            json!([])
        );
        store.publish_rpki(None);
        let response = schema.execute(Request::new(query).data(access())).await;
        assert_eq!(response.data, Value::Null);
        assert!(
            response
                .errors
                .iter()
                .any(|e| query_failure(e) == Some(QueryFailure::RpkiUnavailable))
        );
        let response = schema
            .execute(
                Request::new(
                    r#"{rpslObjects(rpslPk:["AS64496"]){
            a:objectText b:objectText journal{serialNrtm}
        }}"#,
                )
                .data(access()),
            )
            .await;
        assert_eq!(response.data, Value::Null);
        assert!(
            response
                .errors
                .iter()
                .any(|e| query_failure(e) == Some(QueryFailure::Limit))
        );
        Ok(())
    }

    #[tokio::test]
    async fn journal_requires_direct_loopback_and_rejects_proxy_headers_on_http() -> Result<()> {
        for resident in [false, true] {
            journal_requires_direct_loopback_and_rejects_proxy_headers_on_http_with(resident)
                .await?;
        }
        Ok(())
    }

    async fn journal_requires_direct_loopback_and_rejects_proxy_headers_on_http_with(
        resident: bool,
    ) -> Result<()> {
        let mut req = HttpRequest::new(axum::body::Body::empty());
        let allowed = Arc::new(source());
        assert!(Access::direct(&req, &allowed).is_none());
        req.extensions_mut()
            .insert(ConnectInfo("192.0.2.1:1000".parse::<SocketAddr>()?));
        assert!(Access::direct(&req, &allowed).is_none());

        let (_dir, store) = spawn_blocking(fixture).await??;
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let mut config = test_http_config(addr, None);
        config.resident_lookups = resident;
        config.authoritative_sources = source();
        config.journal_sources = vec!["TEST".into()];
        let (stop, stopped) = tokio::sync::oneshot::channel();
        let task = tokio::spawn(serve(
            listener,
            store,
            (config, test_http_view()),
            async move {
                let _ = stopped.await;
            },
        ));
        for header in [
            "",
            "Forwarded: for=127.0.0.1\r\n",
            "X-Forwarded-For: 127.0.0.1\r\n",
            "X-Forwarded-Proto: https\r\n",
            "X-RIRRD-Client: 127.0.0.1\r\n",
            "Via: gateway\r\n",
            "X-Real-IP: 127.0.0.1\r\n",
        ] {
            let body = json!({"query":QUERY}).to_string();
            let mut stream = TcpStream::connect(addr).await?;
            let request = format!(
                "POST /graphql HTTP/1.1\r\nHost: localhost\r\n{header}Connection: close\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            );
            stream.write_all(request.as_bytes()).await?;
            let mut reply = String::new();
            tokio::time::timeout(Duration::from_secs(5), stream.read_to_string(&mut reply))
                .await??;
            assert!(reply.starts_with("HTTP/1.1 200 "), "{reply}");
            let response: Json = serde_json::from_str(reply.split_once("\r\n\r\n").unwrap().1)?;
            if header.is_empty() {
                assert_eq!(
                    response["data"]["rpslObjects"][0]["journal"][0]["serialNrtm"], 102,
                    "{response}"
                );
            } else {
                assert_eq!(response["data"], Json::Null);
                assert_eq!(
                    response["errors"][0]["extensions"]["code"],
                    "RIRRD_JOURNAL_DENIED"
                );
                assert!(!reply.contains("First Person"));
            }
        }
        stop.send(()).unwrap();
        task.await??;
        Ok(())
    }
}
