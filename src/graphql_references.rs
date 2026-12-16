//! Bounded GraphQL references. All descendants read the root request's view.
use super::*;

const MAX_LOOKUPS: usize = 64;
const MAX_KEYS: usize = 1024;
const MAX_KEYS_PER_FIELD: usize = 256;
const MAX_OBJECTS: usize = 256;
const MAX_ROOTS: usize = 512;
const MAX_ROOT_BYTES: usize = 4 * crate::storage::MAX_QUERY_OBJECT_BYTES;

#[derive(Default)]
pub(super) struct Budget {
    roots: AtomicUsize,
    root_bytes: AtomicUsize,
    lookups: AtomicUsize,
    keys: AtomicUsize,
    rows: AtomicUsize,
    bytes: AtomicUsize,
}

impl Budget {
    pub(super) fn charge_roots(&self, rows: &[Object], copies: usize) -> Result<()> {
        charge(&self.roots, rows.len(), MAX_ROOTS)?;
        charge(&self.root_bytes, size(rows, copies), MAX_ROOT_BYTES)
    }
}

// Store reads are already bounded to 2 MiB. Repeated aliases of objectText
// add a full copy to the response and must also use the request allowance.
fn size(rows: &[Object], copies: usize) -> usize {
    rows.iter()
        .map(|r| r.key.len() + r.class.len() + r.source.len() + copies * r.text.len())
        .sum()
}

pub(super) fn copies(ctx: &ResolverContext<'_>) -> usize {
    ctx.field()
        .selection_set()
        .filter(|field| field.name() == "objectText")
        .count()
        .max(1)
}

fn charge(counter: &AtomicUsize, amount: usize, limit: usize) -> Result<()> {
    counter
        .try_update(Ordering::Relaxed, Ordering::Relaxed, |n| {
            n.checked_add(amount).filter(|&used| used <= limit)
        })
        .map_err(|_| crate::storage::QueryMaterializationLimit)?;
    Ok(())
}

#[derive(Clone, Copy)]
pub(super) struct Reference {
    pub attribute: &'static str,
    pub target: &'static str,
    pub classes: &'static [&'static str],
    pub sticky: bool,
}

impl Reference {
    pub(super) const fn maintainer(attribute: &'static str) -> Self {
        Self {
            attribute,
            target: "RPSLMntner",
            classes: &["mntner"],
            sticky: true,
        }
    }
    pub(super) const fn contact(attribute: &'static str) -> Self {
        Self {
            attribute,
            target: "RPSLContactUnion",
            classes: &["person", "role"],
            sticky: true,
        }
    }
    pub(super) fn set(attribute: &'static str, class: &'static str) -> Self {
        let (target, classes): (&str, &[&str]) = match class {
            "as-set" => ("RPSLAsSet", &["as-set"]),
            "rtr-set" => ("RPSLRtrSet", &["rtr-set"]),
            "route-set" => ("RPSLRouteSet", &["route-set"]),
            _ => unreachable!("unknown relationship class"),
        };
        Self {
            attribute,
            target,
            classes,
            sticky: attribute == "member-of",
        }
    }

    pub(super) fn field(self, name: impl Into<String>) -> Field {
        Field::new(name, TypeRef::named_nn_list(self.target), move |ctx| {
            FieldFuture::new(self.resolve(ctx))
        })
    }

    async fn resolve(
        self,
        ctx: ResolverContext<'_>,
    ) -> async_graphql::Result<Option<FieldValue<'_>>> {
        let parent = ctx.parent_value.try_downcast_ref::<VisibleObject>()?;
        let lookup = ctx.data::<Lookup>()?;
        let budget = ctx
            .data_unchecked::<Arc<PrefixListCache>>()
            .2
            .get_or_init(Default::default)
            .clone();
        let copies = copies(&ctx);
        let sources = if self.sticky {
            vec![parent.object.source.clone()]
        } else {
            // Set members may cross sources, never the HTTP source boundary.
            lookup.sources.to_vec()
        };
        let mut keys = Vec::new();
        let mut seen = HashSet::new();
        for key in parent
            .values(self.attribute)
            .flat_map(|v| v.split(','))
            .map(str::trim)
            .filter(|key| !key.is_empty())
        {
            if key.len() > MAX_FILTER_BYTES {
                return Err(query_error(QueryFailure::Limit, "Reference key too long."));
            }
            let canonical = key.to_uppercase();
            if seen.insert(canonical.clone()) {
                if keys.len() >= MAX_KEYS_PER_FIELD {
                    return Err(query_error(QueryFailure::Limit, "Too many reference keys."));
                }
                keys.push(canonical);
            }
        }
        if keys.is_empty() {
            return Ok(Some(FieldValue::list(Vec::<FieldValue<'_>>::new())));
        }
        let rows = lookup
            .run(
                ctx.data::<QueryView>()?.clone(),
                ctx.data_opt::<crate::storage::QueryControl>().cloned(),
                move |store| {
                    charge(&budget.lookups, 1, MAX_LOOKUPS)?;
                    charge(&budget.keys, keys.len(), MAX_KEYS)?;
                    let classes = self
                        .classes
                        .iter()
                        .map(|&s| s.to_owned())
                        .collect::<Vec<_>>();
                    let records =
                        store.exact_objects(&keys, &sources, &classes, MAX_OBJECTS + 1)?;
                    charge(&budget.rows, records.len(), MAX_OBJECTS)?;
                    charge(
                        &budget.bytes,
                        size(&records, copies),
                        crate::storage::MAX_QUERY_OBJECT_BYTES,
                    )?;
                    Ok(records)
                },
            )
            .await?;
        let children = rows
            .into_iter()
            .map(|record| {
                let name =
                    type_name(&record.class).ok_or_else(|| Error::new("Unknown stored class."))?;
                let value = FieldValue::owned_any(VisibleObject::new(record));
                Ok(if self.target == "RPSLContactUnion" {
                    value.with_type(name)
                } else {
                    value
                })
            })
            .collect::<async_graphql::Result<Vec<_>>>()?;
        Ok(Some(FieldValue::list(children)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn record(text: &str) -> Result<Object> {
        crate::rpsl::parse(text).map_err(anyhow::Error::msg)
    }

    #[tokio::test]
    async fn contact_union_sticky_links_and_weak_set_members_respect_visibility() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let store = Arc::new(Store::open(&dir.path().join("references.redb"))?);
        store.replace_source("FIRST", [
            record("aut-num: AS64496\nadmin-c: A1, A2, A3\ntech-c: A3\nmnt-by: LOCAL\nsource: FIRST")?,
            record("person: First\nnic-hdl: A1\nsource: FIRST")?,
            record("role: Operations\nnic-hdl: A2\nsource: FIRST")?,
            record("mntner: LOCAL\nauth: BCRYPT-PW secret\n+ folded-secret\nsource: FIRST")?,
            record("as-set: AS-ROOT\nmembers: AS64496,AS-CHILD,AS-MISSING,AS-CHILD\nsource: FIRST")?,
        ].map(Ok))?;
        for source in ["SECOND", "PRIVATE"] {
            store.replace_source(
                source,
                [
                    record(&format!(
                        "person: Wrong source\nnic-hdl: A3\nsource: {source}"
                    ))?,
                    record(&format!(
                        "as-set: AS-CHILD\nmembers: AS64500\nsource: {source}"
                    ))?,
                ]
                .map(Ok),
            )?;
        }
        let schema = make_schema(
            store,
            vec!["FIRST".to_owned(), "SECOND".to_owned()],
            HashSet::new(),
        )?;
        let response = schema
            .execute(
                r#"{
            a:rpslObjects(rpslPk:"AS64496",sources:"FIRST"){
                mntByObjs{auth objectText}
                ...on RPSLAutNum{
                    adminCObjs{__typename ...on RPSLContact{nicHdl}}
                    techCObjs{__typename}
                }
            }
            b:rpslObjects(rpslPk:"AS-ROOT",sources:"FIRST"){
                ...on RPSLAsSet{membersObjs{source rpslPk members}}
            }
        }"#,
            )
            .await;
        assert!(response.errors.is_empty(), "{:?}", response.errors);
        let data = response.data.into_json()?;
        assert_eq!(
            data["a"][0]["adminCObjs"],
            json!([
                {"__typename":"RPSLPerson","nicHdl":"A1"},
                {"__typename":"RPSLRole","nicHdl":"A2"}
            ])
        );
        assert_eq!(data["a"][0]["techCObjs"], json!([]));
        assert_eq!(
            data["a"][0]["mntByObjs"][0]["auth"],
            json!(["BCRYPT-PW DummyValue  # Filtered for security"])
        );
        assert!(!data.to_string().contains("secret"));
        assert_eq!(
            data["b"][0]["membersObjs"],
            json!([{"source":"SECOND","rpslPk":"AS-CHILD","members":["AS64500"]}])
        );
        Ok(())
    }

    #[tokio::test]
    async fn oversized_reference_queries_fail_whole_and_release_the_budget() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let store = Arc::new(Store::open(&dir.path().join("limits.redb"))?);
        let children = (0..=MAX_KEYS_PER_FIELD)
            .map(|i| format!("AS-CHILD{i}"))
            .collect::<Vec<_>>()
            .join(",");
        store.replace_source(
            "TEST",
            [
                record(&format!(
                    "as-set: AS-LARGE\nmembers: {children}\nsource: TEST"
                ))?,
                record("as-set: AS-SMALL\nmembers: AS-SMALL\nsource: TEST")?,
            ]
            .map(Ok),
        )?;
        let schema = make_schema(store, vec!["TEST".to_owned()], HashSet::new())?;
        let response = schema
            .execute(
                r#"{
          a:rpslObjects(rpslPk:"AS-SMALL"){rpslPk}
          b:rpslObjects(rpslPk:"AS-LARGE"){...on RPSLAsSet{membersObjs{rpslPk}}}
        }"#,
            )
            .await;
        assert_eq!(response.data, Value::Null);
        assert!(
            response
                .errors
                .iter()
                .any(|e| query_failure(e) == Some(QueryFailure::Limit))
        );
        let response = schema
            .execute(
                r#"{
          rpslObjects(rpslPk:"AS-SMALL"){...on RPSLAsSet{membersObjs{membersObjs{rpslPk}}}}
        }"#,
            )
            .await;
        assert!(response.errors.is_empty(), "{:?}", response.errors);
        assert_eq!(
            response.data.into_json()?["rpslObjects"][0]["membersObjs"][0]["membersObjs"][0]["rpslPk"],
            "AS-SMALL"
        );
        Ok(())
    }
}
