//! Bounds on a GraphQL document, applied before the library validates it.
//!
//! The library enforces its complexity limit only after every validation rule
//! has run, walks repeated fragments without a budget, and parses nested
//! values by recursion. A document of a few kilobytes could therefore exhaust
//! memory, occupy a worker for good, or overflow a thread's stack. The bounds
//! leave room for any query the later limits accept, short of one that repeats
//! `__typename`, variables, operations or schema lists far beyond practical use.
use std::collections::{HashMap, HashSet};

use async_graphql::{
    ServerError, ServerResult, Value, Variables,
    parser::types::{BaseType, Field, Selection, SelectionSet},
};

use super::{MAX_COMPLEXITY, MAX_RECURSION, QueryDocument, Stage, leave_io_task};

/// Open brackets, braces and parentheses at any point of the source text. A
/// valid query nests at most `MAX_RECURSION` selections and one list.
const MAX_NESTING: usize = 64;
/// Bytes in one name. An alias is written once but repeated in every row.
const MAX_NAME_BYTES: usize = 128;
/// Variables declared or used in the source text.
const MAX_VARIABLES: usize = 128;
/// Operations in one document. Only one of them can run.
const MAX_OPERATIONS: usize = 16;
/// Values that validation could copy, as it clones a variable at every use.
const MAX_COPIED_VALUES: usize = 128 * 1024;
/// Selections of a document, counting a fragment at every use. The complexity
/// limit skips `__typename`, which costs as much as another field per row.
const MAX_SELECTIONS: usize = 96;
/// Selections written in a document, including fragments nothing uses.
const MAX_WRITTEN: usize = 256;
/// Lists of types or fields inside each other in an introspection query. Each
/// level multiplies the reply by the size of the schema.
const MAX_INTROSPECTION_LISTS: usize = 2;
/// Selections visited while looking for conflicting fields.
const MAX_STEPS: usize = 64 * 1024;
/// Reports the overlapping-fields rule could format for one document. Each
/// can quote a name as long as the document.
const MAX_CONFLICTS: usize = 512;
/// Validation errors returned for one request.
const MAX_ERRORS: usize = 100;

const TOO_COMPLEX: &str = "Query is too complex.";

fn refuse(message: &str) -> ServerError {
    ServerError::new(message, None)
}

/// Runs on the unparsed text, because the parser itself recurses. Returns the
/// number of variables declared or used anywhere in the document.
pub(super) fn check_text(query: &str) -> ServerResult<usize> {
    let bytes = query.as_bytes();
    let (mut at, mut depth, mut variables) = (0, 0_usize, 0);
    while let Some(byte) = bytes.get(at) {
        match byte {
            b'#' => {
                while bytes.get(at).is_some_and(|b| !matches!(b, b'\n' | b'\r')) {
                    at += 1;
                }
                continue;
            }
            b'"' => {
                let Some(end) = string_end(bytes, at) else {
                    // The parser cannot get past an unterminated string.
                    return Ok(variables);
                };
                at = end;
                continue;
            }
            b'{' | b'[' | b'(' => {
                depth += 1;
                if depth > MAX_NESTING {
                    return Err(refuse("Query is nested too deep."));
                }
            }
            b'}' | b']' | b')' => depth = depth.saturating_sub(1),
            b'$' => {
                variables += 1;
                if variables > MAX_VARIABLES {
                    return Err(refuse("Query uses too many variables."));
                }
            }
            b'_' | b'0'..=b'9' | b'A'..=b'Z' | b'a'..=b'z' => {
                let rest = &bytes[at..];
                let name = rest
                    .iter()
                    .take_while(|b| b.is_ascii_alphanumeric() || **b == b'_');
                let length = name.count();
                if length > MAX_NAME_BYTES {
                    return Err(refuse("Query has a name that is too long."));
                }
                at += length;
                continue;
            }
            _ => {}
        }
        at += 1;
    }
    Ok(variables)
}

/// Validation reports a misused variable once per operation that reaches it,
/// and copies the value of a variable, or its default, at every use. Request
/// variables are not part of a cached document, so this runs for each request.
pub(super) fn check_variables(
    document: &QueryDocument,
    uses: usize,
    variables: &Variables,
    is_type: impl Fn(&str) -> bool,
) -> ServerResult<()> {
    /// Values in a tree, counting a long string as several.
    fn size(value: &Value) -> usize {
        1 + match value {
            Value::String(text) => text.len() / 64,
            Value::List(items) => items.iter().map(size).sum(),
            Value::Object(fields) => fields.iter().map(|(k, v)| k.len() / 64 + size(v)).sum(),
            _ => 0,
        }
    }
    if document.operations.iter().count() > MAX_OPERATIONS {
        return Err(refuse("Query has too many operations."));
    }
    // The library panics on a default value for a list of an unknown type.
    for (_, operation) in document.operations.iter() {
        for definition in &operation.node.variable_definitions {
            let mut base = &definition.node.var_type.node.base;
            while let BaseType::List(item) = base {
                base = &item.base;
            }
            if let BaseType::Named(name) = base
                && !is_type(name)
            {
                return Err(ServerError::new(
                    format!("Unknown type \"{name}\""),
                    Some(definition.pos),
                ));
            }
        }
    }
    let given: usize = variables.values().map(size).sum();
    let defaults: usize = document
        .operations
        .iter()
        .flat_map(|(_, operation)| &operation.node.variable_definitions)
        .filter_map(|definition| definition.node.default_value.as_ref())
        .map(|value| size(&value.node))
        .sum();
    if uses * (given + defaults) > MAX_COPIED_VALUES {
        return Err(refuse("Query repeats large variables too often."));
    }
    Ok(())
}

/// The position after the string starting at `at`, as the grammar reads it.
fn string_end(bytes: &[u8], at: usize) -> Option<usize> {
    if bytes[at..].starts_with(b"\"\"\"") {
        let mut end = at + 3;
        while end < bytes.len() {
            if bytes[end..].starts_with(b"\\\"\"\"") {
                end += 4;
            } else if bytes[end..].starts_with(b"\"\"\"") {
                return Some(end + 3);
            } else {
                end += 1;
            }
        }
        // Without an end this is an empty string followed by another one.
    }
    let mut end = at + 1;
    loop {
        match bytes.get(end)? {
            b'"' => return Some(end + 1),
            b'\n' | b'\r' => return None,
            b'\\' => end += 2,
            _ => end += 1,
        }
    }
}

/// The library follows every use of a fragment to check the recursion limit,
/// so a few fragments can stand for billions of selections. Runs before that
/// check, which then reports recursion that is merely too deep.
pub(super) fn check_expansion(document: &QueryDocument) -> ServerResult<()> {
    count_fields(document).map(drop)
}

/// The library's own complexity: every field except `__typename`.
fn count_fields(document: &QueryDocument) -> ServerResult<usize> {
    fn walk(
        document: &QueryDocument,
        set: &SelectionSet,
        level: usize,
        lists: Option<usize>,
        left: &mut usize,
    ) -> ServerResult<usize> {
        let mut fields = 0;
        for item in &set.items {
            *left = left.checked_sub(1).ok_or_else(|| refuse(TOO_COMPLEX))?;
            let (child, counted, lists) = match &item.node {
                Selection::Field(field) => {
                    let name = field.node.name.node.as_str();
                    // Counts only inside `__schema` and `__type`.
                    let lists = match (name, lists) {
                        ("__schema" | "__type", None) => Some(0),
                        (
                            "types" | "fields" | "possibleTypes" | "interfaces" | "inputFields",
                            Some(outer),
                        ) => Some(outer + 1),
                        _ => lists,
                    };
                    if lists > Some(MAX_INTROSPECTION_LISTS) {
                        return Err(refuse("Introspection is nested too deep."));
                    }
                    let counted = name != "__typename";
                    fields += usize::from(counted);
                    (&field.node.selection_set.node, counted, lists)
                }
                Selection::InlineFragment(inline) => (&inline.node.selection_set.node, true, lists),
                Selection::FragmentSpread(spread) => {
                    match document.fragments.get(&spread.node.fragment_name.node) {
                        Some(fragment) => (&fragment.node.selection_set.node, true, lists),
                        None => continue,
                    }
                }
            };
            // Anything deeper has already failed, or is about to fail, the
            // recursion limit. This also ends cyclic fragments.
            if level < MAX_RECURSION {
                let below = walk(document, child, level + 1, lists, left)?;
                fields += if counted { below } else { 0 };
            }
        }
        Ok(fields)
    }
    let mut left = MAX_SELECTIONS;
    let mut fields = 0;
    for (_, operation) in document.operations.iter() {
        let set = &operation.node.selection_set.node;
        fields += walk(document, set, 0, None, &mut left)?;
    }
    Ok(fields)
}

/// Selections as written, whether or not an operation reaches them.
fn written(set: &SelectionSet) -> usize {
    let below = set.items.iter().map(|item| match &item.node {
        Selection::Field(field) => written(&field.node.selection_set.node),
        Selection::InlineFragment(inline) => written(&inline.node.selection_set.node),
        Selection::FragmentSpread(_) => 0,
    });
    set.items.len() + below.sum::<usize>()
}

/// Runs after the recursion limit and before validation.
pub(super) fn check_document(document: &QueryDocument) -> ServerResult<()> {
    if count_fields(document)? > MAX_COMPLEXITY {
        return Err(refuse(TOO_COMPLEX));
    }
    let mut overlap = Overlap {
        document,
        steps: MAX_STEPS,
        conflicts: 0,
    };
    let operations = document.operations.iter();
    let operations = operations.map(|(_, o)| &o.node.selection_set);
    let fragments = document.fragments.values().map(|f| &f.node.selection_set);
    let sets: Vec<_> = operations.chain(fragments).collect();
    if sets.iter().map(|set| written(&set.node)).sum::<usize>() > MAX_WRITTEN {
        return Err(refuse(TOO_COMPLEX));
    }
    for set in sets {
        overlap
            .check(&set.node)
            .ok_or_else(|| refuse("Query has too many conflicting fields."))?;
    }
    Ok(())
}

/// Counts what the overlapping-fields rule would report without formatting
/// it. The rule restarts at every nested selection set, so inline fragments
/// repeat each report once per level.
struct Overlap<'a> {
    document: &'a QueryDocument,
    steps: usize,
    conflicts: usize,
}

type Outputs<'a> = HashMap<(Option<&'a str>, &'a str), &'a Field>;

impl<'a> Overlap<'a> {
    fn check(&mut self, set: &'a SelectionSet) -> Option<()> {
        self.merge(None, set, &mut HashMap::new(), &mut HashSet::new())?;
        for item in &set.items {
            match &item.node {
                Selection::Field(field) if field.node.name.node != "__typename" => {
                    self.check(&field.node.selection_set.node)?;
                }
                Selection::InlineFragment(inline) => {
                    self.check(&inline.node.selection_set.node)?;
                }
                _ => {}
            }
        }
        Some(())
    }

    fn merge(
        &mut self,
        on: Option<&'a str>,
        set: &'a SelectionSet,
        outputs: &mut Outputs<'a>,
        seen: &mut HashSet<&'a str>,
    ) -> Option<()> {
        for item in &set.items {
            self.steps = self.steps.checked_sub(1)?;
            match &item.node {
                Selection::Field(field) => {
                    let field = &field.node;
                    let key = (on, field.response_key().node.as_str());
                    let Some(first) = outputs.get(&key) else {
                        outputs.insert(key, field);
                        continue;
                    };
                    self.conflicts += first.arguments.len()
                        + usize::from(first.name.node != field.name.node)
                        + usize::from(first.arguments.len() != field.arguments.len());
                    if self.conflicts > MAX_CONFLICTS {
                        return None;
                    }
                }
                Selection::InlineFragment(inline) => {
                    let on = inline.node.type_condition.as_ref();
                    let on = on.map(|condition| condition.node.on.node.as_str());
                    self.merge(on, &inline.node.selection_set.node, outputs, seen)?;
                }
                Selection::FragmentSpread(spread) => {
                    let name = spread.node.fragment_name.node.as_str();
                    if let Some(fragment) = self.document.fragments.get(name)
                        && seen.insert(name)
                    {
                        let on = Some(fragment.node.type_condition.node.on.node.as_str());
                        self.merge(on, &fragment.node.selection_set.node, outputs, seen)?;
                    }
                }
            }
        }
        Some(())
    }
}

/// Keep an I/O task only for documents whose validation is cheap. Validation
/// cost grows with fields times arguments, once more for each level of inline
/// fragments, and copies a variable's default value at every use.
pub(super) async fn leave_unless_small(document: &QueryDocument) {
    if super::STAGE.get() == Stage::Resident && !small(document) {
        leave_io_task().await;
    }
}

pub(super) fn small(document: &QueryDocument) -> bool {
    const MAX_ARGUMENTS: usize = 8;
    const MAX_INLINE: usize = 2;
    fn walk(set: &SelectionSet, inline: usize, fields: &mut usize) -> bool {
        set.items.iter().all(|item| match &item.node {
            Selection::Field(field) => {
                *fields += 1;
                *fields <= MAX_COMPLEXITY
                    && field.node.arguments.len() <= MAX_ARGUMENTS
                    && walk(&field.node.selection_set.node, inline, fields)
            }
            Selection::InlineFragment(fragment) => {
                inline < MAX_INLINE && walk(&fragment.node.selection_set.node, inline + 1, fields)
            }
            Selection::FragmentSpread(_) => false,
        })
    }
    let mut fields = 0;
    document.fragments.is_empty()
        && document.operations.iter().all(|(_, operation)| {
            operation.node.variable_definitions.is_empty()
                && walk(&operation.node.selection_set.node, 0, &mut fields)
        })
}

/// A rejected document can carry one error for almost every byte. Partial
/// results keep all of their errors, which the complexity limit bounds.
pub(super) fn cap_errors(response: &mut async_graphql::Response) {
    if response.data == async_graphql::Value::Null {
        response.errors.truncate(MAX_ERRORS);
    }
}

#[cfg(test)]
mod tests {
    use std::{
        future::Future,
        sync::{Arc, Mutex},
        task::Poll,
    };

    use anyhow::{Context, Result};
    use async_graphql::{
        Request,
        extensions::{Extension, ExtensionContext, ExtensionFactory, NextExecute, NextValidation},
        parser::parse_query,
    };
    use serde_json::Value as Json;

    use super::*;
    use crate::{
        graphql::{
            lookup_slots, schema_builder,
            tests::{http_mode, http_pipelined, http_reply},
        },
        storage::Store,
    };

    /// 1 KiB that makes the library format hundreds of thousands of errors.
    fn conflicts(length: usize, levels: usize) -> String {
        let mut query = format!("{{{}a(", "...{".repeat(levels));
        while query.len() < length / 2 {
            query.push_str("a:1 ");
        }
        query.push(')');
        while query.len() + levels + 3 <= length {
            query.push_str("a ");
        }
        query + &"}".repeat(levels + 1)
    }

    fn fan_out(uses: usize) -> String {
        let mut query = String::from("{...f0}");
        for level in 0..10 {
            let next = format!("...f{} ", level + 1).repeat(uses);
            query += &format!("fragment f{level} on Query{{{next}}}");
        }
        query + "fragment f10 on Query{__typename}"
    }

    type Stages = Arc<Mutex<Vec<(&'static str, Stage)>>>;
    #[derive(Clone, Default)]
    struct Recorder(Stages);
    impl Recorder {
        fn note(&self, step: &'static str) {
            self.0
                .lock()
                .unwrap()
                .push((step, crate::graphql::STAGE.get()));
        }
        fn take(&self) -> Vec<(&'static str, Stage)> {
            std::mem::take(&mut self.0.lock().unwrap())
        }
    }
    impl ExtensionFactory for Recorder {
        fn create(&self) -> Arc<dyn Extension> {
            Arc::new(self.clone())
        }
    }
    #[async_graphql::async_trait::async_trait]
    impl Extension for Recorder {
        async fn prepare_request(
            &self,
            ctx: &ExtensionContext<'_>,
            request: Request,
            next: async_graphql::extensions::NextPrepareRequest<'_>,
        ) -> ServerResult<Request> {
            self.note("start");
            next.run(ctx, request).await
        }
        async fn validation(
            &self,
            ctx: &ExtensionContext<'_>,
            next: NextValidation<'_>,
        ) -> Result<async_graphql::ValidationResult, Vec<ServerError>> {
            self.note("validate");
            next.run(ctx).await
        }
        async fn execute(
            &self,
            ctx: &ExtensionContext<'_>,
            operation: Option<&str>,
            next: NextExecute<'_>,
        ) -> async_graphql::Response {
            let response = next.run(ctx, operation).await;
            self.note("done");
            response
        }
    }

    fn fixture() -> Result<(
        tempfile::TempDir,
        Arc<Store>,
        async_graphql::dynamic::Schema,
        Recorder,
    )> {
        let directory = tempfile::tempdir()?;
        let store = Arc::new(Store::open_compact(&directory.path().join("limits.redb"))?);
        let mut texts: Vec<_> = (64496..64504)
            .map(|asn| {
                format!(
                    "aut-num: AS{asn}\nas-name: N{asn}\nremarks: one # note\nremarks: \"two\"\n\
                     admin-c: A1, a2\nmnt-by: M1-MNT\nsource: TEST\n"
                )
            })
            .collect();
        texts.extend(
            [
                "mntner: M1-MNT\nauth: BCRYPT-PW $2a$secret\nauth: MD5-PW $1$hash\n+ more-secret\nsource: TEST\n",
                "route: 192.0.2.0/24\norigin: AS64496\nmnt-by: M1-MNT\nsource: TEST\n",
                "route: 198.51.100.0/24\norigin: AS64497\nsource: TEST\n",
                "as-set: AS-SHORT\nmembers: A\nsource: TEST\n",
            ]
            .map(str::to_owned),
        );
        // 1,800 values in under 4 KiB.
        texts.push(format!(
            "as-set: AS-MANY\nmembers: {}A\nsource: TEST\n",
            "A,".repeat(1_799)
        ));
        let rows = texts
            .iter()
            .map(|text| crate::rpsl::parse(text).map_err(anyhow::Error::msg));
        store.replace_source("TEST", rows)?;
        let recorder = Recorder::default();
        let schema = schema_builder(
            store.clone(),
            vec!["TEST".into()],
            HashSet::new(),
            lookup_slots(),
        )
        .extension(recorder.clone())
        .finish()?;
        Ok((directory, store, schema, recorder))
    }

    const PLAIN: &str =
        r#"{rpslObjects(rpslPk:["AS64496"],objectClass:["aut-num"]){rpslPk objectText}}"#;

    #[test]
    fn by_default_nothing_runs_before_a_query_worker_is_free() -> Result<()> {
        let (_directory, _store, schema, recorder) = fixture()?;
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .max_blocking_threads(1)
            .enable_all()
            .build()?;
        runtime.block_on(async {
            for query in [PLAIN.into(), conflicts(1024, 9), "{malformed".into()] {
                // Warm the pages, so that only the setting decides.
                http_mode(&schema, Request::new(PLAIN), false).await?;
                recorder.take();
                let (release, hold) = std::sync::mpsc::channel::<()>();
                let (entered, ready) = tokio::sync::oneshot::channel();
                let busy = tokio::task::spawn_blocking(move || {
                    let _ = entered.send(());
                    let _ = hold.recv();
                });
                ready.await?;
                let mut reply = std::pin::pin!(http_mode(&schema, Request::new(&query), false));
                let first = std::future::poll_fn(|cx| Poll::Ready(reply.as_mut().poll(cx))).await;
                assert!(first.is_pending(), "{query}");
                assert_eq!(recorder.take(), [], "{query}");
                release.send(())?;
                reply.await?;
                let steps = recorder.take();
                assert_eq!(steps[0], ("start", Stage::Worker), "{query}");
                assert!(steps.iter().all(|step| step.1 == Stage::Worker), "{query}");
                busy.await?;
            }
            Ok(())
        })
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn only_small_documents_are_validated_on_an_io_task() -> Result<()> {
        let (_directory, store, schema, recorder) = fixture()?;
        let list = |key: &str| {
            format!(
                r#"{{rpslObjects(rpslPk:["{key}"],objectClass:["as-set"]){{... on RPSLAsSet{{members}}}}}}"#
            )
        };
        let arguments = "a:1 ".repeat(20);
        let cases = [
            (PLAIN.into(), Stage::Resident, Stage::Resident),
            (list("AS-SHORT"), Stage::Resident, Stage::Resident),
            // Small to validate, but not to render.
            (list("AS-MANY"), Stage::Resident, Stage::Worker),
            (
                format!("{{rpslObjects({arguments}){{source}} rpslObjects{{source}}}}"),
                Stage::Worker,
                Stage::Worker,
            ),
            (
                r#"query($k:[String!]=["AS64496"]){rpslObjects(rpslPk:$k){source}}"#.into(),
                Stage::Worker,
                Stage::Worker,
            ),
            (
                "{...{...{...{__typename}}}}".into(),
                Stage::Worker,
                Stage::Worker,
            ),
        ];
        for (query, validated, done) in cases {
            http_mode(&schema, Request::new(&query), true).await?;
            let view = store.public_query_view()?;
            let _pages = [
                view.pin_exact_for_test(("TEST", "aut-num", "AS64496"))?,
                view.pin_exact_for_test(("TEST", "as-set", "AS-MANY"))?,
            ];
            // The first request may have been cold. The second is cached.
            for _ in 0..2 {
                recorder.take();
                http_mode(&schema, Request::new(&query), true).await?;
                let steps = recorder.take();
                let step = |name| steps.iter().find(|step| step.0 == name).map(|step| step.1);
                assert_eq!(step("start"), Some(Stage::Resident), "{query}");
                assert_eq!(step("validate"), Some(validated), "{query}");
                assert_eq!(step("done").unwrap_or(done), done, "{query}");
            }
        }
        // The amplifying documents are not even parsed there, and are refused
        // before validation. A shorter one leaves once it is parsed.
        for (query, start) in [
            (conflicts(1024, 0), Stage::Worker),
            (conflicts(1024, 9), Stage::Worker),
            (conflicts(150, 9), Stage::Resident),
        ] {
            let (_, reply) = http_mode(&schema, Request::new(&query), true).await?;
            assert_eq!(reply["errors"][0]["message"], TOO_COMPLEX);
            assert_eq!(recorder.take(), [("start", start)]);
        }
        Ok(())
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn one_poll_answers_at_most_one_pipelined_lookup_in_place() -> Result<()> {
        let (_directory, store, schema, recorder) = fixture()?;
        http_mode(&schema, Request::new(PLAIN), true).await?;
        let view = store.public_query_view()?;
        let _page = view.pin_exact_for_test(("TEST", "aut-num", "AS64496"))?;
        recorder.take();
        // One task, as a connection with 16 requests already buffered.
        let answers = tokio::spawn(async move {
            let mut work = std::pin::pin!(async {
                for _ in 0..16 {
                    http_pipelined(&schema, Request::new(PLAIN), true).await?;
                }
                anyhow::Ok(())
            });
            let mut answers = Vec::new();
            std::future::poll_fn(|cx| {
                let poll = work.as_mut().poll(cx);
                let mut steps = recorder.take();
                steps.retain(|step| step.0 == "done" && step.1 == Stage::Resident);
                answers.push(steps.len());
                poll
            })
            .await?;
            anyhow::Ok(answers)
        })
        .await??;
        assert_eq!(answers[0], 1, "a lone request stays in place");
        assert!(answers.iter().all(|&count| count <= 1), "{answers:?}");
        Ok(())
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn both_modes_answer_generated_documents_alike() -> Result<()> {
        let (_directory, store, schema, recorder) = fixture()?;
        let mut state = 0x9e37_79b9_7f4a_7c15_u64;
        let mut pick = |count: usize| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            (state >> 20) as usize % count
        };
        let sets: [(&str, &[&str]); 4] = [
            ("aut-num", &["AS64496", "as64497", " AS64499 ", "AS1", ""]),
            ("mntner", &["M1-MNT", "m1-mnt"]),
            ("route", &["192.0.2.0/24AS64496", "198.51.100.0/24as64497"]),
            ("AUT-NUM", &["AS64496"]),
        ];
        let fields = [
            "rpslPk",
            "source",
            "objectClass",
            "__typename",
            "objectText",
            "updated",
            "mntBy",
            "rpkiStatus",
            "routePreferenceStatus",
            "... on RPSLMntner{auth}",
            "... on RPSLAutNum{asName adminC remarks}",
            "... on RPSLRoute{prefix origin}",
            "mntByObjs{rpslPk auth objectText}",
            "x:rpslPk @include(if:false)",
            "a:source a:rpslPk",
            "nope",
        ];
        let extra = [
            "",
            "",
            "",
            ",sources:\"test\"",
            ",sources:null",
            ",recordLimit:1",
            ",sources:\"X\"",
        ];
        http_mode(&schema, Request::new(PLAIN), false).await?;
        let view = store.public_query_view()?;
        let mut resident = 0;
        for round in 0..3_000 {
            let mut query = String::from("{");
            for root in 0..1 + pick(3) {
                let (class, keys) = sets[pick(sets.len())];
                // Mostly valid keys, so that most lookups can be resident.
                let valid = if pick(6) == 0 {
                    keys.len()
                } else {
                    keys.len().min(2)
                };
                let keys: Vec<_> = (0..1 + pick(9))
                    .map(|_| format!("{:?}", keys[pick(valid)]))
                    .collect();
                let known = if pick(4) == 0 { fields.len() } else { 13 };
                let fields: Vec<_> = (0..1 + pick(4)).map(|_| fields[pick(known)]).collect();
                query += &format!(
                    "q{root}:rpslObjects(rpslPk:[{}],objectClass:{class:?}{}){{{}}}",
                    keys.join(","),
                    extra[pick(extra.len())],
                    fields.join(" ")
                );
            }
            query.push('}');
            let worker = http_mode(&schema, Request::new(&query), false).await?;
            let _page = view.pin_exact_for_test(("TEST", "aut-num", "AS64496"))?;
            recorder.take();
            let other = http_mode(&schema, Request::new(&query), true).await?;
            assert_eq!(worker, other, "{round}: {query}");
            assert!(!other.1.to_string().contains("secret"), "{query}");
            let done = recorder.take().last() == Some(&("done", Stage::Resident));
            resident += usize::from(done && other.1["errors"].is_null());
        }
        assert!(resident >= 300, "only {resident} resident answers");
        Ok(())
    }

    #[test]
    fn deep_nesting_is_refused_before_the_recursive_parser() {
        let nested = |open: &str, close: &str, count: usize| {
            format!("{{a(a:{}{})}}", open.repeat(count), close.repeat(count))
        };
        for query in [
            nested("[", "]", 7_900),
            nested("{a:[", "]}", 2_600),
            nested("[\"]\"", "]", 3_000),
            nested("[#]\n", "]", 2_600),
            nested("[\"\"\"]\\\"\"\"]\"\"\"", "]", 1_100),
        ] {
            assert!(query.len() <= super::super::MAX_HTTP_BYTES);
            assert!(check_text(&query).is_err(), "{}", &query[..40]);
        }
        for query in [
            nested("[", "]", 60),
            format!("{{a(a:[{}])}}", "[1]".repeat(3_000)),
            format!("{{a(a:\"{}\")}}", "[".repeat(3_000)),
            format!("{{a(a:\"\"\"{}\\\"\"\"\"\"\")}}", "[\"".repeat(3_000)),
            format!("{{a}}#{}", "[".repeat(3_000)),
        ] {
            assert!(check_text(&query).is_ok(), "{}", &query[..20]);
            assert!(parse_query(&query).is_ok(), "{}", &query[..20]);
        }
    }

    #[test]
    fn long_names_are_refused_outside_strings_and_comments() {
        let name = |length: usize| "n".repeat(length);
        assert!(check_text(&format!("{{{}:source}}", name(MAX_NAME_BYTES))).is_ok());
        assert!(check_text(&format!("{{a(a:\"{0}\")}} #{0}", name(1_000))).is_ok());
        for query in [
            format!("{{{}:source}}", name(MAX_NAME_BYTES + 1)),
            format!("{{a}} fragment {} on Query{{a}}", name(1_000)),
        ] {
            assert!(check_text(&query).is_err());
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn repeated_variables_are_refused_before_validation() -> Result<()> {
        let json = |value: Json| Variables::from_json(value);
        let values = vec![0; 4_000];
        let operations: String = (0..17).map(|n| format!("query q{n}{{...F}}")).collect();
        let used = |count: usize| {
            format!(
                "query($v:[String!]){{rpslObjects(rpslPk:[{}]){{source}}}}",
                "$v ".repeat(count)
            )
        };
        let copies = "Query repeats large variables too often.";
        for (query, variables, message) in [
            (
                used(MAX_VARIABLES),
                serde_json::json!({}),
                "Query uses too many variables.",
            ),
            (
                format!("{operations} fragment F on Query@d(a:[$a $b]){{__typename}}"),
                serde_json::json!({}),
                "Query has too many operations.",
            ),
            (used(40), serde_json::json!({"v": values}), copies),
            (
                used(40).replace("!])", &format!("!]=[{}])", "0 ".repeat(4_000))),
                serde_json::json!({}),
                copies,
            ),
            (
                used(MAX_VARIABLES - 1),
                serde_json::json!({"v": {"k": "x".repeat(70_000)}}),
                copies,
            ),
        ] {
            let request = Request::new(&query).variables(json(variables));
            let (_, reply) = http_reply(request).await?;
            assert_eq!(reply["data"], Json::Null);
            assert_eq!(reply["errors"][0]["message"], message);
        }
        // The same document passes with a small value, also once it is cached,
        // and dollar signs in strings and comments are not variables.
        let query = r#"query($v:[String!]){a:rpslObjects(rpslPk:$v){source}} #"#.to_owned();
        let query = query + &"$".repeat(200);
        let keys: Vec<_> = (0..500).map(|n| format!("AS{n}")).collect();
        for keys in [&keys[..1], &keys[..], &keys[..1]] {
            let request = Request::new(&query).variables(json(serde_json::json!({ "v": keys })));
            let (_, reply) = http_reply(request).await?;
            assert!(!reply.to_string().contains("too often"), "{reply}");
        }
        Ok(())
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn amplifying_documents_are_refused_before_validation() -> Result<()> {
        let arguments = "a:1 ".repeat(200);
        let typenames = "a:__typename ".repeat(80);
        let nested = "{__schema{types{possibleTypes{interfaces{possibleTypes{name}}}}}}";
        for (query, message) in [
            (conflicts(16_000, 9), TOO_COMPLEX),
            (fan_out(100), TOO_COMPLEX),
            (format!("{{{}}}", "__typename ".repeat(97)), TOO_COMPLEX),
            (
                format!(
                    "{{__typename}} fragment F on Query{{{}}}",
                    "__typename ".repeat(256)
                ),
                TOO_COMPLEX,
            ),
            (nested.to_owned(), "Introspection is nested too deep."),
            (
                "{__schema{types{...F}}} fragment F on __Type{fields{type{fields{name}}}}".into(),
                "Introspection is nested too deep.",
            ),
            (
                "query($a:[Nope]=[1]){__typename}".into(),
                "Unknown type \"Nope\"",
            ),
            (
                format!("{{...{{...{{a({arguments}) {typenames}}}}}}}"),
                "Query has too many conflicting fields.",
            ),
            (
                format!("{{a(a:{}{})}}", "[".repeat(7_900), "]".repeat(7_900)),
                "Query is nested too deep.",
            ),
        ] {
            let (status, reply) = http_reply(Request::new(&query)).await?;
            assert_eq!(status, axum::http::StatusCode::OK);
            assert_eq!(reply["data"], Json::Null);
            assert_eq!(reply["errors"][0]["message"], message);
        }
        // Many separate mistakes are still reported, up to a bound.
        let query = format!("{{rpslObjects({arguments}){{source}}}}");
        let (_, reply) = http_reply(Request::new(&query)).await?;
        let errors = reply["errors"].as_array().context("missing errors")?;
        assert_eq!(errors.len(), MAX_ERRORS);
        Ok(())
    }

    #[test]
    fn ordinary_documents_keep_the_library_answers() -> Result<()> {
        let check = |query: &str| {
            let document = parse_query(query).unwrap();
            check_expansion(&document).and_then(|()| check_document(&document))
        };
        let fields = |count: usize| "a:source ".repeat(count);
        // Merged duplicates, reused fragments and the exact complexity limit.
        let root = r#"rpslObjects(rpslPk:["A"],sources:["B"])"#;
        for query in [
            format!("{{{root}{{source}} {root}{{rpslPk}}}}"),
            format!("{{{root}{{{}}}}}", fields(MAX_COMPLEXITY - 1)),
            format!("{{{}}}", "__typename ".repeat(MAX_SELECTIONS)),
            "{__schema{types{name kind fields{name args{name type{name}}} possibleTypes{name}}}}"
                .to_owned(),
            format!("{{a:{root}{{...F}} b:{root}{{...F}}}} fragment F on RPSLObject{{source}}"),
        ] {
            assert!(check(&query).is_ok(), "{query}");
        }
        let query = format!("{{{root}{{{}}}}}", fields(MAX_COMPLEXITY));
        assert_eq!(check(&query).unwrap_err().message, TOO_COMPLEX);
        // Left to the library, which names the recursion limit or the cycle.
        for query in [
            "{...A} fragment A on Query{...A}",
            "{__typename} fragment A on Query{...A}",
        ] {
            assert!(check(query).is_ok(), "{query}");
        }
        Ok(())
    }
}
