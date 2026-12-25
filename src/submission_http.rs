//! Decode private IRRd HTTP submissions with mutually exclusive proofs.

#[path = "submission_operator.rs"]
mod operator;
pub(crate) use operator::{Approval, Operator, load_hash, load_operator};

use std::{collections::HashSet, future::poll_fn, pin::Pin, sync::Arc, time::Duration};

use anyhow::{Context, Result, anyhow, ensure};
use axum::{
    Json, Router,
    body::{Body, HttpBody},
    extract::{Request, State},
    http::{Method, StatusCode},
    response::{IntoResponse, Response},
    routing::post,
};
use serde::{Deserialize, Deserializer};
use serde_json::json;
use tokio::sync::Semaphore;
use zeroize::Zeroizing;

use crate::{
    authoritative::{Change, MAX_CHANGES},
    authoritative_validation::{strip_generated, validate_with},
    maintainer_auth::MAX_PASSWORDS,
    rpsl::{MAX_OBJECT_BYTES, parse},
    storage::{Proof, Store, storage_failure},
};

pub const MAX_BODY_BYTES: usize = 256 * 1024;
const MAX_PASSWORD_BYTES: usize = 72;
const MAX_BODY_READERS: usize = 4;

// Fixed report categories. They name what was wrong with the submitted text
// itself, never a credential, a stored object or the reason a write failed.
const REJECTED: &str = "submission rejected";
const INVALID: &str = "object failed syntax or schema validation";
const ONE_SOURCE: &str = "all objects in a submission must use one source";
const NOT_APPLIED: &str = "not applied: another object in this atomic submission was rejected";

/// One object in the IRRd-shaped report.
#[derive(Default)]
struct Line {
    class: Option<String>,
    key: Option<String>,
    action: Option<&'static str>,
    error: Option<&'static str>,
    submitted: Option<String>,
    new: Option<String>,
}

impl Line {
    fn of(change: &Change) -> Self {
        let object = change.object();
        Self {
            class: Some(object.class.clone()),
            key: Some(object.key.clone()),
            action: matches!(change, Change::Delete(_)).then_some("delete"),
            ..Self::default()
        }
    }
}

/// Batches are atomic: one rejected object fails every line.
fn fail(mut lines: Vec<Line>, error: &'static str) -> Vec<Line> {
    for line in &mut lines {
        line.error.get_or_insert(error);
    }
    lines
}

enum Decoded {
    Ready(Submission),
    /// Well-formed JSON whose objects cannot form one batch; answered with a report.
    Rejected(Vec<Line>),
}

pub struct Submission {
    pub source: String,
    pub changes: Vec<Change>,
    pub passwords: Zeroizing<Vec<String>>,
    api_key: Option<Zeroizing<String>>,
    operator: Option<Zeroizing<String>>,
    /// One per submitted object, also for those which are not in `changes`.
    lines: Vec<Line>,
    /// The line of each change.
    positions: Vec<usize>,
}

struct SecretText(Zeroizing<String>);

impl<'de> Deserialize<'de> for SecretText {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        String::deserialize(deserializer).map(|text| Self(Zeroizing::new(text)))
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WireSubmission {
    objects: Vec<WireObject>,
    #[serde(default)]
    passwords: Vec<SecretText>,
    #[serde(default, rename = "override")]
    override_password: Option<SecretText>,
    #[serde(default)]
    api_keys: Vec<SecretText>,
    // Accepted wire metadata. The atomic storage API does not retain a reason.
    #[serde(default, rename = "delete_reason")]
    _delete_reason: Option<SecretText>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WireObject {
    object_text: Option<SecretText>,
    attributes: Option<Vec<Attribute>>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Attribute {
    name: String,
    value: AttributeValue,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum AttributeValue {
    Text(SecretText),
    List(Vec<SecretText>),
}

/// Decode one HTTP request. POST means upsert and DELETE means delete every
/// supplied object. The caller owns the raw request bytes and must limit and
/// protect them before calling this function.
fn decode_http(
    body: &[u8],
    delete: bool,
    accounts: bool,
    operator: bool,
    partial: bool,
) -> Result<Decoded> {
    ensure!(
        body.len() <= MAX_BODY_BYTES,
        "HTTP submission exceeds byte limit"
    );
    let wire: WireSubmission =
        serde_json::from_slice(body).map_err(|_| anyhow!("invalid HTTP submission JSON"))?;
    ensure!(
        (wire.override_password.is_none()
            || (operator && wire.passwords.is_empty() && wire.api_keys.is_empty()))
            && wire.api_keys.len() <= usize::from(accounts)
            && (wire.api_keys.is_empty() || wire.passwords.is_empty()),
        "invalid or mixed HTTP submission credentials"
    );
    ensure!(
        (1..=MAX_CHANGES).contains(&wire.objects.len()),
        "invalid number of HTTP submission objects"
    );
    let api_key = wire.api_keys.into_iter().next().map(|secret| secret.0);
    let operator = wire.override_password.map(|secret| secret.0);
    let passwords = if operator.is_some() {
        Zeroizing::new(Vec::new())
    } else if let Some(token) = &api_key {
        ensure!(
            crate::accounts::valid_token(token),
            "invalid HTTP submission token"
        );
        Zeroizing::new(Vec::new())
    } else {
        collect_passwords(wire.passwords)?
    };
    let mut changes = Vec::with_capacity(wire.objects.len());
    let mut positions = Vec::with_capacity(wire.objects.len());
    let mut lines = Vec::with_capacity(wire.objects.len());
    let mut source = None;
    let mut rejected = false;
    for (index, input) in wire.objects.into_iter().enumerate() {
        let text = input
            .into_rpsl()
            .with_context(|| format!("invalid HTTP submission object {}", index + 1))?;
        ensure!(
            !text.lines().any(inline_metadata),
            "inline submission metadata is unsupported in HTTP objects"
        );
        let Ok(object) = parse(&text) else {
            // No identity can be trusted from unparsable text.
            lines.push(Line {
                action: delete.then_some("delete"),
                error: Some(INVALID),
                ..Line::default()
            });
            rejected = true;
            continue;
        };
        let change = if delete {
            Change::Delete(object)
        } else {
            Change::Upsert(object)
        };
        let mut line = Line::of(&change);
        let expected = source.get_or_insert_with(|| change.object().source.clone());
        if *expected != change.object().source {
            line.error = Some(ONE_SOURCE);
            rejected = true;
        } else {
            positions.push(lines.len());
            changes.push(change);
        }
        lines.push(line);
    }
    if rejected && (!partial || changes.is_empty()) {
        return Ok(Decoded::Rejected(fail(lines, NOT_APPLIED)));
    }
    Ok(Decoded::Ready(Submission {
        source: source.context("HTTP submission has no source")?,
        changes,
        passwords,
        api_key,
        operator,
        lines,
        positions,
    }))
}

fn collect_passwords(input: Vec<SecretText>) -> Result<Zeroizing<Vec<String>>> {
    let mut passwords = Zeroizing::new(Vec::new());
    for SecretText(mut password) in input {
        ensure!(
            !password.is_empty()
                && password.len() <= MAX_PASSWORD_BYTES
                && !password
                    .as_bytes()
                    .iter()
                    .any(|byte| matches!(byte, 0 | b'\n' | b'\r')),
            "invalid HTTP submission password"
        );
        if !passwords.contains(&*password) {
            ensure!(
                passwords.len() < MAX_PASSWORDS,
                "too many distinct HTTP submission passwords"
            );
            passwords.push(std::mem::take(&mut *password));
        }
    }
    ensure!(!passwords.is_empty(), "HTTP submission requires a password");
    Ok(passwords)
}

impl WireObject {
    fn into_rpsl(self) -> Result<Zeroizing<String>> {
        let object_text = self.object_text.filter(|text| !text.0.is_empty());
        let attributes = self.attributes.filter(|attributes| !attributes.is_empty());
        match (object_text, attributes) {
            (Some(SecretText(text)), None) => {
                ensure!(
                    text.len() <= MAX_OBJECT_BYTES,
                    "RPSL object exceeds byte limit"
                );
                Ok(text)
            }
            (None, Some(attributes)) => render_attributes(attributes),
            _ => Err(anyhow!("provide either object_text or attributes")),
        }
    }
}

fn render_attributes(attributes: Vec<Attribute>) -> Result<Zeroizing<String>> {
    let mut text = Zeroizing::new(String::new());
    for Attribute { name, value } in attributes {
        ensure!(
            !name.is_empty()
                && name
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_')),
            "invalid RPSL attribute name"
        );
        ensure!(
            name.len() + 3 <= MAX_OBJECT_BYTES.saturating_sub(text.len()),
            "RPSL object exceeds byte limit"
        );
        text.push_str(&name);
        text.push_str(": ");
        match value {
            AttributeValue::Text(value) => append_value(&mut text, &value.0)?,
            AttributeValue::List(values) => {
                for (index, value) in values.iter().enumerate() {
                    if index != 0 {
                        text.push_str(", ");
                    }
                    append_value(&mut text, &value.0)?;
                }
            }
        }
        text.push('\n');
        ensure!(
            text.len() <= MAX_OBJECT_BYTES,
            "RPSL object exceeds byte limit"
        );
    }
    Ok(text)
}

fn append_value(output: &mut String, value: &str) -> Result<()> {
    for (index, line) in value.split_inclusive('\n').enumerate() {
        let line = line
            .strip_suffix('\n')
            .map_or(line, |line| line.strip_suffix('\r').unwrap_or(line));
        ensure!(
            (index == 0 || line.starts_with([' ', '\t', '+']))
                && !line
                    .bytes()
                    .any(|byte| byte.is_ascii_control() && byte != b'\t'),
            "invalid RPSL attribute value or continuation"
        );
    }
    ensure!(
        !value.ends_with('\n'),
        "attribute value ends with a newline"
    );
    ensure!(
        value.len() <= MAX_OBJECT_BYTES.saturating_sub(output.len()),
        "RPSL object exceeds byte limit"
    );
    output.push_str(value);
    Ok(())
}

/// Submission metadata belongs in the JSON envelope, never in object text.
/// A continuation line is ordinary free text to IRRd, so only the two markers
/// that precede a pasted secret are still refused there.
pub(crate) fn inline_metadata(line: &str) -> bool {
    let continuation = line.starts_with([' ', '\t', '+']);
    let line = line.trim_ascii_start();
    let line = line.strip_prefix('+').map_or(line, str::trim_ascii_start);
    let markers: &[&str] = if continuation {
        &["password", "override"]
    } else {
        &["password", "override", "api-key", "delete", "suspension"]
    };
    line.split_once(':').is_some_and(|(name, _)| {
        markers
            .iter()
            .any(|marker| name.trim_ascii_end().eq_ignore_ascii_case(marker))
    })
}

#[derive(Clone)]
struct HttpState {
    store: Arc<Store>,
    sources: Arc<HashSet<String>>,
    /// `http_partial_submissions`.
    partial: bool,
    timeout: Duration,
    body_slots: Arc<Semaphore>,
    write_slot: Arc<Semaphore>,
}

/// Build the opt-in submission endpoint. A request timeout applies while
/// collecting input. An accepted write is awaited through its commit result.
pub fn router(
    store: Arc<Store>,
    sources: HashSet<String>,
    partial: bool,
    timeout: Duration,
) -> Router {
    let state = HttpState {
        store,
        sources: Arc::new(sources),
        partial,
        timeout,
        body_slots: Arc::new(Semaphore::new(MAX_BODY_READERS)),
        write_slot: Arc::new(Semaphore::new(1)),
    };
    let mut routes = Router::new().route("/v1/submit/", post(submit).delete(submit));
    if state.store.suspension_enabled() {
        routes = routes.route("/v1/suspension/", post(suspension).delete(suspension));
    }
    routes.with_state(state)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SuspensionBatch {
    #[serde(rename = "override")]
    password: SecretText,
    objects: Vec<crate::storage::suspension::Request>,
}

async fn suspension(State(state): State<HttpState>, request: Request) -> Response {
    if !operator::direct(&request) {
        return StatusCode::FORBIDDEN.into_response();
    }
    let Ok(body_slot) = state.body_slots.try_acquire() else {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    };
    let body = match tokio::time::timeout(state.timeout, read_body(request.into_body())).await {
        Ok(Ok(data)) => data,
        Ok(Err(status)) => return status.into_response(),
        Err(_) => return StatusCode::REQUEST_TIMEOUT.into_response(),
    };
    let Ok(batch) = serde_json::from_slice::<SuspensionBatch>(&body) else {
        return StatusCode::BAD_REQUEST.into_response();
    };
    drop(body);
    drop(body_slot);
    if !(1..=32).contains(&batch.objects.len())
        || batch.objects.iter().any(|obj| {
            obj.mntner.len() > 255 || !state.sources.contains(&obj.source.to_ascii_uppercase())
        })
    {
        return StatusCode::BAD_REQUEST.into_response();
    }
    let Ok(slot) = state.write_slot.try_acquire_owned() else {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    };
    let store = state.store.clone();
    let password = batch.password;
    let slot = match tokio::task::spawn_blocking(move || {
        let approved = store.check_suspension_password(&password.0)
            && store.operator().is_none_or(|op| !op.matches(&password.0));
        (slot, approved)
    })
    .await
    {
        Ok((slot, true)) => slot,
        Ok((_, false)) => return StatusCode::FORBIDDEN.into_response(),
        Err(_) => return StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    };
    let count = batch.objects.len();
    let gate = state.store.query_gate().clone().write_owned().await;
    let result = tokio::task::spawn_blocking(move || {
        let _slot = slot;
        state.store.change_suspension(&batch.objects, &gate)
    })
    .await;
    match result {
        Ok(Ok(objects))=>Json(json!({"summary":{"objects_found":count,"successful":count,"failed":0},"objects":objects})).into_response(),
        Ok(Err(_))=>(StatusCode::CONFLICT,Json(json!({"summary":{"objects_found":count,"successful":0,"failed":count},"objects":[],"error":"suspension batch rejected"}))).into_response(),
        Err(_)=>StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    }
}

async fn submit(State(state): State<HttpState>, request: Request) -> Response {
    let Ok(body_slot) = state.body_slots.try_acquire() else {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    };
    let delete = request.method() == Method::DELETE;
    let operator = state.store.operator().is_some() && operator::direct(&request);
    let body = match tokio::time::timeout(state.timeout, read_body(request.into_body())).await {
        Ok(Ok(body)) => body,
        Ok(Err(status)) => return status.into_response(),
        Err(_) => return StatusCode::REQUEST_TIMEOUT.into_response(),
    };
    let submission = decode_http(
        &body,
        delete,
        state.store.accounts_enabled(),
        operator,
        state.partial,
    );
    drop(body);
    drop(body_slot);
    let mut submission = match submission {
        Ok(Decoded::Ready(submission)) => submission,
        Ok(Decoded::Rejected(lines)) => return report(lines),
        Err(_) => return (StatusCode::BAD_REQUEST, "invalid HTTP submission").into_response(),
    };
    let mut lines = std::mem::take(&mut submission.lines);
    if !state.sources.contains(&submission.source) {
        return report(fail(lines, REJECTED));
    }
    // The schema result depends on the submitted text alone, so naming it per
    // object reveals nothing. The write below repeats the same checks.
    let policy = state.store.auth_policy(&submission.source);
    let mut invalid = false;
    let mut seen = HashSet::new();
    for (index, change) in submission.positions.iter().zip(&submission.changes) {
        let line = &mut lines[*index];
        // In a partial batch the first parsed identity wins, even if schema
        // checks or a later authorization attempt remove it.
        let object = change.object();
        if state.partial && !seen.insert((&object.class, &object.key)) {
            line.error = Some("duplicate authoritative object identity in submission");
            continue;
        }
        if let Change::Upsert(object) = change {
            let mut stored = object.clone();
            strip_generated(&mut stored);
            if validate_with(&stored, policy).is_err() {
                line.error = Some(INVALID);
                invalid = true;
            } else if object.class != "key-cert" {
                // Shown only once accepted, when this text is public anyway.
                // Key certificates gain generated attributes at commit.
                line.new = Some(stored.public_text().into_owned());
            }
            line.submitted = Some(object.public_text().into_owned());
        }
    }
    if state.partial {
        let valid = |index: &usize| lines[*index].error.is_none();
        let mut kept = submission.positions.iter().map(valid);
        submission.changes.retain(|_| kept.next() == Some(true));
        drop(kept);
        submission.positions.retain(valid);
        invalid = submission.changes.is_empty();
    }
    if invalid {
        return failed(&state, submission.source, fail(lines, NOT_APPLIED)).await;
    }
    let Ok(slot) = state.write_slot.clone().try_acquire_owned() else {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    };
    // Validate the high-cost proof on a blocking worker before taking the
    // registry lock. Keep admission bounded even if the caller disconnects.
    let (slot, approval) = if let Some(password) = submission.operator {
        let store = state.store.clone();
        let source = submission.source.clone();
        let checked = tokio::task::spawn_blocking(move || {
            (slot, Approval::authenticate(&store, source, password))
        })
        .await;
        match checked {
            Ok((slot, Some(proof))) => (slot, Some(proof)),
            Ok((_, None)) => {
                tracing::warn!(source=%submission.source, "authoritative override authentication rejected");
                return report(fail(lines, REJECTED));
            }
            Err(_) => return StatusCode::INTERNAL_SERVER_ERROR.into_response(),
        }
    } else {
        (slot, None)
    };
    // Never occupy a blocking worker while waiting for a coherent query view.
    // With a one-worker pool, a reader may own that view while its actual lookup
    // is queued for the same worker. Acquire asynchronously before enqueueing.
    let gate = Arc::clone(state.store.query_gate()).write_owned().await;
    let store = state.store.clone();
    let source = submission.source.clone();
    if state.partial {
        let positions = submission.positions;
        let operator = approval.is_some();
        let result = tokio::task::spawn_blocking(move || {
            let _slot = slot;
            let proof = match (approval, &submission.api_key) {
                (Some(approval), _) => Proof::Operator(approval),
                (None, Some(token)) => Proof::Token(token),
                (None, None) => Proof::Passwords(&submission.passwords),
            };
            store.apply_partial_with_guard(&source, submission.changes, proof, &gate)
        })
        .await;
        let outcomes = match result {
            Ok(Ok(outcomes)) if outcomes.len() == positions.len() => outcomes,
            Ok(Err(error)) if storage_failure(&error) => {
                tracing::error!(source=%submission.source, error=%format!("{error:#}"), "submission failed");
                return StatusCode::INTERNAL_SERVER_ERROR.into_response();
            }
            // Refused as a whole, such as an expired token.
            Ok(Err(_)) => return failed(&state, submission.source, fail(lines, REJECTED)).await,
            _ => return StatusCode::INTERNAL_SERVER_ERROR.into_response(),
        };
        if operator && outcomes.iter().any(Result::is_err) {
            tracing::warn!(source=%submission.source, "authoritative override write rejected for some objects");
        }
        for (index, outcome) in positions.into_iter().zip(outcomes) {
            match outcome {
                Ok(action) => lines[index].action = Some(action),
                Err(reason) => lines[index].error = Some(reason.unwrap_or(REJECTED)),
            }
        }
        return failed(&state, submission.source, lines).await;
    }
    let result = tokio::task::spawn_blocking(move || {
        let _slot = slot;
        if let Some(proof) = approval {
            let result = store.apply_operator_with_guard(&source, submission.changes, proof, &gate);
            if result.is_err() {
                tracing::warn!(source=%source, "authoritative override write rejected");
            }
            result
        } else if let Some(token) = submission.api_key {
            store.apply_token_report_with_guard(&source, submission.changes, &token, &gate)
        } else {
            store.apply_authoritative_report_with_guard(
                &source,
                submission.changes,
                &submission.passwords,
                &gate,
            )
        }
    })
    .await;
    match result {
        Ok(Ok(actions)) if actions.len() == lines.len() => {
            for (line, action) in lines.iter_mut().zip(actions) {
                line.action = Some(action);
            }
            report(lines)
        }
        Ok(Err(_)) => failed(&state, submission.source, fail(lines, REJECTED)).await,
        _ => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    }
}

/// Report a batch with refused objects for a writable source. A POST line becomes a create
/// or a modify from the public view alone: suspended, filtered and absent
/// objects stay indistinguishable. Without a view the type stays unknown.
/// The lookups run under the write slot, so rejected requests never queue
/// unbounded registry reads; a busy slot leaves the type unknown as well.
async fn failed(state: &HttpState, source: String, mut lines: Vec<Line>) -> Response {
    if lines.iter().any(|line| line.action.is_none())
        && let Ok(slot) = state.write_slot.clone().try_acquire_owned()
    {
        let (store, partial) = (state.store.clone(), state.partial);
        let classified = tokio::task::spawn_blocking(move || {
            let _slot = slot;
            let sources = [source];
            let found = store.public_query_view().and_then(|view| {
                view.run(|| {
                    lines
                        .iter()
                        .map(|line| {
                            if line.action.is_some() || (partial && line.key.is_none()) {
                                return Ok(None);
                            }
                            let class = line.class.as_deref().context("no identity")?;
                            let key = line.key.as_deref().context("no identity")?;
                            Ok(Some(store.first(class, key, &sources)?.is_some()))
                        })
                        .collect::<Result<Vec<_>>>()
                })
            });
            // For a refused batch all or none, so the breakdown always sums.
            if let Ok(found) = found {
                for (line, found) in lines.iter_mut().zip(found) {
                    if let Some(found) = found {
                        line.action = Some(if found { "modify" } else { "create" });
                    }
                }
            }
            lines
        })
        .await;
        match classified {
            Ok(classified) => lines = classified,
            Err(_) => return StatusCode::INTERNAL_SERVER_ERROR.into_response(),
        }
    }
    report(lines)
}

async fn read_body(mut body: Body) -> Result<Zeroizing<Vec<u8>>, StatusCode> {
    if body.size_hint().lower() > MAX_BODY_BYTES as u64 {
        return Err(StatusCode::PAYLOAD_TOO_LARGE);
    }
    let mut bytes = Zeroizing::new(Vec::with_capacity(
        body.size_hint()
            .upper()
            .and_then(|length| usize::try_from(length).ok())
            .unwrap_or(MAX_BODY_BYTES)
            .min(MAX_BODY_BYTES),
    ));
    while let Some(frame) = poll_fn(|cx| Pin::new(&mut body).poll_frame(cx)).await {
        let frame = frame.map_err(|_| StatusCode::BAD_REQUEST)?;
        if let Ok(chunk) = frame.into_data() {
            if chunk.len() > MAX_BODY_BYTES - bytes.len() {
                return Err(StatusCode::PAYLOAD_TOO_LARGE);
            }
            bytes.extend_from_slice(&chunk);
        }
    }
    Ok(bytes)
}

fn report(lines: Vec<Line>) -> Response {
    let count = |successful: bool, action: &str| {
        lines
            .iter()
            .filter(|line| line.error.is_none() == successful && line.action == Some(action))
            .count()
    };
    let successful = lines.iter().filter(|line| line.error.is_none()).count();
    let summary = json!({
        "objects_found": lines.len(),
        "successful": successful,
        "successful_create": count(true, "create"),
        "successful_modify": count(true, "modify"),
        "successful_delete": count(true, "delete"),
        "failed": lines.len() - successful,
        "failed_create": count(false, "create"),
        "failed_modify": count(false, "modify"),
        "failed_delete": count(false, "delete"),
    });
    let objects = lines
        .into_iter()
        .map(|line| {
            let successful = line.error.is_none();
            json!({
                "successful": successful,
                "type": line.action,
                "object_class": line.class,
                "rpsl_pk": line.key,
                "info_messages": [],
                "error_messages": line.error.as_slice(),
                // Rejected text may hold a pasted secret and is never echoed.
                "new_object_text": line.new.filter(|_| successful),
                "submitted_object_text": line.submitted.filter(|_| successful),
            })
        })
        .collect::<Vec<_>>();
    Json(json!({"request_meta": {}, "summary": summary, "objects": objects})).into_response()
}

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};

    use super::*;

    fn contact(source: &str) -> Value {
        json!({"object_text":format!("person: Example Person\nsource: {source}\nnic-hdl: TEST1-TEST\n")})
    }

    fn body(objects: Vec<Value>) -> Value {
        json!({"objects": objects, "passwords": ["synthetic-password"]})
    }

    fn run(body: &Value, delete: bool) -> Result<Submission> {
        match decode_http(&serde_json::to_vec(body)?, delete, false, false, false)? {
            Decoded::Ready(submission) => Ok(submission),
            Decoded::Rejected(_) => Err(anyhow!("answered with a report")),
        }
    }

    fn ready(body: &Value, accounts: bool) -> Result<Submission> {
        match decode_http(&serde_json::to_vec(body)?, false, accounts, false, false)? {
            Decoded::Ready(submission) => Ok(submission),
            Decoded::Rejected(_) => Err(anyhow!("answered with a report")),
        }
    }

    async fn post(state: &HttpState, method: &str, body: Value) -> Result<Value> {
        let request = Request::builder()
            .method(method)
            .uri("/v1/submit/")
            .body(Body::from(body.to_string()))?;
        let response = submit(State(state.clone()), request).await;
        assert_eq!(response.status(), StatusCode::OK);
        let bytes = read_body(response.into_body())
            .await
            .map_err(|_| anyhow!("invalid response body"))?;
        let report: Value = serde_json::from_slice(&bytes)?;
        // The breakdown always sums and a batch is all-or-nothing.
        let summary = &report["summary"];
        let sum = |names: [&str; 3]| -> u64 {
            names
                .iter()
                .map(|name| summary[*name].as_u64().unwrap())
                .sum()
        };
        assert_eq!(
            sum([
                "successful_create",
                "successful_modify",
                "successful_delete"
            ]),
            summary["successful"]
        );
        // As in IRRd, an object without a known type is in no breakdown.
        let typed = report["objects"]
            .as_array()
            .unwrap()
            .iter()
            .all(|object| object["type"].is_string());
        if typed {
            assert_eq!(
                sum(["failed_create", "failed_modify", "failed_delete"]),
                summary["failed"]
            );
        }
        assert!(state.partial || summary["successful"] == 0 || summary["failed"] == 0);
        Ok(report)
    }

    #[tokio::test]
    async fn reports_name_each_object_and_category_without_echoing_rejected_text() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let store = Arc::new(Store::open(&directory.path().join("registry.redb"))?);
        let password = "synthetic report proof";
        let hash = bcrypt::hash(password, 4)?;
        let maintainer = parse(&format!(
            "mntner: TEST-MNT\nauth: BCRYPT-PW {hash}\nmnt-by: TEST-MNT\nsource: TEST\n"
        ))
        .map_err(anyhow::Error::msg)?;
        store.replace_source("TEST", [Ok(maintainer)])?;
        let state = HttpState {
            store,
            sources: Arc::new(HashSet::from([String::from("TEST")])),
            partial: false,
            timeout: Duration::from_secs(2),
            body_slots: Arc::new(Semaphore::new(MAX_BODY_READERS)),
            write_slot: Arc::new(Semaphore::new(1)),
        };
        let person = |handle: &str| {
            format!(
                "person: Synthetic Contact\naddress: Example Road\nphone: +1 202 555 0100\ne-mail: noc@example.invalid\nnic-hdl: {handle}\nmnt-by: TEST-MNT\nlast-modified: 2020-01-01T00:00:00Z\nsource: TEST\n"
            )
        };
        let batch = |objects: &[String], password: &str| json!({"objects": objects.iter().map(|text| json!({"object_text": text})).collect::<Vec<_>>(), "passwords": [password]});
        let invalid =
            person("BAD-TEST").replace("phone: +1 202 555 0100\n", "remarks: pasted-secret\n");
        let report = post(
            &state,
            "POST",
            batch(&[person("ONE-TEST"), invalid], password),
        )
        .await?;
        assert_eq!(report["summary"]["failed_create"], 2);
        for (index, key, error) in [(0, "ONE-TEST", NOT_APPLIED), (1, "BAD-TEST", INVALID)] {
            let object = &report["objects"][index];
            assert_eq!(object["successful"], false);
            assert_eq!(object["type"], "create");
            assert_eq!(object["object_class"], "person");
            assert_eq!(object["rpsl_pk"], key);
            assert_eq!(object["error_messages"], json!([error]));
            assert!(object["new_object_text"].is_null());
            assert!(object["submitted_object_text"].is_null());
        }
        assert!(!report.to_string().contains("pasted-secret"));
        // A busy write slot bounds classification: the report stays untyped.
        let busy = state.write_slot.clone().try_acquire_owned()?;
        let untyped = person("BAD-TEST").replace("phone:", "bogus:");
        let report = post(
            &state,
            "POST",
            batch(std::slice::from_ref(&untyped), password),
        )
        .await?;
        assert_eq!(report["objects"][0]["error_messages"], json!([INVALID]));
        assert!(report["objects"][0]["type"].is_null());
        assert_eq!(report["summary"]["failed_create"], 0);
        drop(busy);
        let report = post(&state, "POST", batch(&[untyped], password)).await?;
        assert_eq!(report["summary"]["failed_create"], 1);

        let report = post(&state, "POST", batch(&[person("ONE-TEST")], password)).await?;
        assert_eq!(report["summary"]["successful_create"], 1);
        let object = &report["objects"][0];
        assert_eq!(object["error_messages"], json!([]));
        assert_eq!(object["submitted_object_text"], person("ONE-TEST"));
        let stored = person("ONE-TEST").replace("last-modified: 2020-01-01T00:00:00Z\n", "");
        assert_eq!(object["new_object_text"], stored);

        // Wrong credentials stay one generic category; the type is public state.
        let changed = person("ONE-TEST").replace("Example Road", "Other Road");
        let report = post(
            &state,
            "POST",
            batch(&[changed.clone(), person("TWO-TEST")], "wrong"),
        )
        .await?;
        assert_eq!(report["summary"]["failed_modify"], 1);
        assert_eq!(report["summary"]["failed_create"], 1);
        assert_eq!(report["objects"][0]["error_messages"], json!([REJECTED]));
        assert!(!report.to_string().contains("Other Road"));
        let report = post(&state, "DELETE", batch(&[changed], "wrong")).await?;
        assert_eq!(report["summary"]["failed_delete"], 1);
        assert!(report["objects"][0]["submitted_object_text"].is_null());

        // Unparsable text and a second source are answered with a report too.
        let other = person("TWO-TEST").replace("source: TEST", "source: OTHER");
        let report = post(
            &state,
            "POST",
            batch(
                &[person("ONE-TEST"), "no attributes here".into(), other],
                password,
            ),
        )
        .await?;
        assert_eq!(report["summary"]["failed"], 3);
        assert_eq!(report["summary"]["failed_create"], 0);
        let errors = report["objects"]
            .as_array()
            .unwrap()
            .iter()
            .map(|object| object["error_messages"][0].as_str().unwrap())
            .collect::<Vec<_>>();
        assert_eq!(errors, [NOT_APPLIED, INVALID, ONE_SOURCE]);
        assert!(report["objects"][1]["rpsl_pk"].is_null());
        assert!(report["objects"][1]["object_class"].is_null());
        // A source without HTTP writes is one generic rejection, never a category.
        let foreign = person("ONE-TEST")
            .replace("source: TEST", "source: OTHER")
            .replace("phone:", "bogus:");
        let report = post(&state, "POST", batch(&[foreign], password)).await?;
        assert_eq!(report["objects"][0]["error_messages"], json!([REJECTED]));
        assert!(report["objects"][0]["type"].is_null());
        Ok(())
    }

    fn rejected(body: &Value, delete: bool) -> String {
        run(body, delete)
            .err()
            .expect("invalid request accepted")
            .to_string()
    }

    #[test]
    fn waiting_submission_does_not_block_a_queued_reader_in_a_one_worker_pool() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let store = Arc::new(Store::open(&directory.path().join("registry.redb"))?);
        let password = "synthetic submission proof";
        let hash = bcrypt::hash(password, 4)?;
        let maintainer = parse(&format!(
            "mntner: TEST-MNT\nauth: BCRYPT-PW {hash}\nmnt-by: TEST-MNT\nsource: TEST\n"
        ))
        .map_err(anyhow::Error::msg)?;
        store.replace_source("TEST", [Ok(maintainer)])?;
        let state = HttpState {
            store: Arc::clone(&store),
            sources: Arc::new(HashSet::from([String::from("TEST")])),
            partial: false,
            timeout: Duration::from_secs(2),
            body_slots: Arc::new(Semaphore::new(MAX_BODY_READERS)),
            write_slot: Arc::new(Semaphore::new(1)),
        };
        let runtime = tokio::runtime::Builder::new_current_thread()
            .max_blocking_threads(1)
            .enable_all()
            .build()?;
        runtime.block_on(async move {
            // A reader has a coherent view but has not yet queued its lookup.
            // Retain a cleanup handle so a regression fails without hanging the
            // test runtime's worker shutdown.
            let read_view = Arc::new(std::sync::Mutex::new(Some(
                Arc::clone(store.query_gate()).read_owned().await,
            )));
            let text = "person: Synthetic Contact\naddress: Example Road\nphone: +1 202 555 0100\ne-mail: noc@example.invalid\nnic-hdl: CONTACT-TEST\nmnt-by: TEST-MNT\nsource: TEST\n";
            let body = json!({"objects":[{"object_text":text}],"passwords":[password]}).to_string();
            let request = Request::builder().method("POST").uri("/v1/submit/").body(Body::from(body))?;
            let submission = tokio::spawn(submit(State(state.clone()), request));
            tokio::time::timeout(Duration::from_secs(2), async {
                while state.write_slot.available_permits() != 0 {
                    tokio::task::yield_now().await;
                }
            }).await?;
            let pending_view = Arc::clone(&read_view);
            let query = tokio::task::spawn_blocking(move || {
                let view = pending_view.lock().unwrap().take();
                drop(view);
            });
            let progress = tokio::time::timeout(Duration::from_secs(2), query).await;
            drop(read_view.lock().unwrap().take());
            let response = tokio::time::timeout(Duration::from_secs(5), submission).await??;
            ensure!(progress.is_ok(), "writer blocked the sole worker needed by its queued reader");
            assert_eq!(response.status(), StatusCode::OK);
            let bytes = read_body(response.into_body()).await.map_err(|_| anyhow!("invalid response body"))?;
            let report: Value = serde_json::from_slice(&bytes)?;
            assert_eq!(report["summary"]["successful_create"], 1);
            Ok(())
        })
    }

    fn partial(hashes: &[&str]) -> Result<(tempfile::TempDir, HttpState)> {
        let directory = tempfile::tempdir()?;
        let store = Arc::new(Store::open(&directory.path().join("registry.redb"))?);
        let auth: String = hashes
            .iter()
            .map(|hash| format!("auth: BCRYPT-PW {hash}\n"))
            .collect();
        let maintainer = parse(&format!(
            "mntner: TEST-MNT\n{auth}mnt-by: TEST-MNT\nsource: TEST\n"
        ))
        .map_err(anyhow::Error::msg)?;
        store.replace_source("TEST", [Ok(maintainer)])?;
        let state = HttpState {
            store,
            sources: Arc::new(HashSet::from([String::from("TEST")])),
            partial: true,
            timeout: Duration::from_secs(2),
            body_slots: Arc::new(Semaphore::new(MAX_BODY_READERS)),
            write_slot: Arc::new(Semaphore::new(1)),
        };
        Ok((directory, state))
    }

    fn holder(class: &str, handle: &str, extra: &str) -> String {
        format!(
            "{class}: Synthetic Contact\naddress: Example Road\nphone: +1 202 555 0100\ne-mail: noc@example.invalid\nnic-hdl: {handle}\n{extra}source: TEST\n"
        )
    }

    fn outcomes(report: &Value) -> Vec<(Option<&str>, Option<&str>)> {
        report["objects"]
            .as_array()
            .unwrap()
            .iter()
            .map(|object| {
                assert_eq!(
                    object["successful"],
                    object["error_messages"] == json!([]),
                    "{object}"
                );
                (
                    object["type"].as_str(),
                    object["error_messages"][0].as_str(),
                )
            })
            .collect()
    }

    #[tokio::test]
    async fn a_partial_submission_commits_what_stays_valid_without_the_rest() -> Result<()> {
        const DENIED: &str = "authorization failed, or the object to delete does not exist";
        let password = "synthetic partial proof";
        let (_directory, state) = partial(&[&bcrypt::hash(password, 4)?])?;
        let batch = |objects: Vec<String>| json!({"objects": objects.iter().map(|text| json!({"object_text": text})).collect::<Vec<_>>(), "passwords": [password]});
        let own = "mnt-by: TEST-MNT\n";
        let objects = vec![
            // Valid only through the next ones, of which the last is refused.
            holder(
                "role",
                "FIRST-TEST",
                &format!("admin-c: SECOND-TEST\n{own}"),
            ),
            holder(
                "role",
                "SECOND-TEST",
                &format!("admin-c: DENIED-TEST\n{own}"),
            ),
            holder("person", "DENIED-TEST", "mnt-by: NONE-MNT\n"),
            holder("role", "GOOD-TEST", &format!("admin-c: ONE-TEST\n{own}")),
            holder("person", "ONE-TEST", own),
            holder("person", "ONE-TEST", own),
            holder("person", "BAD-TEST", own).replace("phone:", "bogus:"),
            holder("person", "BAD-TEST", own),
            holder("person", "ELSE-TEST", own).replace("source: TEST", "source: ELSE"),
            "nonsense".into(),
        ];
        let report = post(&state, "POST", batch(objects)).await?;
        let missing = Some("referenced contact does not exist");
        assert_eq!(
            outcomes(&report),
            [
                (Some("create"), missing),
                (Some("create"), missing),
                (Some("create"), Some(DENIED)),
                (Some("create"), None),
                (Some("create"), None),
                (
                    // Its twin was just created.
                    Some("modify"),
                    Some("duplicate authoritative object identity in submission")
                ),
                (Some("create"), Some(INVALID)),
                (
                    Some("create"),
                    Some("duplicate authoritative object identity in submission")
                ),
                (Some("create"), Some(ONE_SOURCE)),
                (None, Some(INVALID)),
            ]
        );
        assert_eq!(report["summary"]["successful_create"], 2);
        assert_eq!(report["summary"]["failed"], 8);
        assert!(report["objects"][3]["new_object_text"].is_string());
        assert!(report["objects"][0]["new_object_text"].is_null());
        // Both in one transaction, with consecutive serials.
        assert_eq!(state.store.nrtm3_journal_bounds("TEST")?, Some((1, 2)));

        // A contact stays while the deletion of its last referrer is refused.
        let report = post(
            &state,
            "DELETE",
            batch(vec![
                holder("person", "ONE-TEST", own),
                holder("person", "NONE-TEST", own),
            ]),
        )
        .await?;
        let kept = (Some("delete"), Some("object still has strong references"));
        assert_eq!(outcomes(&report), [kept, (Some("delete"), Some(DENIED))]);
        let role = holder("role", "GOOD-TEST", &format!("admin-c: ONE-TEST\n{own}"));
        let person = holder("person", "ONE-TEST", own);
        let report = post(&state, "DELETE", batch(vec![person, role])).await?;
        assert_eq!(report["summary"]["successful_delete"], 2);
        assert_eq!(state.store.nrtm3_journal_bounds("TEST")?, Some((1, 4)));

        // The name of a deleted contact is protected, for this object only.
        let report = post(
            &state,
            "POST",
            batch(vec![
                holder("person", "ONE-TEST", own),
                holder("person", "NEW-TEST", own),
            ]),
        )
        .await?;
        assert_eq!(
            outcomes(&report),
            [(Some("create"), Some(REJECTED)), (Some("create"), None)]
        );
        Ok(())
    }

    #[tokio::test]
    async fn a_partial_submission_checks_each_password_once() -> Result<()> {
        // Each try would check the passwords and charge for the replacement
        // hash again. One submission may spend 32 checks of this cost.
        let password = "synthetic costly proof";
        let (_directory, state) = partial(&[
            &bcrypt::hash("another synthetic proof", 12)?,
            &bcrypt::hash(password, 12)?,
        ])?;
        let mut objects: Vec<_> = (0..30)
            .map(|index| {
                let extra = "admin-c: NONE-TEST\nmnt-by: TEST-MNT\n";
                json!({"object_text": holder("role", &format!("R{index}-TEST"), extra)})
            })
            .collect();
        objects.push(json!({"object_text": holder("person", "LAST-TEST", "mnt-by: TEST-MNT\n")}));
        objects.push(json!({"object_text": "mntner: TEST-MNT\nadmin-c: LAST-TEST\nupd-to: noc@example.invalid\nauth: BCRYPT-PW DummyValue\nmnt-by: TEST-MNT\nsource: TEST\n"}));
        let body = json!({"objects": objects, "passwords": [password]});
        let report = post(&state, "POST", body).await?;
        assert_eq!(report["summary"]["successful"], 2, "{report}");
        assert_eq!(report["objects"][31]["type"], "modify");
        assert_eq!(
            report["objects"][29]["error_messages"],
            json!(["referenced contact does not exist"])
        );
        Ok(())
    }

    #[test]
    fn decodes_ordered_text_and_attributes_for_one_source() -> Result<()> {
        let second = json!({"attributes":[
            {"name":"role","value":"Example Role"},
            {"name":"mnt-by","value":["ONE-MNT","TWO-MNT"]},
            {"name":"remarks","value":"First line\r\n+ continuation"},
            {"name":"nic-hdl","value":"TEST2-TEST"},
            {"name":"source","value":"TEST"}
        ]});
        let mut input = body(vec![contact("test"), second]);
        input["passwords"] = json!(["one", "one", "two"]);
        let result = run(&input, false)?;
        assert_eq!(result.source, "TEST");
        assert_eq!(&*result.passwords, &["one", "two"]);
        assert_eq!(result.changes.len(), 2);
        assert!(matches!(&result.changes[0], Change::Upsert(object) if object.key == "TEST1-TEST"));
        assert!(matches!(&result.changes[1], Change::Upsert(object)
            if object.key == "TEST2-TEST"
                && object.text.contains("mnt-by: ONE-MNT, TWO-MNT\n")
                && object.text.contains("remarks: First line\r\n+ continuation\n")));
        Ok(())
    }

    #[test]
    fn uses_delete_method_and_rejects_inline_metadata() -> Result<()> {
        let mut input = body(vec![contact("TEST")]);
        input["delete_reason"] = json!("synthetic deletion reason");
        assert!(matches!(&run(&input, true)?.changes[0], Change::Delete(_)));
        assert!(matches!(&run(&input, false)?.changes[0], Change::Upsert(_)));
        for meta in [
            "delete: synthetic reason",
            "Password: synthetic-password",
            "+ override: synthetic-secret",
            "api-key: synthetic-key",
            "suspension: suspend",
        ] {
            let mut object = contact("TEST");
            object["object_text"] = json!(format!(
                "{}{meta}\n",
                object["object_text"].as_str().unwrap()
            ));
            let message = rejected(&body(vec![object]), false);
            assert_eq!(
                message,
                "inline submission metadata is unsupported in HTTP objects"
            );
            assert!(!message.contains("synthetic"));
        }
        // Free text folded under an attribute is not metadata.
        for text in [
            "+ Delete: old entry, see website",
            "  API-Key: rotation is described at example.net",
            "\tsuspension: none",
            "+ contact: override desk",
        ] {
            let mut object = contact("TEST");
            object["object_text"] = json!(format!(
                "{}remarks: Peering policy\n{text}\n",
                object["object_text"].as_str().unwrap()
            ));
            let decoded = run(&body(vec![object]), false)?;
            assert!(decoded.changes[0].object().text.contains(text));
        }
        assert!(inline_metadata("  password: synthetic") && inline_metadata("+Override : x"));
        Ok(())
    }

    #[test]
    fn rejects_ambiguous_shapes_mixed_sources_and_injected_attributes() {
        let mixed = serde_json::to_vec(&body(vec![contact("TEST"), contact("OTHER")])).unwrap();
        let Ok(Decoded::Rejected(lines)) = decode_http(&mixed, false, false, false, false) else {
            panic!("mixed sources must be answered with a report");
        };
        assert_eq!(
            lines.iter().map(|line| line.error).collect::<Vec<_>>(),
            [Some(NOT_APPLIED), Some(ONE_SOURCE)]
        );
        let mut both = contact("TEST");
        both["attributes"] = json!([{"name":"source", "value":"TEST"}]);
        assert!(rejected(&body(vec![both]), false).contains("object 1"));

        for injected in [
            json!({"name":"remarks\nsource","value":"TEST"}),
            json!({"name":"remarks","value":"comment\nsource: OTHER"}),
            json!({"name":"remarks","value":["comment\n","source: OTHER"]}),
        ] {
            let object = json!({"attributes":[
                {"name":"person","value":"Example"},
                injected,
                {"name":"nic-hdl","value":"TEST1-TEST"},
                {"name":"source","value":"TEST"}
            ]});
            assert!(rejected(&body(vec![object]), false).contains("object 1"));
        }
    }

    #[test]
    fn scoped_api_token_requires_explicit_enablement_and_no_other_credential() -> Result<()> {
        let key = format!("{}-0000-4000-8000-{}", "0".repeat(8), "0".repeat(12));
        let mut input = json!({"objects":[contact("TEST")],"api_keys":[key]});
        assert!(ready(&input, false).is_err());
        let parsed = ready(&input, true)?;
        assert!(parsed.passwords.is_empty());
        assert!(parsed.api_key.is_some());
        for (field, value) in [
            ("passwords", json!(["synthetic"])),
            ("override", json!("synthetic")),
            ("api_keys", json!([key, key])),
            ("api_keys", json!(["invalid"])),
        ] {
            input[field] = value;
            assert!(ready(&input, true).is_err());
            input.as_object_mut().unwrap().remove(field);
        }
        Ok(())
    }

    #[test]
    fn rejects_unsupported_credentials_and_size_limits_with_redacted_errors() {
        for (field, value) in [
            ("override", json!("sensitive override")),
            ("api_keys", json!(["sensitive token"])),
            ("passwords", json!(["sensitive\nsecond"])),
            ("passwords", json!(["é".repeat(37)])),
            ("passwords", json!([])),
        ] {
            let mut input = body(vec![contact("TEST")]);
            input[field] = value;
            assert!(!rejected(&input, false).contains("sensitive"));
        }
        let mut input = body(vec![contact("TEST")]);
        input["passwords"] = json!(
            (0..=MAX_PASSWORDS)
                .map(|index| index.to_string())
                .collect::<Vec<_>>()
        );
        assert_eq!(
            rejected(&input, false),
            "too many distinct HTTP submission passwords"
        );
        assert!(rejected(&body(vec![contact("TEST"); MAX_CHANGES + 1]), false).contains("number"));
        let oversized = vec![b' '; MAX_BODY_BYTES + 1];
        assert_eq!(
            decode_http(&oversized, false, false, false, false)
                .err()
                .expect("oversized body accepted")
                .to_string(),
            "HTTP submission exceeds byte limit"
        );
        let malformed = b"{\"passwords\":[\"sensitive-token\"],\"objects\":[";
        assert_eq!(
            decode_http(malformed, false, false, false, false)
                .err()
                .expect("malformed body accepted")
                .to_string(),
            "invalid HTTP submission JSON"
        );
    }

    #[tokio::test]
    async fn bounds_http_body_and_builds_redacted_atomic_reports() -> Result<()> {
        assert!(matches!(
            read_body(Body::from(vec![b' '; MAX_BODY_BYTES + 1])).await,
            Err(StatusCode::PAYLOAD_TOO_LARGE)
        ));
        let body = read_body(Body::from("test input")).await.unwrap();
        assert_eq!(&*body, b"test input");

        let lines = |actions: [&'static str; 2]| {
            [("person", "TEST1-TEST"), ("mntner", "TEST-MNT")]
                .into_iter()
                .zip(actions)
                .map(|((class, key), action)| Line {
                    class: Some(class.into()),
                    key: Some(key.into()),
                    action: Some(action),
                    submitted: Some("auth: synthetic".into()),
                    ..Line::default()
                })
                .collect::<Vec<_>>()
        };
        let success = report(lines(["create", "modify"]));
        assert_eq!(success.status(), StatusCode::OK);
        let payload: Value = serde_json::from_slice(
            &axum::body::to_bytes(success.into_body(), MAX_BODY_BYTES).await?,
        )?;
        assert_eq!(payload["summary"]["successful_create"], 1);
        assert_eq!(payload["summary"]["successful_modify"], 1);
        assert_eq!(payload["objects"][1]["type"], "modify");
        assert_eq!(payload["objects"][1]["rpsl_pk"], "TEST-MNT");
        assert_eq!(
            payload["objects"][1]["submitted_object_text"],
            "auth: synthetic"
        );
        assert!(payload["objects"][1]["new_object_text"].is_null());

        let failed = report(fail(lines(["delete", "delete"]), REJECTED));
        let payload: Value = serde_json::from_slice(
            &axum::body::to_bytes(failed.into_body(), MAX_BODY_BYTES).await?,
        )?;
        assert_eq!(payload["summary"]["failed_delete"], 2);
        assert_eq!(payload["objects"][0]["type"], "delete");
        assert_eq!(payload["objects"][0]["rpsl_pk"], "TEST1-TEST");
        assert!(payload["objects"][0]["submitted_object_text"].is_null());
        assert_eq!(
            payload["objects"][0]["error_messages"],
            json!(["submission rejected"])
        );
        Ok(())
    }
}
