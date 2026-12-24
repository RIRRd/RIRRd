//! Bundled, read-only console. Registry HTTP remains loopback-only.
use anyhow::Result;
use axum::{
    Router,
    body::Bytes,
    extract::Request,
    extract::State,
    http::{
        HeaderMap, HeaderValue, StatusCode,
        header::{
            ACCEPT_ENCODING, CACHE_CONTROL, CONTENT_ENCODING, CONTENT_SECURITY_POLICY,
            CONTENT_TYPE, ETAG, IF_NONE_MATCH, LOCATION, REFERRER_POLICY, VARY,
            X_CONTENT_TYPE_OPTIONS,
        },
    },
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::get,
};
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::{io::Write as _, sync::LazyLock};

use crate::config::NodeConfig;

#[derive(Clone, Serialize)]
pub struct Metadata {
    pub mode: &'static str,
    pub version: &'static str,
    pub node: NodeConfig,
    pub sources: Vec<String>,
    pub whois_listen: String,
    pub max_connections: usize,
    pub database_cache_mib: usize,
}

/// One file of the console, compressed once instead of for every visitor.
struct File {
    path: &'static str,
    kind: &'static str,
    plain: &'static [u8],
    gzip: Bytes,
    tag: String,
}

static FILES: LazyLock<Vec<File>> = LazyLock::new(|| {
    const JS: &str = "text/javascript; charset=utf-8";
    macro_rules! files {
        ($($path:literal $kind:expr => $name:literal),* $(,)?) => {
            vec![$(File::new(
                $path,
                $kind,
                include_bytes!(concat!("../web/dashboard/", $name)),
            )),*]
        };
    }
    files![
        "/ui/" "text/html; charset=utf-8" => "index.html",
        "/ui/style.css" "text/css; charset=utf-8" => "style.css",
        "/ui/app.js" JS => "app.js",
        "/ui/charts.js" JS => "charts.js",
        "/ui/results.js" JS => "results.js",
        "/ui/rpki.js" JS => "rpki.js",
        "/ui/network.json" "application/json" => "network.json",
        "/ui/mark.svg" "image/svg+xml" => "mark.svg",
    ]
});

impl File {
    fn new(path: &'static str, kind: &'static str, plain: &'static [u8]) -> Self {
        let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::best());
        // Writing to memory cannot fail.
        encoder.write_all(plain).expect("compress a bundled file");
        let gzip = encoder.finish().expect("compress a bundled file").into();
        let hash = Sha256::digest(plain)[..12]
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>();
        Self {
            path,
            kind,
            plain,
            gzip,
            tag: format!("\"{hash}\""),
        }
    }

    fn serve(&self, request: &HeaderMap) -> Response {
        let named = |name, wanted: &str| {
            request
                .get_all(name)
                .iter()
                .filter_map(|value| value.to_str().ok())
                .flat_map(|value| value.split(','))
                .any(|item| item.trim().trim_start_matches("W/") == wanted)
        };
        // Browsers keep the files and ask whether they changed.
        let common = [
            (ETAG, self.tag.as_str()),
            (CACHE_CONTROL, "no-cache"),
            (VARY, "Accept-Encoding"),
        ];
        if named(IF_NONE_MATCH, &self.tag) {
            return (StatusCode::NOT_MODIFIED, common).into_response();
        }
        let kind = [(CONTENT_TYPE, self.kind)];
        if named(ACCEPT_ENCODING, "gzip") {
            return (
                common,
                kind,
                [(CONTENT_ENCODING, "gzip")],
                self.gzip.clone(),
            )
                .into_response();
        }
        (common, kind, self.plain).into_response()
    }
}

async fn headers(request: Request, next: Next) -> Response {
    let mut response = next.run(request).await;
    let headers = response.headers_mut();
    headers.insert(CONTENT_SECURITY_POLICY,"default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'".parse().unwrap());
    headers.insert(X_CONTENT_TYPE_OPTIONS, "nosniff".parse().unwrap());
    headers.insert(REFERRER_POLICY, "no-referrer".parse().unwrap());
    headers
        .entry(CACHE_CONTROL)
        .or_insert(HeaderValue::from_static("no-store"));
    response
}

pub fn router(
    metadata: Metadata,
    configured: Vec<String>,
    store: std::sync::Arc<crate::storage::Store>,
    prefix_lists: bool,
) -> Result<Router> {
    // The data of a source stays after a reload removes the source.
    let sources: std::sync::Arc<[String]> = configured.into();
    let mut metadata = serde_json::to_value(metadata)?;
    if store.bgp.get().is_some() {
        metadata["bgp"] = true.into();
    }
    if prefix_lists {
        metadata["prefix_lists"] = true.into();
    }
    if store.rpki_configured {
        metadata["rpki"] = true.into();
    }
    let metadata = Bytes::from(serde_json::to_vec(&metadata)?);
    let mut files = Router::new();
    for file in FILES.iter() {
        files = files.route(
            file.path,
            get(move |request: HeaderMap| async move { file.serve(&request) }),
        );
    }
    Ok(files
        .route(
            "/",
            get(|| async { (StatusCode::FOUND, [(LOCATION, "/ui/")]) }),
        )
        .route(
            "/ui",
            get(|| async { (StatusCode::PERMANENT_REDIRECT, [(LOCATION, "/ui/")]) }),
        )
        .route(
            "/ui/meta.json",
            get(|State(bytes): State<Bytes>| async {
                ([(CONTENT_TYPE, "application/json")], bytes).into_response()
            }),
        )
        .route(
            "/ui/mirrors.json",
            get(move || {
                let (store, sources) = (store.clone(), sources.clone());
                async move {
                    let result = tokio::task::spawn_blocking(move || -> Result<_> {
                        store.query_view()?.run(|| {
                            let mut counts = store.class_counts()?;
                            counts.retain(|source, _| sources.contains(source));
                            let total: u64 = counts.values().flat_map(|c| c.values()).sum();
                            Ok(serde_json::json!({
                                "sources":store.mirror_status(),
                                "total_objects":total,
                                "class_counts":counts,
                            }))
                        })
                    })
                    .await;
                    match result {
                        Ok(Ok(value)) => axum::Json(value).into_response(),
                        _ => StatusCode::SERVICE_UNAVAILABLE.into_response(),
                    }
                }
            }),
        )
        .with_state(metadata)
        .layer(middleware::from_fn(headers)))
}
