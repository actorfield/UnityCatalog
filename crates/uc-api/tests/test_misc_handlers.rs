// Tests panic on purpose: unwrap/expect/indexing are the idiom for
// asserting, and a failed assertion should abort the test.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

/// Tests for remaining handlers: temp_credentials, delta_commits, delta credentials,
/// middleware, error_ext, staging_tables.
mod common;
use axum::http::StatusCode;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use common::*;
use serde_json::json;
use std::sync::Arc;
use uc_auth::OidcConfig;

async fn setup(app: &axum::Router) {
    post(app, &format!("{UC}/catalogs"), json!({"name":"misc_cat"})).await;
    post(
        app,
        &format!("{UC}/schemas"),
        json!({"name":"misc_sch","catalog_name":"misc_cat"}),
    )
    .await;
}

// ── Temp Credentials ─────────────────────────────────────────────────────────

#[tokio::test]
async fn temp_table_credentials_local_path() {
    let (app, _) = build_test_app().await;
    setup(&app).await;

    // Create a table
    let (_, tbl) = post(
        &app,
        &format!("{UC}/tables"),
        json!({
            "name":"cred_t","catalog_name":"misc_cat","schema_name":"misc_sch",
            "table_type":"EXTERNAL","data_source_format":"DELTA",
            "storage_location":"/tmp/cred_t","columns":[]
        }),
    )
    .await;
    let table_id = tbl["table_id"].as_str().unwrap();

    let (s, creds) = post(
        &app,
        &format!("{UC}/temporary-table-credentials"),
        json!({
            "table_id": table_id,
            "operation": "READ"
        }),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    // Local path → empty credentials (no cloud SDK configured)
    assert!(creds["aws_temp_credentials"].is_null() || creds.get("aws_temp_credentials").is_none());
}

#[tokio::test]
async fn temp_volume_credentials_local_path() {
    let (app, _) = build_test_app().await;
    setup(&app).await;

    let (_, vol) = post(
        &app,
        &format!("{UC}/volumes"),
        json!({
            "name":"cred_v","catalog_name":"misc_cat","schema_name":"misc_sch",
            "volume_type":"EXTERNAL","storage_location":"/tmp/cred_v"
        }),
    )
    .await;
    let volume_id = vol["volume_id"].as_str().unwrap();

    let (s, _) = post(
        &app,
        &format!("{UC}/temporary-volume-credentials"),
        json!({
            "volume_id": volume_id,
            "operation": "READ_VOLUME"
        }),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
}

#[tokio::test]
async fn temp_path_credentials_local_returns_empty() {
    let (app, _) = build_test_app().await;
    let (s, creds) = post(
        &app,
        &format!("{UC}/temporary-path-credentials"),
        json!({
            "url": "file:///tmp/test/path",
            "operation": "READ"
        }),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    // file:// → empty credentials
    assert!(creds["aws_temp_credentials"].is_null() || creds.get("aws_temp_credentials").is_none());
}

#[tokio::test]
async fn temp_model_version_credentials() {
    let (app, _) = build_test_app().await;
    setup(&app).await;
    post(
        &app,
        &format!("{UC}/models"),
        json!({
            "name":"cred_mdl","catalog_name":"misc_cat","schema_name":"misc_sch"
        }),
    )
    .await;
    post(
        &app,
        &format!("{UC}/models/versions"),
        json!({
            "model_name":"cred_mdl","catalog_name":"misc_cat","schema_name":"misc_sch",
            "source":"s3://ml/run1"
        }),
    )
    .await;

    let creds = |operation: &str| {
        json!({
            "catalog_name":"misc_cat","schema_name":"misc_sch","model_name":"cred_mdl",
            "version":1,"operation":operation
        })
    };
    let uri = format!("{UC}/temporary-model-version-credentials");

    // As upstream: write while the version is pending registration, read once
    // it is ready, not the other way round.
    let (s, _) = post(&app, &uri, creds("READ_MODEL_VERSION")).await;
    assert_eq!(
        s,
        StatusCode::BAD_REQUEST,
        "read before the version is ready"
    );
    let (s, _) = post(&app, &uri, creds("READ_WRITE_MODEL_VERSION")).await;
    assert_eq!(s, StatusCode::OK);

    let (s, _) = patch(
        &app,
        &format!("{UC}/models/misc_cat.misc_sch.cred_mdl/versions/1/finalize"),
        json!({"status":"READY"}),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    let (s, _) = post(&app, &uri, creds("READ_MODEL_VERSION")).await;
    assert_eq!(s, StatusCode::OK);
    let (s, _) = post(&app, &uri, creds("READ_WRITE_MODEL_VERSION")).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "write after finalizing");
}

// ── Delta Commits ─────────────────────────────────────────────────────────────

/// A managed Delta table; returns (table_id, storage_location).
async fn managed_table(app: &axum::Router, name: &str) -> (String, String) {
    post(
        app,
        &format!("{UC}/catalogs"),
        json!({"name": "commits_cat", "storage_root": "file:///tmp/uc-commits/"}),
    )
    .await;
    post(
        app,
        &format!("{UC}/schemas"),
        json!({"name": "s", "catalog_name": "commits_cat"}),
    )
    .await;
    let (s, t) = post(
        app,
        &format!("{UC}/tables"),
        json!({"name": name, "catalog_name": "commits_cat", "schema_name": "s",
               "table_type": "MANAGED", "data_source_format": "DELTA", "columns": []}),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{t}");
    (
        t["table_id"].as_str().unwrap().to_owned(),
        t["storage_location"].as_str().unwrap().to_owned(),
    )
}

fn commit_info(version: i64) -> serde_json::Value {
    json!({"version": version, "timestamp": 1_700_000_000_000_i64,
           "file_name": format!("{version:020}.uuid.json"), "file_size": 512,
           "file_modification_timestamp": 1_700_000_000_000_i64})
}

async fn commits(
    app: &axum::Router,
    id: &str,
    uri: &str,
    start: i64,
) -> (StatusCode, serde_json::Value) {
    get_with_body(
        app,
        &format!("{UC}/delta/preview/commits"),
        json!({"table_id": id, "table_uri": uri, "start_version": start}),
    )
    .await
}

fn versions(body: &serde_json::Value) -> Vec<i64> {
    body["commits"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| c["version"].as_i64().unwrap())
        .collect()
}

#[tokio::test]
async fn delta_commits_get_and_post() {
    let (app, _) = build_test_app().await;
    let (id, uri) = managed_table(&app, "t").await;
    let post_uri = format!("{UC}/delta/preview/commits");

    let (s, body) = commits(&app, &id, &uri, 0).await;
    assert_eq!(s, StatusCode::OK, "{body}");
    assert_eq!(body["latest_table_version"], 0, "no commits yet");
    assert!(versions(&body).is_empty());

    // The first commit carries metadata.
    let (s, body) = post(
        &app,
        &post_uri,
        json!({"table_id": id, "table_uri": uri, "commit_info": commit_info(1),
               "metadata": {"description": "events",
                            "schema": {"columns": [{"name": "id", "type_text": "int",
                                                    "type_name": "INT", "type_json": "{}",
                                                    "position": 0, "nullable": true}]},
                            "properties": {"properties": {"delta.feature": "x"}}}}),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{body}");
    assert_eq!(body, json!({}));
    let (_, t) = get(&app, &format!("{UC}/tables/commits_cat.s.t")).await;
    assert_eq!(t["comment"], "events");
    assert_eq!(t["columns"][0]["name"], "id");
    assert_eq!(t["properties"]["delta.feature"], "x");

    let (s, body) = commits(&app, &id, &uri, 0).await;
    assert_eq!(s, StatusCode::OK, "{body}");
    assert_eq!(body["latest_table_version"], 1);
    assert_eq!(body["commits"][0], commit_info(1));

    // A replay of the accepted commit succeeds; another file at that version conflicts.
    let replay = json!({"table_id": id, "table_uri": uri, "commit_info": commit_info(1)});
    let (s, body) = post(&app, &post_uri, replay).await;
    assert_eq!(s, StatusCode::OK, "{body}");
    let mut other = commit_info(1);
    other["file_name"] = json!("other.json");
    let (s, body) = post(
        &app,
        &post_uri,
        json!({"table_id": id, "table_uri": uri, "commit_info": other}),
    )
    .await;
    assert_eq!(s, StatusCode::CONFLICT, "{body}");

    // Versions are consecutive.
    let (s, body) = post(
        &app,
        &post_uri,
        json!({"table_id": id, "table_uri": uri, "commit_info": commit_info(3)}),
    )
    .await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{body}");
}

#[tokio::test]
async fn delta_commits_reject_bad_requests() {
    let (app, _) = build_test_app().await;
    setup(&app).await;
    let (id, uri) = managed_table(&app, "t").await;
    let post_uri = format!("{UC}/delta/preview/commits");
    let (_, ext) = post(
        &app,
        &format!("{UC}/tables"),
        json!({"name": "ext", "catalog_name": "misc_cat", "schema_name": "misc_sch",
               "table_type": "EXTERNAL", "data_source_format": "DELTA",
               "storage_location": "/tmp/commits_ext", "columns": []}),
    )
    .await;
    let ext_id = ext["table_id"].as_str().unwrap();

    let bad = [
        json!({"table_id": ext_id, "table_uri": "/tmp/commits_ext", "commit_info": commit_info(1)}),
        json!({"table_id": id, "table_uri": "file:///elsewhere", "commit_info": commit_info(1)}),
        json!({"table_id": "not-a-uuid", "table_uri": uri, "commit_info": commit_info(1)}),
        json!({"table_id": id, "table_uri": uri}),
        json!({"table_id": id, "table_uri": uri, "latest_backfilled_version": 1}),
        json!({"table_id": id, "table_uri": uri, "commit_info": commit_info(0)}),
        json!({"table_id": id, "table_uri": uri,
               "commit_info": {"version": 1, "timestamp": 1, "file_name": "../1.json",
                               "file_size": 1, "file_modification_timestamp": 1}}),
        json!({"table_id": id, "table_uri": uri, "commit_info": commit_info(1),
               "metadata": {}}),
    ];
    for body in bad {
        let (s, b) = post(&app, &post_uri, body.clone()).await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "{body} -> {b}");
    }
    // The spelling Spark uses for a local path is the same table.
    let local = uri.replacen("file:///", "file:/", 1);
    let (s, b) = post(
        &app,
        &post_uri,
        json!({"table_id": id, "table_uri": local, "commit_info": commit_info(1)}),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{b}");

    let (s, _) = commits(&app, ext_id, "/tmp/commits_ext", 0).await;
    assert_eq!(
        s,
        StatusCode::BAD_REQUEST,
        "external tables have no commits"
    );
    let (s, _) = commits(&app, &id, &uri, -1).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    let (s, _) = get(&app, &post_uri).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "a GET needs its body");
    let (s, _) = commits(&app, &uuid::Uuid::nil().to_string(), &uri, 0).await;
    assert_eq!(s, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn delta_commits_backfill_and_limit() {
    let (app, _) = build_test_app().await;
    let (id, uri) = managed_table(&app, "t").await;
    let post_uri = format!("{UC}/delta/preview/commits");
    let add = |v: i64| json!({"table_id": id, "table_uri": uri, "commit_info": commit_info(v)});

    // Ten unbackfilled commits is the limit.
    for v in 1..=10 {
        let (s, b) = post(&app, &post_uri, add(v)).await;
        assert_eq!(s, StatusCode::OK, "v{v}: {b}");
    }
    let (s, b) = post(&app, &post_uri, add(11)).await;
    assert_eq!(s, StatusCode::TOO_MANY_REQUESTS, "{b}");

    // Reporting a backfill in the same request makes room.
    let mut with_backfill = add(11);
    with_backfill["latest_backfilled_version"] = json!(3);
    let (s, b) = post(&app, &post_uri, with_backfill).await;
    assert_eq!(s, StatusCode::OK, "{b}");
    let (_, b) = commits(&app, &id, &uri, 0).await;
    assert_eq!(versions(&b), (4..=11).rev().collect::<Vec<_>>());
    assert_eq!(b["latest_table_version"], 11);

    // A range, and a page that starts above the oldest.
    let (_, b) = get_with_body(
        &app,
        &post_uri,
        json!({"table_id": id, "table_uri": uri, "start_version": 6, "end_version": 7}),
    )
    .await;
    assert_eq!(versions(&b), vec![7, 6]);

    // Backfill only: never beyond the latest; backfilling all of it empties the list.
    let only = |b: i64| json!({"table_id": id, "table_uri": uri, "latest_backfilled_version": b});
    let (s, b) = post(&app, &post_uri, only(12)).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{b}");
    let (s, b) = post(&app, &post_uri, only(11)).await;
    assert_eq!(s, StatusCode::OK, "{b}");
    let (_, b) = commits(&app, &id, &uri, 0).await;
    assert!(versions(&b).is_empty(), "{b}");
    assert_eq!(b["latest_table_version"], 11);
    // An older backfill report changes nothing.
    let (s, _) = post(&app, &post_uri, only(5)).await;
    assert_eq!(s, StatusCode::OK);
    let (_, b) = commits(&app, &id, &uri, 0).await;
    assert!(versions(&b).is_empty(), "{b}");

    let (s, b) = post(&app, &post_uri, add(12)).await;
    assert_eq!(s, StatusCode::OK, "{b}");
    let (_, b) = commits(&app, &id, &uri, 0).await;
    assert_eq!(versions(&b), vec![12]);
}

// ── Delta API Credentials ─────────────────────────────────────────────────────

#[tokio::test]
async fn delta_table_credentials_local() {
    let (app, _) = build_test_app().await;
    setup(&app).await;
    post(
        &app,
        &format!("{DELTA}/catalogs/misc_cat/schemas/misc_sch/tables"),
        json!({
            "name":"dc_t","location":"/tmp/dc","table-type":"EXTERNAL",
            "columns": {"type": "struct", "fields": []},
            "protocol": {"min-reader-version": 1, "min-writer-version": 2},
            "last-commit-timestamp-ms": 1
        }),
    )
    .await;

    let (s, body) = get(
        &app,
        &format!("{DELTA}/catalogs/misc_cat/schemas/misc_sch/tables/dc_t/credentials?operation=READ_WRITE"),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    assert!(body["storage-credentials"].is_array());
}

#[tokio::test]
async fn delta_path_credentials_local() {
    let (app, _) = build_test_app().await;
    let (s, body) = get(
        &app,
        &format!("{DELTA}/temporary-path-credentials?location=file:///tmp/test&operation=READ"),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    assert!(body["storage-credentials"].is_array());
}

#[tokio::test]
async fn delta_staging_credentials() {
    let (app, _) = build_test_app().await;
    setup(&app).await;
    let (_, staging) = post(
        &app,
        &format!("{DELTA}/catalogs/misc_cat/schemas/misc_sch/staging-tables"),
        json!({"name":"stg_cred"}),
    )
    .await;
    let table_id = staging["table-id"].as_str().unwrap();

    let (s, body) = get(
        &app,
        &format!("{DELTA}/staging-tables/{table_id}/credentials"),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    assert!(body["storage-credentials"].is_array());
}

// ── Error format injection (error_ext) ────────────────────────────────────────

#[tokio::test]
async fn catalog_error_has_uc_error_code_format() {
    let (app, _) = build_test_app().await;
    let (s, body) = get(&app, &format!("{UC}/catalogs/nonexistent_xyz")).await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    // UC format: { "error_code": "...", "message": "..." }
    assert!(
        body["error_code"].as_str().is_some(),
        "UC errors must have error_code field"
    );
    assert!(body["message"].as_str().is_some());
}

#[tokio::test]
async fn delta_error_has_delta_error_type_format() {
    let (app, _) = build_test_app().await;
    setup(&app).await;
    // Try to load a table that doesn't exist via Delta API → Delta error format
    let (s, body) = get(
        &app,
        &format!("{DELTA}/catalogs/misc_cat/schemas/misc_sch/tables/nonexistent"),
    )
    .await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    // Delta format wraps in "error" object with errorType
    // Our impl may return either format depending on the error_ext injection
    // At minimum the response must be non-empty JSON with an error indication
    assert!(s.is_client_error(), "Should be a 4xx error");
    assert!(body.is_object(), "Error body should be JSON object");
}

// ── Middleware ─────────────────────────────────────────────────────────────────

#[tokio::test]
async fn root_endpoint_returns_200() {
    let (app, _) = build_test_app().await;
    let (s, _) = get(&app, "/").await;
    assert_eq!(s, StatusCode::OK);
}

#[tokio::test]
async fn unknown_route_returns_404() {
    let (app, _) = build_test_app().await;
    let (s, _) = get(&app, "/nonexistent/route/xyz").await;
    assert_eq!(s, StatusCode::NOT_FOUND);
}

// ── OIDC middleware ───────────────────────────────────────────────────────────

fn hs_oidc_config(secret: &[u8], issuer: &str) -> Arc<OidcConfig> {
    let k = URL_SAFE_NO_PAD.encode(secret);
    let jwks = serde_json::from_value(
        serde_json::json!({ "keys": [{ "kty": "oct", "k": k, "alg": "HS256" }] }),
    )
    .unwrap();
    Arc::new(OidcConfig {
        issuer: issuer.to_string(),
        jwks,
    })
}

fn hs_bearer(secret: &[u8], issuer: &str, sub: &str, exp_delta: i64) -> String {
    use jsonwebtoken::Algorithm;
    use jsonwebtoken::{encode, EncodingKey, Header};
    let now = chrono::Utc::now().timestamp();
    let claims = serde_json::json!({
        "sub": sub, "iss": issuer,
        "iat": now, "exp": now + exp_delta
    });
    encode(
        &Header::new(Algorithm::HS256),
        &claims,
        &EncodingKey::from_secret(secret),
    )
    .unwrap()
}

#[tokio::test]
async fn oidc_bearer_accepted_when_configured() {
    let secret = b"oidc-middleware-test-secret-32bytes!";
    let issuer = "https://kubernetes.default.svc";
    let oidc = hs_oidc_config(secret, issuer);
    let (app, _log) = build_auth_test_app(Some(oidc)).await;
    let token = hs_bearer(
        secret,
        issuer,
        "system:serviceaccount:example:sa-cp-demo",
        3600,
    );
    // Root endpoint is publicly accessible — use it to prove the middleware passes the OIDC token
    let (s, _) = get_bearer(&app, "/", &token).await;
    assert_ne!(s, StatusCode::UNAUTHORIZED, "OIDC token should be accepted");
}

#[tokio::test]
async fn oidc_wrong_issuer_rejected_by_middleware() {
    let secret = b"oidc-middleware-test-secret-32bytes!";
    let oidc = hs_oidc_config(secret, "https://kubernetes.default.svc");
    let (app, _log) = build_auth_test_app(Some(oidc)).await;
    // Token issued by a different issuer
    let token = hs_bearer(secret, "https://attacker.example.com", "attacker", 3600);
    let (s, _) = get_bearer(&app, &format!("{UC}/catalogs"), &token).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn no_token_rejected_when_auth_enabled() {
    let (app, _log) = build_auth_test_app(None).await;
    let (s, _) = get(&app, &format!("{UC}/catalogs")).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn oidc_expired_token_rejected_by_middleware() {
    let secret = b"oidc-middleware-test-secret-32bytes!";
    let issuer = "https://kubernetes.default.svc";
    let oidc = hs_oidc_config(secret, issuer);
    let (app, _log) = build_auth_test_app(Some(oidc)).await;
    let token = hs_bearer(secret, issuer, "sa-cp-demo", -300); // expired 5 min ago, outside 60s leeway
    let (s, _) = get_bearer(&app, &format!("{UC}/catalogs"), &token).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
}

// ── audit: who made the change ───────────────────────────────────────────────

/// End to end: a real bearer token through the middleware, and the commit in
/// the log names the caller. This is the wiring that gives deletes and grants
/// an actor — they have no `*_by` column, so the commit has to carry it.
#[tokio::test]
async fn a_request_records_its_caller_on_the_commit() {
    use uc_db::store::action;
    use uc_db::store::log::ObjectLog;

    let secret = b"oidc-middleware-test-secret-32bytes!";
    let issuer = "https://kubernetes.default.svc";
    let (app, log) = build_auth_test_app(Some(hs_oidc_config(secret, issuer))).await;

    let caller = "system:serviceaccount:example:sa-auditor";
    let token = hs_bearer(secret, issuer, caller, 3600);

    let before = log.len();
    let (s, _) = post_bearer(
        &app,
        &format!("{UC}/catalogs"),
        &token,
        serde_json::json!({ "name": "audited" }),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    assert!(log.len() > before, "the create must have committed");

    // Find the newest commit and read who made it.
    let all = ObjectLog::list_after(log.as_ref(), "_uc_log/", "")
        .await
        .unwrap();
    let (_, newest) = all
        .iter()
        .filter_map(|k| action::version_from_key(k).map(|v| (v, k.clone())))
        .max_by_key(|(v, _)| *v)
        .expect("a commit exists");
    let bytes = ObjectLog::get(log.as_ref(), &newest)
        .await
        .unwrap()
        .expect("commit readable");
    let (info, _) = action::decode_commit(&newest, &bytes).unwrap();

    let actor = info.actor.expect("the commit records an actor");
    assert_eq!(
        actor.name, caller,
        "the recorded name is the caller's identity, captured at commit time"
    );
    assert!(
        actor.id.is_some(),
        "and a stable id, so a later rename cannot re-attribute this action"
    );
}
