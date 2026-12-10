// Tests panic on purpose: unwrap/expect/indexing are the idiom for
// asserting, and a failed assertion should abort the test.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

//! Metadata limits at the HTTP boundary: a value at the limit is stored, one
//! byte or item over is a 400 naming the setting, and nothing is written.

mod common;
use axum::http::StatusCode;
use common::*;
use serde_json::{json, Value};
use uc_api::limits::Limits;

/// Small limits so a test can sit exactly on each one.
fn small() -> Limits {
    Limits {
        max_comment_bytes: 8,
        max_properties: 2,
        max_properties_bytes: 16,
        max_columns: 2,
        max_column_name_bytes: 4,
        max_type_bytes: 8,
        max_schema_bytes: 24,
        max_partition_columns: 1,
        max_storage_location_bytes: 12,
        max_routine_definition_bytes: 10,
        max_function_parameters: 2,
        max_function_field_bytes: 8,
    }
}

async fn app() -> axum::Router {
    let (app, _) = build_test_app_with_limits(small()).await;
    post(&app, &format!("{UC}/catalogs"), json!({"name":"c"})).await;
    post(
        &app,
        &format!("{UC}/schemas"),
        json!({"name":"s","catalog_name":"c"}),
    )
    .await;
    app
}

fn assert_rejected(status: StatusCode, body: &Value, setting: &str) {
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    let msg = body["message"].as_str().unwrap_or_default();
    assert!(msg.contains(&format!("({setting})")), "{msg}");
}

fn col(name: &str, type_text: &str, partition: Option<i32>) -> Value {
    json!({"name": name, "type_text": type_text, "type_name": "INT",
           "type_json": "{}", "nullable": true, "partition_index": partition})
}

fn table(name: &str, extra: Value) -> Value {
    let mut t = json!({
        "name": name, "catalog_name": "c", "schema_name": "s",
        "table_type": "EXTERNAL", "data_source_format": "DELTA",
        "storage_location": format!("/t/{name}"),
        "columns": [col("a", "int", None)],
    });
    t.as_object_mut()
        .unwrap()
        .extend(extra.as_object().unwrap().clone());
    t
}

async fn create_table(app: &axum::Router, name: &str, extra: Value) -> (StatusCode, Value) {
    post(app, &format!("{UC}/tables"), table(name, extra)).await
}

// ── Tables ───────────────────────────────────────────────────────────────────

#[tokio::test]
async fn table_comment() {
    let app = app().await;
    let (s, _) = create_table(&app, "ok", json!({"comment": "12345678"})).await;
    assert_eq!(s, StatusCode::OK);
    let (s, b) = create_table(&app, "bad", json!({"comment": "123456789"})).await;
    assert_rejected(s, &b, "max-comment-bytes");
    let (s, _) = get(&app, &format!("{UC}/tables/c.s.bad")).await;
    assert_eq!(s, StatusCode::NOT_FOUND, "a rejected create stores nothing");
}

#[tokio::test]
async fn table_properties_count_and_size() {
    let app = app().await;
    let (s, _) = create_table(
        &app,
        "ok",
        json!({"properties": {"k1": "123456", "k2": "123456"}}),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    let (s, b) = create_table(
        &app,
        "many",
        json!({"properties": {"a": "", "b": "", "c": ""}}),
    )
    .await;
    assert_rejected(s, &b, "max-properties");
    let (s, b) = create_table(
        &app,
        "big",
        json!({"properties": {"k1": "123456", "k2": "1234567"}}),
    )
    .await;
    assert_rejected(s, &b, "max-properties-bytes");
}

#[tokio::test]
async fn table_columns() {
    let app = app().await;
    let two = json!({"columns": [col("a", "int", None), col("b", "int", None)]});
    assert_eq!(create_table(&app, "ok", two).await.0, StatusCode::OK);

    let three =
        json!({"columns": [col("a", "int", None), col("b", "int", None), col("c", "int", None)]});
    let (s, b) = create_table(&app, "t1", three).await;
    assert_rejected(s, &b, "max-columns");

    let (s, _) = create_table(&app, "t2", json!({"columns": [col("abcd", "int", None)]})).await;
    assert_eq!(s, StatusCode::OK);
    let (s, b) = create_table(&app, "t3", json!({"columns": [col("abcde", "int", None)]})).await;
    assert_rejected(s, &b, "max-column-name-bytes");

    let (s, _) = create_table(&app, "t4", json!({"columns": [col("a", "12345678", None)]})).await;
    assert_eq!(s, StatusCode::OK);
    let (s, b) = create_table(
        &app,
        "t5",
        json!({"columns": [col("a", "123456789", None)]}),
    )
    .await;
    assert_rejected(s, &b, "max-type-bytes");

    let mut c = col("a", "int", None);
    c["comment"] = json!("123456789");
    let (s, b) = create_table(&app, "t6", json!({"columns": [c]})).await;
    assert_rejected(s, &b, "max-comment-bytes");
}

#[tokio::test]
async fn table_schema_bytes() {
    // Each column is name + type_text + type_json ("{}"): "ab" + 8 + 2 = 12,
    // so two of them sit exactly on 24. One more byte of name is over, though
    // every column is within its own limits.
    let app = app().await;
    let at = json!({"columns": [col("ab", "12345678", None), col("cd", "12345678", None)]});
    let (s, b) = create_table(&app, "ok", at).await;
    assert_eq!(s, StatusCode::OK, "{b}");
    let over = json!({"columns": [col("ab", "12345678", None), col("cde", "12345678", None)]});
    let (s, b) = create_table(&app, "bad", over).await;
    assert_rejected(s, &b, "max-schema-bytes");
    let (s, _) = get(&app, &format!("{UC}/tables/c.s.bad")).await;
    assert_eq!(s, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn table_partition_columns() {
    let app = app().await;
    let one = json!({"columns": [col("a", "int", Some(0)), col("b", "int", None)]});
    assert_eq!(create_table(&app, "ok", one).await.0, StatusCode::OK);
    let two = json!({"columns": [col("a", "int", Some(0)), col("b", "int", Some(1))]});
    let (s, b) = create_table(&app, "bad", two).await;
    assert_rejected(s, &b, "max-partition-columns");
}

#[tokio::test]
async fn table_storage_location() {
    let app = app().await;
    // "/t/" plus the name: 12 bytes is the limit.
    let (s, _) = create_table(&app, "a", json!({"storage_location": "/t/123456789"})).await;
    assert_eq!(s, StatusCode::OK);
    let (s, b) = create_table(&app, "b", json!({"storage_location": "/t/1234567890"})).await;
    assert_rejected(s, &b, "max-storage-location-bytes");
}

// ── Volumes ──────────────────────────────────────────────────────────────────

fn volume(name: &str, location: &str, comment: &str) -> Value {
    json!({"name": name, "catalog_name": "c", "schema_name": "s",
           "volume_type": "EXTERNAL", "storage_location": location, "comment": comment})
}

#[tokio::test]
async fn volume_create_limits() {
    let app = app().await;
    let uri = format!("{UC}/volumes");
    let (s, _) = post(&app, &uri, volume("ok", "/v/123456789", "12345678")).await;
    assert_eq!(s, StatusCode::OK);
    let (s, b) = post(&app, &uri, volume("v1", "/v/1234567890", "")).await;
    assert_rejected(s, &b, "max-storage-location-bytes");
    let (s, b) = post(&app, &uri, volume("v2", "/v/a", "123456789")).await;
    assert_rejected(s, &b, "max-comment-bytes");
}

#[tokio::test]
async fn volume_update_limits_and_leaves_row_unchanged() {
    let app = app().await;
    post(&app, &format!("{UC}/volumes"), volume("v", "/v/a", "old")).await;
    let uri = format!("{UC}/volumes/c.s.v");

    let (s, b) = patch(&app, &uri, json!({"comment": "123456789"})).await;
    assert_rejected(s, &b, "max-comment-bytes");
    let (s, b) = patch(
        &app,
        &uri,
        json!({"properties": {"a": "", "b": "", "c": ""}}),
    )
    .await;
    assert_rejected(s, &b, "max-properties");
    let (_, got) = get(&app, &uri).await;
    assert_eq!(got["comment"], "old");

    let (s, got) = patch(&app, &uri, json!({"comment": "12345678"})).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(got["comment"], "12345678");
}

// ── Functions ────────────────────────────────────────────────────────────────

fn function(name: &str, edit: impl FnOnce(&mut Value)) -> Value {
    let mut f = json!({
        "name": name, "catalog_name": "c", "schema_name": "s",
        "data_type": "INT", "full_data_type": "int",
        "routine_body": "EXTERNAL", "routine_definition": "return 1",
        "parameter_style": "S", "is_deterministic": true,
        "sql_data_access": "NO_SQL", "is_null_call": false,
        "security_type": "DEFINER", "specific_name": name,
        "external_language": "python",
        "input_params": {"parameters": [
            {"name": "x", "type_text": "int", "type_name": "INT", "type_json": "{}",
             "position": 0, "parameter_mode": "IN"}
        ]}
    });
    edit(&mut f);
    json!({"function_info": f})
}

fn param(name: &str) -> Value {
    json!({"name": name, "type_text": "int", "type_name": "INT", "type_json": "{}",
           "position": 0, "parameter_mode": "IN"})
}

#[tokio::test]
async fn function_create_limits() {
    let app = app().await;
    let uri = format!("{UC}/functions");
    let ok = function("ok", |f| f["routine_definition"] = json!("1234567890"));
    assert_eq!(post(&app, &uri, ok).await.0, StatusCode::OK);

    let cases: Vec<(Value, &str)> = vec![
        (
            function("f1", |f| f["routine_definition"] = json!("12345678901")),
            "max-routine-definition-bytes",
        ),
        (
            function("f2", |f| {
                f["input_params"]["parameters"] = json!([param("a"), param("b"), param("c")])
            }),
            "max-function-parameters",
        ),
        (
            function("f3", |f| {
                f["input_params"]["parameters"] = json!([param("abcde")])
            }),
            "max-column-name-bytes",
        ),
        (
            function("f4", |f| {
                f["input_params"]["parameters"][0]["type_text"] = json!("123456789")
            }),
            "max-type-bytes",
        ),
        (
            function("f5", |f| f["comment"] = json!("123456789")),
            "max-comment-bytes",
        ),
        (
            function("f6", |f| {
                f["properties"] = json!({"a": "", "b": "", "c": ""})
            }),
            "max-properties",
        ),
        (
            function("f7", |f| f["specific_name"] = json!("123456789")),
            "max-function-field-bytes",
        ),
        (
            function("f8", |f| f["external_language"] = json!("123456789")),
            "max-function-field-bytes",
        ),
        (
            function("f9", |f| f["security_type"] = json!("123456789")),
            "max-function-field-bytes",
        ),
    ];
    for (body, setting) in cases {
        let (s, b) = post(&app, &uri, body).await;
        assert_rejected(s, &b, setting);
    }
    let (_, list) = get(
        &app,
        &format!("{UC}/functions?catalog_name=c&schema_name=s"),
    )
    .await;
    assert_eq!(list["functions"].as_array().unwrap().len(), 1);
}

#[tokio::test]
async fn function_update_limits() {
    let app = app().await;
    post(&app, &format!("{UC}/functions"), function("f", |_| {})).await;
    let uri = format!("{UC}/functions/c.s.f");
    let (s, b) = patch(&app, &uri, json!({"comment": "123456789"})).await;
    assert_rejected(s, &b, "max-comment-bytes");
    let (s, b) = patch(
        &app,
        &uri,
        json!({"properties": {"k1": "123456", "k2": "1234567"}}),
    )
    .await;
    assert_rejected(s, &b, "max-properties-bytes");
    let (s, _) = patch(&app, &uri, json!({"comment": "12345678"})).await;
    assert_eq!(s, StatusCode::OK);
}

// ── Delta API ────────────────────────────────────────────────────────────────

fn delta_tables() -> String {
    format!("{DELTA}/catalogs/c/schemas/s/tables")
}

#[tokio::test]
async fn delta_create_limits() {
    let app = app().await;
    let (s, _) = post(
        &app,
        &delta_tables(),
        json!({"name": "ok", "location": "s3://b/12345", "partition-columns": ["a"]}),
    )
    .await;
    assert_eq!(s, StatusCode::OK);

    let (s, b) = post(
        &app,
        &delta_tables(),
        json!({"name": "d1", "location": "s3://b/123456"}),
    )
    .await;
    assert_rejected(s, &b, "max-storage-location-bytes");
    let (s, b) = post(
        &app,
        &delta_tables(),
        json!({"name": "d2", "partition-columns": ["a", "b"]}),
    )
    .await;
    assert_rejected(s, &b, "max-partition-columns");
    let (s, b) = post(
        &app,
        &delta_tables(),
        json!({"name": "d3", "properties": {"a": "", "b": "", "c": ""}}),
    )
    .await;
    assert_rejected(s, &b, "max-properties");
}

#[tokio::test]
async fn delta_update_rejects_whole_request_before_writing() {
    let app = app().await;
    post(&app, &delta_tables(), json!({"name": "t"})).await;
    let uri = format!("{}/t", delta_tables());

    // The first update is fine, the second is over: neither is applied.
    let (s, b) = post(
        &app,
        &uri,
        json!({"updates": [
            {"action": "set-table-comment", "comment": "fine"},
            {"action": "set-properties", "updates": {"a": "", "b": "", "c": ""}}
        ]}),
    )
    .await;
    assert_rejected(s, &b, "max-properties");
    let (_, t) = get(&app, &format!("{UC}/tables/c.s.t")).await;
    assert!(t["comment"].is_null(), "{t}");

    let (s, b) = post(
        &app,
        &uri,
        json!({"updates": [{"action": "set-table-comment", "comment": "123456789"}]}),
    )
    .await;
    assert_rejected(s, &b, "max-comment-bytes");

    let (s, b) = post(
        &app,
        &uri,
        json!({"updates": [{"action": "set-partition-columns", "partition-columns": ["a", "b"]}]}),
    )
    .await;
    assert_rejected(s, &b, "max-partition-columns");

    let (s, _) = post(
        &app,
        &uri,
        json!({"updates": [{"action": "set-table-comment", "comment": "12345678"}]}),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
}
