// Tests panic on purpose: unwrap/expect/indexing are the idiom for
// asserting, and a failed assertion should abort the test.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

//! `--function-runtimes`: the `external_language` values a function may name
//! besides SQL. Unset, any is accepted, as upstream.

mod common;
use axum::http::StatusCode;
use common::*;
use serde_json::{json, Value};

/// An app with `runtimes` configured, and catalog `c`, schema `c.s`.
async fn app(runtimes: &[&str]) -> axum::Router {
    let runtimes = runtimes.iter().map(|r| r.to_string()).collect();
    let (app, _) = build_test_app_with(|s| s.with_function_runtimes(runtimes)).await;
    post(&app, &format!("{UC}/catalogs"), json!({"name": "c"})).await;
    post(
        &app,
        &format!("{UC}/schemas"),
        json!({"name": "s", "catalog_name": "c"}),
    )
    .await;
    app
}

/// Create function `name` naming `language`, or none.
async fn create(app: &axum::Router, name: &str, language: Option<&str>) -> (StatusCode, Value) {
    let mut info = json!({
        "name": name, "catalog_name": "c", "schema_name": "s",
        "data_type": "INT", "full_data_type": "INT",
        "routine_body": "EXTERNAL", "routine_definition": "return 1",
        "parameter_style": "S", "is_deterministic": true,
        "sql_data_access": "NO_SQL", "is_null_call": false,
        "security_type": "DEFINER", "specific_name": name,
        "input_params": {"parameters": []}
    });
    if let Some(l) = language {
        info["external_language"] = json!(l);
    }
    post(
        app,
        &format!("{UC}/functions"),
        json!({ "function_info": info }),
    )
    .await
}

#[tokio::test]
async fn unset_accepts_any_runtime() {
    let app = app(&[]).await;
    for (name, language) in [("a", "python"), ("b", "anything"), ("c", "SQL")] {
        let (s, b) = create(&app, name, Some(language)).await;
        assert_eq!(s, StatusCode::OK, "{language}: {b}");
    }
}

/// clap parses an empty `UC_FUNCTION_RUNTIMES=` as `[""]`: that is unset,
/// not "only SQL".
#[tokio::test]
async fn an_empty_setting_is_unset() {
    let app = app(&[""]).await;
    let (s, b) = create(&app, "a", Some("python")).await;
    assert_eq!(s, StatusCode::OK, "{b}");
}

/// clap keeps `"python, java"` as `["python", " java"]`: values are trimmed,
/// and blanks between commas dropped.
#[tokio::test]
async fn values_are_trimmed_and_blanks_dropped() {
    let app = app(&["python", " java", " ", ""]).await;
    for (name, language) in [("a", "python"), ("b", "java")] {
        let (s, b) = create(&app, name, Some(language)).await;
        assert_eq!(s, StatusCode::OK, "{language}: {b}");
    }
    let (s, b) = create(&app, "c", Some("ruby")).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{b}");
}

#[tokio::test]
async fn set_accepts_sql_and_the_listed_runtimes_only() {
    let app = app(&["python", "wasm"]).await;
    for (name, language) in [
        ("a", Some("python")),
        ("b", Some("PYTHON")),
        ("c", Some("wasm")),
        ("d", Some("sql")),
        ("e", None),
    ] {
        let (s, b) = create(&app, name, language).await;
        assert_eq!(s, StatusCode::OK, "{language:?}: {b}");
    }
    let (s, b) = create(&app, "f", Some("ruby")).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{b}");
    assert!(
        b["message"]
            .as_str()
            .unwrap()
            .contains("--function-runtimes"),
        "{b}"
    );
    // Nothing was stored for the refused one.
    let (s, _) = get(&app, &format!("{UC}/functions/c.s.f")).await;
    assert_eq!(s, StatusCode::NOT_FOUND);
}
