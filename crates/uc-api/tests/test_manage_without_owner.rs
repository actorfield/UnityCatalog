// Tests panic on purpose: unwrap/expect/indexing are the idiom for
// asserting, and a failed assertion should abort the test.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

//! `manage_without_owner_powers`: MANAGE maintains a securable, but neither
//! changes its grants nor deletes it (actorfield/UnityCatalog#49).

mod common;
use axum::http::StatusCode;
use common::*;
use serde_json::{json, Value};

/// Holds MANAGE, and nothing else, on every securable.
const MEL: &str = "mel";
/// Holds OWNER on the schema `c.s`, so on what is in it, and on no other.
const OLA: &str = "ola";

/// Every securable MEL holds MANAGE on: (securable type, full name).
const SECURABLES: [(&str, &str); 9] = [
    ("catalog", "c"),
    ("schema", "c.s"),
    ("table", "c.s.t"),
    ("table", "c.s.u"),
    ("volume", "c.s.v"),
    ("file", "c.s.v/a.txt"),
    ("function", "c.s.f"),
    ("registered_model", "c.s.m"),
    ("external_location", "root"),
];

/// What can be deleted by MANAGE today: (URI, the status a delete answers).
fn deletable() -> [(String, StatusCode); 6] {
    [
        (format!("{UC}/tables/c.s.t"), StatusCode::OK),
        (
            format!("{DELTA}/catalogs/c/schemas/s/tables/u"),
            StatusCode::NO_CONTENT,
        ),
        (format!("{UC}/volumes/c.s.v/files/a.txt"), StatusCode::OK),
        (format!("{UC}/volumes/c.s.v"), StatusCode::OK),
        (format!("{UC}/functions/c.s.f"), StatusCode::OK),
        (format!("{UC}/models/c.s.m"), StatusCode::OK),
    ]
}

async fn ok(app: &RbacApp, method: &str, uri: String, body: Value) {
    let (s, b) = app.call(ADMIN, method, &uri, Some(body)).await;
    assert!(s.is_success(), "{method} {uri}: {s} {b}");
}

async fn grant(
    app: &RbacApp,
    sub: &str,
    kind: &str,
    name: &str,
    to: &str,
    add: &str,
) -> (StatusCode, Value) {
    app.call(
        sub,
        "PATCH",
        &format!("{UC}/permissions/{kind}/{name}"),
        Some(json!({"changes": [{"principal": to, "add": [add], "remove": []}]})),
    )
    .await
}

async fn setup(model: AuthzModel, on: bool) -> RbacApp {
    let app = RbacApp::configured(model, |s| s.with_manage_without_owner_powers(on)).await;
    ok(
        &app,
        "POST",
        format!("{UC}/credentials"),
        json!({"name": "cred", "purpose": "AWS_IAM_ROLE",
        "aws_iam_role": {"role_arn": "arn:aws:iam::1:role/r"}}),
    )
    .await;
    ok(
        &app,
        "POST",
        format!("{UC}/external-locations"),
        json!({"name": "root", "url": "s3://bkt/", "credential_name": "cred"}),
    )
    .await;
    ok(
        &app,
        "POST",
        format!("{UC}/catalogs"),
        json!({"name": "c", "storage_root": "s3://bkt/c/"}),
    )
    .await;
    ok(
        &app,
        "POST",
        format!("{UC}/schemas"),
        json!({"name": "s", "catalog_name": "c"}),
    )
    .await;
    for t in ["t", "u"] {
        ok(
            &app,
            "POST",
            format!("{UC}/tables"),
            json!({
                "name": t, "catalog_name": "c", "schema_name": "s",
                "table_type": "EXTERNAL", "data_source_format": "DELTA",
                "storage_location": format!("s3://bkt/ext/{t}"),
                "columns": [{"name": "id", "type_name": "INT", "type_text": "int", "position": 0}]
            }),
        )
        .await;
    }
    ok(
        &app,
        "POST",
        format!("{UC}/volumes"),
        json!({"name": "v", "catalog_name": "c", "schema_name": "s", "volume_type": "MANAGED"}),
    )
    .await;
    ok(
        &app,
        "POST",
        format!("{UC}/volumes/c.s.v/files"),
        json!({"path": "a.txt"}),
    )
    .await;
    ok(
        &app,
        "POST",
        format!("{UC}/functions"),
        json!({"function_info": {
            "name": "f", "catalog_name": "c", "schema_name": "s",
            "data_type": "INT", "full_data_type": "INT",
            "routine_body": "SQL", "routine_definition": "1",
            "parameter_style": "S", "is_deterministic": true,
            "sql_data_access": "NO_SQL", "is_null_call": false,
            "security_type": "DEFINER", "specific_name": "f",
            "input_params": {"parameters": []}
        }}),
    )
    .await;
    ok(
        &app,
        "POST",
        format!("{UC}/models"),
        json!({"name": "m", "catalog_name": "c", "schema_name": "s"}),
    )
    .await;
    for sub in [MEL, OLA] {
        app.user_id(sub).await;
        app.grant_usage(sub, "c", "s").await;
    }
    for (kind, name) in SECURABLES {
        let (s, b) = grant(&app, ADMIN, kind, name, MEL, "MANAGE").await;
        assert_eq!(s, StatusCode::OK, "MANAGE on {kind} {name}: {b}");
    }
    let (s, b) = grant(&app, ADMIN, "schema", "c.s", OLA, "OWNER").await;
    assert_eq!(s, StatusCode::OK, "{b}");
    app
}

const MODELS: [AuthzModel; 2] = [AuthzModel::Cascade, AuthzModel::Upstream];

#[tokio::test]
async fn manage_alone_changes_no_grants() {
    for model in MODELS {
        let app = setup(model, true).await;
        for (kind, name) in SECURABLES {
            let (s, b) = grant(&app, MEL, kind, name, "eve", "MANAGE").await;
            assert_eq!(s, StatusCode::FORBIDDEN, "{model:?} {kind} {name}: {b}");
            assert!(
                b.to_string()
                    .contains("OWNER privilege required to change grants"),
                "{b}"
            );
        }
    }
}

#[tokio::test]
async fn manage_alone_deletes_nothing() {
    for model in MODELS {
        let app = setup(model, true).await;
        for (uri, _) in deletable() {
            let (s, b) = app.call(MEL, "DELETE", &uri, None).await;
            assert_eq!(s, StatusCode::FORBIDDEN, "{model:?} {uri}: {b}");
            assert!(
                b.to_string()
                    .contains("OWNER privilege required to delete it"),
                "{uri}: {b}"
            );
        }
    }
}

#[tokio::test]
async fn an_ancestors_owner_and_the_metastore_admin_do_both() {
    for who in [OLA, ADMIN] {
        let app = setup(AuthzModel::Cascade, true).await;
        for (kind, name) in SECURABLES {
            // OLA owns the schema and what is in it, not what is above.
            if who == OLA && matches!(kind, "catalog" | "external_location") {
                continue;
            }
            let (s, b) = grant(&app, who, kind, name, "eve", "MANAGE").await;
            assert_eq!(s, StatusCode::OK, "{who} {kind} {name}: {b}");
        }
        for (uri, done) in deletable() {
            let (s, b) = app.call(who, "DELETE", &uri, None).await;
            assert_eq!(s, done, "{who} {uri}: {b}");
        }
    }
}

#[tokio::test]
async fn off_manage_changes_grants_and_deletes_as_upstream() {
    let app = setup(AuthzModel::Cascade, false).await;
    for (kind, name) in SECURABLES {
        let (s, b) = grant(&app, MEL, kind, name, "eve", "MANAGE").await;
        assert_eq!(s, StatusCode::OK, "{kind} {name}: {b}");
    }
    for (uri, done) in deletable() {
        let (s, b) = app.call(MEL, "DELETE", &uri, None).await;
        assert_eq!(s, done, "{uri}: {b}");
    }
}

/// Everything else MANAGE allows answers the same with the setting on.
#[tokio::test]
async fn manage_keeps_everything_else() {
    let calls = || {
        let get = |p: &str| ("GET", format!("{UC}/{p}"), None);
        let patch = |p: &str| {
            (
                "PATCH",
                format!("{UC}/{p}"),
                Some(json!({"comment": "kept up"})),
            )
        };
        [
            get("catalogs/c"),
            get("schemas/c.s"),
            get("tables/c.s.t"),
            get("volumes/c.s.v"),
            get("volumes/c.s.v/files/a.txt"),
            get("functions/c.s.f"),
            get("models/c.s.m"),
            get("external-locations/root"),
            get("permissions/function/c.s.f"),
            patch("catalogs/c"),
            patch("schemas/c.s"),
            patch("volumes/c.s.v"),
            patch("functions/c.s.f"),
            patch("models/c.s.m"),
            patch("external-locations/root"),
        ]
    };
    for model in MODELS {
        let (off, on) = (setup(model, false).await, setup(model, true).await);
        let mut allowed = 0;
        for ((method, uri, body), (_, _, again)) in calls().into_iter().zip(calls()) {
            let before = off.call(MEL, method, &uri, body).await.0;
            let after = on.call(MEL, method, &uri, again).await.0;
            assert_eq!(after, before, "{model:?} {method} {uri}");
            allowed += usize::from(after.is_success());
        }
        // Comparing refusals with refusals would prove nothing.
        assert!(
            allowed >= 10,
            "{model:?}: only {allowed} calls were allowed"
        );
    }
}
