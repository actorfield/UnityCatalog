// Tests panic on purpose: unwrap/expect/indexing are the idiom for
// asserting, and a failed assertion should abort the test.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

//! One identifier for a principal (actorfield/UnityCatalog#25): every route
//! that names a principal resolves it the same way (email, then
//! `external_id`) and every response names it the same way (email, else
//! `external_id`).

mod common;
use axum::http::StatusCode;
use common::*;
use serde_json::{json, Value};
use uc_db::repos::user;

const CTRL: &str = "/api/1.0/unity-control";

async fn ok(app: &RbacApp, sub: &str, method: &str, uri: &str, body: Option<Value>) -> Value {
    let (s, b) = app.call(sub, method, uri, body).await;
    assert!(s.is_success(), "{method} {uri} as {sub}: {s} {b}");
    b
}

/// Catalog `c`, and a SCIM user `ann@x.test` whose `externalId` is her OIDC
/// subject `ann-sub`.
async fn setup() -> RbacApp {
    let app = RbacApp::new().await;
    ok(
        &app,
        ADMIN,
        "POST",
        &format!("{UC}/catalogs"),
        Some(json!({"name": "c"})),
    )
    .await;
    ok(
        &app,
        ADMIN,
        "POST",
        &format!("{CTRL}/scim2/Users"),
        Some(json!({"userName": "ann@x.test", "externalId": "ann-sub",
                    "emails": [{"value": "ann@x.test", "primary": true}]})),
    )
    .await;
    app
}

async fn grant(app: &RbacApp, changes: Value) -> (StatusCode, Value) {
    app.call(
        ADMIN,
        "PATCH",
        &format!("{UC}/permissions/catalog/c"),
        Some(json!({ "changes": changes })),
    )
    .await
}

async fn grants(app: &RbacApp, principal: Option<&str>) -> Vec<Value> {
    let q = principal.map_or(String::new(), |p| format!("?principal={p}"));
    let b = ok(
        app,
        ADMIN,
        "GET",
        &format!("{UC}/permissions/catalog/c{q}"),
        None,
    )
    .await;
    b["privilege_assignments"].as_array().unwrap().clone()
}

fn names(assignments: &[Value]) -> Vec<&str> {
    assignments
        .iter()
        .map(|a| a["principal"].as_str().unwrap())
        .collect()
}

// ── One resolution for every route that names a principal ────────────────────

#[tokio::test]
async fn an_unknown_email_is_refused_and_nothing_in_the_request_is_applied() {
    let app = setup().await;
    let (s, b) = grant(
        &app,
        json!([
            {"principal": "ann@x.test", "add": ["USE_CATALOG"], "remove": []},
            {"principal": "bob@exmaple.test", "add": ["USE_CATALOG"], "remove": []},
        ]),
    )
    .await;
    assert_eq!(s, StatusCode::NOT_FOUND, "{b}");
    assert!(
        b["message"].as_str().unwrap().contains("bob@exmaple.test"),
        "{b}"
    );
    assert!(user::get_by_email(&app.pool, "bob@exmaple.test")
        .await
        .unwrap()
        .is_none());
    assert!(
        user::get_by_external_id(&app.pool, "bob@exmaple.test")
            .await
            .unwrap()
            .is_none(),
        "no principal created for the typo"
    );
    assert!(
        !names(&grants(&app, None).await).contains(&"ann@x.test"),
        "the valid change before it was not applied either"
    );
}

#[tokio::test]
async fn a_bad_privilege_anywhere_applies_nothing() {
    let app = setup().await;
    let (s, b) = grant(
        &app,
        json!([
            {"principal": "ann@x.test", "add": ["USE_CATALOG"], "remove": []},
            {"principal": "svc", "add": ["NOT_A_PRIVILEGE"], "remove": []},
        ]),
    )
    .await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{b}");
    assert!(!names(&grants(&app, None).await).contains(&"ann@x.test"));
    assert!(user::get_by_external_id(&app.pool, "svc")
        .await
        .unwrap()
        .is_none());
}

#[tokio::test]
async fn a_service_account_may_be_granted_before_its_first_login() {
    let app = setup().await;
    let (s, b) = grant(
        &app,
        json!([{"principal": "system:serviceaccount:ns:sa", "add": ["USE_CATALOG"], "remove": []}]),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{b}");
    // Its first login lands on the row the grant created.
    let created = user::get_by_external_id(&app.pool, "system:serviceaccount:ns:sa")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(app.user_id("system:serviceaccount:ns:sa").await, created.id);
    ok(
        &app,
        "system:serviceaccount:ns:sa",
        "GET",
        &format!("{UC}/catalogs/c"),
        None,
    )
    .await;
}

#[tokio::test]
async fn an_empty_principal_is_refused() {
    let app = setup().await;
    let (s, b) = grant(
        &app,
        json!([{"principal": " ", "add": ["USE_CATALOG"], "remove": []}]),
    )
    .await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{b}");
}

#[tokio::test]
async fn principal_filter_resolves_like_a_grant_and_names_like_a_listing() {
    let app = setup().await;
    let (s, b) = grant(
        &app,
        json!([
            {"principal": "ann-sub", "add": ["USE_CATALOG"], "remove": []},
            {"principal": "svc", "add": ["USE_CATALOG"], "remove": []},
        ]),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{b}");
    // A grant by external_id reaches the SCIM row: it's listed by email.
    let all = grants(&app, None).await;
    assert!(names(&all).contains(&"ann@x.test"), "{all:?}");
    assert!(names(&all).contains(&"svc"), "{all:?}");
    // The filter takes either name and answers with the listing's.
    for by in ["ann@x.test", "ann-sub"] {
        assert_eq!(names(&grants(&app, Some(by)).await), ["ann@x.test"], "{by}");
    }
    // An email-less principal is found by its external_id.
    assert_eq!(names(&grants(&app, Some("svc")).await), ["svc"]);
    assert!(grants(&app, Some("nobody")).await.is_empty());
}

// ── SCIM and OIDC meet on one row ────────────────────────────────────────────

async fn scim_create(app: &RbacApp, body: Value) -> (StatusCode, Value) {
    app.call(ADMIN, "POST", &format!("{CTRL}/scim2/Users"), Some(body))
        .await
}

#[tokio::test]
async fn scim_create_requires_external_id() {
    let app = setup().await;
    for body in [
        json!({"userName": "bob@x.test"}),
        json!({"userName": "bob@x.test", "externalId": " "}),
    ] {
        let (s, b) = scim_create(&app, body).await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "{b}");
        assert!(b["message"].as_str().unwrap().contains("externalId"), "{b}");
    }
    assert!(user::get_by_email(&app.pool, "bob@x.test")
        .await
        .unwrap()
        .is_none());
}

#[tokio::test]
async fn scim_reads_external_id_as_scim_spells_it_and_as_before() {
    let app = setup().await;
    for (email, body) in [
        (
            "b1@x.test",
            json!({"userName": "b1@x.test", "externalId": "b1"}),
        ),
        (
            "b2@x.test",
            json!({"userName": "b2@x.test", "external_id": "b2"}),
        ),
    ] {
        let (s, b) = scim_create(&app, body).await;
        assert_eq!(s, StatusCode::OK, "{b}");
        let sub = &email[..2];
        assert_eq!(b["externalId"], sub, "{b}");
        // The user's login lands on the SCIM row.
        let row = user::get_by_email(&app.pool, email).await.unwrap().unwrap();
        assert_eq!(app.user_id(sub).await, row.id, "{email}");
    }
}

#[tokio::test]
async fn scim_adopts_the_row_of_a_user_who_already_logged_in() {
    let app = setup().await;
    // carol logs in before she is provisioned, and is granted by her sub.
    let first = app.user_id("carol-sub").await;
    let (s, b) = grant(
        &app,
        json!([{"principal": "carol-sub", "add": ["USE_CATALOG"], "remove": []}]),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{b}");

    let (s, b) = scim_create(
        &app,
        json!({"userName": "carol@x.test", "externalId": "carol-sub"}),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{b}");
    assert_eq!(b["id"], first.to_string(), "the login's row is adopted");
    assert_eq!(app.user_id("carol-sub").await, first);
    // Her grant is still hers, and now she's named by her email.
    let carol = grants(&app, Some("carol@x.test")).await;
    assert_eq!(names(&carol), ["carol@x.test"]);
    assert!(!names(&grants(&app, None).await).contains(&"carol-sub"));
}

/// Refused as a duplicate userName is: RESOURCE_ALREADY_EXISTS, which this
/// server answers with 400, as upstream.
#[tokio::test]
async fn an_external_id_that_belongs_to_another_scim_user_is_refused() {
    let app = setup().await;
    let (s, b) = scim_create(
        &app,
        json!({"userName": "imposter@x.test", "externalId": "ann-sub"}),
    )
    .await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{b}");
    assert_eq!(b["error_code"], "RESOURCE_ALREADY_EXISTS", "{b}");
    let ann = user::get_by_external_id(&app.pool, "ann-sub")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        ann.email.as_deref(),
        Some("ann@x.test"),
        "ann's row is untouched"
    );
}
