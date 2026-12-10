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

// ── owner, created_by and updated_by hold a user id ──────────────────────────

/// ann owns catalog `c`, and creates schema `c.s` in it.
async fn anns_schema(app: &RbacApp) -> Value {
    let (s, b) = grant(
        app,
        json!([{"principal": "ann@x.test", "add": ["OWNER"], "remove": []}]),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{b}");
    ok(
        app,
        "ann-sub",
        "POST",
        &format!("{UC}/schemas"),
        Some(json!({"name": "s", "catalog_name": "c"})),
    )
    .await
}

#[tokio::test]
async fn a_securable_stores_the_creators_id_and_shows_their_email() {
    let app = setup().await;
    let created = anns_schema(&app).await;
    assert_eq!(created["created_by"], "ann@x.test", "{created}");
    let ann = user::get_by_email(&app.pool, "ann@x.test")
        .await
        .unwrap()
        .unwrap();
    let row = uc_db::repos::schema::get_by_full_name(&app.pool, "c", "s")
        .await
        .unwrap();
    assert_eq!(row.created_by, Some(ann.id.to_string()), "stored as the id");
    let got = ok(&app, ADMIN, "GET", &format!("{UC}/schemas/c.s"), None).await;
    assert_eq!(got["created_by"], "ann@x.test");
    let listed = ok(
        &app,
        ADMIN,
        "GET",
        &format!("{UC}/schemas?catalog_name=c"),
        None,
    )
    .await;
    assert_eq!(listed["schemas"][0]["created_by"], "ann@x.test", "{listed}");
}

#[tokio::test]
async fn a_user_who_gains_an_email_shows_it_on_what_they_made_before() {
    let app = setup().await;
    let (s, b) = grant(
        &app,
        json!([{"principal": "dan-sub", "add": ["OWNER"], "remove": []}]),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{b}");
    let before = ok(
        &app,
        "dan-sub",
        "POST",
        &format!("{UC}/schemas"),
        Some(json!({"name": "d", "catalog_name": "c"})),
    )
    .await;
    assert_eq!(before["created_by"], "dan-sub");
    let (s, b) = app
        .call(
            ADMIN,
            "POST",
            &format!("{CTRL}/scim2/Users"),
            Some(json!({"userName": "dan@x.test", "externalId": "dan-sub"})),
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{b}");
    let after = ok(&app, ADMIN, "GET", &format!("{UC}/schemas/c.d"), None).await;
    assert_eq!(after["created_by"], "dan@x.test", "{after}");
}

async fn set_schema_owner(app: &RbacApp, owner: &str) -> (StatusCode, Value) {
    app.call(
        ADMIN,
        "PATCH",
        &format!("{UC}/schemas/c.s"),
        Some(json!({ "owner": owner })),
    )
    .await
}

#[tokio::test]
async fn an_owner_set_by_name_is_stored_by_id_and_an_unknown_one_is_404() {
    let app = setup().await;
    anns_schema(&app).await;
    // By her subject: stored as her id, shown as her email.
    let (s, b) = set_schema_owner(&app, "ann-sub").await;
    assert_eq!(s, StatusCode::OK, "{b}");
    assert_eq!(b["owner"], "ann@x.test", "{b}");
    let ann = user::get_by_email(&app.pool, "ann@x.test")
        .await
        .unwrap()
        .unwrap();
    let row = uc_db::repos::schema::get_by_full_name(&app.pool, "c", "s")
        .await
        .unwrap();
    assert_eq!(row.owner, Some(ann.id.to_string()));
    assert_eq!(b["updated_by"], ADMIN, "{b}");

    let (s, b) = set_schema_owner(&app, "nobody@x.test").await;
    assert_eq!(s, StatusCode::NOT_FOUND, "{b}");
    let row = uc_db::repos::schema::get_by_full_name(&app.pool, "c", "s")
        .await
        .unwrap();
    assert_eq!(row.owner, Some(ann.id.to_string()), "unchanged");
}

/// Catalogs, schemas and models record their creator as owner, as tables,
/// volumes and functions do; the creator holds OWNER on each.
#[tokio::test]
async fn catalogs_schemas_and_models_record_an_owner() {
    let app = setup().await;
    let schema = anns_schema(&app).await;
    assert_eq!(schema["owner"], "ann@x.test", "{schema}");
    let model = ok(
        &app,
        "ann-sub",
        "POST",
        &format!("{UC}/models"),
        Some(json!({"name": "m", "catalog_name": "c", "schema_name": "s"})),
    )
    .await;
    assert_eq!(model["owner"], "ann@x.test", "{model}");
    let catalog = ok(
        &app,
        ADMIN,
        "POST",
        &format!("{UC}/catalogs"),
        Some(json!({"name": "c2"})),
    )
    .await;
    assert_eq!(catalog["owner"], ADMIN, "{catalog}");
    for (path, name) in [("schemas", "c.s"), ("models", "c.s.m"), ("catalogs", "c2")] {
        let got = ok(&app, ADMIN, "GET", &format!("{UC}/{path}/{name}"), None).await;
        assert!(got["owner"].is_string(), "{path}: {got}");
    }
}

/// The owner a securable shows is the principal its OWNER grant is listed
/// under, for a user with an email and for one without.
#[tokio::test]
async fn owner_on_get_and_the_owner_grant_name_the_same_principal() {
    let app = setup().await;
    let (s, b) = grant(
        &app,
        json!([
            {"principal": "ann@x.test", "add": ["OWNER"], "remove": []},
            {"principal": "svc", "add": ["OWNER"], "remove": []},
        ]),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{b}");
    for (caller, schema) in [("ann-sub", "a"), ("svc", "v")] {
        ok(
            &app,
            caller,
            "POST",
            &format!("{UC}/schemas"),
            Some(json!({"name": schema, "catalog_name": "c"})),
        )
        .await;
        let got = ok(
            &app,
            ADMIN,
            "GET",
            &format!("{UC}/schemas/c.{schema}"),
            None,
        )
        .await;
        let perms = ok(
            &app,
            ADMIN,
            "GET",
            &format!("{UC}/permissions/schema/c.{schema}"),
            None,
        )
        .await;
        let owners: Vec<&str> = perms["privilege_assignments"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|a| {
                a["privileges"]
                    .as_array()
                    .unwrap()
                    .contains(&json!("OWNER"))
            })
            .map(|a| a["principal"].as_str().unwrap())
            .collect();
        assert_eq!(
            owners,
            [got["owner"].as_str().unwrap()],
            "{caller}: {perms}"
        );
    }
}

/// Changing the owner through PATCH moves the OWNER grant with it, for every
/// securable whose owner can be changed, so the two never disagree.
#[tokio::test]
async fn a_new_owner_set_by_patch_also_holds_the_owner_grant() {
    let app = setup().await;
    for (path, body) in [
        ("schemas", json!({"name": "s", "catalog_name": "c"})),
        (
            "models",
            json!({"name": "m", "catalog_name": "c", "schema_name": "s"}),
        ),
        (
            "credentials",
            json!({"name": "cr", "purpose": "AWS_IAM_ROLE",
                   "aws_iam_role": {"role_arn": "arn:aws:iam::1:role/r"}}),
        ),
        (
            "external-locations",
            json!({"name": "el", "url": "s3://bkt/el", "credential_name": "cr"}),
        ),
    ] {
        ok(&app, ADMIN, "POST", &format!("{UC}/{path}"), Some(body)).await;
    }
    let ann = user::get_by_email(&app.pool, "ann@x.test")
        .await
        .unwrap()
        .unwrap()
        .id;
    for (path, name) in [
        ("catalogs", "c"),
        ("schemas", "c.s"),
        ("models", "c.s.m"),
        ("credentials", "cr"),
        ("external-locations", "el"),
    ] {
        let b = ok(
            &app,
            ADMIN,
            "PATCH",
            &format!("{UC}/{path}/{name}"),
            Some(json!({"owner": "ann@x.test"})),
        )
        .await;
        assert_eq!(b["owner"], "ann@x.test", "{path}: {b}");
        let id = id_of(&app, path, name).await;
        assert_eq!(
            direct_owners(&app, id).await,
            [ann],
            "{path}: the OWNER grant moved with the owner"
        );
    }
}

async fn id_of(app: &RbacApp, path: &str, name: &str) -> uuid::Uuid {
    use uc_db::repos::{catalog, credential, external_location, model, schema};
    let pool = &app.pool;
    match path {
        "catalogs" => catalog::get_by_name(pool, name).await.unwrap().id,
        "schemas" => schema::get_by_full_name(pool, "c", "s").await.unwrap().id,
        "models" => {
            let s = schema::get_by_full_name(pool, "c", "s").await.unwrap();
            model::get_model_by_schema_and_name(pool, s.id, "m")
                .await
                .unwrap()
                .id
        }
        "credentials" => credential::get_by_name(pool, name).await.unwrap().id,
        _ => external_location::get_by_name(pool, name).await.unwrap().id,
    }
}

/// The users holding OWNER on `id` directly, not through a parent.
async fn direct_owners(app: &RbacApp, id: uuid::Uuid) -> Vec<uuid::Uuid> {
    use uc_auth::Authorizer;
    app.authorizer
        .list_grants_on_resource(id)
        .await
        .unwrap()
        .into_iter()
        .filter(|(_, privs)| privs.contains(&uc_types::Privilege::Owner))
        .map(|(user, _)| user)
        .collect()
}

/// A name written before ids were stored is shown as it was written.
#[tokio::test]
async fn a_value_from_before_ids_is_shown_as_stored() {
    let app = setup().await;
    anns_schema(&app).await;
    let row = uc_db::repos::schema::get_by_full_name(&app.pool, "c", "s")
        .await
        .unwrap();
    uc_db::repos::schema::update(
        &app.pool,
        row.id,
        None,
        None,
        Some("legacy-owner"),
        Some("legacy-updater"),
        1,
    )
    .await
    .unwrap();
    let got = ok(&app, ADMIN, "GET", &format!("{UC}/schemas/c.s"), None).await;
    assert_eq!(got["owner"], "legacy-owner");
    assert_eq!(got["updated_by"], "legacy-updater");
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

// ── Finding a user by SCIM filter ────────────────────────────────────────────

async fn users(app: &RbacApp, filter: &str) -> (StatusCode, Value) {
    let q = filter.replace(' ', "%20").replace('"', "%22");
    app.call(
        ADMIN,
        "GET",
        &format!("{CTRL}/scim2/Users?filter={q}"),
        None,
    )
    .await
}

#[tokio::test]
async fn a_user_is_found_by_external_id_or_user_name_and_other_filters_are_refused() {
    let app = setup().await;
    for filter in [
        r#"externalId eq "ann-sub""#,
        r#"userName eq "ann@x.test""#,
        r#"externalid EQ "ann-sub""#,
    ] {
        let (s, b) = users(&app, filter).await;
        assert_eq!(s, StatusCode::OK, "{filter}: {b}");
        assert_eq!(b["totalResults"], 1, "{filter}: {b}");
        assert_eq!(b["Resources"][0]["externalId"], "ann-sub", "{filter}: {b}");
    }

    let (s, b) = users(&app, r#"externalId eq "nobody""#).await;
    assert_eq!(s, StatusCode::OK, "{b}");
    assert_eq!(b["totalResults"], 0, "{b}");

    for filter in [
        r#"displayName eq "ann""#,
        r#"externalId co "ann""#,
        "externalId eq ann-sub",
    ] {
        let (s, b) = users(&app, filter).await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "{filter}: {b}");
    }
}
