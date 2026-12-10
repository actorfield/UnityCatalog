// Tests panic on purpose: unwrap/expect/indexing are the idiom for
// asserting, and a failed assertion should abort the test.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

//! SCIM `/Groups` (#31): who may see and change a group, its members, and
//! what deleting a group or a user leaves behind.

mod common;
use axum::http::StatusCode;
use common::*;
use serde_json::{json, Value};
use uc_auth::Authorizer;
use uc_types::Privilege;
use uuid::Uuid;

const CTRL: &str = "/api/1.0/unity-control";
const GROUPS: &str = "/api/1.0/unity-control/scim2/Groups";

async fn ok(app: &RbacApp, sub: &str, method: &str, uri: &str, body: Option<Value>) -> Value {
    let (s, b) = app.call(sub, method, uri, body).await;
    assert!(s.is_success(), "{method} {uri} as {sub}: {s} {b}");
    b
}

/// ann and bob as users; a group "team" owned by the admin, with ann in it.
async fn setup() -> (RbacApp, Uuid, Uuid, String) {
    let app = RbacApp::new().await;
    let (ann, bob) = (app.user_id("ann").await, app.user_id("bob").await);
    let g = ok(
        &app,
        ADMIN,
        "POST",
        GROUPS,
        Some(json!({"displayName": "team", "members": [{"value": ann.to_string()}]})),
    )
    .await;
    (app, ann, bob, g["id"].as_str().unwrap().to_string())
}

fn member_ids(g: &Value) -> Vec<String> {
    g["members"]
        .as_array()
        .map(|m| {
            m.iter()
                .map(|x| x["value"].as_str().unwrap().to_string())
                .collect()
        })
        .unwrap_or_default()
}

async fn patch(app: &RbacApp, sub: &str, id: &str, ops: Value) -> (StatusCode, Value) {
    app.call(
        sub,
        "PATCH",
        &format!("{GROUPS}/{id}"),
        Some(json!({"schemas": ["urn:ietf:params:scim:api:messages:2.0:PatchOp"], "Operations": ops})),
    )
    .await
}

#[tokio::test]
async fn creating_needs_an_admin_and_members_see_their_group() {
    let (app, ann, _bob, id) = setup().await;
    let (s, _) = app
        .call("ann", "POST", GROUPS, Some(json!({"displayName": "mine"})))
        .await;
    assert_eq!(s, StatusCode::FORBIDDEN, "only a metastore admin creates");

    let g = ok(&app, "ann", "GET", &format!("{GROUPS}/{id}"), None).await;
    assert_eq!(g["displayName"], "team");
    assert_eq!(member_ids(&g), [ann.to_string()]);
    assert_eq!(g["members"][0]["display"], "ann");
    let listed = ok(&app, "ann", "GET", GROUPS, None).await;
    assert_eq!(listed["totalResults"], 1);

    let (s, _) = app
        .call("bob", "GET", &format!("{GROUPS}/{id}"), None)
        .await;
    assert_eq!(s, StatusCode::FORBIDDEN, "not a member");
    let listed = ok(&app, "bob", "GET", GROUPS, None).await;
    assert_eq!(listed["totalResults"], 0);
}

#[tokio::test]
async fn a_grant_to_the_group_reaches_members_and_stops_on_removal() {
    let (app, ann, bob, id) = setup().await;
    let group: Uuid = id.parse().unwrap();
    let thing = Uuid::now_v7();
    app.authorizer
        .grant(group, thing, Privilege::Select)
        .await
        .unwrap();
    assert!(app
        .authorizer
        .authorize(ann, thing, Privilege::Select)
        .await
        .unwrap());
    assert!(!app
        .authorizer
        .authorize(bob, thing, Privilege::Select)
        .await
        .unwrap());

    let (s, b) = patch(
        &app,
        ADMIN,
        &id,
        json!([{"op": "add", "path": "members", "value": [{"value": bob.to_string()}]},
               {"op": "remove", "path": format!("members[value eq \"{ann}\"]")}]),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{b}");
    assert_eq!(member_ids(&b), [bob.to_string()]);
    assert!(app
        .authorizer
        .authorize(bob, thing, Privilege::Select)
        .await
        .unwrap());
    assert!(
        !app.authorizer
            .authorize(ann, thing, Privilege::Select)
            .await
            .unwrap(),
        "removal takes effect on the next check"
    );
}

const PERMS: &str = "/api/2.1/unity-catalog/permissions/catalog/c";

/// Catalog `c`, by id.
async fn catalog_c(app: &RbacApp) -> Uuid {
    let c = ok(
        app,
        ADMIN,
        "POST",
        &format!("{UC}/catalogs"),
        Some(json!({"name": "c"})),
    )
    .await;
    c["id"].as_str().unwrap().parse().unwrap()
}

/// A `PATCH /permissions` body changing one principal's privileges.
fn change(principal: &str, add: &[&str], remove: &[&str]) -> Option<Value> {
    Some(json!({"changes": [{"principal": principal, "add": add, "remove": remove}]}))
}

#[tokio::test]
async fn the_permissions_api_grants_to_a_group_by_name() {
    let (app, ann, bob, id) = setup().await;
    let catalog = catalog_c(&app).await;

    let b = ok(
        &app,
        ADMIN,
        "PATCH",
        PERMS,
        change("team", &["USE_CATALOG"], &[]),
    )
    .await;
    assert!(
        b["privilege_assignments"]
            .as_array()
            .unwrap()
            .iter()
            .any(|a| a["principal"] == "team"),
        "listed by the group's name: {b}"
    );
    assert!(app
        .authorizer
        .authorize(ann, catalog, Privilege::UseCatalog)
        .await
        .unwrap());
    assert!(!app
        .authorizer
        .authorize(bob, catalog, Privilege::UseCatalog)
        .await
        .unwrap());
    let b = ok(&app, ADMIN, "GET", &format!("{PERMS}?principal=team"), None).await;
    assert_eq!(
        b["privilege_assignments"],
        json!([{"principal": "team", "privileges": ["USE_CATALOG"]}])
    );
    // A member's own listing shows what it holds through the group, under
    // the group's name; a non-member's doesn't.
    let held = |who: &'static str| {
        let app = &app;
        async move {
            let b = ok(app, ADMIN, "GET", &format!("{PERMS}?principal={who}"), None).await;
            b["privilege_assignments"].clone()
        }
    };
    assert_eq!(
        held("ann").await,
        json!([{"principal": "team", "privileges": ["USE_CATALOG"]}])
    );
    assert_eq!(held("bob").await, json!([]));
    let members =
        |op: &str| json!([{"op": op, "path": "members", "value": [{"value": ann.to_string()}]}]);
    patch(&app, ADMIN, &id, members("remove")).await;
    assert_eq!(held("ann").await, json!([]), "gone with the membership");
    patch(&app, ADMIN, &id, members("add")).await;

    ok(
        &app,
        ADMIN,
        "PATCH",
        PERMS,
        change("team", &[], &["USE_CATALOG"]),
    )
    .await;
    assert!(!app
        .authorizer
        .authorize(ann, catalog, Privilege::UseCatalog)
        .await
        .unwrap());

    let (s, b) = app
        .call(
            ADMIN,
            "PATCH",
            &format!("{UC}/catalogs/c"),
            Some(json!({"owner": "team"})),
        )
        .await;
    assert_eq!(s, StatusCode::NOT_FOUND, "only a user owns an object: {b}");
}

/// A user may sign in with a group's name. A change naming it then goes to
/// neither, so revoking "the group" can't silently hit the user instead.
#[tokio::test]
async fn a_name_shared_by_a_user_and_a_group_is_refused_until_the_group_is_renamed() {
    let (app, ann, _bob, id) = setup().await;
    let catalog = catalog_c(&app).await;
    ok(
        &app,
        ADMIN,
        "PATCH",
        PERMS,
        change("team", &["USE_CATALOG"], &[]),
    )
    .await;
    app.user_id("team").await; // signs in with the group's name

    for body in [
        change("team", &["CREATE_SCHEMA"], &[]),
        change("team", &[], &["USE_CATALOG"]),
        // The listing's label, copied back, creates no user.
        change("team (group)", &["USE_CATALOG"], &[]),
    ] {
        let (s, b) = app.call(ADMIN, "PATCH", PERMS, body).await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "{b}");
    }
    let (s, b) = app
        .call(ADMIN, "GET", &format!("{PERMS}?principal=team"), None)
        .await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{b}");
    let b = ok(&app, ADMIN, "GET", PERMS, None).await;
    assert!(
        b["privilege_assignments"]
            .as_array()
            .unwrap()
            .contains(&json!({"principal": "team (group)", "privileges": ["USE_CATALOG"]})),
        "the group is told apart in listings: {b}"
    );
    assert!(app
        .authorizer
        .authorize(ann, catalog, Privilege::UseCatalog)
        .await
        .unwrap());

    let (s, b) = patch(
        &app,
        ADMIN,
        &id,
        json!([{"op": "replace", "path": "displayName", "value": "team-2"}]),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{b}");
    ok(
        &app,
        ADMIN,
        "PATCH",
        PERMS,
        change("team-2", &[], &["USE_CATALOG"]),
    )
    .await;
    assert!(!app
        .authorizer
        .authorize(ann, catalog, Privilege::UseCatalog)
        .await
        .unwrap());
}

#[tokio::test]
async fn only_the_owner_or_an_admin_changes_a_group() {
    let (app, _ann, bob, id) = setup().await;
    let add_bob = json!([{"op": "add", "path": "members", "value": [{"value": bob.to_string()}]}]);
    let (s, _) = patch(&app, "ann", &id, add_bob.clone()).await;
    assert_eq!(s, StatusCode::FORBIDDEN, "a member is not the owner");
    let (s, _) = app
        .call("ann", "DELETE", &format!("{GROUPS}/{id}"), None)
        .await;
    assert_eq!(s, StatusCode::FORBIDDEN);

    let (s, b) = patch(
        &app,
        ADMIN,
        &id,
        json!([{"op": "replace", "path": "displayName", "value": "team-renamed"}]),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{b}");
    assert_eq!(b["displayName"], "team-renamed");
}

#[tokio::test]
async fn members_are_existing_users_and_groups_are_flat() {
    let (app, _ann, _bob, id) = setup().await;
    let other = ok(
        &app,
        ADMIN,
        "POST",
        GROUPS,
        Some(json!({"displayName": "other"})),
    )
    .await;
    for (value, want) in [
        (
            other["id"].as_str().unwrap().to_string(),
            StatusCode::BAD_REQUEST,
        ),
        (Uuid::now_v7().to_string(), StatusCode::NOT_FOUND),
        ("not-a-uuid".to_string(), StatusCode::BAD_REQUEST),
    ] {
        let (s, b) = patch(
            &app,
            ADMIN,
            &id,
            json!([{"op": "add", "path": "members", "value": [{"value": value}]}]),
        )
        .await;
        assert_eq!(s, want, "{value}: {b}");
    }
}

#[tokio::test]
async fn deleting_a_group_removes_its_grants_and_deleting_a_user_its_memberships() {
    let (app, ann, _bob, id) = setup().await;
    let group: Uuid = id.parse().unwrap();
    let thing = Uuid::now_v7();
    app.authorizer
        .grant(group, thing, Privilege::Select)
        .await
        .unwrap();

    // A user who is deleted leaves the group.
    let scim = ok(
        &app,
        ADMIN,
        "POST",
        &format!("{CTRL}/scim2/Users"),
        Some(json!({"userName": "carl@x.test", "externalId": "carl"})),
    )
    .await;
    let carl = scim["id"].as_str().unwrap().to_string();
    patch(
        &app,
        ADMIN,
        &id,
        json!([{"op": "add", "path": "members", "value": [{"value": carl}]}]),
    )
    .await;
    ok(
        &app,
        ADMIN,
        "DELETE",
        &format!("{CTRL}/scim2/Users/{carl}"),
        None,
    )
    .await;
    let g = ok(&app, ADMIN, "GET", &format!("{GROUPS}/{id}"), None).await;
    assert_eq!(member_ids(&g), [ann.to_string()]);

    ok(&app, ADMIN, "DELETE", &format!("{GROUPS}/{id}"), None).await;
    assert!(app
        .authorizer
        .list_grants_on_resource(thing)
        .await
        .unwrap()
        .is_empty());
    assert!(!app
        .authorizer
        .authorize(ann, thing, Privilege::Select)
        .await
        .unwrap());
    let (s, _) = app
        .call(ADMIN, "GET", &format!("{GROUPS}/{id}"), None)
        .await;
    assert_eq!(s, StatusCode::NOT_FOUND);
}

/// Deleting removes the group's grants and memberships before its row. If
/// the row's removal then fails, the group grants nothing, and deleting it
/// again works.
#[tokio::test]
async fn a_group_whose_delete_stopped_after_its_grants_grants_nothing_and_deletes_again() {
    let (app, ann, _bob, id) = setup().await;
    let group: Uuid = id.parse().unwrap();
    let thing = Uuid::now_v7();
    app.authorizer
        .grant(group, thing, Privilege::Select)
        .await
        .unwrap();

    // The first step of a delete, then a stop.
    app.authorizer.remove_group(group).await.unwrap();
    assert!(!app
        .authorizer
        .authorize(ann, thing, Privilege::Select)
        .await
        .unwrap());
    let g = ok(&app, ADMIN, "GET", &format!("{GROUPS}/{id}"), None).await;
    assert!(member_ids(&g).is_empty(), "{g}");

    ok(&app, ADMIN, "DELETE", &format!("{GROUPS}/{id}"), None).await;
    let (s, _) = app
        .call(ADMIN, "GET", &format!("{GROUPS}/{id}"), None)
        .await;
    assert_eq!(s, StatusCode::NOT_FOUND);
}
