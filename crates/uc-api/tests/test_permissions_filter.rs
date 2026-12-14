// Tests panic on purpose: unwrap/expect/indexing are the idiom for
// asserting, and a failed assertion should abort the test.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

//! Who may read whose grants (`GET /permissions`): those who manage a
//! securable's grants read them all; everyone else reads only the grants held
//! by themselves and their groups.

mod common;
use axum::http::StatusCode;
use common::*;
use serde_json::{json, Value};
use std::collections::BTreeSet;
use uc_auth::AuthzModel;

const SCHEMA: &str = "permissions/schema/c.s";

async fn ok(app: &RbacApp, sub: &str, method: &str, uri: &str, body: Option<Value>) -> Value {
    let (s, b) = app.call(sub, method, uri, body).await;
    assert!(s.is_success(), "{method} {uri} as {sub}: {s} {b}");
    b
}

async fn grant(app: &RbacApp, on: &str, principal: &str, privilege: &str) {
    ok(
        app,
        ADMIN,
        "PATCH",
        &format!("{UC}/permissions/{on}"),
        Some(json!({"changes": [{"principal": principal, "add": [privilege], "remove": []}]})),
    )
    .await;
}

/// Catalog `c` and schema `s`, with grants on the schema to alice (a member
/// of group `analysts`), bob, the group, a MANAGE holder and an owner; and
/// carol, who owns the catalog above it (so holds nothing on the schema
/// itself).
async fn setup(model: AuthzModel) -> RbacApp {
    let app = RbacApp::with_model(model).await;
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
        &format!("{UC}/schemas"),
        Some(json!({"name": "s", "catalog_name": "c"})),
    )
    .await;
    let alice = app.user_id("alice").await;
    ok(
        &app,
        ADMIN,
        "POST",
        &format!("{CTRL}/scim2/Groups"),
        Some(json!({"displayName": "analysts", "members": [{"value": alice}]})),
    )
    .await;
    grant(&app, "schema/c.s", "alice", "USE_SCHEMA").await;
    grant(&app, "schema/c.s", "bob", "SELECT").await;
    grant(&app, "schema/c.s", "analysts", "MODIFY").await;
    grant(&app, "schema/c.s", "manager", "MANAGE").await;
    grant(&app, "schema/c.s", "owner", "OWNER").await;
    grant(&app, "catalog/c", "carol", "OWNER").await;
    app
}

/// The principals named in a permissions response.
fn principals(body: &Value) -> BTreeSet<String> {
    body["privilege_assignments"]
        .as_array()
        .unwrap()
        .iter()
        .map(|a| a["principal"].as_str().unwrap().to_string())
        .collect()
}

fn set(names: &[&str]) -> BTreeSet<String> {
    names.iter().map(|n| n.to_string()).collect()
}

async fn list(app: &RbacApp, sub: &str, query: &str) -> BTreeSet<String> {
    principals(&ok(app, sub, "GET", &format!("{UC}/{SCHEMA}{query}"), None).await)
}

/// Every grant on the schema: the admin, who created it, and those set up.
const EVERYONE: [&str; 6] = ["admin", "alice", "analysts", "bob", "manager", "owner"];

#[tokio::test]
async fn those_who_manage_the_grants_read_them_all() {
    for model in [AuthzModel::Cascade, AuthzModel::Upstream] {
        let app = setup(model).await;
        // The metastore admin; the schema's owner; its MANAGE holder; and the
        // owner of the catalog above it.
        for sub in [ADMIN, "owner", "manager", "carol"] {
            assert_eq!(
                list(&app, sub, "").await,
                set(&EVERYONE),
                "{model:?}: {sub}"
            );
        }
    }
}

#[tokio::test]
async fn anyone_else_reads_only_their_own_grants_and_their_groups() {
    for model in [AuthzModel::Cascade, AuthzModel::Upstream] {
        let app = setup(model).await;
        assert_eq!(
            list(&app, "alice", "").await,
            set(&["alice", "analysts"]),
            "{model:?}: a member sees her grants and her group's, not bob's"
        );
        assert_eq!(
            list(&app, "bob", "").await,
            set(&["bob"]),
            "{model:?}: bob is in no group"
        );
        assert_eq!(
            list(&app, "stranger", "").await,
            set(&[]),
            "{model:?}: a caller with no grants sees none"
        );
    }
}

#[tokio::test]
async fn asking_for_a_principal_shows_only_what_the_caller_may_see() {
    for model in [AuthzModel::Cascade, AuthzModel::Upstream] {
        let app = setup(model).await;
        // A manager reads anyone's.
        assert_eq!(
            list(&app, ADMIN, "?principal=bob").await,
            set(&["bob"]),
            "{model:?}"
        );
        assert_eq!(
            list(&app, "manager", "?principal=alice").await,
            set(&["alice", "analysts"]),
            "{model:?}: a principal's groups' grants come with it"
        );
        // A member reads her own, and not another's.
        assert_eq!(
            list(&app, "alice", "?principal=alice").await,
            set(&["alice", "analysts"]),
            "{model:?}"
        );
        assert_eq!(
            list(&app, "alice", "?principal=bob").await,
            set(&[]),
            "{model:?}: no one else's, and no sign whether they hold any"
        );
        assert_eq!(
            list(&app, "alice", "?principal=nobody-at-all").await,
            list(&app, "alice", "?principal=bob").await,
            "{model:?}: an unknown principal looks like one she can't see"
        );
    }
}

#[tokio::test]
async fn a_group_members_view_includes_what_the_group_holds() {
    let app = setup(AuthzModel::Cascade).await;
    let (s, b) = app
        .call(
            "alice",
            "GET",
            &format!("{UC}/{SCHEMA}?principal=analysts"),
            None,
        )
        .await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(principals(&b), set(&["analysts"]), "{b}");
}
