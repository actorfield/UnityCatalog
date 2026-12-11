// Tests panic on purpose: unwrap/expect/indexing are the idiom for
// asserting, and a failed assertion should abort the test.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

//! Authorization of tables, volumes and functions with the real casbin
//! authorizer (actorfield/UnityCatalog#20, PR A): authorized `get` (403 when
//! denied), MANAGE, grant cleanup on delete, function owner and PATCH.

mod common;
use axum::http::StatusCode;
use common::*;
use serde_json::{json, Value};
use uc_auth::Authorizer;
use uc_types::Privilege;
use uuid::Uuid;

const T: &str = "c.s.t";
const V: &str = "c.s.v";
const F: &str = "c.s.f";

/// The three securables under test: (API path segment, full name, the
/// securable type for the permissions API, its read privilege).
const SECURABLES: [(&str, &str, &str, &str); 3] = [
    ("tables", T, "table", "SELECT"),
    ("volumes", V, "volume", "READ_VOLUME"),
    ("functions", F, "function", "EXECUTE"),
];

async fn ok(app: &RbacApp, sub: &str, method: &str, uri: &str, body: Option<Value>) -> Value {
    let (s, b) = app.call(sub, method, uri, body).await;
    assert!(s.is_success(), "{method} {uri} as {sub}: {s} {b}");
    b
}

async fn create_table(app: &RbacApp) -> Value {
    ok(
        app,
        ADMIN,
        "POST",
        &format!("{UC}/tables"),
        Some(json!({
            "name": "t", "catalog_name": "c", "schema_name": "s",
            "table_type": "EXTERNAL", "data_source_format": "DELTA",
            "storage_location": "s3://bucket/t",
            "columns": [{"name": "id", "type_name": "INT", "type_text": "int", "position": 0}]
        })),
    )
    .await
}

/// Admin creates catalog `c`, schema `s`, and table `t`, volume `v` and
/// function `f` in it.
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
        &format!("{UC}/schemas"),
        Some(json!({"name": "s", "catalog_name": "c"})),
    )
    .await;
    create_table(&app).await;
    ok(
        &app,
        ADMIN,
        "POST",
        &format!("{UC}/volumes"),
        Some(json!({
            "name": "v", "catalog_name": "c", "schema_name": "s",
            "volume_type": "EXTERNAL", "storage_location": "s3://bucket/v"
        })),
    )
    .await;
    ok(
        &app,
        ADMIN,
        "POST",
        &format!("{UC}/functions"),
        Some(json!({"function_info": {
            "name": "f", "catalog_name": "c", "schema_name": "s",
            "data_type": "INT", "full_data_type": "INT",
            "routine_body": "SQL", "routine_definition": "1",
            "parameter_style": "S", "is_deterministic": true,
            "sql_data_access": "NO_SQL", "is_null_call": false,
            "security_type": "DEFINER", "specific_name": "f",
            "input_params": {"parameters": []}
        }})),
    )
    .await;
    app
}

/// Change grants on `securable` as `sub`.
async fn grant(
    app: &RbacApp,
    sub: &str,
    securable: &str,
    full_name: &str,
    principal: &str,
    add: &[&str],
    remove: &[&str],
) -> (StatusCode, Value) {
    app.call(
        sub,
        "PATCH",
        &format!("{UC}/permissions/{securable}/{full_name}"),
        Some(json!({"changes": [{"principal": principal, "add": add, "remove": remove}]})),
    )
    .await
}

/// Grant `p` as the admin. Below the catalog, also the usage the upstream
/// model asks above it, as a deployment grants it.
async fn admin_grant(app: &RbacApp, securable: &str, full_name: &str, principal: &str, p: &str) {
    let (s, b) = grant(app, ADMIN, securable, full_name, principal, &[p], &[]).await;
    assert_eq!(s, StatusCode::OK, "{b}");
    if securable != "catalog" {
        app.grant_usage(principal, "c", "s").await;
    }
}

fn id_of(body: &Value, path: &str) -> Uuid {
    let field = match path {
        "tables" => "table_id",
        "volumes" => "volume_id",
        _ => "function_id",
    };
    body[field].as_str().unwrap().parse().unwrap()
}

// ── 1. Authorized get ─────────────────────────────────────────────────────────

#[tokio::test]
async fn get_without_privilege_is_403_permission_denied() {
    let app = setup().await;
    for (path, name, _, _) in SECURABLES {
        let (s, b) = app
            .call("alice", "GET", &format!("{UC}/{path}/{name}"), None)
            .await;
        assert_eq!(s, StatusCode::FORBIDDEN, "{path}: {b}");
        assert_eq!(b["error_code"], "PERMISSION_DENIED", "{path}: {b}");
    }
}

#[tokio::test]
async fn get_of_missing_object_is_still_404() {
    let app = setup().await;
    for (path, _, _, _) in SECURABLES {
        let (s, _) = app
            .call("alice", "GET", &format!("{UC}/{path}/c.s.nope"), None)
            .await;
        assert_eq!(s, StatusCode::NOT_FOUND, "{path}");
    }
}

#[tokio::test]
async fn get_allowed_by_direct_read_privilege() {
    let app = setup().await;
    for (path, name, securable, read) in SECURABLES {
        admin_grant(&app, securable, name, "bob", read).await;
        ok(&app, "bob", "GET", &format!("{UC}/{path}/{name}"), None).await;
    }
}

#[tokio::test]
async fn get_allowed_by_read_privilege_inherited_from_schema() {
    let app = setup().await;
    for (path, name, _, read) in SECURABLES {
        admin_grant(&app, "schema", "c.s", "carol", read).await;
        ok(&app, "carol", "GET", &format!("{UC}/{path}/{name}"), None).await;
    }
}

#[tokio::test]
async fn get_allowed_by_inherited_ownership() {
    let app = setup().await;
    admin_grant(&app, "catalog", "c", "dave", "OWNER").await;
    for (path, name, _, _) in SECURABLES {
        ok(&app, "dave", "GET", &format!("{UC}/{path}/{name}"), None).await;
    }
}

#[tokio::test]
async fn read_privilege_of_another_type_does_not_grant_get() {
    let app = setup().await;
    // SELECT on the schema covers its tables, not its volumes or functions.
    admin_grant(&app, "schema", "c.s", "erin", "SELECT").await;
    ok(&app, "erin", "GET", &format!("{UC}/tables/{T}"), None).await;
    for path_name in [format!("volumes/{V}"), format!("functions/{F}")] {
        let (s, _) = app
            .call("erin", "GET", &format!("{UC}/{path_name}"), None)
            .await;
        assert_eq!(s, StatusCode::FORBIDDEN, "{path_name}");
    }
}

// ── 2. MANAGE ─────────────────────────────────────────────────────────────────

#[tokio::test]
async fn manage_sees_metadata_and_lists_but_is_not_a_read_grant() {
    let app = setup().await;
    let mgr = app.user_id("mgr").await;
    for (path, name, securable, _) in SECURABLES {
        admin_grant(&app, securable, name, "mgr", "MANAGE").await;
        ok(&app, "mgr", "GET", &format!("{UC}/{path}/{name}"), None).await;
        let list = ok(
            &app,
            "mgr",
            "GET",
            &format!("{UC}/{path}?catalog_name=c&schema_name=s"),
            None,
        )
        .await;
        assert_eq!(list[path].as_array().unwrap().len(), 1, "{path}: {list}");
    }
    // MANAGE confers no data privilege.
    let t = ok(&app, ADMIN, "GET", &format!("{UC}/tables/{T}"), None).await;
    assert!(!app
        .authorizer
        .authorize(mgr, id_of(&t, "tables"), Privilege::Select)
        .await
        .unwrap());
}

#[tokio::test]
async fn manage_may_delete_read_privilege_may_not() {
    let app = setup().await;
    for (path, name, securable, read) in SECURABLES {
        admin_grant(&app, securable, name, "bob", read).await;
        let (s, _) = app
            .call("bob", "DELETE", &format!("{UC}/{path}/{name}"), None)
            .await;
        assert_eq!(s, StatusCode::FORBIDDEN, "{path}");

        admin_grant(&app, securable, name, "mgr", "MANAGE").await;
        ok(&app, "mgr", "DELETE", &format!("{UC}/{path}/{name}"), None).await;
    }
}

#[tokio::test]
async fn manage_may_change_grants_but_not_ownership() {
    let app = setup().await;
    app.grant_usage("bob", "c", "s").await;
    for (path, name, securable, read) in SECURABLES {
        admin_grant(&app, securable, name, "mgr", "MANAGE").await;
        let (s, b) = grant(&app, "mgr", securable, name, "bob", &[read], &[]).await;
        assert_eq!(s, StatusCode::OK, "{path}: {b}");
        ok(&app, "bob", "GET", &format!("{UC}/{path}/{name}"), None).await;

        let (s, _) = grant(&app, "mgr", securable, name, "mgr", &["OWNER"], &[]).await;
        assert_eq!(s, StatusCode::FORBIDDEN, "{path}: grant OWNER");
        let (s, _) = grant(&app, "mgr", securable, name, ADMIN, &[], &["OWNER"]).await;
        assert_eq!(s, StatusCode::FORBIDDEN, "{path}: revoke OWNER");
    }
}

#[tokio::test]
async fn all_privileges_does_not_confer_manage() {
    let app = setup().await;
    admin_grant(&app, "table", T, "allp", "ALL_PRIVILEGES").await;
    ok(&app, "allp", "GET", &format!("{UC}/tables/{T}"), None).await;
    let (s, _) = app
        .call("allp", "DELETE", &format!("{UC}/tables/{T}"), None)
        .await;
    assert_eq!(s, StatusCode::FORBIDDEN);
}

// ── 3. Delete removes grants and the link under the schema ────────────────────

#[tokio::test]
async fn delete_removes_grants_and_hierarchy_link() {
    let app = setup().await;
    let bob = app.user_id("bob").await;
    let carol = app.user_id("carol").await;
    for (path, name, securable, read) in SECURABLES {
        let before = ok(&app, ADMIN, "GET", &format!("{UC}/{path}/{name}"), None).await;
        let id = id_of(&before, path);
        admin_grant(&app, securable, name, "bob", read).await;
        admin_grant(&app, "schema", "c.s", "carol", read).await;
        assert!(app
            .authorizer
            .authorize(carol, id, Privilege::from_casbin_str(read).unwrap())
            .await
            .unwrap());

        ok(&app, ADMIN, "DELETE", &format!("{UC}/{path}/{name}"), None).await;

        assert!(
            app.authorizer
                .list_grants_on_resource(id)
                .await
                .unwrap()
                .is_empty(),
            "{path}: grant rows left behind"
        );
        assert!(!app
            .authorizer
            .authorize(bob, id, Privilege::from_casbin_str(read).unwrap())
            .await
            .unwrap());
        // The link under the schema is gone, so the schema grant no longer
        // reaches the deleted id.
        assert!(
            !app.authorizer
                .authorize(carol, id, Privilege::from_casbin_str(read).unwrap())
                .await
                .unwrap(),
            "{path}: still linked under the schema"
        );
    }
}

/// A registered model is deleted as tables, volumes and functions are: by its
/// owner or a holder of MANAGE, and its grants and link go with it.
#[tokio::test]
async fn model_delete_takes_manage_and_removes_grants_and_link() {
    let app = setup().await;
    let m = ok(
        &app,
        ADMIN,
        "POST",
        &format!("{UC}/models"),
        Some(json!({"name": "m", "catalog_name": "c", "schema_name": "s"})),
    )
    .await;
    let id: Uuid = m["id"].as_str().unwrap().parse().unwrap();
    let (bob, carol) = (app.user_id("bob").await, app.user_id("carol").await);
    admin_grant(&app, "registered_model", "c.s.m", "bob", "EXECUTE").await;
    admin_grant(&app, "schema", "c.s", "carol", "EXECUTE").await;
    assert!(app
        .authorizer
        .authorize(carol, id, Privilege::Execute)
        .await
        .unwrap());

    let (s, _) = app
        .call("bob", "DELETE", &format!("{UC}/models/c.s.m"), None)
        .await;
    assert_eq!(s, StatusCode::FORBIDDEN, "EXECUTE is not enough to delete");
    admin_grant(&app, "registered_model", "c.s.m", "mgr", "MANAGE").await;
    ok(&app, "mgr", "DELETE", &format!("{UC}/models/c.s.m"), None).await;

    assert!(
        app.authorizer
            .list_grants_on_resource(id)
            .await
            .unwrap()
            .is_empty(),
        "grant rows left behind"
    );
    assert!(!app
        .authorizer
        .authorize(bob, id, Privilege::Execute)
        .await
        .unwrap());
    assert!(
        !app.authorizer
            .authorize(carol, id, Privilege::Execute)
            .await
            .unwrap(),
        "still linked under the schema"
    );
}

#[tokio::test]
async fn recreated_table_does_not_inherit_old_grants() {
    let app = setup().await;
    admin_grant(&app, "table", T, "bob", "SELECT").await;
    ok(&app, ADMIN, "DELETE", &format!("{UC}/tables/{T}"), None).await;
    create_table(&app).await;
    let (s, _) = app
        .call("bob", "GET", &format!("{UC}/tables/{T}"), None)
        .await;
    assert_eq!(s, StatusCode::FORBIDDEN);
}

// ── Owner on create ───────────────────────────────────────────────────────────

#[tokio::test]
async fn create_records_the_creator_as_owner() {
    let app = setup().await;
    for (path, name, _, _) in SECURABLES {
        let b = ok(&app, ADMIN, "GET", &format!("{UC}/{path}/{name}"), None).await;
        assert_eq!(b["owner"], ADMIN, "{path}: {b}");
    }
}

// ── Function PATCH and ownership transfer ─────────────────────────────────────

async fn direct_owners(app: &RbacApp, id: Uuid) -> Vec<Uuid> {
    app.authorizer
        .list_grants_on_resource(id)
        .await
        .unwrap()
        .into_iter()
        .filter(|(_, p)| p.contains(&Privilege::Owner))
        .map(|(u, _)| u)
        .collect()
}

#[tokio::test]
async fn function_patch_updates_comment_and_properties() {
    let app = setup().await;
    let b = ok(
        &app,
        ADMIN,
        "PATCH",
        &format!("{UC}/functions/{F}"),
        Some(json!({"comment": "doubled", "properties": {"k": "v"}})),
    )
    .await;
    assert_eq!(b["comment"], "doubled");
    assert_eq!(b["properties"]["k"], "v");
    assert_eq!(b["updated_by"], ADMIN);
    let b = ok(&app, ADMIN, "GET", &format!("{UC}/functions/{F}"), None).await;
    assert_eq!(b["comment"], "doubled");
    assert_eq!(b["routine_definition"], "1", "definition is untouched");
}

#[tokio::test]
async fn function_patch_needs_owner_or_manage() {
    let app = setup().await;
    admin_grant(&app, "function", F, "bob", "EXECUTE").await;
    let (s, _) = app
        .call(
            "bob",
            "PATCH",
            &format!("{UC}/functions/{F}"),
            Some(json!({"comment": "x"})),
        )
        .await;
    assert_eq!(s, StatusCode::FORBIDDEN);

    admin_grant(&app, "function", F, "mgr", "MANAGE").await;
    ok(
        &app,
        "mgr",
        "PATCH",
        &format!("{UC}/functions/{F}"),
        Some(json!({"comment": "x"})),
    )
    .await;
}

#[tokio::test]
async fn function_owner_transfer_moves_the_owner_grant() {
    let app = setup().await;
    let f = ok(&app, ADMIN, "GET", &format!("{UC}/functions/{F}"), None).await;
    let id = id_of(&f, "functions");
    let admin = app.user_id(ADMIN).await;
    let mgr = app.user_id("mgr").await;
    let bob = app.user_id("bob").await;
    admin_grant(&app, "function", F, "mgr", "MANAGE").await;

    // A manager may not give the function to someone else ...
    let (s, _) = app
        .call(
            "mgr",
            "PATCH",
            &format!("{UC}/functions/{F}"),
            Some(json!({"owner": "bob"})),
        )
        .await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    assert_eq!(direct_owners(&app, id).await, vec![admin]);

    // ... nor take it: MANAGE doesn't include changing the owner.
    let (s, _) = app
        .call(
            "mgr",
            "PATCH",
            &format!("{UC}/functions/{F}"),
            Some(json!({"owner": "mgr"})),
        )
        .await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    assert_eq!(direct_owners(&app, id).await, vec![admin]);

    // An owner through the schema may take it, which replaces the previous
    // direct OWNER grant, but may not give it to someone else.
    admin_grant(&app, "schema", "c.s", "mgr", "OWNER").await;
    let b = ok(
        &app,
        "mgr",
        "PATCH",
        &format!("{UC}/functions/{F}"),
        Some(json!({"owner": "mgr"})),
    )
    .await;
    assert_eq!(b["owner"], "mgr");
    assert_eq!(direct_owners(&app, id).await, vec![mgr]);
    let (s, _) = app
        .call(
            "mgr",
            "PATCH",
            &format!("{UC}/functions/{F}"),
            Some(json!({"owner": "bob"})),
        )
        .await;
    assert_eq!(s, StatusCode::FORBIDDEN);

    // A metastore admin may give it to anyone.
    let b = ok(
        &app,
        ADMIN,
        "PATCH",
        &format!("{UC}/functions/{F}"),
        Some(json!({"owner": "bob"})),
    )
    .await;
    assert_eq!(b["owner"], "bob");
    assert_eq!(direct_owners(&app, id).await, vec![bob]);
    app.grant_usage("bob", "c", "s").await;
    ok(&app, "bob", "DELETE", &format!("{UC}/functions/{F}"), None).await;
}

#[tokio::test]
async fn owner_transfer_to_unknown_user_is_404_and_changes_nothing() {
    let app = setup().await;
    let (s, b) = app
        .call(
            ADMIN,
            "PATCH",
            &format!("{UC}/functions/{F}"),
            Some(json!({"owner": "nobody@example.com", "comment": "x"})),
        )
        .await;
    assert_eq!(s, StatusCode::NOT_FOUND, "{b}");
    let b = ok(&app, ADMIN, "GET", &format!("{UC}/functions/{F}"), None).await;
    assert_eq!(b["owner"], ADMIN);
    assert!(b["comment"].is_null());
}

#[tokio::test]
async fn volume_owner_transfer_moves_the_owner_grant() {
    let app = setup().await;
    let v = ok(&app, ADMIN, "GET", &format!("{UC}/volumes/{V}"), None).await;
    let id = id_of(&v, "volumes");
    let bob = app.user_id("bob").await;
    let b = ok(
        &app,
        ADMIN,
        "PATCH",
        &format!("{UC}/volumes/{V}"),
        Some(json!({"owner": "bob"})),
    )
    .await;
    assert_eq!(b["owner"], "bob");
    assert_eq!(direct_owners(&app, id).await, vec![bob]);
}

#[tokio::test]
async fn manage_may_not_change_a_volumes_owner() {
    let app = setup().await;
    let v = ok(&app, ADMIN, "GET", &format!("{UC}/volumes/{V}"), None).await;
    let id = id_of(&v, "volumes");
    let admin = app.user_id(ADMIN).await;
    admin_grant(&app, "volume", V, "mgr", "MANAGE").await;
    for new_owner in ["mgr", "bob"] {
        let (s, b) = app
            .call(
                "mgr",
                "PATCH",
                &format!("{UC}/volumes/{V}"),
                Some(json!({"owner": new_owner, "comment": "x"})),
            )
            .await;
        assert_eq!(s, StatusCode::FORBIDDEN, "to {new_owner}: {b}");
        assert_eq!(b["error_code"], "PERMISSION_DENIED", "{b}");
    }
    let b = ok(&app, ADMIN, "GET", &format!("{UC}/volumes/{V}"), None).await;
    assert_eq!(b["owner"], ADMIN);
    assert!(b["comment"].is_null(), "a refused transfer changes nothing");
    assert_eq!(direct_owners(&app, id).await, vec![admin]);

    // MANAGE still updates everything else.
    ok(
        &app,
        "mgr",
        "PATCH",
        &format!("{UC}/volumes/{V}"),
        Some(json!({"comment": "x"})),
    )
    .await;

    // An owner who isn't a metastore admin may give a volume to anyone.
    admin_grant(&app, "volume", V, "bob", "OWNER").await;
    let b = ok(
        &app,
        "bob",
        "PATCH",
        &format!("{UC}/volumes/{V}"),
        Some(json!({"owner": "mgr"})),
    )
    .await;
    assert_eq!(b["owner"], "mgr");
}

/// Grants on every object under `c`, then a force-delete of `what`
/// (`schemas/c.s` or `catalogs/c`). Returns the deleted ids: the schema's
/// children, then the schema, then (for a catalog) the catalog.
async fn grant_all_then_force_delete(app: &RbacApp, what: &str) -> Vec<Uuid> {
    let mut ids = Vec::new();
    for (path, name, securable, read) in SECURABLES {
        let b = ok(app, ADMIN, "GET", &format!("{UC}/{path}/{name}"), None).await;
        ids.push(id_of(&b, path));
        admin_grant(app, securable, name, "bob", read).await;
        // carol reaches each child only through the hierarchy.
        admin_grant(app, "catalog", "c", "carol", read).await;
    }
    let s = ok(app, ADMIN, "GET", &format!("{UC}/schemas/c.s"), None).await;
    ids.push(s["schema_id"].as_str().unwrap().parse().unwrap());
    admin_grant(app, "schema", "c.s", "bob", "USE_SCHEMA").await;
    if what.starts_with("catalogs/") {
        let c = ok(app, ADMIN, "GET", &format!("{UC}/catalogs/c"), None).await;
        ids.push(c["id"].as_str().unwrap().parse().unwrap());
    }
    ok(
        app,
        ADMIN,
        "DELETE",
        &format!("{UC}/{what}?force=true"),
        None,
    )
    .await;
    ids
}

#[tokio::test]
async fn force_deleting_a_schema_removes_every_grant_and_link_under_it() {
    let app = setup().await;
    let carol = app.user_id("carol").await;
    let ids = grant_all_then_force_delete(&app, "schemas/c.s").await;
    for id in &ids {
        assert!(
            app.authorizer
                .list_grants_on_resource(*id)
                .await
                .unwrap()
                .is_empty(),
            "grant rows left behind on {id}"
        );
    }
    // carol's catalog grants stay, but no longer reach the deleted children:
    // their links, and the schema's link under the catalog, are gone.
    for ((_, _, _, read), id) in SECURABLES.iter().zip(&ids) {
        let p = Privilege::from_casbin_str(read).unwrap();
        assert!(
            !app.authorizer.authorize(carol, *id, p).await.unwrap(),
            "{read}: {id} still linked under the catalog"
        );
    }
}

#[tokio::test]
async fn force_deleting_a_catalog_removes_every_grant_under_it_and_its_own() {
    let app = setup().await;
    let ids = grant_all_then_force_delete(&app, "catalogs/c").await;
    assert_eq!(ids.len(), 5);
    for id in &ids {
        assert!(
            app.authorizer
                .list_grants_on_resource(*id)
                .await
                .unwrap()
                .is_empty(),
            "grant rows left behind on {id}"
        );
    }
}
