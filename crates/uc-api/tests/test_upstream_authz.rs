// Tests panic on purpose: unwrap/expect/indexing are the idiom for
// asserting, and a failed assertion should abort the test.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

//! The upstream model's checks (actorfield/UnityCatalog#21), each action under
//! both models: under the cascade model it answers as before; under the
//! upstream model a privilege inside a catalog needs usage above it, OWNER
//! counts on its own object only, and credentials need a privilege on the
//! object itself.

mod common;
use axum::http::StatusCode;
use common::*;
use serde_json::{json, Value};
use uc_auth::Authorizer;
use uc_types::Privilege;

const MODELS: [AuthzModel; 2] = [AuthzModel::Cascade, AuthzModel::Upstream];

/// Holds what each test grants on an object.
const USER: &str = "user";
/// OWNER of catalog `c`, nothing else.
const CAT_OWNER: &str = "cat-owner";
/// MANAGE on catalog `c`, nothing else.
const CAT_MANAGER: &str = "cat-manager";
/// OWNER of schema `c.s`, nothing else.
const SCHEMA_OWNER: &str = "schema-owner";

/// The admin's objects in schema `c.s`: (API path, full name, the privilege
/// that reads it).
const OBJECTS: [(&str, &str, Privilege); 4] = [
    ("tables", "c.s.t", Privilege::Select),
    ("volumes", "c.s.v", Privilege::ReadVolume),
    ("functions", "c.s.f", Privilege::Execute),
    ("models", "c.s.m", Privilege::Execute),
];

fn ok((s, b): (StatusCode, Value)) -> Value {
    assert!(s.is_success(), "{s} {b}");
    b
}

/// Authorization passed: tests have no STS, so an authorized credential
/// request ends exactly here.
fn vended(r: &(StatusCode, Value)) -> bool {
    if r.0 == StatusCode::NOT_IMPLEMENTED
        && r.1["message"] == "AWS credential vending not configured"
    {
        return true;
    }
    assert_eq!(r.0, StatusCode::FORBIDDEN, "{}", r.1);
    false
}

/// Credential and external location over the bucket, catalog `c` rooted in
/// it, schema `c.s`, and in it the admin's managed table `t`, managed volume
/// `v`, function `f` and model `m` (one version); with the grants above.
async fn setup(model: AuthzModel) -> RbacApp {
    setup_with(model, false).await
}

/// [`setup`], with `manage_without_owner_powers` as given.
async fn setup_with(model: AuthzModel, manage_without_owner: bool) -> RbacApp {
    let rbac = RbacApp::configured(model, |s| {
        s.with_manage_without_owner_powers(manage_without_owner)
    })
    .await;
    let admin = |method: &'static str, path: &str, body: Value| {
        let rbac = &rbac;
        let path = format!("{UC}/{path}");
        async move { ok(rbac.call(ADMIN, method, &path, Some(body)).await) }
    };
    admin(
        "POST",
        "credentials",
        json!({"name": "cred", "purpose": "AWS_IAM_ROLE",
               "aws_iam_role": {"role_arn": "arn:aws:iam::1:role/r"}}),
    )
    .await;
    admin(
        "POST",
        "external-locations",
        json!({"name": "root", "url": "s3://bkt/", "credential_name": "cred"}),
    )
    .await;
    admin(
        "POST",
        "catalogs",
        json!({"name": "c", "storage_root": "s3://bkt/c/"}),
    )
    .await;
    admin("POST", "schemas", json!({"name": "s", "catalog_name": "c"})).await;
    admin(
        "POST",
        "tables",
        json!({"name": "t", "catalog_name": "c", "schema_name": "s",
               "table_type": "MANAGED", "data_source_format": "DELTA", "columns": []}),
    )
    .await;
    admin(
        "POST",
        "volumes",
        json!({"name": "v", "catalog_name": "c", "schema_name": "s", "volume_type": "MANAGED"}),
    )
    .await;
    admin(
        "POST",
        "functions",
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
    admin(
        "POST",
        "models",
        json!({"name": "m", "catalog_name": "c", "schema_name": "s"}),
    )
    .await;
    admin(
        "POST",
        "models/versions",
        json!({"model_name": "m", "catalog_name": "c", "schema_name": "s",
               "source": "s3://bkt/runs/1"}),
    )
    .await;
    grant(&rbac, CAT_OWNER, "catalog", "c", Privilege::Owner).await;
    grant(&rbac, CAT_MANAGER, "catalog", "c", Privilege::Manage).await;
    grant(&rbac, SCHEMA_OWNER, "schema", "c.s", Privilege::Owner).await;
    rbac
}

/// The id of a securable by type and full name.
async fn id_of(rbac: &RbacApp, securable: &str, full_name: &str) -> uuid::Uuid {
    use uc_db::repos::{catalog, function, model, schema, table, volume};
    let pool = &rbac.pool;
    if securable == "catalog" {
        return catalog::get_by_name(pool, full_name).await.unwrap().id;
    }
    let mut parts = full_name.split('.');
    let (c, s) = (parts.next().unwrap(), parts.next().unwrap());
    let schema = schema::get_by_full_name(pool, c, s).await.unwrap();
    let Some(name) = parts.next() else {
        return schema.id;
    };
    match securable {
        "tables" => {
            table::get_by_schema_and_name(pool, schema.id, name)
                .await
                .unwrap()
                .id
        }
        "volumes" => {
            volume::get_by_schema_and_name(pool, schema.id, name)
                .await
                .unwrap()
                .id
        }
        "functions" => {
            function::get_by_schema_and_name(pool, schema.id, name)
                .await
                .unwrap()
                .id
        }
        _ => {
            model::get_model_by_schema_and_name(pool, schema.id, name)
                .await
                .unwrap()
                .id
        }
    }
}

async fn grant(rbac: &RbacApp, sub: &str, securable: &str, full_name: &str, p: Privilege) {
    let id = id_of(rbac, securable, full_name).await;
    let user = rbac.user_id(sub).await;
    rbac.authorizer.grant(user, id, p).await.unwrap();
}

async fn get(rbac: &RbacApp, sub: &str, path: &str) -> (StatusCode, Value) {
    rbac.call(sub, "GET", &format!("{UC}/{path}"), None).await
}

/// Whether `sub` sees `name` in the list at `path`, under `key`.
async fn listed(rbac: &RbacApp, sub: &str, path: &str, key: &str, name: &str) -> bool {
    let b = ok(get(rbac, sub, path).await);
    b[key]
        .as_array()
        .unwrap()
        .iter()
        .any(|o| o["name"] == json!(name))
}

fn list_key(path: &str) -> &'static str {
    match path {
        "tables" => "tables",
        "volumes" => "volumes",
        "functions" => "functions",
        _ => "registered_models",
    }
}

const IN_SCHEMA: &str = "catalog_name=c&schema_name=s";

// ── Get and list ─────────────────────────────────────────────────────────────

#[tokio::test]
async fn a_read_privilege_needs_usage_above_it() {
    for model in MODELS {
        let rbac = setup(model).await;
        for (path, name, read) in OBJECTS {
            grant(&rbac, USER, path, name, read).await;
        }
        let short = |name: &str| name.rsplit('.').next().unwrap().to_string();
        for (path, name, _) in OBJECTS {
            let (s, b) = get(&rbac, USER, &format!("{path}/{name}")).await;
            let seen = listed(
                &rbac,
                USER,
                &format!("{path}?{IN_SCHEMA}"),
                list_key(path),
                &short(name),
            )
            .await;
            if rbac.upstream() {
                assert_eq!(s, StatusCode::FORBIDDEN, "{model:?} {name}: {b}");
                assert!(!seen, "{model:?} {name} listed");
            } else {
                assert_eq!(s, StatusCode::OK, "{model:?} {name}: {b}");
                assert!(seen, "{model:?} {name} not listed");
            }
        }
        rbac.grant_usage(USER, "c", "s").await;
        for (path, name, _) in OBJECTS {
            ok(get(&rbac, USER, &format!("{path}/{name}")).await);
            assert!(
                listed(
                    &rbac,
                    USER,
                    &format!("{path}?{IN_SCHEMA}"),
                    list_key(path),
                    &short(name)
                )
                .await
            );
        }
    }
}

#[tokio::test]
async fn owner_or_manage_higher_up_needs_usage_only_between() {
    for model in MODELS {
        let rbac = setup(model).await;
        for (path, name, _) in OBJECTS {
            // On the catalog: no usage needed. (This server's own check
            // for a model asks EXECUTE, which MANAGE isn't.)
            ok(get(&rbac, CAT_OWNER, &format!("{path}/{name}")).await);
            if path != "models" {
                ok(get(&rbac, CAT_MANAGER, &format!("{path}/{name}")).await);
            }
            // On the schema: USE_CATALOG needed under the upstream model.
            let (s, b) = get(&rbac, SCHEMA_OWNER, &format!("{path}/{name}")).await;
            let want = if rbac.upstream() {
                StatusCode::FORBIDDEN
            } else {
                StatusCode::OK
            };
            assert_eq!(s, want, "{model:?} {name}: {b}");
        }
        grant(&rbac, SCHEMA_OWNER, "catalog", "c", Privilege::UseCatalog).await;
        for (path, name, _) in OBJECTS {
            ok(get(&rbac, SCHEMA_OWNER, &format!("{path}/{name}")).await);
        }
    }
}

#[tokio::test]
async fn catalogs_and_schemas_are_seen_with_usage() {
    for model in MODELS {
        let rbac = setup(model).await;
        let catalog = get(&rbac, USER, "catalogs/c").await;
        let schema = get(&rbac, USER, "schemas/c.s").await;
        let in_list = listed(&rbac, USER, "catalogs", "catalogs", "c").await;
        if rbac.upstream() {
            assert_eq!(catalog.0, StatusCode::FORBIDDEN, "{}", catalog.1);
            assert_eq!(schema.0, StatusCode::FORBIDDEN, "{}", schema.1);
            assert!(!in_list);
        } else {
            assert_eq!(catalog.0, StatusCode::OK, "{}", catalog.1);
            assert_eq!(schema.0, StatusCode::OK, "{}", schema.1);
            assert!(in_list);
        }
        // USE_CATALOG shows the catalog; the schema needs USE_SCHEMA too.
        grant(&rbac, USER, "catalog", "c", Privilege::UseCatalog).await;
        ok(get(&rbac, USER, "catalogs/c").await);
        assert!(listed(&rbac, USER, "catalogs", "catalogs", "c").await);
        let schema = get(&rbac, USER, "schemas/c.s").await;
        let want = if rbac.upstream() {
            StatusCode::FORBIDDEN
        } else {
            StatusCode::OK
        };
        assert_eq!(schema.0, want, "{model:?}: {}", schema.1);
        rbac.grant_usage(USER, "c", "s").await;
        ok(get(&rbac, USER, "schemas/c.s").await);
        assert!(listed(&rbac, USER, "schemas?catalog_name=c", "schemas", "s").await);
    }
}

// ── Update, delete and create ────────────────────────────────────────────────

#[tokio::test]
async fn managing_an_object_needs_usage_below_where_management_is_held() {
    for model in MODELS {
        // A schema manager without USE_CATALOG deletes under the cascade
        // model only; with it, under both.
        for usage in [false, true] {
            let rbac = setup(model).await;
            grant(&rbac, "mgr", "schema", "c.s", Privilege::Manage).await;
            if usage {
                grant(&rbac, "mgr", "catalog", "c", Privilege::UseCatalog).await;
            }
            for (path, name, _) in OBJECTS {
                let (s, b) = rbac
                    .call("mgr", "DELETE", &format!("{UC}/{path}/{name}"), None)
                    .await;
                let want = if rbac.upstream() && !usage {
                    StatusCode::FORBIDDEN
                } else {
                    StatusCode::OK
                };
                assert_eq!(s, want, "{model:?} usage={usage} {name}: {b}");
            }
        }
        // Catalog MANAGE needs no usage.
        let rbac = setup(model).await;
        for (path, name, _) in OBJECTS {
            ok(rbac
                .call(CAT_MANAGER, "DELETE", &format!("{UC}/{path}/{name}"), None)
                .await);
        }
    }
}

#[tokio::test]
async fn a_metastore_admin_may_change_only_the_owner_of_what_it_does_not_manage() {
    for model in MODELS {
        let rbac = setup(model).await;
        rbac.user_id(USER).await;
        let second = rbac.user_id("second-admin").await;
        rbac.authorizer
            .grant(second, rbac.metastore_id, Privilege::Owner)
            .await
            .unwrap();
        let uri = format!("{UC}/volumes/c.s.v");
        let patch = |body: Value| rbac.call("second-admin", "PATCH", &uri, Some(body));
        let (s, b) = patch(json!({"comment": "x"})).await;
        let want = if rbac.upstream() {
            StatusCode::FORBIDDEN
        } else {
            StatusCode::OK
        };
        assert_eq!(s, want, "{model:?}: {b}");
        ok(patch(json!({"owner": USER})).await);
    }
}

#[tokio::test]
async fn creating_needs_usage_and_the_create_privilege_on_the_schema() {
    for model in MODELS {
        let rbac = setup(model).await;
        grant(&rbac, USER, "schema", "c.s", Privilege::CreateTable).await;
        let uri = format!("{UC}/tables");
        let create = |sub: &'static str, name: &'static str| {
            rbac.call(
                sub,
                "POST",
                &uri,
                Some(
                    json!({"name": name, "catalog_name": "c", "schema_name": "s",
                            "table_type": "MANAGED", "data_source_format": "DELTA",
                            "columns": []}),
                ),
            )
        };
        let (s, b) = create(USER, "a").await;
        let want = if rbac.upstream() {
            StatusCode::FORBIDDEN
        } else {
            StatusCode::OK
        };
        assert_eq!(s, want, "{model:?}: {b}");
        rbac.grant_usage(USER, "c", "s").await;
        ok(create(USER, "b").await);
        // The catalog's owner, in a schema it doesn't own, as upstream:
        // CATALOG OWNER alone is not enough.
        let (s, b) = create(CAT_OWNER, "c").await;
        assert_eq!(s, want, "{model:?}: {b}");
    }
}

// ── Credentials ──────────────────────────────────────────────────────────────

async fn table_creds(rbac: &RbacApp, sub: &str, op: &str) -> (StatusCode, Value) {
    let id = id_of(rbac, "tables", "c.s.t").await;
    rbac.call(
        sub,
        "POST",
        &format!("{UC}/temporary-table-credentials"),
        Some(json!({"table_id": id, "operation": op})),
    )
    .await
}

async fn volume_creds(rbac: &RbacApp, sub: &str, op: &str) -> (StatusCode, Value) {
    let id = id_of(rbac, "volumes", "c.s.v").await;
    rbac.call(
        sub,
        "POST",
        &format!("{UC}/temporary-volume-credentials"),
        Some(json!({"volume_id": id, "operation": op})),
    )
    .await
}

#[tokio::test]
async fn credentials_need_a_privilege_on_the_object_itself() {
    for model in MODELS {
        let rbac = setup(model).await;
        rbac.grant_usage(SCHEMA_OWNER, "c", "s").await;
        // OWNER of the catalog or schema: the object's owner by inheritance
        // under the cascade model, and nothing on it under the upstream.
        for sub in [CAT_OWNER, SCHEMA_OWNER] {
            for op in ["READ", "READ_WRITE"] {
                let r = table_creds(&rbac, sub, op).await;
                assert_eq!(vended(&r), !rbac.upstream(), "{model:?} {sub} table {op}");
            }
            for op in ["READ_VOLUME", "WRITE_VOLUME"] {
                let r = volume_creds(&rbac, sub, op).await;
                assert_eq!(vended(&r), !rbac.upstream(), "{model:?} {sub} volume {op}");
            }
        }
        // The admin created both, so owns them: vended under both.
        assert!(vended(&table_creds(&rbac, ADMIN, "READ_WRITE").await));
        assert!(vended(&volume_creds(&rbac, ADMIN, "WRITE_VOLUME").await));
    }
}

#[tokio::test]
async fn credentials_need_usage_and_a_write_needs_select_with_modify() {
    for model in MODELS {
        let rbac = setup(model).await;
        grant(&rbac, USER, "tables", "c.s.t", Privilege::Select).await;
        grant(&rbac, USER, "volumes", "c.s.v", Privilege::ReadVolume).await;
        let read = vended(&table_creds(&rbac, USER, "READ").await);
        let volume = vended(&volume_creds(&rbac, USER, "READ_VOLUME").await);
        assert_eq!(
            (read, volume),
            (!rbac.upstream(), !rbac.upstream()),
            "{model:?}"
        );
        rbac.grant_usage(USER, "c", "s").await;
        assert!(vended(&table_creds(&rbac, USER, "READ").await));
        assert!(vended(&volume_creds(&rbac, USER, "READ_VOLUME").await));

        // MODIFY alone writes under the cascade model; upstream asks SELECT
        // as well, which USER holds.
        grant(&rbac, "writer", "tables", "c.s.t", Privilege::Modify).await;
        rbac.grant_usage("writer", "c", "s").await;
        let r = table_creds(&rbac, "writer", "READ_WRITE").await;
        assert_eq!(vended(&r), !rbac.upstream(), "{model:?} MODIFY alone");
        grant(&rbac, USER, "tables", "c.s.t", Privilege::Modify).await;
        assert!(vended(&table_creds(&rbac, USER, "READ_WRITE").await));
    }
}

async fn function_creds(rbac: &RbacApp, sub: &str, op: &str) -> (StatusCode, Value) {
    let id = id_of(rbac, "functions", "c.s.f").await;
    rbac.call(
        sub,
        "POST",
        &format!("{UC}/temporary-function-credentials"),
        Some(json!({"function_id": id, "operation": op})),
    )
    .await
}

/// A function's write follows MANAGE held on the function or above it, with
/// usage on its catalog and schema; OWNER above it never counts.
#[tokio::test]
async fn manage_on_the_schema_writes_a_function_and_owner_of_it_does_not() {
    for model in MODELS {
        let rbac = setup(model).await;
        grant(&rbac, "manager", "schemas", "c.s", Privilege::Manage).await;
        // No usage yet: upstream refuses, the cascade model does not ask.
        let r = function_creds(&rbac, "manager", "READ_WRITE").await;
        assert_eq!(
            vended(&r),
            !rbac.upstream(),
            "{model:?} MANAGE without usage"
        );
        rbac.grant_usage("manager", "c", "s").await;
        let r = function_creds(&rbac, "manager", "READ_WRITE").await;
        assert!(vended(&r), "{model:?} MANAGE on the schema with usage");

        // OWNER of the schema, with usage: it covers the function under the
        // cascade model and nothing on it under the upstream.
        rbac.grant_usage(SCHEMA_OWNER, "c", "s").await;
        let r = function_creds(&rbac, SCHEMA_OWNER, "READ_WRITE").await;
        assert_eq!(
            vended(&r),
            !rbac.upstream(),
            "{model:?} OWNER of the schema"
        );
    }
}

#[tokio::test]
async fn path_credentials_follow_the_securable_credentials() {
    for model in MODELS {
        let rbac = setup(model).await;
        let t = ok(get(&rbac, ADMIN, "tables/c.s.t").await);
        let url = format!("{}/part-0", t["storage_location"].as_str().unwrap());
        let uri = format!("{UC}/temporary-path-credentials");
        let path = |sub: &'static str| {
            rbac.call(
                sub,
                "POST",
                &uri,
                Some(json!({"url": url, "operation": "PATH_READ"})),
            )
        };
        assert_eq!(
            vended(&path(CAT_OWNER).await),
            !rbac.upstream(),
            "{model:?}"
        );
        grant(&rbac, USER, "tables", "c.s.t", Privilege::Select).await;
        assert_eq!(vended(&path(USER).await), !rbac.upstream(), "{model:?}");
        rbac.grant_usage(USER, "c", "s").await;
        assert!(vended(&path(USER).await));
    }
}

// ── The lost-access check ────────────────────────────────────────────────────

const CHECK: &str = "/api/1.0/unity-control/authz/upstream-check";

/// The check's losses for `sub`, as `TYPE full_name ACTION`.
fn losses(report: &Value, sub: &str) -> Vec<String> {
    report["principals"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|p| p["principal"] == json!(sub))
        .flat_map(|p| p["losses"].as_array().unwrap().iter())
        .map(|l| {
            format!(
                "{} {} {}",
                l["securable_type"].as_str().unwrap(),
                l["full_name"].as_str().unwrap(),
                l["action"].as_str().unwrap()
            )
        })
        .collect()
}

/// [`losses`] in the catalog, without the external location every user
/// without a grant on it loses sight of.
fn in_catalog(report: &Value, sub: &str) -> Vec<String> {
    let mut l = losses(report, sub);
    l.retain(|l| !l.starts_with("EXTERNAL_LOCATION "));
    l
}

async fn check(rbac: &RbacApp) -> Value {
    ok(rbac.call(ADMIN, "GET", CHECK, None).await)
}

#[tokio::test]
async fn the_check_lists_who_would_lose_access_and_to_what() {
    // It compares the models whichever one the server runs.
    for model in MODELS {
        let rbac = setup(model).await;
        // SELECT without usage; and with it, an explicit grant that keeps.
        grant(&rbac, USER, "tables", "c.s.t", Privilege::Select).await;
        grant(&rbac, "reader", "tables", "c.s.t", Privilege::Select).await;
        rbac.grant_usage("reader", "c", "s").await;

        let report = check(&rbac).await;
        assert_eq!(
            in_catalog(&report, USER),
            [
                "CATALOG c GET",
                "SCHEMA c.s GET",
                "TABLE c.s.t GET",
                "TABLE c.s.t READ_DATA"
            ],
            "{report}"
        );
        assert!(in_catalog(&report, "reader").is_empty(), "{report}");
        // The external location, open under the cascade model.
        assert_eq!(losses(&report, "reader"), ["EXTERNAL_LOCATION root GET"]);
        grant_on_root(&rbac, "reader", Privilege::ReadFiles).await;
        assert!(losses(&check(&rbac).await, "reader").is_empty());
        // OWNER of the catalog keeps metadata but loses every object's data.
        let cat_owner = in_catalog(&report, CAT_OWNER);
        for lost in [
            "TABLE c.s.t READ_DATA",
            "VOLUME c.s.v WRITE_DATA",
            "REGISTERED_MODEL c.s.m WRITE_DATA",
        ] {
            assert!(cat_owner.contains(&lost.to_string()), "{lost}: {report}");
        }
        assert!(!cat_owner.iter().any(|l| l.ends_with(" GET")), "{report}");
        // OWNER of the schema, without USE_CATALOG, loses metadata too.
        let schema_owner = losses(&report, SCHEMA_OWNER);
        for lost in ["SCHEMA c.s UPDATE", "TABLE c.s.t GET", "TABLE c.s.t DELETE"] {
            assert!(schema_owner.contains(&lost.to_string()), "{lost}: {report}");
        }

        // Granting what the losses name clears them.
        rbac.grant_usage(USER, "c", "s").await;
        let report = check(&rbac).await;
        assert!(in_catalog(&report, USER).is_empty(), "{report}");
    }
}

/// A MANAGE holder's delete is a loss only while MANAGE can still delete: with
/// `manage_without_owner_powers` the cascade model no longer allows it, so the
/// check has nothing to report.
#[tokio::test]
async fn the_check_does_not_report_a_delete_manage_no_longer_allows() {
    let delete = "TABLE c.s.t DELETE".to_string();
    for model in MODELS {
        // MANAGE on the table, without usage on its catalog and schema.
        let manager = |on| async move {
            let rbac = setup_with(model, on).await;
            grant(&rbac, USER, "tables", "c.s.t", Privilege::Manage).await;
            check(&rbac).await
        };
        let off = manager(false).await;
        assert!(losses(&off, USER).contains(&delete), "{model:?}: {off}");
        let on = manager(true).await;
        assert!(!losses(&on, USER).contains(&delete), "{model:?}: {on}");
        // OWNER's delete is still checked.
        assert!(
            losses(&on, SCHEMA_OWNER).contains(&delete),
            "{model:?}: {on}"
        );
    }
}

/// A function's editor holds MANAGE, not OWNER: the check must not list its
/// writes as lost (the upstream model takes MANAGE for them), while a holder
/// of the read privilege alone still lacks them.
#[tokio::test]
async fn the_check_does_not_report_a_function_edit_manage_still_allows() {
    let writes = "FUNCTION c.s.f WRITE_DATA".to_string();
    for model in MODELS {
        let rbac = setup(model).await;
        grant(&rbac, USER, "functions", "c.s.f", Privilege::Manage).await;
        grant(&rbac, "reader", "functions", "c.s.f", Privilege::Execute).await;
        for who in [USER, "reader"] {
            rbac.grant_usage(who, "c", "s").await;
        }
        let report = check(&rbac).await;
        assert!(
            !losses(&report, USER).contains(&writes),
            "{model:?}: {report}"
        );
        assert!(
            !losses(&report, "reader").contains(&writes),
            "reader never wrote: {report}"
        );
        // An OWNER of the schema holds no MANAGE on the function itself.
        assert!(
            losses(&report, SCHEMA_OWNER).contains(&writes),
            "{model:?}: {report}"
        );
    }
}

async fn grant_on_root(rbac: &RbacApp, sub: &str, p: Privilege) {
    let root = uc_db::repos::external_location::get_by_name(&rbac.pool, "root")
        .await
        .unwrap();
    let user = rbac.user_id(sub).await;
    rbac.authorizer.grant(user, root.id, p).await.unwrap();
}

/// What the upstream model asks to create a table in c.s: usage, and
/// CREATE_TABLE on the schema itself (a catalog's OWNER doesn't reach it).
async fn grant_create_table(rbac: &RbacApp, sub: &str) {
    rbac.grant_usage(sub, "c", "s").await;
    grant(rbac, sub, "schema", "c.s", Privilege::CreateTable).await;
}

/// Creating a table as `sub` under `model`, in a fresh app with the same
/// grants: whether it is allowed.
async fn creates_table(model: AuthzModel, sub: &str, granted: bool) -> bool {
    let rbac = setup(model).await;
    grant(&rbac, "writer", "schema", "c.s", Privilege::CreateTable).await;
    if granted {
        grant_create_table(&rbac, sub).await;
    }
    let (s, b) = rbac
        .call(
            sub,
            "POST",
            &format!("{UC}/tables"),
            Some(
                json!({"name": "new", "catalog_name": "c", "schema_name": "s",
                        "table_type": "MANAGED", "data_source_format": "DELTA",
                        "columns": []}),
            ),
        )
        .await;
    assert!(s == StatusCode::OK || s == StatusCode::FORBIDDEN, "{s} {b}");
    s == StatusCode::OK
}

#[tokio::test]
async fn the_check_reports_creates_as_the_handlers_answer_them() {
    // `writer` holds only CREATE_TABLE on c.s; CAT_OWNER owns c, not c.s.
    for sub in ["writer", CAT_OWNER] {
        let loses = creates_table(AuthzModel::Cascade, sub, false).await
            && !creates_table(AuthzModel::Upstream, sub, false).await;
        assert!(loses, "{sub}: the handlers changed");
        let rbac = setup(AuthzModel::Cascade).await;
        grant(&rbac, "writer", "schema", "c.s", Privilege::CreateTable).await;
        let reported = losses(&check(&rbac).await, sub);
        assert!(
            reported.contains(&"SCHEMA c.s CREATE_TABLE".to_string()),
            "{sub}: {reported:?}"
        );
        // Granted that, the upstream model creates too, and the check is quiet.
        assert!(
            creates_table(AuthzModel::Upstream, sub, true).await,
            "{sub}"
        );
        grant_create_table(&rbac, sub).await;
        let reported = losses(&check(&rbac).await, sub);
        assert!(
            !reported.contains(&"SCHEMA c.s CREATE_TABLE".to_string()),
            "{sub}: {reported:?}"
        );
    }
    // The catalog's owner loses every create in a schema it doesn't own.
    let rbac = setup(AuthzModel::Upstream).await;
    let reported = losses(&check(&rbac).await, CAT_OWNER);
    for lost in [
        "CREATE_TABLE",
        "CREATE_VOLUME",
        "CREATE_FUNCTION",
        "CREATE_MODEL",
    ] {
        assert!(
            reported.contains(&format!("SCHEMA c.s {lost}")),
            "{lost}: {reported:?}"
        );
    }
    assert!(!reported.contains(&"CATALOG c CREATE_SCHEMA".to_string()));
}

/// The admin registers `doc` in volume `c.s.v`; `guest` gets `privilege` on
/// it and nothing else.
async fn file_for_guest(model: AuthzModel, privilege: Privilege) -> RbacApp {
    let rbac = setup(model).await;
    ok(rbac
        .call(
            ADMIN,
            "POST",
            &format!("{UC}/volumes/c.s.v/files"),
            Some(json!({"path": "doc"})),
        )
        .await);
    let v = id_of(&rbac, "volumes", "c.s.v").await;
    let doc = uc_db::repos::volume_file::get(&rbac.pool, v, "doc")
        .await
        .unwrap();
    let guest = rbac.user_id("guest").await;
    rbac.authorizer
        .grant(guest, doc.id, privilege)
        .await
        .unwrap();
    rbac
}

#[tokio::test]
async fn the_check_reports_file_objects() {
    let rbac = file_for_guest(AuthzModel::Cascade, Privilege::ReadFiles).await;
    let reported = in_catalog(&check(&rbac).await, "guest");
    for lost in ["FILE c.s.v/doc GET", "FILE c.s.v/doc READ_DATA"] {
        assert!(reported.contains(&lost.to_string()), "{lost}: {reported:?}");
    }
    assert!(!reported.contains(&"FILE c.s.v/doc WRITE_DATA".to_string()));
    // As the handlers answer it.
    for model in MODELS {
        let rbac = file_for_guest(model, Privilege::ReadFiles).await;
        let (s, b) = get(&rbac, "guest", "volumes/c.s.v/files/doc").await;
        let want = if rbac.upstream() {
            StatusCode::FORBIDDEN
        } else {
            StatusCode::OK
        };
        assert_eq!(s, want, "{model:?}: {b}");
    }
    rbac.grant_usage("guest", "c", "s").await;
    let reported = in_catalog(&check(&rbac).await, "guest");
    assert!(
        !reported.iter().any(|l| l.starts_with("FILE ")),
        "{reported:?}"
    );
}

#[tokio::test]
async fn changing_a_file_objects_grants_needs_usage_under_upstream() {
    for model in MODELS {
        let rbac = file_for_guest(model, Privilege::Owner).await;
        let uri = format!("{UC}/permissions/FILE/c.s.v/doc");
        let body = json!({"changes": [{"principal": USER, "add": ["READ_FILES"], "remove": []}]});
        let patch = || rbac.call("guest", "PATCH", &uri, Some(body.clone()));
        let (s, b) = patch().await;
        let want = if rbac.upstream() {
            StatusCode::FORBIDDEN
        } else {
            StatusCode::OK
        };
        assert_eq!(s, want, "{model:?}: {b}");
        rbac.grant_usage("guest", "c", "s").await;
        ok(patch().await);
    }
}

/// `renamer` owns `c.s.<name>` with usage, and no create privilege on c.s:
/// whether renaming it is allowed under `model` (a fresh app each time, as a
/// rename changes the name).
async fn renames(model: AuthzModel, path: &str, name: &str, create: Option<Privilege>) -> bool {
    let rbac = setup(model).await;
    grant(
        &rbac,
        "renamer",
        path,
        &format!("c.s.{name}"),
        Privilege::Owner,
    )
    .await;
    rbac.grant_usage("renamer", "c", "s").await;
    if let Some(p) = create {
        grant(&rbac, "renamer", "schema", "c.s", p).await;
    }
    let uri = format!("{UC}/{path}/c.s.{name}");
    let (s, b) = rbac
        .call(
            "renamer",
            "PATCH",
            &uri,
            Some(json!({"new_name": format!("{name}2")})),
        )
        .await;
    assert!(s == StatusCode::OK || s == StatusCode::FORBIDDEN, "{s} {b}");
    s == StatusCode::OK
}

#[tokio::test]
async fn the_check_reports_renames_as_the_handlers_answer_them() {
    for (path, name, kind, create) in [
        ("volumes", "v", "VOLUME", Privilege::CreateVolume),
        ("models", "m", "REGISTERED_MODEL", Privilege::CreateModel),
    ] {
        let loses = renames(AuthzModel::Cascade, path, name, None).await
            && !renames(AuthzModel::Upstream, path, name, None).await;
        assert!(loses, "{kind}: the handlers changed");
        let lost = format!("{kind} c.s.{name} RENAME");
        let rbac = setup(AuthzModel::Cascade).await;
        grant(
            &rbac,
            "renamer",
            path,
            &format!("c.s.{name}"),
            Privilege::Owner,
        )
        .await;
        rbac.grant_usage("renamer", "c", "s").await;
        let reported = losses(&check(&rbac).await, "renamer");
        assert!(reported.contains(&lost), "{reported:?}");
        // With the create privilege the upstream model renames too, and the
        // check is quiet.
        assert!(
            renames(AuthzModel::Upstream, path, name, Some(create.clone())).await,
            "{kind}"
        );
        grant(&rbac, "renamer", "schema", "c.s", create).await;
        assert!(!losses(&check(&rbac).await, "renamer").contains(&lost));
    }
}

#[tokio::test]
async fn the_check_reports_version_management_a_parent_owner_loses() {
    // The schema's owner, with usage and its own data privileges on `t`,
    // keeps reading and writing it under upstream but not managing versions.
    let rbac = setup(AuthzModel::Cascade).await;
    rbac.grant_usage(SCHEMA_OWNER, "c", "s").await;
    grant(&rbac, SCHEMA_OWNER, "tables", "c.s.t", Privilege::Select).await;
    grant(&rbac, SCHEMA_OWNER, "tables", "c.s.t", Privilege::Modify).await;
    let reported = losses(&check(&rbac).await, SCHEMA_OWNER);
    assert!(
        reported.contains(&"TABLE c.s.t MANAGE_VERSIONS".to_string()),
        "{reported:?}"
    );
    assert!(
        !reported
            .iter()
            .any(|l| l.starts_with("TABLE c.s.t ") && l.ends_with("_DATA")),
        "{reported:?}"
    );
    // OWNER of the table itself keeps it.
    grant(&rbac, SCHEMA_OWNER, "tables", "c.s.t", Privilege::Owner).await;
    assert!(!losses(&check(&rbac).await, SCHEMA_OWNER)
        .contains(&"TABLE c.s.t MANAGE_VERSIONS".to_string()));
}

#[tokio::test]
async fn the_check_is_for_a_metastore_admin() {
    let rbac = setup(AuthzModel::Cascade).await;
    let (s, b) = rbac.call(CAT_OWNER, "GET", CHECK, None).await;
    assert_eq!(s, StatusCode::FORBIDDEN, "{b}");
}

#[tokio::test]
async fn the_check_refuses_when_authorization_is_off_even_without_users() {
    let (app, _) = build_test_app().await;
    let (s, b) = common::get(&app, CHECK).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{b}");
    assert!(b.to_string().contains("authorization is off"), "{b}");
}
