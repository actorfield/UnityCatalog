// Tests panic on purpose: unwrap/expect/indexing are the idiom for
// asserting, and a failed assertion should abort the test.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

//! Deny by default: every served route is listed in ROUTES with what a caller
//! holding no grants must get. A route added without an entry fails
//! `every_served_route_is_classified`; a listed route that lets an ungranted
//! caller act fails `an_ungranted_caller_is_refused`.
//!
//! Authorization is checked inline in each handler, so a handler that forgets
//! the check is open. This test is what notices.

mod common;
use axum::http::StatusCode;
use common::*;
use serde_json::{json, Value};
use std::collections::BTreeSet;

const STRANGER: &str = "stranger";

/// What a caller with no grants gets from a route.
#[derive(Debug, Clone, Copy)]
enum Expect {
    /// 401 or 403.
    Denied,
    /// 200, listing none of the objects the admin created.
    Filtered,
    /// Allowed on purpose; the reason says why, or which change closes it.
    Open(&'static str),
    /// Open to every caller under the cascade model, and closed as given
    /// under the upstream model, by its USE_* gates (actorfield/UnityCatalog#21).
    Until21(&'static Expect),
}
use Expect::*;

const UC: &str = "/api/2.1/unity-catalog";
const CTRL: &str = "/api/1.0/unity-control";

/// Objects the admin creates, named so a leak is easy to spot in a response.
const SECRET: &str = "secretobj";

struct Route {
    method: &'static str,
    /// As in the router, with `:param` placeholders.
    template: &'static str,
    expect: Expect,
}

const fn r(method: &'static str, template: &'static str, expect: Expect) -> Route {
    Route {
        method,
        template,
        expect,
    }
}

const UNTIL_21: &str =
    "visible to every caller under the cascade model; the upstream model gates it (#21)";

const ROUTES: &[Route] = &[
    r("POST", "/api/2.1/unity-catalog/catalogs", Denied),
    r("GET", "/api/2.1/unity-catalog/catalogs", Until21(&Filtered)),
    r(
        "GET",
        "/api/2.1/unity-catalog/catalogs/:name",
        Until21(&Denied),
    ),
    r("PATCH", "/api/2.1/unity-catalog/catalogs/:name", Denied),
    r("DELETE", "/api/2.1/unity-catalog/catalogs/:name", Denied),
    r("POST", "/api/2.1/unity-catalog/schemas", Denied),
    r("GET", "/api/2.1/unity-catalog/schemas", Filtered),
    r(
        "GET",
        "/api/2.1/unity-catalog/schemas/:full_name",
        Until21(&Denied),
    ),
    r("PATCH", "/api/2.1/unity-catalog/schemas/:full_name", Denied),
    r(
        "DELETE",
        "/api/2.1/unity-catalog/schemas/:full_name",
        Denied,
    ),
    r("POST", "/api/2.1/unity-catalog/tables", Denied),
    r("GET", "/api/2.1/unity-catalog/tables", Filtered),
    r("GET", "/api/2.1/unity-catalog/tables/:full_name", Denied),
    r("DELETE", "/api/2.1/unity-catalog/tables/:full_name", Denied),
    r("POST", "/api/2.1/unity-catalog/volumes", Denied),
    r("GET", "/api/2.1/unity-catalog/volumes", Filtered),
    r("GET", "/api/2.1/unity-catalog/volumes/:name", Denied),
    r("PATCH", "/api/2.1/unity-catalog/volumes/:name", Denied),
    r("DELETE", "/api/2.1/unity-catalog/volumes/:name", Denied),
    r("POST", "/api/2.1/unity-catalog/volumes/:name/files", Denied),
    r(
        "GET",
        "/api/2.1/unity-catalog/volumes/:name/files",
        Filtered,
    ),
    r(
        "GET",
        "/api/2.1/unity-catalog/volumes/:name/files/*path",
        Denied,
    ),
    r(
        "DELETE",
        "/api/2.1/unity-catalog/volumes/:name/files/*path",
        Denied,
    ),
    r("POST", "/api/2.1/unity-catalog/functions", Denied),
    r("GET", "/api/2.1/unity-catalog/functions", Filtered),
    r("GET", "/api/2.1/unity-catalog/functions/:name", Denied),
    r("PATCH", "/api/2.1/unity-catalog/functions/:name", Denied),
    r("DELETE", "/api/2.1/unity-catalog/functions/:name", Denied),
    r("POST", "/api/2.1/unity-catalog/models", Denied),
    r("GET", "/api/2.1/unity-catalog/models", Filtered),
    r("GET", "/api/2.1/unity-catalog/models/:full_name", Denied),
    r("PATCH", "/api/2.1/unity-catalog/models/:full_name", Denied),
    r("DELETE", "/api/2.1/unity-catalog/models/:full_name", Denied),
    r("POST", "/api/2.1/unity-catalog/models/versions", Denied),
    r(
        "GET",
        "/api/2.1/unity-catalog/models/:full_name/versions",
        Denied,
    ),
    r(
        "GET",
        "/api/2.1/unity-catalog/models/:full_name/versions/:version",
        Denied,
    ),
    r(
        "PATCH",
        "/api/2.1/unity-catalog/models/:full_name/versions/:version",
        Denied,
    ),
    r(
        "DELETE",
        "/api/2.1/unity-catalog/models/:full_name/versions/:version",
        Denied,
    ),
    r(
        "PATCH",
        "/api/2.1/unity-catalog/models/:full_name/versions/:version/finalize",
        Denied,
    ),
    r("POST", "/api/2.1/unity-catalog/credentials", Denied),
    r("GET", "/api/2.1/unity-catalog/credentials", Denied),
    r("GET", "/api/2.1/unity-catalog/credentials/:name", Denied),
    r("PATCH", "/api/2.1/unity-catalog/credentials/:name", Denied),
    r("DELETE", "/api/2.1/unity-catalog/credentials/:name", Denied),
    r("POST", "/api/2.1/unity-catalog/external-locations", Denied),
    r(
        "GET",
        "/api/2.1/unity-catalog/external-locations",
        Until21(&Filtered),
    ),
    r(
        "GET",
        "/api/2.1/unity-catalog/external-locations/:name",
        Until21(&Denied),
    ),
    r(
        "PATCH",
        "/api/2.1/unity-catalog/external-locations/:name",
        Denied,
    ),
    r(
        "DELETE",
        "/api/2.1/unity-catalog/external-locations/:name",
        Denied,
    ),
    r(
        "GET",
        "/api/2.1/unity-catalog/permissions/:securable_type/*full_name",
        Open(
            "lists only the grants the caller holds, or all of them to those who manage the \
             securable (tests/test_permissions_filter.rs); an unknown name is a 404",
        ),
    ),
    r(
        "PATCH",
        "/api/2.1/unity-catalog/permissions/:securable_type/*full_name",
        Denied,
    ),
    r(
        "GET",
        "/api/2.1/unity-catalog/metastore_summary",
        Open("as upstream: any authenticated caller"),
    ),
    r(
        "POST",
        "/api/2.1/unity-catalog/temporary-table-credentials",
        Denied,
    ),
    r(
        "POST",
        "/api/2.1/unity-catalog/temporary-volume-credentials",
        Denied,
    ),
    r(
        "POST",
        "/api/2.1/unity-catalog/temporary-model-version-credentials",
        Denied,
    ),
    r(
        "POST",
        "/api/2.1/unity-catalog/temporary-function-credentials",
        Denied,
    ),
    r(
        "POST",
        "/api/2.1/unity-catalog/temporary-path-credentials",
        Denied,
    ),
    r("POST", "/api/2.1/unity-catalog/staging-tables", Denied),
    r(
        "GET",
        "/api/2.1/unity-catalog/delta/preview/commits",
        Denied,
    ),
    r(
        "POST",
        "/api/2.1/unity-catalog/delta/preview/commits",
        Denied,
    ),
    r(
        "GET",
        "/api/2.1/unity-catalog/delta/v1/config",
        Until21(&Denied),
    ),
    r(
        "POST",
        "/api/2.1/unity-catalog/delta/v1/catalogs/:catalog/schemas/:schema/staging-tables",
        Denied,
    ),
    r("POST", "/api/2.1/unity-catalog/delta/v1/catalogs/:catalog/schemas/:schema/tables", Denied),
    r(
        "GET",
        "/api/2.1/unity-catalog/delta/v1/catalogs/:catalog/schemas/:schema/tables/:table",
        Denied,
    ),
    r(
        "POST",
        "/api/2.1/unity-catalog/delta/v1/catalogs/:catalog/schemas/:schema/tables/:table",
        Denied,
    ),
    r(
        "DELETE",
        "/api/2.1/unity-catalog/delta/v1/catalogs/:catalog/schemas/:schema/tables/:table",
        Denied,
    ),
    r(
        "POST",
        "/api/2.1/unity-catalog/delta/v1/catalogs/:catalog/schemas/:schema/tables/:table/rename",
        Denied,
    ),
    r(
        "POST",
        "/api/2.1/unity-catalog/delta/v1/catalogs/:catalog/schemas/:schema/tables/:table/metrics",
        Denied,
    ),
    r(
        "GET",
        "/api/2.1/unity-catalog/delta/v1/catalogs/:catalog/schemas/:schema/tables/:table/credentials",
        Denied,
    ),
    r(
        "GET",
        "/api/2.1/unity-catalog/delta/v1/staging-tables/:table_id/credentials",
        Denied,
    ),
    r("GET", "/api/2.1/unity-catalog/delta/v1/temporary-path-credentials", Denied),
    r(
        "POST",
        "/api/1.0/unity-control/auth/logout",
        Open("acts on the caller's own session"),
    ),
    r("GET", "/api/1.0/unity-control/authz/upstream-check", Denied),
    r("POST", "/api/1.0/unity-control/scim2/Users", Denied),
    r("GET", "/api/1.0/unity-control/scim2/Users", Denied),
    r("GET", "/api/1.0/unity-control/scim2/Users/:id", Denied),
    r("PUT", "/api/1.0/unity-control/scim2/Users/:id", Denied),
    r("DELETE", "/api/1.0/unity-control/scim2/Users/:id", Denied),
    r("PATCH", "/api/1.0/unity-control/scim2/Users/:id", Denied),
    r("POST", "/api/1.0/unity-control/scim2/Groups", Denied),
    r("GET", "/api/1.0/unity-control/scim2/Groups", Filtered),
    r("GET", "/api/1.0/unity-control/scim2/Groups/:id", Denied),
    r("PUT", "/api/1.0/unity-control/scim2/Groups/:id", Denied),
    r("DELETE", "/api/1.0/unity-control/scim2/Groups/:id", Denied),
    r("PATCH", "/api/1.0/unity-control/scim2/Groups/:id", Denied),
    r(
        "GET",
        "/api/1.0/unity-control/scim2/Me",
        Open("the caller's own user"),
    ),
    r("GET", "/", Open("a fixed greeting, no data")),
];

/// The routes the server serves, read from the built router itself, so a new
/// route can't be missed by forgetting to list it here, however it is added.
///
/// axum 0.7 has no API to list routes, but its `Debug` output has them all:
/// each route id's `MethodRouter` with the methods it serves, and the path of
/// each route id. The parse fails loudly on anything it doesn't recognise
/// (a nested service, a custom fallback, a new axum format), rather than
/// returning fewer routes.
fn served_routes(app: &axum::Router) -> BTreeSet<(String, String)> {
    const METHODS: [&str; 9] = [
        "get", "head", "delete", "options", "patch", "post", "put", "trace", "connect",
    ];
    let dump = format!("{app:?}");
    // Only the main path router: the fallback router reuses route ids.
    let (main, fallback) = dump
        .split_once(", fallback_router: ")
        .expect("axum Router debug format changed");
    assert!(
        fallback.contains("default_fallback: true")
            && fallback.contains("catch_all_fallback: Default(Route)"),
        "the router has a custom fallback, which serves every unmatched path: {fallback}"
    );
    let (routes, paths) = main
        .split_once("}, node: Node { paths: {")
        .expect("axum Router debug format changed");

    // RouteId(n): "path"
    let mut path_of = std::collections::BTreeMap::new();
    for entry in paths.split("RouteId(").skip(1) {
        let (id, rest) = entry.split_once("): \"").expect("path entry");
        let (path, _) = rest.split_once('"').expect("path entry");
        path_of.insert(id.to_string(), path.to_string());
    }

    // RouteId(n): MethodRouter(MethodRouter { get: Route, head: None, ... })
    let mut out = BTreeSet::new();
    let mut seen = 0;
    for entry in routes.split("RouteId(").skip(1) {
        let (id, rest) = entry.split_once("): ").expect("route entry");
        let path = &path_of[id];
        let body = rest
            .strip_prefix("MethodRouter(MethodRouter { ")
            .unwrap_or_else(|| panic!("{path} is not a plain method router: {rest}"));
        let field = |name: &str| {
            body.split(", ")
                .find_map(|f| f.strip_prefix(&format!("{name}: ")))
                .unwrap_or_else(|| panic!("{path}: no `{name}` in {body}"))
        };
        assert!(
            field("fallback").starts_with("Default("),
            "{path} has a method fallback, which serves every method"
        );
        for m in METHODS {
            if field(m) != "None" {
                out.insert((m.to_uppercase(), path.clone()));
            }
        }
        seen += 1;
    }
    assert_eq!(seen, path_of.len(), "every route id has a path");
    // GET also answers HEAD; listing it would only repeat GET.
    let gets = out.clone();
    out.retain(|(m, p)| m != "HEAD" || !gets.contains(&("GET".to_string(), p.clone())));
    out
}

#[test]
fn every_open_route_says_why() {
    for route in ROUTES {
        if let Open(reason) = route.expect {
            assert!(
                !reason.trim().is_empty(),
                "{} {}",
                route.method,
                route.template
            );
        }
    }
}

#[tokio::test]
async fn every_served_route_is_classified() {
    let listed: BTreeSet<(String, String)> = ROUTES
        .iter()
        .map(|r| (r.method.to_string(), r.template.to_string()))
        .collect();
    let served = served_routes(&RbacApp::new().await.app);
    let unlisted: Vec<_> = served.difference(&listed).collect();
    let stale: Vec<_> = listed.difference(&served).collect();
    assert!(
        unlisted.is_empty(),
        "served but not classified in ROUTES: {unlisted:?}"
    );
    assert!(stale.is_empty(), "classified but not served: {stale:?}");
}

/// Call as the admin; the call must succeed.
async fn admin(rbac: &RbacApp, method: &str, path: String, body: Value) -> Value {
    let body = (!body.is_null()).then_some(body);
    let (s, b) = rbac.call(ADMIN, method, &path, body).await;
    assert!(s.is_success(), "{method} {path}: {s} {b}");
    b
}

/// Admin-created objects the routes act on, all named SECRET.
async fn setup(rbac: &RbacApp) -> Value {
    admin(
        rbac,
        "POST",
        format!("{UC}/credentials"),
        json!({"name": SECRET, "purpose": "AWS_IAM_ROLE",
               "aws_iam_role": {"role_arn": "arn:aws:iam::1:role/r"}}),
    )
    .await;
    admin(
        rbac,
        "POST",
        format!("{UC}/external-locations"),
        json!({"name": SECRET, "url": "s3://bkt/", "credential_name": SECRET}),
    )
    .await;
    admin(
        rbac,
        "POST",
        format!("{UC}/catalogs"),
        json!({"name": SECRET, "storage_root": "s3://bkt/c/"}),
    )
    .await;
    admin(
        rbac,
        "POST",
        format!("{UC}/schemas"),
        json!({"name": SECRET, "catalog_name": SECRET}),
    )
    .await;
    let ns = json!({"catalog_name": SECRET, "schema_name": SECRET});
    let with = |extra: Value| {
        let mut v = ns.clone();
        v.as_object_mut()
            .unwrap()
            .extend(extra.as_object().unwrap().clone());
        v
    };
    let table = admin(
        rbac,
        "POST",
        format!("{UC}/tables"),
        with(
            json!({"name": SECRET, "table_type": "EXTERNAL", "data_source_format": "DELTA",
                    "storage_location": "s3://bkt/c/t",
                    "columns": [{"name": "a", "type_text": "int", "type_name": "INT",
                                 "type_json": "{}", "nullable": true, "position": 0}]}),
        ),
    )
    .await;
    admin(
        rbac,
        "POST",
        format!("{UC}/volumes"),
        with(
            json!({"name": SECRET, "volume_type": "EXTERNAL", "storage_location": "s3://bkt/c/v"}),
        ),
    )
    .await;
    let function = admin(
        rbac,
        "POST",
        format!("{UC}/functions"),
        json!({"function_info": with(json!({
            "name": SECRET, "data_type": "INT", "full_data_type": "int",
            "routine_body": "EXTERNAL", "routine_definition": "return 1",
            "parameter_style": "S", "is_deterministic": true, "sql_data_access": "NO_SQL",
            "is_null_call": false, "security_type": "DEFINER", "specific_name": SECRET,
            "external_language": "python"}))}),
    )
    .await;
    admin(
        rbac,
        "POST",
        format!("{UC}/models"),
        with(json!({"name": SECRET})),
    )
    .await;
    admin(
        rbac,
        "POST",
        format!("{UC}/models/versions"),
        with(json!({"model_name": SECRET, "source": "s3://bkt/c/run"})),
    )
    .await;
    let volume = admin(
        rbac,
        "GET",
        format!("{UC}/volumes/{SECRET}.{SECRET}.{SECRET}"),
        Value::Null,
    )
    .await;
    admin(
        rbac,
        "POST",
        format!("{UC}/volumes/{SECRET}.{SECRET}.{SECRET}/files"),
        json!({"path": format!("dir/{SECRET}")}),
    )
    .await;
    let user = admin(
        rbac,
        "POST",
        format!("{CTRL}/scim2/Users"),
        json!({"userName": "someone@x.test", "externalId": "someone-sub",
               "emails": [{"value": "someone@x.test", "primary": true}]}),
    )
    .await;
    let group = admin(
        rbac,
        "POST",
        format!("{CTRL}/scim2/Groups"),
        json!({"displayName": SECRET, "members": [{"value": user["id"]}]}),
    )
    .await;
    let staging = admin(
        rbac,
        "POST",
        format!("{UC}/staging-tables"),
        json!({"name": SECRET, "catalog_name": SECRET, "schema_name": SECRET}),
    )
    .await;
    json!({"table_id": table["table_id"], "staging_id": staging["id"], "volume_id": volume["volume_id"],
           "function_id": function["function_id"], "user_id": user["id"],
           "group_id": group["id"]})
}

/// A path for `template` naming the admin's objects, and a body valid enough
/// that a refusal can only come from authorization.
fn request(template: &str, method: &str, ids: &Value) -> (String, Option<Value>) {
    let fq = format!("{SECRET}.{SECRET}.{SECRET}");
    let path = template
        .replace(":securable_type/*full_name", &format!("table/{fq}"))
        .replace("*path", &format!("dir/{SECRET}"))
        .replace(
            ":full_name",
            if template.contains("/schemas/") {
                "secretobj.secretobj"
            } else {
                &fq
            },
        )
        .replace(
            ":name",
            if template.contains("/catalogs/")
                || template.contains("/credentials/")
                || template.contains("/external-locations/")
            {
                SECRET
            } else {
                &fq
            },
        )
        .replace(":version", "1")
        .replace(":catalog", SECRET)
        .replace(":schema", SECRET)
        .replace(":table_id", ids["staging_id"].as_str().unwrap())
        .replace(":table", SECRET)
        .replace(
            ":id",
            if template.contains("/Groups/") {
                ids["group_id"].as_str().unwrap()
            } else {
                ids["user_id"].as_str().unwrap()
            },
        );
    let body = match (
        method,
        template.trim_start_matches(UC).trim_start_matches(CTRL),
    ) {
        (_, "/catalogs") => json!({"name": "new"}),
        (_, "/schemas") => json!({"name": "new", "catalog_name": SECRET}),
        (_, "/tables") => json!({"name": "new", "catalog_name": SECRET, "schema_name": SECRET,
                                 "table_type": "EXTERNAL", "storage_location": "s3://bkt/c/new"}),
        (_, "/volumes") => json!({"name": "new", "catalog_name": SECRET, "schema_name": SECRET,
                                  "volume_type": "EXTERNAL", "storage_location": "s3://bkt/c/nv"}),
        ("POST", p) if p.ends_with("/files") => json!({"path": "new.txt"}),
        (_, "/functions") => json!({"function_info": {"name": "new", "catalog_name": SECRET,
                                    "schema_name": SECRET, "routine_body": "EXTERNAL",
                                    "routine_definition": "x", "external_language": "python"}}),
        (_, "/models") => json!({"name": "new", "catalog_name": SECRET, "schema_name": SECRET}),
        (_, "/models/versions") => json!({"model_name": SECRET, "catalog_name": SECRET,
                                          "schema_name": SECRET, "source": "s3://bkt/c/run2"}),
        (_, "/credentials") => json!({"name": "new", "purpose": "AWS_IAM_ROLE",
                                      "aws_iam_role": {"role_arn": "arn:aws:iam::1:role/x"}}),
        (_, "/external-locations") => {
            json!({"name": "new", "url": "s3://bkt2/", "credential_name": SECRET})
        }
        (_, "/temporary-table-credentials") => {
            json!({"table_id": ids["table_id"], "operation": "READ"})
        }
        (_, "/temporary-volume-credentials") => {
            json!({"volume_id": ids["volume_id"], "operation": "READ_VOLUME"})
        }
        (_, "/temporary-model-version-credentials") => json!({"catalog_name": SECRET,
            "schema_name": SECRET, "model_name": SECRET, "version": 1,
            "operation": "READ_WRITE_MODEL_VERSION"}),
        (_, "/temporary-function-credentials") => {
            json!({"function_id": ids["function_id"], "operation": "READ"})
        }
        (_, "/temporary-path-credentials") => json!({"url": "s3://bkt/c/t", "operation": "READ"}),
        (_, "/staging-tables") => {
            json!({"name": "new", "catalog_name": SECRET, "schema_name": SECRET})
        }
        ("GET", "/delta/preview/commits") => {
            json!({"table_id": ids["table_id"], "table_uri": "s3://bkt/c/t", "start_version": 0})
        }
        ("POST", "/delta/preview/commits") => json!({"table_id": ids["table_id"],
            "table_uri": "s3://bkt/c/t", "commit_info": {"version": 1, "timestamp": 1,
            "file_name": "1.json", "file_size": 1, "file_modification_timestamp": 1}}),
        (_, "/delta/v1/catalogs/:catalog/schemas/:schema/staging-tables") => json!({"name": "new"}),
        (_, "/delta/v1/catalogs/:catalog/schemas/:schema/tables") => json!({"name": "new",
            "location": "s3://bkt/c/new", "table-type": "EXTERNAL"}),
        ("POST", "/delta/v1/catalogs/:catalog/schemas/:schema/tables/:table") => json!({
            "updates": [{"action": "set-table-comment", "comment": "x"}]}),
        (_, "/delta/v1/catalogs/:catalog/schemas/:schema/tables/:table/rename") => {
            json!({"new-name": "renamed"})
        }
        (_, "/delta/v1/catalogs/:catalog/schemas/:schema/tables/:table/metrics") => {
            json!({"table-id": ids["table_id"]})
        }
        ("POST", "/scim2/Users") => json!({"userName": "new@x.test", "externalId": "new-sub"}),
        ("POST", "/scim2/Groups") => json!({"displayName": "new-group"}),
        ("PUT", p) if p.starts_with("/scim2/Groups/") => json!({"displayName": SECRET}),
        ("PUT", _) => json!({"userName": "someone@x.test", "active": false}),
        ("PATCH", p) if p.starts_with("/scim2/") => json!({
            "schemas": ["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
            "Operations": [{"op": "replace", "value": {"active": false}}]}),
        ("PATCH", p) if p.starts_with("/permissions/") => json!({
            "changes": [{"principal": STRANGER, "add": ["SELECT"], "remove": []}]}),
        ("PATCH", p) if p.ends_with("/finalize") => json!({"status": "READY"}),
        ("PATCH", p) if p.contains("/versions/") => json!({"comment": "x"}),
        ("PATCH", _) => json!({"comment": "x"}),
        _ => Value::Null,
    };
    let path = if method == "GET"
        && (template.ends_with("/tables")
            || template.ends_with("/volumes")
            || template.ends_with("/functions")
            || template.ends_with("/models"))
    {
        format!("{path}?catalog_name={SECRET}&schema_name={SECRET}")
    } else if template.ends_with("/delta/v1/config") {
        format!("{path}?catalog={SECRET}")
    } else if template.ends_with("/credentials") && template.contains("/delta/v1/catalogs/") {
        format!("{path}?operation=READ_WRITE")
    } else if template.ends_with("/temporary-path-credentials") && template.contains("/delta/") {
        format!("{path}?location=s3://bkt/c/t&operation=READ")
    } else if method == "GET" && template.ends_with("/schemas") {
        format!("{path}?catalog_name={SECRET}")
    } else {
        path
    };
    (path, (!body.is_null()).then_some(body))
}

#[tokio::test]
async fn an_ungranted_caller_is_refused() {
    ungranted_caller_is_refused(AuthzModel::Cascade).await;
}

/// Until #21 is complete the upstream model must refuse exactly the same.
#[tokio::test]
async fn an_ungranted_caller_is_refused_under_the_upstream_model() {
    ungranted_caller_is_refused(AuthzModel::Upstream).await;
}

async fn ungranted_caller_is_refused(model: AuthzModel) {
    let rbac = RbacApp::with_model(model).await;
    let ids = setup(&rbac).await;
    let mut failures = Vec::new();
    for route in ROUTES {
        let (path, body) = request(route.template, route.method, &ids);
        let (status, resp) = rbac.call(STRANGER, route.method, &path, body).await;
        let expect = match (route.expect, model) {
            (Until21(_), AuthzModel::Cascade) => Open(UNTIL_21),
            (Until21(closed), AuthzModel::Upstream) => *closed,
            (expect, _) => expect,
        };
        let ok = match expect {
            Denied => matches!(status, StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN),
            Filtered => status == StatusCode::OK && !resp.to_string().contains(SECRET),
            Open(_) => true,
            Until21(_) => unreachable!("resolved above"),
        };
        if !ok {
            failures.push(format!("{} {path} -> {status} {resp}", route.method));
        }
    }
    assert!(failures.is_empty(), "\n{}", failures.join("\n"));
}

/// HEAD is a route of its own in the Delta API, not GET's automatic one, so
/// the table above lists only its GET.
#[tokio::test]
async fn delta_table_exists_is_refused_to_an_ungranted_caller() {
    for model in [AuthzModel::Cascade, AuthzModel::Upstream] {
        let rbac = RbacApp::with_model(model).await;
        setup(&rbac).await;
        let path = format!("{UC}/delta/v1/catalogs/{SECRET}/schemas/{SECRET}/tables/{SECRET}");
        let (s, _) = rbac.call(ADMIN, "HEAD", &path, None).await;
        assert_eq!(s, StatusCode::NO_CONTENT, "{model:?}: the admin");
        let (s, _) = rbac.call(STRANGER, "HEAD", &path, None).await;
        assert_eq!(
            s,
            StatusCode::FORBIDDEN,
            "{model:?}: a caller with no grants"
        );
    }
}

#[tokio::test]
async fn a_disabled_user_is_refused() {
    let rbac = RbacApp::new().await;
    let (s, _) = rbac
        .call(STRANGER, "GET", &format!("{UC}/metastore_summary"), None)
        .await;
    assert_eq!(s, StatusCode::OK);
    let id = rbac.user_id(STRANGER).await;
    let (s, b) = rbac
        .call(
            ADMIN,
            "PATCH",
            &format!("{CTRL}/scim2/Users/{id}"),
            Some(
                json!({"schemas": ["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
                        "Operations": [{"op": "replace", "value": {"active": false}}]}),
            ),
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{b}");
    let (s, _) = rbac
        .call(STRANGER, "GET", &format!("{UC}/metastore_summary"), None)
        .await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    // Not served, so a disabled user can't re-enable themselves either.
    let (s, _) = rbac
        .call(
            STRANGER,
            "PATCH",
            &format!("{CTRL}/scim2/Me"),
            Some(json!({"schemas": [], "Operations": []})),
        )
        .await;
    assert_ne!(s, StatusCode::OK);
}

#[tokio::test]
async fn a_put_without_active_keeps_a_user_disabled() {
    let rbac = RbacApp::new().await;
    let id = rbac.user_id(STRANGER).await;
    let users = format!("{CTRL}/scim2/Users/{id}");
    let (s, b) = rbac
        .call(
            ADMIN,
            "PUT",
            &users,
            Some(json!({"userName": STRANGER, "active": false})),
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{b}");
    let (s, b) = rbac
        .call(ADMIN, "PUT", &users, Some(json!({"userName": "renamed"})))
        .await;
    assert_eq!(s, StatusCode::OK, "{b}");
    assert_eq!(b["active"], json!(false), "{b}");
}

#[tokio::test]
async fn a_metastore_admin_cannot_be_disabled() {
    // Not even by itself: no one would be left to manage the catalog.
    let rbac = RbacApp::new().await;
    let id = rbac.user_id(ADMIN).await;
    let users = format!("{CTRL}/scim2/Users/{id}");
    let (s, b) = rbac
        .call(
            ADMIN,
            "PUT",
            &users,
            Some(json!({"userName": ADMIN, "active": false})),
        )
        .await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{b}");
    let (s, b) = rbac
        .call(
            ADMIN,
            "PATCH",
            &users,
            Some(
                json!({"schemas": ["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
                        "Operations": [{"op": "replace", "value": {"active": false}}]}),
            ),
        )
        .await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{b}");
}

#[tokio::test]
async fn the_metastore_admin_cannot_be_deleted() {
    let rbac = RbacApp::new().await;
    let id = rbac.user_id(ADMIN).await;
    let (s, b) = rbac
        .call(ADMIN, "DELETE", &format!("{CTRL}/scim2/Users/{id}"), None)
        .await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{b}");
}

// ── Partial grants: the deny-all sweep above can't tell these apart ──────────

#[tokio::test]
async fn select_alone_reads_commits_but_cannot_add_one() {
    use uc_auth::Authorizer;
    let rbac = RbacApp::new().await;
    setup(&rbac).await;
    // Commits are for managed tables.
    let t = admin(
        &rbac,
        "POST",
        format!("{UC}/tables"),
        json!({"name": "managed", "catalog_name": SECRET, "schema_name": SECRET,
               "table_type": "MANAGED", "data_source_format": "DELTA", "columns": []}),
    )
    .await;
    let table: uuid::Uuid = t["table_id"].as_str().unwrap().parse().unwrap();
    let location = t["storage_location"].clone();
    let reader = rbac.user_id(STRANGER).await;
    rbac.authorizer
        .grant(reader, table, uc_types::Privilege::Select)
        .await
        .unwrap();
    rbac.grant_usage(STRANGER, SECRET, SECRET).await;
    let uri = format!("{UC}/delta/preview/commits");

    let get = json!({"table_id": table, "table_uri": location, "start_version": 0});
    let (s, b) = rbac.call(STRANGER, "GET", &uri, Some(get)).await;
    assert_eq!(s, StatusCode::OK, "{b}");
    let commit = json!({"table_id": table, "table_uri": location,
        "commit_info": {"version": 1, "timestamp": 1, "file_name": "1.json", "file_size": 1,
                        "file_modification_timestamp": 1}});
    let (s, b) = rbac
        .call(STRANGER, "POST", &uri, Some(commit.clone()))
        .await;
    assert_eq!(s, StatusCode::FORBIDDEN, "{b}");

    rbac.authorizer
        .grant(reader, table, uc_types::Privilege::Modify)
        .await
        .unwrap();
    let (s, b) = rbac.call(STRANGER, "POST", &uri, Some(commit)).await;
    assert_eq!(s, StatusCode::OK, "{b}");
}

#[tokio::test]
async fn execute_alone_reads_a_model_but_cannot_write_its_versions() {
    use uc_auth::Authorizer;
    let rbac = RbacApp::new().await;
    setup(&rbac).await;
    let s = uc_db::repos::schema::get_by_full_name(&rbac.pool, SECRET, SECRET)
        .await
        .unwrap();
    let model = uc_db::repos::model::get_model_by_schema_and_name(&rbac.pool, s.id, SECRET)
        .await
        .unwrap();
    let reader = rbac.user_id(STRANGER).await;
    rbac.authorizer
        .grant(reader, model.id, uc_types::Privilege::Execute)
        .await
        .unwrap();
    rbac.grant_usage(STRANGER, SECRET, SECRET).await;
    // EXECUTE, what get asks for, also lists it.
    let (st, b) = rbac
        .call(
            STRANGER,
            "GET",
            &format!("{UC}/models?catalog_name={SECRET}&schema_name={SECRET}"),
            None,
        )
        .await;
    assert_eq!(st, StatusCode::OK, "{b}");
    assert_eq!(b["registered_models"][0]["name"], json!(SECRET), "{b}");
    let fq = format!("{SECRET}.{SECRET}.{SECRET}");

    for path in [
        format!("{UC}/models/{fq}"),
        format!("{UC}/models/{fq}/versions"),
        format!("{UC}/models/{fq}/versions/1"),
    ] {
        let (s, b) = rbac.call(STRANGER, "GET", &path, None).await;
        assert_eq!(s, StatusCode::OK, "{path}: {b}");
    }
    let creds = json!({"catalog_name": SECRET, "schema_name": SECRET, "model_name": SECRET,
                       "version": 1, "operation": "READ_WRITE_MODEL_VERSION"});
    let (s, b) = rbac
        .call(
            STRANGER,
            "POST",
            &format!("{UC}/temporary-model-version-credentials"),
            Some(creds),
        )
        .await;
    assert_eq!(s, StatusCode::FORBIDDEN, "{b}");
    for (method, path, body) in [
        (
            "PATCH",
            format!("{UC}/models/{fq}/versions/1/finalize"),
            Some(json!({"status": "READY"})),
        ),
        ("DELETE", format!("{UC}/models/{fq}/versions/1"), None),
    ] {
        let (s, b) = rbac.call(STRANGER, method, &path, body).await;
        assert_eq!(s, StatusCode::FORBIDDEN, "{method} {path}: {b}");
    }
}

// ── Handlers act as the row the middleware authenticated ─────────────────────

#[tokio::test]
async fn a_sub_equal_to_another_users_email_does_not_act_as_them() {
    // A metastore admin known by email only, as the bootstrap admin is. A
    // token whose `sub` is that email authenticates as its own new row, and
    // must be authorized as that row, not as the admin.
    let rbac = RbacApp::new().await;
    let boss = uuid::Uuid::now_v7();
    uc_db::repos::user::create(
        &rbac.pool,
        boss,
        "boss",
        Some("boss@x.io"),
        None,
        "ENABLED",
        0,
    )
    .await
    .unwrap();
    uc_auth::Authorizer::grant(
        &*rbac.authorizer,
        boss,
        rbac.metastore_id,
        uc_types::Privilege::Owner,
    )
    .await
    .unwrap();

    let (s, b) = rbac
        .call("boss@x.io", "GET", &format!("{CTRL}/scim2/Users"), None)
        .await;
    assert_eq!(s, StatusCode::FORBIDDEN, "{b}");
    let (s, me) = rbac
        .call("boss@x.io", "GET", &format!("{CTRL}/scim2/Me"), None)
        .await;
    assert_eq!(s, StatusCode::OK, "{me}");
    assert_ne!(me["id"], json!(boss.to_string()), "{me}");
    assert_eq!(me["externalId"], json!("boss@x.io"), "{me}");
}
