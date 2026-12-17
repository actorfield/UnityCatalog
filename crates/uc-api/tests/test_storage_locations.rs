// Tests panic on purpose: unwrap/expect/indexing are the idiom for
// asserting, and a failed assertion should abort the test.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

//! A storage location a caller names is checked when it is set: it must not
//! overlap another securable's data, and the caller needs a privilege on the
//! external location that covers it, the metastore admin included. External
//! locations themselves, and path credentials, are checked to the same end.

mod common;
use axum::http::StatusCode;
use common::*;
use serde_json::{json, Value};
use uc_auth::Authorizer;
use uc_db::repos::{catalog, external_location, schema};
use uc_types::Privilege;

/// A schema owner with no other grants: what every member is on their own
/// schema.
const MEMBER: &str = "member";

/// Admin sets up a credential, an external location over the whole bucket,
/// catalog `c` rooted in it, and schema `c.s` owned by MEMBER.
async fn setup() -> RbacApp {
    let rbac = RbacApp::new().await;
    let ok = |(s, b): (StatusCode, Value)| assert_eq!(s, StatusCode::OK, "{b}");
    ok(rbac
        .call(
            ADMIN,
            "POST",
            &format!("{UC}/credentials"),
            Some(json!({"name": "cred", "purpose": "AWS_IAM_ROLE",
                        "aws_iam_role": {"role_arn": "arn:aws:iam::1:role/r"}})),
        )
        .await);
    ok(rbac
        .call(
            ADMIN,
            "POST",
            &format!("{UC}/external-locations"),
            Some(json!({"name": "root", "url": "s3://bkt/", "credential_name": "cred"})),
        )
        .await);
    ok(rbac
        .call(
            ADMIN,
            "POST",
            &format!("{UC}/catalogs"),
            Some(json!({"name": "c", "storage_root": "s3://bkt/c/"})),
        )
        .await);
    ok(rbac
        .call(
            ADMIN,
            "POST",
            &format!("{UC}/schemas"),
            Some(json!({"name": "s", "catalog_name": "c"})),
        )
        .await);
    let s = schema::get_by_full_name(&rbac.pool, "c", "s")
        .await
        .unwrap();
    let member = rbac.user_id(MEMBER).await;
    rbac.authorizer
        .grant(member, s.id, Privilege::Owner)
        .await
        .unwrap();
    rbac.grant_usage(MEMBER, "c", "s").await;
    rbac
}

async fn grant_on_root(rbac: &RbacApp, privilege: Privilege) {
    let loc = external_location::get_by_name(&rbac.pool, "root")
        .await
        .unwrap();
    let member = rbac.user_id(MEMBER).await;
    rbac.authorizer
        .grant(member, loc.id, privilege)
        .await
        .unwrap();
}

async fn create_table(
    rbac: &RbacApp,
    sub: &str,
    name: &str,
    location: &str,
) -> (StatusCode, Value) {
    rbac.call(
        sub,
        "POST",
        &format!("{UC}/tables"),
        Some(json!({
            "name": name, "catalog_name": "c", "schema_name": "s",
            "table_type": "EXTERNAL", "data_source_format": "DELTA",
            "storage_location": location,
            "columns": [{"name": "a", "type_text": "int", "type_name": "INT",
                         "type_json": "{}", "nullable": true, "position": 0}],
        })),
    )
    .await
}

async fn create_volume(
    rbac: &RbacApp,
    sub: &str,
    name: &str,
    volume_type: &str,
    location: &str,
) -> (StatusCode, Value) {
    rbac.call(
        sub,
        "POST",
        &format!("{UC}/volumes"),
        Some(
            json!({"name": name, "catalog_name": "c", "schema_name": "s",
                    "volume_type": volume_type, "storage_location": location}),
        ),
    )
    .await
}

fn assert_denied(r: &(StatusCode, Value), needle: &str) {
    assert_eq!(r.0, StatusCode::FORBIDDEN, "{}", r.1);
    let msg = r.1["message"].as_str().unwrap_or_default();
    assert!(msg.contains(needle), "{msg}");
}

// ── Route 1: a schema owner points a table or volume at someone else's data ──

#[tokio::test]
async fn external_table_needs_create_external_table_on_the_location() {
    let rbac = setup().await;
    let r = create_table(&rbac, MEMBER, "t", "s3://bkt/other-org/x").await;
    assert_denied(&r, "CREATE_EXTERNAL_TABLE on external location 'root'");
    let (s, _) = rbac
        .call(MEMBER, "GET", &format!("{UC}/tables/c.s.t"), None)
        .await;
    assert_eq!(s, StatusCode::NOT_FOUND, "a refused create stores nothing");

    grant_on_root(&rbac, Privilege::CreateExternalTable).await;
    let (s, b) = create_table(&rbac, MEMBER, "t", "s3://bkt/other-org/x").await;
    assert_eq!(s, StatusCode::OK, "{b}");
}

#[tokio::test]
async fn volume_location_is_checked_for_managed_and_external_alike() {
    let rbac = setup().await;
    for (name, kind) in [("m", "MANAGED"), ("e", "EXTERNAL")] {
        let r = create_volume(
            &rbac,
            MEMBER,
            name,
            kind,
            &format!("s3://bkt/other-org/{name}"),
        )
        .await;
        assert_denied(&r, "CREATE_EXTERNAL_VOLUME on external location 'root'");
    }
    grant_on_root(&rbac, Privilege::CreateExternalVolume).await;
    for (name, kind) in [("m", "MANAGED"), ("e", "EXTERNAL")] {
        let (s, b) = create_volume(
            &rbac,
            MEMBER,
            name,
            kind,
            &format!("s3://bkt/other-org/{name}"),
        )
        .await;
        assert_eq!(s, StatusCode::OK, "{b}");
    }
}

#[tokio::test]
async fn the_privilege_must_match_the_securable() {
    let rbac = setup().await;
    // File access on the location is not the right to register a table there.
    grant_on_root(&rbac, Privilege::ReadFiles).await;
    grant_on_root(&rbac, Privilege::WriteFiles).await;
    grant_on_root(&rbac, Privilege::CreateExternalVolume).await;
    let r = create_table(&rbac, MEMBER, "t", "s3://bkt/other-org/x").await;
    assert_denied(&r, "CREATE_EXTERNAL_TABLE");
}

#[tokio::test]
async fn owner_of_the_external_location_may_use_it() {
    let rbac = setup().await;
    grant_on_root(&rbac, Privilege::Owner).await;
    let (s, b) = create_table(&rbac, MEMBER, "t", "s3://bkt/x").await;
    assert_eq!(s, StatusCode::OK, "{b}");
}

// ── Overlap ──────────────────────────────────────────────────────────────────

#[tokio::test]
async fn a_location_may_not_overlap_another_securable() {
    let rbac = setup().await;
    let (s, b) = create_volume(&rbac, ADMIN, "v", "MANAGED", "s3://bkt/c/s/v").await;
    assert_eq!(s, StatusCode::OK, "{b}");
    grant_on_root(&rbac, Privilege::CreateExternalTable).await;

    // Inside it, the same path, and a parent of it.
    for (i, loc) in ["s3://bkt/c/s/v/inner", "s3://bkt/c/s/v/", "s3://bkt/c/s"]
        .iter()
        .enumerate()
    {
        let r = create_table(&rbac, MEMBER, &format!("t{i}"), loc).await;
        assert_denied(&r, "overlaps the location of an existing volume");
    }
    // The metastore admin is held to it too.
    let r = create_table(&rbac, ADMIN, "ta", "s3://bkt/c/s/v/inner").await;
    assert_denied(&r, "overlaps");

    // A sibling whose name only starts the same is not an overlap.
    let (s, b) = create_table(&rbac, MEMBER, "sib", "s3://bkt/c/s/v2").await;
    assert_eq!(s, StatusCode::OK, "{b}");
}

#[tokio::test]
async fn a_location_may_not_claim_a_storage_roots_managed_area() {
    // Managed tables are created at <root>/schemas/<schema id>/tables/<id>,
    // and schema ids are readable, so an external table there would cover
    // tables not created yet.
    let rbac = setup().await;
    grant_on_root(&rbac, Privilege::CreateExternalTable).await;
    let s = schema::get_by_full_name(&rbac.pool, "c", "s")
        .await
        .unwrap();
    for (i, loc) in [
        format!("s3://bkt/c/schemas/{}", s.id),
        format!("s3://bkt/c/schemas/{}/tables/future", s.id),
        "s3://bkt/c/schemas".to_string(),
        "s3://bkt/c".to_string(),
    ]
    .iter()
    .enumerate()
    {
        let r = create_table(&rbac, MEMBER, &format!("t{i}"), loc).await;
        assert_denied(&r, "overlaps the location of an existing catalog");
    }
    // Beside the managed area is fine.
    let (s, b) = create_table(&rbac, MEMBER, "ok", "s3://bkt/c/u_x/t").await;
    assert_eq!(s, StatusCode::OK, "{b}");
}

#[tokio::test]
async fn external_locations_may_not_nest() {
    // Nor may a securable contain one (checked too, for locations that
    // predate this rule).
    let rbac = setup().await;
    let (s, b) = rbac
        .call(
            ADMIN,
            "POST",
            &format!("{UC}/external-locations"),
            Some(json!({"name": "org-b", "url": "s3://bkt/x/org-b/", "credential_name": "cred"})),
        )
        .await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{b}");
    assert!(
        b["message"]
            .as_str()
            .unwrap()
            .contains("overlaps external location 'root'"),
        "{b}"
    );
}

// ── Coverage is matched on path segments ─────────────────────────────────────

#[tokio::test]
async fn a_name_prefix_is_not_a_covering_location() {
    let rbac = setup().await;
    rbac.call(
        ADMIN,
        "POST",
        &format!("{UC}/external-locations"),
        Some(json!({"name": "org", "url": "s3://other/org", "credential_name": "cred"})),
    )
    .await;
    // Under no external location, as upstream: allowed, but nothing to vend.
    let (s, b) = create_table(&rbac, MEMBER, "t", "s3://other/org2/x").await;
    assert_eq!(s, StatusCode::OK, "{b}");
    let id = b["table_id"].as_str().unwrap();
    let (s, b) = rbac
        .call(
            MEMBER,
            "POST",
            &format!("{UC}/temporary-table-credentials"),
            Some(json!({"table_id": id, "operation": "READ_WRITE"})),
        )
        .await;
    assert_ne!(s, StatusCode::OK, "no role covers the path: {b}");

    // Under it by segment: the privilege is required.
    let r = create_table(&rbac, MEMBER, "t2", "s3://other/org/x").await;
    assert_denied(&r, "on external location 'org'");
}

// ── Storage roots ────────────────────────────────────────────────────────────

#[tokio::test]
async fn schema_storage_root_needs_create_managed_storage() {
    let rbac = setup().await;
    let c = catalog::get_by_name(&rbac.pool, "c").await.unwrap();
    let member = rbac.user_id(MEMBER).await;
    rbac.authorizer
        .grant(member, c.id, Privilege::CreateSchema)
        .await
        .unwrap();
    let schema =
        |name: &str, root: &str| json!({"name": name, "catalog_name": "c", "storage_root": root});

    let r = rbac
        .call(
            MEMBER,
            "POST",
            &format!("{UC}/schemas"),
            Some(schema("s1", "s3://bkt/other-org/")),
        )
        .await;
    assert_denied(&r, "CREATE_MANAGED_STORAGE");
    let r = rbac
        .call(
            MEMBER,
            "POST",
            &format!("{UC}/schemas"),
            Some(schema("s2", "s3://elsewhere/x")),
        )
        .await;
    assert_denied(&r, "not under any external location");

    grant_on_root(&rbac, Privilege::CreateManagedStorage).await;
    let (s, b) = rbac
        .call(
            MEMBER,
            "POST",
            &format!("{UC}/schemas"),
            Some(schema("s3", "s3://bkt/c/s3/")),
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{b}");
}

#[tokio::test]
async fn a_catalog_root_needs_its_external_location_first_even_for_the_admin() {
    let rbac = RbacApp::new().await;
    let catalog = json!({"name": "org", "storage_root": "s3://bkt/org/"});
    let r = rbac
        .call(
            ADMIN,
            "POST",
            &format!("{UC}/catalogs"),
            Some(catalog.clone()),
        )
        .await;
    assert_denied(&r, "not under any external location");

    rbac.call(
        ADMIN,
        "POST",
        &format!("{UC}/credentials"),
        Some(json!({"name": "cred", "purpose": "AWS_IAM_ROLE",
                    "aws_iam_role": {"role_arn": "arn:aws:iam::1:role/r"}})),
    )
    .await;
    rbac.call(
        ADMIN,
        "POST",
        &format!("{UC}/external-locations"),
        Some(json!({"name": "root", "url": "s3://bkt/", "credential_name": "cred"})),
    )
    .await;
    // The admin created the location, so owns it.
    let (s, b) = rbac
        .call(ADMIN, "POST", &format!("{UC}/catalogs"), Some(catalog))
        .await;
    assert_eq!(s, StatusCode::OK, "{b}");
}

#[tokio::test]
async fn another_metastore_admin_needs_the_grant_like_anyone() {
    // One admin creates the external location; another, not its owner,
    // registers volumes under it only once granted CREATE_EXTERNAL_VOLUME.
    let rbac = setup().await;
    let operator = rbac.user_id("second-admin").await;
    rbac.authorizer
        .grant(operator, rbac.metastore_id, Privilege::Owner)
        .await
        .unwrap();
    // The upstream model asks even a metastore admin for usage and
    // CREATE_VOLUME in a schema it doesn't own; the cascade model already
    // grants both through the metastore.
    let s = schema::get_by_full_name(&rbac.pool, "c", "s")
        .await
        .unwrap();
    rbac.authorizer
        .grant(operator, s.id, Privilege::CreateVolume)
        .await
        .unwrap();
    rbac.grant_usage("second-admin", "c", "s").await;
    let create = || create_volume(&rbac, "second-admin", "v", "MANAGED", "s3://bkt/c/s/v");
    let r = create().await;
    assert_denied(&r, "CREATE_EXTERNAL_VOLUME on external location 'root'");

    let loc = external_location::get_by_name(&rbac.pool, "root")
        .await
        .unwrap();
    rbac.authorizer
        .grant(operator, loc.id, Privilege::CreateExternalVolume)
        .await
        .unwrap();
    let (s, b) = create().await;
    assert_eq!(s, StatusCode::OK, "{b}");
}

// ── Models and path syntax ───────────────────────────────────────────────────

#[tokio::test]
async fn a_model_location_is_never_chosen_by_the_caller() {
    let rbac = setup().await;
    for sub in [MEMBER, ADMIN] {
        let (s, b) = rbac
            .call(
                sub,
                "POST",
                &format!("{UC}/models"),
                Some(json!({"name": "m", "catalog_name": "c", "schema_name": "s",
                            "storage_location": "s3://bkt/other-org/m"})),
            )
            .await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "{sub}: {b}");
    }
    let (s, b) = rbac
        .call(
            MEMBER,
            "POST",
            &format!("{UC}/models"),
            Some(json!({"name": "m", "catalog_name": "c", "schema_name": "s"})),
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{b}");
    assert!(
        b["storage_location"]
            .as_str()
            .unwrap()
            .starts_with("s3://bkt/c/"),
        "{b}"
    );
}

/// `name` in `catalog.s`, as MEMBER on `c` and ADMIN elsewhere, with `extra`
/// merged into its `function_info`.
async fn create_function(
    rbac: &RbacApp,
    catalog: &str,
    name: &str,
    extra: Value,
) -> (StatusCode, Value) {
    let mut info = json!({
        "name": name, "catalog_name": catalog, "schema_name": "s",
        "data_type": "INT", "full_data_type": "INT",
        "routine_body": "SQL", "routine_definition": "1",
        "parameter_style": "S", "is_deterministic": true,
        "sql_data_access": "NO_SQL", "is_null_call": false,
        "security_type": "DEFINER", "specific_name": name,
        "input_params": {"parameters": []}
    });
    if let (Some(i), Some(e)) = (info.as_object_mut(), extra.as_object()) {
        i.extend(e.clone());
    }
    let sub = if catalog == "c" { MEMBER } else { ADMIN };
    rbac.call(
        sub,
        "POST",
        &format!("{UC}/functions"),
        Some(json!({ "function_info": info })),
    )
    .await
}

#[tokio::test]
async fn a_function_location_is_managed_and_never_chosen_by_the_caller() {
    let rbac = setup().await;
    let (s, b) = create_function(
        &rbac,
        "c",
        "f",
        json!({"storage_location": "s3://bkt/other-org/f"}),
    )
    .await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{b}");

    let (s, b) = create_function(&rbac, "c", "f", json!({})).await;
    assert_eq!(s, StatusCode::OK, "{b}");
    let sid = schema::get_by_full_name(&rbac.pool, "c", "s")
        .await
        .unwrap()
        .id;
    let fid = b["function_id"].as_str().unwrap();
    let want = format!("s3://bkt/c/schemas/{sid}/functions/{fid}");
    assert_eq!(b["storage_location"], want.as_str(), "{b}");
    let (_, got) = rbac
        .call(MEMBER, "GET", &format!("{UC}/functions/c.s.f"), None)
        .await;
    assert_eq!(got["storage_location"], want.as_str(), "{got}");
    let (_, listed) = rbac
        .call(
            MEMBER,
            "GET",
            &format!("{UC}/functions?catalog_name=c&schema_name=s"),
            None,
        )
        .await;
    assert_eq!(
        listed["functions"][0]["storage_location"],
        want.as_str(),
        "{listed}"
    );
}

#[tokio::test]
async fn a_function_without_a_storage_root_has_no_location() {
    let rbac = setup().await;
    for path in ["catalogs", "schemas"] {
        let body = if path == "catalogs" {
            json!({"name": "bare"})
        } else {
            json!({"name": "s", "catalog_name": "bare"})
        };
        let (s, b) = rbac
            .call(ADMIN, "POST", &format!("{UC}/{path}"), Some(body))
            .await;
        assert_eq!(s, StatusCode::OK, "{b}");
    }
    let (s, b) = create_function(&rbac, "bare", "f", json!({})).await;
    assert_eq!(s, StatusCode::OK, "{b}");
    assert!(b.get("storage_location").is_none(), "{b}");
}

#[tokio::test]
async fn dot_segments_and_empty_segments_are_refused() {
    let rbac = setup().await;
    grant_on_root(&rbac, Privilege::CreateExternalTable).await;
    for (i, loc) in [
        "s3://bkt/c/s/../../other-org/x",
        "s3://bkt/c/s/./x",
        "s3://bkt//other-org/x",
        "s3://bkt/c/s/x?versionId=1",
    ]
    .iter()
    .enumerate()
    {
        let (s, b) = create_table(&rbac, MEMBER, &format!("t{i}"), loc).await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "{loc}: {b}");
    }
}

// ── External locations ───────────────────────────────────────────────────────

/// MEMBER may create external locations with a second credential, `cred2`,
/// and owns `mine` at `s3://other/m`.
async fn member_with_own_location(rbac: &RbacApp) {
    rbac.call(
        ADMIN,
        "POST",
        &format!("{UC}/credentials"),
        Some(json!({"name": "cred2", "purpose": "AWS_IAM_ROLE",
                    "aws_iam_role": {"role_arn": "arn:aws:iam::1:role/r2"}})),
    )
    .await;
    let member = rbac.user_id(MEMBER).await;
    let cred2 = uc_db::repos::credential::get_by_name(&rbac.pool, "cred2")
        .await
        .unwrap();
    for securable in [rbac.metastore_id, cred2.id] {
        rbac.authorizer
            .grant(member, securable, Privilege::CreateExternalLocation)
            .await
            .unwrap();
    }
    let (s, b) = rbac
        .call(
            MEMBER,
            "POST",
            &format!("{UC}/external-locations"),
            Some(json!({"name": "mine", "url": "s3://other/m", "credential_name": "cred2"})),
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{b}");
}

async fn patch_location(rbac: &RbacApp, sub: &str, name: &str, body: Value) -> (StatusCode, Value) {
    rbac.call(
        sub,
        "PATCH",
        &format!("{UC}/external-locations/{name}"),
        Some(body),
    )
    .await
}

#[tokio::test]
async fn an_external_location_url_is_validated() {
    let rbac = setup().await;
    let (s, b) = rbac
        .call(
            ADMIN,
            "POST",
            &format!("{UC}/external-locations"),
            Some(json!({"name": "bad", "url": "s3://o/a/../b", "credential_name": "cred"})),
        )
        .await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{b}");
    member_with_own_location(&rbac).await;
    let (s, b) = patch_location(&rbac, MEMBER, "mine", json!({"url": "s3://other/m%2F.."})).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{b}");
}

#[tokio::test]
async fn a_location_owner_may_not_move_it_over_other_data() {
    let rbac = setup().await;
    member_with_own_location(&rbac).await;
    // Over another location.
    let (s, b) = patch_location(&rbac, MEMBER, "mine", json!({"url": "s3://bkt/c"})).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{b}");
    assert!(
        b["message"]
            .as_str()
            .unwrap()
            .contains("overlaps external location 'root'"),
        "{b}"
    );
    // Somewhere free is fine.
    let (s, b) = patch_location(&rbac, MEMBER, "mine", json!({"url": "s3://other/n"})).await;
    assert_eq!(s, StatusCode::OK, "{b}");
}

#[tokio::test]
async fn a_location_in_use_keeps_its_url() {
    let rbac = setup().await;
    let (s, b) = patch_location(&rbac, ADMIN, "root", json!({"url": "s3://bkt2/"})).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{b}");
    assert!(
        b["message"].as_str().unwrap().contains("current url"),
        "{b}"
    );
}

#[tokio::test]
async fn swapping_the_credential_needs_a_privilege_on_it() {
    let rbac = setup().await;
    member_with_own_location(&rbac).await;
    let (s, b) = patch_location(&rbac, MEMBER, "mine", json!({"credential_name": "cred"})).await;
    assert_eq!(s, StatusCode::FORBIDDEN, "{b}");
    // Its own credential again is no change.
    let (s, b) = patch_location(&rbac, MEMBER, "mine", json!({"credential_name": "cred2"})).await;
    assert_eq!(s, StatusCode::OK, "{b}");
}

// ── Path credentials ─────────────────────────────────────────────────────────

async fn path_creds(rbac: &RbacApp, sub: &str, url: &str, op: &str) -> (StatusCode, Value) {
    rbac.call(
        sub,
        "POST",
        &format!("{UC}/temporary-path-credentials"),
        Some(json!({"url": url, "operation": op})),
    )
    .await
}

/// Authorization passed. Tests have no STS, so an authorized request ends
/// exactly here; any other status is a broken route, not an authorization.
fn is_authorized(r: &(StatusCode, Value)) -> bool {
    r.0 == StatusCode::NOT_IMPLEMENTED && r.1["message"] == "AWS credential vending not configured"
}

fn assert_authorized(r: &(StatusCode, Value)) {
    assert!(is_authorized(r), "{} {}", r.0, r.1);
}

#[tokio::test]
async fn path_credentials_answer_to_the_securable_at_the_path() {
    let rbac = setup().await;
    // ADMIN's table in ADMIN's schema `c.a`; MEMBER holds READ_FILES and
    // WRITE_FILES on the location.
    let ok = |(s, b): (StatusCode, Value)| assert_eq!(s, StatusCode::OK, "{b}");
    ok(rbac
        .call(
            ADMIN,
            "POST",
            &format!("{UC}/schemas"),
            Some(json!({"name": "a", "catalog_name": "c"})),
        )
        .await);
    ok(rbac
        .call(
            ADMIN,
            "POST",
            &format!("{UC}/tables"),
            Some(json!({
                "name": "t", "catalog_name": "c", "schema_name": "a",
                "table_type": "EXTERNAL", "data_source_format": "DELTA",
                "storage_location": "s3://bkt/data/t", "columns": [],
            })),
        )
        .await);
    grant_on_root(&rbac, Privilege::ReadFiles).await;
    grant_on_root(&rbac, Privilege::WriteFiles).await;

    for url in ["s3://bkt/data/t", "s3://bkt/data/t/part-0.parquet"] {
        let r = path_creds(&rbac, MEMBER, url, "READ").await;
        assert_denied(&r, "SELECT on the table");
    }
    let r = path_creds(&rbac, MEMBER, "s3://bkt/data/t", "READ_WRITE").await;
    assert_denied(&r, "MODIFY on the table");
    // A parent of the table.
    let r = path_creds(&rbac, MEMBER, "s3://bkt/data", "READ").await;
    assert_denied(&r, "contains the location of a table");
    // The catalog's managed area, where future managed tables go.
    for url in ["s3://bkt/c/schemas", "s3://bkt/c/schemas/x"] {
        let r = path_creds(&rbac, MEMBER, url, "READ").await;
        assert_denied(&r, "catalog");
    }
    // A path no securable holds: READ_FILES on the location decides.
    assert_authorized(&path_creds(&rbac, MEMBER, "s3://bkt/free/x", "READ").await);

    // Granted SELECT on the table, MEMBER may read it by path.
    let a = schema::get_by_full_name(&rbac.pool, "c", "a")
        .await
        .unwrap();
    let t = uc_db::repos::table::get_by_schema_and_name(&rbac.pool, a.id, "t")
        .await
        .unwrap();
    let member = rbac.user_id(MEMBER).await;
    rbac.authorizer
        .grant(member, t.id, Privilege::Select)
        .await
        .unwrap();
    rbac.grant_usage(MEMBER, "c", "a").await;
    assert_authorized(&path_creds(&rbac, MEMBER, "s3://bkt/data/t/p", "READ").await);
}

/// MEMBER's function `c.s.f`, with `reader` holding EXECUTE and `editor`
/// MANAGE on it. Returns its location.
async fn function_with_reader_and_editor(rbac: &RbacApp) -> String {
    let (s, b) = create_function(rbac, "c", "f", json!({})).await;
    assert_eq!(s, StatusCode::OK, "{b}");
    let id = b["function_id"].as_str().unwrap().parse().unwrap();
    for (who, p) in [
        ("reader", Privilege::Execute),
        ("editor", Privilege::Manage),
    ] {
        let u = rbac.user_id(who).await;
        rbac.authorizer.grant(u, id, p).await.unwrap();
        rbac.grant_usage(who, "c", "s").await;
    }
    b["storage_location"].as_str().unwrap().to_string()
}

/// The editor's (MANAGE) access to a function's data. The upstream model
/// reads as upstream's credentials do, with EXECUTE, which the editor lacks;
/// but writes with MANAGE, which upstream has no function credentials to
/// say anything about.
fn editor_access(rbac: &RbacApp) -> (bool, bool) {
    if rbac.upstream() {
        (false, true)
    } else {
        (true, true)
    }
}

#[tokio::test]
async fn path_credentials_inside_a_function_answer_to_the_functions_privilege() {
    let rbac = setup().await;
    let loc = function_with_reader_and_editor(&rbac).await;
    let inside = format!("{loc}/_delta_log/0.json");
    let (edit_read, edit_write) = editor_access(&rbac);
    for (sub, read, write) in [
        ("reader", true, false),
        ("editor", edit_read, edit_write),
        (MEMBER, true, true),
        ("outsider", false, false),
    ] {
        for (op, want) in [("READ", read), ("READ_WRITE", write)] {
            let r = path_creds(&rbac, sub, &inside, op).await;
            if want {
                assert_authorized(&r);
            } else if sub == "editor" {
                assert_denied(&r, "upstream authorization model");
            } else {
                assert_denied(&r, "on the function at");
            }
        }
    }
    // The editor's MANAGE is not a read grant elsewhere: only this function.
    let r = path_creds(&rbac, "editor", "s3://bkt/c/schemas/x", "READ").await;
    assert_eq!(r.0, StatusCode::FORBIDDEN, "{}", r.1);
}

async fn function_creds(rbac: &RbacApp, sub: &str, id: &str, op: &str) -> (StatusCode, Value) {
    rbac.call(
        sub,
        "POST",
        &format!("{UC}/temporary-function-credentials"),
        Some(json!({"function_id": id, "operation": op})),
    )
    .await
}

#[tokio::test]
async fn function_credentials_follow_execute_and_manage() {
    let rbac = setup().await;
    let loc = function_with_reader_and_editor(&rbac).await;
    let id = loc.rsplit('/').next().unwrap().to_string();
    let inside = format!("{loc}/_delta_log/0.json");
    let allowed = |r: (StatusCode, Value)| {
        if is_authorized(&r) {
            true
        } else {
            assert_eq!(r.0, StatusCode::FORBIDDEN, "{}", r.1);
            assert_eq!(r.1["error_code"], "PERMISSION_DENIED", "{}", r.1);
            false
        }
    };
    for (sub, want) in [
        ("reader", (true, false)),
        ("editor", editor_access(&rbac)),
        (MEMBER, (true, true)),
        ("outsider", (false, false)),
    ] {
        let got = (
            allowed(function_creds(&rbac, sub, &id, "READ").await),
            allowed(function_creds(&rbac, sub, &id, "READ_WRITE").await),
        );
        assert_eq!(got, want, "{sub}");
        let by_path = (
            allowed(path_creds(&rbac, sub, &inside, "READ").await),
            allowed(path_creds(&rbac, sub, &inside, "READ_WRITE").await),
        );
        assert_eq!(by_path, want, "{sub}: function vs path credentials");
    }
    for op in ["READ_VOLUME", "PATH_READ", "WRITE_VOLUME"] {
        let (s, b) = function_creds(&rbac, MEMBER, &id, op).await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "{op}: {b}");
    }
}

#[tokio::test]
async fn a_function_without_storage_gets_no_credentials() {
    let rbac = setup().await;
    for (path, body) in [
        ("catalogs", json!({"name": "bare"})),
        ("schemas", json!({"name": "s", "catalog_name": "bare"})),
    ] {
        let (s, b) = rbac
            .call(ADMIN, "POST", &format!("{UC}/{path}"), Some(body))
            .await;
        assert_eq!(s, StatusCode::OK, "{b}");
    }
    let (_, b) = create_function(&rbac, "bare", "f", json!({})).await;
    let id = b["function_id"].as_str().unwrap();
    let (s, b) = function_creds(&rbac, ADMIN, id, "READ").await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{b}");
    assert!(
        b["message"]
            .as_str()
            .unwrap()
            .contains("no storage location"),
        "{b}"
    );
}

#[tokio::test]
async fn nothing_may_be_created_over_a_functions_location() {
    let rbac = setup().await;
    grant_on_root(&rbac, Privilege::CreateExternalTable).await;
    grant_on_root(&rbac, Privilege::CreateExternalVolume).await;
    let loc = function_with_reader_and_editor(&rbac).await;
    for url in [loc.clone(), format!("{loc}/sub")] {
        let r = path_creds(&rbac, MEMBER, &url, "PATH_CREATE_TABLE").await;
        assert_denied(&r, "overlaps the location of a");
        assert_eq!(
            create_table(&rbac, MEMBER, "t", &url).await.0,
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            create_volume(&rbac, MEMBER, "v", "EXTERNAL", &url).await.0,
            StatusCode::FORBIDDEN
        );
    }
    // The function's location is one of the owners a claim is checked against.
    let snap_owners = uc_db::repos::location::find_overlapping(&rbac.pool, &loc).await;
    assert!(
        snap_owners.iter().any(|o| o.kind == "function"),
        "{snap_owners:?}"
    );
}

#[tokio::test]
async fn a_path_outside_any_securable_needs_the_files_privilege() {
    let rbac = setup().await;
    let r = path_creds(&rbac, MEMBER, "s3://bkt/free/x", "READ").await;
    assert_denied(&r, "READ_FILES on external location 'root'");
    let (s, b) = path_creds(&rbac, MEMBER, "s3://bkt/free/../c", "READ").await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{b}");
}

#[tokio::test]
async fn path_operations_as_clients_send_them() {
    // The Spark connector sends PATH_READ, PATH_READ_WRITE and
    // PATH_CREATE_TABLE; they follow READ, READ_WRITE and CREATE_EXTERNAL_TABLE.
    let rbac = setup().await;
    for op in ["PATH_READ", "PATH_READ_WRITE", "PATH_CREATE_TABLE"] {
        assert_eq!(
            path_creds(&rbac, MEMBER, "s3://bkt/free/x", op).await.0,
            StatusCode::FORBIDDEN
        );
    }
    grant_on_root(&rbac, Privilege::ReadFiles).await;
    assert_authorized(&path_creds(&rbac, MEMBER, "s3://bkt/free/x", "PATH_READ").await);
    let r = path_creds(&rbac, MEMBER, "s3://bkt/free/x", "PATH_READ_WRITE").await;
    assert_denied(&r, "WRITE_FILES on external location 'root'");
    grant_on_root(&rbac, Privilege::WriteFiles).await;
    assert_authorized(&path_creds(&rbac, MEMBER, "s3://bkt/free/x", "PATH_READ_WRITE").await);
    // WRITE_FILES is not CREATE_EXTERNAL_TABLE.
    let r = path_creds(&rbac, MEMBER, "s3://bkt/free/x", "PATH_CREATE_TABLE").await;
    assert_denied(&r, "CREATE_EXTERNAL_TABLE on external location 'root'");
    // A volume operation is not a path operation.
    let (s, b) = path_creds(&rbac, MEMBER, "s3://bkt/free/x", "READ_VOLUME").await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{b}");
}

#[tokio::test]
async fn path_create_table_needs_a_free_path_and_create_external_table() {
    let rbac = setup().await;
    grant_on_root(&rbac, Privilege::CreateExternalTable).await;
    assert_authorized(&path_creds(&rbac, MEMBER, "s3://bkt/new/t", "PATH_CREATE_TABLE").await);
    // CREATE_EXTERNAL_TABLE gives no read or write by path.
    let r = path_creds(&rbac, MEMBER, "s3://bkt/new/t", "PATH_READ").await;
    assert_denied(&r, "READ_FILES");

    // MEMBER's own table: even its owner can't "create" over it, nor inside,
    // nor above it.
    let (s, b) = create_table(&rbac, MEMBER, "t", "s3://bkt/data/t").await;
    assert_eq!(s, StatusCode::OK, "{b}");
    for url in ["s3://bkt/data/t", "s3://bkt/data/t/x", "s3://bkt/data"] {
        let r = path_creds(&rbac, MEMBER, url, "PATH_CREATE_TABLE").await;
        assert_denied(&r, "overlaps the location of a table");
    }
    // Nor in a storage root's managed area.
    let r = path_creds(&rbac, MEMBER, "s3://bkt/c/schemas/x", "PATH_CREATE_TABLE").await;
    assert_denied(&r, "overlaps the location of a catalog");
}

#[tokio::test]
async fn path_operations_are_refused_on_the_other_credential_endpoints() {
    let rbac = setup().await;
    let id = admins_volume(&rbac).await;
    for op in ["PATH_READ", "PATH_READ_WRITE", "PATH_CREATE_TABLE"] {
        let (s, b) = rbac
            .call(
                ADMIN,
                "POST",
                &format!("{UC}/temporary-volume-credentials"),
                Some(json!({"volume_id": id, "operation": op})),
            )
            .await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "{op}: {b}");
        assert_eq!(b["error_code"], "INVALID_ARGUMENT", "{op}: {b}");
    }
}

// ── The claim is re-checked inside the commit ────────────────────────────────

#[tokio::test]
async fn a_claim_that_lost_a_race_is_refused_at_commit() {
    // As if two creates passed the handler's check before either committed:
    // the second reaches the repo with a location the first now holds.
    let rbac = setup().await;
    grant_on_root(&rbac, Privilege::CreateExternalVolume).await;
    let (s, b) = create_volume(&rbac, MEMBER, "v1", "EXTERNAL", "s3://bkt/v").await;
    assert_eq!(s, StatusCode::OK, "{b}");

    let s = schema::get_by_full_name(&rbac.pool, "c", "s")
        .await
        .unwrap();
    let row = uc_db::models::volume::VolumeRow {
        id: uuid::Uuid::now_v7(),
        schema_id: s.id,
        name: "v2".into(),
        comment: None,
        storage_location: Some("s3://bkt/v/inner".into()),
        owner: None,
        created_at: 0,
        created_by: None,
        updated_at: None,
        updated_by: None,
        volume_type: "EXTERNAL".into(),
    };
    let err = uc_db::repos::volume::create_claiming(&rbac.pool, &row, Some("s3://bkt/v/inner"))
        .await
        .unwrap_err();
    assert!(
        err.to_string()
            .contains("overlaps the location of an existing volume"),
        "{err}"
    );
}

// ── Policy wildcards and variables ───────────────────────────────────────────

#[tokio::test]
async fn a_wildcard_or_variable_is_refused_wherever_a_location_is_named() {
    // `s3://bkt/data/*` passes every overlap check as a string, but a policy
    // for it would cover everything under `s3://bkt/data`.
    let rbac = setup().await;
    grant_on_root(&rbac, Privilege::CreateExternalTable).await;
    grant_on_root(&rbac, Privilege::ReadFiles).await;
    for bad in [
        "s3://bkt/data/*",
        "s3://bkt/data/t*",
        "s3://bkt/${aws:username}",
        "s3://bkt/$x",
    ] {
        let (s, b) = create_table(&rbac, MEMBER, "t", bad).await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "table {bad}: {b}");
        let (s, b) = create_volume(&rbac, MEMBER, "v", "EXTERNAL", bad).await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "volume {bad}: {b}");
        let (s, b) = path_creds(&rbac, MEMBER, bad, "READ").await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "path {bad}: {b}");
        let (s, b) = rbac
            .call(
                ADMIN,
                "POST",
                &format!("{UC}/external-locations"),
                Some(
                    json!({"name": "w", "url": bad.replace("s3://bkt", "s3://other"),
                            "credential_name": "cred"}),
                ),
            )
            .await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "external location {bad}: {b}");
        let (s, b) = patch_location(&rbac, ADMIN, "root", json!({"url": bad})).await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "patch {bad}: {b}");
    }
    let (s, b) = rbac
        .call(
            ADMIN,
            "POST",
            &format!("{UC}/catalogs"),
            Some(json!({"name": "w", "storage_root": "s3://bkt/w/*"})),
        )
        .await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "catalog root: {b}");
}

// ── Volume writes: READ_VOLUME + WRITE_VOLUME, or OWNER ─────────────────────

/// ADMIN's volume `c.a.v` at `s3://bkt/vol` in ADMIN's schema `c.a`, and
/// its id.
async fn admins_volume(rbac: &RbacApp) -> String {
    let ok = |(s, b): (StatusCode, Value)| {
        assert_eq!(s, StatusCode::OK, "{b}");
        b
    };
    ok(rbac
        .call(
            ADMIN,
            "POST",
            &format!("{UC}/schemas"),
            Some(json!({"name": "a", "catalog_name": "c"})),
        )
        .await);
    let v = ok(rbac
        .call(
            ADMIN,
            "POST",
            &format!("{UC}/volumes"),
            Some(json!({"name": "v", "catalog_name": "c", "schema_name": "a",
                        "volume_type": "EXTERNAL", "storage_location": "s3://bkt/vol"})),
        )
        .await);
    v["volume_id"].as_str().unwrap().to_string()
}

async fn grant_on_volume(rbac: &RbacApp, sub: &str, privileges: &[&str]) {
    let (s, b) = rbac
        .call(
            ADMIN,
            "PATCH",
            &format!("{UC}/permissions/volume/c.a.v"),
            Some(json!({"changes": [{"principal": sub, "add": privileges, "remove": []}]})),
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{b}");
    rbac.grant_usage(sub, "c", "a").await;
}

/// Whether `sub` may read and may write `c.a.v`, through volume credentials
/// and through path credentials. The two must agree.
async fn volume_access(rbac: &RbacApp, sub: &str, id: &str) -> (bool, bool) {
    let allowed = |r: (StatusCode, Value)| {
        if is_authorized(&r) {
            true
        } else {
            assert_eq!(r.0, StatusCode::FORBIDDEN, "{}", r.1);
            assert_eq!(r.1["error_code"], "PERMISSION_DENIED", "{}", r.1);
            false
        }
    };
    let uri = format!("{UC}/temporary-volume-credentials");
    let creds = |op: &'static str| {
        rbac.call(
            sub,
            "POST",
            &uri,
            Some(json!({"volume_id": id, "operation": op})),
        )
    };
    let read = allowed(creds("READ_VOLUME").await);
    let write = allowed(creds("WRITE_VOLUME").await);
    let path_read = allowed(path_creds(rbac, sub, "s3://bkt/vol/f", "READ").await);
    let path_write = allowed(path_creds(rbac, sub, "s3://bkt/vol/f", "READ_WRITE").await);
    assert_eq!(
        (read, write),
        (path_read, path_write),
        "{sub}: volume vs path credentials"
    );
    (read, write)
}

#[tokio::test]
async fn a_reader_reads_a_volume_and_cannot_write_it() {
    let rbac = setup().await;
    let id = admins_volume(&rbac).await;
    grant_on_volume(&rbac, "viewer", &["READ_VOLUME"]).await;
    assert_eq!(volume_access(&rbac, "viewer", &id).await, (true, false));
}

#[tokio::test]
async fn a_writer_with_read_volume_and_write_volume_reads_and_writes() {
    let rbac = setup().await;
    let id = admins_volume(&rbac).await;
    grant_on_volume(&rbac, "editor", &["READ_VOLUME", "WRITE_VOLUME"]).await;
    assert_eq!(volume_access(&rbac, "editor", &id).await, (true, true));
}

#[tokio::test]
async fn write_volume_alone_does_not_write() {
    // As upstream, writing needs READ_VOLUME too.
    let rbac = setup().await;
    let id = admins_volume(&rbac).await;
    grant_on_volume(&rbac, "half", &["WRITE_VOLUME"]).await;
    assert_eq!(volume_access(&rbac, "half", &id).await, (false, false));
}

#[tokio::test]
async fn a_caller_with_neither_privilege_is_refused() {
    let rbac = setup().await;
    let id = admins_volume(&rbac).await;
    assert_eq!(volume_access(&rbac, "outsider", &id).await, (false, false));
    // The owner can do both.
    assert_eq!(volume_access(&rbac, ADMIN, &id).await, (true, true));
}
