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
//! external location that covers it, unless they are the metastore admin.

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
async fn a_location_may_not_contain_an_external_location() {
    let rbac = setup().await;
    rbac.call(
        ADMIN,
        "POST",
        &format!("{UC}/external-locations"),
        Some(json!({"name": "org-b", "url": "s3://bkt/org-b/", "credential_name": "cred"})),
    )
    .await;
    grant_on_root(&rbac, Privilege::CreateExternalTable).await;
    let r = create_table(&rbac, MEMBER, "t", "s3://bkt").await;
    assert_denied(&r, "contains external location");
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
async fn admin_sets_a_catalog_root_before_its_external_location_exists() {
    // A deployment may create a catalog before the external location covering
    // its root.
    let rbac = RbacApp::new().await;
    let (s, b) = rbac
        .call(
            ADMIN,
            "POST",
            &format!("{UC}/catalogs"),
            Some(json!({"name": "org", "storage_root": "s3://bkt/org/"})),
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{b}");
}

#[tokio::test]
async fn another_metastore_admin_registers_volumes_without_a_grant() {
    // One metastore admin creates the external location; another, not its
    // owner, registers volumes under it.
    let rbac = setup().await;
    let operator = rbac.user_id("second-admin").await;
    rbac.authorizer
        .grant(operator, rbac.metastore_id, Privilege::Owner)
        .await
        .unwrap();
    let (s, b) = create_volume(&rbac, "second-admin", "v", "MANAGED", "s3://bkt/c/s/v").await;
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
