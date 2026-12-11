// Tests panic on purpose: unwrap/expect/indexing are the idiom for
// asserting, and a failed assertion should abort the test.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

//! Object versions on a versioned bucket: read credentials read older
//! versions, and deleting one is `PATH_MANAGE_VERSIONS`, for the owner of the
//! securable holding the key only.

mod common;
use axum::http::StatusCode;
use common::*;
use serde_json::{json, Value};
use uc_auth::Authorizer;
use uc_credentials::context::CredentialOperation;
use uc_db::repos::{catalog, schema, table, volume};
use uc_types::Privilege;

/// Owns schema `c.s` and creates (so owns) volume `c.s.v`.
const OWNER: &str = "owner";
/// Owns catalog `c` only: OWNER of the volume by inheritance.
const CAT_OWNER: &str = "cat-owner";
/// READ_VOLUME and WRITE_VOLUME on the volume.
const WRITER: &str = "writer";
/// READ_VOLUME on the volume.
const READER: &str = "reader";
/// MANAGE and ALL_PRIVILEGES on the volume, not OWNER.
const MANAGER: &str = "manager";
const MANAGE: &str = "PATH_MANAGE_VERSIONS";

fn ok((s, b): (StatusCode, Value)) -> Value {
    assert_eq!(s, StatusCode::OK, "{b}");
    b
}

/// Credential, external location `root` over the bucket, catalog `c`, schema
/// `c.s`, OWNER's managed volume `c.s.v`, and the grants above. Returns the
/// volume's storage location and id.
async fn setup() -> (RbacApp, String, uuid::Uuid) {
    let rbac = RbacApp::new().await;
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
    let c = catalog::get_by_name(&rbac.pool, "c").await.unwrap();
    let s = schema::get_by_full_name(&rbac.pool, "c", "s")
        .await
        .unwrap();
    let grant = |sub: &'static str, id: uuid::Uuid, p: Privilege| {
        let rbac = &rbac;
        async move {
            let u = rbac.user_id(sub).await;
            rbac.authorizer.grant(u, id, p).await.unwrap();
        }
    };
    grant(OWNER, s.id, Privilege::Owner).await;
    grant(CAT_OWNER, c.id, Privilege::Owner).await;
    // Creating in the schema takes USE_CATALOG under the upstream model.
    rbac.grant_usage(OWNER, "c", "s").await;
    let v = ok(rbac
        .call(
            OWNER,
            "POST",
            &format!("{UC}/volumes"),
            Some(json!({"name": "v", "catalog_name": "c", "schema_name": "s",
                        "volume_type": "MANAGED"})),
        )
        .await);
    let location = v["storage_location"].as_str().unwrap().to_string();
    let vid = volume::get_by_schema_and_name(&rbac.pool, s.id, "v")
        .await
        .unwrap()
        .id;
    grant(WRITER, vid, Privilege::ReadVolume).await;
    grant(WRITER, vid, Privilege::WriteVolume).await;
    grant(READER, vid, Privilege::ReadVolume).await;
    grant(MANAGER, vid, Privilege::Manage).await;
    grant(MANAGER, vid, Privilege::AllPrivileges).await;
    for sub in [CAT_OWNER, WRITER, READER, MANAGER] {
        rbac.grant_usage(sub, "c", "s").await;
    }
    (rbac, location, vid)
}

async fn path_creds(rbac: &RbacApp, sub: &str, url: &str, op: &str) -> (StatusCode, Value) {
    rbac.call(
        sub,
        "POST",
        &format!("{UC}/temporary-path-credentials"),
        Some(json!({"url": url, "operation": op})),
    )
    .await
}

/// Authorization passed (tests have no STS), and the vendor was asked for
/// `op` on exactly `url`.
fn assert_vended(rbac: &RbacApp, r: &(StatusCode, Value), url: &str, op: CredentialOperation) {
    assert!(
        r.0 == StatusCode::NOT_IMPLEMENTED
            && r.1["message"] == "AWS credential vending not configured",
        "{} {}",
        r.0,
        r.1
    );
    let ctx = rbac.vendor.seen().pop().expect("nothing vended");
    assert_eq!(ctx.locations, [url.to_string()]);
    assert_eq!(ctx.operation, op);
}

fn assert_forbidden(r: &(StatusCode, Value)) {
    assert_eq!(r.0, StatusCode::FORBIDDEN, "{}", r.1);
}

#[tokio::test]
async fn read_and_read_write_stay_the_volume_sets() {
    let (rbac, loc, _) = setup().await;
    let url = format!("{loc}/doc");
    // Read credentials (which now read older versions too) for a reader.
    let r = path_creds(&rbac, READER, &url, "READ").await;
    assert_vended(&rbac, &r, &url, CredentialOperation::Read);
    // READ_WRITE never becomes the managing set, even for the owner.
    for sub in [WRITER, OWNER] {
        let r = path_creds(&rbac, sub, &url, "READ_WRITE").await;
        assert_vended(&rbac, &r, &url, CredentialOperation::ReadWrite);
    }
}

#[tokio::test]
async fn managing_versions_is_for_the_volume_owner_direct_or_inherited() {
    let (rbac, loc, _) = setup().await;
    let url = format!("{loc}/a/doc.txt");
    for sub in [OWNER, CAT_OWNER, ADMIN] {
        let r = path_creds(&rbac, sub, &url, MANAGE).await;
        // The upstream model asks OWNER of the volume itself, as for writes.
        if rbac.upstream() && sub != OWNER {
            assert_forbidden(&r);
            continue;
        }
        assert_vended(&rbac, &r, &url, CredentialOperation::ManageVersions);
    }
}

#[tokio::test]
async fn write_privileges_manage_and_file_objects_do_not_manage_versions() {
    let (rbac, loc, _) = setup().await;
    // WRITER registers the key, so owns its file object, and grants READER
    // read and write on it: neither is OWNER of the volume.
    ok(rbac
        .call(
            WRITER,
            "POST",
            &format!("{UC}/volumes/c.s.v/files"),
            Some(json!({"path": "doc"})),
        )
        .await);
    ok(rbac
        .call(
            WRITER,
            "PATCH",
            &format!("{UC}/permissions/FILE/c.s.v/doc"),
            Some(json!({"changes": [{"principal": READER,
                                     "add": ["READ_FILES", "WRITE_FILES"], "remove": []}]})),
        )
        .await);
    let url = format!("{loc}/doc");
    let before = rbac.vendor.seen().len();
    for sub in [WRITER, READER, MANAGER, "stranger"] {
        assert_forbidden(&path_creds(&rbac, sub, &url, MANAGE).await);
    }
    assert_eq!(rbac.vendor.seen().len(), before, "nothing vended");
}

#[tokio::test]
async fn managing_versions_is_one_key_inside_the_securable() {
    let (rbac, loc, _) = setup().await;
    // The volume's own location: a version listing by its prefix would name
    // neighbours that start with it.
    assert_forbidden(&path_creds(&rbac, OWNER, &loc, MANAGE).await);
    // A prefix is not a key.
    let (s, b) = path_creds(&rbac, OWNER, &format!("{loc}/a/"), MANAGE).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{b}");
    // A path no table, volume, model or function holds, even for the
    // metastore owner.
    assert_forbidden(&path_creds(&rbac, ADMIN, "s3://bkt/loose/x", MANAGE).await);
    // A catalog's managed area outside any securable.
    assert_forbidden(&path_creds(&rbac, ADMIN, "s3://bkt/c/stray", MANAGE).await);
}

#[tokio::test]
async fn a_table_needs_its_owner_and_modify_is_not_enough() {
    let (rbac, _, _) = setup().await;
    ok(rbac
        .call(
            ADMIN,
            "POST",
            &format!("{UC}/tables"),
            Some(json!({
                "name": "t", "catalog_name": "c", "schema_name": "s",
                "table_type": "EXTERNAL", "data_source_format": "DELTA",
                "storage_location": "s3://bkt/ext/t",
                "columns": [{"name": "a", "type_text": "int", "type_name": "INT",
                             "type_json": "{}", "nullable": true, "position": 0}],
            })),
        )
        .await);
    let s = schema::get_by_full_name(&rbac.pool, "c", "s")
        .await
        .unwrap();
    let t = table::get_by_schema_and_name(&rbac.pool, s.id, "t")
        .await
        .unwrap();
    let modifier = rbac.user_id("modifier").await;
    for p in [Privilege::Select, Privilege::Modify] {
        rbac.authorizer.grant(modifier, t.id, p).await.unwrap();
    }
    let url = "s3://bkt/ext/t/part-0.parquet";
    assert_forbidden(&path_creds(&rbac, "modifier", url, MANAGE).await);
    // OWNER of schema `c.s`, so of the table; under the upstream model only
    // the table's own OWNER, here the admin who created it.
    let r = path_creds(&rbac, OWNER, url, MANAGE).await;
    if rbac.upstream() {
        assert_forbidden(&r);
        let r = path_creds(&rbac, ADMIN, url, MANAGE).await;
        assert_vended(&rbac, &r, url, CredentialOperation::ManageVersions);
    } else {
        assert_vended(&rbac, &r, url, CredentialOperation::ManageVersions);
    }
}

#[tokio::test]
async fn other_credential_endpoints_refuse_it() {
    let (rbac, _, vid) = setup().await;
    let (s, b) = rbac
        .call(
            OWNER,
            "POST",
            &format!("{UC}/temporary-volume-credentials"),
            Some(json!({"volume_id": vid, "operation": MANAGE})),
        )
        .await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{b}");
}

async fn path_creds_v(
    rbac: &RbacApp,
    sub: &str,
    url: &str,
    op: &str,
    version: &str,
) -> (StatusCode, Value) {
    rbac.call(
        sub,
        "POST",
        &format!("{UC}/temporary-path-credentials"),
        Some(json!({"url": url, "operation": op, "version_id": version})),
    )
    .await
}

#[tokio::test]
async fn a_read_can_ask_for_one_version_and_a_write_cannot() {
    let (rbac, loc, _) = setup().await;
    let url = format!("{loc}/doc");
    for op in ["READ", "PATH_READ"] {
        let r = path_creds_v(&rbac, READER, &url, op, "3HL4kqtJlcpXroDTDmJ+rmSpXd3dIbrHY").await;
        assert_vended(&rbac, &r, &url, CredentialOperation::Read);
        let ctx = rbac.vendor.seen().pop().unwrap();
        assert_eq!(
            ctx.version_id.as_deref(),
            Some("3HL4kqtJlcpXroDTDmJ+rmSpXd3dIbrHY")
        );
    }
    // Without one, the current version, as before.
    let r = path_creds(&rbac, READER, &url, "READ").await;
    assert_vended(&rbac, &r, &url, CredentialOperation::Read);
    assert_eq!(rbac.vendor.seen().pop().unwrap().version_id, None);

    let before = rbac.vendor.seen().len();
    for op in ["READ_WRITE", "PATH_READ_WRITE", "PATH_CREATE_TABLE", MANAGE] {
        let (s, b) = path_creds_v(&rbac, OWNER, &url, op, "v1").await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "{op}: {b}");
    }
    for bad in ["", "a b", "x\u{7f}", &"v".repeat(1025)] {
        let (s, b) = path_creds_v(&rbac, READER, &url, "READ", bad).await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "{bad:?}: {b}");
    }
    assert_eq!(rbac.vendor.seen().len(), before, "nothing vended");
}

#[tokio::test]
async fn a_version_needs_the_same_read_access_as_the_object() {
    let (rbac, loc, _) = setup().await;
    let url = format!("{loc}/doc");
    assert_forbidden(&path_creds_v(&rbac, "stranger", &url, "READ", "v1").await);
}
