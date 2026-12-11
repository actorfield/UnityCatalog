// Tests panic on purpose: unwrap/expect/indexing are the idiom for
// asserting, and a failed assertion should abort the test.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

//! File objects: one exact key inside a volume, granted on its own with
//! READ_FILES / WRITE_FILES, which authorize path credentials for that key
//! and nothing else.

mod common;
use axum::http::StatusCode;
use common::*;
use serde_json::{json, Value};
use uc_auth::Authorizer;
use uc_credentials::context::CredentialOperation;
use uc_db::repos::{schema, volume, volume_file};
use uc_types::Privilege;

/// Owns schema `c.s` and creates volume `c.s.v` in it.
const OWNER: &str = "owner";
/// Holds READ_VOLUME and WRITE_VOLUME on the volume, not OWNER.
const WRITER: &str = "writer";
/// Holds only what each test grants on single file objects.
const GUEST: &str = "guest";
const VOL: &str = "c.s.v";

/// Credential, external location over the bucket, catalog `c`, schema `c.s`
/// owned by OWNER, and OWNER's managed volume `c.s.v`. Returns the volume's
/// storage location.
async fn setup() -> (RbacApp, String) {
    let rbac = RbacApp::new().await;
    let ok = |(s, b): (StatusCode, Value)| {
        assert_eq!(s, StatusCode::OK, "{b}");
        b
    };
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
    let owner = rbac.user_id(OWNER).await;
    rbac.authorizer
        .grant(owner, s.id, Privilege::Owner)
        .await
        .unwrap();
    // The usage the upstream model asks, as a deployment grants it.
    for sub in [OWNER, WRITER] {
        rbac.grant_usage(sub, "c", "s").await;
    }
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
    let vid = volume_id(&rbac).await;
    let writer = rbac.user_id(WRITER).await;
    for p in [Privilege::ReadVolume, Privilege::WriteVolume] {
        rbac.authorizer.grant(writer, vid, p).await.unwrap();
    }
    (rbac, location)
}

async fn volume_id(rbac: &RbacApp) -> uuid::Uuid {
    let s = schema::get_by_full_name(&rbac.pool, "c", "s")
        .await
        .unwrap();
    volume::get_by_schema_and_name(&rbac.pool, s.id, "v")
        .await
        .unwrap()
        .id
}

async fn register(rbac: &RbacApp, sub: &str, path: &str) -> (StatusCode, Value) {
    rbac.call(
        sub,
        "POST",
        &format!("{UC}/volumes/{VOL}/files"),
        Some(json!({"path": path})),
    )
    .await
}

async fn registered(rbac: &RbacApp, sub: &str, path: &str) -> Value {
    let (s, b) = register(rbac, sub, path).await;
    assert_eq!(s, StatusCode::OK, "{b}");
    b
}

/// Change grants on the file object at `path`, as `sub`.
async fn permissions(
    rbac: &RbacApp,
    sub: &str,
    path: &str,
    principal: &str,
    add: &[&str],
    remove: &[&str],
) -> (StatusCode, Value) {
    rbac.call(
        sub,
        "PATCH",
        &format!("{UC}/permissions/FILE/{VOL}/{path}"),
        Some(json!({"changes": [{"principal": principal, "add": add, "remove": remove}]})),
    )
    .await
}

/// Grant `add` on the file object at `path`, as OWNER; and the usage the
/// upstream model asks above it, as a deployment grants it.
async fn grant(rbac: &RbacApp, path: &str, principal: &str, add: &[&str]) {
    let (s, b) = permissions(rbac, OWNER, path, principal, add, &[]).await;
    assert_eq!(s, StatusCode::OK, "{b}");
    rbac.grant_usage(principal, "c", "s").await;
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

/// Authorization passed: tests have no STS, so an authorized request ends
/// here.
fn assert_authorized(r: &(StatusCode, Value)) {
    assert!(
        r.0 == StatusCode::NOT_IMPLEMENTED
            && r.1["message"] == "AWS credential vending not configured",
        "{} {}",
        r.0,
        r.1
    );
}

fn assert_forbidden(r: &(StatusCode, Value)) {
    assert_eq!(r.0, StatusCode::FORBIDDEN, "{}", r.1);
}

// ── Credentials for exactly the granted key ─────────────────────────────────

#[tokio::test]
async fn read_files_on_one_object_reads_that_key_only() {
    let (rbac, loc) = setup().await;
    registered(&rbac, OWNER, "a/one.txt").await;
    registered(&rbac, OWNER, "a/two.txt").await;
    grant(&rbac, "a/one.txt", GUEST, &["READ_FILES"]).await;

    let one = format!("{loc}/a/one.txt");
    assert_authorized(&path_creds(&rbac, GUEST, &one, "READ").await);
    assert_authorized(&path_creds(&rbac, GUEST, &one, "PATH_READ").await);
    // Hadoop's spelling of the same key.
    let s3a = one.replacen("s3://", "s3a://", 1);
    assert_authorized(&path_creds(&rbac, GUEST, &s3a, "READ").await);

    for url in [
        format!("{loc}/a/two.txt"),       // another registered key
        format!("{loc}/a/unregistered"),  // a key no object holds
        loc.clone(),                      // the volume root
        format!("{loc}/a"),               // a parent
        format!("{loc}/a/one.txt/"),      // the key as a prefix
        format!("{loc}/a/one.txt/child"), // below the key
        format!("{loc}/a/one.txt2"),      // a name prefix of another key
    ] {
        assert_forbidden(&path_creds(&rbac, GUEST, &url, "READ").await);
    }
    // The volume's own credentials need the volume's privilege.
    let vid = volume_id(&rbac).await;
    let (s, b) = rbac
        .call(
            GUEST,
            "POST",
            &format!("{UC}/temporary-volume-credentials"),
            Some(json!({"volume_id": vid, "operation": "READ_VOLUME"})),
        )
        .await;
    assert_eq!(s, StatusCode::FORBIDDEN, "{b}");
}

#[tokio::test]
async fn writing_needs_write_files_as_well_as_read_files() {
    let (rbac, loc) = setup().await;
    registered(&rbac, OWNER, "doc").await;
    let url = format!("{loc}/doc");

    grant(&rbac, "doc", GUEST, &["READ_FILES"]).await;
    let r = path_creds(&rbac, GUEST, &url, "READ_WRITE").await;
    assert_forbidden(&r);
    assert!(
        r.1["message"].as_str().unwrap().contains("WRITE_FILES"),
        "{}",
        r.1
    );
    assert_forbidden(&path_creds(&rbac, GUEST, &url, "PATH_READ_WRITE").await);

    grant(&rbac, "doc", GUEST, &["WRITE_FILES"]).await;
    assert_authorized(&path_creds(&rbac, GUEST, &url, "READ_WRITE").await);
    assert_authorized(&path_creds(&rbac, GUEST, &url, "PATH_READ_WRITE").await);
    // Never a table over a file object.
    assert_forbidden(&path_creds(&rbac, GUEST, &url, "PATH_CREATE_TABLE").await);

    // WRITE_FILES alone does not write either: write credentials also read.
    let (s, b) = permissions(&rbac, OWNER, "doc", GUEST, &[], &["READ_FILES"]).await;
    assert_eq!(s, StatusCode::OK, "{b}");
    assert_forbidden(&path_creds(&rbac, GUEST, &url, "READ_WRITE").await);
    assert_forbidden(&path_creds(&rbac, GUEST, &url, "READ").await);
}

/// The operation of the last credential request that passed authorization.
fn last_vended(rbac: &RbacApp, url: &str) -> CredentialOperation {
    let ctx = rbac.vendor.seen().pop().expect("nothing vended");
    assert_eq!(ctx.locations, [url.to_string()]);
    ctx.operation
}

#[tokio::test]
async fn a_file_object_grant_vends_versions_and_never_a_delete() {
    let (rbac, loc) = setup().await;
    registered(&rbac, OWNER, "doc").await;
    grant(&rbac, "doc", GUEST, &["READ_FILES"]).await;
    let url = format!("{loc}/doc");

    assert_authorized(&path_creds(&rbac, GUEST, &url, "READ").await);
    assert_eq!(last_vended(&rbac, &url), CredentialOperation::ReadVersions);

    grant(&rbac, "doc", GUEST, &["WRITE_FILES"]).await;
    for op in ["READ_WRITE", "PATH_READ_WRITE"] {
        assert_authorized(&path_creds(&rbac, GUEST, &url, op).await);
        assert_eq!(last_vended(&rbac, &url), CredentialOperation::WriteVersions);
    }

    // The same key through the volume privilege: the volume's sets, which
    // delete (for purges and the volume owner's cleanup).
    assert_authorized(&path_creds(&rbac, WRITER, &url, "READ_WRITE").await);
    assert_eq!(last_vended(&rbac, &url), CredentialOperation::ReadWrite);
    assert_authorized(&path_creds(&rbac, OWNER, &url, "READ").await);
    assert_eq!(last_vended(&rbac, &url), CredentialOperation::Read);
}

#[tokio::test]
async fn volume_privileges_still_cover_every_key() {
    let (rbac, loc) = setup().await;
    // Registered or not: the volume privilege decides, as before.
    registered(&rbac, OWNER, "doc").await;
    for key in ["doc", "other"] {
        let url = format!("{loc}/{key}");
        assert_authorized(&path_creds(&rbac, WRITER, &url, "READ_WRITE").await);
        assert_authorized(&path_creds(&rbac, OWNER, &url, "READ_WRITE").await);
    }
}

// ── Who registers, who owns, who grants ─────────────────────────────────────

#[tokio::test]
async fn registering_needs_write_access_to_the_volume_and_the_creator_owns_it() {
    let (rbac, _) = setup().await;
    registered(&rbac, OWNER, "doc").await;
    grant(&rbac, "doc", GUEST, &["READ_FILES", "WRITE_FILES"]).await;
    // Grants on one object don't let GUEST add keys to the volume.
    assert_forbidden(&register(&rbac, GUEST, "new").await);
    // READ_VOLUME alone isn't write access.
    let vid = volume_id(&rbac).await;
    let reader = rbac.user_id("reader").await;
    rbac.authorizer
        .grant(reader, vid, Privilege::ReadVolume)
        .await
        .unwrap();
    assert_forbidden(&register(&rbac, "reader", "new").await);

    let b = registered(&rbac, WRITER, "w.txt").await;
    assert_eq!(b["owner"], json!(WRITER), "{b}");
    assert_eq!(b["created_by"], json!(WRITER), "{b}");
    assert_eq!(b["full_name"], json!(format!("{VOL}/w.txt")), "{b}");
    let (s, p) = rbac
        .call(
            OWNER,
            "GET",
            &format!("{UC}/permissions/FILE/{VOL}/w.txt"),
            None,
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{p}");
    assert_eq!(
        p["privilege_assignments"],
        json!([{"principal": WRITER, "privileges": ["OWNER"]}]),
        "{p}"
    );
    // A path is registered once.
    let (_, b) = register(&rbac, OWNER, "w.txt").await;
    assert_eq!(b["error_code"], json!("RESOURCE_ALREADY_EXISTS"), "{b}");
}

#[tokio::test]
async fn the_volume_owner_grants_and_revokes_on_objects_others_registered() {
    let (rbac, loc) = setup().await;
    registered(&rbac, WRITER, "w.txt").await;
    let url = format!("{loc}/w.txt");

    // OWNER of the volume (inherited onto the object) grants on WRITER's object.
    grant(&rbac, "w.txt", GUEST, &["READ_FILES"]).await;
    assert_authorized(&path_creds(&rbac, GUEST, &url, "READ").await);

    let (s, b) = permissions(&rbac, OWNER, "w.txt", GUEST, &[], &["READ_FILES"]).await;
    assert_eq!(s, StatusCode::OK, "{b}");
    // The very next request is refused.
    assert_forbidden(&path_creds(&rbac, GUEST, &url, "READ").await);

    // A guest can't grant on it, nor make themselves owner.
    grant(&rbac, "w.txt", GUEST, &["READ_FILES"]).await;
    let (s, _) = permissions(&rbac, GUEST, "w.txt", "other", &["READ_FILES"], &[]).await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    let (s, _) = permissions(&rbac, GUEST, "w.txt", GUEST, &["OWNER"], &[]).await;
    assert_eq!(s, StatusCode::FORBIDDEN);
}

/// A creator registers in their own volume and hands control of the object to
/// another principal with an OWNER grant, through `PATCH /permissions`. That
/// principal then manages it like their own: here, revoking a third
/// principal's READ_FILES. Their ownership reaches that one key, not the
/// volume.
#[tokio::test]
async fn an_owner_grant_hands_control_of_an_object_to_another_principal() {
    const CONTROLLER: &str = "controller";
    let (rbac, loc) = setup().await;
    registered(&rbac, OWNER, "c.txt").await;
    grant(&rbac, "c.txt", GUEST, &["READ_FILES"]).await;
    let url = format!("{loc}/c.txt");
    assert_authorized(&path_creds(&rbac, GUEST, &url, "READ").await);

    // Before the grant, CONTROLLER can't touch GUEST's grant.
    let (s, _) = permissions(&rbac, CONTROLLER, "c.txt", GUEST, &[], &["READ_FILES"]).await;
    assert_eq!(s, StatusCode::FORBIDDEN);

    grant(&rbac, "c.txt", CONTROLLER, &["OWNER"]).await;
    let (s, b) = permissions(&rbac, CONTROLLER, "c.txt", GUEST, &[], &["READ_FILES"]).await;
    assert_eq!(s, StatusCode::OK, "{b}");
    assert_forbidden(&path_creds(&rbac, GUEST, &url, "READ").await);

    // CONTROLLER grants and reads the key as its owner...
    let (s, b) = permissions(&rbac, CONTROLLER, "c.txt", "reader", &["READ_FILES"], &[]).await;
    assert_eq!(s, StatusCode::OK, "{b}");
    rbac.grant_usage("reader", "c", "s").await;
    assert_authorized(&path_creds(&rbac, "reader", &url, "READ").await);
    assert_authorized(&path_creds(&rbac, CONTROLLER, &url, "READ_WRITE").await);
    // ...but owns only that key: not another key, nor the right to register.
    let other = format!("{loc}/other");
    assert_forbidden(&path_creds(&rbac, CONTROLLER, &other, "READ").await);
    assert_forbidden(&register(&rbac, CONTROLLER, "mine").await);
}

// ── Seeing file objects ─────────────────────────────────────────────────────

#[tokio::test]
async fn a_guest_sees_only_the_objects_granted_to_them() {
    let (rbac, _) = setup().await;
    registered(&rbac, OWNER, "a").await;
    registered(&rbac, OWNER, "b").await;
    grant(&rbac, "b", GUEST, &["READ_FILES"]).await;

    let list = |sub: &'static str| {
        let rbac = &rbac;
        async move {
            let (s, b) = rbac
                .call(sub, "GET", &format!("{UC}/volumes/{VOL}/files"), None)
                .await;
            assert_eq!(s, StatusCode::OK, "{b}");
            b["files"]
                .as_array()
                .unwrap()
                .iter()
                .map(|f| f["path"].as_str().unwrap().to_string())
                .collect::<Vec<_>>()
        }
    };
    assert_eq!(list(GUEST).await, ["b"]);
    assert_eq!(list(OWNER).await, ["a", "b"]);
    // A volume reader reads every key anyway, so sees every object.
    assert_eq!(list(WRITER).await, ["a", "b"]);
    assert!(list("stranger").await.is_empty());

    let get = |sub: &'static str, path: &'static str| {
        let rbac = &rbac;
        async move {
            rbac.call(
                sub,
                "GET",
                &format!("{UC}/volumes/{VOL}/files/{path}"),
                None,
            )
            .await
        }
    };
    let (s, b) = get(GUEST, "b").await;
    assert_eq!(s, StatusCode::OK, "{b}");
    assert_eq!(b["path"], json!("b"), "{b}");
    assert_eq!(get(GUEST, "a").await.0, StatusCode::FORBIDDEN);
    // Whether a path is registered is no business of a stranger.
    assert_eq!(get(GUEST, "nope").await.0, StatusCode::FORBIDDEN);
    assert_eq!(get(WRITER, "nope").await.0, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn list_pages_by_path() {
    let (rbac, _) = setup().await;
    for p in ["c", "a", "b"] {
        registered(&rbac, OWNER, p).await;
    }
    let page = |token: Option<String>| {
        let rbac = &rbac;
        async move {
            let q = token.map_or(String::new(), |t| format!("&page_token={t}"));
            let (s, b) = rbac
                .call(
                    OWNER,
                    "GET",
                    &format!("{UC}/volumes/{VOL}/files?max_results=2{q}"),
                    None,
                )
                .await;
            assert_eq!(s, StatusCode::OK, "{b}");
            b
        }
    };
    let first = page(None).await;
    assert_eq!(first["files"].as_array().unwrap().len(), 2);
    assert_eq!(first["files"][0]["path"], json!("a"));
    let token = first["next_page_token"].as_str().unwrap().to_string();
    let second = page(Some(token)).await;
    assert_eq!(second["files"][0]["path"], json!("c"), "{second}");
    assert!(second.get("next_page_token").is_none(), "{second}");
}

// ── Validation ──────────────────────────────────────────────────────────────

#[tokio::test]
async fn a_path_must_be_one_exact_key_inside_the_volume() {
    let (rbac, _) = setup().await;
    for bad in [
        "",
        "/a",
        "a/",
        "a//b",
        "../x",
        "a/../../x",
        "./a",
        "a/*",
        "a/$x",
        "a%2Fb",
        "a?b",
        "a#b",
        "a\\b",
        "a\nb",
    ] {
        let (s, b) = register(&rbac, OWNER, bad).await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "{bad:?}: {b}");
    }
    let long = "x".repeat(4096);
    let (s, b) = register(&rbac, OWNER, &long).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{b}");
    assert!(
        volume_file::list(&rbac.pool, volume_id(&rbac).await, None, 10)
            .await
            .unwrap()
            .0
            .is_empty()
    );
}

// ── Cleanup ─────────────────────────────────────────────────────────────────

#[tokio::test]
async fn unregistering_removes_the_object_and_its_grants() {
    let (rbac, loc) = setup().await;
    let f = registered(&rbac, WRITER, "w.txt").await;
    let id: uuid::Uuid = f["file_id"].as_str().unwrap().parse().unwrap();
    grant(&rbac, "w.txt", GUEST, &["READ_FILES"]).await;

    // A guest can't unregister it.
    let path = format!("{UC}/volumes/{VOL}/files/w.txt");
    let (s, _) = rbac.call(GUEST, "DELETE", &path, None).await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    // The volume owner can.
    let (s, b) = rbac.call(OWNER, "DELETE", &path, None).await;
    assert_eq!(s, StatusCode::OK, "{b}");

    assert!(rbac
        .authorizer
        .list_grants_on_resource(id)
        .await
        .unwrap()
        .is_empty());
    assert_forbidden(&path_creds(&rbac, GUEST, &format!("{loc}/w.txt"), "READ").await);
    // Registering the path again starts with no grants.
    registered(&rbac, OWNER, "w.txt").await;
    assert_forbidden(&path_creds(&rbac, GUEST, &format!("{loc}/w.txt"), "READ").await);
}

/// File objects registered in `c.s.v`, with a grant on each; returns their ids.
async fn files_with_grants(rbac: &RbacApp) -> Vec<uuid::Uuid> {
    let mut ids = Vec::new();
    for p in ["x", "y/z"] {
        let f = registered(rbac, OWNER, p).await;
        grant(rbac, p, GUEST, &["READ_FILES"]).await;
        ids.push(f["file_id"].as_str().unwrap().parse().unwrap());
    }
    ids
}

async fn assert_gone(rbac: &RbacApp, vid: uuid::Uuid, ids: &[uuid::Uuid]) {
    assert!(volume_file::list(&rbac.pool, vid, None, 10)
        .await
        .unwrap()
        .0
        .is_empty());
    for id in ids {
        assert!(
            rbac.authorizer
                .list_grants_on_resource(*id)
                .await
                .unwrap()
                .is_empty(),
            "grants left on {id}"
        );
    }
}

#[tokio::test]
async fn deleting_the_volume_removes_its_file_objects() {
    let (rbac, _) = setup().await;
    let vid = volume_id(&rbac).await;
    let ids = files_with_grants(&rbac).await;
    let (s, b) = rbac
        .call(OWNER, "DELETE", &format!("{UC}/volumes/{VOL}"), None)
        .await;
    assert_eq!(s, StatusCode::OK, "{b}");
    assert_gone(&rbac, vid, &ids).await;
}

#[tokio::test]
async fn force_deleting_the_schema_removes_its_file_objects() {
    let (rbac, _) = setup().await;
    let vid = volume_id(&rbac).await;
    let ids = files_with_grants(&rbac).await;
    let s = delete_bearer(&rbac, OWNER, &format!("{UC}/schemas/c.s?force=true")).await;
    assert_eq!(s, StatusCode::OK);
    assert_gone(&rbac, vid, &ids).await;
}

#[tokio::test]
async fn force_deleting_the_catalog_removes_its_file_objects() {
    let (rbac, _) = setup().await;
    let vid = volume_id(&rbac).await;
    let ids = files_with_grants(&rbac).await;
    let s = delete_bearer(&rbac, ADMIN, &format!("{UC}/catalogs/c?force=true")).await;
    assert_eq!(s, StatusCode::OK);
    assert_gone(&rbac, vid, &ids).await;
}

async fn delete_bearer(rbac: &RbacApp, sub: &str, uri: &str) -> StatusCode {
    rbac.call(sub, "DELETE", uri, None).await.0
}
