// Tests panic on purpose: unwrap/expect/indexing are the idiom for
// asserting, and a failed assertion should abort the test.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

//! The audit record: a vend, a grant change and a refusal each leave one
//! record naming the caller, the object, the result and a request id; an
//! ordinary read leaves none.

mod common;
use axum::http::StatusCode;
use common::*;
use serde_json::{json, Value};

const STRANGER: &str = "stranger";
const GRANTEE: &str = "alice";

async fn setup() -> RbacApp {
    let rbac = RbacApp::new().await;
    for (uri, body) in [
        (
            "credentials",
            json!({"name": "cred", "purpose": "AWS_IAM_ROLE",
                   "aws_iam_role": {"role_arn": "arn:aws:iam::1:role/r"}}),
        ),
        (
            "external-locations",
            json!({"name": "root", "url": "s3://bkt/", "credential_name": "cred"}),
        ),
    ] {
        let (s, b) = rbac
            .call(ADMIN, "POST", &format!("{UC}/{uri}"), Some(body))
            .await;
        assert_eq!(s, StatusCode::OK, "{b}");
    }
    rbac
}

fn events(rbac: &RbacApp, action: &str) -> Vec<Value> {
    rbac.audit
        .events()
        .into_iter()
        .filter(|e| e["action"] == action)
        .collect()
}

#[tokio::test]
async fn a_vend_leaves_one_record_with_the_path_and_what_was_asked() {
    let rbac = setup().await;
    // A local location: vended with no STS, so the request succeeds.
    let (s, b) = rbac
        .call(
            ADMIN,
            "POST",
            &format!("{UC}/external-locations"),
            Some(json!({"name": "local", "url": "file:///data/", "credential_name": "cred"})),
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{b}");
    let (s, b) = rbac
        .call(
            ADMIN,
            "POST",
            &format!("{UC}/temporary-path-credentials"),
            Some(json!({"url": "file:///data/y.txt", "operation": "PATH_READ"})),
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{b}");

    let e = events(&rbac, "credentials.vend");
    assert_eq!(e.len(), 1, "{e:?}");
    assert_eq!(e[0]["actor"], ADMIN);
    assert_eq!(e[0]["result"], "ok");
    assert_eq!(e[0]["object"], "path:file:///data/y.txt");
    assert_eq!(e[0]["path"], "file:///data/y.txt");
    assert_eq!(e[0]["privileges"], "PATH_READ");
    assert_eq!(e[0]["event"], "audit");
    assert!(e[0]["request_id"].as_str().is_some_and(|r| !r.is_empty()));
    assert!(e[0]["time"].as_str().is_some());
}

#[tokio::test]
async fn a_vend_that_gave_nothing_names_no_path() {
    let rbac = setup().await;
    // Authorized, then the test vendor has no STS: 501, no credentials given.
    let (s, b) = rbac
        .call(
            ADMIN,
            "POST",
            &format!("{UC}/temporary-path-credentials"),
            Some(json!({"url": "s3://bkt/x/y.txt", "operation": "PATH_READ"})),
        )
        .await;
    assert_eq!(s, StatusCode::NOT_IMPLEMENTED, "{b}");
    let e = events(&rbac, "credentials.vend");
    assert_eq!(e.len(), 1, "{e:?}");
    assert_eq!(e[0]["result"], "error");
    assert!(e[0].get("path").is_none(), "{e:?}");
}

#[tokio::test]
async fn a_grant_change_leaves_one_record_naming_who_got_what() {
    let rbac = setup().await;
    let (s, b) = rbac
        .call(
            ADMIN,
            "PATCH",
            &format!("{UC}/permissions/EXTERNAL_LOCATION/root"),
            Some(json!({"changes": [{"principal": GRANTEE, "add": ["READ_FILES"], "remove": []}]})),
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{b}");

    let e = events(&rbac, "grants.update");
    assert_eq!(e.len(), 1, "{e:?}");
    assert_eq!(e[0]["actor"], ADMIN);
    assert_eq!(e[0]["result"], "ok");
    // The same `type:id` form a vend records, with the name beside it.
    assert!(
        e[0]["object"]
            .as_str()
            .unwrap()
            .starts_with("external_location:"),
        "{e:?}"
    );
    assert_eq!(e[0]["name"], "root");
    assert_eq!(
        e[0]["changes"],
        json!([{"principal": GRANTEE, "add": ["READ_FILES"], "remove": []}])
    );
}

#[tokio::test]
async fn a_refused_vend_and_a_refused_grant_each_leave_a_denied_record() {
    let rbac = setup().await;
    let (s, _) = rbac
        .call(
            STRANGER,
            "POST",
            &format!("{UC}/temporary-path-credentials"),
            Some(json!({"url": "s3://bkt/x/y.txt", "operation": "PATH_READ_WRITE"})),
        )
        .await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    let (s, _) = rbac
        .call(
            STRANGER,
            "PATCH",
            &format!("{UC}/permissions/EXTERNAL_LOCATION/root"),
            Some(
                json!({"changes": [{"principal": STRANGER, "add": ["READ_FILES"], "remove": []}]}),
            ),
        )
        .await;
    assert_eq!(s, StatusCode::FORBIDDEN);

    let vend = events(&rbac, "credentials.vend");
    assert_eq!(vend.len(), 1, "{vend:?}");
    assert_eq!(vend[0]["actor"], STRANGER);
    assert_eq!(vend[0]["result"], "denied");
    assert_eq!(
        vend[0]["object"], "path:s3://bkt/x/y.txt",
        "a refusal names its object"
    );
    assert_eq!(vend[0]["privileges"], "PATH_READ_WRITE");
    assert!(vend[0].get("path").is_none(), "nothing was vended");

    let grant = events(&rbac, "grants.update");
    assert_eq!(grant.len(), 1, "{grant:?}");
    assert_eq!(grant[0]["actor"], STRANGER);
    assert_eq!(grant[0]["result"], "denied");
}

#[tokio::test]
async fn another_refused_request_is_recorded_and_an_ordinary_read_is_not() {
    let rbac = setup().await;
    let (s, _) = rbac
        .call(ADMIN, "GET", &format!("{UC}/credentials"), None)
        .await;
    assert_eq!(s, StatusCode::OK);
    assert!(
        rbac.audit.events().is_empty(),
        "setup and an ordinary read leave no record: {:?}",
        rbac.audit.events()
    );
    let (s, _) = rbac
        .call(STRANGER, "DELETE", &format!("{UC}/credentials/cred"), None)
        .await;
    assert!(
        s == StatusCode::FORBIDDEN || s == StatusCode::UNAUTHORIZED,
        "{s}"
    );
    let e = events(&rbac, "request");
    assert_eq!(e.len(), 1, "{e:?}");
    assert_eq!(e[0]["actor"], STRANGER);
    assert_eq!(e[0]["method"], "DELETE");
    assert_eq!(e[0]["result"], "denied");
    assert_eq!(rbac.audit.events().len(), 1);
}

#[tokio::test]
async fn reading_a_catalog_named_like_a_vend_route_leaves_no_record() {
    let rbac = setup().await;
    let (s, b) = rbac
        .call(
            ADMIN,
            "POST",
            &format!("{UC}/catalogs"),
            Some(json!({"name": "temporary-x-credentials", "storage_root": "s3://bkt/t/"})),
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{b}");
    let (s, _) = rbac
        .call(
            ADMIN,
            "GET",
            &format!("{UC}/catalogs/temporary-x-credentials"),
            None,
        )
        .await;
    assert_eq!(s, StatusCode::OK);
    assert!(rbac.audit.events().is_empty(), "{:?}", rbac.audit.events());
}

#[tokio::test]
async fn the_delta_credentials_routes_name_their_object_and_path() {
    let rbac = setup().await;
    let (s, b) = rbac
        .call(
            ADMIN,
            "POST",
            &format!("{UC}/external-locations"),
            Some(json!({"name": "local", "url": "file:///data/", "credential_name": "cred"})),
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{b}");
    let (s, b) = rbac
        .call(
            ADMIN,
            "GET",
            &format!(
                "{DELTA}/temporary-path-credentials?location=file:///data/y.txt&operation=READ"
            ),
            None,
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{b}");
    let e = events(&rbac, "credentials.vend");
    assert_eq!(e.len(), 1, "{e:?}");
    assert_eq!(e[0]["object"], "path:file:///data/y.txt");
    assert_eq!(e[0]["path"], "file:///data/y.txt");
    assert_eq!(e[0]["privileges"], "READ");
}

#[tokio::test]
async fn a_grant_that_changes_nothing_leaves_no_record() {
    let rbac = setup().await;
    let url = format!("{UC}/permissions/EXTERNAL_LOCATION/root");
    let grant = |add: Value, remove: Value| json!({"changes": [{"principal": GRANTEE, "add": add, "remove": remove}]});

    // The first grant is a change: one record.
    let (s, b) = rbac
        .call(
            ADMIN,
            "PATCH",
            &url,
            Some(grant(json!(["READ_FILES"]), json!([]))),
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{b}");
    assert_eq!(events(&rbac, "grants.update").len(), 1);

    // The same grant again, and taking away what is not held, change nothing:
    // still one record, and both calls succeeded.
    for body in [
        grant(json!(["READ_FILES"]), json!([])),
        grant(json!([]), json!(["WRITE_FILES"])),
    ] {
        let (s, b) = rbac.call(ADMIN, "PATCH", &url, Some(body)).await;
        assert_eq!(s, StatusCode::OK, "{b}");
    }
    assert_eq!(events(&rbac, "grants.update").len(), 1);

    // One new privilege among held ones is a change; so is a real revoke.
    let (s, b) = rbac
        .call(
            ADMIN,
            "PATCH",
            &url,
            Some(grant(json!(["READ_FILES", "WRITE_FILES"]), json!([]))),
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{b}");
    assert_eq!(events(&rbac, "grants.update").len(), 2);
    let (s, b) = rbac
        .call(
            ADMIN,
            "PATCH",
            &url,
            Some(grant(json!([]), json!(["WRITE_FILES"]))),
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{b}");
    let e = events(&rbac, "grants.update");
    assert_eq!(e.len(), 3, "{e:?}");
    assert_eq!(e[2]["changed"], true);
}
