// Tests panic on purpose: unwrap/expect/indexing are the idiom for
// asserting, and a failed assertion should abort the test.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;
use axum::http::StatusCode;
use common::*;
use serde_json::{json, Value};
use tower::ServiceExt;

async fn setup(app: &axum::Router) {
    post(app, &format!("{UC}/catalogs"), json!({"name":"d_cat"})).await;
    post(
        app,
        &format!("{UC}/schemas"),
        json!({"name":"d_sch","catalog_name":"d_cat"}),
    )
    .await;
}

fn delta_tables(name: &str) -> String {
    format!("{DELTA}/catalogs/d_cat/schemas/d_sch/tables/{}", name)
}

fn tables_path() -> String {
    format!("{DELTA}/catalogs/d_cat/schemas/d_sch/tables")
}

async fn head(app: &axum::Router, uri: &str) -> StatusCode {
    let req = axum::http::Request::builder()
        .method("HEAD")
        .uri(uri)
        .body(axum::body::Body::empty())
        .unwrap();
    app.clone().oneshot(req).await.unwrap().status()
}

fn schema() -> Value {
    json!({"type": "struct", "fields": [
        {"name": "id", "type": "long", "nullable": false, "metadata": {}},
        {"name": "region", "type": "string", "nullable": true, "metadata": {}},
        {"name": "price", "type": "decimal(10,2)", "nullable": true, "metadata": {}}]})
}

fn commit(version: i64, file: &str) -> Value {
    json!({"action": "add-commit", "commit": {"version": version, "timestamp": 1000 + version,
        "file-name": file, "file-size": 100, "file-modification-timestamp": 1000 + version}})
}

/// An external table, created as Spark does.
async fn external(app: &axum::Router, name: &str) -> Value {
    let (s, body) = post(
        app,
        &tables_path(),
        json!({"name": name, "location": format!("s3://b/{name}"), "table-type": "EXTERNAL",
               "columns": schema(), "partition-columns": ["region"],
               "protocol": {"min-reader-version": 1, "min-writer-version": 2},
               "properties": {"owner": "me"}, "last-commit-timestamp-ms": 1000}),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{body}");
    body
}

fn managed_body(name: &str, staged: &Value) -> Value {
    let id = staged["table-id"].as_str().unwrap();
    let mut props = serde_json::Map::new();
    for (k, v) in staged["required-properties"].as_object().unwrap() {
        props.insert(k.clone(), v.clone());
    }
    json!({"name": name, "location": staged["location"], "table-type": "MANAGED",
           "columns": schema(), "partition-columns": ["region"],
           "protocol": staged["required-protocol"],
           "properties": props, "last-commit-timestamp-ms": 1000, "comment": id})
}

async fn staging(app: &axum::Router, name: &str) -> Value {
    let (s, body) = post(
        app,
        &format!("{DELTA}/catalogs/d_cat/schemas/d_sch/staging-tables"),
        json!({"name": name}),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{body}");
    body
}

/// A managed table, created from its staging table.
async fn managed(app: &axum::Router, name: &str) -> Value {
    let staged = staging(app, name).await;
    let (s, body) = post(app, &tables_path(), managed_body(name, &staged)).await;
    assert_eq!(s, StatusCode::OK, "{body}");
    body
}

#[tokio::test]
async fn delta_config_lists_the_endpoints_for_the_catalog() {
    let (app, _) = build_test_app().await;
    setup(&app).await;
    let (s, body) = get(
        &app,
        &format!("{DELTA}/config?catalog=d_cat&protocol-versions=1.0"),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(body["protocol-version"], "1.0");
    let endpoints = body["endpoints"].as_array().unwrap();
    assert!(endpoints
        .iter()
        .any(|e| e == "POST /v1/catalogs/d_cat/schemas/{schema}/tables"));
    let (s, _) = get(&app, &format!("{DELTA}/config")).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "no catalog");
    let (s, _) = get(&app, &format!("{DELTA}/config?catalog=nope")).await;
    assert_eq!(s, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn delta_external_table_round_trips_its_schema_and_properties() {
    let (app, _) = build_test_app().await;
    setup(&app).await;
    let created = external(&app, "dt1").await;
    let uuid = created["metadata"]["table-uuid"]
        .as_str()
        .unwrap()
        .to_string();

    let (s, loaded) = get(&app, &delta_tables("dt1")).await;
    assert_eq!(s, StatusCode::OK);
    let m = &loaded["metadata"];
    assert_eq!(m["table-uuid"].as_str().unwrap(), uuid);
    assert_eq!(m["table-type"], "EXTERNAL");
    assert_eq!(m["columns"], schema());
    assert_eq!(m["partition-columns"], json!(["region"]));
    assert_eq!(m["properties"]["owner"], "me");
    assert_eq!(m["properties"]["delta.minReaderVersion"], "1");
    assert_eq!(m["last-commit-version"], 0);
    assert_eq!(m["last-commit-timestamp-ms"], 1000);
    assert_eq!(loaded["latest-table-version"], 0);
    assert!(
        loaded.get("commits").is_none(),
        "an external table has no commits here"
    );
}

#[tokio::test]
async fn delta_create_table_requires_what_the_spec_requires() {
    let (app, _) = build_test_app().await;
    setup(&app).await;
    let full = json!({"name": "req_t", "location": "s3://b/req", "table-type": "EXTERNAL",
        "columns": schema(), "protocol": {"min-reader-version": 1, "min-writer-version": 2},
        "last-commit-timestamp-ms": 1});
    for missing in [
        "location",
        "table-type",
        "columns",
        "protocol",
        "last-commit-timestamp-ms",
    ] {
        let mut body = full.clone();
        body.as_object_mut().unwrap().remove(missing);
        let (s, b) = post(&app, &tables_path(), body).await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "without {missing}: {b}");
    }
    let mut bad = full.clone();
    bad["partition-columns"] = json!(["nope"]);
    let (s, _) = post(&app, &tables_path(), bad).await;
    assert_eq!(
        s,
        StatusCode::BAD_REQUEST,
        "partition column not in the schema"
    );
    let (s, _) = post(&app, &tables_path(), full).await;
    assert_eq!(s, StatusCode::OK);
}

#[tokio::test]
async fn delta_staging_table_names_what_a_managed_table_must_declare() {
    let (app, _) = build_test_app().await;
    setup(&app).await;
    let staged = staging(&app, "stg").await;
    assert_eq!(staged["table-type"], "MANAGED");
    assert!(staged["location"].as_str().is_some());
    let p = &staged["required-protocol"];
    assert_eq!(p["min-reader-version"], 3);
    assert_eq!(p["min-writer-version"], 7);
    assert!(p["reader-features"]
        .as_array()
        .unwrap()
        .contains(&json!("catalogManaged")));
    assert!(p["writer-features"]
        .as_array()
        .unwrap()
        .contains(&json!("inCommitTimestamp")));
    assert_eq!(
        staged["required-properties"]["delta.checkpointPolicy"],
        "v2"
    );
    assert_eq!(
        staged["required-properties"]["io.unitycatalog.tableId"],
        staged["table-id"]
    );
    assert!(staged["suggested-properties"].is_object());
    assert!(staged["suggested-protocol"]["writer-features"].is_array());
}

#[tokio::test]
async fn delta_managed_table_is_created_from_its_staging_table_once() {
    let (app, _) = build_test_app().await;
    setup(&app).await;
    let staged = staging(&app, "m1").await;
    let id = staged["table-id"].as_str().unwrap().to_string();
    let (s, body) = post(&app, &tables_path(), managed_body("m1", &staged)).await;
    assert_eq!(s, StatusCode::OK, "{body}");
    assert_eq!(
        body["metadata"]["table-uuid"].as_str().unwrap(),
        id,
        "the table takes the staging id"
    );
    assert_eq!(body["metadata"]["location"], staged["location"]);
    assert_eq!(
        body["metadata"]["properties"]["delta.feature.catalogManaged"],
        "supported"
    );
    assert_eq!(body["commits"], json!([]));
    assert_eq!(body["latest-table-version"], 0);

    let (s, _) = post(&app, &tables_path(), managed_body("m2", &staged)).await;
    assert_ne!(s, StatusCode::OK, "a staging table commits once");
}

#[tokio::test]
async fn a_staging_table_becomes_a_table_only_in_its_own_schema() {
    let (app, _) = build_test_app().await;
    setup(&app).await;
    post(
        &app,
        &format!("{UC}/schemas"),
        json!({"name":"other","catalog_name":"d_cat"}),
    )
    .await;
    let staged = staging(&app, "m").await;

    let other = format!("{DELTA}/catalogs/d_cat/schemas/other/tables");
    let (s, b) = post(&app, &other, managed_body("m", &staged)).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{b}");
    // The catalog API's managed create claims the same way.
    let (s, b) = post(
        &app,
        &format!("{UC}/tables"),
        json!({"name":"m","catalog_name":"d_cat","schema_name":"other","table_type":"MANAGED",
               "data_source_format":"DELTA","storage_location": staged["location"]}),
    )
    .await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{b}");

    let (s, b) = post(&app, &tables_path(), managed_body("m", &staged)).await;
    assert_eq!(s, StatusCode::OK, "nothing was spent: {b}");
}

#[tokio::test]
async fn staging_credentials_end_when_the_table_is_committed() {
    let (app, _) = build_test_app().await;
    setup(&app).await;
    let staged = staging(&app, "m").await;
    let creds = format!(
        "{DELTA}/staging-tables/{}/credentials",
        staged["table-id"].as_str().unwrap()
    );
    let (s, b) = get(&app, &creds).await;
    assert_eq!(s, StatusCode::OK, "{b}");

    let (s, _) = post(&app, &tables_path(), managed_body("m", &staged)).await;
    assert_eq!(s, StatusCode::OK);
    let (s, b) = get(&app, &creds).await;
    assert_ne!(s, StatusCode::OK, "{b}");
    assert!(b.to_string().contains("committed"), "{b}");
}

#[tokio::test]
async fn a_taken_name_does_not_spend_the_staging_table() {
    let (app, _) = build_test_app().await;
    setup(&app).await;
    external(&app, "taken").await;
    let staged = staging(&app, "taken").await;

    let (s, b) = post(&app, &tables_path(), managed_body("taken", &staged)).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{b}");
    assert_eq!(b["error_code"], "TABLE_ALREADY_EXISTS");
    let (s, b) = post(&app, &tables_path(), managed_body("free", &staged)).await;
    assert_eq!(s, StatusCode::OK, "{b}");
}

#[tokio::test]
async fn delta_managed_create_refuses_a_table_that_breaks_the_contract() {
    let (app, _) = build_test_app().await;
    setup(&app).await;
    let staged = staging(&app, "bad").await;

    let mut no_feature = managed_body("bad", &staged);
    no_feature["protocol"]["writer-features"] = json!(["catalogManaged"]);
    let (s, _) = post(&app, &tables_path(), no_feature).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "a missing required feature");

    let mut old = managed_body("bad", &staged);
    old["protocol"]["min-writer-version"] = json!(5);
    let (s, _) = post(&app, &tables_path(), old).await;
    assert_eq!(
        s,
        StatusCode::BAD_REQUEST,
        "a protocol version below the required"
    );

    let mut prop = managed_body("bad", &staged);
    prop["properties"]["delta.checkpointPolicy"] = json!("classic");
    let (s, _) = post(&app, &tables_path(), prop).await;
    assert_eq!(
        s,
        StatusCode::BAD_REQUEST,
        "a required property with another value"
    );

    let mut other_id = managed_body("bad", &staged);
    other_id["properties"]["io.unitycatalog.tableId"] = json!(uuid::Uuid::now_v7().to_string());
    let (s, _) = post(&app, &tables_path(), other_id).await;
    assert_eq!(
        s,
        StatusCode::BAD_REQUEST,
        "a table id that isn't the staging table's"
    );

    let mut elsewhere = managed_body("bad", &staged);
    elsewhere["location"] = json!("s3://b/not-staged");
    let (s, _) = post(&app, &tables_path(), elsewhere).await;
    assert_eq!(
        s,
        StatusCode::NOT_FOUND,
        "a location no staging table holds"
    );

    // Refused requests spent nothing: the staging table still works.
    let (s, b) = post(&app, &tables_path(), managed_body("bad", &staged)).await;
    assert_eq!(s, StatusCode::OK, "{b}");
}

#[tokio::test]
async fn delta_add_commit_increments_version_and_lists_the_unbackfilled() {
    let (app, _) = build_test_app().await;
    setup(&app).await;
    managed(&app, "commit_t").await;

    let (s, r1) = post(
        &app,
        &delta_tables("commit_t"),
        json!({"updates": [commit(1, "0001.json")]}),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{r1}");
    assert_eq!(r1["latest-table-version"], 1);
    let (_, r2) = post(
        &app,
        &delta_tables("commit_t"),
        json!({"updates": [commit(2, "0002.json")]}),
    )
    .await;
    assert_eq!(r2["latest-table-version"], 2);
    let files: Vec<&str> = r2["commits"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| c["file-name"].as_str().unwrap())
        .collect();
    assert_eq!(files, ["0002.json", "0001.json"], "newest first");

    let (s, r3) = post(
        &app,
        &delta_tables("commit_t"),
        json!({"updates": [{"action": "set-latest-backfilled-version", "latest-published-version": 2}]}),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{r3}");
    assert_eq!(r3["commits"], json!([]), "everything is backfilled");
    assert_eq!(r3["latest-table-version"], 2);
}

#[tokio::test]
async fn delta_commit_rules() {
    let (app, _) = build_test_app().await;
    setup(&app).await;
    managed(&app, "rules_t").await;
    let t = delta_tables("rules_t");
    let (s, _) = post(&app, &t, json!({"updates": [commit(1, "0001.json")]})).await;
    assert_eq!(s, StatusCode::OK);

    // The same commit again is a no-op, whatever else the request carried.
    let (s, r) = post(
        &app,
        &t,
        json!({"updates": [commit(1, "0001.json"),
                           {"action": "set-properties", "updates": {"replayed": "yes"}}]}),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{r}");
    assert!(
        r["metadata"]["properties"].get("replayed").is_none(),
        "a replay applies nothing else"
    );

    let (s, _) = post(&app, &t, json!({"updates": [commit(1, "other.json")]})).await;
    assert_eq!(s, StatusCode::CONFLICT, "a version taken by another file");
    let (s, _) = post(&app, &t, json!({"updates": [commit(3, "0003.json")]})).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "a version that skips one");
    let (s, _) = post(
        &app,
        &t,
        json!({"updates": [{"action": "set-latest-backfilled-version", "latest-published-version": 9}]}),
    )
    .await;
    assert_eq!(
        s,
        StatusCode::BAD_REQUEST,
        "a backfill past the latest version"
    );
    let (s, _) = post(
        &app,
        &t,
        json!({"updates": [commit(2, "0002.json"), commit(3, "0003.json")]}),
    )
    .await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "one add-commit per request");

    // At most ten commits wait to be backfilled.
    for v in 2..=10 {
        let (s, b) = post(
            &app,
            &t,
            json!({"updates": [commit(v, &format!("{v:04}.json"))]}),
        )
        .await;
        assert_eq!(s, StatusCode::OK, "{v}: {b}");
    }
    let (s, b) = post(&app, &t, json!({"updates": [commit(11, "0011.json")]})).await;
    assert!(!s.is_success(), "the eleventh unbackfilled commit: {b}");
    assert_eq!(b["error_code"], "RESOURCE_EXHAUSTED", "{b}");
    // Backfilling makes room.
    let (s, b) = post(
        &app,
        &t,
        json!({"updates": [commit(11, "0011.json"),
            {"action": "set-latest-backfilled-version", "latest-published-version": 5}]}),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{b}");
}

#[tokio::test]
async fn delta_commits_need_a_managed_table_and_snapshots_an_external_one() {
    let (app, _) = build_test_app().await;
    setup(&app).await;
    external(&app, "ext_t").await;
    managed(&app, "mgd_t").await;

    let (s, _) = post(
        &app,
        &delta_tables("ext_t"),
        json!({"updates": [commit(1, "0001.json")]}),
    )
    .await;
    assert_eq!(
        s,
        StatusCode::BAD_REQUEST,
        "add-commit on an external table"
    );
    let snapshot = json!({"updates": [{"action": "update-metadata-snapshot-version",
        "last-commit-version": 7, "last-commit-timestamp-ms": 7000}]});
    let (s, _) = post(&app, &delta_tables("mgd_t"), snapshot.clone()).await;
    assert_eq!(
        s,
        StatusCode::BAD_REQUEST,
        "a snapshot version on a managed table"
    );
    let (s, r) = post(&app, &delta_tables("ext_t"), snapshot).await;
    assert_eq!(s, StatusCode::OK, "{r}");
    assert_eq!(r["metadata"]["last-commit-version"], 7);
    assert_eq!(r["metadata"]["last-commit-timestamp-ms"], 7000);
}

#[tokio::test]
async fn delta_metadata_commit_records_where_the_metadata_last_changed() {
    let (app, _) = build_test_app().await;
    setup(&app).await;
    managed(&app, "meta_t").await;
    let t = delta_tables("meta_t");

    let new_schema = json!({"type": "struct", "fields": [
        {"name": "id", "type": "long", "nullable": false, "metadata": {}},
        {"name": "region", "type": "string", "nullable": true, "metadata": {}},
        {"name": "note", "type": "string", "nullable": true, "metadata": {}}]});
    let (s, r) = post(
        &app,
        &t,
        json!({"updates": [commit(1, "0001.json"),
            {"action": "set-columns", "columns": new_schema},
            {"action": "set-properties", "updates": {"team": "data"}},
            {"action": "set-table-comment", "comment": "orders"}]}),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{r}");
    assert_eq!(r["metadata"]["columns"], new_schema);
    assert_eq!(r["metadata"]["partition-columns"], json!(["region"]));
    assert_eq!(r["metadata"]["properties"]["team"], "data");
    assert_eq!(r["metadata"]["last-commit-version"], 1);
    assert_eq!(r["metadata"]["last-commit-timestamp-ms"], 1001);

    // A data-only commit leaves it where it was.
    let (_, r) = post(&app, &t, json!({"updates": [commit(2, "0002.json")]})).await;
    assert_eq!(r["metadata"]["last-commit-version"], 1);
    assert_eq!(r["latest-table-version"], 2);
}

#[tokio::test]
async fn delta_managed_table_keeps_its_derived_properties_and_contract() {
    let (app, _) = build_test_app().await;
    setup(&app).await;
    managed(&app, "guard_t").await;
    let t = delta_tables("guard_t");
    for key in [
        "delta.minReaderVersion",
        "delta.feature.catalogManaged",
        "delta.lastUpdateVersion",
    ] {
        let (s, _) = post(
            &app,
            &t,
            json!({"updates": [{"action": "set-properties", "updates": {key: "9"}}]}),
        )
        .await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "set {key}");
        let (s, _) = post(
            &app,
            &t,
            json!({"updates": [{"action": "remove-properties", "removals": [key]}]}),
        )
        .await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "remove {key}");
    }
    let (s, _) = post(
        &app,
        &t,
        json!({"updates": [{"action": "set-properties", "updates": {"delta.checkpointPolicy": "classic"}}]}),
    )
    .await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "a contract property changed");
    let (s, _) = post(
        &app,
        &t,
        json!({"updates": [{"action": "set-protocol", "protocol": {
            "min-reader-version": 3, "min-writer-version": 7,
            "reader-features": ["catalogManaged"], "writer-features": ["catalogManaged"]}}]}),
    )
    .await;
    assert_eq!(
        s,
        StatusCode::BAD_REQUEST,
        "a protocol that drops required features"
    );
    let (s, r) = post(
        &app,
        &t,
        json!({"updates": [{"action": "set-domain-metadata",
            "updates": {"delta.rowTracking": {"rowIdHighWaterMark": 5}}}]}),
    )
    .await;
    assert_eq!(
        s,
        StatusCode::BAD_REQUEST,
        "row tracking without its writer feature: {r}"
    );
}

#[tokio::test]
async fn delta_update_requirements() {
    let (app, _) = build_test_app().await;
    setup(&app).await;
    let created = external(&app, "req_t").await;
    let t = delta_tables("req_t");
    let uuid = created["metadata"]["table-uuid"]
        .as_str()
        .unwrap()
        .to_string();

    let (s, _) = post(
        &app,
        &t,
        json!({"requirements": [{"type": "assert-table-uuid", "uuid": uuid::Uuid::now_v7()}],
               "updates": [{"action": "set-table-comment", "comment": "x"}]}),
    )
    .await;
    assert_eq!(s, StatusCode::CONFLICT, "another table's uuid");

    let (_, loaded) = get(&app, &t).await;
    let etag = loaded["metadata"]["etag"].as_str().unwrap().to_string();
    let (s, r) = post(
        &app,
        &t,
        json!({"requirements": [{"type": "assert-table-uuid", "uuid": uuid},
                                {"type": "assert-etag", "etag": etag}],
               "updates": [{"action": "set-table-comment", "comment": "first"}]}),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{r}");
    // The table changed, so the etag it was read with is stale.
    let (s, _) = post(
        &app,
        &t,
        json!({"requirements": [{"type": "assert-etag", "etag": etag}],
               "updates": [{"action": "set-table-comment", "comment": "second"}]}),
    )
    .await;
    assert_eq!(s, StatusCode::CONFLICT, "a stale etag");
}

#[tokio::test]
async fn delta_set_properties_remove_properties_and_partitions() {
    let (app, _) = build_test_app().await;
    setup(&app).await;
    external(&app, "props_t").await;
    let t = delta_tables("props_t");
    let (s, r) = post(
        &app,
        &t,
        json!({"updates": [{"action": "set-properties", "updates": {"a": "1", "b": "2"}}]}),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{r}");
    assert_eq!(r["metadata"]["properties"]["a"], "1");
    let (_, r) = post(
        &app,
        &t,
        json!({"updates": [{"action": "remove-properties", "removals": ["a"]}]}),
    )
    .await;
    assert!(r["metadata"]["properties"].get("a").is_none());
    assert_eq!(r["metadata"]["properties"]["b"], "2");

    let (s, r) = post(
        &app,
        &t,
        json!({"updates": [{"action": "set-partition-columns", "partition-columns": ["id", "region"]}]}),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{r}");
    assert_eq!(r["metadata"]["partition-columns"], json!(["id", "region"]));
    let (s, _) = post(
        &app,
        &t,
        json!({"updates": [{"action": "set-partition-columns", "partition-columns": ["nope"]}]}),
    )
    .await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn delta_table_exists_rename_delete_and_metrics() {
    let (app, _) = build_test_app().await;
    setup(&app).await;
    let created = external(&app, "life_t").await;
    let uuid = created["metadata"]["table-uuid"]
        .as_str()
        .unwrap()
        .to_string();

    assert_eq!(
        head(&app, &delta_tables("life_t")).await,
        StatusCode::NO_CONTENT
    );
    assert_eq!(
        head(&app, &delta_tables("no_such_table")).await,
        StatusCode::NOT_FOUND
    );

    let metrics = format!("{}/metrics", delta_tables("life_t"));
    let (s, _) = post(&app, &metrics, json!({"table-id": uuid})).await;
    assert_eq!(s, StatusCode::NO_CONTENT);
    let (s, _) = post(&app, &metrics, json!({"table-id": uuid::Uuid::now_v7()})).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "metrics for another table");

    let rename = format!("{}/rename", delta_tables("life_t"));
    let (s, _) = post(&app, &rename, json!({"new-name": "life_t2"})).await;
    assert_eq!(s, StatusCode::NO_CONTENT);
    assert_eq!(
        head(&app, &delta_tables("life_t")).await,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        head(&app, &delta_tables("life_t2")).await,
        StatusCode::NO_CONTENT
    );

    let req = axum::http::Request::builder()
        .method("DELETE")
        .uri(delta_tables("life_t2"))
        .body(axum::body::Body::empty())
        .unwrap();
    let res = app.clone().oneshot(req).await.unwrap();
    assert_eq!(res.status(), StatusCode::NO_CONTENT);
    assert_eq!(
        head(&app, &delta_tables("life_t2")).await,
        StatusCode::NOT_FOUND
    );
}
