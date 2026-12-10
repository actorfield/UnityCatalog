// Tests panic on purpose: unwrap/expect/indexing are the idiom for
// asserting, and a failed assertion should abort the test.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

//! The #25 migration: names in owner, created_by and updated_by become the
//! ids of the users they resolve to; the rest are reported and left.

use std::sync::Arc;
use uc_db::{
    repos::{catalog, principals, schema, user},
    store::action::EntityKind,
    AnyPool,
};
use uuid::Uuid;

/// ann (SCIM, email and subject), svc (a login, subject only), and carol, a
/// SCIM user with no subject. Catalog `c` names ann by email as owner and
/// carol as creator; schema `c.s` names svc as creator and a ghost as owner.
async fn setup() -> (AnyPool, Uuid, Uuid, Uuid, Uuid) {
    let pool = AnyPool::open(Arc::new(uc_db::store::memory::MemoryLog::new()))
        .await
        .unwrap();
    let ann = user::provision(
        &pool,
        "ann@x.test",
        Some("ann@x.test"),
        "ann-sub",
        "ENABLED",
        0,
    )
    .await
    .unwrap()
    .id;
    let svc = user::find_or_create_by_external_id(&pool, "svc")
        .await
        .unwrap()
        .id;
    let carol = Uuid::now_v7();
    user::create(
        &pool,
        carol,
        "carol",
        Some("carol@x.test"),
        None,
        "ENABLED",
        0,
    )
    .await
    .unwrap();
    let (catalog_owner, catalog_creator) = (Some("ann@x.test"), Some("carol@x.test"));
    let c = Uuid::now_v7();
    catalog::create(&pool, c, "c", None, catalog_owner, catalog_creator, None, 0)
        .await
        .unwrap();
    let (schema_owner, schema_creator) = (Some("ghost"), Some("svc"));
    schema::create(
        &pool,
        Uuid::now_v7(),
        c,
        "s",
        None,
        schema_owner,
        schema_creator,
        None,
        0,
    )
    .await
    .unwrap();
    (pool, ann, svc, carol, c)
}

/// Some issuers' subjects are UUIDs. A stored subject that is no user's id
/// is a name like any other, and is rewritten to the id of its user.
#[tokio::test]
async fn a_uuid_shaped_subject_is_a_name_not_an_id() {
    let pool = AnyPool::open(Arc::new(uc_db::store::memory::MemoryLog::new()))
        .await
        .unwrap();
    let subject = Uuid::now_v7().to_string();
    let user = user::find_or_create_by_external_id(&pool, &subject)
        .await
        .unwrap()
        .id;
    assert_ne!(user.to_string(), subject);
    let (owner, created_by) = (Some(subject.as_str()), Some(subject.as_str()));
    catalog::create(&pool, Uuid::now_v7(), "k", None, owner, created_by, None, 0)
        .await
        .unwrap();

    let report = principals::migrate(&pool, true).await.unwrap();
    assert_eq!(report.rewritten.len(), 2, "{report:?}");
    let k = catalog::get_by_name(&pool, "k").await.unwrap();
    assert_eq!(k.owner, Some(user.to_string()));
    assert_eq!(k.created_by, Some(user.to_string()));
    assert!(principals::migrate(&pool, true)
        .await
        .unwrap()
        .rewritten
        .is_empty());
}

#[tokio::test]
async fn report_writes_nothing() {
    let (pool, ..) = setup().await;
    let report = principals::migrate(&pool, false).await.unwrap();
    assert_eq!(report.rewritten.len(), 3, "{report:?}");
    let c = catalog::get_by_name(&pool, "c").await.unwrap();
    assert_eq!(c.owner.as_deref(), Some("ann@x.test"), "unchanged");
}

#[tokio::test]
async fn apply_rewrites_what_resolves_and_reports_the_rest() {
    let (pool, ann, svc, carol, _) = setup().await;
    let report = principals::migrate(&pool, true).await.unwrap();

    let c = catalog::get_by_name(&pool, "c").await.unwrap();
    assert_eq!(c.owner, Some(ann.to_string()), "by email");
    assert_eq!(
        c.created_by,
        Some(carol.to_string()),
        "by email, no subject"
    );
    let s = schema::get_by_full_name(&pool, "c", "s").await.unwrap();
    assert_eq!(s.created_by, Some(svc.to_string()), "by external_id");
    assert_eq!(s.owner.as_deref(), Some("ghost"), "no such user: left");

    let unresolved: Vec<_> = report
        .unresolved
        .iter()
        .map(|f| (f.kind, f.field))
        .collect();
    assert_eq!(unresolved, [(EntityKind::Schema, "owner")]);
    let without: Vec<_> = report.without_external_id.iter().map(|u| u.id).collect();
    assert_eq!(without, [carol], "carol's login would make a second row");

    // Run again: ids are left alone, so there is nothing more to do.
    let again = principals::migrate(&pool, true).await.unwrap();
    assert!(again.rewritten.is_empty(), "{again:?}");
}
