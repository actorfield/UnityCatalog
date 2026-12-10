// Tests panic on purpose: unwrap/expect/indexing are the idiom for
// asserting, and a failed assertion should abort the test.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

//! Groups: names unique among groups and never a user's email or
//! external_id, in either direction.

use std::sync::Arc;
use uc_db::{
    models::group::GroupRow,
    repos::{group, user},
    AnyPool,
};
use uc_errors::ErrorCode;
use uuid::Uuid;

async fn pool() -> AnyPool {
    AnyPool::open(Arc::new(uc_db::store::memory::MemoryLog::new()))
        .await
        .unwrap()
}

fn new_group(name: &str, owner: Uuid) -> GroupRow {
    GroupRow {
        id: Uuid::now_v7(),
        name: name.to_string(),
        owner,
        created_at: 0,
    }
}

#[tokio::test]
async fn a_group_is_created_found_renamed_and_deleted() {
    let pool = pool().await;
    let owner = Uuid::now_v7();
    let g = group::create(&pool, &new_group("structural", owner))
        .await
        .unwrap();
    assert_eq!(
        group::get_by_name(&pool, "structural")
            .await
            .unwrap()
            .unwrap()
            .id,
        g.id
    );
    group::rename(&pool, g.id, "structures").await.unwrap();
    assert!(group::get_by_name(&pool, "structural")
        .await
        .unwrap()
        .is_none());
    assert_eq!(
        group::get_by_id(&pool, g.id).await.unwrap().name,
        "structures"
    );
    assert_eq!(group::list(&pool).await.unwrap().len(), 1);
    group::delete(&pool, g.id).await.unwrap();
    assert_eq!(
        group::get_by_id(&pool, g.id).await.unwrap_err().code,
        ErrorCode::NotFound
    );
}

#[tokio::test]
async fn a_group_name_is_unique_and_never_a_users_name() {
    let pool = pool().await;
    let owner = Uuid::now_v7();
    user::provision(
        &pool,
        "ann@x.test",
        Some("ann@x.test"),
        "ann-sub",
        "ENABLED",
        0,
    )
    .await
    .unwrap();
    group::create(&pool, &new_group("team", owner))
        .await
        .unwrap();

    for taken in ["team", "ann@x.test", "ann-sub", " "] {
        let e = group::create(&pool, &new_group(taken, owner))
            .await
            .unwrap_err();
        assert!(
            matches!(
                e.code,
                ErrorCode::ResourceAlreadyExists | ErrorCode::InvalidArgument
            ),
            "{taken}: {e:?}"
        );
    }
    // Renaming onto a taken name is refused too; keeping one's own name isn't.
    let other = group::create(&pool, &new_group("other", owner))
        .await
        .unwrap();
    assert!(group::rename(&pool, other.id, "team").await.is_err());
    assert!(group::rename(&pool, other.id, "ann-sub").await.is_err());
    group::rename(&pool, other.id, "other").await.unwrap();
}

#[tokio::test]
async fn a_user_cannot_be_provisioned_with_a_groups_name() {
    let pool = pool().await;
    group::create(&pool, &new_group("team", Uuid::now_v7()))
        .await
        .unwrap();
    for (name, email, sub) in [
        ("team", Some("x@x.test"), "x-sub"),
        ("y@x.test", Some("team"), "y-sub"),
        ("z@x.test", Some("z@x.test"), "team"),
    ] {
        let e = user::provision(&pool, name, email, sub, "ENABLED", 0)
            .await
            .unwrap_err();
        assert_eq!(e.code, ErrorCode::ResourceAlreadyExists, "{name}");
    }
}
