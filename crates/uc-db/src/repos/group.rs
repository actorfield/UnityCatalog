//! Flat groups of users. Who belongs is kept by the authorizer (`g` rows);
//! this is the group's name and owner.
//!
//! A name is unique among groups, and a new or renamed group may not take a
//! name that is a user's email or `external_id`: one name resolves to one
//! principal. A login can't be refused, so if a user later appears with a
//! group's name, resolving that name is refused until the group is renamed
//! (`resolve_principal`).

use crate::models::group::GroupRow;
use crate::models::user::UserRow;
use crate::store::action::{Action, EntityKind};
use crate::store::row::Row;
use crate::store::{Snapshot, Store};
use uc_errors::{ErrorCode, UcError};
use uuid::Uuid;

fn row_of(v: &Row) -> Result<GroupRow, UcError> {
    crate::typed_row!(v, Row::Group, "group")
}

fn not_found(what: &str) -> UcError {
    UcError::new(ErrorCode::NotFound, format!("Group '{what}' not found"))
}

/// Refuse `name` if a group other than `except` has it, or a user is known by it.
fn check_name_free(snap: &Snapshot, name: &str, except: Option<Uuid>) -> Result<(), UcError> {
    if name.trim().is_empty() {
        return Err(UcError::invalid_argument("A group needs a name"));
    }
    if let Some(other) = snap.get_by_natural_key(EntityKind::Group, name) {
        if Some(row_of(other)?.id) != except {
            return Err(UcError::new(
                ErrorCode::ResourceAlreadyExists,
                format!("Group '{name}' already exists"),
            ));
        }
    }
    let is_user = snap.iter(EntityKind::User).any(|row| match row {
        Row::User(u) => names_user(u, name),
        _ => false,
    });
    if is_user {
        return Err(UcError::new(
            ErrorCode::ResourceAlreadyExists,
            format!("'{name}' is a user's email or external_id"),
        ));
    }
    Ok(())
}

fn names_user(u: &UserRow, name: &str) -> bool {
    u.email.as_deref() == Some(name) || u.external_id.as_deref() == Some(name)
}

fn upsert(row: &GroupRow) -> Result<Action, UcError> {
    let body =
        serde_json::to_value(row).map_err(|e| UcError::new(ErrorCode::Internal, e.to_string()))?;
    Ok(Action::Upsert {
        kind: EntityKind::Group,
        id: row.id,
        body,
    })
}

/// Create a group. The name is checked inside the commit, so two concurrent
/// creates (or a user being provisioned with that name) can't both succeed.
pub async fn create(store: &Store, row: &GroupRow) -> Result<GroupRow, UcError> {
    let row = row.clone();
    store
        .commit("CREATE GROUP", |snap| {
            check_name_free(snap, &row.name, None)?;
            Ok((vec![upsert(&row)?], row.clone()))
        })
        .await
}

pub async fn get_by_id(store: &Store, id: Uuid) -> Result<GroupRow, UcError> {
    let snap = store.snapshot().await;
    snap.get(EntityKind::Group, id)
        .ok_or_else(|| not_found(&id.to_string()))
        .and_then(row_of)
}

pub async fn get_by_name(store: &Store, name: &str) -> Result<Option<GroupRow>, UcError> {
    let snap = store.snapshot().await;
    snap.get_by_natural_key(EntityKind::Group, name)
        .map(row_of)
        .transpose()
}

/// Every group, ordered by id (creation order).
pub async fn list(store: &Store) -> Result<Vec<GroupRow>, UcError> {
    let snap = store.snapshot().await;
    snap.iter_by_id(EntityKind::Group)
        .into_iter()
        .map(|(_, row)| row_of(row))
        .collect()
}

pub async fn rename(store: &Store, id: Uuid, name: &str) -> Result<GroupRow, UcError> {
    store
        .commit("RENAME GROUP", |snap| {
            let mut row = snap
                .get(EntityKind::Group, id)
                .ok_or_else(|| not_found(&id.to_string()))
                .and_then(row_of)?;
            check_name_free(snap, name, Some(id))?;
            row.name = name.to_string();
            Ok((vec![upsert(&row)?], row))
        })
        .await
}

pub async fn delete(store: &Store, id: Uuid) -> Result<(), UcError> {
    store
        .commit("DELETE GROUP", |snap| {
            if snap.get(EntityKind::Group, id).is_none() {
                return Err(not_found(&id.to_string()));
            }
            Ok((
                vec![Action::Remove {
                    kind: EntityKind::Group,
                    id,
                }],
                (),
            ))
        })
        .await
}

/// Whether `name` is a group's: for user provisioning to refuse it.
pub fn is_group_name(snap: &Snapshot, name: &str) -> bool {
    snap.get_by_natural_key(EntityKind::Group, name).is_some()
}
