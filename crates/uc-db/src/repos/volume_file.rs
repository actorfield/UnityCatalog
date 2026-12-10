//! File objects: exact keys inside a volume, registered so each can be
//! granted on its own. Keyed by `(volume_id, path)`, so the lookup path
//! credentials make is an index hit, and a volume's objects are one prefix.

use crate::models::volume_file::VolumeFileRow;
use crate::store::action::{Action, EntityKind};
use crate::store::row::Row;
use crate::store::{Snapshot, Store};
use uc_errors::{ErrorCode, UcError};
use uuid::Uuid;

fn row_of(v: &Row) -> Result<VolumeFileRow, UcError> {
    crate::typed_row!(v, Row::VolumeFile, "volume file")
}

/// UNIQUE(volume_id, path)
fn nk(volume_id: Uuid, path: &str) -> String {
    format!("{volume_id}\u{0}{path}")
}

fn prefix(volume_id: Uuid) -> String {
    format!("{volume_id}\u{0}")
}

fn not_found(path: &str) -> UcError {
    UcError::new(
        ErrorCode::NotFound,
        format!("File '{path}' is not registered in the volume"),
    )
}

/// Register a file object. Checked inside the commit: the volume still
/// exists (so a concurrent volume delete can't leave an orphan) and the path
/// is not registered yet.
pub async fn create(store: &Store, row: &VolumeFileRow) -> Result<VolumeFileRow, UcError> {
    let row = row.clone();
    store
        .commit("REGISTER VOLUME FILE", |snap| {
            if snap.get(EntityKind::Volume, row.volume_id).is_none() {
                return Err(UcError::new(
                    ErrorCode::NotFound,
                    format!("Volume '{}' not found", row.volume_id),
                ));
            }
            if snap
                .get_by_natural_key(EntityKind::VolumeFile, &nk(row.volume_id, &row.path))
                .is_some()
            {
                return Err(UcError::new(
                    ErrorCode::ResourceAlreadyExists,
                    format!("File '{}' is already registered in the volume", row.path),
                ));
            }
            let body = serde_json::to_value(&row)
                .map_err(|e| UcError::new(ErrorCode::Internal, e.to_string()))?;
            Ok((
                vec![Action::Upsert {
                    kind: EntityKind::VolumeFile,
                    id: row.id,
                    body,
                }],
                row.clone(),
            ))
        })
        .await
}

/// The object registered at exactly `path` in the volume, if any.
pub async fn find(
    store: &Store,
    volume_id: Uuid,
    path: &str,
) -> Result<Option<VolumeFileRow>, UcError> {
    let snap = store.snapshot().await;
    snap.get_by_natural_key(EntityKind::VolumeFile, &nk(volume_id, path))
        .map(row_of)
        .transpose()
}

pub async fn get(store: &Store, volume_id: Uuid, path: &str) -> Result<VolumeFileRow, UcError> {
    find(store, volume_id, path)
        .await?
        .ok_or_else(|| not_found(path))
}

/// A volume's file objects, ordered by path.
pub async fn list(
    store: &Store,
    volume_id: Uuid,
    page_token: Option<&str>,
    max_results: i64,
) -> Result<(Vec<VolumeFileRow>, Option<String>), UcError> {
    let snap = store.snapshot().await;
    let found = snap.scan_prefix(
        EntityKind::VolumeFile,
        &prefix(volume_id),
        page_token,
        crate::pagination::over_fetch(max_results),
    );
    let rows: Vec<VolumeFileRow> = found.into_iter().map(row_of).collect::<Result<_, _>>()?;
    Ok(crate::pagination::page(rows, max_results, |r| {
        r.path.clone()
    }))
}

pub async fn delete(store: &Store, id: Uuid) -> Result<(), UcError> {
    store
        .commit("UNREGISTER VOLUME FILE", |snap| {
            if snap.get(EntityKind::VolumeFile, id).is_none() {
                return Err(UcError::new(
                    ErrorCode::NotFound,
                    format!("Volume file '{id}' not found"),
                ));
            }
            Ok((
                vec![Action::Remove {
                    kind: EntityKind::VolumeFile,
                    id,
                }],
                (),
            ))
        })
        .await
}

/// Remove actions for every file object of a volume, and their ids, for a
/// commit that deletes the volume.
pub(crate) fn removals_for_volume(snap: &Snapshot, volume_id: Uuid) -> (Vec<Action>, Vec<Uuid>) {
    let ids = snap.ids_under_prefix(EntityKind::VolumeFile, &prefix(volume_id));
    let actions = ids
        .iter()
        .map(|&id| Action::Remove {
            kind: EntityKind::VolumeFile,
            id,
        })
        .collect();
    (actions, ids)
}
