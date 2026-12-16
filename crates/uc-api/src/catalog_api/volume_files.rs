//! File objects: one exact key inside a volume, registered so it can be
//! granted on its own (securable type `FILE`). `READ_FILES` on one authorizes
//! read path credentials for that key, and `WRITE_FILES` as well authorizes
//! write credentials (see `locations::authorize_path`). A file object is
//! linked under its volume, so an owner of the volume, schema or catalog
//! covers it.

use crate::catalog_api::helpers::require_owner_for;
use crate::catalog_api::locations::validate_location;
use crate::catalog_api::upstream::{self, Check, Place, VOLUME_WRITERS};
use crate::{catalog_api::helpers::*, state::AppState};
use axum::{
    extract::{Path, Query, State},
    http::StatusCode,
    Extension, Json,
};
use std::sync::Arc;
use uc_auth::UcClaims;
use uc_db::{
    models::{volume::VolumeRow, volume_file::VolumeFileRow},
    repos::{schema, volume, volume_file},
};
use uc_errors::UcError;
use uc_openapi::catalog::{ListVolumeFilesResponse, RegisterVolumeFileRequest, VolumeFileInfo};
use uc_types::Privilege;
use uuid::Uuid;

/// Who may see a file object: READ_FILES or MANAGE on it, or READ_VOLUME on
/// its volume (which reads every key anyway). OWNER implies all three, and
/// each may be inherited from the volume, schema or catalog.
const VIEW: [Privilege; 3] = [
    Privilege::ReadFiles,
    Privilege::Manage,
    Privilege::ReadVolume,
];

#[derive(serde::Deserialize)]
pub struct ListParams {
    pub max_results: Option<i64>,
    pub page_token: Option<String>,
}

/// The volume, and where it sits for the upstream model's checks.
///
/// Upstream has no file objects. Under the upstream model they are treated as
/// the volume's data: every action on one also needs usage on the volume's
/// catalog and schema, and registering one what writing the volume needs.
async fn volume_by_name(state: &AppState, full_name: &str) -> Result<(VolumeRow, Place), UcError> {
    let (cat, sch, vol) = split3(full_name)?;
    let schema = schema::get_by_full_name(&state.pool, cat, sch).await?;
    let volume = volume::get_by_schema_and_name(&state.pool, schema.id, vol).await?;
    let place = Place::object(&schema, volume.id);
    Ok((volume, place))
}

/// A wildcard capture, with the leading `/` some routers include.
fn key(path: &str) -> &str {
    path.strip_prefix('/').unwrap_or(path)
}

/// A file object's path: relative to the volume, and one exact key. No
/// leading or trailing `/`, and nothing [`validate_location`] refuses (empty,
/// `.` or `..` segments, `*`, `$`, percent-escapes, ...).
pub fn validate_file_path(path: &str) -> Result<(), UcError> {
    if path.is_empty() || path.starts_with('/') || path.ends_with('/') {
        return Err(UcError::invalid_argument(format!(
            "file path '{path}' is not valid: it must be a key relative to the volume, without a leading or trailing '/'"
        )));
    }
    validate_location(&format!("s3://volume/{path}"))
        .map_err(|_| UcError::invalid_argument(format!("file path '{path}' is not valid")))
}

fn file_url(volume_location: &str, path: &str) -> String {
    format!("{}/{path}", volume_location.trim_end_matches('/'))
}

fn to_info(
    r: VolumeFileRow,
    volume_full_name: &str,
    volume_location: Option<&str>,
) -> VolumeFileInfo {
    VolumeFileInfo {
        file_id: Some(r.id),
        volume_id: Some(r.volume_id),
        volume_full_name: volume_full_name.to_string(),
        full_name: format!("{volume_full_name}/{}", r.path),
        storage_location: volume_location.map(|l| file_url(l, &r.path)),
        path: r.path,
        owner: r.owner,
        created_at: Some(r.created_at),
        created_by: r.created_by,
    }
}

/// The file object at `path`, or 404 for a caller who may see the volume and
/// 403 for anyone else, so a stranger can't learn which paths are registered.
async fn existing(
    state: &AppState,
    claims: &UcClaims,
    volume: Place,
    path: &str,
) -> Result<VolumeFileRow, UcError> {
    match volume_file::find(&state.pool, volume.id(), path).await? {
        Some(f) => Ok(f),
        None => {
            require_view(state, claims, volume, Privilege::ReadVolume).await?;
            volume_file::get(&state.pool, volume.id(), path).await
        }
    }
}

/// Register a file object. Needs READ_VOLUME and WRITE_VOLUME on the volume
/// (or OWNER); the caller owns the new object.
pub async fn register(
    State(state): State<AppState>,
    Extension(claims): Extension<Arc<UcClaims>>,
    Path(volume_name): Path<String>,
    Json(req): Json<RegisterVolumeFileRequest>,
) -> Result<Json<VolumeFileInfo>, UcError> {
    let (volume, place) = volume_by_name(&state, &volume_name).await?;
    let user = if state.auth_enabled {
        let user = get_user(&state, &claims).await?;
        if !can_write_volume(&state, user.id, volume.id).await? {
            return Err(UcError::permission_denied(
                "READ_VOLUME and WRITE_VOLUME on the volume are required to register a file",
            ));
        }
        upstream::require(&state, user.id, Check::Data(place, VOLUME_WRITERS)).await?;
        Some(user)
    } else {
        None
    };
    validate_file_path(&req.path)?;
    let location = volume.storage_location.as_deref().ok_or_else(|| {
        UcError::invalid_argument("the volume has no storage location, so it holds no files")
    })?;
    state
        .limits
        .storage_location(Some(&file_url(location, &req.path)))?;

    let row = VolumeFileRow {
        id: Uuid::now_v7(),
        volume_id: volume.id,
        path: req.path.clone(),
        owner: auth_principal(&state, &claims),
        created_at: now_ms(),
        created_by: auth_principal(&state, &claims),
    };
    let created = volume_file::create(&state.pool, &row).await?;
    if let Some(user) = user {
        state
            .authorizer
            .grant(user.id, created.id, Privilege::Owner)
            .await?;
        state
            .authorizer
            .add_hierarchy_child(volume.id, created.id)
            .await?;
    }
    let info = to_info(created, &volume_name, volume.storage_location.as_deref());
    Ok(Json(named(&state, info).await?))
}

/// The volume's file objects the caller may see, ordered by path.
pub async fn list(
    State(state): State<AppState>,
    Extension(claims): Extension<Arc<UcClaims>>,
    Path(volume_name): Path<String>,
    Query(params): Query<ListParams>,
) -> Result<Json<ListVolumeFilesResponse>, UcError> {
    let (volume, place) = volume_by_name(&state, &volume_name).await?;
    let max = params
        .max_results
        .filter(|n| *n > 0)
        .unwrap_or(100)
        .min(1000);
    let (rows, next_page_token) =
        volume_file::list(&state.pool, volume.id, params.page_token.as_deref(), max).await?;
    let caller = if state.auth_enabled {
        Some(get_user(&state, &claims).await?.id)
    } else {
        None
    };
    // Without usage on the volume's catalog and schema, none is listed.
    let rows = match caller {
        Some(user)
            if upstream::enforced(&state)
                && !upstream::allows(&state, user, Check::Usage(place)).await? =>
        {
            Vec::new()
        }
        _ => rows,
    };
    let mut files = Vec::with_capacity(rows.len());
    for r in rows {
        if let Some(user) = caller {
            if !holds_any(&state, user, r.id, &VIEW).await? {
                continue;
            }
        }
        let info = to_info(r, &volume_name, volume.storage_location.as_deref());
        files.push(named(&state, info).await?);
    }
    Ok(Json(ListVolumeFilesResponse {
        files,
        next_page_token,
    }))
}

pub async fn get(
    State(state): State<AppState>,
    Extension(claims): Extension<Arc<UcClaims>>,
    Path((volume_name, path)): Path<(String, String)>,
) -> Result<Json<VolumeFileInfo>, UcError> {
    let (volume, place) = volume_by_name(&state, &volume_name).await?;
    let file = existing(&state, &claims, place, key(&path)).await?;
    if state.auth_enabled {
        let user = get_user(&state, &claims).await?;
        require_any(&state, user.id, file.id, &VIEW).await?;
        upstream::require(&state, user.id, Check::Usage(place)).await?;
    }
    let info = to_info(file, &volume_name, volume.storage_location.as_deref());
    Ok(Json(named(&state, info).await?))
}

/// Unregister a file object: OWNER (including the volume's) or MANAGE on it.
/// Its grants go with it, so credentials for the key are refused at once to
/// everyone who held them only through it. The bytes are not touched.
pub async fn delete(
    State(state): State<AppState>,
    Extension(claims): Extension<Arc<UcClaims>>,
    Path((volume_name, path)): Path<(String, String)>,
) -> Result<StatusCode, UcError> {
    let (_, place) = volume_by_name(&state, &volume_name).await?;
    let file = existing(&state, &claims, place, key(&path)).await?;
    if state.auth_enabled {
        let user = get_user(&state, &claims).await?;
        require_any(
            &state,
            user.id,
            file.id,
            &[Privilege::Owner, Privilege::Manage],
        )
        .await?;
        require_owner_for(&state, user.id, file.id, "delete it").await?;
        upstream::require(&state, user.id, Check::Usage(place)).await?;
    }
    volume_file::delete(&state.pool, file.id).await?;
    remove_authorizations(&state, file.id).await?;
    Ok(StatusCode::OK)
}

/// For `PATCH`/`GET /permissions/FILE/<volume full name>/<path>`.
/// Returns the file object's id and where its volume sits.
pub async fn resolve_id(state: &AppState, full_name: &str) -> Result<(Uuid, Place), UcError> {
    let (volume_name, path) = full_name
        .split_once('/')
        .ok_or_else(|| UcError::invalid_argument("expected catalog.schema.volume/path"))?;
    let (volume, place) = volume_by_name(state, volume_name).await?;
    Ok((
        volume_file::get(&state.pool, volume.id, path).await?.id,
        place,
    ))
}
