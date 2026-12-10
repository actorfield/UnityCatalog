//! SCIM `/Groups`: flat groups of users, grantable like a user (#31).
//!
//! A metastore admin creates a group and owns it; its owner or a metastore
//! admin changes its name and members or deletes it. Members are users only.
//! A caller sees the groups they own or belong to; an admin sees all.

use crate::catalog_api::helpers::{get_user, principal_name, require_metastore_admin};
use crate::state::AppState;
use axum::{
    extract::{Path, State},
    http::StatusCode,
    Extension, Json,
};
use std::sync::Arc;
use uc_auth::UcClaims;
use uc_db::{
    models::group::GroupRow,
    repos::{group, user},
};
use uc_errors::{ErrorCode, UcError};
use uc_openapi::control::{GroupMember, GroupResource, GroupResourceList, ScimPatchOp};
use uc_types::Privilege;
use uuid::Uuid;

const LIST_SCHEMA: &str = "urn:ietf:params:scim:api:messages:2.0:ListResponse";

/// Who is asking, as far as groups are concerned.
struct Caller {
    /// `None` with auth off, where every check passes.
    id: Option<Uuid>,
    is_admin: bool,
}

async fn caller(state: &AppState, claims: &UcClaims) -> Result<Caller, UcError> {
    if !state.auth_enabled {
        return Ok(Caller {
            id: None,
            is_admin: true,
        });
    }
    let me = get_user(state, claims).await?;
    let is_admin = state
        .authorizer
        .authorize(me.id, state.metastore_id, Privilege::Owner)
        .await?;
    Ok(Caller {
        id: Some(me.id),
        is_admin,
    })
}

fn parse_id(id: &str) -> Result<Uuid, UcError> {
    id.parse()
        .map_err(|_| UcError::invalid_argument("invalid group id"))
}

fn not_found(id: &str) -> UcError {
    UcError::new(ErrorCode::NotFound, format!("Group '{id}' not found"))
}

/// The group, if `caller` may see it: its owner, a member, or an admin.
/// Otherwise 403, as for any securable here; 404 only when there's no such
/// group (ids are random, so that says nothing useful).
async fn visible(state: &AppState, caller: &Caller, id: &str) -> Result<GroupRow, UcError> {
    let g = group::get_by_id(&state.pool, parse_id(id)?)
        .await
        .map_err(|_| not_found(id))?;
    let sees = match caller.id {
        None => true,
        Some(me) => {
            caller.is_admin || g.owner == me || state.authorizer.members(g.id).await?.contains(&me)
        }
    };
    if sees {
        Ok(g)
    } else {
        Err(UcError::permission_denied(
            "only the group's owner, its members or a metastore admin can see it",
        ))
    }
}

/// The group, if `caller` may change it: its owner or an admin.
async fn managed(state: &AppState, caller: &Caller, id: &str) -> Result<GroupRow, UcError> {
    let g = visible(state, caller, id).await?;
    match caller.id {
        Some(me) if !caller.is_admin && g.owner != me => Err(UcError::permission_denied(
            "only the group's owner or a metastore admin can change it",
        )),
        _ => Ok(g),
    }
}

/// The user ids named as members. Each must be an existing user: a group
/// can't be a member (groups are flat).
async fn member_ids(state: &AppState, members: &[GroupMember]) -> Result<Vec<Uuid>, UcError> {
    let mut ids = Vec::with_capacity(members.len());
    for m in members {
        let id: Uuid = m.value.parse().map_err(|_| {
            UcError::invalid_argument(format!("member '{}' is not a user id", m.value))
        })?;
        if group::get_by_id(&state.pool, id).await.is_ok() {
            return Err(UcError::invalid_argument(
                "a group can't be a member of a group: groups are flat",
            ));
        }
        user::get_by_id(&state.pool, id).await?;
        ids.push(id);
    }
    Ok(ids)
}

async fn resource(state: &AppState, g: &GroupRow) -> Result<GroupResource, UcError> {
    let mut members = Vec::new();
    for id in state.authorizer.members(g.id).await? {
        let display = user::get_by_id(&state.pool, id)
            .await
            .ok()
            .map(|u| principal_name(&u));
        members.push(GroupMember {
            value: id.to_string(),
            display,
        });
    }
    Ok(GroupResource {
        id: Some(g.id.to_string()),
        display_name: g.name.clone(),
        members,
    })
}

pub async fn create_group(
    State(state): State<AppState>,
    Extension(claims): Extension<Arc<UcClaims>>,
    Json(req): Json<GroupResource>,
) -> Result<Json<GroupResource>, UcError> {
    require_metastore_admin(&state, &claims).await?;
    let owner = caller(&state, &claims).await?.id.unwrap_or_else(Uuid::nil);
    let members = member_ids(&state, &req.members).await?;
    let g = group::create(
        &state.pool,
        &GroupRow {
            id: Uuid::now_v7(),
            name: req.display_name.trim().to_string(),
            owner,
            created_at: chrono::Utc::now().timestamp_millis(),
        },
    )
    .await?;
    for m in members {
        state.authorizer.add_member(g.id, m).await?;
    }
    Ok(Json(resource(&state, &g).await?))
}

pub async fn list_groups(
    State(state): State<AppState>,
    Extension(claims): Extension<Arc<UcClaims>>,
) -> Result<Json<GroupResourceList>, UcError> {
    let caller = caller(&state, &claims).await?;
    let mut resources = Vec::new();
    for g in group::list(&state.pool).await? {
        if visible(&state, &caller, &g.id.to_string()).await.is_ok() {
            resources.push(resource(&state, &g).await?);
        }
    }
    Ok(Json(GroupResourceList {
        total_results: i32::try_from(resources.len()).unwrap_or(i32::MAX),
        resources,
        schemas: vec![LIST_SCHEMA.to_string()],
    }))
}

pub async fn get_group(
    State(state): State<AppState>,
    Extension(claims): Extension<Arc<UcClaims>>,
    Path(id): Path<String>,
) -> Result<Json<GroupResource>, UcError> {
    let caller = caller(&state, &claims).await?;
    let g = visible(&state, &caller, &id).await?;
    Ok(Json(resource(&state, &g).await?))
}

/// Replace the name and the whole member list.
pub async fn update_group(
    State(state): State<AppState>,
    Extension(claims): Extension<Arc<UcClaims>>,
    Path(id): Path<String>,
    Json(req): Json<GroupResource>,
) -> Result<Json<GroupResource>, UcError> {
    let caller = caller(&state, &claims).await?;
    let mut g = managed(&state, &caller, &id).await?;
    let wanted = member_ids(&state, &req.members).await?;
    let name = req.display_name.trim();
    if name != g.name {
        g = group::rename(&state.pool, g.id, name).await?;
    }
    let current = state.authorizer.members(g.id).await?;
    for m in current.iter().filter(|m| !wanted.contains(m)) {
        state.authorizer.remove_member(g.id, *m).await?;
    }
    for m in wanted.iter().filter(|m| !current.contains(m)) {
        state.authorizer.add_member(g.id, *m).await?;
    }
    Ok(Json(resource(&state, &g).await?))
}

/// SCIM PatchOp: `add` / `remove` members (`path: "members"` with a list, or
/// `remove` with `path: members[value eq "<id>"]`), and `replace` the
/// `displayName`. Every operation is checked before any is applied.
pub async fn patch_group(
    State(state): State<AppState>,
    Extension(claims): Extension<Arc<UcClaims>>,
    Path(id): Path<String>,
    Json(req): Json<ScimPatchOp>,
) -> Result<Json<GroupResource>, UcError> {
    let caller = caller(&state, &claims).await?;
    let mut g = managed(&state, &caller, &id).await?;

    let mut add = Vec::new();
    let mut remove = Vec::new();
    let mut rename_to: Option<String> = None;
    for op in &req.operations {
        let path = op.path.as_deref().unwrap_or_default();
        match (op.op.to_ascii_lowercase().as_str(), path) {
            ("add", "members") => {
                add.extend(member_ids(&state, &members_of(op.value.as_ref())?).await?)
            }
            ("remove", "members") => {
                remove.extend(member_ids(&state, &members_of(op.value.as_ref())?).await?)
            }
            ("remove", p) if p.starts_with("members[") => remove.push(filtered_member(p)?),
            ("replace", "displayName") => rename_to = Some(display_name_of(op.value.as_ref())?),
            ("replace", "") => {
                rename_to = op
                    .value
                    .as_ref()
                    .and_then(|v| v.get("displayName"))
                    .and_then(|v| v.as_str())
                    .map(str::to_string)
            }
            (other, p) => {
                return Err(UcError::invalid_argument(format!(
                    "unsupported operation '{other}' on '{p}'"
                )))
            }
        }
    }

    if let Some(name) = rename_to {
        g = group::rename(&state.pool, g.id, name.trim()).await?;
    }
    // Removals first, as in `update_group`: a swap that fails part-way
    // leaves fewer members, never both.
    for m in remove {
        state.authorizer.remove_member(g.id, m).await?;
    }
    for m in add {
        state.authorizer.add_member(g.id, m).await?;
    }
    Ok(Json(resource(&state, &g).await?))
}

pub async fn delete_group(
    State(state): State<AppState>,
    Extension(claims): Extension<Arc<UcClaims>>,
    Path(id): Path<String>,
) -> Result<StatusCode, UcError> {
    let caller = caller(&state, &claims).await?;
    let g = managed(&state, &caller, &id).await?;
    // Its memberships and every grant to it, before the row: if the row
    // isn't deleted, what's left is a group that grants nothing and can be
    // deleted again.
    state.authorizer.remove_group(g.id).await?;
    group::delete(&state.pool, g.id).await?;
    Ok(StatusCode::NO_CONTENT)
}

fn members_of(value: Option<&serde_json::Value>) -> Result<Vec<GroupMember>, UcError> {
    serde_json::from_value(value.cloned().unwrap_or_default()).map_err(|_| {
        UcError::invalid_argument("members must be a list of {\"value\": \"<user id>\"}")
    })
}

fn display_name_of(value: Option<&serde_json::Value>) -> Result<String, UcError> {
    value
        .and_then(|v| v.as_str())
        .map(str::to_string)
        .ok_or_else(|| UcError::invalid_argument("displayName must be a string"))
}

/// The id in a `members[value eq "<id>"]` path.
fn filtered_member(path: &str) -> Result<Uuid, UcError> {
    path.strip_prefix("members[value eq \"")
        .and_then(|rest| rest.strip_suffix("\"]"))
        .and_then(|id| id.parse().ok())
        .ok_or_else(|| UcError::invalid_argument(format!("unsupported member filter '{path}'")))
}
