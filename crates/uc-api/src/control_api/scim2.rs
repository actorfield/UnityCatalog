use crate::catalog_api::helpers::require_metastore_admin;
use crate::state::AppState;
use axum::{
    extract::{Path, Query, State},
    http::StatusCode,
    Extension, Json,
};
use std::sync::Arc;
use uc_auth::UcClaims;
use uc_db::repos::user;
use uc_errors::UcError;
use uc_openapi::control::{ScimPatchOp, UserResource, UserResourceList};
use uuid::Uuid;

#[derive(serde::Deserialize)]
pub struct ListParams {
    pub filter: Option<String>,
    pub start_index: Option<i32>,
    pub count: Option<i32>,
}

/// The SCIM filters `GET /Users` serves: one user by `externalId` (the OIDC
/// subject) or by `userName`. Any other is refused, not ignored, so a client
/// never takes the whole list for a match.
#[derive(Debug, PartialEq)]
enum UserFilter<'a> {
    ExternalId(&'a str),
    UserName(&'a str),
}

impl<'a> UserFilter<'a> {
    fn parse(filter: &'a str) -> Result<Self, UcError> {
        let unsupported = || {
            UcError::invalid_argument(format!(
                "unsupported filter '{filter}': use externalId eq \"<value>\" or userName eq \"<value>\""
            ))
        };
        let mut parts = filter.trim().splitn(3, ' ');
        let (Some(attr), Some(op), Some(value)) = (parts.next(), parts.next(), parts.next()) else {
            return Err(unsupported());
        };
        let value = value
            .strip_prefix('"')
            .and_then(|v| v.strip_suffix('"'))
            .ok_or_else(unsupported)?;
        if !op.eq_ignore_ascii_case("eq") {
            return Err(unsupported());
        }
        // SCIM attribute names are case-insensitive.
        match attr.to_ascii_lowercase().as_str() {
            "externalid" => Ok(UserFilter::ExternalId(value)),
            "username" => Ok(UserFilter::UserName(value)),
            _ => Err(unsupported()),
        }
    }
}

pub async fn create_user(
    State(state): State<AppState>,
    Extension(claims): Extension<Arc<UcClaims>>,
    Json(req): Json<UserResource>,
) -> Result<Json<UserResource>, UcError> {
    // As upstream, managing users is for the metastore admin alone.
    require_metastore_admin(&state, &claims).await?;
    // The OIDC `sub` the user logs in with: without it, their first login
    // would create a second row that grants made to this one never reach.
    let external_id = req
        .external_id
        .as_deref()
        .map(str::trim)
        .filter(|x| !x.is_empty())
        .ok_or_else(|| {
            UcError::invalid_argument(
                "externalId is required: the OIDC subject the user logs in with",
            )
        })?;
    let now = chrono::Utc::now().timestamp_millis();
    let email_from_list = req
        .emails
        .as_ref()
        .and_then(|e| e.first())
        .map(|e| e.value.clone());
    let email = email_from_list.as_deref().or(Some(req.user_name.as_str()));
    let row = user::provision(
        &state.pool,
        &req.user_name,
        email,
        external_id,
        if req.active.unwrap_or(true) {
            "ENABLED"
        } else {
            "DISABLED"
        },
        now,
    )
    .await?;
    Ok(Json(UserResource {
        id: Some(row.id.to_string()),
        user_name: row.name.clone(),
        display_name: None,
        emails: None,
        name: None,
        active: Some(row.is_enabled()),
        external_id: row.external_id,
    }))
}

pub async fn list_users(
    State(state): State<AppState>,
    Extension(claims): Extension<Arc<UcClaims>>,
    Query(params): Query<ListParams>,
) -> Result<Json<UserResourceList>, UcError> {
    // As upstream, managing users is for the metastore admin alone.
    require_metastore_admin(&state, &claims).await?;
    let rows = match params.filter.as_deref() {
        Some(filter) => match UserFilter::parse(filter)? {
            UserFilter::ExternalId(v) => user::get_by_external_id(&state.pool, v)
                .await?
                .into_iter()
                .collect(),
            UserFilter::UserName(v) => match user::get_by_name(&state.pool, v).await {
                Ok(row) => vec![row],
                Err(e) if e.code == uc_errors::ErrorCode::NotFound => vec![],
                Err(e) => return Err(e),
            },
        },
        None => {
            let max = params.count.unwrap_or(50) as i64;
            user::list(&state.pool, None, max).await?.0
        }
    };
    let resources = rows
        .into_iter()
        .map(|r| UserResource {
            id: Some(r.id.to_string()),
            user_name: r.name.clone(),
            display_name: None,
            emails: None,
            name: None,
            active: Some(r.is_enabled()),
            external_id: r.external_id,
        })
        .collect::<Vec<_>>();
    let total = i32::try_from(resources.len()).unwrap_or(i32::MAX);
    Ok(Json(UserResourceList {
        resources,
        total_results: total,
        start_index: 1,
        items_per_page: total,
        schemas: vec!["urn:ietf:params:scim:api:messages:2.0:ListResponse".to_string()],
    }))
}

pub async fn get_user(
    State(state): State<AppState>,
    Extension(claims): Extension<Arc<UcClaims>>,
    Path(id): Path<String>,
) -> Result<Json<UserResource>, UcError> {
    // As upstream, managing users is for the metastore admin alone.
    require_metastore_admin(&state, &claims).await?;
    let uid: Uuid = id
        .parse()
        .map_err(|_| UcError::invalid_argument("invalid user id"))?;
    let row = user::get_by_id(&state.pool, uid).await?;
    Ok(Json(UserResource {
        id: Some(row.id.to_string()),
        user_name: row.name.clone(),
        display_name: None,
        emails: None,
        name: None,
        active: Some(row.is_enabled()),
        external_id: row.external_id,
    }))
}

pub async fn update_user(
    State(state): State<AppState>,
    Extension(claims): Extension<Arc<UcClaims>>,
    Path(id): Path<String>,
    Json(req): Json<UserResource>,
) -> Result<Json<UserResource>, UcError> {
    // As upstream, managing users is for the metastore admin alone.
    require_metastore_admin(&state, &claims).await?;
    let uid: Uuid = id
        .parse()
        .map_err(|_| UcError::invalid_argument("invalid user id"))?;
    // A PUT that leaves `active` out leaves the state alone: it used to
    // re-enable a disabled user.
    let state_str = req
        .active
        .map(|active| if active { "ENABLED" } else { "DISABLED" });
    if state_str == Some("DISABLED") {
        refuse_disabling_an_admin(&state, uid).await?;
    }
    let row = user::update(
        &state.pool,
        uid,
        Some(&req.user_name),
        None,
        state_str,
        chrono::Utc::now().timestamp_millis(),
    )
    .await?;
    Ok(Json(UserResource {
        id: Some(row.id.to_string()),
        user_name: row.name.clone(),
        display_name: None,
        emails: None,
        name: None,
        active: Some(row.is_enabled()),
        external_id: row.external_id,
    }))
}

/// As for delete: a disabled metastore admin would leave no one able to
/// manage the catalog, the caller included when it disables itself.
async fn refuse_disabling_an_admin(state: &AppState, uid: Uuid) -> Result<(), UcError> {
    if state.auth_enabled
        && state
            .authorizer
            .authorize(uid, state.metastore_id, uc_types::Privilege::Owner)
            .await?
    {
        return Err(UcError::invalid_argument(
            "cannot disable a metastore admin",
        ));
    }
    Ok(())
}

pub async fn delete_user(
    State(state): State<AppState>,
    Extension(claims): Extension<Arc<UcClaims>>,
    Path(id): Path<String>,
) -> Result<StatusCode, UcError> {
    // As upstream, managing users is for the metastore admin alone.
    require_metastore_admin(&state, &claims).await?;
    let uid: Uuid = id
        .parse()
        .map_err(|_| UcError::invalid_argument("invalid user id"))?;
    // As upstream: removing the metastore admin would leave no one able to
    // manage the catalog.
    if state.auth_enabled
        && state
            .authorizer
            .authorize(uid, state.metastore_id, uc_types::Privilege::Owner)
            .await?
    {
        return Err(UcError::invalid_argument("cannot delete a metastore admin"));
    }
    user::delete(&state.pool, uid).await?;
    // Their group memberships go with them.
    state.authorizer.remove_memberships_of(uid).await?;
    Ok(StatusCode::NO_CONTENT)
}

pub async fn patch_user(
    State(state): State<AppState>,
    Extension(claims): Extension<Arc<UcClaims>>,
    Path(id): Path<String>,
    Json(req): Json<ScimPatchOp>,
) -> Result<Json<UserResource>, UcError> {
    // As upstream, managing users is for the metastore admin alone.
    require_metastore_admin(&state, &claims).await?;
    let uid: Uuid = id
        .parse()
        .map_err(|_| UcError::invalid_argument("invalid user id"))?;
    // Process SCIM PATCH operations: replace active/userName fields
    let mut new_name: Option<String> = None;
    let mut new_state: Option<String> = None;
    for op in &req.operations {
        if op.op.to_lowercase() == "replace" {
            if let Some(ref val) = op.value {
                if let Some(active) = val.get("active").and_then(|v| v.as_bool()) {
                    new_state = Some(if active {
                        "ENABLED".into()
                    } else {
                        "DISABLED".into()
                    });
                }
                if let Some(name) = val.get("userName").and_then(|v| v.as_str()) {
                    new_name = Some(name.to_string());
                }
            }
        }
    }
    if new_state.as_deref() == Some("DISABLED") {
        refuse_disabling_an_admin(&state, uid).await?;
    }
    let row = user::update(
        &state.pool,
        uid,
        new_name.as_deref(),
        None,
        new_state.as_deref(),
        chrono::Utc::now().timestamp_millis(),
    )
    .await?;
    Ok(Json(UserResource {
        id: Some(row.id.to_string()),
        user_name: row.name.clone(),
        display_name: None,
        emails: None,
        name: None,
        active: Some(row.is_enabled()),
        external_id: row.external_id,
    }))
}

pub async fn get_me(
    State(state): State<AppState>,
    Extension(claims): Extension<Arc<UcClaims>>,
) -> Result<Json<UserResource>, UcError> {
    // The authenticated row; with auth disabled, a synthetic response if
    // `sub` names no user.
    let found = crate::catalog_api::helpers::get_user(&state, &claims)
        .await
        .ok();
    match found {
        Some(user) => Ok(Json(UserResource {
            id: Some(user.id.to_string()),
            user_name: user.name.clone(),
            display_name: None,
            emails: None,
            name: None,
            active: Some(user.is_enabled()),
            external_id: user.external_id,
        })),
        None if !state.auth_enabled => Ok(Json(UserResource {
            id: None,
            user_name: claims.sub.clone(),
            display_name: None,
            emails: None,
            name: None,
            active: Some(true),
            external_id: None,
        })),
        None => Err(UcError::not_found("User", &claims.sub)),
    }
}
