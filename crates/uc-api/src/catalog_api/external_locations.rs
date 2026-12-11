use crate::{
    catalog_api::{
        helpers::*,
        locations::validate_location,
        upstream::{self, Check},
    },
    state::AppState,
};
use axum::{
    extract::{Path, Query, State},
    http::StatusCode,
    Extension, Json,
};
use std::sync::Arc;
use uc_auth::UcClaims;
use uc_db::{
    models::external_location::ExternalLocationRow,
    repos::{credential, external_location},
};
use uc_errors::UcError;
use uc_openapi::catalog::{
    CreateExternalLocation, ExternalLocationInfo, ListExternalLocationsResponse,
    UpdateExternalLocation,
};
use uc_types::Privilege;
use uuid::Uuid;

#[derive(serde::Deserialize)]
pub struct ListParams {
    pub max_results: Option<i64>,
    pub page_token: Option<String>,
}

pub async fn create(
    State(state): State<AppState>,
    Extension(claims): Extension<Arc<UcClaims>>,
    Json(req): Json<CreateExternalLocation>,
) -> Result<Json<ExternalLocationInfo>, UcError> {
    if state.auth_enabled {
        let user = get_user(&state, &claims).await?;
        require(
            &state,
            user.id,
            state.metastore_id,
            Privilege::CreateExternalLocation,
        )
        .await?;
    }
    validate_location(&req.url)?;
    let cred = credential::get_by_name(&state.pool, &req.credential_name).await?;
    // Also require OWNER or CREATE_EXTERNAL_LOCATION on the referenced credential
    if state.auth_enabled {
        let user = get_user(&state, &claims).await?;
        require(&state, user.id, cred.id, Privilege::CreateExternalLocation).await?;
    }
    let id = Uuid::now_v7();
    let row = ExternalLocationRow {
        id,
        name: req.name.clone(),
        url: req.url.clone(),
        comment: req.comment.clone(),
        owner: None,
        credential_id: cred.id,
        created_at: Some(now_ms()),
        created_by: auth_principal(&state, &claims),
        updated_at: None,
        updated_by: None,
    };
    let created = external_location::create(&state.pool, &row).await?;
    if state.auth_enabled {
        if let Ok(user) = get_user(&state, &claims).await {
            state
                .authorizer
                .grant(user.id, id, Privilege::Owner)
                .await?;
        }
    }
    Ok(Json(
        named(&state, to_ext_loc_info(created, &req.credential_name)).await?,
    ))
}

/// Every location, under the cascade model; under the upstream model, those
/// the caller may get.
pub async fn list(
    State(state): State<AppState>,
    Extension(claims): Extension<Arc<UcClaims>>,
    Query(params): Query<ListParams>,
) -> Result<Json<ListExternalLocationsResponse>, UcError> {
    // A non-positive max_results means "unspecified", not "an empty page". It
    // used to reach the repo layer and underflow there.
    let max = params
        .max_results
        .filter(|n| *n > 0)
        .unwrap_or(50)
        .min(1000);
    let (rows, next_token) =
        external_location::list(&state.pool, params.page_token.as_deref(), max).await?;
    let viewer = if upstream::enforced(&state) {
        Some(get_user(&state, &claims).await?.id)
    } else {
        None
    };
    let mut external_locations = Vec::with_capacity(rows.len());
    for r in rows {
        if let Some(user) = viewer {
            if !upstream::allows(&state, user, Check::Location(r.id)).await? {
                continue;
            }
        }
        let cred_name = credential::get_by_id(&state.pool, r.credential_id)
            .await
            .map(|c| c.name)
            .unwrap_or_default();
        external_locations.push(named(&state, to_ext_loc_info(r, &cred_name)).await?);
    }
    Ok(Json(ListExternalLocationsResponse {
        external_locations,
        next_page_token: next_token,
    }))
}

/// Open to every caller under the cascade model; under the upstream model,
/// its LIST_AND_GET expression.
pub async fn get(
    State(state): State<AppState>,
    Extension(claims): Extension<Arc<UcClaims>>,
    Path(name): Path<String>,
) -> Result<Json<ExternalLocationInfo>, UcError> {
    let row = external_location::get_by_name(&state.pool, &name).await?;
    if upstream::enforced(&state) {
        let user = get_user(&state, &claims).await?;
        upstream::require(&state, user.id, Check::Location(row.id)).await?;
    }
    let cred = credential::get_by_id(&state.pool, row.credential_id).await?;
    Ok(Json(named(&state, to_ext_loc_info(row, &cred.name)).await?))
}

pub async fn update(
    State(state): State<AppState>,
    Extension(claims): Extension<Arc<UcClaims>>,
    Path(name): Path<String>,
    Json(req): Json<UpdateExternalLocation>,
) -> Result<Json<ExternalLocationInfo>, UcError> {
    let existing = external_location::get_by_name(&state.pool, &name).await?;
    if let Some(ref url) = req.url {
        validate_location(url)?;
    }
    let user = if state.auth_enabled {
        let user = get_user(&state, &claims).await?;
        require(&state, user.id, existing.id, Privilege::Owner).await?;
        Some(user)
    } else {
        None
    };
    let effective_name = req.new_name.as_deref().unwrap_or(&name);
    let now = now_ms();
    // A new credential needs what create asks of it: OWNER or
    // CREATE_EXTERNAL_LOCATION on that credential.
    let new_cred_id = if let Some(ref cred_name) = req.credential_name {
        let cred = credential::get_by_name(&state.pool, cred_name).await?;
        if let Some(ref user) = user {
            if cred.id != existing.credential_id {
                require(&state, user.id, cred.id, Privilege::CreateExternalLocation).await?;
            }
        }
        Some(cred.id)
    } else {
        None
    };
    let transfer = check_owner_transfer(
        &state,
        &claims,
        existing.id,
        req.owner.as_deref(),
        TransferTo::Anyone,
    )
    .await?;
    external_location::update(
        &state.pool,
        existing.id,
        req.new_name.as_deref(),
        req.url.as_deref(),
        req.comment.as_deref(),
        transfer.as_ref().map(|t| t.stored_owner.as_str()),
        new_cred_id,
        now,
        auth_principal(&state, &claims).as_deref(),
    )
    .await?;
    if let Some(t) = &transfer {
        t.apply(&state, existing.id).await?;
    }
    let updated = external_location::get_by_name(&state.pool, effective_name).await?;
    // Get credential name for response
    let cred = credential::get_by_id(&state.pool, updated.credential_id).await?;
    Ok(Json(
        named(&state, to_ext_loc_info(updated, &cred.name)).await?,
    ))
}

pub async fn delete(
    State(state): State<AppState>,
    Extension(claims): Extension<Arc<UcClaims>>,
    Path(name): Path<String>,
) -> Result<StatusCode, UcError> {
    if state.auth_enabled {
        let existing = external_location::get_by_name(&state.pool, &name).await?;
        let user = get_user(&state, &claims).await?;
        require(&state, user.id, existing.id, Privilege::Owner).await?;
    }
    external_location::delete(&state.pool, &name).await?;
    Ok(StatusCode::OK)
}

fn to_ext_loc_info(r: ExternalLocationRow, cred_name: &str) -> ExternalLocationInfo {
    ExternalLocationInfo {
        id: r.id,
        name: r.name,
        url: r.url,
        credential_name: cred_name.to_string(),
        comment: r.comment,
        owner: r.owner,
        created_at: r.created_at,
        created_by: r.created_by,
        updated_at: r.updated_at,
        updated_by: r.updated_by,
    }
}
