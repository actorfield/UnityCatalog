use axum::{
    extract::{Path, Query, State},
    http::StatusCode,
    Extension, Json,
};
use std::sync::Arc;
use uc_auth::UcClaims;
use uc_db::repos::{catalog, property};
use uc_errors::UcError;
use uc_openapi::catalog::{CatalogInfo, CreateCatalog, ListCatalogsResponse, UpdateCatalog};
use uc_types::Privilege;
use uuid::Uuid;

use crate::catalog_api::locations::{authorize_location, claim, LocationUse};
use crate::catalog_api::upstream::{self, Check, Place, UpdateRequest};
use crate::{
    catalog_api::helpers::{
        auth_principal, check_owner_transfer, get_user, name_principals, named,
        remove_authorizations, validate_sql_name, TransferTo,
    },
    state::AppState,
};
use uc_db::models::catalog::CatalogRow;

fn to_catalog_info(
    r: CatalogRow,
    properties: Option<std::collections::HashMap<String, String>>,
) -> CatalogInfo {
    CatalogInfo {
        name: r.name,
        comment: r.comment,
        properties,
        owner: r.owner,
        created_at: Some(r.created_at),
        created_by: r.created_by,
        updated_at: r.updated_at,
        updated_by: r.updated_by,
        id: Some(r.id),
        storage_root: r.storage_root,
        storage_location: r.storage_location,
    }
}

#[derive(serde::Deserialize)]
pub struct ListParams {
    pub max_results: Option<i64>,
    pub page_token: Option<String>,
}

pub async fn create(
    State(state): State<AppState>,
    Extension(claims): Extension<Arc<UcClaims>>,
    Json(req): Json<CreateCatalog>,
) -> Result<Json<CatalogInfo>, UcError> {
    // Auth: caller needs CREATE_CATALOG on the metastore
    if state.auth_enabled {
        let user = get_user(&state, &claims).await?;
        let allowed = state
            .authorizer
            .authorize(user.id, state.metastore_id, Privilege::CreateCatalog)
            .await?;
        if !allowed {
            return Err(UcError::permission_denied(
                "CREATE CATALOG privilege required on metastore",
            ));
        }
    }

    validate_sql_name(&req.name)?;
    if let Some(ref root) = req.storage_root {
        authorize_location(&state, &claims, root, LocationUse::StorageRoot).await?;
    }
    let id = Uuid::now_v7();
    let now = chrono::Utc::now().timestamp_millis();
    // The creator is both: they own it (granted OWNER below) and made it.
    let creator = auth_principal(&state, &claims);
    let (owner, created_by) = (creator.as_deref(), creator.as_deref());

    let row = catalog::create_claiming(
        &state.pool,
        id,
        &req.name,
        req.comment.as_deref(),
        owner,
        created_by,
        req.storage_root.as_deref(),
        now,
        claim(&state, req.storage_root.as_deref()),
    )
    .await?;

    // Store properties if provided
    if let Some(ref props) = req.properties {
        property::replace(&state.pool, id, "catalog", props).await?;
    }

    // Grant OWNER to the creator
    if state.auth_enabled {
        if let Ok(user) = get_user(&state, &claims).await {
            state
                .authorizer
                .grant(user.id, id, Privilege::Owner)
                .await?;
            // Catalog is a child of the metastore in the hierarchy
            state
                .authorizer
                .add_hierarchy_child(state.metastore_id, id)
                .await?;
        }
    }

    let props = property::get_for_entity(&state.pool, id, "catalog")
        .await
        .ok();

    Ok(Json(named(&state, to_catalog_info(row, props)).await?))
}

/// Every catalog, under the cascade model; under the upstream model, those the
/// caller may get.
pub async fn list(
    State(state): State<AppState>,
    Extension(claims): Extension<Arc<UcClaims>>,
    Query(params): Query<ListParams>,
) -> Result<Json<ListCatalogsResponse>, UcError> {
    // A non-positive max_results means "unspecified", not "an empty page". It
    // used to reach the repo layer and underflow there.
    let max = params
        .max_results
        .filter(|n| *n > 0)
        .unwrap_or(50)
        .min(1000);
    let (mut rows, next_token) =
        catalog::list(&state.pool, params.page_token.as_deref(), max).await?;
    if upstream::enforced(&state) {
        let user = get_user(&state, &claims).await?;
        let mut visible = Vec::with_capacity(rows.len());
        for r in rows {
            let check = Check::Read(Place::Catalog(r.id), &Privilege::UseCatalog);
            if upstream::allows(&state, user.id, check).await? {
                visible.push(r);
            }
        }
        rows = visible;
    }

    // Properties are loaded per catalog on get, not for a list.
    let mut catalogs: Vec<_> = rows.into_iter().map(|r| to_catalog_info(r, None)).collect();
    for c in &mut catalogs {
        name_principals(&state, c).await?;
    }

    Ok(Json(ListCatalogsResponse {
        catalogs,
        next_page_token: next_token,
    }))
}

/// Open to every caller under the cascade model; under the upstream model,
/// GET_CATALOG.
pub async fn get(
    State(state): State<AppState>,
    Extension(claims): Extension<Arc<UcClaims>>,
    Path(name): Path<String>,
) -> Result<Json<CatalogInfo>, UcError> {
    let row = catalog::get_by_name(&state.pool, &name).await?;
    if upstream::enforced(&state) {
        let user = get_user(&state, &claims).await?;
        let check = Check::Read(Place::Catalog(row.id), &Privilege::UseCatalog);
        upstream::require(&state, user.id, check).await?;
    }
    let props = property::get_for_entity(&state.pool, row.id, "catalog")
        .await
        .ok();

    Ok(Json(named(&state, to_catalog_info(row, props)).await?))
}

pub async fn update(
    State(state): State<AppState>,
    Extension(claims): Extension<Arc<UcClaims>>,
    Path(name): Path<String>,
    Json(req): Json<UpdateCatalog>,
) -> Result<Json<CatalogInfo>, UcError> {
    let existing = catalog::get_by_name(&state.pool, &name).await?;

    // Auth: OWNER on this catalog, or the metastore
    if state.auth_enabled {
        let user = get_user(&state, &claims).await?;
        let allowed = state.authorizer.owns(user.id, existing.id).await?;
        if !allowed {
            return Err(UcError::permission_denied(
                "OWNER privilege required on catalog",
            ));
        }
        let place = Place::Catalog(existing.id);
        upstream::require_update(&state, user.id, place, req.update(), &[]).await?;
    }

    let now = chrono::Utc::now().timestamp_millis();
    let updater = auth_principal(&state, &claims);
    let transfer = check_owner_transfer(
        &state,
        &claims,
        existing.id,
        req.owner.as_deref(),
        TransferTo::Anyone,
    )
    .await?;

    let row = catalog::update(
        &state.pool,
        &name,
        req.new_name.as_deref(),
        req.comment.as_deref(),
        transfer.as_ref().map(|t| t.stored_owner.as_str()),
        updater.as_deref(),
        now,
    )
    .await?;
    if let Some(t) = &transfer {
        t.apply(&state, row.id).await?;
    }

    if let Some(ref props) = req.properties {
        if !props.is_empty() {
            property::replace(&state.pool, row.id, "catalog", props).await?;
        }
    }

    let props = property::get_for_entity(&state.pool, row.id, "catalog")
        .await
        .ok();

    Ok(Json(named(&state, to_catalog_info(row, props)).await?))
}

#[derive(serde::Deserialize)]
pub struct DeleteParams {
    pub force: Option<bool>,
}

pub async fn delete(
    State(state): State<AppState>,
    Extension(claims): Extension<Arc<UcClaims>>,
    Path(name): Path<String>,
    Query(params): Query<DeleteParams>,
) -> Result<StatusCode, UcError> {
    let existing = catalog::get_by_name(&state.pool, &name).await?;

    // The catalog's owner or a metastore admin: within upstream's delete
    // expression (metastore OWNER, or catalog OWNER/MANAGE), so the upstream
    // model asks nothing more.
    if state.auth_enabled {
        let user = get_user(&state, &claims).await?;
        let allowed = state.authorizer.owns(user.id, existing.id).await?;
        if !allowed {
            return Err(UcError::permission_denied(
                "OWNER privilege required on catalog",
            ));
        }
    }

    let force = params.force.unwrap_or(false);

    // Check for child schemas before deletion
    let (schemas, _) = uc_db::repos::schema::list(&state.pool, existing.id, None, 1).await?;
    if !schemas.is_empty() {
        if !force {
            return Err(UcError::new(
                uc_errors::ErrorCode::FailedPrecondition,
                format!(
                    "Catalog '{}' is not empty. Use force=true to force deletion.",
                    name
                ),
            ));
        }
        // force=true: delete all child schemas (with their children)
        let (all_schemas, _) =
            uc_db::repos::schema::list(&state.pool, existing.id, None, 10000).await?;
        for schema in all_schemas {
            delete_schema_children(&state, schema.id).await?;
            property::delete_for_entity(&state.pool, schema.id, "schema").await?;
            uc_db::repos::schema::delete(&state.pool, schema.id).await?;
            remove_authorizations(&state, schema.id).await?;
        }
    }

    property::delete_for_entity(&state.pool, existing.id, "catalog").await?;
    catalog::delete(&state.pool, &name).await?;
    // Its grants and its link under the metastore.
    remove_authorizations(&state, existing.id).await?;

    Ok(StatusCode::OK)
}

/// Delete all children of a schema (tables, volumes, functions, models)
/// without deleting the schema itself, and forget each in the policy store:
/// its grants and its link under the schema.
pub(crate) async fn delete_schema_children(
    state: &AppState,
    schema_id: Uuid,
) -> Result<(), UcError> {
    use uc_db::repos::{function, model, table, volume};
    let pool = &state.pool;

    // Tables, with columns and properties.
    let (tables, _) = table::list(pool, schema_id, None, 10000).await?;
    for t in tables {
        table::delete_columns(pool, t.id).await?;
        property::delete_for_entity(pool, t.id, "table").await?;
        table::delete(pool, t.id).await?;
        remove_authorizations(state, t.id).await?;
    }
    let (volumes, _) = volume::list(pool, schema_id, None, 10000).await?;
    for v in volumes {
        // With its file objects, and their grants.
        for f in volume::delete(pool, v.id).await? {
            remove_authorizations(state, f).await?;
        }
        remove_authorizations(state, v.id).await?;
    }
    let (funcs, _) = function::list(pool, schema_id, None, 10000).await?;
    for f in funcs {
        function::delete(pool, f.id).await?;
        remove_authorizations(state, f.id).await?;
    }
    // Registered models, with their versions.
    let (models, _) = model::list_models(pool, schema_id, None, 10000).await?;
    for m in models {
        model::delete_model(pool, m.id).await?;
        remove_authorizations(state, m.id).await?;
    }
    Ok(())
}
