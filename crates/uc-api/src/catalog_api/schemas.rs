use crate::catalog_api::helpers::*;
use crate::catalog_api::locations::{authorize_location, claim, LocationUse};
use crate::catalog_api::upstream::{self, Check, Place, UpdateRequest};
use crate::state::AppState;
use axum::{
    extract::{Path, Query, State},
    http::StatusCode,
    Extension, Json,
};
use std::sync::Arc;
use uc_auth::UcClaims;
use uc_db::repos::{catalog, property, schema};
use uc_errors::UcError;
use uc_openapi::catalog::{CreateSchema, ListSchemasResponse, SchemaInfo, UpdateSchema};
use uc_types::Privilege;
use uuid::Uuid;

#[derive(serde::Deserialize)]
pub struct ListParams {
    pub catalog_name: String,
    pub max_results: Option<i64>,
    pub page_token: Option<String>,
}

pub async fn create(
    State(state): State<AppState>,
    Extension(claims): Extension<Arc<UcClaims>>,
    Json(req): Json<CreateSchema>,
) -> Result<Json<SchemaInfo>, UcError> {
    let catalog = catalog::get_by_name(&state.pool, &req.catalog_name).await?;
    if state.auth_enabled {
        let user = get_user(&state, &claims).await?;
        require(&state, user.id, catalog.id, Privilege::CreateSchema).await?;
        let check = Check::Create(Place::Catalog(catalog.id), &[Privilege::CreateSchema]);
        upstream::require(&state, user.id, check).await?;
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
    let row = schema::create_claiming(
        &state.pool,
        id,
        catalog.id,
        &req.name,
        req.comment.as_deref(),
        owner,
        created_by,
        req.storage_root.as_deref(),
        now,
        claim(&state, req.storage_root.as_deref()),
    )
    .await?;
    if let Some(ref props) = req.properties {
        property::replace(&state.pool, id, "schema", props).await?;
    }
    if state.auth_enabled {
        if let Ok(user) = get_user(&state, &claims).await {
            state
                .authorizer
                .grant(user.id, id, Privilege::Owner)
                .await?;
            state.authorizer.add_hierarchy_child(catalog.id, id).await?;
        }
    }
    let props = property::get_for_entity(&state.pool, id, "schema")
        .await
        .ok();
    Ok(Json(
        named(&state, to_schema_info(row, catalog.name, props)).await?,
    ))
}

pub async fn list(
    State(state): State<AppState>,
    Extension(claims): Extension<Arc<UcClaims>>,
    Query(params): Query<ListParams>,
) -> Result<Json<ListSchemasResponse>, UcError> {
    let catalog = catalog::get_by_name(&state.pool, &params.catalog_name).await?;
    // A non-positive max_results means "unspecified", not "an empty page". It
    // used to reach the repo layer and underflow there.
    let max = params
        .max_results
        .filter(|n| *n > 0)
        .unwrap_or(50)
        .min(1000);
    let (rows, next_token) =
        schema::list(&state.pool, catalog.id, params.page_token.as_deref(), max).await?;
    // #1105: filter to only schemas the caller can see
    let principal = if state.auth_enabled {
        get_user(&state, &claims).await.ok().map(|u| u.id)
    } else {
        None
    };
    let visible_ids: std::collections::HashSet<Uuid> = if state.auth_enabled {
        filter_visible(
            &state,
            principal,
            rows.iter().map(Place::schema).collect(),
            Privilege::UseSchema,
        )
        .await?
        .into_iter()
        .collect()
    } else {
        rows.iter().map(|r| r.id).collect()
    };
    let mut schemas: Vec<_> = rows
        .into_iter()
        .filter(|r| visible_ids.contains(&r.id))
        .map(|r| to_schema_info(r, catalog.name.clone(), None))
        .collect();
    for s in &mut schemas {
        name_principals(&state, s).await?;
    }
    Ok(Json(ListSchemasResponse {
        schemas,
        next_page_token: next_token,
    }))
}

/// Open to every caller under the cascade model; under the upstream model,
/// GET_SCHEMA.
pub async fn get(
    State(state): State<AppState>,
    Extension(claims): Extension<Arc<UcClaims>>,
    Path(full_name): Path<String>,
) -> Result<Json<SchemaInfo>, UcError> {
    let (cat, sch) = split2(&full_name)?;
    let row = schema::get_by_full_name(&state.pool, cat, sch).await?;
    if upstream::enforced(&state) {
        let user = get_user(&state, &claims).await?;
        let check = Check::Read(Place::schema(&row), &Privilege::UseSchema);
        upstream::require(&state, user.id, check).await?;
    }
    let props = property::get_for_entity(&state.pool, row.id, "schema")
        .await
        .ok();
    Ok(Json(
        named(&state, to_schema_info(row, cat.to_string(), props)).await?,
    ))
}

pub async fn update(
    State(state): State<AppState>,
    Extension(claims): Extension<Arc<UcClaims>>,
    Path(full_name): Path<String>,
    Json(req): Json<UpdateSchema>,
) -> Result<Json<SchemaInfo>, UcError> {
    let (cat, sch) = split2(&full_name)?;
    let existing = schema::get_by_full_name(&state.pool, cat, sch).await?;
    if state.auth_enabled {
        let user = get_user(&state, &claims).await?;
        require(&state, user.id, existing.id, Privilege::Owner).await?;
        let place = Place::schema(&existing);
        upstream::require_update(
            &state,
            user.id,
            place,
            req.update(),
            &[Privilege::CreateSchema],
        )
        .await?;
    }
    let now = chrono::Utc::now().timestamp_millis();
    let transfer = check_owner_transfer(
        &state,
        &claims,
        existing.id,
        req.owner.as_deref(),
        TransferTo::Anyone,
    )
    .await?;
    let row = schema::update(
        &state.pool,
        existing.id,
        req.new_name.as_deref(),
        req.comment.as_deref(),
        transfer.as_ref().map(|t| t.stored_owner.as_str()),
        auth_principal(&state, &claims).as_deref(),
        now,
    )
    .await?;
    if let Some(t) = &transfer {
        t.apply(&state, existing.id).await?;
    }
    if let Some(ref props) = req.properties {
        if !props.is_empty() {
            property::replace(&state.pool, row.id, "schema", props).await?;
        }
    }
    let props = property::get_for_entity(&state.pool, row.id, "schema")
        .await
        .ok();
    Ok(Json(
        named(&state, to_schema_info(row, cat.to_string(), props)).await?,
    ))
}

#[derive(serde::Deserialize)]
pub struct DeleteParams {
    pub force: Option<bool>,
}

pub async fn delete(
    State(state): State<AppState>,
    Extension(claims): Extension<Arc<UcClaims>>,
    Path(full_name): Path<String>,
    Query(params): Query<DeleteParams>,
) -> Result<StatusCode, UcError> {
    let (cat, sch) = split2(&full_name)?;
    let existing = schema::get_by_full_name(&state.pool, cat, sch).await?;
    if state.auth_enabled {
        let user = get_user(&state, &claims).await?;
        require(&state, user.id, existing.id, Privilege::Owner).await?;
        upstream::require(&state, user.id, Check::Manage(Place::schema(&existing))).await?;
    }

    let force = params.force.unwrap_or(false);

    // Check for child objects before deletion
    use uc_db::repos::{function, model, table, volume};
    let (tables, _) = table::list(&state.pool, existing.id, None, 1).await?;
    let (volumes, _) = volume::list(&state.pool, existing.id, None, 1).await?;
    let (funcs, _) = function::list(&state.pool, existing.id, None, 1).await?;
    let (models, _) = model::list_models(&state.pool, existing.id, None, 1).await?;

    let has_children =
        !tables.is_empty() || !volumes.is_empty() || !funcs.is_empty() || !models.is_empty();
    if has_children {
        if !force {
            return Err(UcError::new(
                uc_errors::ErrorCode::FailedPrecondition,
                format!(
                    "Schema '{}' is not empty. Use force=true to force deletion.",
                    full_name
                ),
            ));
        }
        super::catalogs::delete_schema_children(&state, existing.id).await?;
    }

    property::delete_for_entity(&state.pool, existing.id, "schema").await?;
    schema::delete(&state.pool, existing.id).await?;
    // Its grants and its link under the catalog.
    remove_authorizations(&state, existing.id).await?;
    Ok(StatusCode::OK)
}

fn to_schema_info(
    r: uc_db::models::schema::SchemaRow,
    catalog_name: String,
    props: Option<std::collections::HashMap<String, String>>,
) -> SchemaInfo {
    let full_name = format!("{}.{}", catalog_name, r.name);
    SchemaInfo {
        name: r.name,
        catalog_name,
        comment: r.comment,
        properties: props,
        full_name: Some(full_name),
        owner: r.owner,
        created_at: Some(r.created_at),
        created_by: r.created_by,
        updated_at: r.updated_at,
        updated_by: r.updated_by,
        schema_id: Some(r.id),
        storage_root: r.storage_root,
        storage_location: r.storage_location,
    }
}
