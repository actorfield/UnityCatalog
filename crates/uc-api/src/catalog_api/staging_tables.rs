use crate::catalog_api::upstream::{self, Check, Place};
use crate::{catalog_api::helpers::*, state::AppState};
use axum::{extract::State, Extension, Json};
use std::sync::Arc;
use uc_auth::UcClaims;
use uc_db::{
    managed_storage,
    models::staging::StagingTableRow,
    repos::{schema, staging},
};
use uc_errors::UcError;
use uc_openapi::catalog::{CreateStagingTable, StagingTableInfo};
use uc_types::Privilege;
use uuid::Uuid;

pub async fn create(
    State(state): State<AppState>,
    Extension(claims): Extension<Arc<UcClaims>>,
    Json(req): Json<CreateStagingTable>,
) -> Result<Json<StagingTableInfo>, UcError> {
    let schema = schema::get_by_full_name(&state.pool, &req.catalog_name, &req.schema_name).await?;

    if state.auth_enabled {
        let user = get_user(&state, &claims).await?;
        require(&state, user.id, schema.id, Privilege::CreateTable).await?;
        // CREATE_STAGING_TABLE: the same as creating a table.
        let check = Check::Create(Place::schema(&schema), &[Privilege::CreateTable]);
        upstream::require(&state, user.id, check).await?;
    }

    let id = Uuid::now_v7();
    let now = now_ms();

    let staging_location =
        staging_location(&state, &req.catalog_name, &req.schema_name, schema.id, id).await;

    let row = StagingTableRow {
        id,
        schema_id: schema.id,
        name: req.name.clone(),
        staging_location: staging_location.clone(),
        created_at: now,
        created_by: auth_principal(&state, &claims),
        accessed_at: now,
        stage_committed: false,
        stage_committed_at: None,
        purge_state: 0,
        num_cleanup_retries: 0,
        last_cleanup_at: None,
    };
    staging::create(&state.pool, &row).await?;

    // Grant owner on the staging table for auth validation during commit
    if state.auth_enabled {
        if let Ok(user) = get_user(&state, &claims).await {
            state
                .authorizer
                .grant(user.id, id, Privilege::Owner)
                .await?;
        }
    }

    Ok(Json(StagingTableInfo {
        id,
        name: req.name,
        table_id: id,
        staging_location,
        schema_name: req.schema_name,
        catalog_name: req.catalog_name,
    }))
}

/// Where a staging table's data goes: under the storage root of its schema or
/// catalog, or a local temp path when none is configured (dev mode).
pub(crate) async fn staging_location(
    state: &AppState,
    catalog: &str,
    schema: &str,
    schema_id: Uuid,
    id: Uuid,
) -> String {
    match managed_storage::resolve_storage_root(&state.pool, catalog, schema).await {
        Ok(root) => managed_storage::staging_table_location(&root, schema_id, id),
        Err(_) => format!("file:///tmp/uc/staging/{catalog}/{schema}/{id}"),
    }
}
