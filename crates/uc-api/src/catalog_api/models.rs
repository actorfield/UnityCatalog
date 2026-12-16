use crate::catalog_api::helpers::require_owner_for;
use crate::catalog_api::upstream::{self, Check, Place, UpdateRequest};
use crate::{catalog_api::helpers::*, state::AppState};
use axum::{
    extract::{Path, Query, State},
    http::StatusCode,
    Extension, Json,
};
use std::sync::Arc;
use uc_auth::UcClaims;
use uc_db::{
    managed_storage,
    models::model::{ModelVersionRow, RegisteredModelRow},
    repos::{model, property, schema},
};
use uc_errors::UcError;
use uc_openapi::catalog::{
    CreateModelVersion, CreateRegisteredModel, FinalizeModelVersion, ListModelVersionsResponse,
    ListRegisteredModelsResponse, ModelVersionInfo, ModelVersionStatus, RegisteredModelInfo,
    UpdateModelVersion, UpdateRegisteredModel,
};
use uc_types::Privilege;
use uuid::Uuid;

/// What creating (or renaming into) a model in a schema accepts upstream.
pub(crate) const MODEL_CREATORS: &[Privilege] =
    &[Privilege::CreateModel, Privilege::CreateFunction];

#[derive(serde::Deserialize)]
pub struct ListModelsParams {
    pub catalog_name: Option<String>,
    pub schema_name: Option<String>,
    pub max_results: Option<i64>,
    pub page_token: Option<String>,
}

pub async fn create_model(
    State(state): State<AppState>,
    Extension(claims): Extension<Arc<UcClaims>>,
    Json(req): Json<CreateRegisteredModel>,
) -> Result<Json<RegisteredModelInfo>, UcError> {
    let schema = schema::get_by_full_name(&state.pool, &req.catalog_name, &req.schema_name).await?;
    if state.auth_enabled {
        let user = get_user(&state, &claims).await?;
        require(&state, user.id, schema.id, Privilege::CreateModel).await?;
        let check = Check::Create(Place::schema(&schema), MODEL_CREATORS);
        upstream::require(&state, user.id, check).await?;
    }
    validate_sql_name(&req.name)?;
    let id = Uuid::now_v7();
    let now = now_ms();
    // #1143: auto-derive model storage location from storage_root if not provided
    // As upstream, a model's location is always derived: model-version
    // credentials are vended for it, so a caller must not choose it.
    let model_storage = match req.storage_location {
        Some(_) => {
            return Err(UcError::invalid_argument(
                "storage_location is not accepted for a registered model; \
                 it is derived from the schema's or catalog's storage root",
            ))
        }
        None => match managed_storage::resolve_storage_root(
            &state.pool,
            &req.catalog_name,
            &req.schema_name,
        )
        .await
        {
            Ok(root) => Some(managed_storage::managed_model_location(
                &root, schema.id, id,
            )),
            Err(_) => None,
        },
    };
    let row = RegisteredModelRow {
        id,
        schema_id: schema.id,
        name: req.name.clone(),
        // The creator is granted OWNER below; record it so get/list show it.
        owner: auth_principal(&state, &claims),
        created_at: Some(now),
        created_by: auth_principal(&state, &claims),
        updated_at: None,
        updated_by: None,
        comment: req.comment.clone(),
        url: model_storage,
        max_version_number: Some(0),
    };
    let created = model::create_model(&state.pool, &row).await?;
    if let Some(ref props) = req.properties {
        property::replace(&state.pool, id, "registered_model", props).await?;
    }
    if state.auth_enabled {
        if let Ok(user) = get_user(&state, &claims).await {
            state
                .authorizer
                .grant(user.id, id, Privilege::Owner)
                .await?;
            state.authorizer.add_hierarchy_child(schema.id, id).await?;
        }
    }
    let props = property::get_for_entity(&state.pool, id, "registered_model")
        .await
        .ok();
    let info = to_model_info(created, &req.catalog_name, &req.schema_name, props);
    Ok(Json(named(&state, info).await?))
}

pub async fn list_models(
    State(state): State<AppState>,
    Extension(claims): Extension<Arc<UcClaims>>,
    Query(params): Query<ListModelsParams>,
) -> Result<Json<ListRegisteredModelsResponse>, UcError> {
    let cat = params.catalog_name.as_deref().unwrap_or("");
    let sch = params.schema_name.as_deref().unwrap_or("");
    let schema = schema::get_by_full_name(&state.pool, cat, sch).await?;
    // A non-positive max_results means "unspecified", not "an empty page". It
    // used to reach the repo layer and underflow there.
    let max = params
        .max_results
        .filter(|n| *n > 0)
        .unwrap_or(50)
        .min(1000);
    let (rows, next_token) =
        model::list_models(&state.pool, schema.id, params.page_token.as_deref(), max).await?;
    // #1105: filter to only models the caller can see when auth is enabled
    let principal = if state.auth_enabled {
        get_user(&state, &claims).await.ok().map(|u| u.id)
    } else {
        None
    };
    let visible_ids: std::collections::HashSet<Uuid> = if state.auth_enabled {
        filter_visible(
            &state,
            principal,
            rows.iter().map(|r| Place::object(&schema, r.id)).collect(),
            Privilege::Execute,
        )
        .await?
        .into_iter()
        .collect()
    } else {
        rows.iter().map(|r| r.id).collect()
    };
    let mut registered_models: Vec<_> = rows
        .into_iter()
        .filter(|r| visible_ids.contains(&r.id))
        .map(|r| to_model_info(r, cat, sch, None))
        .collect();
    for m in &mut registered_models {
        name_principals(&state, m).await?;
    }
    Ok(Json(ListRegisteredModelsResponse {
        registered_models,
        next_page_token: next_token,
    }))
}

pub async fn get_model(
    State(state): State<AppState>,
    Extension(claims): Extension<Arc<UcClaims>>,
    Path(full_name): Path<String>,
) -> Result<Json<RegisteredModelInfo>, UcError> {
    let (cat, sch, mdl) = split3(&full_name)?;
    let schema = schema::get_by_full_name(&state.pool, cat, sch).await?;
    let row = model::get_model_by_schema_and_name(&state.pool, schema.id, mdl).await?;
    let read = Check::Read(Place::object(&schema, row.id), &Privilege::Execute);
    require_caller(&state, &claims, &[Privilege::Execute], read).await?;
    let props = property::get_for_entity(&state.pool, row.id, "registered_model")
        .await
        .ok();
    Ok(Json(
        named(&state, to_model_info(row, cat, sch, props)).await?,
    ))
}

pub async fn update_model(
    State(state): State<AppState>,
    Extension(claims): Extension<Arc<UcClaims>>,
    Path(full_name): Path<String>,
    Json(req): Json<UpdateRegisteredModel>,
) -> Result<Json<RegisteredModelInfo>, UcError> {
    let (cat, sch, mdl) = split3(&full_name)?;
    let schema = schema::get_by_full_name(&state.pool, cat, sch).await?;
    let existing = model::get_model_by_schema_and_name(&state.pool, schema.id, mdl).await?;
    if state.auth_enabled {
        let user = get_user(&state, &claims).await?;
        require(&state, user.id, existing.id, Privilege::Owner).await?;
        upstream::require_update(
            &state,
            user.id,
            Place::object(&schema, existing.id),
            req.update(),
            MODEL_CREATORS,
        )
        .await?;
    }
    let now = now_ms();
    if let Some(ref new_name) = req.new_name {
        validate_sql_name(new_name)?;
    }
    let transfer = check_owner_transfer(
        &state,
        &claims,
        existing.id,
        req.owner.as_deref(),
        TransferTo::Anyone,
    )
    .await?;
    model::update_model(
        &state.pool,
        existing.id,
        req.new_name.as_deref(),
        req.comment.as_deref(),
        transfer.as_ref().map(|t| t.stored_owner.as_str()),
        now,
        auth_principal(&state, &claims).as_deref(),
    )
    .await?;
    if let Some(t) = &transfer {
        t.apply(&state, existing.id).await?;
    }
    if let Some(ref props) = req.properties {
        property::replace(&state.pool, existing.id, "registered_model", props).await?;
    }
    let effective_name = req.new_name.as_deref().unwrap_or(mdl);
    let updated = model::get_model_by_schema_and_name(&state.pool, schema.id, effective_name)
        .await
        .unwrap_or_else(|_| existing.clone());
    let props = property::get_for_entity(&state.pool, existing.id, "registered_model")
        .await
        .ok();
    Ok(Json(
        named(&state, to_model_info(updated, cat, sch, props)).await?,
    ))
}

pub async fn delete_model(
    State(state): State<AppState>,
    Extension(claims): Extension<Arc<UcClaims>>,
    Path(full_name): Path<String>,
) -> Result<StatusCode, UcError> {
    let (cat, sch, mdl) = split3(&full_name)?;
    let schema = schema::get_by_full_name(&state.pool, cat, sch).await?;
    let existing = model::get_model_by_schema_and_name(&state.pool, schema.id, mdl).await?;
    if state.auth_enabled {
        let user = get_user(&state, &claims).await?;
        require_any(
            &state,
            user.id,
            existing.id,
            &[Privilege::Owner, Privilege::Manage],
        )
        .await?;
        require_owner_for(&state, user.id, existing.id, "delete it").await?;
        let place = Place::object(&schema, existing.id);
        upstream::require(&state, user.id, Check::Manage(place)).await?;
    }
    property::delete_for_entity(&state.pool, existing.id, "registered_model").await?;
    model::delete_model(&state.pool, existing.id).await?;
    remove_authorizations(&state, existing.id).await?;
    Ok(StatusCode::OK)
}

pub async fn create_version(
    State(state): State<AppState>,
    Extension(claims): Extension<Arc<UcClaims>>,
    Json(req): Json<CreateModelVersion>,
) -> Result<Json<ModelVersionInfo>, UcError> {
    let schema = schema::get_by_full_name(&state.pool, &req.catalog_name, &req.schema_name).await?;
    let model =
        model::get_model_by_schema_and_name(&state.pool, schema.id, &req.model_name).await?;
    // Upstream's CREATE_MODEL_VERSION doesn't exist here yet; the owner may.
    let write = Check::Data(Place::object(&schema, model.id), upstream::MODEL_WRITERS);
    require_caller(&state, &claims, &[Privilege::Owner], write).await?;
    let next_ver = model.max_version_number.unwrap_or(0) + 1;
    let id = Uuid::now_v7();
    let now = now_ms();
    // #1143: derive version storage location from model storage location
    let version_url = model
        .url
        .as_deref()
        .map(|model_loc| managed_storage::managed_model_version_location(model_loc, next_ver));
    let row = ModelVersionRow {
        id,
        registered_model_id: model.id,
        version: Some(next_ver),
        source: req.source.clone(),
        run_id: req.run_id.clone(),
        status: Some("PENDING_REGISTRATION".into()),
        owner: None,
        created_at: Some(now),
        created_by: auth_principal(&state, &claims),
        updated_at: None,
        updated_by: None,
        comment: req.comment.clone(),
        url: version_url,
    };
    let created = model::create_version(&state.pool, &row).await?;
    // Update max_version_number on the parent model
    model::set_max_version(&state.pool, model.id, next_ver).await?;
    let info = to_version_info(
        created,
        &req.catalog_name,
        &req.schema_name,
        &req.model_name,
    );
    Ok(Json(named(&state, info).await?))
}

pub async fn list_versions(
    State(state): State<AppState>,
    Extension(claims): Extension<Arc<UcClaims>>,
    Path(full_name): Path<String>,
) -> Result<Json<ListModelVersionsResponse>, UcError> {
    let (cat, sch, mdl) = split3(&full_name)?;
    let schema = schema::get_by_full_name(&state.pool, cat, sch).await?;
    let model = model::get_model_by_schema_and_name(&state.pool, schema.id, mdl).await?;
    let read = Check::Read(Place::object(&schema, model.id), &Privilege::Execute);
    require_caller(&state, &claims, &[Privilege::Execute], read).await?;
    let rows = model::list_versions(&state.pool, model.id).await?;
    let mut model_versions: Vec<_> = rows
        .into_iter()
        .map(|r| to_version_info(r, cat, sch, mdl))
        .collect();
    for v in &mut model_versions {
        name_principals(&state, v).await?;
    }
    Ok(Json(ListModelVersionsResponse {
        model_versions,
        next_page_token: None,
    }))
}

pub async fn get_version(
    State(state): State<AppState>,
    Extension(claims): Extension<Arc<UcClaims>>,
    Path((full_name, version)): Path<(String, String)>,
) -> Result<Json<ModelVersionInfo>, UcError> {
    let (cat, sch, mdl) = split3(&full_name)?;
    let schema = schema::get_by_full_name(&state.pool, cat, sch).await?;
    let model = model::get_model_by_schema_and_name(&state.pool, schema.id, mdl).await?;
    let ver: i32 = version
        .parse()
        .map_err(|_| UcError::invalid_argument("version must be an integer"))?;
    let read = Check::Read(Place::object(&schema, model.id), &Privilege::Execute);
    require_caller(&state, &claims, &[Privilege::Execute], read).await?;
    let row = model::get_version(&state.pool, model.id, ver).await?;
    Ok(Json(
        named(&state, to_version_info(row, cat, sch, mdl)).await?,
    ))
}

pub async fn update_version(
    State(state): State<AppState>,
    Extension(claims): Extension<Arc<UcClaims>>,
    Path((full_name, version)): Path<(String, String)>,
    Json(req): Json<UpdateModelVersion>,
) -> Result<Json<ModelVersionInfo>, UcError> {
    let (cat, sch, mdl) = split3(&full_name)?;
    let schema = schema::get_by_full_name(&state.pool, cat, sch).await?;
    let model = model::get_model_by_schema_and_name(&state.pool, schema.id, mdl).await?;
    let ver: i32 = version
        .parse()
        .map_err(|_| UcError::invalid_argument("version must be an integer"))?;
    let row = model::get_version(&state.pool, model.id, ver).await?;
    if state.auth_enabled {
        let user = get_user(&state, &claims).await?;
        require(&state, user.id, model.id, Privilege::Owner).await?;
        let place = Place::object(&schema, model.id);
        upstream::require(&state, user.id, Check::Manage(place)).await?;
    }
    let now = now_ms();
    model::update_version(
        &state.pool,
        row.id,
        req.comment.as_deref(),
        now,
        auth_principal(&state, &claims).as_deref(),
    )
    .await?;
    let updated = model::get_version(&state.pool, model.id, ver).await?;
    Ok(Json(
        named(&state, to_version_info(updated, cat, sch, mdl)).await?,
    ))
}

pub async fn delete_version(
    State(state): State<AppState>,
    Extension(claims): Extension<Arc<UcClaims>>,
    Path((full_name, version)): Path<(String, String)>,
) -> Result<StatusCode, UcError> {
    let (cat, sch, mdl) = split3(&full_name)?;
    let schema = schema::get_by_full_name(&state.pool, cat, sch).await?;
    let model = model::get_model_by_schema_and_name(&state.pool, schema.id, mdl).await?;
    let ver: i32 = version
        .parse()
        .map_err(|_| UcError::invalid_argument("version must be an integer"))?;
    let manage = Check::Manage(Place::object(&schema, model.id));
    require_caller(&state, &claims, &[Privilege::Owner], manage).await?;
    model::delete_version(&state.pool, model.id, ver).await?;
    Ok(StatusCode::OK)
}

pub async fn finalize_version(
    State(state): State<AppState>,
    Extension(claims): Extension<Arc<UcClaims>>,
    Path((full_name, version)): Path<(String, String)>,
    Json(req): Json<FinalizeModelVersion>,
) -> Result<Json<ModelVersionInfo>, UcError> {
    let (cat, sch, mdl) = split3(&full_name)?;
    let schema = schema::get_by_full_name(&state.pool, cat, sch).await?;
    let model = model::get_model_by_schema_and_name(&state.pool, schema.id, mdl).await?;
    let ver: i32 = version
        .parse()
        .map_err(|_| UcError::invalid_argument("version must be an integer"))?;
    // CREATE_MODEL_VERSION, as creating the version.
    let write = Check::Data(Place::object(&schema, model.id), upstream::MODEL_WRITERS);
    require_caller(&state, &claims, &[Privilege::Owner], write).await?;
    let row = model::get_version(&state.pool, model.id, ver).await?;
    // Update status via raw query
    let status_str = match req.status {
        ModelVersionStatus::Ready => "READY",
        ModelVersionStatus::PendingRegistration => "PENDING_REGISTRATION",
        ModelVersionStatus::FailedRegistration => "FAILED_REGISTRATION",
        ModelVersionStatus::ModelVersionStatusUnknown => "MODEL_VERSION_STATUS_UNKNOWN",
    };
    model::set_version_status(&state.pool, row.id, status_str).await?;
    let updated = model::get_version(&state.pool, model.id, ver).await?;
    Ok(Json(
        named(&state, to_version_info(updated, cat, sch, mdl)).await?,
    ))
}

fn to_model_info(
    r: RegisteredModelRow,
    cat: &str,
    sch: &str,
    props: Option<std::collections::HashMap<String, String>>,
) -> RegisteredModelInfo {
    RegisteredModelInfo {
        name: r.name.clone(),
        catalog_name: cat.to_string(),
        schema_name: sch.to_string(),
        storage_location: r.url,
        full_name: Some(format!("{}.{}.{}", cat, sch, r.name)),
        comment: r.comment,
        owner: r.owner,
        created_at: r.created_at,
        created_by: r.created_by,
        updated_at: r.updated_at,
        updated_by: r.updated_by,
        id: Some(r.id),
        properties: props,
    }
}

fn parse_model_status(s: Option<&str>) -> Option<ModelVersionStatus> {
    match s {
        Some("READY") => Some(ModelVersionStatus::Ready),
        Some("PENDING_REGISTRATION") => Some(ModelVersionStatus::PendingRegistration),
        Some("FAILED_REGISTRATION") => Some(ModelVersionStatus::FailedRegistration),
        _ => Some(ModelVersionStatus::ModelVersionStatusUnknown),
    }
}

fn to_version_info(r: ModelVersionRow, cat: &str, sch: &str, mdl: &str) -> ModelVersionInfo {
    ModelVersionInfo {
        model_name: Some(mdl.to_string()),
        catalog_name: Some(cat.to_string()),
        schema_name: Some(sch.to_string()),
        version: r.version.map(|v| v as i64),
        source: r.source,
        run_id: r.run_id,
        status: parse_model_status(r.status.as_deref()),
        storage_location: r.url,
        comment: r.comment,
        created_at: r.created_at,
        created_by: r.created_by,
        updated_at: r.updated_at,
        updated_by: r.updated_by,
        id: Some(r.id),
    }
}
