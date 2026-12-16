use crate::catalog_api::helpers::require_owner_for;
use crate::catalog_api::upstream::{self, Check, Place};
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
    models::function::{FunctionParamRow, FunctionRow},
    repos::{catalog, function, property, schema},
};
use uc_errors::UcError;
use uc_openapi::catalog::{
    ColumnTypeName, CreateFunctionRequest, FunctionInfo, FunctionParameterInfo,
    FunctionParameterInfos, ListFunctionsResponse, UpdateFunction,
};
use uc_types::Privilege;
use uuid::Uuid;

#[derive(serde::Deserialize)]
pub struct ListParams {
    pub catalog_name: String,
    pub schema_name: String,
    pub max_results: Option<i64>,
    pub page_token: Option<String>,
}

pub async fn create(
    State(state): State<AppState>,
    Extension(claims): Extension<Arc<UcClaims>>,
    Json(req): Json<CreateFunctionRequest>,
) -> Result<Json<FunctionInfo>, UcError> {
    let fi = req.function_info;
    let schema = schema::get_by_full_name(&state.pool, &fi.catalog_name, &fi.schema_name).await?;
    if state.auth_enabled {
        let user = get_user(&state, &claims).await?;
        require(&state, user.id, schema.id, Privilege::CreateFunction).await?;
        let check = Check::Create(Place::schema(&schema), &[Privilege::CreateFunction]);
        upstream::require(&state, user.id, check).await?;
    }
    validate_sql_name(&fi.name)?;
    state.limits.function(&fi)?;
    if let Some(language) = fi.external_language.as_deref() {
        if !state.runtime_allowed(language) {
            return Err(UcError::invalid_argument(format!(
                "external_language '{language}' is not a registered runtime: \
                 SQL or one of --function-runtimes"
            )));
        }
    }
    // Managed only, as models: credentials are vended for the location, so a
    // caller must not choose it.
    if fi.storage_location.is_some() {
        return Err(UcError::invalid_argument(
            "storage_location is not accepted for a function; \
             it is derived from the schema's or catalog's storage root",
        ));
    }
    let id = Uuid::now_v7();
    let now = now_ms();
    // No storage root means no storage; any other error is passed through.
    let catalog = catalog::get_by_name(&state.pool, &fi.catalog_name).await?;
    let storage_location = managed_storage::storage_root_of(&catalog, &schema)
        .map(|root| managed_storage::managed_function_location(&root, schema.id, id));
    let row = FunctionRow {
        id,
        schema_id: schema.id,
        name: fi.name.clone(),
        comment: fi.comment.clone(),
        // The creator is granted OWNER below; record it so get/list show it.
        owner: auth_principal(&state, &claims),
        created_at: Some(now),
        created_by: auth_principal(&state, &claims),
        updated_at: None,
        updated_by: None,
        data_type: fi
            .data_type
            .as_ref()
            .map(|t| format!("{:?}", t).to_uppercase()),
        full_data_type: fi.full_data_type.clone(),
        external_language: fi.external_language.clone(),
        is_deterministic: fi.is_deterministic,
        is_null_call: fi.is_null_call,
        parameter_style: fi.parameter_style.clone(),
        routine_body: fi.routine_body.clone(),
        routine_definition: fi.routine_definition.clone(),
        sql_data_access: fi.sql_data_access.clone(),
        security_type: fi.security_type.clone(),
        specific_name: fi.specific_name.clone(),
        storage_location,
    };
    let created = function::create(&state.pool, &row).await?;
    // Insert input params
    if let Some(ref ip) = fi.input_params {
        if let Some(ref params) = ip.parameters {
            let rows: Vec<FunctionParamRow> = params
                .iter()
                .enumerate()
                .map(|(i, p)| FunctionParamRow {
                    id: Uuid::now_v7(),
                    function_id: id,
                    name: p.name.clone(),
                    input_or_return: 0,
                    ordinal_position: i32::try_from(i).unwrap_or(i32::MAX),
                    type_text: p.type_text.clone(),
                    type_json: p.type_json.clone(),
                    type_name: p
                        .type_name
                        .as_ref()
                        .map(|t| format!("{:?}", t).to_uppercase()),
                    type_precision: p.type_precision,
                    type_scale: p.type_scale,
                    type_interval_type: p.type_interval_type.clone(),
                    comment: p.comment.clone(),
                    parameter_mode: p.parameter_mode.clone(),
                    parameter_default: p.parameter_default.clone(),
                })
                .collect();
            function::insert_params(&state.pool, &rows).await?;
        }
    }
    if let Some(ref props) = fi.properties {
        property::replace(&state.pool, id, "function", props).await?;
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
    let (input, _ret) = function::get_params(&state.pool, id).await?;
    let props = property::get_for_entity(&state.pool, id, "function")
        .await
        .ok();
    let info = to_function_info(created, &fi.catalog_name, &fi.schema_name, input, props);
    Ok(Json(named(&state, info).await?))
}

pub async fn list(
    State(state): State<AppState>,
    Extension(claims): Extension<Arc<UcClaims>>,
    Query(params): Query<ListParams>,
) -> Result<Json<ListFunctionsResponse>, UcError> {
    let schema =
        schema::get_by_full_name(&state.pool, &params.catalog_name, &params.schema_name).await?;
    // A non-positive max_results means "unspecified", not "an empty page". It
    // used to reach the repo layer and underflow there.
    let max = params
        .max_results
        .filter(|n| *n > 0)
        .unwrap_or(50)
        .min(1000);
    let (rows, next_token) =
        function::list(&state.pool, schema.id, params.page_token.as_deref(), max).await?;
    // #1105: filter to only functions the caller can see when auth is enabled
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
    let rows: Vec<_> = rows
        .into_iter()
        .filter(|r| visible_ids.contains(&r.id))
        .collect();
    // As `get` shows them, read for the whole page at once.
    let ids: Vec<Uuid> = rows.iter().map(|r| r.id).collect();
    let mut props = property::get_for_entities(&state.pool, &ids, "function").await?;
    let mut functions: Vec<_> = rows
        .into_iter()
        .map(|r| {
            let p = props.remove(&r.id);
            to_function_info(r, &params.catalog_name, &params.schema_name, vec![], p)
        })
        .collect();
    for f in &mut functions {
        name_principals(&state, f).await?;
    }
    Ok(Json(ListFunctionsResponse {
        functions,
        next_page_token: next_token,
    }))
}

pub async fn get(
    State(state): State<AppState>,
    Extension(claims): Extension<Arc<UcClaims>>,
    Path(full_name): Path<String>,
) -> Result<Json<FunctionInfo>, UcError> {
    let (cat, sch, func) = split3(&full_name)?;
    let schema = schema::get_by_full_name(&state.pool, cat, sch).await?;
    let row = function::get_by_schema_and_name(&state.pool, schema.id, func).await?;
    require_view(
        &state,
        &claims,
        Place::object(&schema, row.id),
        Privilege::Execute,
    )
    .await?;
    function_info(&state, row, cat, sch).await
}

/// Update a function's comment, owner or properties. Needs OWNER or MANAGE on
/// the function (directly or from its schema or catalog). Changing the owner
/// needs OWNER; giving it to someone other than yourself needs a metastore
/// admin, as upstream.
pub async fn update(
    State(state): State<AppState>,
    Extension(claims): Extension<Arc<UcClaims>>,
    Path(full_name): Path<String>,
    Json(req): Json<UpdateFunction>,
) -> Result<Json<FunctionInfo>, UcError> {
    let (cat, sch, func) = split3(&full_name)?;
    let schema = schema::get_by_full_name(&state.pool, cat, sch).await?;
    let existing = function::get_by_schema_and_name(&state.pool, schema.id, func).await?;
    if state.auth_enabled {
        let user = get_user(&state, &claims).await?;
        require_any(
            &state,
            user.id,
            existing.id,
            &[Privilege::Owner, Privilege::Manage],
        )
        .await?;
        // As upstream: a metastore admin, or UPDATE_FUNCTION.
        let admin = state
            .authorizer
            .authorize(user.id, state.metastore_id, Privilege::Owner)
            .await?;
        if !admin {
            let place = Place::object(&schema, existing.id);
            upstream::require(&state, user.id, Check::Manage(place)).await?;
        }
    }
    let transfer = check_owner_transfer(
        &state,
        &claims,
        existing.id,
        req.owner.as_deref(),
        TransferTo::SelfUnlessAdmin,
    )
    .await?;
    state.limits.comment("function", req.comment.as_deref())?;
    state.limits.properties(req.properties.as_ref())?;
    let row = function::update(
        &state.pool,
        existing.id,
        req.comment.as_deref(),
        transfer.as_ref().map(|t| t.stored_owner.as_str()),
        now_ms(),
        auth_principal(&state, &claims).as_deref(),
    )
    .await?;
    if let Some(ref props) = req.properties {
        property::replace(&state.pool, existing.id, "function", props).await?;
    }
    if let Some(t) = &transfer {
        t.apply(&state, existing.id).await?;
    }
    function_info(&state, row, cat, sch).await
}

pub async fn delete(
    State(state): State<AppState>,
    Extension(claims): Extension<Arc<UcClaims>>,
    Path(full_name): Path<String>,
) -> Result<StatusCode, UcError> {
    let (cat, sch, func) = split3(&full_name)?;
    let schema = schema::get_by_full_name(&state.pool, cat, sch).await?;
    let existing = function::get_by_schema_and_name(&state.pool, schema.id, func).await?;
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
    property::delete_for_entity(&state.pool, existing.id, "function").await?;
    function::delete(&state.pool, existing.id).await?;
    remove_authorizations(&state, existing.id).await?;
    Ok(StatusCode::OK)
}

async fn function_info(
    state: &AppState,
    row: FunctionRow,
    cat: &str,
    sch: &str,
) -> Result<Json<FunctionInfo>, UcError> {
    let (input, _ret) = function::get_params(&state.pool, row.id).await?;
    let props = property::get_for_entity(&state.pool, row.id, "function")
        .await
        .ok();
    Ok(Json(
        named(state, to_function_info(row, cat, sch, input, props)).await?,
    ))
}

fn parse_col_type_name(s: &str) -> Option<ColumnTypeName> {
    match s {
        "BOOLEAN" => Some(ColumnTypeName::Boolean),
        "BYTE" => Some(ColumnTypeName::Byte),
        "SHORT" => Some(ColumnTypeName::Short),
        "INT" => Some(ColumnTypeName::Int),
        "LONG" => Some(ColumnTypeName::Long),
        "FLOAT" => Some(ColumnTypeName::Float),
        "DOUBLE" => Some(ColumnTypeName::Double),
        "DATE" => Some(ColumnTypeName::Date),
        "TIMESTAMP" => Some(ColumnTypeName::Timestamp),
        "TIMESTAMP_NTZ" => Some(ColumnTypeName::TimestampNtz),
        "STRING" => Some(ColumnTypeName::String),
        "BINARY" => Some(ColumnTypeName::Binary),
        "DECIMAL" => Some(ColumnTypeName::Decimal),
        "ARRAY" => Some(ColumnTypeName::Array),
        "STRUCT" => Some(ColumnTypeName::Struct),
        "MAP" => Some(ColumnTypeName::Map),
        "NULL" => Some(ColumnTypeName::Null),
        _ => None,
    }
}

fn to_function_info(
    r: FunctionRow,
    cat: &str,
    sch: &str,
    input: Vec<FunctionParamRow>,
    props: Option<std::collections::HashMap<String, String>>,
) -> FunctionInfo {
    let params: Vec<FunctionParameterInfo> = input
        .into_iter()
        .map(|p| {
            let type_name = p.type_name.as_deref().and_then(parse_col_type_name);
            FunctionParameterInfo {
                name: p.name,
                type_text: p.type_text,
                type_json: p.type_json,
                type_name,
                type_precision: p.type_precision,
                type_scale: p.type_scale,
                type_interval_type: p.type_interval_type,
                position: Some(p.ordinal_position),
                parameter_type: p.parameter_mode.as_ref().map(|_| "PARAM".to_string()),
                parameter_mode: p.parameter_mode,
                parameter_default: p.parameter_default,
                comment: p.comment,
            }
        })
        .collect();
    FunctionInfo {
        name: r.name.clone(),
        catalog_name: cat.to_string(),
        schema_name: sch.to_string(),
        input_params: Some(FunctionParameterInfos {
            parameters: Some(params),
        }),
        return_params: None,
        data_type: None,
        full_data_type: r.full_data_type,
        routine_body: r.routine_body,
        routine_definition: r.routine_definition,
        parameter_style: r.parameter_style,
        is_deterministic: r.is_deterministic,
        sql_data_access: r.sql_data_access,
        is_null_call: r.is_null_call,
        security_type: r.security_type,
        specific_name: r.specific_name,
        comment: r.comment,
        properties: props,
        full_name: Some(format!("{}.{}.{}", cat, sch, r.name)),
        owner: r.owner,
        created_at: r.created_at,
        created_by: r.created_by,
        updated_at: r.updated_at,
        updated_by: r.updated_by,
        function_id: Some(r.id),
        external_language: r.external_language,
        storage_location: r.storage_location,
    }
}
