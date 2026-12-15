use crate::catalog_api::temp_credentials::{vend_path, vend_staging, vend_table};
use crate::state::AppState;
use axum::{
    extract::{Path, Query, State},
    Extension, Json,
};
use std::sync::Arc;
use uc_auth::UcClaims;
use uc_db::repos::table;
use uc_errors::UcError;
use uc_openapi::catalog::{CredentialOperation, TemporaryCredentials};
use uc_openapi::delta::{
    DeltaCredentialOperation, DeltaCredentialsResponse, DeltaStorageCredential,
};
use uuid::Uuid;

#[derive(serde::Deserialize)]
pub struct OperationParam {
    pub operation: DeltaCredentialOperation,
}

#[derive(serde::Deserialize)]
pub struct PathCredParams {
    pub location: String,
    pub operation: DeltaCredentialOperation,
}

fn catalog_op(op: &DeltaCredentialOperation) -> CredentialOperation {
    match op {
        DeltaCredentialOperation::Read => CredentialOperation::Read,
        DeltaCredentialOperation::ReadWrite => CredentialOperation::ReadWrite,
    }
}

/// The credentials in the Delta API's shape, for `prefix`.
pub fn storage_credentials(
    prefix: String,
    operation: DeltaCredentialOperation,
    creds: TemporaryCredentials,
) -> Vec<DeltaStorageCredential> {
    match creds.aws_temp_credentials {
        Some(aws) => vec![DeltaStorageCredential {
            prefix,
            operation,
            config: Some(serde_json::json!({
                "awsAccessKey": aws.access_key_id,
                "awsSecretKey": aws.secret_access_key,
                "awsSessionToken": aws.session_token,
            })),
            expiration_time_ms: creds.expiration_time,
        }],
        None => vec![],
    }
}

fn response(
    prefix: String,
    operation: DeltaCredentialOperation,
    creds: TemporaryCredentials,
) -> Json<DeltaCredentialsResponse> {
    Json(DeltaCredentialsResponse {
        storage_credentials: storage_credentials(prefix, operation, creds),
    })
}

/// A table's credentials, on the rules of `temporary-table-credentials`.
pub async fn get_table_credentials(
    State(state): State<AppState>,
    Extension(claims): Extension<Arc<UcClaims>>,
    Path((catalog, schema, table)): Path<(String, String, String)>,
    Query(p): Query<OperationParam>,
) -> Result<Json<DeltaCredentialsResponse>, UcError> {
    crate::audit::note("name", format!("{catalog}.{schema}.{table}"));
    let schema_row = uc_db::repos::schema::get_by_full_name(&state.pool, &catalog, &schema).await?;
    let row = table::get_by_schema_and_name(&state.pool, schema_row.id, &table).await?;
    let creds = vend_table(&state, &claims, row.id, &catalog_op(&p.operation)).await?;
    Ok(response(row.url.unwrap_or_default(), p.operation, creds))
}

/// A staging table's credentials: its creator's, read-write.
pub async fn get_staging_credentials(
    State(state): State<AppState>,
    Extension(claims): Extension<Arc<UcClaims>>,
    Path(table_id): Path<String>,
) -> Result<Json<DeltaCredentialsResponse>, UcError> {
    let id: Uuid = table_id
        .parse()
        .map_err(|_| UcError::invalid_argument("invalid table_id"))?;
    let (location, creds) = vend_staging(&state, &claims, id).await?;
    Ok(response(
        location,
        DeltaCredentialOperation::ReadWrite,
        creds,
    ))
}

/// A path's credentials, on the rules of `temporary-path-credentials`.
pub async fn get_path_credentials(
    State(state): State<AppState>,
    Extension(claims): Extension<Arc<UcClaims>>,
    Query(p): Query<PathCredParams>,
) -> Result<Json<DeltaCredentialsResponse>, UcError> {
    let creds = vend_path(
        &state,
        &claims,
        &p.location,
        &catalog_op(&p.operation),
        None,
    )
    .await?;
    Ok(response(p.location, p.operation, creds))
}
