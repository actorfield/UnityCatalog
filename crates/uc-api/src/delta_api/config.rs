use crate::state::AppState;
use axum::{extract::State, Extension, Json};
use std::sync::Arc;
use uc_auth::UcClaims;
use uc_errors::UcError;
use uc_openapi::delta::DeltaCatalogConfig;

/// Any signed-in caller: it lists the endpoints this server serves and
/// reads no catalog data.
pub async fn get_config(
    State(_state): State<AppState>,
    Extension(_claims): Extension<Arc<UcClaims>>,
) -> Result<Json<DeltaCatalogConfig>, UcError> {
    Ok(Json(DeltaCatalogConfig {
        endpoints: vec![],
        protocol_version: "1".to_string(),
    }))
}
