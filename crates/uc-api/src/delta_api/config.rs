use crate::catalog_api::{
    helpers::get_user,
    upstream::{self, Check, Place},
};
use crate::state::AppState;
use axum::{
    extract::{Query, State},
    Extension, Json,
};
use std::sync::Arc;
use uc_auth::UcClaims;
use uc_db::repos::catalog;
use uc_errors::UcError;
use uc_openapi::delta::DeltaCatalogConfig;
use uc_types::Privilege;

/// The endpoints this server serves, relative to `/delta`.
const ENDPOINTS: &[&str] = &[
    "POST /v1/catalogs/{catalog}/schemas/{schema}/staging-tables",
    "POST /v1/catalogs/{catalog}/schemas/{schema}/tables",
    "GET /v1/catalogs/{catalog}/schemas/{schema}/tables/{table}",
    "POST /v1/catalogs/{catalog}/schemas/{schema}/tables/{table}",
    "DELETE /v1/catalogs/{catalog}/schemas/{schema}/tables/{table}",
    "HEAD /v1/catalogs/{catalog}/schemas/{schema}/tables/{table}",
    "POST /v1/catalogs/{catalog}/schemas/{schema}/tables/{table}/rename",
    "GET /v1/catalogs/{catalog}/schemas/{schema}/tables/{table}/credentials",
    "POST /v1/catalogs/{catalog}/schemas/{schema}/tables/{table}/metrics",
    "GET /v1/staging-tables/{table_id}/credentials",
    "GET /v1/temporary-path-credentials",
];

#[derive(serde::Deserialize)]
pub struct ConfigParams {
    pub catalog: Option<String>,
    /// The client's protocol versions. There is one, 1.0.
    #[serde(rename = "protocol-versions")]
    pub _protocol_versions: Option<String>,
}

/// The catalog's configuration and the endpoints served for it, for a caller
/// who can see the catalog.
pub async fn get_config(
    State(state): State<AppState>,
    Extension(claims): Extension<Arc<UcClaims>>,
    Query(p): Query<ConfigParams>,
) -> Result<Json<DeltaCatalogConfig>, UcError> {
    let name = p.catalog.filter(|c| !c.is_empty()).ok_or_else(|| {
        UcError::invalid_argument("Must supply a proper catalog in catalog parameter.")
    })?;
    let row = catalog::get_by_name(&state.pool, &name).await?;
    if upstream::enforced(&state) {
        let user = get_user(&state, &claims).await?;
        let check = Check::Read(Place::Catalog(row.id), &Privilege::UseCatalog);
        upstream::require(&state, user.id, check).await?;
    }
    Ok(Json(DeltaCatalogConfig {
        endpoints: ENDPOINTS
            .iter()
            .map(|e| e.replace("{catalog}", &name))
            .collect(),
        protocol_version: "1.0".to_string(),
    }))
}
