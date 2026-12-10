use std::sync::Arc;
use uc_auth::{Authorizer, OidcConfig};
use uc_credentials::CloudCredentialVendor;
use uc_db::AnyPool;
use uuid::Uuid;

use crate::limits::Limits;

/// Shared application state cloned into every axum handler.
#[derive(Clone)]
pub struct AppState {
    pub pool: Arc<AnyPool>,
    pub authorizer: Arc<dyn Authorizer>,
    pub credential_vendor: Arc<CloudCredentialVendor>,
    pub metastore_id: Uuid,
    pub auth_enabled: bool,
    pub config_dir: std::path::PathBuf,
    /// When set, Bearer tokens issued by the configured OIDC issuer are also accepted.
    pub oidc_config: Option<Arc<OidcConfig>>,
    /// Caps on stored metadata; see [`Limits`].
    pub limits: Arc<Limits>,
}

impl AppState {
    // One arg per AppState field; a builder would just move the noise.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        pool: AnyPool,
        authorizer: Arc<dyn Authorizer>,
        credential_vendor: CloudCredentialVendor,
        metastore_id: Uuid,
        auth_enabled: bool,
        config_dir: std::path::PathBuf,
        oidc_config: Option<Arc<OidcConfig>>,
    ) -> Self {
        Self {
            pool: Arc::new(pool),
            authorizer,
            credential_vendor: Arc::new(credential_vendor),
            metastore_id,
            auth_enabled,
            config_dir,
            oidc_config,
            limits: Arc::new(Limits::default()),
        }
    }

    pub fn with_limits(mut self, limits: Limits) -> Self {
        self.limits = Arc::new(limits);
        self
    }
}
