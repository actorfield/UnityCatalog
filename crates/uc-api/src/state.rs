use std::sync::Arc;
use uc_auth::{Authorizer, AuthzModel, OidcConfig};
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
    /// The `external_language` values a function may name besides `SQL`.
    /// Empty: any, as upstream.
    pub function_runtimes: Arc<[String]>,
    /// The casbin model `authorizer` was built with, for checks that differ
    /// between the models.
    pub authz_model: AuthzModel,
    /// Where audit records go; `None`: none are written. See [`crate::audit`].
    pub audit: Option<Arc<dyn crate::audit::AuditSink>>,
    /// MANAGE maintains a securable but neither changes its grants nor deletes
    /// it: those take OWNER (on it or above) or a metastore admin. Off: as
    /// upstream, MANAGE does both. See `catalog_api::helpers::require_owner_for`.
    pub manage_without_owner_powers: bool,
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
            function_runtimes: Arc::from(Vec::new()),
            authz_model: AuthzModel::default(),
            audit: None,
            manage_without_owner_powers: false,
        }
    }

    pub fn with_limits(mut self, limits: Limits) -> Self {
        self.limits = Arc::new(limits);
        self
    }

    pub fn with_audit(mut self, sink: Arc<dyn crate::audit::AuditSink>) -> Self {
        self.audit = Some(sink);
        self
    }

    pub fn with_manage_without_owner_powers(mut self, on: bool) -> Self {
        self.manage_without_owner_powers = on;
        self
    }

    pub fn with_authz_model(mut self, model: AuthzModel) -> Self {
        self.authz_model = model;
        self
    }

    /// Each value trimmed, and empty ones dropped: clap keeps `"python, java"`
    /// as `["python", " java"]`, and an empty `UC_FUNCTION_RUNTIMES=` as
    /// `[""]`, which would otherwise read as "only SQL".
    pub fn with_function_runtimes(mut self, runtimes: Vec<String>) -> Self {
        self.function_runtimes = runtimes
            .iter()
            .map(|r| r.trim())
            .filter(|r| !r.is_empty())
            .map(String::from)
            .collect();
        self
    }

    /// Whether a function may name `language` as its `external_language`:
    /// `SQL`, or a configured runtime, or anything when none is configured.
    /// Compared without regard to ASCII case.
    pub fn runtime_allowed(&self, language: &str) -> bool {
        self.function_runtimes.is_empty()
            || language.eq_ignore_ascii_case("SQL")
            || self
                .function_runtimes
                .iter()
                .any(|r| r.eq_ignore_ascii_case(language))
    }
}
