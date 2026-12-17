// Shared test harness. Items are `pub` so each test binary can use them, but
// within this compilation unit rustc sees no reachable path to them.
#![allow(unreachable_pub)]
// Each integration test file is compiled as its own binary and pulls in this
// module separately, so helpers unused by one binary but used by another
// trip dead_code false positives.
#![allow(dead_code)]

use axum::body::to_bytes;
/// Shared test infrastructure for in-process axum handler tests.
///
/// Uses tower::ServiceExt::oneshot() to send requests directly to the axum Router
/// without starting a TCP server. SQLite in-memory database per test.
use axum::{
    body::Body,
    http::{header, Request, StatusCode},
    Router,
};
use serde_json::Value;
use std::sync::Arc;
use tower::ServiceExt;
use uc_api::{
    catalog_api, control_api, delta_api, limits::Limits, middleware::auth_middleware,
    state::AppState,
};
pub use uc_auth::AuthzModel;
use uc_auth::{AllowingAuthorizer, OidcConfig};
use uc_credentials::CloudCredentialVendor;
use uc_db::{store::memory::MemoryLog, AnyPool};

/// Build a test app over an in-memory log store, with AllowingAuthorizer
/// (no-auth mode).
pub async fn build_test_app() -> (Router, AnyPool) {
    build_test_app_with_limits(Limits::default()).await
}

/// [`build_test_app`] with the given metadata limits in place of the defaults.
pub async fn build_test_app_with_limits(limits: Limits) -> (Router, AnyPool) {
    build_test_app_with(|s| s.with_limits(limits)).await
}

/// [`build_test_app`] with `configure` applied to its state.
pub async fn build_test_app_with(
    configure: impl FnOnce(AppState) -> AppState,
) -> (Router, AnyPool) {
    let pool = AnyPool::open(Arc::new(MemoryLog::new()))
        .await
        .expect("in-memory log store");

    let metastore = uc_db::repos::metastore::get_or_init(&pool, "test-metastore")
        .await
        .expect("metastore init");

    // Write keys to a temp dir so JWKS endpoint can serve certs.json
    let config_dir = std::env::temp_dir().join(format!("uc_test_{}", uuid::Uuid::now_v7()));
    std::fs::create_dir_all(&config_dir).expect("create config dir");

    let state = AppState::new(
        pool.clone(),
        Arc::new(AllowingAuthorizer),
        CloudCredentialVendor::new(),
        metastore.id,
        false, // no-auth
        config_dir,
        None, // no OIDC in tests
    );
    let state = configure(state);

    let app = Router::new()
        .merge(catalog_api::router(state.clone()))
        .merge(control_api::router(state.clone()))
        .merge(delta_api::router(state.clone()))
        .route("/", axum::routing::get(|| async { "ok" }))
        .layer(axum::middleware::from_fn_with_state(
            state.clone(),
            auth_middleware,
        ));

    (app, pool)
}

/// Send a GET request, return (status, body as serde_json::Value).
pub async fn get(app: &Router, uri: &str) -> (StatusCode, Value) {
    let req = Request::builder()
        .uri(uri)
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::empty())
        .unwrap();
    let res = app.clone().oneshot(req).await.unwrap();
    let status = res.status();
    let body = to_bytes(res.into_body(), usize::MAX).await.unwrap();
    let json: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
    (status, json)
}

/// Send a POST with JSON body, return (status, body as serde_json::Value).
/// A GET carrying a JSON body, as the Delta commits API takes one.
pub async fn get_with_body(app: &Router, uri: &str, body: Value) -> (StatusCode, Value) {
    let req = Request::builder()
        .uri(uri)
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(serde_json::to_vec(&body).unwrap()))
        .unwrap();
    let res = app.clone().oneshot(req).await.unwrap();
    let status = res.status();
    let bytes = to_bytes(res.into_body(), usize::MAX).await.unwrap();
    let json: Value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    (status, json)
}

pub async fn post(app: &Router, uri: &str, body: Value) -> (StatusCode, Value) {
    let req = Request::builder()
        .method("POST")
        .uri(uri)
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(serde_json::to_vec(&body).unwrap()))
        .unwrap();
    let res = app.clone().oneshot(req).await.unwrap();
    let status = res.status();
    let bytes = to_bytes(res.into_body(), usize::MAX).await.unwrap();
    let json: Value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    (status, json)
}

/// Send a PATCH with JSON body.
pub async fn patch(app: &Router, uri: &str, body: Value) -> (StatusCode, Value) {
    let req = Request::builder()
        .method("PATCH")
        .uri(uri)
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(serde_json::to_vec(&body).unwrap()))
        .unwrap();
    let res = app.clone().oneshot(req).await.unwrap();
    let status = res.status();
    let bytes = to_bytes(res.into_body(), usize::MAX).await.unwrap();
    let json: Value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    (status, json)
}

/// Send a DELETE, return status code.
pub async fn delete(app: &Router, uri: &str) -> StatusCode {
    delete_with_query(app, uri, "").await
}

/// A delete's whole reply: status, content type and body, for clients that
/// read the body (#47).
pub async fn delete_reply(app: &Router, uri: &str) -> (StatusCode, String, String) {
    let req = Request::builder()
        .method("DELETE")
        .uri(uri)
        .body(Body::empty())
        .unwrap();
    let res = app.clone().oneshot(req).await.unwrap();
    let status = res.status();
    let kind = res
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default()
        .to_string();
    let bytes = to_bytes(res.into_body(), usize::MAX).await.unwrap();
    (status, kind, String::from_utf8_lossy(&bytes).into_owned())
}

pub async fn delete_with_query(app: &Router, uri: &str, query: &str) -> StatusCode {
    let full = if query.is_empty() {
        uri.to_string()
    } else {
        format!("{}?{}", uri, query)
    };
    let req = Request::builder()
        .method("DELETE")
        .uri(&full)
        .body(Body::empty())
        .unwrap();
    let res = app.clone().oneshot(req).await.unwrap();
    res.status()
}

pub const UC: &str = "/api/2.1/unity-catalog";
pub const CTRL: &str = "/api/1.0/unity-control";
pub const DELTA: &str = "/api/2.1/unity-catalog/delta/v1";

/// Build a test app with auth ENABLED and an optional OIDC config.
/// Uses AllowingAuthorizer so permission checks always pass.
/// Returns the router alongside the underlying log, so a test can read back
/// what was actually committed — the actor on each commit, for instance, which
/// is not visible through the API.
pub async fn build_auth_test_app(oidc_config: Option<Arc<OidcConfig>>) -> (Router, Arc<MemoryLog>) {
    let log = Arc::new(MemoryLog::new());
    let pool = AnyPool::open(log.clone())
        .await
        .expect("in-memory log store");

    let metastore = uc_db::repos::metastore::get_or_init(&pool, "auth-test-metastore")
        .await
        .expect("metastore init");

    let config_dir = std::env::temp_dir().join(format!("uc_auth_test_{}", uuid::Uuid::now_v7()));
    std::fs::create_dir_all(&config_dir).expect("create config dir");

    let state = AppState::new(
        pool,
        Arc::new(AllowingAuthorizer),
        CloudCredentialVendor::new(),
        metastore.id,
        true, // auth enabled
        config_dir,
        oidc_config,
    );

    let router = Router::new()
        .merge(catalog_api::router(state.clone()))
        .merge(control_api::router(state.clone()))
        .merge(delta_api::router(state.clone()))
        .route("/", axum::routing::get(|| async { "ok" }))
        .layer(axum::middleware::from_fn_with_state(
            state.clone(),
            auth_middleware,
        ));
    (router, log)
}

/// Send a GET with an explicit Authorization: Bearer header.
pub async fn post_bearer(app: &Router, uri: &str, token: &str, body: Value) -> (StatusCode, Value) {
    let req = Request::builder()
        .method("POST")
        .uri(uri)
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::AUTHORIZATION, format!("Bearer {token}"))
        .body(Body::from(serde_json::to_vec(&body).unwrap()))
        .unwrap();
    let res = app.clone().oneshot(req).await.unwrap();
    let status = res.status();
    let bytes = to_bytes(res.into_body(), usize::MAX).await.unwrap();
    let json: Value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    (status, json)
}

pub async fn get_bearer(app: &Router, uri: &str, token: &str) -> (StatusCode, Value) {
    let req = Request::builder()
        .uri(uri)
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::AUTHORIZATION, format!("Bearer {token}"))
        .body(Body::empty())
        .unwrap();
    let res = app.clone().oneshot(req).await.unwrap();
    let status = res.status();
    let body = to_bytes(res.into_body(), usize::MAX).await.unwrap();
    let json: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
    (status, json)
}

/// Send a request with a Bearer token and an optional JSON body.
pub async fn send_bearer(
    app: &Router,
    method: &str,
    uri: &str,
    token: &str,
    body: Option<Value>,
) -> (StatusCode, Value) {
    let req = Request::builder()
        .method(method)
        .uri(uri)
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::AUTHORIZATION, format!("Bearer {token}"))
        .body(match body {
            Some(b) => Body::from(serde_json::to_vec(&b).unwrap()),
            None => Body::empty(),
        })
        .unwrap();
    let res = app.clone().oneshot(req).await.unwrap();
    let status = res.status();
    let bytes = to_bytes(res.into_body(), usize::MAX).await.unwrap();
    let json: Value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    (status, json)
}

/// An app with auth enabled and the real casbin authorizer, so permission
/// checks are enforced. `admin` is the metastore admin (OWNER on the
/// metastore); any other subject is provisioned, with no grants, on its first
/// request. Mint tokens with [`RbacApp::token`].
pub struct RbacApp {
    pub app: Router,
    pub pool: AnyPool,
    pub authorizer: Arc<uc_auth::UcAuthorizer>,
    pub metastore_id: uuid::Uuid,
    /// Records every credential request that passed authorization.
    pub vendor: Arc<CloudCredentialVendor>,
    /// The audit records every request has left.
    pub audit: Arc<uc_api::audit::MemorySink>,
    pub model: AuthzModel,
}

const RBAC_SECRET: &[u8] = b"rbac-test-secret-at-least-32-bytes!!";
const RBAC_ISSUER: &str = "https://issuer.rbac.test";
pub const ADMIN: &str = "admin";

impl RbacApp {
    /// Under the model `UC_TEST_AUTHZ_MODEL` names, else the default. CI runs
    /// the suites under each model: until #21 lands they must answer alike.
    pub async fn new() -> Self {
        let model = std::env::var("UC_TEST_AUTHZ_MODEL").map_or(AuthzModel::default(), |m| {
            m.parse().expect("UC_TEST_AUTHZ_MODEL")
        });
        Self::with_model(model).await
    }

    pub async fn with_model(model: AuthzModel) -> Self {
        Self::configured(model, |s| s).await
    }

    /// [`Self::with_model`] with `configure` applied to the state.
    pub async fn configured(
        model: AuthzModel,
        configure: impl FnOnce(AppState) -> AppState,
    ) -> Self {
        use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
        let pool = AnyPool::open(Arc::new(MemoryLog::new()))
            .await
            .expect("in-memory log store");
        let metastore = uc_db::repos::metastore::get_or_init(&pool, "rbac-metastore")
            .await
            .expect("metastore init");
        let authorizer = Arc::new(
            uc_auth::UcAuthorizer::new_in_memory(model)
                .await
                .expect("authorizer"),
        );
        let admin = uc_db::repos::user::find_or_create_by_external_id(&pool, ADMIN)
            .await
            .expect("admin user");
        authorizer
            .init_admin(admin.id, metastore.id)
            .await
            .expect("admin grant");

        let jwks = serde_json::from_value(serde_json::json!({
            "keys": [{ "kty": "oct", "k": URL_SAFE_NO_PAD.encode(RBAC_SECRET), "alg": "HS256" }]
        }))
        .unwrap();
        let oidc = Arc::new(OidcConfig {
            issuer: RBAC_ISSUER.to_string(),
            jwks,
        });
        let config_dir =
            std::env::temp_dir().join(format!("uc_rbac_test_{}", uuid::Uuid::now_v7()));
        std::fs::create_dir_all(&config_dir).expect("create config dir");
        let state = AppState::new(
            pool.clone(),
            authorizer.clone(),
            CloudCredentialVendor::recording(),
            metastore.id,
            true,
            config_dir,
            Some(oidc),
        )
        .with_authz_model(model);
        let audit = Arc::new(uc_api::audit::MemorySink::default());
        let state = configure(state.with_audit(audit.clone()));
        let vendor = state.credential_vendor.clone();
        // Exactly what the server serves.
        let app = uc_api::api_router(state);
        Self {
            app,
            pool,
            authorizer,
            metastore_id: metastore.id,
            vendor,
            audit,
            model,
        }
    }

    pub fn token(sub: &str) -> String {
        use jsonwebtoken::{encode, Algorithm, EncodingKey, Header};
        let now = chrono::Utc::now().timestamp();
        encode(
            &Header::new(Algorithm::HS256),
            &serde_json::json!({ "sub": sub, "iss": RBAC_ISSUER, "iat": now, "exp": now + 3600 }),
            &EncodingKey::from_secret(RBAC_SECRET),
        )
        .unwrap()
    }

    /// Call the API as `sub`.
    pub async fn call(
        &self,
        sub: &str,
        method: &str,
        uri: &str,
        body: Option<Value>,
    ) -> (StatusCode, Value) {
        send_bearer(&self.app, method, uri, &Self::token(sub), body).await
    }

    /// Whether the app runs the upstream model, for an expectation that
    /// differs between the models.
    pub fn upstream(&self) -> bool {
        self.model == AuthzModel::Upstream
    }

    /// Grant `sub` USE_CATALOG on `catalog` and USE_SCHEMA on
    /// `catalog.schema`: what the upstream model asks above any privilege on
    /// an object inside them, and what a deployment grants before switching.
    pub async fn grant_usage(&self, sub: &str, catalog: &str, schema: &str) {
        use uc_auth::Authorizer;
        let user = self.user_id(sub).await;
        let c = uc_db::repos::catalog::get_by_name(&self.pool, catalog)
            .await
            .expect("catalog");
        let s = uc_db::repos::schema::get_by_full_name(&self.pool, catalog, schema)
            .await
            .expect("schema");
        let grants = [
            (c.id, uc_types::Privilege::UseCatalog),
            (s.id, uc_types::Privilege::UseSchema),
        ];
        for (id, privilege) in grants {
            self.authorizer
                .grant(user, id, privilege)
                .await
                .expect("grant usage");
        }
    }

    /// The user row for `sub`, provisioning it if it has not called yet.
    pub async fn user_id(&self, sub: &str) -> uuid::Uuid {
        uc_db::repos::user::find_or_create_by_external_id(&self.pool, sub)
            .await
            .expect("user")
            .id
    }
}
