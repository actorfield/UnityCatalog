pub mod audit;
pub mod catalog_api;
pub mod control_api;
/// The Delta REST API. Not served: none of its handlers authorize the caller.
/// Kept for its tests until it is ported with authorization.
pub mod delta_api;
pub mod error_ext;
pub mod limits;
pub mod middleware;
pub mod state;

pub use state::AppState;

use axum::Router;

/// Every authenticated route the server serves, behind the auth middleware.
/// The server adds only tracing and an unauthenticated /health on top, so
/// tests that build this see exactly what is served.
pub fn api_router(state: AppState) -> Router {
    Router::new()
        .merge(catalog_api::router(state.clone()))
        .merge(control_api::router(state.clone()))
        .merge(delta_api::router(state.clone()))
        .route(
            "/",
            axum::routing::get(|| async { "Hello, Unity Catalog!" }),
        )
        // Inside the auth layer, so the caller is known when it runs.
        .layer(axum::middleware::from_fn_with_state(
            state.clone(),
            audit::audit_middleware,
        ))
        .layer(axum::middleware::from_fn_with_state(
            state,
            middleware::auth_middleware,
        ))
}
