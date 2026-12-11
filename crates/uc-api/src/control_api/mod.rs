pub mod auth;
pub mod authz_check;
pub mod scim2;
pub mod scim_groups;

use crate::{error_ext::inject_control_format, state::AppState};
use axum::{
    middleware,
    routing::{get, post},
    Router,
};

pub fn router(state: AppState) -> Router {
    Router::new()
        .route("/api/1.0/unity-control/auth/logout", post(auth::logout))
        .route(
            "/api/1.0/unity-control/authz/upstream-check",
            get(authz_check::upstream_check),
        )
        .route(
            "/api/1.0/unity-control/scim2/Users",
            post(scim2::create_user).get(scim2::list_users),
        )
        .route(
            "/api/1.0/unity-control/scim2/Users/:id",
            get(scim2::get_user)
                .put(scim2::update_user)
                .delete(scim2::delete_user)
                .patch(scim2::patch_user),
        )
        .route(
            "/api/1.0/unity-control/scim2/Groups",
            post(scim_groups::create_group).get(scim_groups::list_groups),
        )
        .route(
            "/api/1.0/unity-control/scim2/Groups/:id",
            get(scim_groups::get_group)
                .put(scim_groups::update_group)
                .delete(scim_groups::delete_group)
                .patch(scim_groups::patch_group),
        )
        .route(
            "/api/1.0/unity-control/scim2/Me",
            // No PATCH, as upstream: a user may not re-enable themselves.
            get(scim2::get_me),
        )
        .layer(middleware::from_fn(inject_control_format))
        .with_state(state)
}
