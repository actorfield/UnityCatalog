use crate::state::AppState;
use uc_auth::UcClaims;
use uc_db::repos::user;
use uc_errors::UcError;
use uc_types::Privilege;
use uuid::Uuid;

pub fn split2(s: &str) -> Result<(&str, &str), UcError> {
    let mut it = s.splitn(2, '.');
    let a = it
        .next()
        .ok_or_else(|| UcError::invalid_argument("expected catalog.name"))?;
    let b = it
        .next()
        .ok_or_else(|| UcError::invalid_argument("expected catalog.name"))?;
    Ok((a, b))
}

pub fn split3(s: &str) -> Result<(&str, &str, &str), UcError> {
    let v: Vec<&str> = s.splitn(3, '.').collect();
    let [catalog, schema, name] = v.as_slice() else {
        return Err(UcError::invalid_argument("expected catalog.schema.name"));
    };
    Ok((catalog, schema, name))
}

/// Resolve a caller's `sub` claim to a `uc_users` row. Tries `email` first
/// (covers UC-issued password/admin tokens), then falls back to `external_id`
/// (covers OIDC-mapped synthetic principals, which have no email).
pub async fn get_user(
    state: &AppState,
    sub: &str,
) -> Result<uc_db::models::user::UserRow, UcError> {
    if let Some(row) = user::get_by_email(&state.pool, sub).await? {
        return Ok(row);
    }
    user::get_by_external_id(&state.pool, sub)
        .await?
        .ok_or_else(|| UcError::unauthenticated("User not found"))
}

/// Require a single privilege on a resource. OWNER and ALL_PRIVILEGES are
/// implied centrally by the casbin privilege hierarchy, so callers pass only the
/// specific privilege they need -- no more `[Owner, X]` lists.
pub async fn require(
    state: &AppState,
    principal: Uuid,
    resource: Uuid,
    privilege: Privilege,
) -> Result<(), UcError> {
    if !state
        .authorizer
        .authorize(principal, resource, privilege)
        .await?
    {
        return Err(UcError::permission_denied(format!(
            "Insufficient privileges on {}",
            resource
        )));
    }
    Ok(())
}

/// Require any one of several privileges on a resource, e.g. `[Owner, Manage]`.
pub async fn require_any(
    state: &AppState,
    principal: Uuid,
    resource: Uuid,
    privileges: &[Privilege],
) -> Result<(), UcError> {
    if !state
        .authorizer
        .authorize_any(principal, resource, privileges)
        .await?
    {
        return Err(UcError::permission_denied(format!(
            "Insufficient privileges on {}",
            resource
        )));
    }
    Ok(())
}

/// The check `get` and `list` share for a table, volume or function: the
/// object's read privilege (`SELECT` / `READ_VOLUME` / `EXECUTE`), or `MANAGE`,
/// held directly or inherited from the schema or catalog. OWNER implies both.
///
/// There is no `USE_CATALOG` / `USE_SCHEMA` gate: this server is deliberately
/// looser than upstream Unity Catalog here until that migration lands
/// (actorfield/UnityCatalog#21).
pub fn view_privileges(read: Privilege) -> [Privilege; 2] {
    [read, Privilege::Manage]
}

/// Authorize the caller to read one object's metadata. A denial is 403
/// PERMISSION_DENIED, as upstream, not 404: clients such as Spark's connector
/// read 404 as "no such table" and would then try to create it.
pub async fn require_view(
    state: &AppState,
    claims: &UcClaims,
    resource: Uuid,
    read: Privilege,
) -> Result<(), UcError> {
    if !state.auth_enabled {
        return Ok(());
    }
    let user = get_user(state, &claims.sub).await?;
    require_any(state, user.id, resource, &view_privileges(read)).await
}

/// Forget a deleted table, volume or function in the policy store: every
/// grant on it, and its link under the schema. Ids are never reused, so the
/// rows are not a hole, but without this the store grows with rows for objects
/// that no longer exist.
pub async fn remove_authorizations(state: &AppState, resource: Uuid) -> Result<(), UcError> {
    state.authorizer.remove_grants_on_resource(resource).await?;
    state.authorizer.remove_hierarchy_children(resource).await
}

pub fn auth_sub<'a>(state: &AppState, claims: &'a UcClaims) -> Option<&'a str> {
    if state.auth_enabled {
        Some(claims.sub.as_str())
    } else {
        None
    }
}

pub fn now_ms() -> i64 {
    chrono::Utc::now().timestamp_millis()
}

/// Validate a SQL object name matches Unity Catalog naming rules.
/// Mirrors Java's ValidationUtils.validateSqlObjectName():
///   - non-empty
///   - max 255 characters
///   - no dots, slashes, whitespace, or control characters
pub fn validate_sql_name(name: &str) -> Result<(), UcError> {
    if name.is_empty() {
        return Err(UcError::invalid_argument("Name must not be empty"));
    }
    if name.len() > 255 {
        return Err(UcError::invalid_argument(format!(
            "Name '{}' exceeds maximum length of 255 characters",
            name
        )));
    }
    for ch in name.chars() {
        if ch == '.' || ch == '/' || ch.is_whitespace() || ch.is_control() {
            return Err(UcError::invalid_argument(format!(
                "Name '{}' contains invalid character '{}'",
                name, ch
            )));
        }
    }
    Ok(())
}

/// Filter a list of resources to only those the principal can see.
/// When auth is disabled, all resources are visible.
/// Fix for issue #1105: schema/table/volume/function/model owners couldn't see
/// their own resources in list responses because listing didn't check RBAC.
pub async fn filter_visible(
    state: &AppState,
    principal: Option<Uuid>,
    resource_ids: Vec<(Uuid, impl Send)>,
    view_priv: Privilege,
) -> Result<Vec<Uuid>, UcError> {
    if !state.auth_enabled {
        return Ok(resource_ids.into_iter().map(|(id, _)| id).collect());
    }
    let principal = match principal {
        Some(p) => p,
        None => return Ok(vec![]),
    };
    let mut visible = Vec::new();
    for (id, _) in resource_ids {
        // OWNER is implied by the privilege hierarchy, so the view privilege
        // (e.g. SELECT / READ_VOLUME) or MANAGE is enough to make it visible.
        if state
            .authorizer
            .authorize_any(principal, id, &view_privileges(view_priv.clone()))
            .await?
        {
            visible.push(id);
        }
    }
    Ok(visible)
}
