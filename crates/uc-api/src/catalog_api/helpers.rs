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

/// The caller's `uc_users` row: the one the auth middleware authenticated
/// (and checked is enabled), by id.
///
/// Only with authorization disabled is there no such row; then `sub` is
/// resolved by email, then external id, as before.
pub async fn get_user(
    state: &AppState,
    claims: &UcClaims,
) -> Result<uc_db::models::user::UserRow, UcError> {
    if let Some(id) = claims.user_id {
        return user::get_by_id(&state.pool, id)
            .await
            .map_err(|_| UcError::unauthenticated("User not found"));
    }
    if state.auth_enabled {
        return Err(UcError::unauthenticated("User not found"));
    }
    let sub = claims.sub.as_str();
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

/// With authorization on, require the caller to hold one of `privileges` on
/// `resource`, directly or through the hierarchy. A denial is 403.
pub async fn require_caller(
    state: &AppState,
    claims: &UcClaims,
    resource: Uuid,
    privileges: &[Privilege],
) -> Result<(), UcError> {
    if !state.auth_enabled {
        return Ok(());
    }
    let user = get_user(state, claims).await?;
    for privilege in privileges {
        if state
            .authorizer
            .authorize(user.id, resource, privilege.clone())
            .await?
        {
            return Ok(());
        }
    }
    let names: Vec<&str> = privileges.iter().map(Privilege::as_casbin_str).collect();
    Err(UcError::permission_denied(format!(
        "{} required on {resource}",
        names.join(" or ")
    )))
}

/// With authorization on, require the caller to be a metastore admin (OWNER
/// on the metastore).
pub async fn require_metastore_admin(state: &AppState, claims: &UcClaims) -> Result<(), UcError> {
    if !state.auth_enabled {
        return Ok(());
    }
    let user = get_user(state, claims).await?;
    if state
        .authorizer
        .authorize(user.id, state.metastore_id, Privilege::Owner)
        .await?
    {
        return Ok(());
    }
    Err(UcError::permission_denied("metastore admin required"))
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
        // OWNER is implied by the privilege hierarchy, so the single view
        // privilege (e.g. SELECT / READ_VOLUME) is enough to make it visible.
        if state
            .authorizer
            .authorize(principal, id, view_priv.clone())
            .await?
        {
            visible.push(id);
        }
    }
    Ok(visible)
}

/// Whether `user_id` may write a volume's files: READ_VOLUME and WRITE_VOLUME,
/// as upstream. OWNER and ALL_PRIVILEGES imply both.
pub async fn can_write_volume(
    state: &AppState,
    user_id: Uuid,
    volume_id: Uuid,
) -> Result<bool, UcError> {
    for privilege in [Privilege::ReadVolume, Privilege::WriteVolume] {
        if !state
            .authorizer
            .authorize(user_id, volume_id, privilege)
            .await?
        {
            return Ok(false);
        }
    }
    Ok(true)
}
