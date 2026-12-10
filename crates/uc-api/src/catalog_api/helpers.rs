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
    let user = get_user(state, claims).await?;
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

/// How a user is named in every response: their email, else their
/// `external_id` (the OIDC `sub`), else their name.
pub fn principal_name(u: &uc_db::models::user::UserRow) -> String {
    u.email
        .clone()
        .or_else(|| u.external_id.clone())
        .unwrap_or_else(|| u.name.clone())
}

/// Resolve a principal named in a request to an existing user: by email,
/// then by `external_id`. The one lookup `PATCH /permissions`,
/// `GET /permissions?principal=` and owner transfer share.
pub async fn resolve_principal(
    state: &AppState,
    name: &str,
) -> Result<uc_db::models::user::UserRow, UcError> {
    if let Some(row) = user::get_by_email(&state.pool, name).await? {
        return Ok(row);
    }
    user::get_by_external_id(&state.pool, name)
        .await?
        .ok_or_else(|| UcError::not_found("User", name))
}

/// [`resolve_principal`], for a grant: a name that matches no user is created
/// as an `external_id`, so a service account can be granted before its first
/// login, unless it is an email (contains `@`). An unknown email is refused
/// with 404, so a typo fails instead of granting to nobody. Returns `None`
/// for a name still to be created, so a caller can check every principal
/// before writing anything.
pub async fn resolve_grantee(
    state: &AppState,
    name: &str,
) -> Result<Option<uc_db::models::user::UserRow>, UcError> {
    match resolve_principal(state, name).await {
        Ok(u) => Ok(Some(u)),
        Err(e) if e.code == uc_errors::ErrorCode::NotFound && !name.contains('@') => Ok(None),
        Err(e) => Err(e),
    }
}

/// A checked ownership transfer, applied with [`OwnerTransfer::apply`] once
/// the object's row is updated, so a failed update leaves the grants alone.
pub struct OwnerTransfer {
    /// The name to store in the object's `owner` field.
    pub name: String,
    /// The new owner's user id; `None` when auth is disabled.
    target: Option<Uuid>,
}

/// Who, among those allowed to change the owner, may give an object to
/// someone other than themselves.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum TransferTo {
    /// Any owner, as upstream for volumes.
    Anyone,
    /// Only a metastore admin, as upstream for functions; an owner whose
    /// ownership is inherited may only take direct ownership.
    SelfUnlessAdmin,
}

/// Check an ownership transfer named in an update request. Returns `None` when
/// the request names no new owner.
///
/// Changing the owner needs OWNER on `resource` (direct or inherited) or a
/// metastore admin. MANAGE is not enough, whoever the new owner is: as
/// `PATCH /permissions` refuses a manager OWNER grants, a manager may neither
/// make themselves owner nor take the object from its owner.
pub async fn check_owner_transfer(
    state: &AppState,
    claims: &UcClaims,
    resource: Uuid,
    new_owner: Option<&str>,
    rule: TransferTo,
) -> Result<Option<OwnerTransfer>, UcError> {
    let Some(new_owner) = new_owner else {
        return Ok(None);
    };
    if new_owner.trim().is_empty() {
        return Err(UcError::invalid_argument("New owner must be specified."));
    }
    if !state.auth_enabled {
        return Ok(Some(OwnerTransfer {
            name: new_owner.to_string(),
            target: None,
        }));
    }
    let caller = get_user(state, claims).await?;
    let is_admin = state
        .authorizer
        .authorize(caller.id, state.metastore_id, Privilege::Owner)
        .await?;
    if !is_admin
        && !state
            .authorizer
            .authorize(caller.id, resource, Privilege::Owner)
            .await?
    {
        return Err(UcError::permission_denied(
            "OWNER privilege required to change the owner",
        ));
    }
    // Only after the check, so a caller who may not transfer can't learn
    // which users exist.
    let target = resolve_principal(state, new_owner).await?;
    if rule == TransferTo::SelfUnlessAdmin && target.id != caller.id && !is_admin {
        return Err(UcError::permission_denied(
            "Only a metastore admin can transfer ownership to another user.",
        ));
    }
    Ok(Some(OwnerTransfer {
        name: target.id.to_string(),
        target: Some(target.id),
    }))
}

impl OwnerTransfer {
    /// Move the OWNER grant to the new owner, so the `owner` field and the
    /// grant never disagree. Previous direct OWNER grants on the object are
    /// revoked; ownership inherited from the schema or catalog is untouched.
    pub async fn apply(&self, state: &AppState, resource: Uuid) -> Result<(), UcError> {
        let Some(target) = self.target else {
            return Ok(());
        };
        for (principal, privs) in state.authorizer.list_grants_on_resource(resource).await? {
            if principal != target && privs.contains(&Privilege::Owner) {
                state
                    .authorizer
                    .revoke(principal, resource, Privilege::Owner)
                    .await?;
            }
        }
        state
            .authorizer
            .grant(target, resource, Privilege::Owner)
            .await
    }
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

/// What a securable's `owner`, `created_by` and `updated_by` store for the
/// caller: their user id, which [`name_principals`] renders on the way out,
/// so a user who gains an email shows it everywhere at once. `None` with
/// auth off.
pub fn auth_principal(state: &AppState, claims: &UcClaims) -> Option<String> {
    if !state.auth_enabled {
        return None;
    }
    Some(
        claims
            .user_id
            .map_or_else(|| claims.sub.clone(), |id| id.to_string()),
    )
}

/// The `owner` to store for a name a request gives: the user's id, resolved
/// as [`resolve_principal`] does (404 for no such user). With auth off, the
/// name as given.
pub async fn owner_to_store(
    state: &AppState,
    name: Option<&str>,
) -> Result<Option<String>, UcError> {
    match name {
        Some(n) if state.auth_enabled => {
            Ok(Some(resolve_principal(state, n).await?.id.to_string()))
        }
        other => Ok(other.map(String::from)),
    }
}

/// A response that names principals in its `owner`, `created_by` and
/// `updated_by` fields.
pub trait NamesPrincipals {
    fn principal_fields(&mut self) -> [Option<&mut Option<String>>; 3];
}

macro_rules! names_principals {
    ($($t:ty),* $(,)?) => {$(
        impl NamesPrincipals for $t {
            fn principal_fields(&mut self) -> [Option<&mut Option<String>>; 3] {
                [Some(&mut self.owner), Some(&mut self.created_by), Some(&mut self.updated_by)]
            }
        }
    )*};
}

names_principals!(
    uc_openapi::catalog::CatalogInfo,
    uc_openapi::catalog::SchemaInfo,
    uc_openapi::catalog::TableInfo,
    uc_openapi::catalog::VolumeInfo,
    uc_openapi::catalog::FunctionInfo,
    uc_openapi::catalog::RegisteredModelInfo,
    uc_openapi::catalog::CredentialInfo,
    uc_openapi::catalog::ExternalLocationInfo,
);

impl NamesPrincipals for uc_openapi::catalog::ModelVersionInfo {
    fn principal_fields(&mut self) -> [Option<&mut Option<String>>; 3] {
        [None, Some(&mut self.created_by), Some(&mut self.updated_by)]
    }
}

/// Name the principals `info` stores by id with [`principal_name`]. A value
/// that is no user id (written before ids were stored) or names a deleted
/// user is shown as stored.
pub async fn name_principals<T: NamesPrincipals>(
    state: &AppState,
    info: &mut T,
) -> Result<(), UcError> {
    for field in info.principal_fields().into_iter().flatten() {
        let Some(id) = field.as_deref().and_then(|v| Uuid::parse_str(v).ok()) else {
            continue;
        };
        match user::get_by_id(&state.pool, id).await {
            Ok(u) => *field = Some(principal_name(&u)),
            Err(e) if e.code == uc_errors::ErrorCode::NotFound => {}
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

/// [`name_principals`] on the response, then the response.
pub async fn named<T: NamesPrincipals>(state: &AppState, mut info: T) -> Result<T, UcError> {
    name_principals(state, &mut info).await?;
    Ok(info)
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
