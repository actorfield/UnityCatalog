use super::upstream::{self, Check, Place};
use crate::state::AppState;
use uc_auth::{AuthzModel, UcClaims};
use uc_db::repos::{group, user};
use uc_errors::UcError;
use uc_types::Privilege;
use uuid::Uuid;

/// What a successful delete answers: an empty JSON object. The API declares
/// the reply `application/json` (schema `{}`), and clients generated from it
/// read the body, so an empty one fails them: Spark's `DROP TABLE` did (#47).
pub struct Deleted;

impl axum::response::IntoResponse for Deleted {
    fn into_response(self) -> axum::response::Response {
        (
            [(axum::http::header::CONTENT_TYPE, "application/json")],
            "{}",
        )
            .into_response()
    }
}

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

/// Whether `principal` holds one of `privileges` on `resource`, directly or
/// through the hierarchy, or owns `resource` or an ancestor of it. Every
/// privilege check that should still pass a parent's owner goes through here.
pub async fn holds_any(
    state: &AppState,
    principal: Uuid,
    resource: Uuid,
    privileges: &[Privilege],
) -> Result<bool, UcError> {
    Ok(state
        .authorizer
        .authorize_any(principal, resource, privileges)
        .await?
        || owner_beyond_model(state, principal, resource).await?)
}

/// For a privilege check `authorize` just denied: whether the caller owns
/// `resource` through an ancestor, which the model left out. The cascade model
/// counts an ancestor's OWNER grant itself, so only the upstream model, where
/// OWNER covers its own object, asks [`uc_auth::Authorizer::owns`].
async fn owner_beyond_model(
    state: &AppState,
    principal: Uuid,
    resource: Uuid,
) -> Result<bool, UcError> {
    match state.authz_model {
        AuthzModel::Cascade => Ok(false),
        AuthzModel::Upstream => state.authorizer.owns(principal, resource).await,
    }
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
    require_any(state, principal, resource, &[privilege]).await
}

/// Require any one of several privileges on a resource, e.g. `[Owner, Manage]`.
pub async fn require_any(
    state: &AppState,
    principal: Uuid,
    resource: Uuid,
    privileges: &[Privilege],
) -> Result<(), UcError> {
    if !holds_any(state, principal, resource, privileges).await? {
        return Err(UcError::permission_denied(format!(
            "Insufficient privileges on {}",
            resource
        )));
    }
    Ok(())
}

/// Under `manage_without_owner_powers`, refuse `what` to anyone who is neither
/// OWNER of `resource` or something above it, nor a metastore admin. Asked
/// after the handler's own check, so it only ever takes away
/// (actorfield/UnityCatalog#49).
pub async fn require_owner_for(
    state: &AppState,
    principal: Uuid,
    resource: Uuid,
    what: &str,
) -> Result<(), UcError> {
    if !state.manage_without_owner_powers
        || state.authorizer.owns(principal, resource).await?
        || state
            .authorizer
            .authorize(principal, state.metastore_id, Privilege::Owner)
            .await?
    {
        return Ok(());
    }
    Err(UcError::permission_denied(format!(
        "OWNER privilege required to {what}"
    )))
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
///
/// Under the upstream model, also upstream's get expression for it.
pub async fn require_view(
    state: &AppState,
    claims: &UcClaims,
    place: Place,
    read: Privilege,
) -> Result<(), UcError> {
    if !state.auth_enabled {
        return Ok(());
    }
    let user = get_user(state, claims).await?;
    require_any(state, user.id, place.id(), &view_privileges(read.clone())).await?;
    upstream::require(state, user.id, Check::Read(place, &read)).await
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

/// Resolve a user named in a request: by email, then by `external_id`.
/// Owner transfer uses it alone, since only a user owns an object.
pub async fn resolve_user(
    state: &AppState,
    name: &str,
) -> Result<uc_db::models::user::UserRow, UcError> {
    find_user(state, name)
        .await?
        .ok_or_else(|| UcError::not_found("User", name))
}

async fn find_user(
    state: &AppState,
    name: &str,
) -> Result<Option<uc_db::models::user::UserRow>, UcError> {
    if let Some(row) = user::get_by_email(&state.pool, name).await? {
        return Ok(Some(row));
    }
    user::get_by_external_id(&state.pool, name).await
}

/// Who a grant names: a user, or a group whose members it authorizes.
pub enum Principal {
    User(uc_db::models::user::UserRow),
    Group(uc_db::models::group::GroupRow),
}

impl Principal {
    pub fn id(&self) -> Uuid {
        match self {
            Principal::User(u) => u.id,
            Principal::Group(g) => g.id,
        }
    }

    /// As every response names it: [`principal_name`] for a user, the
    /// group's name for a group.
    pub fn name(&self) -> String {
        match self {
            Principal::User(u) => principal_name(u),
            Principal::Group(g) => g.name.clone(),
        }
    }
}

/// Resolve a principal named in a request: a user by [`resolve_user`], or a
/// group by name. The one lookup `PATCH /permissions` and
/// `GET /permissions?principal=` share.
///
/// A group can't take a user's name, but a user may sign in with a group's.
/// Such a name is refused rather than given to either, so a change meant for
/// the group never lands on the user; renaming the group settles it.
pub async fn resolve_principal(state: &AppState, name: &str) -> Result<Principal, UcError> {
    let user = find_user(state, name).await?;
    let group = group::get_by_name(&state.pool, name).await?;
    match (user, group) {
        (Some(_), Some(_)) => Err(UcError::new(
            uc_errors::ErrorCode::FailedPrecondition,
            format!(
                "'{name}' names both a user and a group; rename the group to grant to it, \
                 or to the user"
            ),
        )),
        (Some(u), None) => Ok(Principal::User(u)),
        (None, Some(g)) => Ok(Principal::Group(g)),
        (None, None) => Err(UcError::not_found("Principal", name)),
    }
}

/// How a grant listing names `p`: [`Principal::name`], except that a group
/// a user shares a name with is `<name> (group)`, so the two are told apart
/// until the group is renamed.
pub async fn listed_name(state: &AppState, p: &Principal) -> Result<String, UcError> {
    if let Principal::Group(g) = p {
        if find_user(state, &g.name).await?.is_some() {
            return Ok(format!("{}{GROUP_LABEL}", g.name));
        }
    }
    Ok(p.name())
}

const GROUP_LABEL: &str = " (group)";

/// A grant's principal by id; `None` when neither a user nor a group has
/// the id.
pub async fn principal_by_id(state: &AppState, id: Uuid) -> Result<Option<Principal>, UcError> {
    match user::get_by_id(&state.pool, id).await {
        Ok(u) => return Ok(Some(Principal::User(u))),
        Err(e) if e.code == uc_errors::ErrorCode::NotFound => {}
        Err(e) => return Err(e),
    }
    match group::get_by_id(&state.pool, id).await {
        Ok(g) => Ok(Some(Principal::Group(g))),
        Err(e) if e.code == uc_errors::ErrorCode::NotFound => Ok(None),
        Err(e) => Err(e),
    }
}

/// Who a grant is for.
pub enum Grantee {
    Existing(Principal),
    /// No user has this name yet. It isn't an email, so it is a principal
    /// not yet logged in, such as a service account: created by its
    /// `external_id` when the grant is written.
    ToCreate,
}

/// [`resolve_principal`], for a grant. An unknown email (contains `@`) is
/// refused with 404, so a typo fails instead of granting to nobody; any
/// other unknown name is [`Grantee::ToCreate`]. Nothing is written, so a
/// caller can check every principal in a request before writing any.
/// Limit: an issuer whose subjects contain `@` can't be granted before its
/// first login.
///
/// An unknown `<name> (group)` is refused too: it is a listing's label for a
/// group whose name a user shares (see [`listed_name`]), and creating a user
/// by it would show that user under the group's label.
pub async fn resolve_grantee(state: &AppState, name: &str) -> Result<Grantee, UcError> {
    match resolve_principal(state, name).await {
        Ok(u) => Ok(Grantee::Existing(u)),
        Err(e) if e.code == uc_errors::ErrorCode::NotFound && name.ends_with(GROUP_LABEL) => {
            Err(UcError::invalid_argument(format!(
                "'{name}' is a listing's label, not a principal: rename the group, then \
                 grant by its name"
            )))
        }
        Err(e) if e.code == uc_errors::ErrorCode::NotFound && !name.contains('@') => {
            Ok(Grantee::ToCreate)
        }
        Err(e) => Err(e),
    }
}

/// A checked ownership transfer, applied with [`OwnerTransfer::apply`] once
/// the object's row is updated, so a failed update leaves the grants alone.
pub struct OwnerTransfer {
    /// What the object's `owner` field stores: the new owner's id (with auth
    /// off, the name the request gave).
    pub stored_owner: String,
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
            stored_owner: new_owner.to_string(),
            target: None,
        }));
    }
    let caller = get_user(state, claims).await?;
    let is_admin = state
        .authorizer
        .authorize(caller.id, state.metastore_id, Privilege::Owner)
        .await?;
    if !is_admin && !state.authorizer.owns(caller.id, resource).await? {
        return Err(UcError::permission_denied(
            "OWNER privilege required to change the owner",
        ));
    }
    // Only after the check, so a caller who may not transfer can't learn
    // which users exist.
    let target = resolve_user(state, new_owner).await?;
    if rule == TransferTo::SelfUnlessAdmin && target.id != caller.id && !is_admin {
        return Err(UcError::permission_denied(
            "Only a metastore admin can transfer ownership to another user.",
        ));
    }
    Ok(Some(OwnerTransfer {
        stored_owner: target.id.to_string(),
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
/// `check`'s securable, directly or through the hierarchy; and under the
/// upstream model, `check`, upstream's expression for the action. A denial is
/// 403.
pub async fn require_caller(
    state: &AppState,
    claims: &UcClaims,
    privileges: &[Privilege],
    check: Check<'_>,
) -> Result<(), UcError> {
    if !state.auth_enabled {
        return Ok(());
    }
    let user = get_user(state, claims).await?;
    let resource = check.id();
    if !holds_any(state, user.id, resource, privileges).await? {
        let names: Vec<&str> = privileges.iter().map(Privilege::as_casbin_str).collect();
        return Err(UcError::permission_denied(format!(
            "{} required on {resource}",
            names.join(" or ")
        )));
    }
    upstream::require(state, user.id, check).await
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
    let id = match claims.user_id {
        Some(id) => id.to_string(),
        // A token the middleware resolved to no user row: keep its subject.
        None => claims.sub.clone(),
    };
    Some(id)
}

/// The fields of a response that name a principal.
pub struct PrincipalFields<'a> {
    /// `None` for a response with no owner (a model version).
    pub owner: Option<&'a mut Option<String>>,
    pub created_by: &'a mut Option<String>,
    /// `None` for a response that is never updated (a file object).
    pub updated_by: Option<&'a mut Option<String>>,
}

/// A response that names principals.
pub trait NamesPrincipals {
    fn principal_fields(&mut self) -> PrincipalFields<'_>;
}

macro_rules! names_principals {
    ($($t:ty),* $(,)?) => {$(
        impl NamesPrincipals for $t {
            fn principal_fields(&mut self) -> PrincipalFields<'_> {
                PrincipalFields {
                    owner: Some(&mut self.owner),
                    created_by: &mut self.created_by,
                    updated_by: Some(&mut self.updated_by),
                }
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
    fn principal_fields(&mut self) -> PrincipalFields<'_> {
        PrincipalFields {
            owner: None,
            created_by: &mut self.created_by,
            updated_by: Some(&mut self.updated_by),
        }
    }
}

impl NamesPrincipals for uc_openapi::catalog::VolumeFileInfo {
    fn principal_fields(&mut self) -> PrincipalFields<'_> {
        PrincipalFields {
            owner: Some(&mut self.owner),
            created_by: &mut self.created_by,
            updated_by: None,
        }
    }
}

/// Name the principals `info` stores by id with [`principal_name`]. A value
/// that is no user id (written before ids were stored) or names a deleted
/// user is shown as stored.
pub async fn name_principals<T: NamesPrincipals>(
    state: &AppState,
    info: &mut T,
) -> Result<(), UcError> {
    let fields = info.principal_fields();
    for field in [fields.owner, Some(fields.created_by), fields.updated_by]
        .into_iter()
        .flatten()
    {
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
///
/// Under the upstream model, a securable is listed only if upstream would let
/// the caller get it, as upstream filters its lists.
pub async fn filter_visible(
    state: &AppState,
    principal: Option<Uuid>,
    places: Vec<Place>,
    view_priv: Privilege,
) -> Result<Vec<Uuid>, UcError> {
    if !state.auth_enabled {
        return Ok(places.into_iter().map(Place::id).collect());
    }
    let principal = match principal {
        Some(p) => p,
        None => return Ok(vec![]),
    };
    // OWNER is implied by the privilege hierarchy, so the view privilege
    // (e.g. SELECT / READ_VOLUME) or MANAGE is enough to make it visible.
    // Asked for the whole page at once: one at a time, each item the caller
    // cannot see costs a scan of every grant.
    let ids: Vec<Uuid> = places.iter().map(|p| p.id()).collect();
    let held = state
        .authorizer
        .holds_any_each(principal, &ids, &view_privileges(view_priv.clone()))
        .await?;
    let mut visible = Vec::new();
    for (place, held) in places.into_iter().zip(held) {
        if held
            && (!upstream::enforced(state)
                || upstream::allows(state, principal, Check::Read(place, &view_priv)).await?)
        {
            visible.push(place.id());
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
            return owner_beyond_model(state, user_id, volume_id).await;
        }
    }
    Ok(true)
}
