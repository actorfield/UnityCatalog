use crate::{
    catalog_api::helpers::{
        get_user, listed_name, principal_by_id, resolve_grantee, resolve_principal, Grantee,
    },
    catalog_api::upstream::{self, Check, Place},
    state::AppState,
};
use axum::{
    extract::{Path, Query, State},
    Extension, Json,
};
use std::collections::HashSet;
use std::sync::Arc;
use uc_auth::UcClaims;
use uc_db::repos::user;
use uc_errors::UcError;
use uc_openapi::catalog::{PermissionsList, PrivilegeAssignment, UpdatePermissions};
use uc_types::Privilege;
use uuid::Uuid;

fn assignment(principal: String, privs: &[Privilege]) -> PrivilegeAssignment {
    PrivilegeAssignment {
        principal,
        privileges: privs
            .iter()
            .map(|p| p.as_casbin_str().to_string())
            .collect(),
    }
}

/// Grants as responses, each principal by name; by id when neither a user
/// nor a group has it.
async fn grants_to_assignments(
    state: &AppState,
    grants: Vec<(Uuid, Vec<Privilege>)>,
) -> Result<Vec<PrivilegeAssignment>, UcError> {
    let mut result = Vec::with_capacity(grants.len());
    for (principal_id, privs) in grants {
        let name = match principal_by_id(state, principal_id).await? {
            Some(p) => listed_name(state, &p).await?,
            None => principal_id.to_string(),
        };
        result.push(assignment(name, &privs));
    }
    Ok(result)
}

fn parse_privileges(names: &[String]) -> Result<Vec<Privilege>, UcError> {
    names
        .iter()
        .map(|p| {
            Privilege::from_casbin_str(p)
                .ok_or_else(|| UcError::invalid_argument(format!("Unknown privilege: '{p}'")))
        })
        .collect()
}

/// The route captures the name with a wildcard, since a `FILE`'s name holds
/// `/`; drop the leading `/` some routers include.
fn wildcard(full_name: String) -> String {
    match full_name.strip_prefix('/') {
        Some(rest) => rest.to_string(),
        None => full_name,
    }
}

#[derive(serde::Deserialize)]
pub struct GetParams {
    pub principal: Option<String>,
}

/// A securable named in a permissions request.
enum Resource {
    /// A catalog, schema, table, volume, function or registered model, whose
    /// grants upstream's update expressions govern.
    InCatalog(Place),
    /// A file object, in the volume at `volume`.
    File { id: Uuid, volume: Place },
    /// The metastore or an external location.
    Other(Uuid),
}

impl Resource {
    fn id(&self) -> Uuid {
        match self {
            Self::InCatalog(place) => place.id(),
            Self::File { id, .. } | Self::Other(id) => *id,
        }
    }
}

/// Resolve a securable full_name by looking up the resource by name.
async fn resolve_resource(
    state: &AppState,
    securable_type: &str,
    full_name: &str,
) -> Result<Resource, UcError> {
    use crate::catalog_api::helpers::{split2, split3};
    use uc_db::repos::{catalog, external_location, function, model, schema, table, volume};

    let in_schema = |full_name| async move {
        let (cat, sch, name) = split3(full_name)?;
        let schema = schema::get_by_full_name(&state.pool, cat, sch).await?;
        Ok::<_, UcError>((schema, name))
    };
    let resource = match securable_type.to_uppercase().as_str() {
        "METASTORE" => Resource::Other(state.metastore_id),
        "CATALOG" => Resource::InCatalog(Place::Catalog(
            catalog::get_by_name(&state.pool, full_name).await?.id,
        )),
        "EXTERNAL_LOCATION" => Resource::Other(
            external_location::get_by_name(&state.pool, full_name)
                .await?
                .id,
        ),
        "SCHEMA" => {
            let (cat, sch) = split2(full_name)?;
            let schema = schema::get_by_full_name(&state.pool, cat, sch).await?;
            Resource::InCatalog(Place::schema(&schema))
        }
        "TABLE" => {
            let (schema, name) = in_schema(full_name).await?;
            let id = table::get_by_schema_and_name(&state.pool, schema.id, name)
                .await?
                .id;
            Resource::InCatalog(Place::object(&schema, id))
        }
        "VOLUME" => {
            let (schema, name) = in_schema(full_name).await?;
            let id = volume::get_by_schema_and_name(&state.pool, schema.id, name)
                .await?
                .id;
            Resource::InCatalog(Place::object(&schema, id))
        }
        "FILE" => {
            let (id, volume) =
                crate::catalog_api::volume_files::resolve_id(state, full_name).await?;
            Resource::File { id, volume }
        }
        "FUNCTION" => {
            let (schema, name) = in_schema(full_name).await?;
            let id = function::get_by_schema_and_name(&state.pool, schema.id, name)
                .await?
                .id;
            Resource::InCatalog(Place::object(&schema, id))
        }
        "REGISTERED_MODEL" | "MODEL" => {
            let (schema, name) = in_schema(full_name).await?;
            let id = model::get_model_by_schema_and_name(&state.pool, schema.id, name)
                .await?
                .id;
            Resource::InCatalog(Place::object(&schema, id))
        }
        _ => {
            return Err(UcError::invalid_argument(format!(
                "Unknown securable type: {}",
                securable_type
            )))
        }
    };
    Ok(resource)
}

/// Whose grants on a securable a caller may read. Those who manage its grants
/// (its owner, or an owner of something above it; a metastore admin; MANAGE
/// on it) read them all. Anyone else reads only the grants held by themselves
/// and the groups they belong to, so a member can see what they hold without
/// learning who else holds what.
enum Visible {
    All,
    Held(HashSet<Uuid>),
}

impl Visible {
    async fn of(state: &AppState, claims: &UcClaims, resource: Uuid) -> Result<Self, UcError> {
        if !state.auth_enabled {
            return Ok(Self::All);
        }
        let caller = get_user(state, claims).await?;
        let auth = &state.authorizer;
        if auth.owns(caller.id, resource).await?
            || auth
                .authorize(caller.id, state.metastore_id, Privilege::Owner)
                .await?
            || auth
                .authorize(caller.id, resource, Privilege::Manage)
                .await?
        {
            return Ok(Self::All);
        }
        let mut held: HashSet<Uuid> = auth.groups_of(caller.id).await?.into_iter().collect();
        held.insert(caller.id);
        Ok(Self::Held(held))
    }

    fn sees(&self, holder: Uuid) -> bool {
        match self {
            Self::All => true,
            Self::Held(held) => held.contains(&holder),
        }
    }
}

pub async fn get(
    State(state): State<AppState>,
    Extension(claims): Extension<Arc<UcClaims>>,
    Path((securable_type, full_name)): Path<(String, String)>,
    Query(params): Query<GetParams>,
) -> Result<Json<PermissionsList>, UcError> {
    let full_name = wildcard(full_name);
    let resource_id = resolve_resource(&state, &securable_type, &full_name)
        .await?
        .id();
    let visible = Visible::of(&state, &claims, resource_id).await?;

    let privilege_assignments: Vec<PrivilegeAssignment> =
        if let Some(ref principal) = params.principal {
            // Named as a grant names them; an unknown principal holds nothing.
            // Its own grants, then each of its groups', every one under the
            // principal holding it, so it is clear whom to revoke from.
            match resolve_principal(&state, principal).await {
                Ok(p) => {
                    let mut holders = vec![p.id()];
                    holders.extend(state.authorizer.groups_of(p.id()).await?);
                    let mut grants = Vec::with_capacity(holders.len());
                    for holder in holders {
                        let privs = state
                            .authorizer
                            .list_privileges(holder, resource_id)
                            .await?;
                        if !privs.is_empty() && visible.sees(holder) {
                            grants.push((holder, privs));
                        }
                    }
                    grants_to_assignments(&state, grants).await?
                }
                Err(e) if e.code == uc_errors::ErrorCode::NotFound => vec![],
                Err(e) => return Err(e),
            }
        } else {
            let mut grants = state
                .authorizer
                .list_grants_on_resource(resource_id)
                .await?;
            grants.retain(|(holder, _)| visible.sees(*holder));
            grants_to_assignments(&state, grants).await?
        };

    Ok(Json(PermissionsList {
        securable_type: Some(securable_type.to_uppercase()),
        full_name: Some(full_name),
        privilege_assignments,
    }))
}

pub async fn update(
    State(state): State<AppState>,
    Extension(claims): Extension<Arc<UcClaims>>,
    Path((securable_type, full_name)): Path<(String, String)>,
    Json(req): Json<UpdatePermissions>,
) -> Result<Json<PermissionsList>, UcError> {
    let full_name = wildcard(full_name);
    // The same `type:id` form a vend records, so everything about one object
    // is one query; the name as given is kept beside it.
    let kind = match securable_type.to_lowercase().as_str() {
        "registered_model" => "model".to_string(),
        k => k.to_string(),
    };
    crate::audit::note("name", full_name.clone());
    crate::audit::note("object", format!("{kind}:{full_name}"));
    crate::audit::note(
        "changes",
        serde_json::json!(req
            .changes
            .iter()
            .map(
                |c| serde_json::json!({"principal": c.principal, "add": c.add, "remove": c.remove})
            )
            .collect::<Vec<_>>()),
    );
    let resource = resolve_resource(&state, &securable_type, &full_name).await?;
    let resource_id = resource.id();
    crate::audit::note("object", format!("{kind}:{resource_id}"));

    if state.auth_enabled {
        let caller = get_user(&state, &claims).await?;
        // An OWNER may manage a securable's grants (Databricks delegation:
        // "only the owner can grant"). Ownership of an ancestor counts, so a
        // catalog/schema owner can grant on children. Metastore
        // admins (OWNER on the metastore) may manage grants on ANY securable --
        // an explicit override, since top-level securables like external
        // locations / storage credentials are not linked to the metastore in g2.
        let is_owner = state.authorizer.owns(caller.id, resource_id).await?;
        let is_metastore_admin = state
            .authorizer
            .authorize(caller.id, state.metastore_id, Privilege::Owner)
            .await?;
        if !is_owner && !is_metastore_admin {
            if state.manage_without_owner_powers {
                return Err(UcError::permission_denied(
                    "OWNER privilege required to change grants",
                ));
            }
            // MANAGE also lets a caller change grants, as upstream, but not
            // ownership: granting or revoking OWNER would let a manager make
            // themselves owner, or take the object from its owner.
            let is_manager = state
                .authorizer
                .authorize(caller.id, resource_id, Privilege::Manage)
                .await?;
            if !is_manager {
                return Err(UcError::permission_denied(
                    "OWNER or MANAGE privilege required to manage permissions",
                ));
            }
            let owner = Privilege::Owner.as_casbin_str();
            if req
                .changes
                .iter()
                .any(|c| c.add.iter().chain(c.remove.iter()).any(|p| p == owner))
            {
                return Err(UcError::permission_denied(
                    "OWNER privilege required to grant or revoke OWNER",
                ));
            }
        }
        // Upstream: a metastore admin, or what updating the securable needs.
        // A file object's, as every action on one: usage on its volume's
        // catalog and schema.
        match (resource, is_metastore_admin) {
            (Resource::InCatalog(place), false) => {
                upstream::require(&state, caller.id, Check::Manage(place)).await?
            }
            (Resource::File { volume, .. }, false) => {
                upstream::require(&state, caller.id, Check::Usage(volume)).await?
            }
            _ => {}
        }
    }

    // Check every change before writing any, so a bad privilege or an
    // unknown email later in the request leaves the grants untouched.
    let mut plan = Vec::with_capacity(req.changes.len());
    for change in &req.changes {
        if change.principal.trim().is_empty() {
            return Err(UcError::invalid_argument("A principal must be named"));
        }
        let add = parse_privileges(&change.add)?;
        let remove = parse_privileges(&change.remove)?;
        let grantee = resolve_grantee(&state, &change.principal).await?;
        plan.push((change, grantee, add, remove));
    }
    // Whether any grant was added that was not held, or any held one taken
    // away: the audit record is left out when none was (see the audit
    // middleware), so a pass that re-grants what is already there leaves no
    // line for each call.
    let mut changed = false;
    for (change, grantee, add, remove) in plan {
        let principal = match grantee {
            Grantee::Existing(p) => p.id(),
            Grantee::ToCreate => {
                user::find_or_create_by_external_id(&state.pool, &change.principal)
                    .await?
                    .id
            }
        };
        let held = state
            .authorizer
            .list_privileges(principal, resource_id)
            .await?;
        changed |= add.iter().any(|p| !held.contains(p)) || remove.iter().any(|p| held.contains(p));
        for p in add {
            state.authorizer.grant(principal, resource_id, p).await?;
        }
        for p in remove {
            state.authorizer.revoke(principal, resource_id, p).await?;
        }
    }
    crate::audit::note("changed", changed);

    // Return the updated state
    let grants = state
        .authorizer
        .list_grants_on_resource(resource_id)
        .await?;
    let privilege_assignments = grants_to_assignments(&state, grants).await?;

    Ok(Json(PermissionsList {
        securable_type: Some(securable_type.to_uppercase()),
        full_name: Some(full_name),
        privilege_assignments,
    }))
}
