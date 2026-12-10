use crate::{
    catalog_api::helpers::{
        get_user, listed_name, principal_by_id, resolve_grantee, resolve_principal, Grantee,
    },
    state::AppState,
};
use axum::{
    extract::{Path, Query, State},
    Extension, Json,
};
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

/// Resolve a securable full_name to its UUID by looking up the resource by name.
async fn resolve_resource_id(
    state: &AppState,
    securable_type: &str,
    full_name: &str,
) -> Result<Uuid, UcError> {
    use crate::catalog_api::helpers::{split2, split3};
    use uc_db::repos::{catalog, external_location, function, model, schema, table, volume};

    match securable_type.to_uppercase().as_str() {
        "METASTORE" => Ok(state.metastore_id),
        "CATALOG" => Ok(catalog::get_by_name(&state.pool, full_name).await?.id),
        "EXTERNAL_LOCATION" => Ok(external_location::get_by_name(&state.pool, full_name)
            .await?
            .id),
        "SCHEMA" => {
            let (cat, sch) = split2(full_name)?;
            Ok(schema::get_by_full_name(&state.pool, cat, sch).await?.id)
        }
        "TABLE" => {
            let (cat, sch, tbl) = split3(full_name)?;
            let schema = schema::get_by_full_name(&state.pool, cat, sch).await?;
            Ok(table::get_by_schema_and_name(&state.pool, schema.id, tbl)
                .await?
                .id)
        }
        "VOLUME" => {
            let (cat, sch, vol) = split3(full_name)?;
            let schema = schema::get_by_full_name(&state.pool, cat, sch).await?;
            Ok(volume::get_by_schema_and_name(&state.pool, schema.id, vol)
                .await?
                .id)
        }
        "FILE" => crate::catalog_api::volume_files::resolve_id(state, full_name).await,
        "FUNCTION" => {
            let (cat, sch, func) = split3(full_name)?;
            let schema = schema::get_by_full_name(&state.pool, cat, sch).await?;
            Ok(
                function::get_by_schema_and_name(&state.pool, schema.id, func)
                    .await?
                    .id,
            )
        }
        "REGISTERED_MODEL" | "MODEL" => {
            let (cat, sch, mdl) = split3(full_name)?;
            let schema = schema::get_by_full_name(&state.pool, cat, sch).await?;
            Ok(
                model::get_model_by_schema_and_name(&state.pool, schema.id, mdl)
                    .await?
                    .id,
            )
        }
        _ => Err(UcError::invalid_argument(format!(
            "Unknown securable type: {}",
            securable_type
        ))),
    }
}

pub async fn get(
    State(state): State<AppState>,
    Extension(_claims): Extension<Arc<UcClaims>>,
    Path((securable_type, full_name)): Path<(String, String)>,
    Query(params): Query<GetParams>,
) -> Result<Json<PermissionsList>, UcError> {
    let full_name = wildcard(full_name);
    let resource_id = resolve_resource_id(&state, &securable_type, &full_name).await?;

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
                        if !privs.is_empty() {
                            grants.push((holder, privs));
                        }
                    }
                    grants_to_assignments(&state, grants).await?
                }
                Err(e) if e.code == uc_errors::ErrorCode::NotFound => vec![],
                Err(e) => return Err(e),
            }
        } else {
            let grants = state
                .authorizer
                .list_grants_on_resource(resource_id)
                .await?;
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
    let resource_id = resolve_resource_id(&state, &securable_type, &full_name).await?;

    if state.auth_enabled {
        let caller = get_user(&state, &claims).await?;
        // An OWNER may manage a securable's grants (Databricks delegation:
        // "only the owner can grant"). OWNER cascades through the object
        // hierarchy, so a catalog/schema owner can grant on children. Metastore
        // admins (OWNER on the metastore) may manage grants on ANY securable --
        // an explicit override, since top-level securables like external
        // locations / storage credentials are not linked to the metastore in g2.
        let is_owner = state
            .authorizer
            .authorize(caller.id, resource_id, Privilege::Owner)
            .await?;
        let is_metastore_admin = state
            .authorizer
            .authorize(caller.id, state.metastore_id, Privilege::Owner)
            .await?;
        if !is_owner && !is_metastore_admin {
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
    for (change, grantee, add, remove) in plan {
        let principal = match grantee {
            Grantee::Existing(p) => p.id(),
            Grantee::ToCreate => {
                user::find_or_create_by_external_id(&state.pool, &change.principal)
                    .await?
                    .id
            }
        };
        for p in add {
            state.authorizer.grant(principal, resource_id, p).await?;
        }
        for p in remove {
            state.authorizer.revoke(principal, resource_id, p).await?;
        }
    }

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
