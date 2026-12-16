use crate::{
    catalog_api::helpers::{can_write_volume, get_user, holds_any, require_caller},
    catalog_api::locations::{authorize_path, validate_location, PathAccess, PathGrant},
    catalog_api::upstream::{self, Check, Place},
    state::AppState,
};
use axum::{extract::State, Extension, Json};
use std::sync::Arc;
use uc_auth::UcClaims;
use uc_credentials::context::{CredentialContext, CredentialOperation};
use uc_db::repos::{credential, external_location, function, table, volume};
use uc_errors::{ErrorCode, UcError};
use uc_openapi::catalog::{
    GenerateTemporaryFunctionCredential, GenerateTemporaryModelVersionCredential,
    GenerateTemporaryPathCredential, GenerateTemporaryTableCredential,
    GenerateTemporaryVolumeCredential, TemporaryCredentials,
};
use uc_types::{Privilege, UriScheme};

/// Vend, and say in the audit record where the credentials reach, once they
/// are given: a refused or failed vend names no path.
async fn vend(state: &AppState, ctx: &CredentialContext) -> Result<TemporaryCredentials, UcError> {
    let creds = state.credential_vendor.vend(ctx).await?;
    crate::audit::note("path", ctx.locations.join(","));
    Ok(creds)
}

/// The operation as the client wrote it, for the audit record.
fn op_name(op: &uc_openapi::catalog::CredentialOperation) -> String {
    serde_json::to_value(op)
        .ok()
        .and_then(|v| v.as_str().map(String::from))
        .unwrap_or_else(|| format!("{op:?}"))
}

pub async fn table_credentials(
    State(state): State<AppState>,
    Extension(claims): Extension<Arc<UcClaims>>,
    Json(req): Json<GenerateTemporaryTableCredential>,
) -> Result<Json<TemporaryCredentials>, UcError> {
    Ok(Json(
        vend_table(&state, &claims, req.table_id, &req.operation).await?,
    ))
}

/// A table's credentials, as `temporary-table-credentials` and the Delta API's
/// table credentials both give them: SELECT to read, MODIFY to write.
pub(crate) async fn vend_table(
    state: &AppState,
    claims: &UcClaims,
    table_id: uuid::Uuid,
    operation: &uc_openapi::catalog::CredentialOperation,
) -> Result<TemporaryCredentials, UcError> {
    crate::audit::note("object", format!("table:{table_id}"));
    crate::audit::note("privileges", op_name(operation));
    let table = table::get_by_id(&state.pool, table_id).await?;
    refuse_path_operation(operation)?;

    if state.auth_enabled {
        let user = get_user(state, claims).await?;
        let (priv_needed, data) = match operation {
            uc_openapi::catalog::CredentialOperation::Read => {
                (Privilege::Select, upstream::TABLE_READERS)
            }
            _ => (Privilege::Modify, upstream::TABLE_WRITERS),
        };
        if !holds_any(state, user.id, table.id, &[priv_needed]).await? {
            return Err(UcError::permission_denied(
                "Insufficient privileges on table",
            ));
        }
        // VEND_TABLE_CREDENTIAL: a privilege on the table itself, not only
        // ownership of its schema or catalog.
        let place = Place::of_object(state, table.schema_id, table.id).await?;
        upstream::require(state, user.id, Check::Data(place, data)).await?;
    }

    let url = table.url.unwrap_or_default();
    let ctx = build_ctx(&url, to_internal_op(operation), Some(table_id), state).await?;
    vend(state, &ctx).await
}

/// A staging table's credentials, for its creator only: the Delta API's
/// staging-table credentials. Always read-write, the client writes the table's
/// first commit.
pub(crate) async fn vend_staging(
    state: &AppState,
    claims: &UcClaims,
    staging_id: uuid::Uuid,
) -> Result<(String, TemporaryCredentials), UcError> {
    crate::audit::note("object", format!("table:{staging_id}"));
    crate::audit::note("privileges", "READ_WRITE");
    let staging = uc_db::repos::staging::get_by_id(&state.pool, staging_id).await?;
    if state.auth_enabled {
        let user = get_user(state, claims).await?;
        if !state
            .authorizer
            .authorize(user.id, staging.id, Privilege::Owner)
            .await?
        {
            return Err(UcError::permission_denied(
                "Only the staging table creator can get its credentials",
            ));
        }
    }
    // From the commit on, the location is the table's: its credentials, with
    // the table's checks, are the only way to it.
    if staging.stage_committed {
        return Err(UcError::new(
            ErrorCode::FailedPrecondition,
            "The staging table has been committed; ask for the table's credentials.",
        ));
    }
    let ctx = build_ctx(
        &staging.staging_location,
        CredentialOperation::ReadWrite,
        Some(staging.id),
        state,
    )
    .await?;
    let creds = vend(state, &ctx).await?;
    Ok((staging.staging_location, creds))
}

pub async fn volume_credentials(
    State(state): State<AppState>,
    Extension(claims): Extension<Arc<UcClaims>>,
    Json(req): Json<GenerateTemporaryVolumeCredential>,
) -> Result<Json<TemporaryCredentials>, UcError> {
    crate::audit::note("object", format!("volume:{}", req.volume_id));
    crate::audit::note("privileges", op_name(&req.operation));
    let volume = volume::get_by_id(&state.pool, req.volume_id).await?;
    refuse_path_operation(&req.operation)?;

    if state.auth_enabled {
        let user = get_user(&state, &claims).await?;
        let (allowed, data) = match req.operation {
            uc_openapi::catalog::CredentialOperation::ReadVolume => (
                holds_any(&state, user.id, volume.id, &[Privilege::ReadVolume]).await?,
                upstream::VOLUME_READERS,
            ),
            // READ_VOLUME and WRITE_VOLUME (or OWNER, which implies both).
            _ => (
                can_write_volume(&state, user.id, volume.id).await?,
                upstream::VOLUME_WRITERS,
            ),
        };
        if !allowed {
            return Err(UcError::permission_denied(
                "Insufficient privileges on volume",
            ));
        }
        // VEND_VOLUME_CREDENTIAL.
        let place = Place::of_object(&state, volume.schema_id, volume.id).await?;
        upstream::require(&state, user.id, Check::Data(place, data)).await?;
    }

    let url = volume.storage_location.unwrap_or_default();
    let ctx = build_ctx(&url, to_internal_op(&req.operation), None, &state).await?;
    Ok(Json(vend(&state, &ctx).await?))
}

/// Credentials for a function's managed location: `READ` needs EXECUTE or
/// MANAGE, `READ_WRITE` needs OWNER or MANAGE, the same rules as path
/// credentials inside it.
///
/// Upstream has no function credentials. Under the upstream model they follow
/// its model version credentials, the nearest: EXECUTE on the function to
/// read, its OWNER to write, each with usage; MANAGE alone is not enough, as
/// it never is for upstream's credentials.
pub async fn function_credentials(
    State(state): State<AppState>,
    Extension(claims): Extension<Arc<UcClaims>>,
    Json(req): Json<GenerateTemporaryFunctionCredential>,
) -> Result<Json<TemporaryCredentials>, UcError> {
    use uc_openapi::catalog::CredentialOperation as Op;
    crate::audit::note("object", format!("function:{}", req.function_id));
    crate::audit::note("privileges", op_name(&req.operation));
    let function = function::get_by_id(&state.pool, req.function_id).await?;
    let (op, needed, data): (_, &[Privilege], _) = match req.operation {
        Op::Read => (
            CredentialOperation::Read,
            &[Privilege::Execute, Privilege::Manage],
            upstream::MODEL_READERS,
        ),
        Op::ReadWrite => (
            CredentialOperation::ReadWrite,
            &[Privilege::Owner, Privilege::Manage],
            upstream::FUNCTION_WRITERS,
        ),
        _ => {
            return Err(UcError::invalid_argument(
                "a function credential operation is READ or READ_WRITE",
            ))
        }
    };
    if state.auth_enabled {
        let user = get_user(&state, &claims).await?;
        if !holds_any(&state, user.id, function.id, needed).await? {
            return Err(UcError::permission_denied(
                "Insufficient privileges on function",
            ));
        }
        let place = Place::of_object(&state, function.schema_id, function.id).await?;
        upstream::require(&state, user.id, Check::Data(place, data)).await?;
    }
    let url = function.storage_location.ok_or_else(|| {
        UcError::invalid_argument(
            "the function has no storage location: its schema and catalog have no storage root",
        )
    })?;
    let ctx = build_ctx(&url, op, None, &state).await?;
    Ok(Json(vend(&state, &ctx).await?))
}

pub async fn model_version_credentials(
    State(state): State<AppState>,
    Extension(claims): Extension<Arc<UcClaims>>,
    Json(req): Json<GenerateTemporaryModelVersionCredential>,
) -> Result<Json<TemporaryCredentials>, UcError> {
    use uc_db::repos::{model, schema};
    crate::audit::note(
        "name",
        format!(
            "{}.{}.{}",
            req.catalog_name, req.schema_name, req.model_name
        ),
    );
    crate::audit::note("version", req.version);
    crate::audit::note("privileges", op_name(&req.operation));
    refuse_path_operation(&req.operation)?;
    let schema = schema::get_by_full_name(&state.pool, &req.catalog_name, &req.schema_name).await?;
    let model =
        model::get_model_by_schema_and_name(&state.pool, schema.id, &req.model_name).await?;
    crate::audit::note("object", format!("model:{}", model.id));
    // Model versions are i32 in the store. `as i32` silently wrapped, so a
    // request for version 4294967301 returned credentials for version 5.
    let requested = i32::try_from(req.version).map_err(|_| {
        UcError::new(
            ErrorCode::InvalidArgument,
            format!("Model version {} is out of range", req.version),
        )
    })?;
    let op = to_internal_op(&req.operation);
    let write = matches!(op, CredentialOperation::ReadWrite);
    // As upstream: EXECUTE to read; to write, CREATE_MODEL_VERSION, which
    // doesn't exist here yet, so the owner.
    let (needed, data) = if write {
        (Privilege::Owner, upstream::MODEL_WRITERS)
    } else {
        (Privilege::Execute, upstream::MODEL_READERS)
    };
    let check = Check::Data(Place::object(&schema, model.id), data);
    require_caller(&state, &claims, &[needed], check).await?;
    let version = model::get_version(&state.pool, model.id, requested).await?;
    // As upstream: write only while the version is being registered, read
    // only once it is ready.
    let status = version
        .status
        .as_deref()
        .unwrap_or("MODEL_VERSION_STATUS_UNKNOWN");
    let allowed = if write {
        status == "PENDING_REGISTRATION"
    } else {
        status == "READY"
    };
    if !allowed {
        return Err(UcError::invalid_argument(format!(
            "cannot request {} credentials on a model version with status {status}",
            if write { "read/write" } else { "read" }
        )));
    }
    let url = version.url.or(model.url).unwrap_or_default();
    let ctx = build_ctx(&url, op, None, &state).await?;
    Ok(Json(vend(&state, &ctx).await?))
}

/// Credentials for a path: see `locations::authorize_path`. With
/// `version_id`, a read's presigned URL is signed for that object version.
pub async fn path_credentials(
    State(state): State<AppState>,
    Extension(claims): Extension<Arc<UcClaims>>,
    Json(req): Json<GenerateTemporaryPathCredential>,
) -> Result<Json<TemporaryCredentials>, UcError> {
    Ok(Json(
        vend_path(&state, &claims, &req.url, &req.operation, req.version_id).await?,
    ))
}

/// A path's credentials, as `temporary-path-credentials` and the Delta API's
/// path credentials both give them.
pub(crate) async fn vend_path(
    state: &AppState,
    claims: &UcClaims,
    url: &str,
    operation: &uc_openapi::catalog::CredentialOperation,
    version_id: Option<String>,
) -> Result<TemporaryCredentials, UcError> {
    crate::audit::note("object", format!("path:{url}"));
    crate::audit::note("privileges", op_name(operation));
    validate_location(url)?;
    if let Some(v) = &version_id {
        validate_version_id(v, operation)?;
    }
    let mut grant = PathGrant::Securable;
    if state.auth_enabled {
        let user = get_user(state, claims).await?;
        use uc_openapi::catalog::CredentialOperation as Op;
        let access = match operation {
            Op::Read | Op::PathRead => PathAccess::Read,
            Op::ReadWrite | Op::PathReadWrite => PathAccess::Write,
            Op::PathCreateTable => PathAccess::CreateTable,
            Op::PathManageVersions => PathAccess::ManageVersions,
            _ => {
                return Err(UcError::invalid_argument(
                    "a path operation is one of READ, READ_WRITE, PATH_READ, PATH_READ_WRITE, PATH_CREATE_TABLE, PATH_MANAGE_VERSIONS",
                ))
            }
        };
        grant = authorize_path(state, user.id, url, access).await?;
    }

    let op = match (grant, to_internal_op(operation)) {
        // Authorized by a file object only: that key and its versions, and
        // no delete, which on a versioned bucket would hide it from everyone.
        (PathGrant::FileObject, CredentialOperation::Read) => CredentialOperation::ReadVersions,
        (PathGrant::FileObject, CredentialOperation::ManageVersions) => {
            return Err(UcError::permission_denied(
                "a file object grant never manages versions",
            ))
        }
        (PathGrant::FileObject, _) => CredentialOperation::WriteVersions,
        (PathGrant::Securable, op) => op,
    };
    let mut ctx = build_ctx(url, op, None, state).await?;
    ctx.version_id = version_id;
    vend(state, &ctx).await
}

/// A version id names one version of one object, for a read only: a write
/// creates a new version, and an object key is what `url` names. S3's ids are
/// opaque, up to 1024 bytes; refuse anything that isn't plain printable ASCII.
fn validate_version_id(
    v: &str,
    op: &uc_openapi::catalog::CredentialOperation,
) -> Result<(), UcError> {
    use uc_openapi::catalog::CredentialOperation as Op;
    if !matches!(op, Op::Read | Op::PathRead) {
        return Err(UcError::invalid_argument(
            "version_id is for READ or PATH_READ only",
        ));
    }
    if v.is_empty() || v.len() > 1024 || !v.bytes().all(|b| b.is_ascii_graphic()) {
        return Err(UcError::invalid_argument(
            "version_id must be 1 to 1024 printable ASCII characters",
        ));
    }
    Ok(())
}

/// The PATH_* operations are for temporary-path-credentials only.
fn refuse_path_operation(op: &uc_openapi::catalog::CredentialOperation) -> Result<(), UcError> {
    use uc_openapi::catalog::CredentialOperation as Op;
    match op {
        Op::PathRead | Op::PathReadWrite | Op::PathCreateTable | Op::PathManageVersions => {
            Err(UcError::invalid_argument(
                "PATH_READ, PATH_READ_WRITE, PATH_CREATE_TABLE and PATH_MANAGE_VERSIONS are only for temporary-path-credentials",
            ))
        }
        _ => Ok(()),
    }
}

/// Maps the public, per-resource-type openapi operation enum (which distinguishes
/// table/volume/model-version read vs write) down to the vendor's internal
/// Read/ReadWrite operation, so presigned URLs (and any other operation-sensitive
/// vending logic) actually reflect what the caller asked for instead of always
/// being treated as ReadWrite.
fn to_internal_op(op: &uc_openapi::catalog::CredentialOperation) -> CredentialOperation {
    use uc_openapi::catalog::CredentialOperation as Op;
    match op {
        Op::Read | Op::ReadVolume | Op::ReadModelVersion | Op::PathRead => {
            CredentialOperation::Read
        }
        Op::ReadWrite
        | Op::WriteVolume
        | Op::ReadWriteModelVersion
        | Op::PathReadWrite
        | Op::PathCreateTable => CredentialOperation::ReadWrite,
        Op::PathManageVersions => CredentialOperation::ManageVersions,
    }
}

/// Build a CredentialContext, enriching it with the credential payload from the
/// matched external location so the vendor has role_arn / external_id to call STS.
async fn build_ctx(
    url: &str,
    operation: CredentialOperation,
    table_id: Option<uuid::Uuid>,
    state: &AppState,
) -> Result<CredentialContext, UcError> {
    let scheme = UriScheme::from_url(url);

    let (role_arn, external_id, credential_json) =
        if matches!(scheme, UriScheme::File | UriScheme::Null) {
            (None, None, None)
        } else {
            // Look up the external location covering this URL to get the credential
            match external_location::find_by_path_prefix(&state.pool, url).await? {
                Some(ext_loc) => {
                    let cred = credential::get_by_id(&state.pool, ext_loc.credential_id).await?;
                    // credential column is a JSON blob — parse role_arn from it
                    let role_arn: Option<String> =
                        serde_json::from_str::<serde_json::Value>(&cred.credential)
                            .ok()
                            .and_then(|v| {
                                v.get("role_arn").and_then(|r| r.as_str()).map(String::from)
                            });
                    (role_arn, None, Some(cred.credential))
                }
                None => (None, None, None),
            }
        };

    Ok(CredentialContext {
        scheme,
        locations: vec![url.to_string()],
        operation,
        table_id,
        credential_json,
        role_arn,
        external_id,
        version_id: None,
    })
}
