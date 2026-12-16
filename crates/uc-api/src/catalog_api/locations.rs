//! Checks on a storage path a caller asks a securable to use.
//!
//! A table, volume, model or storage root that names its own location gets
//! credentials vended for that location later. So the location is checked when
//! it is set, as upstream does: it must not overlap another securable's data,
//! and the caller needs a privilege on the external location that covers it.
//! That holds for the metastore admin too.

use std::sync::Arc;

use uc_auth::UcClaims;
use uc_db::repos::{external_location, location, volume_file};
use uc_errors::{ErrorCode, UcError};
use uc_types::Privilege;
use uuid::Uuid;

use super::helpers::{get_user, holds_any};
use super::upstream::{self, Check, Place};
use crate::state::AppState;

/// What the location is for, which decides the privilege needed on the
/// external location that covers it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LocationUse {
    /// An external table's `storage_location`.
    Table,
    /// A volume's `storage_location`.
    Volume,
    /// A catalog's or schema's `storage_root`.
    StorageRoot,
}

impl LocationUse {
    fn privilege(self) -> Privilege {
        match self {
            Self::Table => Privilege::CreateExternalTable,
            Self::Volume => Privilege::CreateExternalVolume,
            Self::StorageRoot => Privilege::CreateManagedStorage,
        }
    }
}

/// Reject paths whose meaning could change between here and the object store:
/// `.` or `..` segments, empty segments, a query or fragment, percent-escapes
/// (Hadoop decodes `%2F` into a `/`), `*` and `$` (an S3 policy wildcard and
/// variable), backslashes and control characters.
pub fn validate_location(url: &str) -> Result<(), UcError> {
    let bad = |why: &str| {
        Err(UcError::invalid_argument(format!(
            "storage location '{url}' is not valid: {why}"
        )))
    };
    if url.trim().is_empty() {
        return bad("it is empty");
    }
    if url.chars().any(|c| c.is_control() || c == '\\') {
        return bad("it contains a backslash or a control character");
    }
    if url.contains(['?', '#']) {
        return bad("it contains a query or fragment");
    }
    if url.contains('%') {
        return bad("it contains a percent-escape");
    }
    // In an S3 policy `*` is a wildcard and `$` starts a variable: a location
    // `<prefix>/*` would be vended as everything under `<prefix>`.
    if url.contains(['*', '$']) {
        return bad("it contains '*' or '$'");
    }
    // After "scheme://" comes the authority (bucket), which may be empty for
    // file:///; then the path. Without a scheme it's a plain path.
    let path = match url.split_once("://") {
        Some((_, rest)) => rest.split_once('/').map_or("", |(_, p)| p),
        None => url.strip_prefix('/').unwrap_or(url),
    };
    let segments: Vec<&str> = path.split('/').collect();
    for (i, seg) in segments.iter().enumerate() {
        let last = i + 1 == segments.len();
        if seg.is_empty() && !last {
            return bad("it has an empty path segment");
        }
        if *seg == "." || *seg == ".." {
            return bad("it has a '.' or '..' segment");
        }
    }
    Ok(())
}

/// Check a location a caller asks a securable to use. See the module docs.
///
/// Without authorization only the syntax is checked, as upstream skips its
/// authorization expressions then.
pub async fn authorize_location(
    state: &AppState,
    claims: &Arc<UcClaims>,
    url: &str,
    usage: LocationUse,
) -> Result<(), UcError> {
    validate_location(url)?;
    if !state.auth_enabled {
        return Ok(());
    }

    // Checked again inside the commit (see [`claim`]); this early check
    // reports the conflict before any other work.
    location::check_claim_now(&state.pool, url).await?;

    // No exception for the metastore admin: it holds these privileges like
    // anyone else, by grant.
    let user = get_user(state, claims).await?;
    match external_location::find_by_path_prefix(&state.pool, url).await? {
        Some(loc) => {
            let privilege = usage.privilege();
            // OWNER and ALL_PRIVILEGES imply the specific privilege.
            if state
                .authorizer
                .authorize(user.id, loc.id, privilege.clone())
                .await?
            {
                Ok(())
            } else {
                Err(UcError::permission_denied(format!(
                    "{} on external location '{}' is required to use '{url}'",
                    privilege.as_casbin_str(),
                    loc.name
                )))
            }
        }
        // A storage root must sit under an external location, or the server
        // could vend nothing for the tables created under it.
        None if usage == LocationUse::StorageRoot => Err(UcError::permission_denied(format!(
            "storage root '{url}' is not under any external location"
        ))),
        // As upstream: a table or volume outside every external location is
        // allowed. No credential can be vended for it (there is no role).
        None => Ok(()),
    }
}

/// What path credentials are for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PathAccess {
    Read,
    Write,
    CreateTable,
    /// Delete versions of one object: OWNER of the securable holding it.
    ManageVersions,
}

/// How [`authorize_path`] authorized a path, which decides what is vended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PathGrant {
    /// A privilege on the securable holding the path, or on the external
    /// location: the usual read or read-write actions.
    Securable,
    /// Only a grant on the file object at exactly the path: that key and its
    /// versions, never a delete.
    FileObject,
}

/// What a caller needs on the securable holding a path.
enum Need {
    /// Any one of these (OWNER and ALL_PRIVILEGES implied by the hierarchy).
    Any(&'static [Privilege]),
    /// READ_VOLUME and WRITE_VOLUME, as upstream (OWNER implies both).
    VolumeWrite,
}

impl Need {
    async fn met(&self, state: &AppState, user_id: Uuid, id: Uuid) -> Result<bool, UcError> {
        match self {
            Self::Any(p) => holds_any(state, user_id, id, p).await,
            Self::VolumeWrite => super::helpers::can_write_volume(state, user_id, id).await,
        }
    }
}

impl std::fmt::Display for Need {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Any(p) => {
                for (i, x) in p.iter().enumerate() {
                    if i > 0 {
                        f.write_str(" or ")?;
                    }
                    f.write_str(x.as_casbin_str())?;
                }
                Ok(())
            }
            Self::VolumeWrite => f.write_str("READ_VOLUME and WRITE_VOLUME"),
        }
    }
}

/// Authorize path credentials for `url`, as upstream does: if a securable
/// holds the path, its own privilege decides (the privilege its own credential
/// endpoint asks for); only a path no securable holds falls back to
/// READ_FILES / WRITE_FILES on the external location covering it. Inside a
/// volume, a file object registered at exactly the path is a second way in
/// (see [`file_grant_allows`]). A path that
/// contains a securable, or lies in a storage root's managed area outside any
/// securable, is refused: it would reach data the securables' privileges guard.
///
/// `PathAccess::CreateTable` is for a table that doesn't exist yet: the path
/// must not overlap any securable, and the caller needs CREATE_EXTERNAL_TABLE
/// on the external location covering it, as upstream.
///
/// `PathAccess::ManageVersions` is for one object key strictly inside a
/// table, volume, model or function, and needs OWNER on it (direct, or from
/// its schema, catalog or metastore). Its write privileges, MANAGE and file
/// object grants don't count, and a path no securable holds is refused.
pub async fn authorize_path(
    state: &AppState,
    user_id: Uuid,
    url: &str,
    access: PathAccess,
) -> Result<PathGrant, UcError> {
    let owners = location::find_overlapping(&state.pool, url).await;
    if access == PathAccess::CreateTable {
        if let Some(o) = owners.first() {
            return Err(UcError::permission_denied(format!(
                "path '{url}' overlaps the location of a {} ('{}')",
                o.kind, o.url
            )));
        }
    }
    let manage = access == PathAccess::ManageVersions;
    if manage && (url.ends_with('/') || owners.is_empty()) {
        return Err(if url.ends_with('/') {
            UcError::invalid_argument(format!(
                "PATH_MANAGE_VERSIONS is for one object key, not a prefix: '{url}'"
            ))
        } else {
            UcError::permission_denied(format!(
                "PATH_MANAGE_VERSIONS needs a table, volume, model or function holding '{url}'"
            ))
        });
    }
    let write = access != PathAccess::Read;
    let is_area = |o: &location::Owner| matches!(o.kind, "catalog" | "schema");
    // `url` is at or below the securable's path.
    let holds = |o: &location::Owner| location::is_within(url, &o.url);
    // `url` is the managed area itself, which holds every managed securable.
    let is_whole_area = |o: &location::Owner| is_area(o) && location::is_within(&o.url, url);

    if let Some(o) = owners.iter().find(|o| !holds(o) || is_whole_area(o)) {
        return Err(UcError::permission_denied(format!(
            "path '{url}' contains the location of a {} ('{}'); request that securable's credentials instead",
            o.kind, o.url
        )));
    }
    // The most specific securable holding the path.
    let holder = owners
        .iter()
        .filter(|o| !is_area(o))
        .max_by_key(|o| o.url.trim_end_matches('/').len());
    if let Some(o) = holder {
        if manage {
            return manage_versions(state, user_id, url, o).await;
        }
        // What this server needs, and what the upstream model adds: its path
        // credential expression, and for a function (which upstream has no
        // credentials for) the same as its function credentials.
        let (need, data) = match (o.kind, write) {
            ("table", false) => (Need::Any(&[Privilege::Select]), upstream::TABLE_READERS),
            ("table", true) => (Need::Any(&[Privilege::Modify]), upstream::TABLE_WRITERS),
            ("volume", false) => (
                Need::Any(&[Privilege::ReadVolume]),
                upstream::VOLUME_READERS,
            ),
            ("volume", true) => (Need::VolumeWrite, upstream::VOLUME_WRITERS),
            ("registered model", false) => {
                (Need::Any(&[Privilege::Execute]), upstream::MODEL_READERS)
            }
            ("registered model", true) => (Need::Any(&[Privilege::Owner]), upstream::MODEL_WRITERS),
            // MANAGE edits a function's content, so it reads it too.
            ("function", false) => (
                Need::Any(&[Privilege::Execute, Privilege::Manage]),
                upstream::MODEL_READERS,
            ),
            ("function", true) => (
                Need::Any(&[Privilege::Owner, Privilege::Manage]),
                upstream::FUNCTION_WRITERS,
            ),
            // A staging table's credentials come from its own endpoint, for
            // its creator only.
            _ => {
                return Err(UcError::permission_denied(format!(
                    "path '{url}' is in the location of a {}; request its credentials instead",
                    o.kind
                )))
            }
        };
        if need.met(state, user_id, o.id).await? {
            require_on_holder(state, user_id, o, |p| Check::Data(p, data)).await?;
            return Ok(PathGrant::Securable);
        }
        if o.kind == "volume" {
            if file_grant_allows(state, user_id, o.id, &o.url, url, write).await? {
                // As every action on a file object: usage on the volume's
                // catalog and schema.
                require_on_holder(state, user_id, o, Check::Usage).await?;
                return Ok(PathGrant::FileObject);
            }
            return Err(UcError::permission_denied(format!(
                "{need} on the volume at '{}', or {} on a file object registered at exactly '{url}', is required",
                o.url,
                if write { "READ_FILES and WRITE_FILES" } else { "READ_FILES" },
            )));
        }
        return Err(UcError::permission_denied(format!(
            "{need} on the {} at '{}' is required for path '{url}'",
            o.kind, o.url
        )));
    }
    if let Some(o) = owners.iter().find(|o| is_area(o)) {
        return Err(UcError::permission_denied(format!(
            "path '{url}' is in the managed storage of a {} ('{}')",
            o.kind, o.url
        )));
    }

    let loc = external_location::find_by_path_prefix(&state.pool, url)
        .await?
        .ok_or_else(|| {
            UcError::new(
                ErrorCode::NotFound,
                format!("No external location found covering path '{url}'"),
            )
        })?;
    let privilege = match access {
        PathAccess::Read => Privilege::ReadFiles,
        PathAccess::Write => Privilege::WriteFiles,
        PathAccess::CreateTable => Privilege::CreateExternalTable,
        PathAccess::ManageVersions => {
            return Err(UcError::permission_denied(format!(
                "PATH_MANAGE_VERSIONS needs a table, volume, model or function holding '{url}'"
            )))
        }
    };
    if state
        .authorizer
        .authorize(user_id, loc.id, privilege.clone())
        .await?
    {
        Ok(PathGrant::Securable)
    } else {
        Err(UcError::permission_denied(format!(
            "{} on external location '{}' is required for path '{url}'",
            privilege.as_casbin_str(),
            loc.name
        )))
    }
}

/// Under the upstream model, the check `check` builds on the table, volume,
/// model or function holding a path.
async fn require_on_holder(
    state: &AppState,
    user_id: Uuid,
    holder: &location::Owner,
    check: impl FnOnce(Place) -> Check<'static>,
) -> Result<(), UcError> {
    use uc_db::repos::{function, model, table, volume};
    if !upstream::enforced(state) {
        return Ok(());
    }
    let pool = &state.pool;
    let schema = match holder.kind {
        "table" => table::get_by_id(pool, holder.id).await?.schema_id,
        "volume" => volume::get_by_id(pool, holder.id).await?.schema_id,
        "function" => function::get_by_id(pool, holder.id).await?.schema_id,
        "registered model" => model::get_model_by_id(pool, holder.id).await?.schema_id,
        kind => {
            return Err(UcError::permission_denied(format!(
                "a {kind} holds no data of its own"
            )))
        }
    };
    let place = Place::of_object(state, schema, holder.id).await?;
    upstream::require(state, user_id, check(place)).await
}

/// [`PathAccess::ManageVersions`] on `url`, held by `holder`: OWNER on the
/// holder, for a key strictly below its location. The holder's own location
/// is refused because listing its versions by prefix would also list the
/// keys of neighbours that start with the same name (`v` lists `v2/...`).
async fn manage_versions(
    state: &AppState,
    user_id: Uuid,
    url: &str,
    holder: &location::Owner,
) -> Result<PathGrant, UcError> {
    if !matches!(
        holder.kind,
        "table" | "volume" | "registered model" | "function"
    ) {
        return Err(UcError::permission_denied(format!(
            "path '{url}' is in the location of a {}; its versions aren't managed by path",
            holder.kind
        )));
    }
    if location::relative_to(url, &holder.url).is_none() {
        return Err(UcError::permission_denied(format!(
            "PATH_MANAGE_VERSIONS is for a key inside the {} at '{}', not its location",
            holder.kind, holder.url
        )));
    }
    if state.authorizer.owns(user_id, holder.id).await? {
        // Upstream has no such operation. Deleting versions is a stronger
        // write, so under the upstream model it asks what writing does:
        // OWNER of the securable itself, with usage.
        require_on_holder(state, user_id, holder, |p| {
            Check::Data(p, &[Privilege::Owner])
        })
        .await?;
        Ok(PathGrant::Securable)
    } else {
        Err(UcError::permission_denied(format!(
            "OWNER of the {} at '{}' is required to manage versions at '{url}'",
            holder.kind, holder.url
        )))
    }
}

/// Whether the file object registered at exactly `url` inside the volume at
/// `volume_url` authorizes the caller: `READ_FILES` to read, and
/// `WRITE_FILES` as well to write (as a volume needs READ_VOLUME and
/// WRITE_VOLUME). Exact keys only: the volume root, a parent, a prefix
/// (`key/`) or an unregistered key match no object.
async fn file_grant_allows(
    state: &AppState,
    user_id: Uuid,
    volume_id: Uuid,
    volume_url: &str,
    url: &str,
    write: bool,
) -> Result<bool, UcError> {
    let Some(path) = location::relative_to(url, volume_url) else {
        return Ok(false);
    };
    let Some(file) = volume_file::find(&state.pool, volume_id, &path).await? else {
        return Ok(false);
    };
    let needed: &[Privilege] = if write {
        &[Privilege::ReadFiles, Privilege::WriteFiles]
    } else {
        &[Privilege::ReadFiles]
    };
    for p in needed {
        if !holds_any(state, user_id, file.id, std::slice::from_ref(p)).await? {
            return Ok(false);
        }
    }
    Ok(true)
}

/// The location to re-check inside the store commit that creates the
/// securable, so two concurrent creates cannot both claim one path. `None`
/// when authorization is off, where only the syntax is checked.
pub fn claim<'a>(state: &AppState, url: Option<&'a str>) -> Option<&'a str> {
    url.filter(|_| state.auth_enabled)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_ordinary_locations() {
        for ok in [
            "s3://bucket/org/x",
            "s3://bucket/org/x/",
            "s3://bucket",
            "file:///tmp/x",
            "/tmp/x",
            "abfss://c@acct.dfs.core.windows.net/a/b",
        ] {
            assert!(validate_location(ok).is_ok(), "{ok}");
        }
    }

    #[test]
    fn rejects_paths_that_could_be_reinterpreted() {
        for bad in [
            "",
            "s3://bucket/org/../other/x",
            "s3://bucket/org/./x",
            "s3://bucket/..",
            "s3://bucket//other",
            "s3://bucket/org//x",
            "s3://bucket/org/x?y=1",
            "s3://bucket/org/x#y",
            "s3://bucket/org\\..\\other",
            "s3://bucket/org/\nx",
            "/tmp/../etc",
            "s3://bucket/org/t%2F..%2Fother",
            "s3://bucket/org/t%2fx",
            "s3://bucket/org/*",
            "s3://bucket/org/t*",
            "s3://bucket/org/${aws:username}",
            "s3://bucket/org/$x",
        ] {
            assert!(validate_location(bad).is_err(), "{bad:?}");
        }
    }
}
