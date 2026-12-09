//! Checks on a storage path a caller asks a securable to use.
//!
//! A table, volume, model or storage root that names its own location gets
//! credentials vended for that location later. So the location is checked when
//! it is set, as upstream does: it must not overlap another securable's data,
//! and the caller needs a privilege on the external location that covers it.

use std::sync::Arc;

use uc_auth::UcClaims;
use uc_db::repos::{external_location, location};
use uc_errors::UcError;
use uc_types::Privilege;

use super::helpers::get_user;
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
/// `.` or `..` segments, empty segments, a query or fragment, backslashes and
/// control characters.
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

    if let Some(owner) = location::find_overlap(&state.pool, url).await {
        return Err(UcError::permission_denied(format!(
            "storage location '{url}' overlaps the location of an existing {} ('{}')",
            owner.kind, owner.url
        )));
    }
    if let Some(name) = location::external_location_below(&state.pool, url).await {
        return Err(UcError::permission_denied(format!(
            "storage location '{url}' contains external location '{name}'"
        )));
    }

    let user = get_user(state, &claims.sub).await?;
    // A metastore admin can grant itself any privilege on any external
    // location, so requiring one here would only add a step. It also lets an
    // operator set a catalog's storage root before the external location
    // covering it exists.
    if state
        .authorizer
        .authorize(user.id, state.metastore_id, Privilege::Owner)
        .await?
    {
        return Ok(());
    }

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
        ] {
            assert!(validate_location(bad).is_err(), "{bad:?}");
        }
    }
}
