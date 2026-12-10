//! Which securables own a storage path.
//!
//! Paths are compared on segment boundaries: `s3://b/org` contains
//! `s3://b/org/x` but not `s3://b/org2`. A trailing `/` is not significant.

use crate::store::action::EntityKind;
use crate::store::row::Row;
use crate::store::{Snapshot, Store};
use uc_errors::UcError;
use uuid::Uuid;

fn trim(url: &str) -> &str {
    url.trim_end_matches('/')
}

/// Hadoop's `s3a://` and `s3n://` name the same objects as `s3://`.
fn same_scheme(url: &str) -> std::borrow::Cow<'_, str> {
    match url
        .strip_prefix("s3a://")
        .or_else(|| url.strip_prefix("s3n://"))
    {
        Some(rest) => format!("s3://{rest}").into(),
        None => url.into(),
    }
}

/// `path` is `base` or below it.
pub fn is_within(path: &str, base: &str) -> bool {
    let (path, base) = (same_scheme(path), same_scheme(base));
    let (path, base) = (trim(&path), trim(&base));
    if base.is_empty() {
        return false;
    }
    path == base
        || path
            .strip_prefix(base)
            .is_some_and(|rest| rest.starts_with('/'))
}

/// Two paths overlap when either is within the other.
pub fn overlaps(a: &str, b: &str) -> bool {
    is_within(a, b) || is_within(b, a)
}

/// A securable that already owns a path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Owner {
    /// "table", "volume", "registered model", "function", "staging table", or
    /// the managed storage of a "catalog" or "schema".
    pub kind: &'static str,
    pub id: Uuid,
    pub url: String,
}

/// Where a catalog's or schema's managed tables, volumes and models are
/// created: `<storage_root>/schemas/...` (see `managed_storage`).
pub fn managed_area(storage_root: &str) -> String {
    format!("{}/schemas", trim(storage_root))
}

/// Every securable whose path overlaps `url`: tables, volumes, registered
/// models, functions, staging tables not yet committed (a committed one is its
/// table), and the managed area of every catalog and schema storage root,
/// which future managed securables will occupy.
pub fn overlapping_in(snap: &Snapshot, url: &str) -> Vec<Owner> {
    [
        EntityKind::Table,
        EntityKind::Volume,
        EntityKind::RegisteredModel,
        EntityKind::Function,
        EntityKind::StagingTable,
        EntityKind::Catalog,
        EntityKind::Schema,
    ]
    .into_iter()
    .flat_map(|kind| snap.iter(kind))
    .filter_map(|row| {
        let (kind, id, owned) = match row {
            Row::Table(r) => ("table", r.id, r.url.clone()?),
            Row::Volume(r) => ("volume", r.id, r.storage_location.clone()?),
            Row::RegisteredModel(r) => ("registered model", r.id, r.url.clone()?),
            Row::Function(r) => ("function", r.id, r.storage_location.clone()?),
            Row::StagingTable(r) if !r.stage_committed => {
                ("staging table", r.id, r.staging_location.clone())
            }
            Row::Catalog(r) => ("catalog", r.id, managed_area(r.storage_root.as_deref()?)),
            Row::Schema(r) => ("schema", r.id, managed_area(r.storage_root.as_deref()?)),
            _ => return None,
        };
        (!trim(&owned).is_empty() && overlaps(url, &owned)).then_some(Owner {
            kind,
            id,
            url: owned,
        })
    })
    .collect()
}

/// A securable whose path overlaps `url`, if any.
pub async fn find_overlap(store: &Store, url: &str) -> Option<Owner> {
    overlapping_in(&*store.snapshot().await, url)
        .into_iter()
        .next()
}

/// Every securable whose path overlaps `url`.
pub async fn find_overlapping(store: &Store, url: &str) -> Vec<Owner> {
    overlapping_in(&*store.snapshot().await, url)
}

/// The name of an external location strictly below `url`, if any.
pub fn external_location_below_in(snap: &Snapshot, url: &str) -> Option<String> {
    snap.iter(EntityKind::ExternalLocation)
        .find_map(|row| match row {
            Row::ExternalLocation(l) if is_within(&l.url, url) && !is_within(url, &l.url) => {
                Some(l.name.clone())
            }
            _ => None,
        })
}

/// The name of an external location strictly below `url`, if any.
pub async fn external_location_below(store: &Store, url: &str) -> Option<String> {
    external_location_below_in(&*store.snapshot().await, url)
}

/// Refuse a location a new securable claims if another securable already
/// uses it, or it would contain an external location. Repos run this inside
/// their commit closure, so two concurrent claims cannot both pass.
pub fn check_claim(snap: &Snapshot, url: &str) -> Result<(), UcError> {
    if let Some(owner) = overlapping_in(snap, url).into_iter().next() {
        return Err(UcError::permission_denied(format!(
            "storage location '{url}' overlaps the location of an existing {} ('{}')",
            owner.kind, owner.url
        )));
    }
    if let Some(name) = external_location_below_in(snap, url) {
        return Err(UcError::permission_denied(format!(
            "storage location '{url}' contains external location '{name}'"
        )));
    }
    Ok(())
}

/// Check a claim against the store's current state, outside a commit.
pub async fn check_claim_now(store: &Store, url: &str) -> Result<(), UcError> {
    check_claim(&*store.snapshot().await, url)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn within_respects_segment_boundaries() {
        assert!(is_within("s3://b/org/x", "s3://b/org"));
        assert!(is_within("s3://b/org/x", "s3://b/org/"));
        assert!(is_within("s3://b/org", "s3://b/org/"));
        assert!(!is_within("s3://b/org2/x", "s3://b/org"));
        assert!(!is_within("s3://b/org", "s3://b/org/x"));
        assert!(!is_within("s3://b-other/x", "s3://b"));
        assert!(!is_within("s3://b/x", ""));
    }

    #[test]
    fn a_managed_area_is_the_roots_schemas_subtree() {
        assert_eq!(managed_area("s3://b/org/"), "s3://b/org/schemas");
        assert!(overlaps(
            "s3://b/org/schemas/s1/x",
            &managed_area("s3://b/org")
        ));
        assert!(!overlaps(
            "s3://b/org/u_x/drive",
            &managed_area("s3://b/org")
        ));
    }

    #[test]
    fn s3a_and_s3n_name_the_same_objects_as_s3() {
        assert!(is_within("s3a://b/org/x", "s3://b/org"));
        assert!(is_within("s3://b/org/x", "s3n://b/org/"));
        assert!(overlaps("s3a://b/org", "s3://b/org/x"));
        assert!(!is_within("s3a://b/org2", "s3://b/org"));
    }

    #[test]
    fn overlap_is_symmetric() {
        assert!(overlaps("s3://b/org", "s3://b/org/x"));
        assert!(overlaps("s3://b/org/x", "s3://b/org"));
        assert!(!overlaps("s3://b/org/x", "s3://b/org/y"));
    }
}
