//! Which securables own a storage path.
//!
//! Paths are compared on segment boundaries: `s3://b/org` contains
//! `s3://b/org/x` but not `s3://b/org2`. A trailing `/` is not significant.

use crate::store::action::EntityKind;
use crate::store::row::Row;
use crate::store::Store;
use uuid::Uuid;

fn trim(url: &str) -> &str {
    url.trim_end_matches('/')
}

/// `path` is `base` or below it.
pub fn is_within(path: &str, base: &str) -> bool {
    let (path, base) = (trim(path), trim(base));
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
    /// "table", "volume", "registered model" or "staging table".
    pub kind: &'static str,
    pub id: Uuid,
    pub url: String,
}

/// A data securable whose path overlaps `url`: tables, volumes, registered
/// models, and staging tables not yet committed (a committed one is its
/// table). At most one is returned.
pub async fn find_overlap(store: &Store, url: &str) -> Option<Owner> {
    let snap = store.snapshot().await;
    let found = [
        EntityKind::Table,
        EntityKind::Volume,
        EntityKind::RegisteredModel,
        EntityKind::StagingTable,
    ]
    .into_iter()
    .flat_map(|kind| snap.iter(kind))
    .filter_map(|row| {
        let (kind, id, owned) = match row {
            Row::Table(r) => ("table", r.id, r.url.as_deref()?),
            Row::Volume(r) => ("volume", r.id, r.storage_location.as_deref()?),
            Row::RegisteredModel(r) => ("registered model", r.id, r.url.as_deref()?),
            Row::StagingTable(r) if !r.stage_committed => {
                ("staging table", r.id, r.staging_location.as_str())
            }
            _ => return None,
        };
        (!owned.is_empty() && overlaps(url, owned)).then(|| Owner {
            kind,
            id,
            url: owned.to_string(),
        })
    })
    .next();
    found
}

/// The name of an external location strictly below `url`, if any.
pub async fn external_location_below(store: &Store, url: &str) -> Option<String> {
    let snap = store.snapshot().await;
    let found = snap
        .iter(EntityKind::ExternalLocation)
        .find_map(|row| match row {
            Row::ExternalLocation(l) if is_within(&l.url, url) && trim(&l.url) != trim(url) => {
                Some(l.name.clone())
            }
            _ => None,
        });
    found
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
    fn overlap_is_symmetric() {
        assert!(overlaps("s3://b/org", "s3://b/org/x"));
        assert!(overlaps("s3://b/org/x", "s3://b/org"));
        assert!(!overlaps("s3://b/org/x", "s3://b/org/y"));
    }
}
