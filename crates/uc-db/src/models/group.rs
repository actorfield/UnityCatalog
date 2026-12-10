use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// A flat group of users. Grants to it authorize its members; who belongs
/// is the authorizer's (`g` rows), not stored here.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GroupRow {
    pub id: Uuid,
    /// Unique, and never equal to a user's email or `external_id`, so one
    /// name resolves to one principal.
    pub name: String,
    /// The user id of whoever may change its members, rename or delete it
    /// (besides a metastore admin).
    pub owner: Uuid,
    pub created_at: i64,
}
