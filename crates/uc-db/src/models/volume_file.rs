use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// One exact key inside a volume, registered so it can be granted on its
/// own: `READ_FILES` / `WRITE_FILES` on it authorize path credentials for
/// that key only.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VolumeFileRow {
    pub id: Uuid,
    pub volume_id: Uuid,
    /// Relative to the volume's storage location, without a leading `/`.
    pub path: String,
    pub owner: Option<String>,
    pub created_at: i64,
    pub created_by: Option<String>,
}
