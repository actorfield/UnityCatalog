use uc_types::UriScheme;
use uuid::Uuid;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CredentialOperation {
    Read,
    ReadWrite,
    /// One file object's key, by a grant on that object: read it and its
    /// older versions (`GetObjectVersion`), nothing else.
    ReadVersions,
    /// [`Self::ReadVersions`] plus writing new versions. No `DeleteObject`:
    /// on a versioned bucket a delete marker would hide the object from
    /// everyone, so deleting stays with the volume's privilege.
    WriteVersions,
}

#[derive(Debug, Clone)]
pub struct CredentialContext {
    pub scheme: UriScheme,
    pub locations: Vec<String>,
    pub operation: CredentialOperation,
    pub table_id: Option<Uuid>,
    /// JSON blob of the stored credential (from uc_credentials.credential column)
    pub credential_json: Option<String>,
    /// Role ARN for AWS AssumeRole
    pub role_arn: Option<String>,
    /// External ID for AWS AssumeRole
    pub external_id: Option<String>,
}
