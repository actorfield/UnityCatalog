//! Types derived from api/control.yaml — SCIM2 users and OAuth2 auth.
use serde::{Deserialize, Serialize};

// ── OAuth2 Token Exchange (RFC 8693) ──────────────────────────────────────────

#[derive(Debug, Serialize, Deserialize)]
pub struct OAuthTokenExchangeForm {
    pub grant_type: String,
    pub subject_token: String,
    pub subject_token_type: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub requested_token_type: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub scope: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub actor_token: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub actor_token_type: Option<String>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct OAuthTokenExchangeResponse {
    pub access_token: String,
    pub token_type: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expires_in: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub scope: Option<String>,
    pub issued_token_type: String,
}

// ── SCIM2 User ────────────────────────────────────────────────────────────────

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum UserState {
    #[serde(rename = "enabled")]
    Enabled,
    #[serde(rename = "disabled")]
    Disabled,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct ScimEmail {
    pub value: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub primary: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub r#type: Option<String>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct ScimName {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub given_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub family_name: Option<String>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct UserResource {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    #[serde(rename = "userName")]
    pub user_name: String,
    #[serde(
        rename = "displayName",
        alias = "display_name",
        skip_serializing_if = "Option::is_none"
    )]
    pub display_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub emails: Option<Vec<ScimEmail>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<ScimName>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub active: Option<bool>,
    /// SCIM spells it `externalId`; `external_id` was read here before, and
    /// SCIM clients' `externalId` silently dropped.
    #[serde(
        rename = "externalId",
        alias = "external_id",
        skip_serializing_if = "Option::is_none"
    )]
    pub external_id: Option<String>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct UserResourceList {
    #[serde(rename = "Resources")]
    pub resources: Vec<UserResource>,
    #[serde(rename = "totalResults", alias = "total_results")]
    pub total_results: i32,
    #[serde(rename = "startIndex", alias = "start_index")]
    pub start_index: i32,
    #[serde(rename = "itemsPerPage", alias = "items_per_page")]
    pub items_per_page: i32,
    pub schemas: Vec<String>,
}

/// A SCIM group: a flat set of users, grantable like a user.
#[derive(Debug, Serialize, Deserialize)]
pub struct GroupResource {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    #[serde(rename = "displayName")]
    pub display_name: String,
    /// Users only: groups are flat.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub members: Vec<GroupMember>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct GroupMember {
    /// The member's user id.
    pub value: String,
    /// The member's name (email, else external_id), in responses.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub display: Option<String>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct GroupResourceList {
    #[serde(rename = "Resources")]
    pub resources: Vec<GroupResource>,
    #[serde(rename = "totalResults")]
    pub total_results: i32,
    pub schemas: Vec<String>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct ScimPatchOp {
    pub schemas: Vec<String>,
    #[serde(rename = "Operations")]
    pub operations: Vec<ScimPatchOperation>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct ScimPatchOperation {
    pub op: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub value: Option<serde_json::Value>,
}
