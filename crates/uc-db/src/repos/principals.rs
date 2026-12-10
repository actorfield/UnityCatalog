//! One-off migration for actorfield/UnityCatalog#25: securables' `owner`,
//! `created_by` and `updated_by` hold a user id. Rows written before that hold
//! a name (an email or an OIDC subject); this rewrites each name that resolves
//! to a user, as `PATCH /permissions` resolves one (email, then
//! `external_id`), and reports the rest unchanged.

use crate::models::user::UserRow;
use crate::store::action::{Action, EntityKind};
use crate::store::row::Row;
use crate::store::{Snapshot, Store};
use uc_errors::{ErrorCode, UcError};
use uuid::Uuid;

/// The securables that name principals.
const KINDS: [EntityKind; 10] = [
    EntityKind::Catalog,
    EntityKind::Schema,
    EntityKind::Table,
    EntityKind::Volume,
    EntityKind::Function,
    EntityKind::RegisteredModel,
    EntityKind::ModelVersion,
    EntityKind::StagingTable,
    EntityKind::Credential,
    EntityKind::ExternalLocation,
];

/// The fields that name a principal.
const FIELDS: [&str; 3] = ["owner", "created_by", "updated_by"];

/// One field of one securable.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Field {
    pub kind: EntityKind,
    pub id: Uuid,
    pub field: &'static str,
    /// The name the field held.
    pub name: String,
}

#[derive(Debug, Default)]
pub struct Report {
    /// Names rewritten to the id of the user they resolve to.
    pub rewritten: Vec<(Field, Uuid)>,
    /// Names that match no user, left as they are.
    pub unresolved: Vec<Field>,
    /// Users with no `external_id`: their login made, or will make, a second
    /// row. An admin sets the `external_id` and merges; nothing is guessed.
    pub without_external_id: Vec<UserRow>,
}

/// Rewrite every name that resolves to a user, in one commit. With `apply`
/// false nothing is written and the report says what would be.
pub async fn migrate(store: &Store, apply: bool) -> Result<Report, UcError> {
    store
        .commit("MIGRATE PRINCIPALS", |snap| {
            let users = users(snap)?;
            let mut report = Report {
                without_external_id: users
                    .iter()
                    .filter(|u| u.external_id.is_none())
                    .cloned()
                    .collect(),
                ..Report::default()
            };
            let mut actions = Vec::new();
            for kind in KINDS {
                for (id, row) in snap.iter_by_id(kind) {
                    let mut body = row.to_body()?;
                    let mut changed = false;
                    for field in FIELDS {
                        let Some(name) = body.get(field).and_then(|v| v.as_str()) else {
                            continue;
                        };
                        // Already a user's id. A UUID that is no user's id is
                        // a name: some issuers' subjects are UUIDs.
                        if is_user_id(&users, name) {
                            continue;
                        }
                        let at = Field {
                            kind,
                            id,
                            field,
                            name: name.to_string(),
                        };
                        let Some(user) = resolve(&users, name) else {
                            report.unresolved.push(at);
                            continue;
                        };
                        if let Some(fields) = body.as_object_mut() {
                            fields.insert(field.to_string(), user.id.to_string().into());
                            report.rewritten.push((at, user.id));
                            changed = true;
                        }
                    }
                    if changed && apply {
                        actions.push(Action::Upsert { kind, id, body });
                    }
                }
            }
            Ok((actions, report))
        })
        .await
}

fn users(snap: &Snapshot) -> Result<Vec<UserRow>, UcError> {
    snap.iter_by_id(EntityKind::User)
        .into_iter()
        .map(|(_, row)| match row {
            Row::User(u) => Ok(u.clone()),
            _ => Err(UcError::new(
                ErrorCode::Internal,
                "user row of another kind",
            )),
        })
        .collect()
}

fn is_user_id(users: &[UserRow], value: &str) -> bool {
    Uuid::parse_str(value).is_ok_and(|id| users.iter().any(|u| u.id == id))
}

/// As `PATCH /permissions` resolves a principal: by email, then by
/// `external_id`. Users are ordered by id, so a duplicate resolves to the
/// oldest, as the user repo does.
fn resolve<'a>(users: &'a [UserRow], name: &str) -> Option<&'a UserRow> {
    users
        .iter()
        .find(|u| u.email.as_deref() == Some(name))
        .or_else(|| {
            users
                .iter()
                .find(|u| u.external_id.as_deref() == Some(name))
        })
}
