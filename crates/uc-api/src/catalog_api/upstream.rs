//! Upstream Unity Catalog's authorization expressions, for the upstream model
//! (actorfield/UnityCatalog#21).
//!
//! Each handler runs this server's own check first, under either model. Under
//! the upstream model it then also asks for the expression upstream's service
//! declares on the same action (`AuthorizeExpressions.java` and the
//! `@AuthorizeExpression` on each service), so upstream never allows what the
//! cascade model denies. Under the cascade model nothing here is asked.
//!
//! What upstream's expressions share, and what this module encodes once: a
//! privilege held on a catalog or schema counts for what is inside it only
//! with usage (`USE_CATALOG`, `USE_SCHEMA`) on each level between, and OWNER
//! counts on its own object only (the upstream casbin model). With this
//! server's privilege hierarchy OWNER implies every privilege on its object,
//! so upstream's `authorizeAny(x, OWNER, P)` is `authorize(x, P)` here.

use crate::state::AppState;
use std::collections::HashMap;
use uc_auth::AuthzModel;
use uc_db::models::schema::SchemaRow;
use uc_errors::UcError;
use uc_types::Privilege;
use uuid::Uuid;

/// What [`Check::Data`] asks of each securable, as upstream's credential
/// expressions. OWNER of the securable itself implies each.
pub const TABLE_READERS: &[Privilege] = &[Privilege::Select];
pub const TABLE_WRITERS: &[Privilege] = &[Privilege::Select, Privilege::Modify];
pub const VOLUME_READERS: &[Privilege] = &[Privilege::ReadVolume];
pub const VOLUME_WRITERS: &[Privilege] = &[Privilege::ReadVolume, Privilege::WriteVolume];
/// A registered model's versions, read; and a function's content, which
/// upstream has no credentials for, as a model's.
pub const MODEL_READERS: &[Privilege] = &[Privilege::Execute];
/// Upstream's CREATE_MODEL_VERSION doesn't exist here yet: the model's owner.
pub const MODEL_WRITERS: &[Privilege] = &[Privilege::Owner];
/// Writing a function's content. Upstream has no function credentials, so
/// nothing of upstream's rules is at stake: MANAGE is what edits a function
/// here, as under the cascade model (OWNER implies it). Asking for OWNER, as a
/// model's, would give anyone who edits a function the power to delete it and
/// change who holds what on it, which is what MANAGE is kept apart from.
pub const FUNCTION_WRITERS: &[Privilege] = &[Privilege::Manage];

/// Where a securable sits below the metastore.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Place {
    Catalog(Uuid),
    Schema {
        catalog: Uuid,
        schema: Uuid,
    },
    /// A table, volume, function or registered model.
    Object {
        catalog: Uuid,
        schema: Uuid,
        object: Uuid,
    },
}

impl Place {
    pub fn schema(row: &SchemaRow) -> Self {
        Self::Schema {
            catalog: row.catalog_id,
            schema: row.id,
        }
    }

    /// An object in the schema `schema`.
    pub fn object(schema: &SchemaRow, object: Uuid) -> Self {
        Self::Object {
            catalog: schema.catalog_id,
            schema: schema.id,
            object,
        }
    }

    /// An object by its schema's id.
    pub async fn of_object(state: &AppState, schema: Uuid, object: Uuid) -> Result<Self, UcError> {
        let schema = uc_db::repos::schema::get_by_id(&state.pool, schema).await?;
        Ok(Self::object(&schema, object))
    }

    /// The securable itself.
    pub fn id(self) -> Uuid {
        match self {
            Self::Catalog(id)
            | Self::Schema { schema: id, .. }
            | Self::Object { object: id, .. } => id,
        }
    }

    /// The levels above the securable, each with the usage privilege that
    /// lets what is held there reach below it.
    fn above(self) -> impl Iterator<Item = (Uuid, Privilege)> {
        let (catalog, schema) = match self {
            Self::Catalog(_) => (None, None),
            Self::Schema { catalog, .. } => (Some(catalog), None),
            Self::Object {
                catalog, schema, ..
            } => (Some(catalog), Some(schema)),
        };
        [
            catalog.map(|c| (c, Privilege::UseCatalog)),
            schema.map(|s| (s, Privilege::UseSchema)),
        ]
        .into_iter()
        .flatten()
    }

    /// The usage privilege the securable itself needs for what is inside it.
    fn usage(self) -> Privilege {
        match self {
            Self::Catalog(_) => Privilege::UseCatalog,
            Self::Schema { .. } | Self::Object { .. } => Privilege::UseSchema,
        }
    }
}

/// An action, as upstream's expression for it.
#[derive(Clone, Copy, Debug)]
pub enum Check<'a> {
    /// Get the securable or see it listed (GET_CATALOG, GET_SCHEMA,
    /// GET_TABLE, GET_FUNCTION, and the volume and model list-and-get): a
    /// metastore admin; OWNER or MANAGE on it or a level above; or `read` on
    /// it. Each with usage on the levels between.
    Read(Place, &'a Privilege),
    /// Update or delete it, or change its grants (UPDATE_SCHEMA,
    /// DELETE_TABLE, UPDATE_VOLUME, UPDATE_FUNCTION, UPDATE_REGISTERED_MODEL):
    /// OWNER or MANAGE on it or a level above, with usage on the levels
    /// between. A metastore admin alone is not enough.
    Manage(Place),
    /// Create in it (CREATE_SCHEMA, CREATE_TABLE, the volume, function and
    /// model creates, CREATE_STAGING_TABLE): usage on it and above it, and
    /// one of `privileges` on it.
    Create(Place, &'a [Privilege]),
    /// Rename it, the half of upstream's update expressions a rename adds: a
    /// schema's OWNER with USE_CATALOG, or what creating it in its parent
    /// needs (one of `create`). A catalog asks nothing more.
    Rename(Place, &'a [Privilege]),
    /// Use its data (VEND_TABLE_CREDENTIAL, VEND_VOLUME_CREDENTIAL, the path
    /// and model version credentials, commits): usage above it, and each of
    /// `privileges` on it. OWNER of a level above is not enough.
    Data(Place, &'a [Privilege]),
    /// Only usage above it, where the privilege rule is this server's own.
    Usage(Place),
    /// Get an external location or see it listed (its LIST_AND_GET): a
    /// metastore admin, or OWNER, MANAGE or a privilege on its files.
    Location(Uuid),
}

/// What lets a caller see an external location, besides a metastore admin.
const LOCATION_VIEWERS: &[Privilege] = &[
    Privilege::Owner,
    Privilege::Manage,
    Privilege::ReadFiles,
    Privilege::WriteFiles,
    Privilege::CreateExternalTable,
    Privilege::CreateExternalVolume,
    Privilege::CreateManagedStorage,
];

impl Check<'_> {
    /// The securable the action is on.
    pub fn id(self) -> Uuid {
        match self {
            Self::Read(p, _)
            | Self::Manage(p)
            | Self::Create(p, _)
            | Self::Rename(p, _)
            | Self::Data(p, _) => p.id(),
            Self::Usage(p) => p.id(),
            Self::Location(id) => id,
        }
    }

    fn need(self) -> String {
        let names = |ps: &[Privilege], sep| {
            ps.iter()
                .map(Privilege::as_casbin_str)
                .collect::<Vec<_>>()
                .join(sep)
        };
        const BELOW: &str =
            "with USE_CATALOG/USE_SCHEMA on the levels between where it is held and the object";
        const ABOVE: &str = "with USE_CATALOG/USE_SCHEMA on its catalog and schema";
        match self {
            Self::Read(_, read) => format!("OWNER, MANAGE or {}, {BELOW},", read.as_casbin_str()),
            Self::Manage(_) => format!("OWNER or MANAGE, {BELOW},"),
            Self::Create(_, ps) => format!("{} and USE_CATALOG/USE_SCHEMA", names(ps, " or ")),
            Self::Rename(_, ps) => format!(
                "to rename: {} and USE_CATALOG/USE_SCHEMA on its parent (or, for a schema, OWNER of it with USE_CATALOG)",
                names(ps, " or ")
            ),
            Self::Data(_, ps) => format!(
                "{} on the object or above it (OWNER only on the object itself), {ABOVE},",
                names(ps, " and ")
            ),
            Self::Usage(_) => "USE_CATALOG/USE_SCHEMA on its catalog and schema".into(),
            Self::Location(_) => format!("one of {}", names(LOCATION_VIEWERS, ", ")),
        }
    }
}

/// Whether `check` passes for `user` under the upstream model.
pub async fn allows(state: &AppState, user: Uuid, check: Check<'_>) -> Result<bool, UcError> {
    let auth = &state.authorizer;
    match check {
        Check::Read(place, read) => Ok(auth
            .authorize(user, state.metastore_id, Privilege::Owner)
            .await?
            || held_with_usage(state, user, place, Some(read.clone())).await?),
        Check::Manage(place) => held_with_usage(state, user, place, None).await,
        Check::Create(place, privileges) => creates(state, user, place, privileges).await,
        Check::Rename(place, create) => match place {
            Place::Catalog(_) => Ok(true),
            // As upstream: the schema's owner, with USE_CATALOG; or what
            // creating a schema in the catalog needs.
            Place::Schema { catalog, schema } => {
                Ok((auth.authorize(user, catalog, Privilege::UseCatalog).await?
                    && auth.authorize(user, schema, Privilege::Owner).await?)
                    || creates(state, user, Place::Catalog(catalog), create).await?)
            }
            Place::Object {
                catalog, schema, ..
            } => creates(state, user, Place::Schema { catalog, schema }, create).await,
        },
        Check::Data(place, privileges) => {
            if !usage_above(state, user, place).await? {
                return Ok(false);
            }
            for p in privileges {
                if !auth.authorize(user, place.id(), p.clone()).await? {
                    return Ok(false);
                }
            }
            Ok(true)
        }
        Check::Usage(place) => usage_above(state, user, place).await,
        Check::Location(id) => Ok(auth
            .authorize(user, state.metastore_id, Privilege::Owner)
            .await?
            || auth.authorize_any(user, id, LOCATION_VIEWERS).await?),
    }
}

/// [`Check::Create`]: usage above `place` and on it, and one of `privileges`
/// on it.
async fn creates(
    state: &AppState,
    user: Uuid,
    place: Place,
    privileges: &[Privilege],
) -> Result<bool, UcError> {
    let auth = &state.authorizer;
    Ok(usage_above(state, user, place).await?
        && auth.authorize(user, place.id(), place.usage()).await?
        && auth.authorize_any(user, place.id(), privileges).await?)
}

/// Under the upstream model, require `check` of `user`; nothing under the
/// cascade model or with authorization off. A denial is 403.
pub async fn require(state: &AppState, user: Uuid, check: Check<'_>) -> Result<(), UcError> {
    if !enforced(state) || allows(state, user, check).await? {
        return Ok(());
    }
    Err(UcError::permission_denied(format!(
        "{} required on {} (upstream authorization model)",
        check.need(),
        check.id()
    )))
}

/// Whether this module's checks apply.
pub fn enforced(state: &AppState) -> bool {
    state.auth_enabled && state.authz_model == AuthzModel::Upstream
}

/// What an update request changes, for upstream's update expressions.
#[derive(Clone, Copy, Debug)]
pub struct Update {
    /// It renames the securable.
    pub renames: bool,
    /// It changes the owner and nothing else (UPDATE_OWNER: a metastore
    /// admin may do that without managing the securable).
    pub owner_only: bool,
}

impl Update {
    fn of(
        new_name: Option<&str>,
        comment: Option<&str>,
        properties: Option<&HashMap<String, String>>,
        owner: Option<&str>,
    ) -> Self {
        Self {
            renames: new_name.is_some(),
            owner_only: owner.is_some()
                && new_name.is_none()
                && comment.is_none()
                && properties.is_none_or(HashMap::is_empty),
        }
    }
}

/// An update request upstream's update expressions apply to.
pub trait UpdateRequest {
    fn update(&self) -> Update;
}

macro_rules! update_request {
    ($($t:ty),* $(,)?) => {$(
        impl UpdateRequest for $t {
            fn update(&self) -> Update {
                Update::of(
                    self.new_name.as_deref(),
                    self.comment.as_deref(),
                    self.properties.as_ref(),
                    self.owner.as_deref(),
                )
            }
        }
    )*};
}

update_request!(
    uc_openapi::catalog::UpdateCatalog,
    uc_openapi::catalog::UpdateSchema,
    uc_openapi::catalog::UpdateVolumeRequestContent,
    uc_openapi::catalog::UpdateRegisteredModel,
);

/// Require upstream's update expression for a catalog, schema, volume or
/// registered model: [`Check::Manage`], or a metastore admin changing only the
/// owner (UPDATE_OWNER); and to rename an object in a schema, what creating it
/// there needs (`create`). A catalog's rename needs nothing more: this
/// server's own check already demands its owner or a metastore admin.
pub async fn require_update(
    state: &AppState,
    user: Uuid,
    place: Place,
    update: Update,
    create: &[Privilege],
) -> Result<(), UcError> {
    if !enforced(state) {
        return Ok(());
    }
    let admin = state
        .authorizer
        .authorize(user, state.metastore_id, Privilege::Owner)
        .await?;
    if !(update.owner_only && admin) {
        require(state, user, Check::Manage(place)).await?;
    }
    if !update.renames {
        return Ok(());
    }
    require(state, user, Check::Rename(place, create)).await
}

/// OWNER or MANAGE (or `read` on the securable itself) held at some level,
/// with usage on each level above that one.
async fn held_with_usage(
    state: &AppState,
    user: Uuid,
    place: Place,
    read: Option<Privilege>,
) -> Result<bool, UcError> {
    let auth = &state.authorizer;
    let managers = [Privilege::Owner, Privilege::Manage];
    for (level, usage) in place.above() {
        if auth.authorize_any(user, level, &managers).await? {
            return Ok(true);
        }
        if !auth.authorize(user, level, usage).await? {
            return Ok(false);
        }
    }
    if auth.authorize_any(user, place.id(), &managers).await? {
        return Ok(true);
    }
    match read {
        Some(read) => auth.authorize(user, place.id(), read).await,
        None => Ok(false),
    }
}

/// Usage on every level above the securable: `authorizeAny(catalog, OWNER,
/// USE_CATALOG) && authorizeAny(schema, OWNER, USE_SCHEMA)`.
async fn usage_above(state: &AppState, user: Uuid, place: Place) -> Result<bool, UcError> {
    for (level, usage) in place.above() {
        if !state.authorizer.authorize(user, level, usage).await? {
            return Ok(false);
        }
    }
    Ok(true)
}
