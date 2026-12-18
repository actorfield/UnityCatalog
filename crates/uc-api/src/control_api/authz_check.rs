//! `GET /api/1.0/unity-control/authz/upstream-check`: before a deployment
//! switches to the upstream model (actorfield/UnityCatalog#21), which users
//! would lose access, and to what.
//!
//! For each user, the live policy's links and that user's grants are copied
//! into two authorizers, one per model, and the user is asked every action
//! below on every catalog, schema, table, volume, function, registered model,
//! file object and external location, as the handlers ask it: this server's
//! own check, and under the upstream model upstream's expression as well. An
//! action the cascade model allows and the upstream model denies is a loss.
//! The work is users × securables, each check scanning only that user's
//! grants; for an operator to run once, not a hot path.

use crate::catalog_api::helpers::{holds_any, principal_name, require_metastore_admin};
use crate::catalog_api::models::MODEL_CREATORS;
use crate::catalog_api::upstream::{self, Check, Place};
use crate::state::AppState;
use axum::{extract::State, Extension, Json};
use std::future::Future;
use std::sync::Arc;
use uc_auth::{AuthzModel, UcClaims};
use uc_db::models::schema::SchemaRow;
use uc_db::repos::{
    catalog, external_location, function, model, schema, table, user, volume, volume_file,
};
use uc_errors::{ErrorCode, UcError};
use uc_types::Privilege;
use uuid::Uuid;

#[derive(serde::Serialize)]
pub struct UpstreamCheck {
    /// Users who would lose access, by name; none when nobody would.
    pub principals: Vec<PrincipalLosses>,
}

#[derive(serde::Serialize)]
pub struct PrincipalLosses {
    pub principal: String,
    pub losses: Vec<Loss>,
}

#[derive(serde::Serialize)]
pub struct Loss {
    pub securable_type: &'static str,
    pub full_name: String,
    pub action: &'static str,
}

/// This server's own check for an action, on the securable's id.
enum Need {
    /// None: open to every caller (catalog, schema and external location
    /// metadata under the cascade model).
    Open,
    /// One of these, on the securable or inherited.
    Any(&'static [Privilege]),
    /// Every one of these.
    All(&'static [Privilege]),
}

/// An action on one securable, as both models' handlers check it.
struct Action {
    name: &'static str,
    own: Need,
    upstream: Check<'static>,
    /// A second expression the upstream model asks as well: a rename's.
    also: Option<Check<'static>>,
}

const fn action(name: &'static str, own: Need, upstream: Check<'static>) -> Action {
    Action {
        name,
        own,
        upstream,
        also: None,
    }
}

/// Renaming the securable at `place`: this server's own update check, then
/// upstream's, which also asks what creating it in its parent needs.
const fn rename(own: Need, place: Place, create: &'static [Privilege]) -> Action {
    Action {
        name: "RENAME",
        own,
        upstream: Check::Manage(place),
        also: Some(Check::Rename(place, create)),
    }
}

/// A securable and the actions asked of it.
struct Securable {
    securable_type: &'static str,
    full_name: String,
    /// What this server's own checks are asked of.
    id: Uuid,
    actions: Vec<Action>,
}

/// A catalog's actions: seeing it, updating it, creating a schema in it.
fn catalog_actions(c: Place) -> Vec<Action> {
    vec![
        action("GET", Need::Open, Check::Read(c, &Privilege::UseCatalog)),
        action("UPDATE", Need::Any(&[Privilege::Owner]), Check::Manage(c)),
        action(
            "CREATE_SCHEMA",
            Need::Any(&[Privilege::CreateSchema]),
            Check::Create(c, &[Privilege::CreateSchema]),
        ),
    ]
}

/// A schema's actions: seeing it, updating it, creating in it (a staging
/// table asks what a table does).
fn schema_actions(s: Place) -> Vec<Action> {
    let create = |name, privilege: &'static [Privilege], upstream: &'static [Privilege]| {
        action(name, Need::Any(privilege), Check::Create(s, upstream))
    };
    vec![
        action("GET", Need::Open, Check::Read(s, &Privilege::UseSchema)),
        action("UPDATE", Need::Any(&[Privilege::Owner]), Check::Manage(s)),
        rename(
            Need::Any(&[Privilege::Owner]),
            s,
            &[Privilege::CreateSchema],
        ),
        create(
            "CREATE_TABLE",
            &[Privilege::CreateTable],
            &[Privilege::CreateTable],
        ),
        create(
            "CREATE_VOLUME",
            &[Privilege::CreateVolume],
            &[Privilege::CreateVolume],
        ),
        create(
            "CREATE_FUNCTION",
            &[Privilege::CreateFunction],
            &[Privilege::CreateFunction],
        ),
        create(
            "CREATE_MODEL",
            &[Privilege::CreateModel],
            &[Privilege::CreateModel, Privilege::CreateFunction],
        ),
    ]
}

/// What the handlers of an object in a schema ask: (read for get, read and
/// write data) as this server's own checks, then as upstream's.
struct ObjectRules {
    securable_type: &'static str,
    get: &'static [Privilege],
    read: &'static Privilege,
    read_data: Need,
    read_data_upstream: &'static [Privilege],
    write_data: Need,
    write_data_upstream: &'static [Privilege],
    /// Where its update can rename it: this server's own check, and what
    /// creating one in the schema needs.
    rename: Option<(&'static [Privilege], &'static [Privilege])>,
}

const TABLE: ObjectRules = ObjectRules {
    securable_type: "TABLE",
    get: &[Privilege::Select, Privilege::Manage],
    read: &Privilege::Select,
    read_data: Need::Any(&[Privilege::Select]),
    read_data_upstream: upstream::TABLE_READERS,
    write_data: Need::Any(&[Privilege::Modify]),
    write_data_upstream: upstream::TABLE_WRITERS,
    rename: None,
};

const VOLUME: ObjectRules = ObjectRules {
    securable_type: "VOLUME",
    get: &[Privilege::ReadVolume, Privilege::Manage],
    read: &Privilege::ReadVolume,
    read_data: Need::Any(&[Privilege::ReadVolume]),
    read_data_upstream: upstream::VOLUME_READERS,
    write_data: Need::All(&[Privilege::ReadVolume, Privilege::WriteVolume]),
    write_data_upstream: upstream::VOLUME_WRITERS,
    rename: Some((
        &[Privilege::Owner, Privilege::Manage],
        &[Privilege::CreateVolume],
    )),
};

const FUNCTION: ObjectRules = ObjectRules {
    securable_type: "FUNCTION",
    get: &[Privilege::Execute, Privilege::Manage],
    read: &Privilege::Execute,
    read_data: Need::Any(&[Privilege::Execute, Privilege::Manage]),
    read_data_upstream: upstream::MODEL_READERS,
    write_data: Need::Any(&[Privilege::Owner, Privilege::Manage]),
    write_data_upstream: upstream::FUNCTION_WRITERS,
    rename: None,
};

const MODEL: ObjectRules = ObjectRules {
    securable_type: "REGISTERED_MODEL",
    get: &[Privilege::Execute],
    read: &Privilege::Execute,
    read_data: Need::Any(&[Privilege::Execute]),
    read_data_upstream: upstream::MODEL_READERS,
    write_data: Need::Any(&[Privilege::Owner]),
    write_data_upstream: upstream::MODEL_WRITERS,
    rename: Some((&[Privilege::Owner], MODEL_CREATORS)),
};

fn object(rules: ObjectRules, prefix: &str, name: &str, place: Place) -> Securable {
    let mut actions = vec![
        action("GET", Need::Any(rules.get), Check::Read(place, rules.read)),
        action(
            "DELETE",
            Need::Any(&[Privilege::Owner, Privilege::Manage]),
            Check::Manage(place),
        ),
        action(
            "READ_DATA",
            rules.read_data,
            Check::Data(place, rules.read_data_upstream),
        ),
        action(
            "WRITE_DATA",
            rules.write_data,
            Check::Data(place, rules.write_data_upstream),
        ),
        // PATH_MANAGE_VERSIONS: an owner, here or above; under the
        // upstream model OWNER of the object itself, with usage.
        action(
            "MANAGE_VERSIONS",
            Need::Any(&[Privilege::Owner]),
            Check::Data(place, &[Privilege::Owner]),
        ),
    ];
    if let Some((own, create)) = rules.rename {
        actions.push(rename(Need::Any(own), place, create));
    }
    Securable {
        securable_type: rules.securable_type,
        full_name: format!("{prefix}.{name}"),
        id: place.id(),
        actions,
    }
}

/// A file object in the volume at `volume`: its own privileges, and usage on
/// the volume's catalog and schema under the upstream model.
fn file(volume_name: &str, path: &str, id: Uuid, volume: Place) -> Securable {
    let usage = Check::Usage(volume);
    Securable {
        securable_type: "FILE",
        full_name: format!("{volume_name}/{path}"),
        id,
        actions: vec![
            action(
                "GET",
                Need::Any(&[
                    Privilege::ReadFiles,
                    Privilege::Manage,
                    Privilege::ReadVolume,
                ]),
                usage,
            ),
            action(
                "DELETE",
                Need::Any(&[Privilege::Owner, Privilege::Manage]),
                usage,
            ),
            action("READ_DATA", Need::All(&[Privilege::ReadFiles]), usage),
            action(
                "WRITE_DATA",
                Need::All(&[Privilege::ReadFiles, Privilege::WriteFiles]),
                usage,
            ),
        ],
    }
}

pub async fn upstream_check(
    State(state): State<AppState>,
    Extension(claims): Extension<Arc<UcClaims>>,
) -> Result<Json<UpstreamCheck>, UcError> {
    require_metastore_admin(&state, &claims).await?;
    if under(&state, AuthzModel::Upstream, Uuid::nil())
        .await?
        .is_none()
    {
        return Err(authorization_off());
    }
    let securables = securables(&state).await?;
    let pool = &state.pool;
    let users = pages(|t| async move { user::list(pool, t.as_deref(), 1000).await }).await?;
    let mut principals = Vec::new();
    for u in users {
        let (Some(cascade), Some(upstream)) = (
            under(&state, AuthzModel::Cascade, u.id).await?,
            under(&state, AuthzModel::Upstream, u.id).await?,
        ) else {
            return Err(authorization_off());
        };
        let mut losses = Vec::new();
        for s in &securables {
            // Nothing here waits on I/O: let other requests run.
            tokio::task::yield_now().await;
            for a in &s.actions {
                if allowed(&cascade, u.id, s.id, a).await?
                    && !allowed(&upstream, u.id, s.id, a).await?
                {
                    losses.push(Loss {
                        securable_type: s.securable_type,
                        full_name: s.full_name.clone(),
                        action: a.name,
                    });
                }
            }
        }
        if !losses.is_empty() {
            principals.push(PrincipalLosses {
                principal: principal_name(&u),
                losses,
            });
        }
    }
    principals.sort_by(|a, b| a.principal.cmp(&b.principal));
    Ok(Json(UpstreamCheck { principals }))
}

fn authorization_off() -> UcError {
    UcError::new(
        ErrorCode::FailedPrecondition,
        "authorization is off: there is no policy to check",
    )
}

/// `state` with a copy of its policy for `user`, matched under `model`.
async fn under(
    state: &AppState,
    model: AuthzModel,
    user: Uuid,
) -> Result<Option<AppState>, UcError> {
    Ok(state
        .authorizer
        .under_model(model, user)
        .await?
        .map(|authorizer| AppState {
            authorizer,
            authz_model: model,
            ..state.clone()
        }))
}

/// Whether `user` may do `action` on the securable `id` under `state`'s
/// model, as its handler asks.
async fn allowed(state: &AppState, user: Uuid, id: Uuid, action: &Action) -> Result<bool, UcError> {
    let own = match action.own {
        Need::Open => true,
        Need::Any(privileges) => holds_any(state, user, id, privileges).await?,
        Need::All(privileges) => {
            let mut all = true;
            for p in privileges {
                all = all && holds_any(state, user, id, std::slice::from_ref(p)).await?;
            }
            all
        }
    };
    if !own || state.authz_model == AuthzModel::Cascade {
        return Ok(own);
    }
    Ok(upstream::allows(state, user, action.upstream).await?
        && match action.also {
            Some(also) => upstream::allows(state, user, also).await?,
            None => true,
        })
}

/// Every securable, in name order.
async fn securables(state: &AppState) -> Result<Vec<Securable>, UcError> {
    let pool = &state.pool;
    let mut out = Vec::new();
    for c in pages(|t| async move { catalog::list(pool, t.as_deref(), 1000).await }).await? {
        let place = Place::Catalog(c.id);
        out.push(Securable {
            securable_type: "CATALOG",
            full_name: c.name.clone(),
            id: c.id,
            actions: catalog_actions(place),
        });
        let schemas = pages(|t| async move { schema::list(pool, c.id, t.as_deref(), 1000).await });
        for s in schemas.await? {
            in_schema(state, &format!("{}.{}", c.name, s.name), &s, &mut out).await?;
        }
    }
    for l in
        pages(|t| async move { external_location::list(pool, t.as_deref(), 1000).await }).await?
    {
        out.push(Securable {
            securable_type: "EXTERNAL_LOCATION",
            full_name: l.name,
            id: l.id,
            actions: vec![action("GET", Need::Open, Check::Location(l.id))],
        });
    }
    // With MANAGE kept from deleting (`manage_without_owner_powers`), a delete
    // takes OWNER: as the handlers ask it, so the check doesn't report a loss
    // of what the cascade model no longer allows either.
    if state.manage_without_owner_powers {
        for a in out
            .iter_mut()
            .flat_map(|s| s.actions.iter_mut())
            .filter(|a| a.name == "DELETE")
        {
            a.own = Need::Any(&[Privilege::Owner]);
        }
    }
    Ok(out)
}

/// The schema `prefix`, everything in it, and the file objects in its
/// volumes.
async fn in_schema(
    state: &AppState,
    prefix: &str,
    s: &SchemaRow,
    out: &mut Vec<Securable>,
) -> Result<(), UcError> {
    let pool = &state.pool;
    let id = s.id;
    out.push(Securable {
        securable_type: "SCHEMA",
        full_name: prefix.to_string(),
        id,
        actions: schema_actions(Place::schema(s)),
    });
    for r in pages(|t| async move { table::list(pool, id, t.as_deref(), 1000).await }).await? {
        out.push(object(TABLE, prefix, &r.name, Place::object(s, r.id)));
    }
    for r in pages(|t| async move { volume::list(pool, id, t.as_deref(), 1000).await }).await? {
        let place = Place::object(s, r.id);
        out.push(object(VOLUME, prefix, &r.name, place));
        let volume_name = format!("{prefix}.{}", r.name);
        let files =
            pages(|t| async move { volume_file::list(pool, r.id, t.as_deref(), 1000).await });
        for f in files.await? {
            out.push(file(&volume_name, &f.path, f.id, place));
        }
    }
    for r in pages(|t| async move { function::list(pool, id, t.as_deref(), 1000).await }).await? {
        out.push(object(FUNCTION, prefix, &r.name, Place::object(s, r.id)));
    }
    for r in
        pages(|t| async move { model::list_models(pool, id, t.as_deref(), 1000).await }).await?
    {
        out.push(object(MODEL, prefix, &r.name, Place::object(s, r.id)));
    }
    Ok(())
}

/// Every row of a paged list.
async fn pages<T, F, Fut>(mut page: F) -> Result<Vec<T>, UcError>
where
    F: FnMut(Option<String>) -> Fut,
    Fut: Future<Output = Result<(Vec<T>, Option<String>), UcError>>,
{
    let mut rows = Vec::new();
    let mut token = None;
    loop {
        let (mut batch, next) = page(token.take()).await?;
        let done = batch.is_empty() || next.is_none();
        rows.append(&mut batch);
        if done {
            return Ok(rows);
        }
        token = next;
    }
}
