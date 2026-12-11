//! `GET /api/1.0/unity-control/authz/upstream-check`: before a deployment
//! switches to the upstream model (actorfield/UnityCatalog#21), which users
//! would lose access, and to what.
//!
//! The live policy is copied into two authorizers, one per model, and every
//! user is asked every action below on every catalog, schema, table, volume,
//! function and registered model, as the handlers ask it: this server's own
//! check, and under the upstream model upstream's expression as well. An
//! action the cascade model allows and the upstream model denies is a loss.
//! The work is users × securables, for an operator to run once, not a hot path.
//!
//! Catalog and schema metadata, open to every caller under the cascade model,
//! are not reported: every user would lose them, which says nothing.

use crate::catalog_api::helpers::{holds_any, principal_name, require_metastore_admin};
use crate::catalog_api::upstream::{self, Check, Place};
use crate::state::AppState;
use axum::{extract::State, Extension, Json};
use std::future::Future;
use std::sync::Arc;
use uc_auth::{AuthzModel, UcClaims};
use uc_db::repos::{catalog, function, model, schema, table, user, volume};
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

/// This server's own check for an action.
enum Need {
    /// One of these, on the securable or inherited.
    Any(&'static [Privilege]),
    /// Every one of these.
    All(&'static [Privilege]),
}

/// An action on a securable, as both models' handlers check it.
struct Action {
    name: &'static str,
    own: Need,
    upstream: fn(Place) -> Check<'static>,
}

const fn action(name: &'static str, own: Need, upstream: fn(Place) -> Check<'static>) -> Action {
    Action {
        name,
        own,
        upstream,
    }
}

const CATALOG: &[Action] = &[action(
    "UPDATE",
    Need::Any(&[Privilege::Owner]),
    Check::Manage,
)];

const SCHEMA: &[Action] = &[
    action(
        "LIST",
        Need::Any(&[Privilege::UseSchema, Privilege::Manage]),
        |p| Check::Read(p, &Privilege::UseSchema),
    ),
    action("UPDATE", Need::Any(&[Privilege::Owner]), Check::Manage),
];

const TABLE: &[Action] = &[
    action(
        "GET",
        Need::Any(&[Privilege::Select, Privilege::Manage]),
        |p| Check::Read(p, &Privilege::Select),
    ),
    action(
        "DELETE",
        Need::Any(&[Privilege::Owner, Privilege::Manage]),
        Check::Manage,
    ),
    action("READ_DATA", Need::Any(&[Privilege::Select]), |p| {
        Check::Data(p, upstream::TABLE_READERS)
    }),
    action("WRITE_DATA", Need::Any(&[Privilege::Modify]), |p| {
        Check::Data(p, upstream::TABLE_WRITERS)
    }),
];

const VOLUME: &[Action] = &[
    action(
        "GET",
        Need::Any(&[Privilege::ReadVolume, Privilege::Manage]),
        |p| Check::Read(p, &Privilege::ReadVolume),
    ),
    action(
        "DELETE",
        Need::Any(&[Privilege::Owner, Privilege::Manage]),
        Check::Manage,
    ),
    action("READ_DATA", Need::Any(&[Privilege::ReadVolume]), |p| {
        Check::Data(p, upstream::VOLUME_READERS)
    }),
    action(
        "WRITE_DATA",
        Need::All(&[Privilege::ReadVolume, Privilege::WriteVolume]),
        |p| Check::Data(p, upstream::VOLUME_WRITERS),
    ),
];

const FUNCTION: &[Action] = &[
    action(
        "GET",
        Need::Any(&[Privilege::Execute, Privilege::Manage]),
        |p| Check::Read(p, &Privilege::Execute),
    ),
    action(
        "DELETE",
        Need::Any(&[Privilege::Owner, Privilege::Manage]),
        Check::Manage,
    ),
    action(
        "READ_DATA",
        Need::Any(&[Privilege::Execute, Privilege::Manage]),
        |p| Check::Data(p, upstream::MODEL_READERS),
    ),
    action(
        "WRITE_DATA",
        Need::Any(&[Privilege::Owner, Privilege::Manage]),
        |p| Check::Data(p, upstream::MODEL_WRITERS),
    ),
];

const MODEL: &[Action] = &[
    action("GET", Need::Any(&[Privilege::Execute]), |p| {
        Check::Read(p, &Privilege::Execute)
    }),
    action(
        "DELETE",
        Need::Any(&[Privilege::Owner, Privilege::Manage]),
        Check::Manage,
    ),
    action("READ_DATA", Need::Any(&[Privilege::Execute]), |p| {
        Check::Data(p, upstream::MODEL_READERS)
    }),
    action("WRITE_DATA", Need::Any(&[Privilege::Owner]), |p| {
        Check::Data(p, upstream::MODEL_WRITERS)
    }),
];

/// A securable and the actions asked of it.
struct Securable {
    securable_type: &'static str,
    full_name: String,
    place: Place,
    actions: &'static [Action],
}

pub async fn upstream_check(
    State(state): State<AppState>,
    Extension(claims): Extension<Arc<UcClaims>>,
) -> Result<Json<UpstreamCheck>, UcError> {
    require_metastore_admin(&state, &claims).await?;
    let (Some(cascade), Some(upstream)) = (
        under(&state, AuthzModel::Cascade).await?,
        under(&state, AuthzModel::Upstream).await?,
    ) else {
        return Err(UcError::new(
            ErrorCode::FailedPrecondition,
            "authorization is off: there is no policy to check",
        ));
    };
    let securables = securables(&state).await?;
    let pool = &state.pool;
    let users = pages(|t| async move { user::list(pool, t.as_deref(), 1000).await }).await?;
    let mut principals = Vec::new();
    for u in users {
        let mut losses = Vec::new();
        for s in &securables {
            for a in s.actions {
                if allowed(&cascade, u.id, s.place, a).await?
                    && !allowed(&upstream, u.id, s.place, a).await?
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

/// `state` with a copy of its policy matched under `model`.
async fn under(state: &AppState, model: AuthzModel) -> Result<Option<AppState>, UcError> {
    Ok(state
        .authorizer
        .under_model(model)
        .await?
        .map(|authorizer| AppState {
            authorizer,
            authz_model: model,
            ..state.clone()
        }))
}

/// Whether `user` may do `action` under `state`'s model, as its handler asks.
async fn allowed(
    state: &AppState,
    user: Uuid,
    place: Place,
    action: &Action,
) -> Result<bool, UcError> {
    let own = match action.own {
        Need::Any(privileges) => holds_any(state, user, place.id(), privileges).await?,
        Need::All(privileges) => {
            let mut all = true;
            for p in privileges {
                all = all && holds_any(state, user, place.id(), std::slice::from_ref(p)).await?;
            }
            all
        }
    };
    Ok(own
        && (state.authz_model == AuthzModel::Cascade
            || upstream::allows(state, user, (action.upstream)(place)).await?))
}

/// Every catalog, schema, table, volume, function and registered model, in
/// name order.
async fn securables(state: &AppState) -> Result<Vec<Securable>, UcError> {
    let pool = &state.pool;
    let mut out = Vec::new();
    for c in pages(|t| async move { catalog::list(pool, t.as_deref(), 1000).await }).await? {
        out.push(Securable {
            securable_type: "CATALOG",
            full_name: c.name.clone(),
            place: Place::Catalog(c.id),
            actions: CATALOG,
        });
        let schemas = pages(|t| async move { schema::list(pool, c.id, t.as_deref(), 1000).await });
        for s in schemas.await? {
            let prefix = format!("{}.{}", c.name, s.name);
            out.push(Securable {
                securable_type: "SCHEMA",
                full_name: prefix.clone(),
                place: Place::schema(&s),
                actions: SCHEMA,
            });
            let object = |securable_type, name: &str, id, actions| Securable {
                securable_type,
                full_name: format!("{prefix}.{name}"),
                place: Place::object(&s, id),
                actions,
            };
            let id = s.id;
            for r in
                pages(|t| async move { table::list(pool, id, t.as_deref(), 1000).await }).await?
            {
                out.push(object("TABLE", &r.name, r.id, TABLE));
            }
            for r in
                pages(|t| async move { volume::list(pool, id, t.as_deref(), 1000).await }).await?
            {
                out.push(object("VOLUME", &r.name, r.id, VOLUME));
            }
            for r in
                pages(|t| async move { function::list(pool, id, t.as_deref(), 1000).await }).await?
            {
                out.push(object("FUNCTION", &r.name, r.id, FUNCTION));
            }
            for r in
                pages(|t| async move { model::list_models(pool, id, t.as_deref(), 1000).await })
                    .await?
            {
                out.push(object("REGISTERED_MODEL", &r.name, r.id, MODEL));
            }
        }
    }
    Ok(out)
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
