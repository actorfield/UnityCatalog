//! The Delta commits API, `/delta/preview/commits`, as the Unity Catalog spec
//! defines it and the Spark connector calls it for managed tables.
//!
//! A managed table's newest commits live here until the client copies them
//! into `_delta_log` ("backfills" them) and reports the newest version it
//! copied. Upstream then deletes the backfilled commits. Our commit store is
//! write-once, so instead we latch `is_backfilled_latest_commit` on the
//! newest backfilled commit: every version above the highest latched one is
//! still unbackfilled. At most `MAX_UNBACKFILLED` commits may be unbackfilled,
//! so they always sit in the table's last `MAX_UNBACKFILLED + 1` versions.

use crate::catalog_api::{
    helpers::{now_ms, require_caller},
    tables::column_rows,
    upstream::{self, Check, Place},
};
use crate::state::AppState;
use axum::{body::Bytes, extract::State, Extension, Json};
use std::sync::Arc;
use uc_auth::UcClaims;
use uc_db::{
    models::{delta::DeltaCommitRow, table::TableRow},
    repos::{delta, location::same_location, property, table},
};
use uc_errors::{ErrorCode, UcError};
use uc_openapi::catalog::{
    DeltaCommit, DeltaCommitInfo, DeltaGetCommits, DeltaGetCommitsResponse, DeltaMetadata,
};
use uc_types::Privilege;
use uuid::Uuid;

/// As upstream: the most commits a table may hold that are not yet backfilled.
pub(crate) const MAX_UNBACKFILLED: i64 = 10;

/// The unbackfilled part of a table's commit log.
pub(crate) struct Log {
    pub(crate) latest: i64,
    /// Newest backfilled version; `first - 1` when none is marked.
    pub(crate) backfilled: i64,
    /// Ascending.
    pub(crate) unbackfilled: Vec<DeltaCommitRow>,
}

pub(crate) async fn read_log(state: &AppState, table_id: Uuid) -> Result<Option<Log>, UcError> {
    let Some(latest) = delta::latest_version(&state.pool, table_id).await? else {
        return Ok(None);
    };
    let from = (latest - MAX_UNBACKFILLED).max(0);
    let rows = delta::list_for_table(&state.pool, table_id, Some(from), Some(latest)).await?;
    let backfilled = rows
        .iter()
        .filter(|r| r.is_backfilled_latest_commit)
        .map(|r| r.commit_version)
        .max()
        .unwrap_or_else(|| rows.first().map_or(latest, |r| r.commit_version) - 1);
    let unbackfilled = rows
        .into_iter()
        .filter(|r| r.commit_version > backfilled)
        .collect();
    Ok(Some(Log {
        latest,
        backfilled,
        unbackfilled,
    }))
}

pub(crate) fn info(r: &DeltaCommitRow) -> DeltaCommitInfo {
    DeltaCommitInfo {
        version: r.commit_version,
        timestamp: r.commit_timestamp,
        file_name: r.commit_filename.clone(),
        file_size: r.commit_filesize,
        file_modification_timestamp: r.commit_file_modification_timestamp,
    }
}

async fn get_table(state: &AppState, table_id: &str) -> Result<TableRow, UcError> {
    let id = Uuid::parse_str(table_id)
        .map_err(|_| UcError::invalid_argument("table_id must be a UUID"))?;
    table::get_by_id(&state.pool, id).await
}

/// The table's location, if it is a managed Delta table.
fn managed_delta_location(t: &TableRow) -> Result<&str, UcError> {
    if t.r#type != "MANAGED" {
        return Err(UcError::invalid_argument(
            "Only managed tables are supported for Delta commits",
        ));
    }
    if t.data_source_format.as_deref() != Some("DELTA") {
        return Err(UcError::invalid_argument(
            "Only delta tables are supported for Delta commits",
        ));
    }
    t.url.as_deref().ok_or_else(|| {
        UcError::new(
            ErrorCode::Internal,
            format!("Managed table doesn't have a URI: {}", t.id),
        )
    })
}

pub async fn get_commits(
    State(state): State<AppState>,
    Extension(claims): Extension<Arc<UcClaims>>,
    // The spec sends a JSON body on GET; read it whatever the content type.
    body: Bytes,
) -> Result<Json<DeltaGetCommitsResponse>, UcError> {
    let req: DeltaGetCommits = serde_json::from_slice(&body)
        .map_err(|e| UcError::invalid_argument(format!("Invalid request body: {e}")))?;
    if req.start_version < 0 {
        return Err(UcError::invalid_argument(
            "Field must be >=0: start_version",
        ));
    }
    if req.end_version.is_some_and(|e| e < req.start_version) {
        return Err(UcError::invalid_argument(
            "end_version must be >=start_version if set",
        ));
    }
    let t = get_table(&state, &req.table_id).await?;
    let place = Place::of_object(&state, t.schema_id, t.id).await?;
    let read = Check::Data(place, upstream::TABLE_READERS);
    require_caller(&state, &claims, &[Privilege::Select], read).await?;
    managed_delta_location(&t)?;

    let Some(log) = read_log(&state, t.id).await? else {
        return Ok(Json(DeltaGetCommitsResponse {
            commits: vec![],
            latest_table_version: 0,
        }));
    };
    // As upstream: at most MAX_UNBACKFILLED per page, the oldest first.
    let oldest = log
        .unbackfilled
        .first()
        .map_or(log.latest, |r| r.commit_version);
    let page_end = req.start_version.max(oldest) + MAX_UNBACKFILLED - 1;
    let end = req.end_version.map_or(page_end, |e| e.min(page_end));
    let commits = log
        .unbackfilled
        .iter()
        .rev()
        .filter(|r| (req.start_version..=end).contains(&r.commit_version))
        .map(info)
        .collect();
    Ok(Json(DeltaGetCommitsResponse {
        commits,
        latest_table_version: log.latest,
    }))
}

fn validate(req: &DeltaCommit) -> Result<(), UcError> {
    if req.table_id.is_empty() {
        return Err(UcError::invalid_argument(
            "Field can not be empty: table_id",
        ));
    }
    if req.table_uri.is_empty() {
        return Err(UcError::invalid_argument(
            "Field can not be empty: table_uri",
        ));
    }
    let Some(ci) = &req.commit_info else {
        if req.latest_backfilled_version.is_none() {
            return Err(UcError::invalid_argument(
                "Either commit_info or latest_backfilled_version must be defined",
            ));
        }
        if req.metadata.is_some() {
            return Err(UcError::invalid_argument(
                "metadata shouldn't be set for backfill only commit",
            ));
        }
        return Ok(());
    };
    validate_info(ci)?;
    if let Some(m) = &req.metadata {
        let has_props = m
            .properties
            .as_ref()
            .is_some_and(|p| !p.properties.is_empty());
        let has_schema = m.schema.as_ref().is_some_and(|s| !s.columns.is_empty());
        if m.description.is_none() && !has_props && !has_schema {
            return Err(UcError::invalid_argument(
                "At least one of description, properties, or schema must be set in commit.metadata",
            ));
        }
    }
    Ok(())
}

/// A commit's own fields: positive numbers, and a bare file name.
pub(crate) fn validate_info(ci: &DeltaCommitInfo) -> Result<(), UcError> {
    for (field, value) in [
        ("version", ci.version),
        ("timestamp", ci.timestamp),
        ("file_size", ci.file_size),
        (
            "file_modification_timestamp",
            ci.file_modification_timestamp,
        ),
    ] {
        if value <= 0 {
            return Err(UcError::invalid_argument(format!(
                "Field must be positive: {field}"
            )));
        }
    }
    let name = ci.file_name.as_str();
    if name.is_empty() || name.contains(['/', '\\']) || name == "." || name == ".." {
        return Err(UcError::invalid_argument(
            "Field must be a single file name without path separators: file_name",
        ));
    }
    Ok(())
}

/// The metadata limits every other route that writes a table's comment,
/// properties or columns applies. Properties are checked as sent: the
/// server's own `__` ones, kept on replace, aren't the caller's.
fn check_metadata(state: &AppState, m: &DeltaMetadata) -> Result<(), UcError> {
    let limits = &state.limits;
    limits.comment("table", m.description.as_deref())?;
    limits.properties(m.properties.as_ref().map(|p| &p.properties))?;
    limits.columns(m.schema.as_ref().map(|s| s.columns.as_slice()))
}

/// Apply a commit's metadata to the table.
async fn apply_metadata(state: &AppState, t: &TableRow, m: &DeltaMetadata) -> Result<(), UcError> {
    let now = now_ms();
    if let Some(props) = m.properties.as_ref().map(|p| &p.properties) {
        // The commit replaces the table's properties, but not the internal
        // ones (`__` prefix) the server keeps there for itself.
        let mut next = props.clone();
        next.retain(|k, _| !k.starts_with("__"));
        for (k, v) in property::get_for_entity(&state.pool, t.id, "table").await? {
            if k.starts_with("__") {
                next.insert(k, v);
            }
        }
        property::replace(&state.pool, t.id, "table", &next).await?;
    }
    let mut column_count = None;
    if let Some(cols) = m.schema.as_ref().map(|s| &s.columns) {
        table::delete_columns(&state.pool, t.id).await?;
        table::insert_columns(&state.pool, &column_rows(t.id, cols)).await?;
        column_count = Some(i32::try_from(cols.len()).unwrap_or(i32::MAX));
    }
    table::patch(
        &state.pool,
        t.id,
        column_count,
        m.description.as_deref(),
        None,
        None,
        now,
    )
    .await
}

pub(crate) async fn insert(
    state: &AppState,
    table_id: Uuid,
    ci: &DeltaCommitInfo,
) -> Result<(), UcError> {
    delta::insert(
        &state.pool,
        &DeltaCommitRow {
            id: Uuid::now_v7(),
            table_id,
            commit_version: ci.version,
            commit_filename: ci.file_name.clone(),
            commit_filesize: ci.file_size,
            commit_file_modification_timestamp: ci.file_modification_timestamp,
            commit_timestamp: ci.timestamp,
            is_backfilled_latest_commit: false,
        },
    )
    .await
    .map(drop)
}

/// What accepting a commit request did.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Accepted {
    /// A new commit was recorded.
    Recorded,
    /// The commit was already accepted, same version and file: nothing changed.
    Replayed,
    /// Only a backfill was reported.
    BackfillOnly,
}

/// The commit rules both commit APIs share: the next version only, a replay
/// of the accepted commit succeeds, at most [`MAX_UNBACKFILLED`] unbackfilled
/// commits, and a backfill never past the latest version. `log` is the
/// table's commit log, `None` before its first commit.
pub(crate) async fn accept(
    state: &AppState,
    t: &TableRow,
    commit_info: Option<&DeltaCommitInfo>,
    backfill: Option<i64>,
    log: Option<Log>,
) -> Result<Accepted, UcError> {
    let Some(log) = log else {
        // The table's first commit.
        let Some(ci) = commit_info else {
            return Err(UcError::invalid_argument(
                "Field can not be null: commit_info in onboarding commit",
            ));
        };
        insert(state, t.id, ci).await?;
        return Ok(Accepted::Recorded);
    };

    if backfill.is_some_and(|b| b > log.latest) {
        return Err(UcError::invalid_argument(format!(
            "Latest backfilled version {} cannot be greater than the last commit version = {}",
            backfill.unwrap_or_default(),
            log.latest
        )));
    }
    let mut accepted = Accepted::BackfillOnly;
    if let Some(ci) = commit_info {
        if ci.version <= log.latest {
            // Taken: a replay of the accepted commit succeeds, anything else conflicts.
            let taken =
                delta::list_for_table(&state.pool, t.id, Some(ci.version), Some(ci.version))
                    .await?;
            return match taken.first() {
                Some(r) if r.commit_filename == ci.file_name => Ok(Accepted::Replayed),
                Some(r) => Err(UcError::new(
                    ErrorCode::CommitVersionConflict,
                    format!(
                        "Commit version already accepted. Version {} was accepted with commit \
                         file {}, but the request carried {}.",
                        ci.version, r.commit_filename, ci.file_name
                    ),
                )),
                None => Err(UcError::new(
                    ErrorCode::CommitVersionConflict,
                    format!(
                        "Commit version {} already exists for this table",
                        ci.version
                    ),
                )),
            };
        }
        if ci.version > log.latest + 1 {
            return Err(UcError::invalid_argument(format!(
                "Commit version must be the next version after the latest commit {}, but got {}",
                log.latest, ci.version
            )));
        }
        let backfilled = backfill.map_or(log.backfilled, |b| b.max(log.backfilled));
        if ci.version - backfilled > MAX_UNBACKFILLED {
            return Err(UcError::new(
                ErrorCode::ResourceExhausted,
                format!("Max number of commits per table reached: {}", t.id),
            ));
        }
        // A concurrent commit to the same version loses here with a 409.
        insert(state, t.id, ci).await?;
        accepted = Accepted::Recorded;
    }
    if let Some(b) = backfill.filter(|b| *b > log.backfilled) {
        delta::mark_backfilled(&state.pool, t.id, b).await?;
    }
    Ok(accepted)
}

pub async fn commit(
    State(state): State<AppState>,
    Extension(claims): Extension<Arc<UcClaims>>,
    Json(req): Json<DeltaCommit>,
) -> Result<Json<serde_json::Value>, UcError> {
    validate(&req)?;
    let t = get_table(&state, &req.table_id).await?;
    // As upstream: SELECT and MODIFY (OWNER implies both); upstream's
    // UPDATE_TABLE asks both of the table itself.
    let place = Place::of_object(&state, t.schema_id, t.id).await?;
    let write = Check::Data(place, upstream::TABLE_WRITERS);
    require_caller(&state, &claims, &[Privilege::Select], Check::Usage(place)).await?;
    require_caller(&state, &claims, &[Privilege::Modify], write).await?;
    let location = managed_delta_location(&t)?;
    if !same_location(&req.table_uri, location) {
        return Err(UcError::invalid_argument(format!(
            "Table URI in commit {} does not match the table path {location}",
            req.table_uri
        )));
    }
    if let Some(ci) = &req.commit_info {
        state.limits.commit_file_name(Some(&ci.file_name))?;
    }
    // Before anything is written: a commit whose metadata is refused is not
    // recorded either.
    if let Some(m) = &req.metadata {
        check_metadata(&state, m)?;
    }
    let backfill = req.latest_backfilled_version;

    let log = read_log(&state, t.id).await?;
    if accept(&state, &t, req.commit_info.as_ref(), backfill, log).await? == Accepted::Recorded {
        if let Some(m) = &req.metadata {
            apply_metadata(&state, &t, m).await?;
        }
    }
    Ok(Json(serde_json::json!({})))
}
