use super::{columns, contract};
use crate::catalog_api::delta_commits::{self, Accepted, Log};
use crate::catalog_api::helpers::require_owner_for;
use crate::catalog_api::locations::{authorize_location, claim, LocationUse};
use crate::catalog_api::staging_tables::staging_location;
use crate::catalog_api::tables::claim_staging;
use crate::catalog_api::{
    helpers::{
        auth_principal, get_user, remove_authorizations, require, require_any, require_caller,
        require_view, validate_sql_name,
    },
    temp_credentials::vend_staging,
    upstream::{self, Check, Place, Update},
};
use crate::state::AppState;
use axum::{
    extract::{Path, State},
    http::StatusCode,
    Extension, Json,
};
use std::collections::HashMap;
use std::sync::Arc;
use uc_auth::UcClaims;
use uc_db::{
    models::{
        staging::StagingTableRow,
        table::{ColumnRow, TableRow},
    },
    repos::{property, schema, staging, table},
};
use uc_errors::{ErrorCode, UcError};
use uc_openapi::catalog::DeltaCommitInfo;
use uc_openapi::delta::{
    DeltaCommit, DeltaCreateStagingTableRequest, DeltaCreateTableRequest, DeltaLoadTableResponse,
    DeltaProtocol, DeltaReportMetricsRequest, DeltaStagingTableResponse, DeltaSuggestedProtocol,
    DeltaTableMetadata, DeltaTableRequirement, DeltaTableUpdate, DeltaUpdateTableRequest,
};
use uc_types::Privilege;
use uuid::Uuid;

pub async fn create_staging_table(
    State(state): State<AppState>,
    Extension(claims): Extension<Arc<UcClaims>>,
    Path((catalog, schema)): Path<(String, String)>,
    Json(req): Json<DeltaCreateStagingTableRequest>,
) -> Result<Json<DeltaStagingTableResponse>, UcError> {
    let schema_row = schema::get_by_full_name(&state.pool, &catalog, &schema).await?;
    if state.auth_enabled {
        let user = get_user(&state, &claims).await?;
        require(&state, user.id, schema_row.id, Privilege::CreateTable).await?;
        let check = Check::Create(Place::schema(&schema_row), &[Privilege::CreateTable]);
        upstream::require(&state, user.id, check).await?;
    }
    if req.name.trim().is_empty() {
        return Err(UcError::invalid_argument("Staging table name is required."));
    }
    validate_sql_name(&req.name)?;
    let id = Uuid::now_v7();
    let now = chrono::Utc::now().timestamp_millis();
    let loc = staging_location(&state, &catalog, &schema, schema_row.id, id).await;
    let row = StagingTableRow {
        id,
        schema_id: schema_row.id,
        name: req.name,
        staging_location: loc.clone(),
        created_at: now,
        created_by: auth_principal(&state, &claims),
        accessed_at: now,
        stage_committed: false,
        stage_committed_at: None,
        purge_state: 0,
        num_cleanup_retries: 0,
        last_cleanup_at: None,
    };
    staging::create(&state.pool, &row).await?;
    if state.auth_enabled {
        let user = get_user(&state, &claims).await?;
        state
            .authorizer
            .grant(user.id, id, Privilege::Owner)
            .await?;
    }
    let (_, creds) = vend_staging(&state, &claims, id).await?;
    let storage_credentials = super::credentials::storage_credentials(
        loc.clone(),
        uc_openapi::delta::DeltaCredentialOperation::ReadWrite,
        creds,
    );
    Ok(Json(DeltaStagingTableResponse {
        table_id: id,
        table_type: Some("MANAGED".to_string()),
        location: Some(loc),
        storage_credentials: Some(storage_credentials),
        required_protocol: Some(DeltaProtocol {
            min_reader_version: contract::REQUIRED_MIN_READER_VERSION,
            min_writer_version: contract::REQUIRED_MIN_WRITER_VERSION,
            reader_features: Some(contract::required_reader_features()),
            writer_features: Some(contract::required_writer_features()),
        }),
        suggested_protocol: Some(DeltaSuggestedProtocol {
            reader_features: Some(contract::suggested_reader_features()),
            writer_features: Some(contract::suggested_writer_features()),
        }),
        required_properties: Some(contract::required_properties(id)),
        suggested_properties: Some(contract::suggested_properties()),
    }))
}

fn required<'a, T>(v: &'a Option<T>, what: &str) -> Result<&'a T, UcError> {
    v.as_ref()
        .ok_or_else(|| UcError::invalid_argument(format!("{what} is required.")))
}

/// The properties a new table starts with: the client's, what the protocol
/// and domain metadata derive, and where its first commit left it.
fn stored_properties(
    req: &DeltaCreateTableRequest,
    last_commit_ms: i64,
) -> HashMap<String, String> {
    let mut props = req.properties.clone().unwrap_or_default();
    if let Some(p) = &req.protocol {
        contract::derive_from_protocol(&mut props, p);
    }
    if let Some(dm) = &req.domain_metadata {
        contract::derive_from_domain_metadata(&mut props, dm);
    }
    props.insert(
        contract::LAST_COMMIT_TIMESTAMP.into(),
        last_commit_ms.to_string(),
    );
    // The commit the client wrote before this call is version 0.
    props.insert(contract::LAST_UPDATE_VERSION.into(), "0".into());
    props
}

pub async fn create_table(
    State(state): State<AppState>,
    Extension(claims): Extension<Arc<UcClaims>>,
    Path((catalog, schema)): Path<(String, String)>,
    Json(req): Json<DeltaCreateTableRequest>,
) -> Result<Json<DeltaLoadTableResponse>, UcError> {
    let schema_row = schema::get_by_full_name(&state.pool, &catalog, &schema).await?;
    if state.auth_enabled {
        let user = get_user(&state, &claims).await?;
        require(&state, user.id, schema_row.id, Privilege::CreateTable).await?;
        let check = Check::Create(Place::schema(&schema_row), &[Privilege::CreateTable]);
        upstream::require(&state, user.id, check).await?;
    }
    if req.name.trim().is_empty() {
        return Err(UcError::invalid_argument("Table name is required."));
    }
    validate_sql_name(&req.name)?;
    let location = required(&req.location, "Table location")?.clone();
    if location.trim().is_empty() {
        return Err(UcError::invalid_argument("Table location is required."));
    }
    let schema_def = required(&req.columns, "columns")?;
    let protocol = required(&req.protocol, "protocol")?;
    let last_commit_ms = *required(&req.last_commit_timestamp_ms, "last-commit-timestamp-ms")?;
    let table_type = required(&req.table_type, "table-type")?.to_uppercase();
    let limits = &state.limits;
    limits.comment("table", req.comment.as_deref())?;
    limits.properties(req.properties.as_ref())?;
    limits.delta_columns(req.columns.as_ref(), req.partition_columns.as_deref())?;
    limits.storage_location(Some(&location))?;

    let props = stored_properties(&req, last_commit_ms);
    let now = chrono::Utc::now().timestamp_millis();
    let caller = auth_principal(&state, &claims);
    let managed = match table_type.as_str() {
        "MANAGED" => true,
        "EXTERNAL" => false,
        other => {
            return Err(UcError::invalid_argument(format!(
                "table-type must be MANAGED or EXTERNAL, not {other}."
            )))
        }
    };
    let (id, url) = if managed {
        let staged = staging::get_by_location(&state.pool, &location)
            .await
            .map_err(|_| {
                UcError::new(
                    ErrorCode::NotFound,
                    format!(
                        "No staging table found at location '{location}'. Create a staging table first."
                    ),
                )
            })?;
        let dm = req
            .domain_metadata
            .clone()
            .unwrap_or_else(|| contract::domain_metadata_of(&props));
        contract::validate_managed(protocol, &dm, &props)?;
        contract::validate_table_id(&props, staged.id)?;
        // Before anything is written.
        columns::rows(
            staged.id,
            schema_def,
            req.partition_columns.as_deref().unwrap_or_default(),
        )?;
        claim_staging(&state, &claims, &location, schema_row.id).await?
    } else {
        authorize_location(&state, &claims, &location, LocationUse::Table).await?;
        (Uuid::now_v7(), location.clone())
    };
    let col_rows = columns::rows(
        id,
        schema_def,
        req.partition_columns.as_deref().unwrap_or_default(),
    )?;
    let row = TableRow {
        id,
        schema_id: schema_row.id,
        name: req.name.clone(),
        r#type: table_type,
        owner: caller.clone(),
        created_at: now,
        created_by: caller,
        updated_at: None,
        updated_by: None,
        data_source_format: Some("DELTA".into()),
        comment: req.comment.clone(),
        url: Some(url.clone()),
        column_count: i32::try_from(col_rows.len()).ok(),
        view_definition: None,
        uniform_iceberg_metadata_location: None,
        uniform_iceberg_converted_delta_version: None,
        uniform_iceberg_converted_delta_timestamp: None,
    };
    let created = if managed {
        table::create_from_staging(&state.pool, &row, now).await?
    } else {
        table::create_claiming(&state.pool, &row, claim(&state, Some(&location))).await?
    };
    table::insert_columns(&state.pool, &col_rows).await?;
    property::replace(&state.pool, id, "table", &props).await?;
    if state.auth_enabled {
        let user = get_user(&state, &claims).await?;
        state
            .authorizer
            .grant(user.id, id, Privilege::Owner)
            .await?;
        state
            .authorizer
            .add_hierarchy_child(schema_row.id, id)
            .await?;
    }
    Ok(Json(load_response(&state, &created).await?))
}

/// The table's commit log. A table made through this API starts at version 0,
/// the commit its client wrote before registering it, which the log doesn't
/// hold.
async fn effective_log(
    state: &AppState,
    row: &TableRow,
    props: &HashMap<String, String>,
) -> Result<Option<Log>, UcError> {
    if let Some(log) = delta_commits::read_log(state, row.id).await? {
        return Ok(Some(log));
    }
    let delta_made = row.r#type == "MANAGED" && props.contains_key(contract::LAST_UPDATE_VERSION);
    Ok(delta_made.then(|| Log {
        latest: 0,
        backfilled: 0,
        unbackfilled: vec![],
    }))
}

/// The table's latest version: the commit log's for a managed table, else what
/// its properties last recorded.
fn latest_of(log: Option<&Log>, managed: bool, props: &HashMap<String, String>) -> Option<i64> {
    match (log, managed) {
        (Some(l), true) => Some(l.latest),
        _ => props
            .get(contract::LAST_UPDATE_VERSION)
            .and_then(|v| v.parse().ok())
            .or(Some(0)),
    }
}

/// Changes whenever the table does: its id, when it last changed, and its
/// latest version.
fn etag_of(row: &TableRow, latest: Option<i64>) -> String {
    format!(
        "{}-{}-{}",
        row.id,
        row.updated_at.unwrap_or(row.created_at),
        latest.unwrap_or(-1)
    )
}

fn to_commit(r: &uc_db::models::delta::DeltaCommitRow) -> DeltaCommit {
    DeltaCommit {
        version: r.commit_version,
        timestamp: r.commit_timestamp,
        file_name: r.commit_filename.clone(),
        file_size: r.commit_filesize,
        file_modification_timestamp: r.commit_file_modification_timestamp,
    }
}

/// The table as the spec's load response: its schema and properties, the
/// commits not yet backfilled (newest first), and its latest version.
async fn load_response(
    state: &AppState,
    row: &TableRow,
) -> Result<DeltaLoadTableResponse, UcError> {
    let props = property::get_for_entity(&state.pool, row.id, "table").await?;
    let col_rows: Vec<ColumnRow> = table::get_columns(&state.pool, row.id).await?;
    let log = effective_log(state, row, &props).await?;
    let managed = row.r#type == "MANAGED";
    let latest = latest_of(log.as_ref(), managed, &props);
    let commits = match (&log, managed) {
        (Some(l), true) => Some(l.unbackfilled.iter().rev().map(to_commit).collect()),
        (None, true) => Some(vec![]),
        _ => None,
    };
    let metadata = DeltaTableMetadata {
        etag: Some(etag_of(row, latest)),
        table_type: Some(row.r#type.clone()),
        table_uuid: Some(row.id),
        location: row.url.clone(),
        created_time: Some(row.created_at),
        updated_time: Some(row.updated_at.unwrap_or(row.created_at)),
        columns: Some(columns::schema_of(&col_rows)),
        partition_columns: Some(columns::partition_columns_of(&col_rows)),
        last_commit_version: props
            .get(contract::LAST_UPDATE_VERSION)
            .and_then(|v| v.parse().ok()),
        last_commit_timestamp_ms: props
            .get(contract::LAST_COMMIT_TIMESTAMP)
            .and_then(|v| v.parse().ok()),
        properties: Some(props),
    };
    Ok(DeltaLoadTableResponse {
        metadata,
        commits,
        uniform: None,
        latest_table_version: latest,
    })
}

pub async fn load_table(
    State(state): State<AppState>,
    Extension(claims): Extension<Arc<UcClaims>>,
    Path((catalog, schema, table)): Path<(String, String, String)>,
) -> Result<Json<DeltaLoadTableResponse>, UcError> {
    let schema_row = schema::get_by_full_name(&state.pool, &catalog, &schema).await?;
    let row = table::get_by_schema_and_name(&state.pool, schema_row.id, &table).await?;
    require_view(
        &state,
        &claims,
        Place::object(&schema_row, row.id),
        Privilege::Select,
    )
    .await?;
    Ok(Json(load_response(&state, &row).await?))
}

pub async fn table_exists(
    State(state): State<AppState>,
    Extension(claims): Extension<Arc<UcClaims>>,
    Path((catalog, schema, table)): Path<(String, String, String)>,
) -> Result<StatusCode, UcError> {
    let schema_row = schema::get_by_full_name(&state.pool, &catalog, &schema).await?;
    let row = table::get_by_schema_and_name(&state.pool, schema_row.id, &table).await?;
    require_view(
        &state,
        &claims,
        Place::object(&schema_row, row.id),
        Privilege::Select,
    )
    .await?;
    Ok(StatusCode::NO_CONTENT)
}

/// What an update request holds, each action at most once.
#[derive(Default)]
struct Collected<'a> {
    add_commit: Option<&'a DeltaCommit>,
    backfill: Option<i64>,
    set_properties: Option<&'a HashMap<String, String>>,
    remove_properties: Option<&'a [String]>,
    set_columns: Option<&'a uc_openapi::delta::DeltaStructType>,
    set_partition: Option<&'a [String]>,
    set_protocol: Option<&'a DeltaProtocol>,
    set_domain: Option<&'a uc_openapi::delta::DeltaDomainMetadataUpdates>,
    remove_domain: Option<&'a [String]>,
    comment: Option<&'a str>,
    snapshot: Option<(i64, i64)>,
}

impl<'a> Collected<'a> {
    fn of(updates: &'a [DeltaTableUpdate]) -> Result<Self, UcError> {
        let mut c = Self::default();
        fn once<T>(slot: &mut Option<T>, v: T, action: &str) -> Result<(), UcError> {
            if slot.replace(v).is_some() {
                return Err(UcError::invalid_argument(format!(
                    "A request may carry at most one {action} update."
                )));
            }
            Ok(())
        }
        for u in updates {
            match u {
                DeltaTableUpdate::AddCommit { commit, .. } => {
                    once(&mut c.add_commit, commit, "add-commit")?
                }
                DeltaTableUpdate::SetLatestBackfilledVersion {
                    latest_published_version,
                } => once(
                    &mut c.backfill,
                    *latest_published_version,
                    "set-latest-backfilled-version",
                )?,
                DeltaTableUpdate::SetProperties { updates } => {
                    once(&mut c.set_properties, updates, "set-properties")?
                }
                DeltaTableUpdate::RemoveProperties { removals } => once(
                    &mut c.remove_properties,
                    removals.as_slice(),
                    "remove-properties",
                )?,
                DeltaTableUpdate::SetColumns { columns } => {
                    once(&mut c.set_columns, columns, "set-columns")?
                }
                DeltaTableUpdate::SetPartitionColumns { partition_columns } => once(
                    &mut c.set_partition,
                    partition_columns.as_slice(),
                    "set-partition-columns",
                )?,
                DeltaTableUpdate::SetProtocol { protocol } => {
                    once(&mut c.set_protocol, protocol, "set-protocol")?
                }
                DeltaTableUpdate::SetDomainMetadata { updates } => {
                    once(&mut c.set_domain, updates, "set-domain-metadata")?
                }
                DeltaTableUpdate::RemoveDomainMetadata { domains } => once(
                    &mut c.remove_domain,
                    domains.as_slice(),
                    "remove-domain-metadata",
                )?,
                DeltaTableUpdate::SetTableComment { comment } => {
                    once(&mut c.comment, comment.as_str(), "set-table-comment")?
                }
                DeltaTableUpdate::UpdateMetadataSnapshotVersion {
                    last_commit_version,
                    last_commit_timestamp_ms,
                } => once(
                    &mut c.snapshot,
                    (*last_commit_version, *last_commit_timestamp_ms),
                    "update-metadata-snapshot-version",
                )?,
            }
        }
        Ok(c)
    }

    /// Whether the request changes the table's metadata, not only its log.
    fn changes_metadata(&self) -> bool {
        self.set_properties.is_some()
            || self.remove_properties.is_some()
            || self.set_columns.is_some()
            || self.set_partition.is_some()
            || self.set_protocol.is_some()
            || self.set_domain.is_some()
            || self.remove_domain.is_some()
            || self.comment.is_some()
    }
}

fn conflict(msg: String) -> UcError {
    UcError::new(ErrorCode::UpdateRequirementConflict, msg)
}

pub async fn update_table(
    State(state): State<AppState>,
    Extension(claims): Extension<Arc<UcClaims>>,
    Path((catalog, schema, table)): Path<(String, String, String)>,
    Json(req): Json<DeltaUpdateTableRequest>,
) -> Result<Json<DeltaLoadTableResponse>, UcError> {
    let schema_row = schema::get_by_full_name(&state.pool, &catalog, &schema).await?;
    let row = table::get_by_schema_and_name(&state.pool, schema_row.id, &table).await?;
    // As the commits API: SELECT and MODIFY (OWNER implies both).
    let place = Place::object(&schema_row, row.id);
    require_caller(&state, &claims, &[Privilege::Select], Check::Usage(place)).await?;
    require_caller(
        &state,
        &claims,
        &[Privilege::Modify],
        Check::Data(place, upstream::TABLE_WRITERS),
    )
    .await?;

    let managed = row.r#type == "MANAGED";
    let props = property::get_for_entity(&state.pool, row.id, "table").await?;
    let log = effective_log(&state, &row, &props).await?;

    for requirement in req.requirements.iter().flatten() {
        match requirement {
            DeltaTableRequirement::AssertTableUuid { uuid } if *uuid != row.id => {
                return Err(conflict(format!(
                    "assert-table-uuid failed: expected {uuid} but got {}",
                    row.id
                )));
            }
            DeltaTableRequirement::AssertEtag { etag } => {
                let current = etag_of(&row, latest_of(log.as_ref(), managed, &props));
                if *etag != current {
                    return Err(conflict(format!(
                        "assert-etag failed: expected {etag} but current etag is {current}"
                    )));
                }
            }
            DeltaTableRequirement::AssertTableUuid { .. } => {}
        }
    }
    for update in &req.updates {
        state.limits.delta_update(update)?;
    }
    let c = Collected::of(&req.updates)?;

    if (c.add_commit.is_some() || c.backfill.is_some()) && !managed {
        return Err(UcError::invalid_argument(
            "add-commit and set-latest-backfilled-version require a MANAGED Delta table.",
        ));
    }
    if c.snapshot.is_some() && managed {
        return Err(UcError::invalid_argument(
            "update-metadata-snapshot-version is only supported for EXTERNAL Delta tables; \
             for MANAGED tables, use add-commit.",
        ));
    }
    if managed {
        let touched = c
            .set_properties
            .into_iter()
            .flat_map(HashMap::keys)
            .chain(c.remove_properties.into_iter().flatten());
        if let Some(k) = touched.into_iter().find(|k| contract::is_derived(k)) {
            return Err(UcError::invalid_argument(format!(
                "MANAGED table property '{k}' is derived by the server and cannot be changed \
                 with set-properties or remove-properties."
            )));
        }
    }

    // The state after the update, worked out before anything is written.
    let mut next = props.clone();
    if let Some(p) = c.set_protocol {
        // The new protocol replaces the old: features it leaves out are gone.
        next.retain(|k, _| !k.starts_with(contract::FEATURE_PREFIX));
        contract::derive_from_protocol(&mut next, p);
    }
    if let Some(p) = c.set_properties {
        next.extend(p.clone());
    }
    for k in c.remove_properties.into_iter().flatten() {
        next.remove(k);
    }
    if let Some(dm) = c.set_domain {
        contract::derive_from_domain_metadata(&mut next, dm);
    }
    for d in c.remove_domain.into_iter().flatten() {
        match d.as_str() {
            "delta.clustering" => next.remove(contract::CLUSTERING_COLUMNS),
            "delta.rowTracking" => next.remove(contract::ROW_ID_HIGH_WATER_MARK),
            _ => None,
        };
    }
    if let Some((version, ts)) = c.snapshot {
        next.insert(contract::LAST_UPDATE_VERSION.into(), version.to_string());
        next.insert(contract::LAST_COMMIT_TIMESTAMP.into(), ts.to_string());
    }
    if let (true, Some(commit), true) = (managed, c.add_commit, c.changes_metadata()) {
        // The catalog commits the table, so it records where the metadata last changed.
        next.insert(
            contract::LAST_UPDATE_VERSION.into(),
            commit.version.to_string(),
        );
        next.insert(
            contract::LAST_COMMIT_TIMESTAMP.into(),
            commit.timestamp.to_string(),
        );
    }
    let new_columns = if c.set_columns.is_some() || c.set_partition.is_some() {
        let current = table::get_columns(&state.pool, row.id).await?;
        let schema_def = c
            .set_columns
            .cloned()
            .unwrap_or_else(|| columns::schema_of(&current));
        let parts = c
            .set_partition
            .map(<[String]>::to_vec)
            .unwrap_or_else(|| columns::partition_columns_of(&current));
        Some(columns::rows(row.id, &schema_def, &parts)?)
    } else {
        None
    };
    if managed {
        let changes_contract = c.set_protocol.is_some()
            || c.set_domain.is_some()
            || c.remove_domain.is_some()
            || next
                .iter()
                .any(|(k, v)| contract::is_contract_input(k) && props.get(k) != Some(v))
            || props
                .keys()
                .any(|k| contract::is_contract_input(k) && !next.contains_key(k));
        if changes_contract {
            contract::validate_managed(
                &contract::protocol_of(&next)?,
                &contract::domain_metadata_of(&next),
                &next,
            )?;
        }
        if props.get(contract::UC_TABLE_ID) != next.get(contract::UC_TABLE_ID) {
            contract::validate_table_id(&next, row.id)?;
        }
    }

    // The commit first: it is the write that can conflict.
    if let Some(commit) = c.add_commit {
        let ci = DeltaCommitInfo {
            version: commit.version,
            timestamp: commit.timestamp,
            file_name: commit.file_name.clone(),
            file_size: commit.file_size,
            file_modification_timestamp: commit.file_modification_timestamp,
        };
        delta_commits::validate_info(&ci)?;
        state.limits.commit_file_name(Some(&ci.file_name))?;
        let accepted = delta_commits::accept(&state, &row, Some(&ci), c.backfill, log).await?;
        if accepted == Accepted::Replayed {
            // A replay of an accepted commit changes nothing, whatever else it carried.
            return Ok(Json(load_response(&state, &row).await?));
        }
    } else if c.backfill.is_some() {
        delta_commits::accept(&state, &row, None, c.backfill, log).await?;
    }

    let now = chrono::Utc::now().timestamp_millis();
    let mut column_count = None;
    if let Some(rows) = &new_columns {
        table::delete_columns(&state.pool, row.id).await?;
        table::insert_columns(&state.pool, rows).await?;
        column_count = i32::try_from(rows.len()).ok();
    }
    if next != props {
        property::replace(&state.pool, row.id, "table", &next).await?;
    }
    table::patch(
        &state.pool,
        row.id,
        column_count,
        c.comment,
        None,
        None,
        now,
    )
    .await?;
    let updated = table::get_by_id(&state.pool, row.id).await?;
    Ok(Json(load_response(&state, &updated).await?))
}

pub async fn delete_table(
    State(state): State<AppState>,
    Extension(claims): Extension<Arc<UcClaims>>,
    Path((catalog, schema, table)): Path<(String, String, String)>,
) -> Result<StatusCode, UcError> {
    let schema_row = schema::get_by_full_name(&state.pool, &catalog, &schema).await?;
    let row = table::get_by_schema_and_name(&state.pool, schema_row.id, &table).await?;
    if state.auth_enabled {
        let user = get_user(&state, &claims).await?;
        require_any(
            &state,
            user.id,
            row.id,
            &[Privilege::Owner, Privilege::Manage],
        )
        .await?;
        require_owner_for(&state, user.id, row.id, "delete it").await?;
        upstream::require(
            &state,
            user.id,
            Check::Manage(Place::object(&schema_row, row.id)),
        )
        .await?;
    }
    table::delete_columns(&state.pool, row.id).await?;
    property::delete_for_entity(&state.pool, row.id, "table").await?;
    table::delete(&state.pool, row.id).await?;
    remove_authorizations(&state, row.id).await?;
    Ok(StatusCode::NO_CONTENT)
}

pub async fn rename_table(
    State(state): State<AppState>,
    Extension(claims): Extension<Arc<UcClaims>>,
    Path((catalog, schema, table)): Path<(String, String, String)>,
    Json(req): Json<uc_openapi::delta::DeltaRenameTableRequest>,
) -> Result<StatusCode, UcError> {
    let schema_row = schema::get_by_full_name(&state.pool, &catalog, &schema).await?;
    let row = table::get_by_schema_and_name(&state.pool, schema_row.id, &table).await?;
    if state.auth_enabled {
        let user = get_user(&state, &claims).await?;
        require_any(
            &state,
            user.id,
            row.id,
            &[Privilege::Owner, Privilege::Manage],
        )
        .await?;
        let renames = Update {
            renames: true,
            owner_only: false,
        };
        let place = Place::object(&schema_row, row.id);
        upstream::require_update(&state, user.id, place, renames, &[Privilege::CreateTable])
            .await?;
    }
    if req.new_name.trim().is_empty() {
        return Err(UcError::invalid_argument("New table name is required."));
    }
    validate_sql_name(&req.new_name)?;
    let now = chrono::Utc::now().timestamp_millis();
    table::rename(&state.pool, row.id, &req.new_name, now).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Reporting metrics is a write to the table's telemetry, so it asks what an
/// update asks.
pub async fn report_metrics(
    State(state): State<AppState>,
    Extension(claims): Extension<Arc<UcClaims>>,
    Path((catalog, schema, table)): Path<(String, String, String)>,
    Json(req): Json<DeltaReportMetricsRequest>,
) -> Result<StatusCode, UcError> {
    let schema_row = schema::get_by_full_name(&state.pool, &catalog, &schema).await?;
    let row = table::get_by_schema_and_name(&state.pool, schema_row.id, &table).await?;
    let place = Place::object(&schema_row, row.id);
    require_caller(&state, &claims, &[Privilege::Select], Check::Usage(place)).await?;
    require_caller(
        &state,
        &claims,
        &[Privilege::Modify],
        Check::Data(place, upstream::TABLE_WRITERS),
    )
    .await?;
    if req.table_id != row.id {
        return Err(UcError::invalid_argument(format!(
            "table-id {} does not match table {catalog}.{schema}.{table}.",
            req.table_id
        )));
    }
    Ok(StatusCode::NO_CONTENT)
}
