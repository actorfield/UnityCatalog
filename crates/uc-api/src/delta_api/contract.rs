//! What a managed Delta table must declare, and the properties the server
//! derives from a table's protocol and domain metadata, as upstream's Delta
//! REST API does: every one is stored as a table property, so the table's
//! state has one home and `load` rebuilds the protocol from it.

use std::collections::{BTreeSet, HashMap};
use uc_errors::UcError;
use uc_openapi::delta::{
    DeltaClusteringDomainMetadata, DeltaDomainMetadataUpdates, DeltaProtocol,
    DeltaRowTrackingDomainMetadata,
};

pub const MIN_READER_VERSION: &str = "delta.minReaderVersion";
pub const MIN_WRITER_VERSION: &str = "delta.minWriterVersion";
pub const FEATURE_PREFIX: &str = "delta.feature.";
pub const LAST_UPDATE_VERSION: &str = "delta.lastUpdateVersion";
pub const LAST_COMMIT_TIMESTAMP: &str = "delta.lastCommitTimestamp";
pub const CLUSTERING_COLUMNS: &str = "clusteringColumns";
pub const ROW_ID_HIGH_WATER_MARK: &str = "delta.rowTracking.rowIdHighWaterMark";
/// Binds a Delta table to the id the catalog allocated for it.
pub const UC_TABLE_ID: &str = "io.unitycatalog.tableId";

pub const REQUIRED_MIN_READER_VERSION: i32 = 3;
pub const REQUIRED_MIN_WRITER_VERSION: i32 = 7;

/// A feature of the Delta protocol: its name, and whether readers need it too.
struct Feature(&'static str, bool);

const REQUIRED_FEATURES: &[Feature] = &[
    Feature("catalogManaged", true),
    Feature("v2Checkpoint", true),
    Feature("vacuumProtocolCheck", true),
    Feature("deletionVectors", true),
    Feature("inCommitTimestamp", false),
];
const SUGGESTED_FEATURES: &[Feature] = &[
    Feature("columnMapping", true),
    Feature("domainMetadata", false),
    Feature("rowTracking", false),
];

fn names(features: &[Feature], readers_only: bool) -> Vec<String> {
    features
        .iter()
        .filter(|f| f.1 || !readers_only)
        .map(|f| f.0.to_string())
        .collect()
}

pub fn required_reader_features() -> Vec<String> {
    names(REQUIRED_FEATURES, true)
}
pub fn required_writer_features() -> Vec<String> {
    names(REQUIRED_FEATURES, false)
}
pub fn suggested_reader_features() -> Vec<String> {
    names(SUGGESTED_FEATURES, true)
}
pub fn suggested_writer_features() -> Vec<String> {
    names(SUGGESTED_FEATURES, false)
}

/// Properties a managed table must carry, with these values.
pub const REQUIRED_FIXED_PROPERTIES: &[(&str, &str)] = &[
    ("delta.enableDeletionVectors", "true"),
    ("delta.checkpointPolicy", "v2"),
    ("delta.enableInCommitTimestamps", "true"),
    ("delta.checkpoint.writeStatsAsStruct", "true"),
    ("delta.checkpoint.writeStatsAsJson", "true"),
];

/// Properties a managed table should carry; `None` leaves the value to the
/// client.
pub fn suggested_properties() -> HashMap<String, Option<String>> {
    let fixed = [
        ("delta.columnMapping.mode", Some("name")),
        ("delta.columnMapping.maxColumnId", None),
        ("delta.enableRowTracking", Some("true")),
        ("delta.rowTracking.materializedRowIdColumnName", None),
        (
            "delta.rowTracking.materializedRowCommitVersionColumnName",
            None,
        ),
        ("delta.randomizeFilePrefixes", Some("true")),
        ("delta.parquet.compression.codec", Some("zstd")),
    ];
    fixed
        .into_iter()
        .map(|(k, v)| (k.to_string(), v.map(str::to_string)))
        .collect()
}

pub fn required_properties(table_id: uuid::Uuid) -> HashMap<String, Option<String>> {
    let mut p: HashMap<_, _> = REQUIRED_FIXED_PROPERTIES
        .iter()
        .map(|(k, v)| (k.to_string(), Some(v.to_string())))
        .collect();
    p.insert(UC_TABLE_ID.to_string(), Some(table_id.to_string()));
    p
}

/// A property the server derives from the protocol or the domain metadata,
/// which a managed table's client can't set or remove itself.
pub fn is_derived(key: &str) -> bool {
    matches!(
        key,
        MIN_READER_VERSION
            | MIN_WRITER_VERSION
            | CLUSTERING_COLUMNS
            | ROW_ID_HIGH_WATER_MARK
            | LAST_UPDATE_VERSION
            | LAST_COMMIT_TIMESTAMP
    ) || key.starts_with(FEATURE_PREFIX)
}

/// The properties that make up the contract: changing one revalidates it.
pub fn is_contract_input(key: &str) -> bool {
    key == UC_TABLE_ID || REQUIRED_FIXED_PROPERTIES.iter().any(|(k, _)| *k == key)
}

pub fn derive_from_protocol(props: &mut HashMap<String, String>, p: &DeltaProtocol) {
    props.insert(MIN_READER_VERSION.into(), p.min_reader_version.to_string());
    props.insert(MIN_WRITER_VERSION.into(), p.min_writer_version.to_string());
    for f in p
        .reader_features
        .iter()
        .flatten()
        .chain(p.writer_features.iter().flatten())
    {
        props.insert(format!("{FEATURE_PREFIX}{f}"), "supported".into());
    }
}

pub fn derive_from_domain_metadata(
    props: &mut HashMap<String, String>,
    dm: &DeltaDomainMetadataUpdates,
) {
    if let Some(c) = &dm.clustering {
        props.insert(
            CLUSTERING_COLUMNS.into(),
            serde_json::to_string(&c.clustering_columns).unwrap_or_default(),
        );
    }
    if let Some(r) = &dm.row_tracking {
        props.insert(
            ROW_ID_HIGH_WATER_MARK.into(),
            r.row_id_high_water_mark.to_string(),
        );
    }
}

/// The domain metadata the properties hold.
pub fn domain_metadata_of(props: &HashMap<String, String>) -> DeltaDomainMetadataUpdates {
    DeltaDomainMetadataUpdates {
        clustering: props
            .get(CLUSTERING_COLUMNS)
            .and_then(|j| serde_json::from_str(j).ok())
            .map(|c| DeltaClusteringDomainMetadata {
                clustering_columns: c,
            }),
        row_tracking: props
            .get(ROW_ID_HIGH_WATER_MARK)
            .and_then(|v| v.parse().ok())
            .map(|v| DeltaRowTrackingDomainMetadata {
                row_id_high_water_mark: v,
            }),
    }
}

/// The features the properties declare supported.
pub fn features_of(props: &HashMap<String, String>) -> BTreeSet<String> {
    props
        .iter()
        .filter(|(k, v)| {
            k.starts_with(FEATURE_PREFIX)
                && (v.eq_ignore_ascii_case("supported") || v.eq_ignore_ascii_case("enabled"))
        })
        .map(|(k, _)| k[FEATURE_PREFIX.len()..].to_string())
        .collect()
}

/// The protocol the properties hold.
pub fn protocol_of(props: &HashMap<String, String>) -> Result<DeltaProtocol, UcError> {
    let version = |key: &str| {
        props
            .get(key)
            .map(|v| {
                v.parse::<i32>()
                    .map_err(|_| UcError::internal(format!("Corrupt stored property {key}: '{v}'")))
            })
            .transpose()
    };
    let features: Vec<String> = features_of(props).into_iter().collect();
    Ok(DeltaProtocol {
        min_reader_version: version(MIN_READER_VERSION)?.unwrap_or(1),
        min_writer_version: version(MIN_WRITER_VERSION)?.unwrap_or(2),
        reader_features: Some(features.clone()),
        writer_features: Some(features),
    })
}

fn refuse(msg: impl Into<String>) -> UcError {
    UcError::invalid_argument(msg.into())
}

/// A managed table's protocol, domain metadata and properties against the
/// catalog-managed contract.
pub fn validate_managed(
    protocol: &DeltaProtocol,
    dm: &DeltaDomainMetadataUpdates,
    props: &HashMap<String, String>,
) -> Result<(), UcError> {
    let writers: BTreeSet<&str> = protocol
        .writer_features
        .iter()
        .flatten()
        .map(String::as_str)
        .collect();
    let readers: BTreeSet<&str> = protocol
        .reader_features
        .iter()
        .flatten()
        .map(String::as_str)
        .collect();
    if let Some(f) = readers.iter().find(|f| !writers.contains(*f)) {
        return Err(refuse(format!(
            "Feature '{f}' is in reader-features but not writer-features. Per the Delta \
             protocol, every reader-feature must also be a writer-feature."
        )));
    }
    if protocol.min_reader_version < REQUIRED_MIN_READER_VERSION {
        return Err(refuse(format!(
            "MANAGED table min-reader-version must be at least {REQUIRED_MIN_READER_VERSION} (got {}).",
            protocol.min_reader_version
        )));
    }
    if protocol.min_writer_version < REQUIRED_MIN_WRITER_VERSION {
        return Err(refuse(format!(
            "MANAGED table min-writer-version must be at least {REQUIRED_MIN_WRITER_VERSION} (got {}).",
            protocol.min_writer_version
        )));
    }
    for f in required_reader_features() {
        if !readers.contains(f.as_str()) {
            return Err(refuse(format!(
                "MANAGED table missing required reader-feature '{f}'."
            )));
        }
    }
    for f in required_writer_features() {
        if !writers.contains(f.as_str()) {
            return Err(refuse(format!(
                "MANAGED table missing required writer-feature '{f}'."
            )));
        }
    }
    if dm.clustering.is_some() && !writers.contains("clustering") {
        return Err(refuse(
            "domain-metadata.delta.clustering requires the 'clustering' writer feature.",
        ));
    }
    if dm.row_tracking.is_some() && !writers.contains("rowTracking") {
        return Err(refuse(
            "domain-metadata.delta.rowTracking requires the 'rowTracking' writer feature.",
        ));
    }
    for (k, v) in REQUIRED_FIXED_PROPERTIES {
        if props.get(*k).map(String::as_str) != Some(*v) {
            return Err(refuse(format!(
                "MANAGED table required property '{k}' must be '{v}' (got '{}').",
                props.get(*k).map_or("", String::as_str)
            )));
        }
    }
    Ok(())
}

/// A managed table's id property names the table.
pub fn validate_table_id(props: &HashMap<String, String>, id: uuid::Uuid) -> Result<(), UcError> {
    match props.get(UC_TABLE_ID) {
        None => Err(refuse(format!(
            "Properties does not contain {UC_TABLE_ID}."
        ))),
        Some(v) if *v != id.to_string() => Err(refuse(format!(
            "the table id ({id}) does not match the properties {UC_TABLE_ID}({v})."
        ))),
        Some(_) => Ok(()),
    }
}
