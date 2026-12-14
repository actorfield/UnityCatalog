//! A Delta schema as the catalog's column rows, and back. A column's
//! `type_json` is its Delta struct field, which is also the shape Spark gives
//! it, so a table created through either API reads through both.

use std::collections::HashSet;
use uc_db::models::table::ColumnRow;
use uc_errors::UcError;
use uc_openapi::delta::{DeltaDataType, DeltaStructField, DeltaStructType};
use uuid::Uuid;

/// How the catalog names a Delta type: its SQL text, its column type name,
/// and a decimal's precision and scale.
fn names(t: &DeltaDataType) -> (String, &'static str, Option<i32>, Option<i32>) {
    let (text, name): (String, &'static str) = match t {
        DeltaDataType::Struct(_) => ("struct".into(), "STRUCT"),
        DeltaDataType::Array(_) => ("array".into(), "ARRAY"),
        DeltaDataType::Map(_) => ("map".into(), "MAP"),
        DeltaDataType::Primitive(p) => {
            let lower = p.to_lowercase();
            if let Some(args) = lower
                .strip_prefix("decimal(")
                .and_then(|r| r.strip_suffix(')'))
            {
                let mut it = args.split(',').map(|n| n.trim().parse::<i32>().ok());
                let (precision, scale) = (it.next().flatten(), it.next().flatten().or(Some(0)));
                return (lower.clone(), "DECIMAL", precision, scale);
            }
            match lower.as_str() {
                "string" => ("string".into(), "STRING"),
                "long" => ("bigint".into(), "LONG"),
                "integer" | "int" => ("int".into(), "INT"),
                "short" => ("smallint".into(), "SHORT"),
                "byte" => ("tinyint".into(), "BYTE"),
                "float" => ("float".into(), "FLOAT"),
                "double" => ("double".into(), "DOUBLE"),
                "boolean" => ("boolean".into(), "BOOLEAN"),
                "binary" => ("binary".into(), "BINARY"),
                "date" => ("date".into(), "DATE"),
                "timestamp" => ("timestamp".into(), "TIMESTAMP"),
                "timestamp_ntz" => ("timestamp_ntz".into(), "TIMESTAMP_NTZ"),
                "variant" => ("variant".into(), "VARIANT"),
                "void" => ("void".into(), "NULL"),
                _ => (lower, "USER_DEFINED_TYPE"),
            }
        }
    };
    (text, name, None, None)
}

/// The rows for `schema`'s columns, partition columns marked by their order.
pub fn rows(
    table_id: Uuid,
    schema: &DeltaStructType,
    partition_columns: &[String],
) -> Result<Vec<ColumnRow>, UcError> {
    let mut seen = HashSet::new();
    for f in &schema.fields {
        if !seen.insert(f.name.to_lowercase()) {
            return Err(UcError::invalid_argument(format!(
                "Duplicate column name (case-insensitive): {}",
                f.name
            )));
        }
    }
    let mut parts = HashSet::new();
    for p in partition_columns {
        let known = schema.fields.iter().any(|f| f.name.eq_ignore_ascii_case(p));
        if !known || !parts.insert(p.to_lowercase()) {
            return Err(UcError::invalid_argument(format!(
                "partition column '{p}' is not a column of the table, or is listed twice"
            )));
        }
    }
    Ok(schema
        .fields
        .iter()
        .enumerate()
        .map(|(i, f)| {
            let (type_text, type_name, precision, scale) = names(&f.field_type);
            ColumnRow {
                id: Uuid::now_v7(),
                table_id,
                name: f.name.clone(),
                ordinal_position: i32::try_from(i).unwrap_or(i32::MAX),
                type_text,
                type_json: serde_json::to_string(f).unwrap_or_default(),
                type_name: type_name.to_string(),
                type_precision: precision,
                type_scale: scale,
                type_interval_type: None,
                nullable: f.nullable,
                comment: None,
                partition_index: partition_columns
                    .iter()
                    .position(|p| p.eq_ignore_ascii_case(&f.name))
                    .map(|n| i32::try_from(n).unwrap_or(i32::MAX)),
            }
        })
        .collect())
}

/// The schema the rows hold. A column no Delta client wrote, such as one the
/// catalog API created, falls back to its SQL type text.
pub fn schema_of(rows: &[ColumnRow]) -> DeltaStructType {
    let mut rows: Vec<&ColumnRow> = rows.iter().collect();
    rows.sort_by_key(|r| r.ordinal_position);
    DeltaStructType {
        type_tag: "struct".into(),
        fields: rows
            .into_iter()
            .map(|r| {
                serde_json::from_str::<DeltaStructField>(&r.type_json).unwrap_or_else(|_| {
                    DeltaStructField {
                        name: r.name.clone(),
                        field_type: Box::new(DeltaDataType::Primitive(r.type_text.clone())),
                        nullable: r.nullable,
                        metadata: None,
                    }
                })
            })
            .collect(),
    }
}

/// The partition columns the rows mark, in order.
pub fn partition_columns_of(rows: &[ColumnRow]) -> Vec<String> {
    let mut parts: Vec<(i32, &str)> = rows
        .iter()
        .filter_map(|r| r.partition_index.map(|i| (i, r.name.as_str())))
        .collect();
    parts.sort_unstable();
    parts.into_iter().map(|(_, n)| n.to_string()).collect()
}
