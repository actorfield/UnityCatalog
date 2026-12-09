//! Caps on the size of metadata a caller can store on a securable.
//!
//! Every limit is in bytes or a count, checked before anything is written, and
//! a breach is a 400 naming the limit so an operator knows which setting to
//! raise. The defaults are generous: they stop abuse, not normal use.

use std::collections::HashMap;
use uc_errors::UcError;
use uc_openapi::catalog::{ColumnInfo, FunctionInfo, FunctionParameterInfos};
use uc_openapi::delta::{DeltaStructType, DeltaTableUpdate};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Limits {
    /// A securable's comment, and a column's or parameter's.
    pub max_comment_bytes: usize,
    /// Properties on one securable.
    pub max_properties: usize,
    /// All property keys and values on one securable, together.
    pub max_properties_bytes: usize,
    pub max_columns: usize,
    pub max_column_name_bytes: usize,
    /// A column's or parameter's type_text or type_json.
    pub max_type_bytes: usize,
    pub max_partition_columns: usize,
    pub max_storage_location_bytes: usize,
    pub max_routine_definition_bytes: usize,
    /// Input parameters, and return parameters, each counted on their own.
    pub max_function_parameters: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_comment_bytes: 64 * 1024,
            max_properties: 256,
            max_properties_bytes: 256 * 1024,
            max_columns: 4096,
            max_column_name_bytes: 255,
            max_type_bytes: 64 * 1024,
            max_partition_columns: 128,
            max_storage_location_bytes: 2048,
            max_routine_definition_bytes: 1024 * 1024,
            max_function_parameters: 1024,
        }
    }
}

fn over(what: &str, unit: &str, got: usize, limit: usize, setting: &str) -> UcError {
    UcError::invalid_argument(format!(
        "{what} is {got} {unit}, over the limit of {limit} ({setting})"
    ))
}

fn bytes(what: &str, value: Option<&str>, limit: usize, setting: &str) -> Result<(), UcError> {
    match value {
        Some(v) if v.len() > limit => Err(over(what, "bytes", v.len(), limit, setting)),
        _ => Ok(()),
    }
}

fn count(what: &str, got: usize, limit: usize, setting: &str) -> Result<(), UcError> {
    if got > limit {
        return Err(over(what, "items", got, limit, setting));
    }
    Ok(())
}

impl Limits {
    pub fn comment(&self, what: &str, comment: Option<&str>) -> Result<(), UcError> {
        bytes(
            &format!("{what} comment"),
            comment,
            self.max_comment_bytes,
            "max-comment-bytes",
        )
    }

    pub fn properties(&self, props: Option<&HashMap<String, String>>) -> Result<(), UcError> {
        let Some(props) = props else { return Ok(()) };
        count(
            "properties",
            props.len(),
            self.max_properties,
            "max-properties",
        )?;
        let total: usize = props.iter().map(|(k, v)| k.len() + v.len()).sum();
        if total > self.max_properties_bytes {
            return Err(over(
                "properties",
                "bytes",
                total,
                self.max_properties_bytes,
                "max-properties-bytes",
            ));
        }
        Ok(())
    }

    pub fn storage_location(&self, location: Option<&str>) -> Result<(), UcError> {
        bytes(
            "storage_location",
            location,
            self.max_storage_location_bytes,
            "max-storage-location-bytes",
        )
    }

    fn column_name(&self, what: &str, name: &str) -> Result<(), UcError> {
        bytes(
            what,
            Some(name),
            self.max_column_name_bytes,
            "max-column-name-bytes",
        )
    }

    fn type_text(&self, what: &str, value: Option<&str>) -> Result<(), UcError> {
        bytes(what, value, self.max_type_bytes, "max-type-bytes")
    }

    fn partition_columns(&self, n: usize) -> Result<(), UcError> {
        count(
            "partition columns",
            n,
            self.max_partition_columns,
            "max-partition-columns",
        )
    }

    pub fn columns(&self, columns: Option<&[ColumnInfo]>) -> Result<(), UcError> {
        let Some(columns) = columns else {
            return Ok(());
        };
        count("columns", columns.len(), self.max_columns, "max-columns")?;
        for c in columns {
            self.column_name("column name", &c.name)?;
            let what = format!("column '{}'", c.name);
            self.type_text(&format!("{what} type_text"), c.type_text.as_deref())?;
            self.type_text(&format!("{what} type_json"), c.type_json.as_deref())?;
            self.comment(&what, c.comment.as_deref())?;
        }
        self.partition_columns(
            columns
                .iter()
                .filter(|c| c.partition_index.is_some())
                .count(),
        )
    }

    /// A Delta API schema: each field's type, nullability and metadata are
    /// stored as JSON, so the serialized field is what counts as its type.
    pub fn delta_columns(
        &self,
        columns: Option<&DeltaStructType>,
        partition_columns: Option<&[String]>,
    ) -> Result<(), UcError> {
        if let Some(columns) = columns {
            count(
                "columns",
                columns.fields.len(),
                self.max_columns,
                "max-columns",
            )?;
            for f in &columns.fields {
                self.column_name("column name", &f.name)?;
                let json = serde_json::to_string(f).unwrap_or_default();
                self.type_text(&format!("column '{}' type", f.name), Some(&json))?;
            }
        }
        if let Some(parts) = partition_columns {
            self.partition_columns(parts.len())?;
            for p in parts {
                self.column_name("partition column name", p)?;
            }
        }
        Ok(())
    }

    /// One Delta API table update. Checked for every update in a request
    /// before any is applied, so a rejected request writes nothing.
    pub fn delta_update(&self, update: &DeltaTableUpdate) -> Result<(), UcError> {
        match update {
            DeltaTableUpdate::SetProperties { updates } => self.properties(Some(updates)),
            DeltaTableUpdate::SetColumns { columns } => self.delta_columns(Some(columns), None),
            DeltaTableUpdate::SetTableComment { comment } => self.comment("table", Some(comment)),
            DeltaTableUpdate::SetPartitionColumns { partition_columns } => {
                self.delta_columns(None, Some(partition_columns))
            }
            DeltaTableUpdate::SetDomainMetadata { updates } => {
                let json = serde_json::to_string(updates).unwrap_or_default();
                bytes(
                    "domain metadata",
                    Some(&json),
                    self.max_properties_bytes,
                    "max-properties-bytes",
                )
            }
            _ => Ok(()),
        }
    }

    fn parameters(
        &self,
        what: &str,
        params: Option<&FunctionParameterInfos>,
    ) -> Result<(), UcError> {
        let Some(params) = params.and_then(|p| p.parameters.as_deref()) else {
            return Ok(());
        };
        count(
            what,
            params.len(),
            self.max_function_parameters,
            "max-function-parameters",
        )?;
        for p in params {
            self.column_name("parameter name", &p.name)?;
            let what = format!("parameter '{}'", p.name);
            self.type_text(&format!("{what} type_text"), p.type_text.as_deref())?;
            self.type_text(&format!("{what} type_json"), p.type_json.as_deref())?;
            self.type_text(
                &format!("{what} parameter_default"),
                p.parameter_default.as_deref(),
            )?;
            self.comment(&what, p.comment.as_deref())?;
        }
        Ok(())
    }

    pub fn function(&self, f: &FunctionInfo) -> Result<(), UcError> {
        self.comment("function", f.comment.as_deref())?;
        self.properties(f.properties.as_ref())?;
        bytes(
            "routine_definition",
            f.routine_definition.as_deref(),
            self.max_routine_definition_bytes,
            "max-routine-definition-bytes",
        )?;
        self.type_text("full_data_type", f.full_data_type.as_deref())?;
        self.parameters("input parameters", f.input_params.as_ref())?;
        self.parameters("return parameters", f.return_params.as_ref())
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    fn small() -> Limits {
        Limits {
            max_comment_bytes: 4,
            max_properties: 2,
            max_properties_bytes: 6,
            ..Limits::default()
        }
    }

    #[test]
    fn comment_at_limit_passes_and_one_over_fails() {
        let l = small();
        assert!(l.comment("table", Some("abcd")).is_ok());
        let err = l.comment("table", Some("abcde")).unwrap_err();
        assert!(err.message.contains("max-comment-bytes"), "{}", err.message);
        assert!(l.comment("table", None).is_ok());
    }

    #[test]
    fn comment_counts_bytes_not_chars() {
        // "é" is two bytes: two of them fill a 4-byte limit, a third breaks it.
        let l = small();
        assert!(l.comment("table", Some("éé")).is_ok());
        assert!(l.comment("table", Some("ééé")).is_err());
    }

    #[test]
    fn properties_count_and_total_size() {
        let l = small();
        let p = |kv: &[(&str, &str)]| -> HashMap<String, String> {
            kv.iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect()
        };
        assert!(l.properties(Some(&p(&[("a", "bb"), ("c", "dd")]))).is_ok());
        let err = l
            .properties(Some(&p(&[("a", ""), ("b", ""), ("c", "")])))
            .unwrap_err();
        assert!(err.message.contains("max-properties"), "{}", err.message);
        let err = l
            .properties(Some(&p(&[("a", "bb"), ("c", "ddd")])))
            .unwrap_err();
        assert!(
            err.message.contains("max-properties-bytes"),
            "{}",
            err.message
        );
    }
}
