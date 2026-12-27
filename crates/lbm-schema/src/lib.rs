//! Dependency-free JSON Schema validation for committed LBM artifacts.
//!
//! The repository commits several machine-readable exports (`lbm-vectors/1`,
//! `lbm-cli/1`, `lbm-capval-report/1`, `lbm-capval-components/1` and
//! `lbm-capval-diagnostics/1`). Their generators already guard against drift
//! from a fresh run; this crate adds a **complementary structural contract**
//! so third-party implementations and CI can check the shape of a committed
//! or received document without running the generator. It deliberately does
//! not fold the non-normative 0.2 prototype artifacts into the 0.1 golden
//! vector corpus.
//!
//! The validator implements a documented subset of JSON Schema Draft 2020-12:
//! `$defs`, `$ref` (`#/$defs/...`), `type` (including type arrays),
//! `properties`, `required`, `additionalProperties`, `items`, `minItems`,
//! `maxItems`, `minLength`, `maxLength`, `minimum`, `maximum`, `const`,
//! `enum`, `anyOf` and `allOf`. Unknown keywords are ignored as annotation;
//! unsupported `$ref` targets and unknown `type` names fail closed.

#![forbid(unsafe_code)]
#![deny(missing_docs)]

use std::collections::BTreeSet;
use std::fs;
use std::path::Path;

use serde::{Deserialize, Serialize};
use serde_json::Value;
use thiserror::Error;

/// Report schema identifier emitted by this crate.
pub const REPORT_SCHEMA: &str = "lbm-schema-report/1";
/// JSON Schema dialect implemented by the validator.
pub const SCHEMA_DIALECT: &str = "https://json-schema.org/draft/2020-12/schema";
/// Maximum schema recursion depth; guards against accidental `$ref` cycles.
const MAX_DEPTH: usize = 64;

/// One manifest entry pairing a schema with the committed artifact it checks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ArtifactSpec {
    /// Schema identifier recorded in the artifact's `schema` field and `$id`.
    pub schema: &'static str,
    /// JSON Schema document path, relative to the repository root.
    pub schema_path: &'static str,
    /// Committed artifact path, relative to the repository root.
    pub artifact_path: &'static str,
}

/// All artifacts checked by `lbm-schema`.
pub const ARTIFACTS: &[ArtifactSpec] = &[
    ArtifactSpec {
        schema: "lbm-vectors/1",
        schema_path: "tests/schemas/lbm-vectors-1.schema.json",
        artifact_path: "tests/vectors/vectors.json",
    },
    ArtifactSpec {
        schema: "lbm-cli/1",
        schema_path: "tests/schemas/lbm-cli-1.schema.json",
        artifact_path: "tests/schemas/examples/lbm-cli-1.json",
    },
    ArtifactSpec {
        schema: "lbm-capval-report/1",
        schema_path: "tests/schemas/lbm-capval-report-1.schema.json",
        artifact_path: "tests/capval/report.json",
    },
    ArtifactSpec {
        schema: "lbm-capval-components/1",
        schema_path: "tests/schemas/lbm-capval-components-1.schema.json",
        artifact_path: "tests/capval/components.json",
    },
    ArtifactSpec {
        schema: "lbm-capval-diagnostics/1",
        schema_path: "tests/schemas/lbm-capval-diagnostics-1.schema.json",
        artifact_path: "tests/capval/diagnostics.json",
    },
];

/// Errors raised while loading a schema or artifact, before validation begins.
#[derive(Debug, Error)]
pub enum SchemaFileError {
    /// A file could not be read.
    #[error("cannot read {path}: {source}")]
    Read {
        /// Path that failed to read.
        path: String,
        /// Underlying I/O error.
        #[source]
        source: std::io::Error,
    },
    /// A file is not valid JSON.
    #[error("invalid JSON in {path}: {source}")]
    Json {
        /// Path that failed to parse.
        path: String,
        /// Underlying JSON error.
        #[source]
        source: serde_json::Error,
    },
    /// A schema document is not usable for this dialect or manifest entry.
    #[error("invalid schema document {path}: {detail}")]
    Document {
        /// Schema document path.
        path: String,
        /// Why the document is invalid.
        detail: String,
    },
}

/// One structural validation failure, with a JSONPath-like location.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SchemaError {
    /// Schema identifier of the artifact being checked.
    pub schema: String,
    /// Location inside the artifact (`$` for root).
    pub path: String,
    /// Keyword whose constraint failed.
    pub keyword: String,
    /// Human-readable explanation.
    pub message: String,
}

/// Validation outcome for one manifest entry.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArtifactReport {
    /// Schema identifier.
    pub schema: String,
    /// Schema document path.
    pub schema_path: String,
    /// Artifact path.
    pub artifact_path: String,
    /// Whether the artifact satisfies its schema.
    pub pass: bool,
    /// Structural violations, empty when `pass` is true.
    pub errors: Vec<SchemaError>,
}

/// Aggregate validation report (`lbm-schema-report/1`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Report {
    /// Report schema identifier.
    pub schema: String,
    /// JSON Schema dialect implemented by the validator.
    pub dialect: String,
    /// Number of manifest entries checked.
    pub artifacts: usize,
    /// Whether every artifact passed.
    pub pass: bool,
    /// Per-artifact outcomes in manifest order.
    pub checks: Vec<ArtifactReport>,
}

fn push_error(
    errors: &mut Vec<SchemaError>,
    schema: &str,
    path: &str,
    keyword: &str,
    message: impl Into<String>,
) {
    errors.push(SchemaError {
        schema: schema.to_string(),
        path: path.to_string(),
        keyword: keyword.to_string(),
        message: message.into(),
    });
}

fn matches_type(value: &Value, expected: &str) -> bool {
    match expected {
        "null" => value.is_null(),
        "boolean" => value.is_boolean(),
        "object" => value.is_object(),
        "array" => value.is_array(),
        "string" => value.is_string(),
        "integer" => value.as_i64().is_some() || value.as_u64().is_some(),
        "number" => value.is_number(),
        _ => false,
    }
}

fn resolve_ref<'a>(schema: &'a Value, reference: &str, depth: usize) -> Result<&'a Value, String> {
    let prefix = "#/$defs/";
    if depth >= MAX_DEPTH {
        return Err("schema recursion depth exceeded".to_string());
    }
    let Some(name) = reference.strip_prefix(prefix) else {
        return Err(format!(
            "unsupported $ref {reference:?}; only #/$defs/... is supported"
        ));
    };
    let defs = schema
        .get("$defs")
        .or_else(|| schema.get("definitions"))
        .and_then(Value::as_object)
        .ok_or_else(|| format!("missing $defs for {reference:?}"))?;
    defs.get(name)
        .ok_or_else(|| format!("undefined schema definition {reference:?}"))
}

fn check(
    root: &Value,
    schema: &Value,
    value: &Value,
    path: &str,
    id: &str,
    depth: usize,
    errors: &mut Vec<SchemaError>,
) {
    if depth >= MAX_DEPTH {
        push_error(
            errors,
            id,
            path,
            "$recursion",
            "schema recursion depth exceeded",
        );
        return;
    }
    if let Some(reference) = schema.get("$ref").and_then(Value::as_str) {
        match resolve_ref(root, reference, depth) {
            Ok(target) => check(root, target, value, path, id, depth + 1, errors),
            Err(message) => push_error(errors, id, path, "$ref", message),
        }
        return;
    }

    if let Some(types) = schema.get("type") {
        let mut ok = false;
        match types {
            Value::String(name) => {
                if matches_known_type(name) {
                    ok = matches_type(value, name);
                } else {
                    push_error(errors, id, path, "type", format!("unknown type {name:?}"));
                    return;
                }
            }
            Value::Array(names) => {
                for item in names {
                    let Some(name) = item.as_str() else {
                        push_error(errors, id, path, "type", "type array must contain strings");
                        return;
                    };
                    if !matches_known_type(name) {
                        push_error(errors, id, path, "type", format!("unknown type {name:?}"));
                        return;
                    }
                    ok |= matches_type(value, name);
                }
            }
            _ => {
                push_error(
                    errors,
                    id,
                    path,
                    "type",
                    "type must be a string or string array",
                );
                return;
            }
        }
        if !ok {
            push_error(
                errors,
                id,
                path,
                "type",
                format!("value does not match schema type {types}"),
            );
        }
    }

    if let Some(constant) = schema.get("const") {
        if value != constant {
            push_error(
                errors,
                id,
                path,
                "const",
                format!("expected {constant}, got {value}"),
            );
        }
    }
    if let Some(enum_values) = schema.get("enum").and_then(Value::as_array) {
        if !enum_values.contains(value) {
            push_error(
                errors,
                id,
                path,
                "enum",
                format!(
                    "value {value} is not in {}",
                    serde_json::to_string(enum_values).unwrap_or_default()
                ),
            );
        }
    }

    if schema.get("anyOf").is_some() {
        let branches = schema["anyOf"].as_array();
        match branches {
            Some(branches) if !branches.is_empty() => {
                let mut ok = false;
                for branch in branches {
                    let mut candidate = Vec::new();
                    check(root, branch, value, path, id, depth + 1, &mut candidate);
                    if candidate.is_empty() {
                        ok = true;
                        break;
                    }
                }
                if !ok {
                    push_error(
                        errors,
                        id,
                        path,
                        "anyOf",
                        format!("none of {} branches matched", branches.len()),
                    );
                }
            }
            _ => push_error(errors, id, path, "anyOf", "anyOf must be a non-empty array"),
        }
    }
    if let Some(branches) = schema.get("allOf").and_then(Value::as_array) {
        for branch in branches {
            check(root, branch, value, path, id, depth + 1, errors);
        }
    }

    if let Some(obj) = value.as_object() {
        if let Some(required) = schema.get("required").and_then(Value::as_array) {
            for name in required {
                let Some(name) = name.as_str() else {
                    push_error(
                        errors,
                        id,
                        path,
                        "required",
                        "required entry must be a string",
                    );
                    continue;
                };
                if !obj.contains_key(name) {
                    push_error(
                        errors,
                        id,
                        path,
                        "required",
                        format!("missing property {name:?}"),
                    );
                }
            }
        }
        let properties = schema.get("properties").and_then(Value::as_object);
        let additional = schema.get("additionalProperties");
        for (key, member) in obj {
            let member_path = format!("{path}.{key}");
            if let Some(property_schema) = properties.and_then(|props| props.get(key)) {
                check(
                    root,
                    property_schema,
                    member,
                    &member_path,
                    id,
                    depth + 1,
                    errors,
                );
            } else if let Some(additional_schema) = additional {
                match additional_schema {
                    Value::Bool(false) => push_error(
                        errors,
                        id,
                        &member_path,
                        "additionalProperties",
                        "unexpected property",
                    ),
                    Value::Bool(true) => {}
                    schema_value => check(
                        root,
                        schema_value,
                        member,
                        &member_path,
                        id,
                        depth + 1,
                        errors,
                    ),
                }
            }
        }
    }

    if let Some(items) = value.as_array() {
        if let Some(min) = schema.get("minItems").and_then(Value::as_u64) {
            if (items.len() as u64) < min {
                push_error(
                    errors,
                    id,
                    path,
                    "minItems",
                    format!("expected at least {min} items"),
                );
            }
        }
        if let Some(max) = schema.get("maxItems").and_then(Value::as_u64) {
            if (items.len() as u64) > max {
                push_error(
                    errors,
                    id,
                    path,
                    "maxItems",
                    format!("expected at most {max} items"),
                );
            }
        }
        if let Some(item_schema) = schema.get("items") {
            for (index, member) in items.iter().enumerate() {
                let member_path = format!("{path}[{index}]");
                check(
                    root,
                    item_schema,
                    member,
                    &member_path,
                    id,
                    depth + 1,
                    errors,
                );
            }
        }
    }

    if let Some(text) = value.as_str() {
        if let Some(min) = schema.get("minLength").and_then(Value::as_u64) {
            if (text.chars().count() as u64) < min {
                push_error(
                    errors,
                    id,
                    path,
                    "minLength",
                    format!("expected at least {min} chars"),
                );
            }
        }
        if let Some(max) = schema.get("maxLength").and_then(Value::as_u64) {
            if (text.chars().count() as u64) > max {
                push_error(
                    errors,
                    id,
                    path,
                    "maxLength",
                    format!("expected at most {max} chars"),
                );
            }
        }
    }

    if let Some(number) = value.as_number() {
        if let Some(min) = schema.get("minimum").and_then(Value::as_u64) {
            if number.as_u64().is_none_or(|observed| observed < min) {
                push_error(errors, id, path, "minimum", format!("expected >= {min}"));
            }
        }
        if let Some(max) = schema.get("maximum").and_then(Value::as_u64) {
            if number.as_u64().is_none_or(|observed| observed > max) {
                push_error(errors, id, path, "maximum", format!("expected <= {max}"));
            }
        }
    }
}

fn matches_known_type(name: &str) -> bool {
    matches!(
        name,
        "null" | "boolean" | "object" | "array" | "string" | "integer" | "number"
    )
}

/// Validate `value` against `schema` and return every path/keyword violation.
pub fn validate(schema: &Value, value: &Value) -> Result<(), Vec<SchemaError>> {
    let id = schema
        .get("$id")
        .and_then(Value::as_str)
        .unwrap_or("unknown");
    let mut errors = Vec::new();
    check(schema, schema, value, "$", id, 0, &mut errors);
    if errors.is_empty() {
        Ok(())
    } else {
        Err(errors)
    }
}

/// Validate one manifest entry against files under `root`.
pub fn validate_artifact(
    root: &Path,
    spec: ArtifactSpec,
) -> Result<ArtifactReport, SchemaFileError> {
    let schema_path = root.join(spec.schema_path);
    let artifact_path = root.join(spec.artifact_path);
    let schema_text = fs::read_to_string(&schema_path).map_err(|source| SchemaFileError::Read {
        path: spec.schema_path.to_string(),
        source,
    })?;
    let artifact_text =
        fs::read_to_string(&artifact_path).map_err(|source| SchemaFileError::Read {
            path: spec.artifact_path.to_string(),
            source,
        })?;
    let schema: Value =
        serde_json::from_str(&schema_text).map_err(|source| SchemaFileError::Json {
            path: spec.schema_path.to_string(),
            source,
        })?;
    let artifact: Value =
        serde_json::from_str(&artifact_text).map_err(|source| SchemaFileError::Json {
            path: spec.artifact_path.to_string(),
            source,
        })?;
    if schema.get("$schema").and_then(Value::as_str) != Some(SCHEMA_DIALECT) {
        return Err(SchemaFileError::Document {
            path: spec.schema_path.to_string(),
            detail: format!("$schema must be {SCHEMA_DIALECT}"),
        });
    }
    if schema.get("$id").and_then(Value::as_str) != Some(spec.schema) {
        return Err(SchemaFileError::Document {
            path: spec.schema_path.to_string(),
            detail: format!("$id must be {:?}", spec.schema),
        });
    }
    if artifact.get("schema").and_then(Value::as_str) != Some(spec.schema) {
        return Err(SchemaFileError::Document {
            path: spec.artifact_path.to_string(),
            detail: format!("schema field must be {:?}", spec.schema),
        });
    }
    let mut errors = match validate(&schema, &artifact) {
        Ok(()) => Vec::new(),
        Err(errors) => errors,
    };
    let mut seen = BTreeSet::new();
    errors.retain(|error| seen.insert((error.path.clone(), error.keyword.clone())));
    let pass = errors.is_empty();
    Ok(ArtifactReport {
        schema: spec.schema.to_string(),
        schema_path: spec.schema_path.to_string(),
        artifact_path: spec.artifact_path.to_string(),
        pass,
        errors,
    })
}

/// Validate every manifest entry under `root`.
pub fn validate_root(root: &Path) -> Result<Report, SchemaFileError> {
    let mut checks = Vec::with_capacity(ARTIFACTS.len());
    for spec in ARTIFACTS {
        checks.push(validate_artifact(root, *spec)?);
    }
    let pass = checks.iter().all(|check| check.pass);
    Ok(Report {
        schema: REPORT_SCHEMA.to_string(),
        dialect: SCHEMA_DIALECT.to_string(),
        artifacts: checks.len(),
        pass,
        checks,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn test_schema() -> Value {
        json!({
            "$schema": SCHEMA_DIALECT,
            "$id": "test/1",
            "type": "object",
            "additionalProperties": false,
            "required": ["schema", "name", "count"],
            "properties": {
                "schema": {"const": "test/1"},
                "name": {"type": "string", "minLength": 2, "maxLength": 8},
                "count": {"$ref": "#/$defs/non_negative"},
                "tags": {"type": "array", "minItems": 1, "items": {"enum": ["a", "b"]}},
                "note": {"type": ["string", "null"]},
                "choice": {"anyOf": [
                    {"type": "integer", "minimum": 1},
                    {"const": "auto"}
                ]}
            },
            "$defs": {
                "non_negative": {"type": "integer", "minimum": 0, "maximum": 10}
            }
        })
    }

    #[test]
    fn committed_artifacts_satisfy_their_schemas() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("..").join("..");
        let report = validate_root(&root).expect("schemas and artifacts load");
        assert_eq!(report.schema, REPORT_SCHEMA);
        assert_eq!(report.artifacts, ARTIFACTS.len());
        assert!(report.pass, "{:#?}", report.checks);
    }

    #[test]
    fn rejects_missing_required_wrong_type_and_extra_property() {
        let schema = test_schema();
        let errors = validate(
            &schema,
            &json!({"schema": "test/1", "name": "x", "count": 1, "extra": true}),
        )
        .expect_err("three violations");
        let keys: Vec<&str> = errors.iter().map(|error| error.keyword.as_str()).collect();
        assert!(keys.contains(&"minLength"), "{errors:?}");
        assert!(keys.contains(&"additionalProperties"), "{errors:?}");
        assert!(
            errors.iter().any(|error| error.path == "$.extra"),
            "{errors:?}"
        );
        assert!(
            validate(
                &schema,
                &json!({"schema": "test/1", "name": "ok", "count": 1})
            )
            .is_ok()
        );
        let wrong = validate(&schema, &json!({"schema": "test/1", "name": "ok"}))
            .expect_err("missing count");
        assert!(wrong.iter().any(|error| error.keyword == "required"));
    }

    #[test]
    fn resolves_refs_and_enforces_bounds_enums_and_anyof() {
        let schema = test_schema();
        let valid = json!({
            "schema": "test/1", "name": "abc", "count": 10,
            "tags": ["a", "b"], "note": null, "choice": "auto"
        });
        assert!(validate(&schema, &valid).is_ok());
        let bad_count = json!({"schema": "test/1", "name": "abc", "count": 11});
        assert!(validate(&schema, &bad_count).is_err());
        let bad_tag = json!({"schema": "test/1", "name": "abc", "count": 1, "tags": ["c"]});
        let errors = validate(&schema, &bad_tag).expect_err("bad enum item");
        assert!(
            errors
                .iter()
                .any(|error| error.path == "$.tags[0]" && error.keyword == "enum")
        );
        let bad_choice = json!({"schema": "test/1", "name": "abc", "count": 1, "choice": "manual"});
        assert!(validate(&schema, &bad_choice).is_err());
    }

    #[test]
    fn unsupported_ref_and_unknown_type_fail_closed() {
        let bad_ref = json!({"$id": "bad/1", "properties": {"a": {"$ref": "https://example.invalid/schema"}}});
        let errors = validate(&bad_ref, &json!({"a": 1})).expect_err("unsupported ref");
        assert!(errors.iter().any(|error| error.keyword == "$ref"));
        let bad_type = json!({"$id": "bad/2", "type": "uuid"});
        let errors = validate(&bad_type, &json!("x")).expect_err("unknown type");
        assert!(errors.iter().any(|error| error.keyword == "type"));
    }
}
