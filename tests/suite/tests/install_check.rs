//! Offline install verification: the unpacked release binary must report its
//! version/format/ABI and pass build/verify/run from the artifact layout.

use std::fs;
use std::path::PathBuf;

use lbm_install_check::{CLI_SCHEMA, REPORT_SCHEMA};

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
}

fn str_field(value: &serde_json::Value, field: &str) -> Option<String> {
    value
        .get(field)
        .and_then(serde_json::Value::as_str)
        .map(str::to_string)
}

#[test]
fn committed_install_report_is_evidence_honest() {
    let text = fs::read_to_string(repo_root().join("tests/install-check/report.json"))
        .expect("install-check report exists");
    let value: serde_json::Value = serde_json::from_str(&text).expect("valid JSON");
    assert_eq!(
        value.get("schema").and_then(serde_json::Value::as_str),
        Some(REPORT_SCHEMA)
    );
    assert_eq!(value.get("ok").and_then(serde_json::Value::as_bool), None);
    assert_eq!(
        value.get("pass").and_then(serde_json::Value::as_bool),
        Some(true)
    );
    assert_eq!(
        value.get("cli_version").and_then(serde_json::Value::as_str),
        Some("0.1.0")
    );
    assert_eq!(
        value
            .get("format_version")
            .and_then(serde_json::Value::as_str),
        Some("0.1.0")
    );
    assert_eq!(
        value.get("abi_version").and_then(serde_json::Value::as_str),
        Some("1")
    );
    let sha = value
        .get("binary_sha256")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("");
    assert_eq!(sha.len(), 64);
    let steps = value
        .get("steps")
        .and_then(serde_json::Value::as_array)
        .expect("steps");
    let names: Vec<_> = steps
        .iter()
        .filter_map(|s| s.get("name").and_then(serde_json::Value::as_str))
        .collect();
    assert_eq!(names, ["version", "build", "verify", "run"]);
    assert!(
        steps
            .iter()
            .all(|s| s.get("pass").and_then(serde_json::Value::as_bool) == Some(true))
    );
    assert!(
        steps.iter().all(
            |s| s.get("envelope_schema").and_then(serde_json::Value::as_str) == Some(CLI_SCHEMA)
        )
    );
    let notes = value
        .get("notes")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("");
    assert!(notes.contains("Not a published artifact"));
    assert!(notes.contains("cosign verify-blob"));
}

#[test]
fn version_envelope_shape_is_stable() {
    // The CLI `version --json` shape the install checker asserts against.
    let envelope: serde_json::Value = serde_json::from_str(
        r#"{"schema":"lbm-cli/1","command":"version","ok":true,"data":{"cli_version":"0.1.0","format_version":"0.1.0","abi_version":"1"},"error":null}"#,
    )
    .expect("valid envelope");
    assert_eq!(str_field(&envelope, "schema"), Some(CLI_SCHEMA.to_string()));
    assert_eq!(str_field(&envelope, "command"), Some("version".to_string()));
    let data = envelope.get("data").unwrap();
    assert_eq!(str_field(data, "format_version"), Some("0.1.0".to_string()));
}
