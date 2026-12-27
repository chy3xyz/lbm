//! Machine-readable artifact shape governance via JSON Schema (Draft 2020-12 subset).

use std::collections::BTreeSet;
use std::path::PathBuf;

use lbm_schema::{ARTIFACTS, REPORT_SCHEMA, SCHEMA_DIALECT, validate_root};

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
}

#[test]
fn committed_artifacts_match_their_json_schemas() {
    let report = validate_root(&repo_root()).expect("all schemas and artifacts load");
    assert_eq!(report.schema, REPORT_SCHEMA);
    assert_eq!(report.dialect, SCHEMA_DIALECT);
    assert_eq!(report.artifacts, ARTIFACTS.len());
    assert!(report.pass, "{:#?}", report.checks);
    assert_eq!(report.checks.len(), 5);
}

#[test]
fn schema_manifest_is_unique_and_self_describing() {
    let root = repo_root();
    let mut schemas = BTreeSet::new();
    let mut artifacts = BTreeSet::new();
    for spec in ARTIFACTS {
        assert!(
            schemas.insert(spec.schema),
            "duplicate schema {}",
            spec.schema
        );
        assert!(
            artifacts.insert(spec.artifact_path),
            "duplicate artifact {}",
            spec.artifact_path
        );
        let schema: serde_json::Value = serde_json::from_str(
            &std::fs::read_to_string(root.join(spec.schema_path))
                .unwrap_or_else(|error| panic!("{}: {error}", spec.schema_path)),
        )
        .expect("schema is JSON");
        assert_eq!(schema["$schema"], SCHEMA_DIALECT);
        assert_eq!(schema["$id"], spec.schema);
        assert_eq!(schema["type"], "object");
        let artifact: serde_json::Value = serde_json::from_str(
            &std::fs::read_to_string(root.join(spec.artifact_path))
                .unwrap_or_else(|error| panic!("{}: {error}", spec.artifact_path)),
        )
        .expect("artifact is JSON");
        assert_eq!(artifact["schema"], spec.schema);
    }
}
