//! Release-integrity conformance guard.
//!
//! A clean release must pass every offline check, and a tamper at any link of
//! the chain (checksums, SBOM structure, or bundle-to-artifact binding) must be
//! rejected with a specific diagnostic. This is offline structural evidence;
//! it does not replace `cosign verify-blob` or build-provenance verification.

use std::collections::BTreeSet;
use std::path::PathBuf;

use lbm_release_proof::{
    CHECKSUMS_FILE, ExpectedRelease, REPORT_SCHEMA, SBOM_FILE, run_campaign, verify_release,
};

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
}

#[test]
fn release_proof_campaign_rejects_every_tamper() {
    let report = run_campaign().expect("release-proof campaign runs");
    assert_eq!(report.schema, REPORT_SCHEMA);
    assert_eq!(report.cases, 14);
    assert!(report.baseline_accepted);
    assert_eq!(report.rejected, 13);
    assert!(report.pass);
    assert!(report.verification_scope.contains("cosign verify-blob"));

    let baseline = report.outcomes.first().expect("baseline outcome exists");
    assert_eq!(baseline.id, "baseline-clean");
    assert!(baseline.accepted);
    assert!(baseline.observed_codes.is_empty());

    for outcome in report.outcomes.iter().skip(1) {
        assert!(!outcome.accepted, "{} was accepted", outcome.id);
        assert!(
            outcome
                .observed_codes
                .iter()
                .any(|code| code == &outcome.expected_code),
            "{}: expected {}, observed {:?}",
            outcome.id,
            outcome.expected_code,
            outcome.observed_codes
        );
    }

    let ids: BTreeSet<&str> = report
        .outcomes
        .iter()
        .map(|item| item.id.as_str())
        .collect();
    for id in [
        "archive-byte-flip",
        "checksum-hex-flip",
        "checksum-missing-entry",
        "checksum-path-traversal",
        "checksum-duplicate-entry",
        "checksum-malformed-line",
        "sbom-format-tamper",
        "sbom-dangling-ref",
        "bundle-missing",
        "bundle-digest-tamper",
        "bundle-invalid-json",
        "bundle-schema-tamper",
        "signed-file-missing",
    ] {
        assert!(ids.contains(id), "missing case {id}");
    }
}

#[test]
fn committed_release_proof_report_is_current() {
    let path = repo_root().join("tests/release-proof/report.json");
    let text = std::fs::read_to_string(&path).expect("committed report exists");
    let value: serde_json::Value = serde_json::from_str(&text).expect("report is JSON");
    assert_eq!(value["schema"], REPORT_SCHEMA);
    assert_eq!(value["pass"], true);
    assert_eq!(value["cases"], 14);
    assert_eq!(value["rejected"], 13);
    assert_eq!(value["baseline_accepted"], true);
    let fresh = run_campaign().expect("campaign runs");
    assert_eq!(
        serde_json::to_value(&fresh).expect("fresh report serializes"),
        value,
        "committed report must be reproducible"
    );
}

#[test]
fn verifier_exposes_all_release_files_and_rejects_an_empty_directory() {
    let expected = ExpectedRelease {
        tag: "v0.1.1".to_string(),
        archives: vec!["lbm-v0.1.1-x86_64-unknown-linux-gnu.tar.gz".to_string()],
    };
    let result = verify_release(&repo_root().join("tests/release-proof/empty"), &expected)
        .expect("verification returns a result");
    assert!(!result.accepted);
    assert!(result.expected_files.iter().any(|name| name == SBOM_FILE));
    assert!(
        result
            .expected_files
            .iter()
            .any(|name| name == CHECKSUMS_FILE)
    );
    let codes: BTreeSet<&str> = result
        .diagnostics
        .iter()
        .map(|item| item.code.as_str())
        .collect();
    assert!(codes.contains("missing_file"));
}
