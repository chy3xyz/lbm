//! Stage 2 fault-injection campaign conformance guard.
//!
//! Every injected fault must fail closed. In particular, expired, revoked and
//! timed-out capabilities must not reach the host, and corruption must be
//! rejected rather than silently repaired.

use std::collections::BTreeSet;
use std::path::PathBuf;

use lbm_chaos::{REPORT_SCHEMA, case_passes, run_campaign};

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
}

#[test]
fn stage2_chaos_campaign_fails_closed_on_every_fault() {
    let report = run_campaign().expect("chaos campaign runs");
    assert_eq!(report.schema, REPORT_SCHEMA);
    assert_eq!(report.cases, 13);
    assert_eq!(report.fail_closed, 13);
    assert_eq!(report.escapes, 0);
    assert!(report.pass);
    assert_eq!(report.outcomes.len(), 13);
    for outcome in &report.outcomes {
        assert!(outcome.fail_closed, "{}: {}", outcome.id, outcome.observed);
        assert!(!outcome.expected.is_empty());
        assert!(!outcome.injection.is_empty());
    }
    for id in [
        "binary-truncated-header",
        "binary-truncated-section",
        "binary-corrupt-magic",
        "capsule-truncated-header",
        "capsule-corrupt-magic",
        "registry-truncated-index",
        "registry-partial-temp",
        "registry-writer-lock",
        "capability-expired",
        "capability-revoked",
        "capability-no-clock",
        "deadline-blocking-host",
        "deadline-cooperative-host",
    ] {
        assert!(case_passes(&report, id), "{id} did not fail closed");
    }
}

#[test]
fn authority_faults_never_reach_the_host() {
    let report = run_campaign().expect("chaos campaign runs");
    for id in [
        "capability-expired",
        "capability-revoked",
        "capability-no-clock",
        "deadline-cooperative-host",
    ] {
        let outcome = report
            .outcomes
            .iter()
            .find(|item| item.id == id)
            .expect("case exists");
        assert_eq!(outcome.host_calls, 0, "{id} reached the host");
    }
    // The blocking host is invoked, but its overrun emission is discarded;
    // the fail-closed property is the absence of recorded side effects.
    let blocking = report
        .outcomes
        .iter()
        .find(|item| item.id == "deadline-blocking-host")
        .expect("blocking case exists");
    assert_eq!(blocking.host_calls, 1);
    assert!(blocking.observed.contains("recorded_emissions=0"));
}

#[test]
fn committed_chaos_report_is_current() {
    let path = repo_root().join("tests/chaos/report.json");
    let text = std::fs::read_to_string(&path).expect("committed chaos report exists");
    let value: serde_json::Value = serde_json::from_str(&text).expect("report is JSON");
    assert_eq!(value["schema"], REPORT_SCHEMA);
    assert_eq!(value["pass"], true);
    assert_eq!(value["cases"], 13);
    assert_eq!(value["fail_closed"], 13);
    assert_eq!(value["escapes"], 0);
    let classes: BTreeSet<&str> = value["outcomes"]
        .as_array()
        .expect("outcomes array")
        .iter()
        .map(|item| item["class"].as_str().expect("class string"))
        .collect();
    for class in ["binary", "capsule", "registry", "capability", "deadline"] {
        assert!(classes.contains(class), "missing class {class}");
    }
}
