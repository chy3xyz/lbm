//! Stage 3 local SLO baseline conformance guard.
//!
//! The four Stage 3 SLOs are measured on a deterministic generated corpus.
//! Timing values are advisory, so the committed report is checked as a
//! structurally valid snapshot rather than compared byte-for-byte to a fresh
//! run; the pass/fail verdicts and sample counts are asserted exactly.
//!
//! The three tests in this binary share one `run_campaign()` result. Cargo
//! runs test functions in parallel threads, and a campaign is CPU-heavy
//! (2,000 verifications, 200 proofs, chaos and red-team campaigns). Three
//! concurrent campaigns on a small CI runner starve each other and push the
//! measured P99 past its target even though a single run is far below it, so
//! the baseline is computed once and reused.

use std::collections::BTreeSet;
use std::path::PathBuf;
use std::sync::OnceLock;

use lbm_slo::{
    EVIDENCE_SAMPLES, PROOF_P99_BUDGET_NS, PROOF_SAMPLES, REPORT_SCHEMA, Report,
    VERIFY_P99_TARGET_NS, VERIFY_SAMPLES, run_campaign,
};

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
}

/// One measurement shared by every test in this binary, so parallel test
/// threads do not contend for CPU while a timed sample is being taken.
fn baseline() -> &'static Report {
    static BASELINE: OnceLock<Report> = OnceLock::new();
    BASELINE.get_or_init(|| run_campaign().expect("SLO baseline runs"))
}

#[test]
fn stage3_local_slo_baseline_passes() {
    let report = baseline();
    assert_eq!(report.schema, REPORT_SCHEMA);
    assert!(report.pass);
    assert_eq!(report.corpus_modules, VERIFY_SAMPLES);
    assert_eq!(
        report.verdicts.accepted + report.verdicts.rejected,
        VERIFY_SAMPLES
    );
    assert_eq!(report.evidence.attempted, EVIDENCE_SAMPLES);
    assert_eq!(report.evidence.signed, EVIDENCE_SAMPLES);
    assert_eq!(report.evidence.verified, EVIDENCE_SAMPLES);
    assert_eq!(report.evidence.tamper_rejected, EVIDENCE_SAMPLES);
    assert_eq!(report.latency.verify.samples, VERIFY_SAMPLES);
    assert_eq!(report.latency.proof_static.samples, PROOF_SAMPLES);
    assert!(report.latency.verify.p50_ns <= report.latency.verify.p95_ns);
    assert!(report.latency.verify.p95_ns <= report.latency.verify.p99_ns);
    assert!(report.latency.verify.p99_ns <= report.latency.verify.max_ns);
    assert!(report.latency.proof_static.p99_ns <= report.latency.proof_static.max_ns);
    assert!(report.notes.contains("does not close Stage 3"));

    let names: BTreeSet<&str> = report.slos.iter().map(|item| item.name.as_str()).collect();
    for name in [
        "verification_p99",
        "evidence_completeness",
        "evidence_tamper_rejection",
        "proof_turnaround_p99",
        "capability_escapes",
    ] {
        assert!(names.contains(name), "missing SLO {name}");
    }
    for slo in &report.slos {
        assert!(slo.pass, "{}: {} / {}", slo.name, slo.observed, slo.target);
    }
}

#[test]
fn documented_slo_targets_are_enforced() {
    let report = baseline();
    let verify = report
        .slos
        .iter()
        .find(|item| item.name == "verification_p99")
        .expect("verify SLO exists");
    assert_eq!(verify.target, VERIFY_P99_TARGET_NS);
    assert_eq!(verify.unit, "ns");
    assert!(verify.observed <= VERIFY_P99_TARGET_NS);

    let proof = report
        .slos
        .iter()
        .find(|item| item.name == "proof_turnaround_p99")
        .expect("proof SLO exists");
    assert_eq!(proof.target, PROOF_P99_BUDGET_NS);
    assert!(proof.observed <= PROOF_P99_BUDGET_NS);

    let escapes = report
        .slos
        .iter()
        .find(|item| item.name == "capability_escapes")
        .expect("escape SLO exists");
    assert_eq!(escapes.target, 0);
    assert_eq!(escapes.observed, 0);
}

#[test]
fn committed_slo_report_is_a_valid_snapshot() {
    let path = repo_root().join("tests/slo/report.json");
    let text = std::fs::read_to_string(&path).expect("committed SLO report exists");
    let value: serde_json::Value = serde_json::from_str(&text).expect("report is JSON");
    assert_eq!(value["schema"], REPORT_SCHEMA);
    assert_eq!(value["pass"], true);
    assert_eq!(value["corpus_modules"], VERIFY_SAMPLES);
    assert_eq!(value["evidence"]["attempted"], EVIDENCE_SAMPLES);
    assert_eq!(value["evidence"]["verified"], EVIDENCE_SAMPLES);
    assert_eq!(value["evidence"]["tamper_rejected"], EVIDENCE_SAMPLES);
    let slos = value["slos"].as_array().expect("slos array");
    assert_eq!(slos.len(), 5);
    for slo in slos {
        assert_eq!(slo["pass"], true);
    }
    // The committed snapshot is a debug-profile measurement; timing values are
    // not compared to a fresh run because they are host- and load-dependent.
    let fresh = baseline();
    assert_eq!(fresh.slos.len(), slos.len());
    assert_eq!(fresh.profile, value["profile"].as_str().unwrap_or("debug"));
}
