//! Aggregated release gate: one decision over the committed Stage 0-3 evidence.

use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use lbm_release_gate::{CheckStatus, GateCheck, GateMode, GateReport, Verdict, evaluate};
use serde_json::{Value, json};

/// Evidence files that every gate evaluation requires on disk.
const REQUIRED_EVIDENCE: [&str; 6] = [
    "tests/redteam/report.json",
    "tests/chaos/report.json",
    "tests/release-proof/report.json",
    "tests/slo/report.json",
    "tests/differential/baseline.jsonl",
    "tests/suite/tests/governance.rs",
];

/// Optional evidence-backed checks that may be `Pass` or `Open` when their
/// report is present.
const OPTIONAL_EVIDENCE_CHECKS: [&str; 4] = [
    "stage1-real-traffic",
    "stage2-soak",
    "stage3-rollout",
    "stage3-live-release-trust",
];

const SHADOW_PATH: &str = "tests/shadow/report.json";
const SOAK_PATH: &str = "tests/soak/report.json";
const ROLLOUT_PATH: &str = "tests/rollout/report.json";
const LIVE_TRUST_PATH: &str = "tests/live-release-trust/report.json";
const FUZZ_CAMPAIGN_PATH: &str = "tests/fuzz-campaign/report.json";
const SECURITY_REVIEW_PATH: &str = "tests/security-review/report.json";

const FUZZ_REQUIRED_TARGETS: [&str; 11] = [
    "parser",
    "verifier",
    "runtime",
    "capsule",
    "registry",
    "knot_parse",
    "knot_ksir_decode",
    "knot_compile_pipeline",
    "lbm_sc_decode",
    "lbm_sc_verify",
    "lbm_sc_run",
];
const REVIEW_REQUIRED_SCOPE: [&str; 17] = [
    "lbm-parser",
    "lbm-binary",
    "lbm-canonical",
    "lbm-verifier",
    "lbm-ir",
    "lbm-types",
    "lbm-interpreter",
    "lbm-runtime",
    "lbm-capability",
    "lbm-scp",
    "lbm-evidence",
    "lbm-registry",
    "lbm-sc-core",
    "lbm-sc-verifier",
    "lbm-sc-runtime",
    "knot-sc-lower",
    "knot-compiler",
];

static NEXT_SCRATCH: AtomicU64 = AtomicU64::new(0);

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
}

/// Self-contained scratch repository with a copy of the required evidence.
struct Scratch {
    root: PathBuf,
}

impl Scratch {
    fn new(label: &str) -> Self {
        let sequence = NEXT_SCRATCH.fetch_add(1, Ordering::Relaxed);
        let root = std::env::temp_dir().join(format!(
            "lbm-release-gate-{label}-{}-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .expect("clock after epoch")
                .as_nanos(),
            sequence
        ));
        for rel in REQUIRED_EVIDENCE {
            let destination = root.join(rel);
            fs::create_dir_all(destination.parent().expect("evidence parent"))
                .expect("create scratch evidence dirs");
            fs::copy(repo_root().join(rel), &destination).expect("copy required evidence");
        }
        Self { root }
    }

    fn write_text(&self, rel: &str, text: &str) {
        let destination = self.root.join(rel);
        fs::create_dir_all(destination.parent().expect("evidence parent"))
            .expect("create scratch evidence dirs");
        fs::write(&destination, text).expect("write scratch evidence");
    }

    fn write_json(&self, rel: &str, value: &Value) {
        let text = serde_json::to_string_pretty(value).expect("serialize fixture");
        self.write_text(rel, &text);
    }

    fn evaluate(&self, mode: GateMode) -> GateReport {
        evaluate(&self.root, mode).expect("gate evaluates")
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

fn check<'a>(report: &'a GateReport, id: &str) -> &'a GateCheck {
    report
        .checks
        .iter()
        .find(|check| check.id == id)
        .unwrap_or_else(|| panic!("check {id} is present"))
}

fn status_of(report: &GateReport, id: &str) -> CheckStatus {
    check(report, id).status
}

fn shadow_fixture() -> Value {
    json!({
        "schema": "lbm-shadow-report/1",
        "mode": "shadow-verification",
        "captured_unique_plans": 10_000,
        "synthetic_unique_plans": 0,
        "malformed_records": 0,
        "malformed_plans": 0,
        "executions": 0,
        "host_calls": 0,
        "sanitized": true,
        "gate_eligible": true
    })
}

fn soak_fixture() -> Value {
    json!({
        "schema": "lbm-soak-report/1",
        "measured_seconds": 604_800,
        "required_seconds": 604_800,
        "failures": [],
        "rss_available": true,
        "rss_growth_bytes": 4_096,
        "rss_growth_limit_bytes": 16_777_216,
        "drift": {
            "module_hash_stable": true,
            "verdicts_stable": true,
            "evidence_digest_stable": true
        },
        "verifications": 12,
        "executions": 12,
        "gate_eligible": true
    })
}

fn live_trust_fixture() -> Value {
    json!({
        "schema": "lbm-live-release-trust/1",
        "tag": "v0.1.1",
        "commit": "0123456789abcdef0123456789abcdef01234567",
        "verified_at_unix": 1_765_000_000_u64,
        "artifacts": [
            {"name": "lbm-a.tar.gz", "kind": "archive", "cosign_ok": true, "attestation_ok": true},
            {"name": "lbm-b.tar.gz", "kind": "archive", "cosign_ok": true, "attestation_ok": true},
            {"name": "lbm-c.tar.gz", "kind": "archive", "cosign_ok": true, "attestation_ok": true},
            {"name": "lbm.spdx.json", "kind": "sbom", "cosign_ok": true, "attestation_ok": true},
            {"name": "SHA256SUMS", "kind": "checksums", "cosign_ok": true, "attestation_ok": true}
        ],
        "archive_count": 3,
        "checksums_verified": true,
        "sbom_present": true,
        "all_verified": true,
        "failures": [],
        "gate_eligible": true
    })
}

fn fuzz_campaign_fixture() -> Value {
    let targets: Vec<Value> = FUZZ_REQUIRED_TARGETS
        .iter()
        .map(|name| {
            json!({
                "target": name,
                "requested_seconds": 259_200,
                "actual_seconds": 259_140,
                "status": "pass",
                "exit_code": 0,
                "artifact_count": 0,
                "clean": true,
                "stats": {"number_of_crashes": 0}
            })
        })
        .collect();
    json!({
        "schema": "lbm-fuzz-campaign/1",
        "generated_at": "2027-01-10T00:00:00Z",
        "git_commit": "0123456789abcdef0123456789abcdef01234567",
        "toolchain": {
            "requested": "nightly",
            "rustc": "rustc 1.99.0-nightly (abc123)",
            "cargo": "cargo 1.99.0-nightly",
            "cargo_fuzz": "cargo-fuzz 0.13.0"
        },
        "configuration": {
            "seconds_per_target": 259_200,
            "hours_per_target": 72.0,
            "parallel": true,
            "extra_corpus": "",
            "targets": FUZZ_REQUIRED_TARGETS
        },
        "gate": {
            "name": "ADR-023 72-hour coverage-guided campaign",
            "required_seconds_per_target": 259_200,
            "duration_tolerance_seconds": 60,
            "required_targets": FUZZ_REQUIRED_TARGETS,
            "all_targets_clean": true,
            "duration_ok": true,
            "coverage_ok": true,
            "pass": true
        },
        "overall_status": "pass",
        "targets": targets
    })
}

fn security_review_fixture() -> Value {
    json!({
        "schema": "lbm-security-review/1",
        "reviewer": "Independent Audit Partners",
        "independent": true,
        "commit": "0123456789abcdef0123456789abcdef01234567",
        "completed_at": "2027-01-15",
        "scope": REVIEW_REQUIRED_SCOPE,
        "report_sha256": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        "findings_total": 7,
        "findings_fixed": 7,
        "findings_open": 0,
        "all_findings_resolved": true
    })
}

/// A malformed report for one of the waived Stage 0 checks must fail its check
/// and block even a pilot verdict, without disturbing the other checks.
fn assert_malformed_waived_blocks_pilot(scratch: &Scratch, path: &str, check_id: &str) {
    let report = scratch.evaluate(GateMode::Pilot);
    let item = check(&report, check_id);
    assert_eq!(item.status, CheckStatus::Fail, "malformed {path} must fail");
    assert_eq!(item.evidence, path);
    assert!(
        item.detail.contains("malformed evidence"),
        "{} detail must explain malformed evidence: {}",
        item.id,
        item.detail
    );
    assert_eq!(
        report.verdict,
        Verdict::Blocked,
        "malformed {path} must block pilot"
    );
    assert_eq!(report.summary.fail, 1);
    assert_eq!(report.summary.pass, 6);
    assert_eq!(report.summary.waived, 1);
    assert_eq!(report.summary.open, 4);
}

/// A malformed optional report must fail its check and block even a pilot
/// verdict, without disturbing the other checks.
fn assert_malformed_blocks_pilot(scratch: &Scratch, path: &str, check_id: &str) {
    let report = scratch.evaluate(GateMode::Pilot);
    let item = check(&report, check_id);
    assert_eq!(item.status, CheckStatus::Fail, "malformed {path} must fail");
    assert_eq!(item.evidence, path);
    assert!(
        item.detail.contains("malformed evidence"),
        "{} detail must explain malformed evidence: {}",
        item.id,
        item.detail
    );
    assert_eq!(
        report.verdict,
        Verdict::Blocked,
        "malformed {path} must block pilot"
    );
    assert_eq!(report.summary.fail, 1);
    assert_eq!(report.summary.pass, 6);
    assert_eq!(report.summary.waived, 2);
    assert_eq!(report.summary.open, 3);
}

#[test]
fn pilot_gate_is_ready_from_committed_evidence() {
    let report = evaluate(&repo_root(), GateMode::Pilot).expect("gate evaluates");
    assert_eq!(report.schema, "lbm-release-gate/1");
    assert_eq!(report.mode, GateMode::Pilot);
    assert_eq!(report.verdict, Verdict::Ready);
    assert_eq!(report.summary.fail, 0);
    assert!(report.summary.pass >= 6);
    assert_eq!(report.summary.waived, 2);
    assert_eq!(report.summary.open, 4);
    assert!(!report.evidence_digest.is_empty());
    // Required local evidence must pass. Optional evidence-backed checks are
    // allowed to be Open while their report is absent or below threshold, but
    // then the report path is recorded as evidence.
    for check in &report.checks {
        if check.evidence != "-" {
            if OPTIONAL_EVIDENCE_CHECKS.contains(&check.id.as_str()) {
                assert!(
                    matches!(check.status, CheckStatus::Pass | CheckStatus::Open),
                    "optional evidence check {} must be pass or open, got {:?}",
                    check.id,
                    check.status
                );
            } else {
                assert_eq!(
                    check.status,
                    CheckStatus::Pass,
                    "local evidence {} must pass",
                    check.id
                );
            }
        }
    }
}

#[test]
fn production_gate_is_blocked_while_waivers_and_open_items_stand() {
    let report = evaluate(&repo_root(), GateMode::Production).expect("gate evaluates");
    assert_eq!(report.mode, GateMode::Production);
    assert_eq!(report.verdict, Verdict::Blocked);
    assert_eq!(report.summary.fail, 0);
    assert!(report.summary.waived > 0 || report.summary.open > 0);
}

#[test]
fn waivers_and_open_items_are_explicitly_recorded() {
    let report = evaluate(&repo_root(), GateMode::Pilot).expect("gate evaluates");
    let waived: Vec<_> = report
        .checks
        .iter()
        .filter(|c| c.status == CheckStatus::Waived)
        .map(|c| c.id.as_str())
        .collect();
    let open: Vec<_> = report
        .checks
        .iter()
        .filter(|c| c.status == CheckStatus::Open)
        .map(|c| c.id.as_str())
        .collect();
    assert!(waived.contains(&"stage0-external-review"));
    assert!(waived.contains(&"stage0-72h-fuzz"));
    assert!(open.contains(&"stage1-real-traffic"));
    assert!(open.contains(&"stage2-soak"));
    assert!(open.contains(&"stage3-rollout"));
    assert!(open.contains(&"stage3-live-release-trust"));
    for check in &report.checks {
        if matches!(check.status, CheckStatus::Waived | CheckStatus::Open) {
            assert!(
                check.reference.is_some(),
                "{} must carry a reference",
                check.id
            );
        }
    }
}

#[test]
fn tampered_evidence_blocks_the_gate() {
    // Copy the repository's evidence into a scratch dir, corrupt one report,
    // and confirm the gate fails closed instead of trusting a stale decision.
    let scratch = Scratch::new("tamper");
    let chaos_path = scratch.root.join("tests/chaos/report.json");
    let chaos = fs::read_to_string(&chaos_path).expect("read chaos");
    let corrupted = chaos.replacen("\"escapes\": 0", "\"escapes\": 1", 1);
    assert_ne!(chaos, corrupted, "tamper must change bytes");
    fs::write(&chaos_path, corrupted).expect("write corrupted chaos");

    let report = scratch.evaluate(GateMode::Pilot);
    assert_eq!(report.verdict, Verdict::Blocked);
    assert!(report.summary.fail >= 1);
    let chaos_check = check(&report, "stage2-chaos");
    assert_eq!(chaos_check.status, CheckStatus::Fail);
}

#[test]
fn missing_evidence_fails_closed() {
    let empty = std::env::temp_dir().join(format!(
        "lbm-release-gate-empty-{}-{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock after epoch")
            .as_nanos()
    ));
    fs::create_dir_all(&empty).expect("mkdir");
    assert!(evaluate(&empty, GateMode::Pilot).is_err());
    let _ = fs::remove_dir_all(&empty);
}

#[test]
fn shadow_evidence_promotes_real_traffic_check_only_at_threshold() {
    let scratch = Scratch::new("shadow");

    // Absent report: the check stays Open without an evidence path.
    let absent = scratch.evaluate(GateMode::Pilot);
    let absent_check = check(&absent, "stage1-real-traffic");
    assert_eq!(absent.verdict, Verdict::Ready);
    assert_eq!(absent_check.status, CheckStatus::Open);
    assert_eq!(absent_check.evidence, "-");
    assert_eq!(absent_check.stage, "stage1");
    assert_eq!(
        absent_check.title,
        "10k+ sanitized real agent plans sampled"
    );
    assert!(absent_check.reference.is_some());
    assert!(
        absent_check
            .detail
            .contains("synthetic cases, not captured traffic")
    );
    assert_eq!(absent.summary.pass, 6);
    assert_eq!(absent.summary.fail, 0);
    assert_eq!(absent.summary.waived, 2);
    assert_eq!(absent.summary.open, 4);

    // Exactly at the threshold with every condition satisfied: Pass.
    scratch.write_json(SHADOW_PATH, &shadow_fixture());
    let promoted = scratch.evaluate(GateMode::Pilot);
    let promoted_check = check(&promoted, "stage1-real-traffic");
    assert_eq!(promoted.verdict, Verdict::Ready);
    assert_eq!(promoted_check.status, CheckStatus::Pass);
    assert_eq!(promoted_check.evidence, SHADOW_PATH);
    assert_eq!(promoted_check.stage, "stage1");
    assert!(promoted_check.reference.is_none());
    assert!(
        promoted_check
            .detail
            .contains("captured_unique_plans=10000"),
        "detail: {}",
        promoted_check.detail
    );
    assert!(promoted_check.detail.contains("malformed_records=0"));
    assert!(promoted_check.detail.contains("host_calls=0"));
    assert_eq!(promoted.summary.pass, 7);
    assert_eq!(promoted.summary.fail, 0);
    assert_eq!(promoted.summary.waived, 2);
    assert_eq!(promoted.summary.open, 3);

    // Even with shadow evidence passing, production stays blocked by the
    // waivers and the remaining open items.
    let production = scratch.evaluate(GateMode::Production);
    assert_eq!(production.verdict, Verdict::Blocked);
    assert_eq!(production.summary.fail, 0);
    assert_eq!(
        status_of(&production, "stage1-real-traffic"),
        CheckStatus::Pass
    );

    // Well-formed but below threshold or with a failing condition: Open with
    // the report path and an informative detail; pilot stays Ready.
    for (field, replacement, needle) in [
        (
            "captured_unique_plans",
            json!(9_999),
            "captured_unique_plans=9999 of required 10000",
        ),
        ("sanitized", json!(false), "sanitized=false"),
        ("gate_eligible", json!(false), "gate_eligible=false"),
        ("malformed_records", json!(1), "malformed_records=1"),
        ("malformed_plans", json!(1), "malformed_plans=1"),
        ("executions", json!(1), "executions=1"),
        ("host_calls", json!(1), "host_calls=1"),
    ] {
        let mut fixture = shadow_fixture();
        fixture[field] = replacement;
        scratch.write_json(SHADOW_PATH, &fixture);
        let report = scratch.evaluate(GateMode::Pilot);
        let item = check(&report, "stage1-real-traffic");
        assert_eq!(
            item.status,
            CheckStatus::Open,
            "{field} below threshold must stay Open"
        );
        assert_eq!(item.evidence, SHADOW_PATH);
        assert!(item.reference.is_some());
        assert!(
            item.detail.contains(needle),
            "detail `{}` must contain `{needle}`",
            item.detail
        );
        assert_eq!(report.verdict, Verdict::Ready);
        assert_eq!(report.summary.pass, 6);
        assert_eq!(report.summary.fail, 0);
        assert_eq!(report.summary.open, 4);
    }

    // A forged gate_eligible flag never overrides unsanitized or short data.
    let mut forged = shadow_fixture();
    forged["sanitized"] = json!(false);
    forged["gate_eligible"] = json!(true);
    scratch.write_json(SHADOW_PATH, &forged);
    let report = scratch.evaluate(GateMode::Pilot);
    let item = check(&report, "stage1-real-traffic");
    assert_eq!(item.status, CheckStatus::Open);
    assert_eq!(item.evidence, SHADOW_PATH);
    assert!(item.detail.contains("sanitized=false"));
    assert!(item.detail.contains("gate_eligible=true"));
    assert_eq!(report.verdict, Verdict::Ready);

    // Malformed or tampered reports fail closed, even in pilot mode.
    scratch.write_text(SHADOW_PATH, "{ this is not json");
    assert_malformed_blocks_pilot(&scratch, SHADOW_PATH, "stage1-real-traffic");

    let mut wrong_schema = shadow_fixture();
    wrong_schema["schema"] = json!("lbm-shadow-report/2");
    scratch.write_json(SHADOW_PATH, &wrong_schema);
    assert_malformed_blocks_pilot(&scratch, SHADOW_PATH, "stage1-real-traffic");

    let mut wrong_mode = shadow_fixture();
    wrong_mode["mode"] = json!("shadow-smoke");
    scratch.write_json(SHADOW_PATH, &wrong_mode);
    assert_malformed_blocks_pilot(&scratch, SHADOW_PATH, "stage1-real-traffic");

    let mut missing_field = shadow_fixture();
    missing_field
        .as_object_mut()
        .expect("shadow fixture is an object")
        .remove("captured_unique_plans");
    scratch.write_json(SHADOW_PATH, &missing_field);
    assert_malformed_blocks_pilot(&scratch, SHADOW_PATH, "stage1-real-traffic");

    let mut wrong_type = shadow_fixture();
    wrong_type["captured_unique_plans"] = json!("10000");
    scratch.write_json(SHADOW_PATH, &wrong_type);
    assert_malformed_blocks_pilot(&scratch, SHADOW_PATH, "stage1-real-traffic");

    let mut bool_as_number = shadow_fixture();
    bool_as_number["sanitized"] = json!(1);
    scratch.write_json(SHADOW_PATH, &bool_as_number);
    assert_malformed_blocks_pilot(&scratch, SHADOW_PATH, "stage1-real-traffic");

    scratch.write_json(SHADOW_PATH, &json!(["not", "an", "object"]));
    assert_malformed_blocks_pilot(&scratch, SHADOW_PATH, "stage1-real-traffic");

    // Restoring valid evidence promotes the check again.
    scratch.write_json(SHADOW_PATH, &shadow_fixture());
    let restored = scratch.evaluate(GateMode::Pilot);
    assert_eq!(
        status_of(&restored, "stage1-real-traffic"),
        CheckStatus::Pass
    );
    assert_eq!(restored.verdict, Verdict::Ready);
}

#[test]
fn soak_evidence_promotes_only_when_7x24_and_drift_clean() {
    let scratch = Scratch::new("soak");

    // Absent report: the check stays Open without an evidence path.
    let absent = scratch.evaluate(GateMode::Pilot);
    let absent_check = check(&absent, "stage2-soak");
    assert_eq!(absent.verdict, Verdict::Ready);
    assert_eq!(absent_check.status, CheckStatus::Open);
    assert_eq!(absent_check.evidence, "-");
    assert_eq!(absent_check.stage, "stage2");
    assert_eq!(
        absent_check.title,
        "7x24 soak with RSS/CPU/latency drift checks"
    );
    assert!(absent_check.reference.is_some());
    assert!(absent_check.detail.contains("sustained soak not performed"));
    assert_eq!(absent.summary.pass, 6);
    assert_eq!(absent.summary.fail, 0);
    assert_eq!(absent.summary.waived, 2);
    assert_eq!(absent.summary.open, 4);

    // Exactly 7x24 seconds with clean drift: Pass.
    scratch.write_json(SOAK_PATH, &soak_fixture());
    let promoted = scratch.evaluate(GateMode::Pilot);
    let promoted_check = check(&promoted, "stage2-soak");
    assert_eq!(promoted.verdict, Verdict::Ready);
    assert_eq!(promoted_check.status, CheckStatus::Pass);
    assert_eq!(promoted_check.evidence, SOAK_PATH);
    assert_eq!(promoted_check.stage, "stage2");
    assert!(promoted_check.reference.is_none());
    assert!(
        promoted_check
            .detail
            .contains("measured_seconds=604800 (required >= 604800)"),
        "detail: {}",
        promoted_check.detail
    );
    assert!(promoted_check.detail.contains("failures=0"));
    assert!(promoted_check.detail.contains("rss_available=true"));
    assert_eq!(promoted.summary.pass, 7);
    assert_eq!(promoted.summary.fail, 0);
    assert_eq!(promoted.summary.waived, 2);
    assert_eq!(promoted.summary.open, 3);

    let production = scratch.evaluate(GateMode::Production);
    assert_eq!(production.verdict, Verdict::Blocked);
    assert_eq!(production.summary.fail, 0);
    assert_eq!(status_of(&production, "stage2-soak"), CheckStatus::Pass);

    // Reclaimed (negative) RSS growth is within any positive limit.
    let mut reclaimed = soak_fixture();
    reclaimed["rss_growth_bytes"] = json!(-4_096);
    scratch.write_json(SOAK_PATH, &reclaimed);
    let report = scratch.evaluate(GateMode::Pilot);
    assert_eq!(status_of(&report, "stage2-soak"), CheckStatus::Pass);

    // Below threshold or failed verification conditions: Open, pilot Ready.
    for (field, replacement, needle) in [
        (
            "measured_seconds",
            json!(10),
            "measured_seconds=10 of required 604800",
        ),
        (
            "measured_seconds",
            json!(604_799),
            "measured_seconds=604799",
        ),
        (
            "required_seconds",
            json!(604_799),
            "declared required_seconds=604799",
        ),
        (
            "rss_growth_bytes",
            json!(16_777_217_i64),
            "rss_growth_bytes=16777217 vs limit 16777216",
        ),
        (
            "rss_growth_limit_bytes",
            json!(0),
            "rss_growth_bytes=4096 vs limit 0",
        ),
        ("rss_available", json!(false), "rss_available=false"),
        ("verifications", json!(0), "verifications=0"),
        ("executions", json!(0), "executions=0"),
        ("gate_eligible", json!(false), "gate_eligible=false"),
        ("failures", json!(["rss drift exceeded"]), "failures=1"),
    ] {
        let mut fixture = soak_fixture();
        fixture[field] = replacement;
        scratch.write_json(SOAK_PATH, &fixture);
        let report = scratch.evaluate(GateMode::Pilot);
        let item = check(&report, "stage2-soak");
        assert_eq!(
            item.status,
            CheckStatus::Open,
            "{field} below threshold must stay Open"
        );
        assert_eq!(item.evidence, SOAK_PATH);
        assert!(item.reference.is_some());
        assert!(
            item.detail.contains(needle),
            "detail `{}` must contain `{needle}`",
            item.detail
        );
        assert_eq!(report.verdict, Verdict::Ready);
        assert_eq!(report.summary.pass, 6);
        assert_eq!(report.summary.fail, 0);
        assert_eq!(report.summary.open, 4);
    }

    // A 10-second report with a forged gate_eligible flag must stay Open.
    let mut forged = soak_fixture();
    forged["measured_seconds"] = json!(10);
    forged["gate_eligible"] = json!(true);
    scratch.write_json(SOAK_PATH, &forged);
    let report = scratch.evaluate(GateMode::Pilot);
    let item = check(&report, "stage2-soak");
    assert_eq!(item.status, CheckStatus::Open);
    assert_eq!(item.evidence, SOAK_PATH);
    assert!(
        item.detail
            .contains("measured_seconds=10 of required 604800")
    );
    assert!(item.detail.contains("gate_eligible=true"));
    assert_eq!(report.verdict, Verdict::Ready);

    // A zero growth limit fails even when recorded growth is negative.
    let mut zero_limit = soak_fixture();
    zero_limit["rss_growth_bytes"] = json!(-1);
    zero_limit["rss_growth_limit_bytes"] = json!(0);
    scratch.write_json(SOAK_PATH, &zero_limit);
    let report = scratch.evaluate(GateMode::Pilot);
    assert_eq!(status_of(&report, "stage2-soak"), CheckStatus::Open);

    // Any unstable drift boolean keeps the check Open.
    for field in [
        "module_hash_stable",
        "verdicts_stable",
        "evidence_digest_stable",
    ] {
        let mut fixture = soak_fixture();
        fixture["drift"][field] = json!(false);
        scratch.write_json(SOAK_PATH, &fixture);
        let report = scratch.evaluate(GateMode::Pilot);
        let item = check(&report, "stage2-soak");
        assert_eq!(item.status, CheckStatus::Open, "drift.{field}=false");
        assert_eq!(item.evidence, SOAK_PATH);
        assert!(
            item.detail.contains(&format!("{field}=false")),
            "detail `{}` must contain `{field}=false`",
            item.detail
        );
        assert_eq!(report.verdict, Verdict::Ready);
        assert_eq!(report.summary.fail, 0);
    }

    // Malformed or tampered soak reports fail closed.
    scratch.write_text(SOAK_PATH, "not-json{");
    assert_malformed_blocks_pilot(&scratch, SOAK_PATH, "stage2-soak");

    let mut wrong_schema = soak_fixture();
    wrong_schema["schema"] = json!("lbm-soak-report/2");
    scratch.write_json(SOAK_PATH, &wrong_schema);
    assert_malformed_blocks_pilot(&scratch, SOAK_PATH, "stage2-soak");

    let mut missing_measured = soak_fixture();
    missing_measured
        .as_object_mut()
        .expect("soak fixture is an object")
        .remove("measured_seconds");
    scratch.write_json(SOAK_PATH, &missing_measured);
    assert_malformed_blocks_pilot(&scratch, SOAK_PATH, "stage2-soak");

    let mut missing_drift = soak_fixture();
    missing_drift
        .as_object_mut()
        .expect("soak fixture is an object")
        .remove("drift");
    scratch.write_json(SOAK_PATH, &missing_drift);
    assert_malformed_blocks_pilot(&scratch, SOAK_PATH, "stage2-soak");

    let mut drift_not_object = soak_fixture();
    drift_not_object["drift"] = json!(["module_hash_stable"]);
    scratch.write_json(SOAK_PATH, &drift_not_object);
    assert_malformed_blocks_pilot(&scratch, SOAK_PATH, "stage2-soak");

    let mut drift_missing_field = soak_fixture();
    drift_missing_field["drift"]
        .as_object_mut()
        .expect("drift fixture is an object")
        .remove("verdicts_stable");
    scratch.write_json(SOAK_PATH, &drift_missing_field);
    assert_malformed_blocks_pilot(&scratch, SOAK_PATH, "stage2-soak");

    let mut drift_wrong_type = soak_fixture();
    drift_wrong_type["drift"]["evidence_digest_stable"] = json!("yes");
    scratch.write_json(SOAK_PATH, &drift_wrong_type);
    assert_malformed_blocks_pilot(&scratch, SOAK_PATH, "stage2-soak");

    let mut failures_not_array = soak_fixture();
    failures_not_array["failures"] = json!("none");
    scratch.write_json(SOAK_PATH, &failures_not_array);
    assert_malformed_blocks_pilot(&scratch, SOAK_PATH, "stage2-soak");

    let mut failures_wrong_entry = soak_fixture();
    failures_wrong_entry["failures"] = json!(["ok", 3]);
    scratch.write_json(SOAK_PATH, &failures_wrong_entry);
    assert_malformed_blocks_pilot(&scratch, SOAK_PATH, "stage2-soak");

    let mut fractional_seconds = soak_fixture();
    fractional_seconds["measured_seconds"] = json!(604_800.5);
    scratch.write_json(SOAK_PATH, &fractional_seconds);
    assert_malformed_blocks_pilot(&scratch, SOAK_PATH, "stage2-soak");

    let mut negative_required = soak_fixture();
    negative_required["required_seconds"] = json!(-1);
    scratch.write_json(SOAK_PATH, &negative_required);
    assert_malformed_blocks_pilot(&scratch, SOAK_PATH, "stage2-soak");

    scratch.write_json(SOAK_PATH, &json!({"unexpected": true}));
    assert_malformed_blocks_pilot(&scratch, SOAK_PATH, "stage2-soak");

    // Restoring valid evidence promotes the check again.
    scratch.write_json(SOAK_PATH, &soak_fixture());
    let restored = scratch.evaluate(GateMode::Pilot);
    assert_eq!(status_of(&restored, "stage2-soak"), CheckStatus::Pass);
    assert_eq!(restored.verdict, Verdict::Ready);
}

#[test]
fn live_release_trust_promotes_only_with_complete_verified_artifacts() {
    let scratch = Scratch::new("live-trust");

    // Absent report: the check stays Open without an evidence path.
    let absent = scratch.evaluate(GateMode::Pilot);
    let absent_check = check(&absent, "stage3-live-release-trust");
    assert_eq!(absent.verdict, Verdict::Ready);
    assert_eq!(absent_check.status, CheckStatus::Open);
    assert_eq!(absent_check.evidence, "-");
    assert_eq!(absent_check.stage, "stage3");
    assert_eq!(
        absent_check.title,
        "cosign verify-blob and gh attestation verify on a real release"
    );
    assert!(absent_check.reference.is_some());
    assert!(
        absent_check
            .detail
            .contains("certificate chains or OIDC identity")
    );
    assert_eq!(absent.summary.pass, 6);
    assert_eq!(absent.summary.fail, 0);
    assert_eq!(absent.summary.waived, 2);
    assert_eq!(absent.summary.open, 4);

    // Complete, consistent, fully verified artifacts: Pass.
    scratch.write_json(LIVE_TRUST_PATH, &live_trust_fixture());
    let promoted = scratch.evaluate(GateMode::Pilot);
    let promoted_check = check(&promoted, "stage3-live-release-trust");
    assert_eq!(promoted.verdict, Verdict::Ready);
    assert_eq!(promoted_check.status, CheckStatus::Pass);
    assert_eq!(promoted_check.evidence, LIVE_TRUST_PATH);
    assert_eq!(promoted_check.stage, "stage3");
    assert!(promoted_check.reference.is_none());
    assert!(
        promoted_check.detail.contains("archive_count=3"),
        "detail: {}",
        promoted_check.detail
    );
    assert!(
        promoted_check
            .detail
            .contains("resolved archive_artifacts=3")
    );
    assert!(promoted_check.detail.contains("artifacts_verified=5"));
    assert!(promoted_check.detail.contains("tag=v0.1.1"));
    assert_eq!(promoted.summary.pass, 7);
    assert_eq!(promoted.summary.fail, 0);
    assert_eq!(promoted.summary.waived, 2);
    assert_eq!(promoted.summary.open, 3);

    let production = scratch.evaluate(GateMode::Production);
    assert_eq!(production.verdict, Verdict::Blocked);
    assert_eq!(production.summary.fail, 0);
    assert_eq!(
        status_of(&production, "stage3-live-release-trust"),
        CheckStatus::Pass
    );

    type FixtureMutation = fn(&mut Value);
    let below_threshold: [(&str, FixtureMutation, &str); 19] = [
        (
            "two archive artifacts",
            |fixture| {
                fixture["artifacts"]
                    .as_array_mut()
                    .expect("artifacts array")
                    .remove(2);
            },
            "resolved archive_artifacts=2",
        ),
        (
            "archive_count below three",
            |fixture| fixture["archive_count"] = json!(2),
            "archive_count=2 of required >= 3",
        ),
        (
            "archive_count inconsistent with artifacts",
            |fixture| fixture["archive_count"] = json!(4),
            "archive_count=4 of required >= 3",
        ),
        (
            "one cosign failure",
            |fixture| fixture["artifacts"][1]["cosign_ok"] = json!(false),
            "artifacts_verified=4",
        ),
        (
            "one attestation failure",
            |fixture| fixture["artifacts"][0]["attestation_ok"] = json!(false),
            "artifacts_verified=4",
        ),
        (
            "tag without v prefix",
            |fixture| fixture["tag"] = json!("0.1.1"),
            "tag=0.1.1",
        ),
        (
            "bare v tag",
            |fixture| fixture["tag"] = json!("v"),
            "tag=v;",
        ),
        (
            "uppercase commit",
            |fixture| fixture["commit"] = json!("0123456789ABCDEF0123456789ABCDEF01234567"),
            "commit=0123456789ABCDEF",
        ),
        (
            "short commit",
            |fixture| fixture["commit"] = json!("0123456789abcdef"),
            "commit=0123456789abcdef;",
        ),
        (
            "non-hex commit",
            |fixture| fixture["commit"] = json!("0123456789abcdef0123456789abcdef0123456g"),
            "commit=0123456789abcdef0123456789abcdef0123456g",
        ),
        (
            "zero verification timestamp",
            |fixture| fixture["verified_at_unix"] = json!(0),
            "verified_at_unix=0",
        ),
        (
            "recorded failures",
            |fixture| fixture["failures"] = json!(["cosign verification failed"]),
            "failures=1",
        ),
        (
            "checksums not verified",
            |fixture| fixture["checksums_verified"] = json!(false),
            "checksums_verified=false",
        ),
        (
            "sbom not present",
            |fixture| fixture["sbom_present"] = json!(false),
            "sbom_present=false",
        ),
        (
            "all_verified false",
            |fixture| fixture["all_verified"] = json!(false),
            "all_verified=false",
        ),
        (
            "gate not eligible",
            |fixture| fixture["gate_eligible"] = json!(false),
            "gate_eligible=false",
        ),
        (
            "no sbom artifact",
            |fixture| {
                fixture["artifacts"]
                    .as_array_mut()
                    .expect("artifacts array")
                    .remove(3);
            },
            "sbom_artifacts=0",
        ),
        (
            "no checksums artifact",
            |fixture| {
                fixture["artifacts"]
                    .as_array_mut()
                    .expect("artifacts array")
                    .remove(4);
            },
            "checksums_artifacts=0",
        ),
        (
            "too few artifacts",
            |fixture| {
                let artifacts = fixture["artifacts"]
                    .as_array_mut()
                    .expect("artifacts array");
                artifacts.remove(2);
                artifacts.remove(1);
            },
            "resolved archive_artifacts=1",
        ),
    ];
    for (label, mutate, needle) in below_threshold {
        let mut fixture = live_trust_fixture();
        mutate(&mut fixture);
        scratch.write_json(LIVE_TRUST_PATH, &fixture);
        let report = scratch.evaluate(GateMode::Pilot);
        let item = check(&report, "stage3-live-release-trust");
        assert_eq!(item.status, CheckStatus::Open, "{label} must stay Open");
        assert_eq!(item.evidence, LIVE_TRUST_PATH);
        assert!(item.reference.is_some());
        assert!(
            item.detail.contains(needle),
            "{label}: detail `{}` must contain `{needle}`",
            item.detail
        );
        assert_eq!(report.verdict, Verdict::Ready, "{label} keeps pilot Ready");
        assert_eq!(report.summary.pass, 6, "{label}");
        assert_eq!(report.summary.fail, 0, "{label}");
        assert_eq!(report.summary.open, 4, "{label}");
    }

    // Forged flags do not hide a failed artifact verification.
    let mut forged = live_trust_fixture();
    forged["artifacts"][2]["cosign_ok"] = json!(false);
    forged["all_verified"] = json!(true);
    forged["gate_eligible"] = json!(true);
    scratch.write_json(LIVE_TRUST_PATH, &forged);
    let report = scratch.evaluate(GateMode::Pilot);
    let item = check(&report, "stage3-live-release-trust");
    assert_eq!(item.status, CheckStatus::Open);
    assert_eq!(item.evidence, LIVE_TRUST_PATH);
    assert!(item.detail.contains("artifacts_verified=4"));
    assert!(item.detail.contains("all_verified=true"));
    assert_eq!(report.verdict, Verdict::Ready);
    assert_eq!(report.summary.fail, 0);

    // A report with only two archives and archive_count 2 stays Open even
    // with every flag forged true.
    let mut two_archives = live_trust_fixture();
    {
        let artifacts = two_archives["artifacts"]
            .as_array_mut()
            .expect("artifacts array");
        artifacts.remove(2);
    }
    two_archives["archive_count"] = json!(2);
    two_archives["all_verified"] = json!(true);
    two_archives["gate_eligible"] = json!(true);
    scratch.write_json(LIVE_TRUST_PATH, &two_archives);
    let report = scratch.evaluate(GateMode::Pilot);
    let item = check(&report, "stage3-live-release-trust");
    assert_eq!(item.status, CheckStatus::Open);
    assert!(item.detail.contains("archive_count=2 of required >= 3"));
    assert!(item.detail.contains("resolved archive_artifacts=2"));
    assert_eq!(report.verdict, Verdict::Ready);

    // Malformed or tampered live release-trust reports fail closed.
    scratch.write_text(LIVE_TRUST_PATH, "\"not a report\"");
    assert_malformed_blocks_pilot(&scratch, LIVE_TRUST_PATH, "stage3-live-release-trust");

    let mut wrong_schema = live_trust_fixture();
    wrong_schema["schema"] = json!("lbm-live-release-trust/2");
    scratch.write_json(LIVE_TRUST_PATH, &wrong_schema);
    assert_malformed_blocks_pilot(&scratch, LIVE_TRUST_PATH, "stage3-live-release-trust");

    let mut missing_tag = live_trust_fixture();
    missing_tag
        .as_object_mut()
        .expect("live trust fixture is an object")
        .remove("tag");
    scratch.write_json(LIVE_TRUST_PATH, &missing_tag);
    assert_malformed_blocks_pilot(&scratch, LIVE_TRUST_PATH, "stage3-live-release-trust");

    let mut missing_artifacts = live_trust_fixture();
    missing_artifacts
        .as_object_mut()
        .expect("live trust fixture is an object")
        .remove("artifacts");
    scratch.write_json(LIVE_TRUST_PATH, &missing_artifacts);
    assert_malformed_blocks_pilot(&scratch, LIVE_TRUST_PATH, "stage3-live-release-trust");

    let mut missing_archive_count = live_trust_fixture();
    missing_archive_count
        .as_object_mut()
        .expect("live trust fixture is an object")
        .remove("archive_count");
    scratch.write_json(LIVE_TRUST_PATH, &missing_archive_count);
    assert_malformed_blocks_pilot(&scratch, LIVE_TRUST_PATH, "stage3-live-release-trust");

    let mut artifacts_not_array = live_trust_fixture();
    artifacts_not_array["artifacts"] = json!({"archive": "lbm-a.tar.gz"});
    scratch.write_json(LIVE_TRUST_PATH, &artifacts_not_array);
    assert_malformed_blocks_pilot(&scratch, LIVE_TRUST_PATH, "stage3-live-release-trust");

    let mut artifact_not_object = live_trust_fixture();
    artifact_not_object["artifacts"][0] = json!("lbm-a.tar.gz");
    scratch.write_json(LIVE_TRUST_PATH, &artifact_not_object);
    assert_malformed_blocks_pilot(&scratch, LIVE_TRUST_PATH, "stage3-live-release-trust");

    let mut artifact_missing_field = live_trust_fixture();
    artifact_missing_field["artifacts"][0]
        .as_object_mut()
        .expect("artifact is an object")
        .remove("attestation_ok");
    scratch.write_json(LIVE_TRUST_PATH, &artifact_missing_field);
    assert_malformed_blocks_pilot(&scratch, LIVE_TRUST_PATH, "stage3-live-release-trust");

    let mut artifact_wrong_type = live_trust_fixture();
    artifact_wrong_type["artifacts"][0]["cosign_ok"] = json!("true");
    scratch.write_json(LIVE_TRUST_PATH, &artifact_wrong_type);
    assert_malformed_blocks_pilot(&scratch, LIVE_TRUST_PATH, "stage3-live-release-trust");

    let mut unknown_artifact_kind = live_trust_fixture();
    unknown_artifact_kind["artifacts"][0]["kind"] = json!("signature");
    scratch.write_json(LIVE_TRUST_PATH, &unknown_artifact_kind);
    assert_malformed_blocks_pilot(&scratch, LIVE_TRUST_PATH, "stage3-live-release-trust");

    let mut failures_wrong_entry = live_trust_fixture();
    failures_wrong_entry["failures"] = json!(["cosign", 7]);
    scratch.write_json(LIVE_TRUST_PATH, &failures_wrong_entry);
    assert_malformed_blocks_pilot(&scratch, LIVE_TRUST_PATH, "stage3-live-release-trust");

    let mut negative_timestamp = live_trust_fixture();
    negative_timestamp["verified_at_unix"] = json!(-1);
    scratch.write_json(LIVE_TRUST_PATH, &negative_timestamp);
    assert_malformed_blocks_pilot(&scratch, LIVE_TRUST_PATH, "stage3-live-release-trust");

    let mut count_as_string = live_trust_fixture();
    count_as_string["archive_count"] = json!("3");
    scratch.write_json(LIVE_TRUST_PATH, &count_as_string);
    assert_malformed_blocks_pilot(&scratch, LIVE_TRUST_PATH, "stage3-live-release-trust");

    scratch.write_json(LIVE_TRUST_PATH, &json!([]));
    assert_malformed_blocks_pilot(&scratch, LIVE_TRUST_PATH, "stage3-live-release-trust");

    // Restoring valid evidence promotes the check again.
    scratch.write_json(LIVE_TRUST_PATH, &live_trust_fixture());
    let restored = scratch.evaluate(GateMode::Pilot);
    assert_eq!(
        status_of(&restored, "stage3-live-release-trust"),
        CheckStatus::Pass
    );
    assert_eq!(restored.verdict, Verdict::Ready);
}

#[test]
fn fuzz_campaign_evidence_promotes_72h_fuzz_only_when_clean() {
    let scratch = Scratch::new("fuzz");

    // Absent report: the ADR-023 waiver stands, with no evidence path.
    let absent = scratch.evaluate(GateMode::Pilot);
    let absent_check = check(&absent, "stage0-72h-fuzz");
    assert_eq!(absent.verdict, Verdict::Ready);
    assert_eq!(absent_check.status, CheckStatus::Waived);
    assert_eq!(absent_check.evidence, "-");
    assert_eq!(absent_check.stage, "stage0");
    assert_eq!(
        absent_check.title,
        "72-hour coverage-guided fuzz campaign clean"
    );
    assert_eq!(absent_check.reference.as_deref(), Some("ADR-023"));
    assert!(absent_check.detail.contains("required duration not run"));
    assert_eq!(absent.summary.pass, 6);
    assert_eq!(absent.summary.fail, 0);
    assert_eq!(absent.summary.waived, 2);
    assert_eq!(absent.summary.open, 4);

    // Clean 72h-per-target campaign: the check is promoted to Pass.
    scratch.write_json(FUZZ_CAMPAIGN_PATH, &fuzz_campaign_fixture());
    let promoted = scratch.evaluate(GateMode::Pilot);
    let promoted_check = check(&promoted, "stage0-72h-fuzz");
    assert_eq!(promoted.verdict, Verdict::Ready);
    assert_eq!(promoted_check.status, CheckStatus::Pass);
    assert_eq!(promoted_check.evidence, FUZZ_CAMPAIGN_PATH);
    assert_eq!(promoted_check.stage, "stage0");
    assert!(promoted_check.reference.is_none());
    assert!(
        promoted_check.detail.contains("targets_clean=11/11"),
        "detail: {}",
        promoted_check.detail
    );
    assert!(
        promoted_check
            .detail
            .contains("min requested_seconds=259200 (required >= 259200)")
    );
    assert!(
        promoted_check
            .detail
            .contains("min actual_seconds=259140 (tolerance 60s)")
    );
    assert!(promoted_check.detail.contains("crashes=0"));
    assert!(
        promoted_check
            .detail
            .contains("commit=0123456789abcdef0123456789abcdef01234567")
    );
    assert_eq!(promoted.summary.pass, 7);
    assert_eq!(promoted.summary.fail, 0);
    assert_eq!(promoted.summary.waived, 1);
    assert_eq!(promoted.summary.open, 4);

    // Production stays blocked by the other unresolved checks.
    let production = scratch.evaluate(GateMode::Production);
    assert_eq!(production.verdict, Verdict::Blocked);
    assert_eq!(production.summary.fail, 0);
    assert_eq!(status_of(&production, "stage0-72h-fuzz"), CheckStatus::Pass);

    type Mutation = fn(&mut Value);
    let below_threshold: [(&str, Mutation, &str); 13] = [
        (
            "requested below 72h",
            |fixture| fixture["targets"][0]["requested_seconds"] = json!(259_199),
            "min requested_seconds=259199 of required 259200",
        ),
        (
            "actual beyond tolerance",
            |fixture| fixture["targets"][0]["actual_seconds"] = json!(259_139),
            "min actual_seconds=259139 (tolerance 60s)",
        ),
        (
            "failing target status",
            |fixture| fixture["targets"][0]["status"] = json!("fail"),
            "targets_clean=10/11",
        ),
        (
            "non-zero exit code",
            |fixture| fixture["targets"][0]["exit_code"] = json!(1),
            "targets_clean=10/11",
        ),
        (
            "artifact present",
            |fixture| fixture["targets"][0]["artifact_count"] = json!(1),
            "artifacts=1",
        ),
        (
            "crash recorded",
            |fixture| fixture["targets"][0]["stats"]["number_of_crashes"] = json!(1),
            "crashes=1",
        ),
        (
            "clean flag false",
            |fixture| fixture["targets"][0]["clean"] = json!(false),
            "targets_clean=10/11",
        ),
        (
            "missing target",
            |fixture| {
                fixture["targets"]
                    .as_array_mut()
                    .expect("targets array")
                    .remove(3);
            },
            "missing_targets=[capsule]",
        ),
        (
            "missing 0.2 Stage A verifier target",
            |fixture| {
                fixture["targets"]
                    .as_array_mut()
                    .expect("targets array")
                    .retain(|item| item["target"] != "lbm_sc_verify");
            },
            "missing_targets=[lbm_sc_verify]",
        ),
        (
            "missing 0.2 Stage A interpreter target",
            |fixture| {
                fixture["targets"]
                    .as_array_mut()
                    .expect("targets array")
                    .retain(|item| item["target"] != "lbm_sc_run");
            },
            "missing_targets=[lbm_sc_run]",
        ),
        (
            "empty targets",
            |fixture| fixture["targets"] = json!([]),
            "targets_clean=0/0",
        ),
        (
            "non-hex commit",
            |fixture| fixture["git_commit"] = json!("0123456789ABCDEF"),
            "commit_ok=false",
        ),
        (
            "empty rustc",
            |fixture| fixture["toolchain"]["rustc"] = json!(""),
            "rustc_present=false",
        ),
    ];
    for (label, mutate, needle) in below_threshold {
        let mut fixture = fuzz_campaign_fixture();
        mutate(&mut fixture);
        scratch.write_json(FUZZ_CAMPAIGN_PATH, &fixture);
        let report = scratch.evaluate(GateMode::Pilot);
        let item = check(&report, "stage0-72h-fuzz");
        assert_eq!(item.status, CheckStatus::Open, "{label}: must stay Open");
        assert_eq!(item.evidence, FUZZ_CAMPAIGN_PATH, "{label}");
        assert!(item.reference.is_some(), "{label}");
        assert!(
            item.detail.contains(needle),
            "{label}: detail `{}` must contain `{needle}`",
            item.detail
        );
        assert_eq!(report.verdict, Verdict::Ready, "{label}");
        assert_eq!(report.summary.pass, 6, "{label}");
        assert_eq!(report.summary.waived, 1, "{label}");
        assert_eq!(report.summary.open, 5, "{label}");
    }

    // Missing targets also reports the covered target count.
    let mut missing = fuzz_campaign_fixture();
    missing["targets"]
        .as_array_mut()
        .expect("targets array")
        .remove(3);
    scratch.write_json(FUZZ_CAMPAIGN_PATH, &missing);
    let report = scratch.evaluate(GateMode::Pilot);
    let item = check(&report, "stage0-72h-fuzz");
    assert!(
        item.detail.contains("of required targets 10/11"),
        "detail: {}",
        item.detail
    );

    // Malformed reports fail closed even in pilot mode.
    scratch.write_text(FUZZ_CAMPAIGN_PATH, "{ not json");
    assert_malformed_waived_blocks_pilot(&scratch, FUZZ_CAMPAIGN_PATH, "stage0-72h-fuzz");

    let mut wrong_schema = fuzz_campaign_fixture();
    wrong_schema["schema"] = json!("lbm-fuzz-campaign/2");
    scratch.write_json(FUZZ_CAMPAIGN_PATH, &wrong_schema);
    assert_malformed_waived_blocks_pilot(&scratch, FUZZ_CAMPAIGN_PATH, "stage0-72h-fuzz");

    let mut missing_field = fuzz_campaign_fixture();
    missing_field
        .as_object_mut()
        .expect("fuzz fixture is an object")
        .remove("git_commit");
    scratch.write_json(FUZZ_CAMPAIGN_PATH, &missing_field);
    assert_malformed_waived_blocks_pilot(&scratch, FUZZ_CAMPAIGN_PATH, "stage0-72h-fuzz");

    let mut wrong_type = fuzz_campaign_fixture();
    wrong_type["targets"][0]["requested_seconds"] = json!("259200");
    scratch.write_json(FUZZ_CAMPAIGN_PATH, &wrong_type);
    assert_malformed_waived_blocks_pilot(&scratch, FUZZ_CAMPAIGN_PATH, "stage0-72h-fuzz");

    let mut stats_missing = fuzz_campaign_fixture();
    stats_missing["targets"][0]
        .as_object_mut()
        .expect("target is an object")
        .remove("stats");
    scratch.write_json(FUZZ_CAMPAIGN_PATH, &stats_missing);
    assert_malformed_waived_blocks_pilot(&scratch, FUZZ_CAMPAIGN_PATH, "stage0-72h-fuzz");

    let mut target_not_object = fuzz_campaign_fixture();
    target_not_object["targets"][0] = json!("parser");
    scratch.write_json(FUZZ_CAMPAIGN_PATH, &target_not_object);
    assert_malformed_waived_blocks_pilot(&scratch, FUZZ_CAMPAIGN_PATH, "stage0-72h-fuzz");

    scratch.write_json(FUZZ_CAMPAIGN_PATH, &json!(["not", "an", "object"]));
    assert_malformed_waived_blocks_pilot(&scratch, FUZZ_CAMPAIGN_PATH, "stage0-72h-fuzz");

    // Restoring valid evidence promotes the check again.
    scratch.write_json(FUZZ_CAMPAIGN_PATH, &fuzz_campaign_fixture());
    let restored = scratch.evaluate(GateMode::Pilot);
    assert_eq!(status_of(&restored, "stage0-72h-fuzz"), CheckStatus::Pass);
    assert_eq!(restored.verdict, Verdict::Ready);
}

#[test]
fn security_review_evidence_promotes_external_review_only_when_complete() {
    let scratch = Scratch::new("security-review");

    // Absent report: the ADR-020 waiver stands, with no evidence path.
    let absent = scratch.evaluate(GateMode::Pilot);
    let absent_check = check(&absent, "stage0-external-review");
    assert_eq!(absent.verdict, Verdict::Ready);
    assert_eq!(absent_check.status, CheckStatus::Waived);
    assert_eq!(absent_check.evidence, "-");
    assert_eq!(absent_check.stage, "stage0");
    assert_eq!(
        absent_check.title,
        "Independent security review of TCB crates"
    );
    assert_eq!(absent_check.reference.as_deref(), Some("ADR-020"));
    assert!(
        absent_check
            .detail
            .contains("No third-party review performed")
    );
    assert_eq!(absent.summary.pass, 6);
    assert_eq!(absent.summary.fail, 0);
    assert_eq!(absent.summary.waived, 2);
    assert_eq!(absent.summary.open, 4);

    // Complete, consistent review record: the check is promoted to Pass.
    scratch.write_json(SECURITY_REVIEW_PATH, &security_review_fixture());
    let promoted = scratch.evaluate(GateMode::Pilot);
    let promoted_check = check(&promoted, "stage0-external-review");
    assert_eq!(promoted.verdict, Verdict::Ready);
    assert_eq!(promoted_check.status, CheckStatus::Pass);
    assert_eq!(promoted_check.evidence, SECURITY_REVIEW_PATH);
    assert_eq!(promoted_check.stage, "stage0");
    assert!(promoted_check.reference.is_none());
    assert!(
        promoted_check
            .detail
            .contains("reviewer=Independent Audit Partners"),
        "detail: {}",
        promoted_check.detail
    );
    assert!(promoted_check.detail.contains("independent=true"));
    assert!(promoted_check.detail.contains("completed_at=2027-01-15"));
    assert!(promoted_check.detail.contains("scope=17/17"));
    assert!(promoted_check.detail.contains("findings_open=0"));
    assert!(
        promoted_check
            .detail
            .contains("report_sha256=aaaaaaaaaaaaaaaa")
    );
    assert_eq!(promoted.summary.pass, 7);
    assert_eq!(promoted.summary.fail, 0);
    assert_eq!(promoted.summary.waived, 1);
    assert_eq!(promoted.summary.open, 4);

    // Production stays blocked by the other unresolved checks.
    let production = scratch.evaluate(GateMode::Production);
    assert_eq!(production.verdict, Verdict::Blocked);
    assert_eq!(production.summary.fail, 0);
    assert_eq!(
        status_of(&production, "stage0-external-review"),
        CheckStatus::Pass
    );

    type Mutation = fn(&mut Value);
    let below_threshold: [(&str, Mutation, &str); 10] = [
        (
            "not declared independent",
            |fixture| fixture["independent"] = json!(false),
            "independent=false",
        ),
        (
            "blank reviewer",
            |fixture| fixture["reviewer"] = json!("  "),
            "reviewer_present=false",
        ),
        (
            "short commit",
            |fixture| fixture["commit"] = json!("0123456789abcdef"),
            "commit_ok=false",
        ),
        (
            "bad date",
            |fixture| fixture["completed_at"] = json!("15/01/2027"),
            "completed_at_ok=false",
        ),
        (
            "scope missing crate",
            |fixture| {
                fixture["scope"]
                    .as_array_mut()
                    .expect("scope array")
                    .retain(|item| item != "lbm-verifier");
            },
            "missing_scope=[lbm-verifier]",
        ),
        (
            "scope missing 0.2 Stage A crate",
            |fixture| {
                fixture["scope"]
                    .as_array_mut()
                    .expect("scope array")
                    .retain(|item| item != "lbm-sc-verifier");
            },
            "missing_scope=[lbm-sc-verifier]",
        ),
        (
            "bad report digest",
            |fixture| fixture["report_sha256"] = json!("abc"),
            "report_sha256_ok=false",
        ),
        (
            "open findings",
            |fixture| {
                fixture["findings_open"] = json!(2);
                fixture["findings_fixed"] = json!(5);
            },
            "findings_open=2",
        ),
        (
            "resolution flag false",
            |fixture| fixture["all_findings_resolved"] = json!(false),
            "all_findings_resolved=false",
        ),
        (
            "inconsistent tally",
            |fixture| fixture["findings_fixed"] = json!(6),
            "findings_consistent=false",
        ),
    ];
    for (label, mutate, needle) in below_threshold {
        let mut fixture = security_review_fixture();
        mutate(&mut fixture);
        scratch.write_json(SECURITY_REVIEW_PATH, &fixture);
        let report = scratch.evaluate(GateMode::Pilot);
        let item = check(&report, "stage0-external-review");
        assert_eq!(item.status, CheckStatus::Open, "{label}: must stay Open");
        assert_eq!(item.evidence, SECURITY_REVIEW_PATH, "{label}");
        assert!(item.reference.is_some(), "{label}");
        assert!(
            item.detail.contains(needle),
            "{label}: detail `{}` must contain `{needle}`",
            item.detail
        );
        assert_eq!(report.verdict, Verdict::Ready, "{label}");
        assert_eq!(report.summary.pass, 6, "{label}");
        assert_eq!(report.summary.waived, 1, "{label}");
        assert_eq!(report.summary.open, 5, "{label}");
    }

    // A partial scope also reports how many crates are covered.
    let mut partial = security_review_fixture();
    partial["scope"]
        .as_array_mut()
        .expect("scope array")
        .retain(|item| item != "lbm-verifier");
    scratch.write_json(SECURITY_REVIEW_PATH, &partial);
    let report = scratch.evaluate(GateMode::Pilot);
    let item = check(&report, "stage0-external-review");
    assert!(
        item.detail.contains("scope=16/17"),
        "detail: {}",
        item.detail
    );

    // Malformed reports fail closed even in pilot mode.
    scratch.write_text(SECURITY_REVIEW_PATH, "{ not json");
    assert_malformed_waived_blocks_pilot(&scratch, SECURITY_REVIEW_PATH, "stage0-external-review");

    let mut wrong_schema = security_review_fixture();
    wrong_schema["schema"] = json!("lbm-security-review/2");
    scratch.write_json(SECURITY_REVIEW_PATH, &wrong_schema);
    assert_malformed_waived_blocks_pilot(&scratch, SECURITY_REVIEW_PATH, "stage0-external-review");

    let mut missing_scope = security_review_fixture();
    missing_scope
        .as_object_mut()
        .expect("review fixture is an object")
        .remove("scope");
    scratch.write_json(SECURITY_REVIEW_PATH, &missing_scope);
    assert_malformed_waived_blocks_pilot(&scratch, SECURITY_REVIEW_PATH, "stage0-external-review");

    let mut non_string_scope = security_review_fixture();
    non_string_scope["scope"] = json!(["lbm-parser", 7]);
    scratch.write_json(SECURITY_REVIEW_PATH, &non_string_scope);
    assert_malformed_waived_blocks_pilot(&scratch, SECURITY_REVIEW_PATH, "stage0-external-review");

    let mut wrong_type = security_review_fixture();
    wrong_type["independent"] = json!("yes");
    scratch.write_json(SECURITY_REVIEW_PATH, &wrong_type);
    assert_malformed_waived_blocks_pilot(&scratch, SECURITY_REVIEW_PATH, "stage0-external-review");

    let mut negative_total = security_review_fixture();
    negative_total["findings_total"] = json!(-1);
    scratch.write_json(SECURITY_REVIEW_PATH, &negative_total);
    assert_malformed_waived_blocks_pilot(&scratch, SECURITY_REVIEW_PATH, "stage0-external-review");

    scratch.write_json(SECURITY_REVIEW_PATH, &json!(["not", "an", "object"]));
    assert_malformed_waived_blocks_pilot(&scratch, SECURITY_REVIEW_PATH, "stage0-external-review");

    // Restoring valid evidence promotes the check again.
    scratch.write_json(SECURITY_REVIEW_PATH, &security_review_fixture());
    let restored = scratch.evaluate(GateMode::Pilot);
    assert_eq!(
        status_of(&restored, "stage0-external-review"),
        CheckStatus::Pass
    );
    assert_eq!(restored.verdict, Verdict::Ready);
}

fn rollout_phase(name: &str, start: &str, end: &str) -> Value {
    let shadow = name == "shadow";
    let rejected = if shadow { 1_000 } else { 100 };
    json!({
        "phase": name,
        "date_start_utc": start,
        "date_end_utc": end,
        "owner": "pilot operator",
        "pilot_lead_signoff": "pilot lead 2026-12-31",
        "security_owner_signoff": "security owner 2026-12-31",
        "policy_hash": "1".repeat(64),
        "policy_signer_id": "policy-signer-1",
        "evidence_signer_id": "evidence-signer-1",
        "broker_config_digest": "2".repeat(64),
        "traffic": {
            "candidates_captured": if shadow { 12_000 } else { 2_000 },
            "candidates_verified": if shadow { 12_000 } else { 2_000 },
            "candidates_accepted": if shadow { 11_000 } else { 1_900 },
            "candidates_rejected": rejected,
            "executions": if shadow { 0 } else { 1_900 },
            "distinct_agents_or_tasks": 8
        },
        "verification": {
            "rejections_by_code": { "K1001": rejected },
            "shadow_false_positive_labels": 2,
            "shadow_false_positive_rate_permille": 2
        },
        "slo": {
            "verification_p50_micros": 120,
            "verification_p95_micros": 320,
            "verification_p99_micros": 550,
            "verification_max_micros": 900,
            "verification_sample_size": 2_000,
            "evidence_completeness_percent": 100,
            "proof_turnaround_p99_micros": 4_000,
            "proof_property_mix": ["safety", "liveness"],
            "capability_escapes": 0
        },
        "kill_switch_drill": if shadow {
            Value::Null
        } else {
            json!({
                "date_utc": start,
                "action": "removed gate, flipped deny-all policy, restored previous pin",
                "time_to_stop_seconds": 42,
                "time_to_restore_seconds": 90,
                "authoriser": "kill-switch owner",
                "passed": true
            })
        },
        "rollback_events": [],
        "incidents": [],
        "open_items": []
    })
}

fn rollout_fixture() -> Value {
    json!({
        "schema": "lbm-rollout-report/1",
        "mode": "rollout-evidence",
        "sanitized": true,
        "tag": "v0.1.1",
        "commit": "a".repeat(40),
        "recorded_at_unix": 1_700_000_000u64,
        "policy_hash": "1".repeat(64),
        "policy_signer_id": "policy-signer-1",
        "evidence_signer_id": "evidence-signer-1",
        "broker_config_digest": "2".repeat(64),
        "proof_turnaround_budget_micros": 10_000u64,
        "phases": [
            rollout_phase("shadow", "2026-12-01", "2026-12-03"),
            rollout_phase("canary", "2026-12-04", "2026-12-06"),
            rollout_phase("ga-10", "2026-12-07", "2026-12-09"),
            rollout_phase("ga-50", "2026-12-10", "2026-12-12"),
            rollout_phase("ga-100", "2026-12-13", "2026-12-15")
        ],
        "evidence_references": [
            { "path": "tests/shadow/report.json", "sha256": "3".repeat(64) },
            { "path": "tests/soak/report.json", "sha256": "4".repeat(64) },
            { "path": "tests/live-release-trust/report.json", "sha256": "5".repeat(64) }
        ],
        "failures": [],
        "gate_eligible": true
    })
}

#[test]
fn rollout_evidence_promotes_stage3_rollout_only_when_clean() {
    let scratch = Scratch::new("rollout");

    // Absent report: the check stays Open without an evidence path.
    let absent = scratch.evaluate(GateMode::Pilot);
    let absent_check = check(&absent, "stage3-rollout");
    assert_eq!(absent.verdict, Verdict::Ready);
    assert_eq!(absent_check.status, CheckStatus::Open);
    assert_eq!(absent_check.evidence, "-");
    assert_eq!(absent_check.stage, "stage3");
    assert_eq!(
        absent_check.title,
        "Shadow mode, canary and GA kill switch on real load"
    );
    assert_eq!(
        absent_check.reference.as_deref(),
        Some("docs/guide/production-validation.md#stage-3")
    );
    assert!(
        absent_check
            .detail
            .contains("SLO baseline is local and synthetic")
    );
    assert_eq!(absent.summary.open, 4);

    // Complete, consistent, five-phase rollout record: Pass.
    scratch.write_json(ROLLOUT_PATH, &rollout_fixture());
    let promoted = scratch.evaluate(GateMode::Pilot);
    let promoted_check = check(&promoted, "stage3-rollout");
    assert_eq!(promoted.verdict, Verdict::Ready);
    assert_eq!(promoted_check.status, CheckStatus::Pass);
    assert_eq!(promoted_check.evidence, ROLLOUT_PATH);
    assert!(promoted_check.reference.is_none());
    assert!(promoted_check.detail.contains("phases=5"));
    assert!(promoted_check.detail.contains("kill_switch_drills=4/4"));
    assert_eq!(promoted.summary.pass, 7);
    assert_eq!(promoted.summary.open, 3);
    // A passing rollout alone does not promote production.
    assert_eq!(
        scratch.evaluate(GateMode::Production).verdict,
        Verdict::Blocked
    );

    // Well formed but below threshold: Open with the report path as evidence.
    let mut escape = rollout_fixture();
    escape["phases"][2]["slo"]["capability_escapes"] = json!(1);
    escape["gate_eligible"] = json!(false);
    scratch.write_json(ROLLOUT_PATH, &escape);
    let below = scratch.evaluate(GateMode::Pilot);
    let below_check = check(&below, "stage3-rollout");
    assert_eq!(below.verdict, Verdict::Ready);
    assert_eq!(below_check.status, CheckStatus::Open);
    assert_eq!(below_check.evidence, ROLLOUT_PATH);
    assert!(below_check.detail.contains("capability_escapes=1"));

    // Tampering with gate_eligible or the raw fields fails closed even in pilot.
    let mut forged = rollout_fixture();
    forged["phases"][1]["slo"]["capability_escapes"] = json!(1);
    scratch.write_json(ROLLOUT_PATH, &forged);
    assert_malformed_blocks_pilot(&scratch, ROLLOUT_PATH, "stage3-rollout");

    let mut wrong_schema = rollout_fixture();
    wrong_schema["schema"] = json!("lbm-rollout-report/9");
    scratch.write_json(ROLLOUT_PATH, &wrong_schema);
    assert_malformed_blocks_pilot(&scratch, ROLLOUT_PATH, "stage3-rollout");

    let mut wrong_mode = rollout_fixture();
    wrong_mode["mode"] = json!("synthetic-rollout");
    scratch.write_json(ROLLOUT_PATH, &wrong_mode);
    assert_malformed_blocks_pilot(&scratch, ROLLOUT_PATH, "stage3-rollout");

    let mut policy_drift = rollout_fixture();
    policy_drift["phases"][3]["policy_hash"] = json!("9".repeat(64));
    scratch.write_json(ROLLOUT_PATH, &policy_drift);
    assert_malformed_blocks_pilot(&scratch, ROLLOUT_PATH, "stage3-rollout");

    let mut bad_order = rollout_fixture();
    bad_order["phases"][3]["date_start_utc"] = json!("2026-12-08");
    scratch.write_json(ROLLOUT_PATH, &bad_order);
    assert_malformed_blocks_pilot(&scratch, ROLLOUT_PATH, "stage3-rollout");

    let mut bad_counts = rollout_fixture();
    bad_counts["phases"][0]["traffic"]["candidates_rejected"] = json!(999);
    scratch.write_json(ROLLOUT_PATH, &bad_counts);
    assert_malformed_blocks_pilot(&scratch, ROLLOUT_PATH, "stage3-rollout");

    let mut unsafe_ref = rollout_fixture();
    unsafe_ref["evidence_references"][0]["path"] = json!("../secret");
    scratch.write_json(ROLLOUT_PATH, &unsafe_ref);
    assert_malformed_blocks_pilot(&scratch, ROLLOUT_PATH, "stage3-rollout");

    let mut missing_field = rollout_fixture();
    missing_field
        .as_object_mut()
        .expect("rollout fixture is an object")
        .remove("proof_turnaround_budget_micros");
    scratch.write_json(ROLLOUT_PATH, &missing_field);
    assert_malformed_blocks_pilot(&scratch, ROLLOUT_PATH, "stage3-rollout");

    scratch.write_text(ROLLOUT_PATH, "\"not a report\"");
    assert_malformed_blocks_pilot(&scratch, ROLLOUT_PATH, "stage3-rollout");

    scratch.write_json(ROLLOUT_PATH, &json!([]));
    assert_malformed_blocks_pilot(&scratch, ROLLOUT_PATH, "stage3-rollout");

    // Restoring valid evidence promotes the check again.
    scratch.write_json(ROLLOUT_PATH, &rollout_fixture());
    let restored = scratch.evaluate(GateMode::Pilot);
    assert_eq!(status_of(&restored, "stage3-rollout"), CheckStatus::Pass);
    assert_eq!(restored.verdict, Verdict::Ready);
}
