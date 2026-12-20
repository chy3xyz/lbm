//! Aggregated release gate: one decision over the committed Stage 0-3 evidence.

use std::fs;
use std::path::PathBuf;

use lbm_release_gate::{CheckStatus, GateMode, Verdict, evaluate};

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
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
    // Every local evidence check must pass.
    for check in &report.checks {
        if check.evidence != "-" {
            assert_eq!(
                check.status,
                CheckStatus::Pass,
                "local evidence {} must pass",
                check.id
            );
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
    let scratch = std::env::temp_dir().join(format!(
        "lbm-release-gate-tamper-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    for rel in [
        "tests/redteam/report.json",
        "tests/chaos/report.json",
        "tests/release-proof/report.json",
        "tests/slo/report.json",
        "tests/differential/baseline.jsonl",
        "tests/suite/tests/governance.rs",
    ] {
        let src = repo_root().join(rel);
        let dst = scratch.join(rel);
        fs::create_dir_all(dst.parent().unwrap()).expect("mkdir");
        fs::copy(&src, &dst).expect("copy evidence");
    }
    let chaos_path = scratch.join("tests/chaos/report.json");
    let chaos = fs::read_to_string(&chaos_path).expect("read chaos");
    let corrupted = chaos.replacen("\"escapes\": 0", "\"escapes\": 1", 1);
    assert_ne!(chaos, corrupted, "tamper must change bytes");
    fs::write(&chaos_path, corrupted).expect("write corrupted chaos");

    let report = evaluate(&scratch, GateMode::Pilot).expect("gate still evaluates");
    assert_eq!(report.verdict, Verdict::Blocked);
    assert!(report.summary.fail >= 1);
    let chaos_check = report
        .checks
        .iter()
        .find(|c| c.id == "stage2-chaos")
        .expect("chaos check present");
    assert_eq!(chaos_check.status, CheckStatus::Fail);

    let _ = fs::remove_dir_all(&scratch);
}

#[test]
fn missing_evidence_fails_closed() {
    let empty = std::env::temp_dir().join(format!(
        "lbm-release-gate-empty-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    fs::create_dir_all(&empty).expect("mkdir");
    assert!(evaluate(&empty, GateMode::Pilot).is_err());
    let _ = fs::remove_dir_all(&empty);
}
