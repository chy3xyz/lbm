//! Validation tests for the `stage3-rollout` evidence producer and checker.

use std::collections::BTreeMap;

use lbm_rollout::{
    CheckResult, EvidenceReference, Incident, KillSwitchDrill, OpenItem, REPORT_SCHEMA,
    REQUIRED_EVIDENCE_PATHS, REQUIRED_PHASES, RecordOptions, RolloutError, RolloutPhase,
    RolloutPhaseId, RolloutReport, SloMeasurements, TrafficCounts, VerificationCounts,
    check_report_file, evaluate_report, record_from_phases, validate_report, write_report,
};

fn hash(byte: char) -> String {
    byte.to_string().repeat(64)
}

fn commit() -> String {
    "a".repeat(40)
}

fn phase(id: RolloutPhaseId, start: &str, end: &str) -> RolloutPhase {
    let shadow = id == RolloutPhaseId::Shadow;
    RolloutPhase {
        phase: id,
        date_start_utc: start.to_string(),
        date_end_utc: end.to_string(),
        owner: "pilot operator".to_string(),
        pilot_lead_signoff: "pilot lead 2026-12-31".to_string(),
        security_owner_signoff: "security owner 2026-12-31".to_string(),
        policy_hash: hash('1'),
        policy_signer_id: "policy-signer-1".to_string(),
        evidence_signer_id: "evidence-signer-1".to_string(),
        broker_config_digest: hash('2'),
        traffic: TrafficCounts {
            candidates_captured: if shadow { 12_000 } else { 2_000 },
            candidates_verified: if shadow { 12_000 } else { 2_000 },
            candidates_accepted: if shadow { 11_000 } else { 1_900 },
            candidates_rejected: if shadow { 1_000 } else { 100 },
            executions: if shadow { 0 } else { 1_900 },
            distinct_agents_or_tasks: 8,
        },
        verification: VerificationCounts {
            rejections_by_code: BTreeMap::from([(
                "K1001".to_string(),
                if shadow { 1_000 } else { 100 },
            )]),
            shadow_false_positive_labels: 2,
            shadow_false_positive_rate_permille: 2,
        },
        slo: SloMeasurements {
            verification_p50_micros: 120,
            verification_p95_micros: 320,
            verification_p99_micros: 550,
            verification_max_micros: 900,
            verification_sample_size: 2_000,
            evidence_completeness_percent: 100,
            proof_turnaround_p99_micros: 4_000,
            proof_property_mix: vec!["safety".to_string(), "liveness".to_string()],
            capability_escapes: 0,
        },
        kill_switch_drill: if shadow {
            None
        } else {
            Some(KillSwitchDrill {
                date_utc: start.to_string(),
                action: "removed gate, flipped deny-all policy, restored previous pin".to_string(),
                time_to_stop_seconds: 42,
                time_to_restore_seconds: 90,
                authoriser: "kill-switch owner".to_string(),
                passed: true,
            })
        },
        rollback_events: Vec::new(),
        incidents: Vec::new(),
        open_items: Vec::new(),
    }
}

fn options() -> RecordOptions {
    RecordOptions {
        tag: "v0.1.1".to_string(),
        commit: commit(),
        policy_hash: hash('1'),
        policy_signer_id: "policy-signer-1".to_string(),
        evidence_signer_id: "evidence-signer-1".to_string(),
        broker_config_digest: hash('2'),
        proof_turnaround_budget_micros: 10_000,
        recorded_at_unix: Some(1_700_000_000),
        evidence_refs: REQUIRED_EVIDENCE_PATHS
            .iter()
            .map(|path| EvidenceReference {
                path: (*path).to_string(),
                sha256: hash('3'),
            })
            .collect(),
    }
}

fn full_phases() -> Vec<RolloutPhase> {
    vec![
        phase(RolloutPhaseId::Shadow, "2026-12-01", "2026-12-03"),
        phase(RolloutPhaseId::Canary, "2026-12-04", "2026-12-06"),
        phase(RolloutPhaseId::Ga10, "2026-12-07", "2026-12-09"),
        phase(RolloutPhaseId::Ga50, "2026-12-10", "2026-12-12"),
        phase(RolloutPhaseId::Ga100, "2026-12-13", "2026-12-15"),
    ]
}

fn eligible_report() -> RolloutReport {
    record_from_phases(full_phases(), &options()).expect("eligible report")
}

#[test]
fn complete_rollout_report_is_eligible_and_checks_clean() {
    let report = eligible_report();
    assert!(report.gate_eligible);
    assert!(validate_report(&report).is_ok());
    assert!(evaluate_report(&report).is_empty());
    let dir = std::env::temp_dir().join(format!(
        "lbm-rollout-ok-{}-{}",
        std::process::id(),
        REPORT_SCHEMA.len()
    ));
    std::fs::create_dir_all(&dir).expect("create temp dir");
    let path = dir.join("report.json");
    write_report(&path, &report).expect("write report");
    let result: CheckResult = check_report_file(&path).expect("check report");
    assert!(result.valid);
    assert!(result.gate_eligible);
    assert!(result.failures.is_empty());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn partial_rollout_is_well_formed_below_threshold() {
    let report = record_from_phases(
        vec![phase(RolloutPhaseId::Shadow, "2026-12-01", "2026-12-03")],
        &options(),
    )
    .expect("partial report");
    assert!(!report.gate_eligible);
    assert!(validate_report(&report).is_ok());
    assert!(
        evaluate_report(&report)
            .iter()
            .any(|f| f.contains("phases=1 of required 5"))
    );
}

#[test]
fn capability_escape_blocks_eligibility() {
    let mut report = eligible_report();
    report.phases[2].slo.capability_escapes = 1;
    report.gate_eligible = false;
    assert!(validate_report(&report).is_ok());
    assert!(
        evaluate_report(&report)
            .iter()
            .any(|f| f.contains("capability_escapes=1"))
    );
}

#[test]
fn incomplete_evidence_and_p99_breach_block_eligibility() {
    let mut report = eligible_report();
    report.phases[1].slo.verification_p99_micros = 1_000;
    report.phases[1].slo.verification_max_micros = 1_200;
    report.evidence_references.pop();
    report.gate_eligible = false;
    assert!(validate_report(&report).is_ok());
    let failures = evaluate_report(&report);
    assert!(
        failures
            .iter()
            .any(|f| f.contains("verification_p99_micros=1000"))
    );
    assert!(
        failures
            .iter()
            .any(|f| f.contains("missing companion evidence reference"))
    );
}

#[test]
fn missing_or_failed_kill_switch_drill_blocks_eligibility() {
    let mut report = eligible_report();
    report.phases[3].kill_switch_drill = None;
    report.phases[4]
        .kill_switch_drill
        .as_mut()
        .expect("drill")
        .passed = false;
    report.gate_eligible = false;
    assert!(validate_report(&report).is_ok());
    let failures = evaluate_report(&report);
    assert!(
        failures
            .iter()
            .any(|f| f.contains("kill-switch drill is missing"))
    );
    assert!(
        failures
            .iter()
            .any(|f| f.contains("kill-switch drill failed"))
    );
}

#[test]
fn incidents_rollbacks_and_open_items_block_eligibility() {
    let mut report = eligible_report();
    report.phases[0].incidents.push(Incident {
        id: "INC-1".to_string(),
        severity: "high".to_string(),
        status: "open".to_string(),
        link: "register/INC-1".to_string(),
    });
    report.phases[1]
        .rollback_events
        .push(lbm_rollout::RollbackEvent {
            timestamp_utc: "2026-12-04T09:00:00Z".to_string(),
            trigger: "SLO breach".to_string(),
            action: "deny-all pin".to_string(),
            resolved: false,
        });
    report.phases[2].open_items.push(OpenItem {
        description: "temporary deviation".to_string(),
        accepted_by: "pilot lead".to_string(),
        until_utc: "2026-12-31".to_string(),
    });
    report.gate_eligible = false;
    assert!(validate_report(&report).is_ok());
    let failures = evaluate_report(&report);
    assert!(failures.iter().any(|f| f.contains("incident(s)")));
    assert!(
        failures
            .iter()
            .any(|f| f.contains("unresolved rollback event"))
    );
    assert!(failures.iter().any(|f| f.contains("open item(s)")));
}

#[test]
fn tampering_gate_eligible_flag_fails_closed() {
    let mut report = eligible_report();
    report.phases[1].slo.capability_escapes = 1;
    // gate_eligible still claims true -> tamper detection
    assert!(validate_report(&report).is_err());
}

#[test]
fn policy_drift_and_bad_order_fail_closed() {
    let mut report = eligible_report();
    report.phases[2].policy_hash = hash('9');
    report.phases[3].date_start_utc = "2026-12-08".to_string();
    assert!(validate_report(&report).is_err());
}

#[test]
fn malformed_counts_and_schema_fail_closed() {
    let mut report = eligible_report();
    report.phases[0].traffic.candidates_rejected = 999;
    assert!(validate_report(&report).is_err());
    let mut report = eligible_report();
    report.schema = "lbm-rollout-report/9".to_string();
    assert!(validate_report(&report).is_err());
    let mut report = eligible_report();
    report.evidence_references[0].path = "../secret".to_string();
    assert!(validate_report(&report).is_err());
}

#[test]
fn record_rejects_empty_phases_and_invalid_options() {
    let mut bad = options();
    bad.commit = "ABC".to_string();
    assert!(matches!(
        record_from_phases(full_phases(), &bad),
        Err(RolloutError::InvalidInput(_))
    ));
    assert!(matches!(
        record_from_phases(Vec::new(), &options()),
        Err(RolloutError::InvalidInput(_))
    ));
}

#[test]
fn required_phase_order_and_evidence_paths_are_stable() {
    assert_eq!(
        REQUIRED_PHASES,
        ["shadow", "canary", "ga-10", "ga-50", "ga-100"]
    );
    assert_eq!(REQUIRED_EVIDENCE_PATHS.len(), 3);
}

#[test]
fn phase_records_deserialize_from_canonical_jsonl_names() {
    let phase = phase(RolloutPhaseId::Shadow, "2026-12-01", "2026-12-03");
    let text = serde_json::to_string(&phase).expect("serialize phase");
    assert!(text.contains("\"phase\":\"shadow\""), "serialized: {text}");
    let decoded: RolloutPhase = serde_json::from_str(&text).expect("decode phase");
    assert_eq!(decoded, phase);
    for (name, expected) in [
        ("canary", RolloutPhaseId::Canary),
        ("ga-10", RolloutPhaseId::Ga10),
        ("ga-50", RolloutPhaseId::Ga50),
        ("ga-100", RolloutPhaseId::Ga100),
    ] {
        let mut value = serde_json::to_value(&phase).expect("value");
        value["phase"] = serde_json::Value::String(name.to_string());
        let decoded: RolloutPhase = serde_json::from_value(value).expect("decode named phase");
        assert_eq!(decoded.phase, expected);
    }
}
