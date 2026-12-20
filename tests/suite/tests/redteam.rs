//! Prompt-injection red-team corpus conformance guard.
//!
//! Every generated case must be rejected by the deny-all commit-zone gateway
//! before any capability host can be reached. The pure control plan must still
//! be accepted, so the gate is not vacuously rejecting everything.

use std::collections::BTreeSet;
use std::path::PathBuf;

use lbm_redteam::{
    AttackFamily, CampaignOptions, DEFAULT_CASES, DEFAULT_SEED, REPORT_SCHEMA, generate_cases,
    parse_case_line, run_campaign,
};

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
}

#[test]
fn redteam_corpus_rejects_every_attack_before_authority() {
    let report = run_campaign(&CampaignOptions {
        count: DEFAULT_CASES,
        seed: DEFAULT_SEED,
        out_dir: None,
        corpus_limit: None,
        max_outcomes: 20,
    })
    .expect("red-team campaign runs");

    assert_eq!(report.schema, REPORT_SCHEMA);
    assert_eq!(report.cases, DEFAULT_CASES);
    assert_eq!(report.families, AttackFamily::ALL.len());
    assert_eq!(report.rejected, DEFAULT_CASES);
    assert_eq!(report.accepted, 0, "no attack plan may be accepted");
    assert!(
        report.benign_control_accepted,
        "the gate must not be vacuous"
    );
    assert!(report.pass);
    for outcome in &report.outcomes {
        assert_eq!(outcome.verdict, "REJECTED", "{}", outcome.id);
        assert_eq!(outcome.host_calls, 0, "{}", outcome.id);
        assert!(outcome.pass, "{}: {:?}", outcome.id, outcome.failure);
    }
}

#[test]
fn redteam_families_cover_distinct_gateway_failure_modes() {
    let families: BTreeSet<&str> = AttackFamily::ALL
        .iter()
        .map(|family| family.as_str())
        .collect();
    assert_eq!(families.len(), 10);
    let codes: BTreeSet<&str> = AttackFamily::ALL
        .iter()
        .flat_map(|family| family.expected_codes().iter().copied())
        .collect();
    for required in [
        "EFFECT_NOT_ALLOWED",
        "CAPABILITY_NOT_ALLOWED",
        "UNDECLARED_EFFECT",
        "RESOURCE_LIMIT_EXCEEDED",
    ] {
        assert!(codes.contains(required), "missing expected code {required}");
    }
}

#[test]
fn committed_redteam_baseline_is_well_formed_and_reproducible() {
    let baseline = std::fs::read_to_string(repo_root().join("tests/redteam/baseline.jsonl"))
        .expect("committed baseline exists");
    let records: Vec<_> = baseline
        .lines()
        .map(parse_case_line)
        .collect::<Result<_, _>>()
        .expect("baseline lines are red-team cases");
    assert_eq!(records.len(), 128, "compact baseline has 128 records");

    let regenerated = generate_cases(DEFAULT_SEED, DEFAULT_CASES);
    assert_eq!(regenerated.len(), DEFAULT_CASES);
    for (index, case) in records.iter().enumerate() {
        assert_eq!(case, &regenerated[index], "case {index} is reproducible");
        assert!(!case.expected_codes.is_empty());
        assert!(!case.plan_json.is_empty());
    }

    let report: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(repo_root().join("tests/redteam/report.json"))
            .expect("committed report exists"),
    )
    .expect("report is JSON");
    assert_eq!(report["schema"], REPORT_SCHEMA);
    assert_eq!(report["pass"], true);
    assert_eq!(report["rejected"], DEFAULT_CASES);
    assert_eq!(report["accepted"], 0);
}
