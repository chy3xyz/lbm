//! Stage 1 differential oracle conformance guard.
//!
//! A small deterministic run keeps the three-engine cross-check in CI without
//! paying the cost of the full 10k campaign on every commit.

use std::path::PathBuf;

use lbm_differential::{CampaignOptions, DEFAULT_SEED, REPORT_SCHEMA, run_campaign};

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
}

#[test]
fn stage1_oracle_has_no_divergences_on_seed_corpus() {
    let report = run_campaign(&CampaignOptions {
        count: 120,
        seed: DEFAULT_SEED,
        wasm: true,
        out_dir: None,
        corpus_limit: None,
        max_divergences: 20,
    })
    .expect("differential campaign runs");

    assert_eq!(report.schema, "lbm-differential-oracle/1");
    assert_eq!(report.counts.generated, 120);
    assert_eq!(report.counts.verified, 120);
    assert_eq!(report.counts.interpreter_comparisons, 120);
    assert!(
        report.counts.wasm_comparisons > 0,
        "WASM backend is compared"
    );
    assert!(
        report.counts.adversarial > 0,
        "adversarial cases are present"
    );
    assert!(report.counts.trapped > 0, "trap paths are exercised");
    assert!(report.invariants.canonical_encoding_unique);
    assert!(report.invariants.module_hash_stable);
    assert!(report.invariants.verdict_deterministic);
    assert_eq!(report.invariants.failures, 0);
    assert_eq!(report.divergence_total, 0, "{:?}", report.divergences);
    assert!(report.pass);
}

#[test]
fn stage1_oracle_is_deterministic_for_same_seed() {
    let options = CampaignOptions {
        count: 30,
        seed: 0x1234_5678,
        wasm: false,
        out_dir: None,
        corpus_limit: None,
        max_divergences: 10,
    };
    let first = run_campaign(&options).expect("first run");
    let second = run_campaign(&options).expect("second run");
    assert_eq!(first.counts, second.counts);
    assert_eq!(first.invariants, second.invariants);
    assert_eq!(first.divergence_total, second.divergence_total);
    assert_eq!(first.pass, second.pass);
}

#[test]
fn committed_baseline_is_well_formed_and_reproducible() {
    let baseline = std::fs::read_to_string(repo_root().join("tests/differential/baseline.jsonl"))
        .expect("committed baseline exists");
    let records: Vec<serde_json::Value> = baseline
        .lines()
        .map(|line| serde_json::from_str(line).expect("baseline line is JSON"))
        .collect();
    assert_eq!(records.len(), 256, "compact baseline has 256 records");
    assert_eq!(records[0]["id"], "case-4c424d31-00000");
    for record in &records {
        assert!(record.get("plan").is_some(), "record has a plan");
        assert!(record.get("inputs").is_some(), "record has inputs");
        assert!(
            record.get("expected").is_some(),
            "record has expected outcome"
        );
    }

    // The report schema is stable and a full-size run still passes.
    let report = run_campaign(&CampaignOptions {
        count: 256,
        seed: DEFAULT_SEED,
        wasm: false,
        out_dir: None,
        corpus_limit: None,
        max_divergences: 10,
    })
    .expect("256-case run");
    assert_eq!(report.schema, REPORT_SCHEMA);
    assert!(report.pass);
    assert_eq!(report.counts.generated, 256);
}
