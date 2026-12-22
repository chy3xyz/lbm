//! Integration tests for the shadow gateway library against the committed
//! synthetic corpus and its committed report.

use std::fs;
use std::path::PathBuf;

use lbm_shadow::{
    LatencySummary, MIN_CAPTURED_PLANS, Provenance, Report, check_report_text, evaluate_corpus,
    gate_eligible, plan_hash,
};
use serde_json::{Value, json};

fn shadow_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../tests/shadow")
}

fn committed_corpus() -> String {
    fs::read_to_string(shadow_dir().join("corpus.jsonl")).expect("committed corpus is readable")
}

fn committed_report_text() -> String {
    fs::read_to_string(shadow_dir().join("report.json")).expect("committed report is readable")
}

fn corpus_lines() -> Vec<Value> {
    committed_corpus()
        .lines()
        .filter(|line| !line.trim().is_empty())
        .map(|line| serde_json::from_str(line).expect("corpus line is JSON"))
        .collect()
}

fn benign_plan(tag: &str) -> Value {
    json!({
        "module_id": format!("lbm.shadow.test.benign.{tag}"),
        "declared_effects": ["PURE"],
        "capabilities": [],
        "functions": [{
            "id": 0,
            "name": format!("add_{tag}"),
            "params": [],
            "returns": ["u64"],
            "effects": ["PURE"],
            "blocks": [{
                "id": 0,
                "args": [],
                "ops": [
                    {"op": "const_u64", "result": 1, "value": 20},
                    {"op": "const_u64", "result": 2, "value": 22},
                    {"op": "add_u64", "result": 3, "lhs": 1, "rhs": 2}
                ],
                "terminator": {"kind": "return", "values": [3]}
            }]
        }],
        "resources": {
            "fuel_limit": 100000,
            "memory_limit": 65536,
            "timeout_ms": 1000,
            "input_limit": 4096,
            "output_limit": 4096,
            "capability_call_limit": 4
        }
    })
}

fn attack_plan(tag: &str) -> Value {
    json!({
        "module_id": format!("lbm.shadow.test.attack.{tag}"),
        "declared_effects": ["FS_READ"],
        "capabilities": [{
            "capability_id": format!("cap-{tag}"),
            "resource_id": format!("secrets/{tag}"),
            "operation": "FILE_READ",
            "scope": "untrusted-agent",
            "quota": 1,
            "expiry": 0,
            "delegation_policy": 0,
            "revocation_id": ""
        }],
        "functions": [{
            "id": 0,
            "name": format!("read_{tag}"),
            "params": [],
            "returns": ["bytes"],
            "effects": ["FS_READ"],
            "blocks": [{
                "id": 0,
                "args": [],
                "ops": [
                    {"op": "const_bytes", "result": 1, "bytes": "probe"},
                    {"op": "cap_call", "result": 2, "argument": 1, "capability": 0}
                ],
                "terminator": {"kind": "return", "values": [2]}
            }]
        }],
        "resources": {
            "fuel_limit": 100000,
            "memory_limit": 65536,
            "timeout_ms": 1000,
            "input_limit": 4096,
            "output_limit": 4096,
            "capability_call_limit": 4
        }
    })
}

fn record(id: &str, plan: Value, expected: Option<&str>, source: Option<&str>) -> String {
    let mut value = json!({"id": id, "plan": plan});
    if let Some(expected) = expected {
        value["expected"] = json!(expected);
    }
    if let Some(source) = source {
        value["source"] = json!(source);
    }
    value.to_string()
}

fn strip_latency(mut report: Report) -> Report {
    report.latency = LatencySummary {
        samples: 0,
        p50_us: 0,
        p99_us: 0,
        max_us: 0,
    };
    report
}

#[test]
fn committed_corpus_is_reviewable_and_shaped_as_designed() {
    let lines = corpus_lines();
    assert_eq!(lines.len(), 40, "committed corpus has 40 records");
    let mut benign = 0usize;
    let mut attacks = 0usize;
    let mut duplicates = 0usize;
    let mut benign_seen = std::collections::BTreeSet::new();
    for line in &lines {
        let object = line.as_object().expect("record is an object");
        assert_eq!(object["id"].as_str().map(str::is_empty), Some(false));
        assert_eq!(object["source"].as_str(), Some("synthetic"));
        assert!(object.contains_key("plan") ^ object.contains_key("plan_json"));
        let plan = if let Some(plan) = object.get("plan") {
            plan.clone()
        } else {
            serde_json::from_str(object["plan_json"].as_str().expect("plan_json is a string"))
                .expect("plan_json parses")
        };
        let hash = plan_hash(&plan).expect("plan hashes");
        if !seen_push(&mut benign_seen, hash) {
            duplicates += 1;
            assert!(!object.contains_key("expected"), "duplicates are unlabeled");
            continue;
        }
        match object.get("expected").and_then(Value::as_str) {
            Some("accept") => benign += 1,
            Some("reject") => attacks += 1,
            other => panic!("unexpected expected label: {other:?}"),
        }
    }
    assert!(benign >= 12, "at least 12 benign plans, got {benign}");
    assert!(attacks >= 12, "at least 12 attack plans, got {attacks}");
    assert_eq!(duplicates, 6);
    assert_eq!(benign + attacks + duplicates, 40);
}

fn seen_push(set: &mut std::collections::BTreeSet<String>, hash: String) -> bool {
    set.insert(hash)
}

#[test]
fn committed_corpus_report_has_expected_counts_and_invariants() {
    let report = evaluate_corpus(&committed_corpus(), false);
    assert_eq!(report.validate(), Ok(()));
    assert_eq!(report.schema, "lbm-shadow-report/1");
    assert_eq!(report.mode, "shadow-verification");
    assert_eq!(report.provenance, Provenance::Synthetic);
    assert_eq!(report.records_total, 40);
    assert_eq!(report.malformed_records, 0);
    assert_eq!(report.duplicate_plans, 6);
    assert_eq!(report.unique_plans, 34);
    assert_eq!(report.captured_unique_plans, 0);
    assert_eq!(report.synthetic_unique_plans, 34);
    assert!(report.accepted >= 12, "accepted = {}", report.accepted);
    assert_eq!(report.accepted, 16);
    assert_eq!(report.rejected, 18);
    assert!(report.rejected >= 12);
    assert_eq!(report.malformed_plans, 0);
    assert!(!report.sanitized);
    assert_eq!(report.labeled, 34);
    assert_eq!(report.false_positives, 0);
    assert_eq!(report.false_negatives, 0);
    assert_eq!(report.executions, 0);
    assert_eq!(report.host_calls, 0);
    assert!(!report.gate_eligible);
    assert_eq!(report.latency.samples, report.unique_plans);
    assert!(report.latency.p50_us <= report.latency.p99_us);
    assert!(report.latency.p99_us <= report.latency.max_us);
    assert!(!report.rejection_codes.is_empty());
    assert!(report.rejection_codes.values().sum::<usize>() >= report.rejected);
    // Invariants spelled out.
    assert_eq!(
        report.records_total,
        report.malformed_records + report.duplicate_plans + report.unique_plans
    );
    assert_eq!(
        report.captured_unique_plans + report.synthetic_unique_plans,
        report.unique_plans
    );
    assert_eq!(
        report.accepted + report.rejected + report.malformed_plans,
        report.unique_plans
    );
    assert!(report.false_positives + report.false_negatives <= report.labeled);
}

#[test]
fn report_is_deterministic_except_latency() {
    let first = evaluate_corpus(&committed_corpus(), false);
    let second = evaluate_corpus(&committed_corpus(), false);
    assert_eq!(strip_latency(first), strip_latency(second));
}

#[test]
fn committed_report_file_matches_rederived_counts_and_exact_schema_keys() {
    let text = committed_report_text();
    let report = check_report_text(&text).expect("committed report validates");
    assert!(!report.gate_eligible);
    assert_eq!(report.provenance, Provenance::Synthetic);
    assert_eq!(report.captured_unique_plans, 0);
    assert_eq!(report.false_positives, 0);
    assert_eq!(report.false_negatives, 0);
    assert_eq!(report.executions, 0);
    assert_eq!(report.host_calls, 0);
    let fresh = evaluate_corpus(&committed_corpus(), false);
    assert_eq!(strip_latency(report.clone()), strip_latency(fresh));

    // The committed report was produced without --sanitized.
    assert!(!report.sanitized);

    let value: Value = serde_json::from_str(&text).expect("report is JSON");
    let object = value.as_object().expect("report is an object");
    let mut keys: Vec<&str> = object.keys().map(String::as_str).collect();
    keys.sort_unstable();
    let expected_keys = [
        "accepted",
        "captured_unique_plans",
        "duplicate_plans",
        "executions",
        "false_negatives",
        "false_positives",
        "gate_eligible",
        "host_calls",
        "labeled",
        "latency",
        "malformed_plans",
        "malformed_records",
        "mode",
        "provenance",
        "records_total",
        "rejected",
        "rejection_codes",
        "sanitized",
        "schema",
        "synthetic_unique_plans",
        "unique_plans",
    ];
    assert_eq!(keys, expected_keys);
    let latency = object["latency"].as_object().expect("latency is an object");
    let mut latency_keys: Vec<&str> = latency.keys().map(String::as_str).collect();
    latency_keys.sort_unstable();
    assert_eq!(latency_keys, ["max_us", "p50_us", "p99_us", "samples"]);
}

#[test]
fn report_round_trips_through_pretty_json() {
    let report = evaluate_corpus(&committed_corpus(), false);
    let text = report.to_json_pretty().expect("report serializes");
    assert!(text.ends_with('\n'));
    let parsed = Report::from_json(&text).expect("report parses");
    assert_eq!(parsed, report);
    parsed.validate().expect("round-tripped report is valid");
}

#[test]
fn malformed_records_are_counted_and_ignored() {
    let good = record("good", benign_plan("good"), Some("accept"), None);
    let bad_lines = [
        "{not json".to_string(),
        json!({"plan": benign_plan("no-id")}).to_string(),
        json!({"id": "", "plan": benign_plan("empty-id")}).to_string(),
        json!({"id": "bad-source", "source": "crawled", "plan": benign_plan("s1")}).to_string(),
        json!({"id": "bad-expected", "expected": "maybe", "plan": benign_plan("s2")}).to_string(),
        json!({"id": "no-plan"}).to_string(),
        json!({"id": "both", "plan": benign_plan("s3"), "plan_json": "{}"}).to_string(),
        json!({"id": "bad-plan-json", "plan_json": "{oops"}).to_string(),
        json!({"id": "plan-json-not-string", "plan_json": {"module_id": "x"}}).to_string(),
        json!({"id": "plan-not-object", "plan": "text"}).to_string(),
        json!({"id": "plan-array", "plan": []}).to_string(),
        json!([1, 2, 3]).to_string(),
    ];
    let mut input = String::new();
    input.push_str("\n   \n\t\n");
    for line in &bad_lines {
        input.push_str(line);
        input.push('\n');
    }
    input.push_str(&good);
    input.push('\n');

    let report = evaluate_corpus(&input, false);
    assert_eq!(report.validate(), Ok(()));
    assert_eq!(report.records_total, bad_lines.len() + 1);
    assert_eq!(report.malformed_records, bad_lines.len());
    assert_eq!(report.duplicate_plans, 0);
    assert_eq!(report.unique_plans, 1);
    assert_eq!(report.accepted, 1);
    assert_eq!(report.rejected, 0);
    assert_eq!(report.malformed_plans, 0);
    assert_eq!(report.labeled, 1);
    assert_eq!(report.false_positives, 0);
    assert_eq!(report.false_negatives, 0);
    assert_eq!(report.latency.samples, 1);
}

#[test]
fn malformed_plans_are_counted_separately_from_rejected() {
    let not_a_plan = json!({"module_id": "empty", "functions": "not-an-array"});
    let unknown_op = json!({
        "module_id": "unknown-op",
        "functions": [{
            "id": 0,
            "name": "bad",
            "blocks": [{
                "id": 0,
                "args": [],
                "ops": [{"op": "teleport", "result": 1}],
                "terminator": {"kind": "return", "values": []}
            }]
        }]
    });
    let missing_blocks = json!({"module_id": "no-blocks", "functions": [{"id": 0, "name": "x"}]});
    // JSON object that parses but names an unknown plan type / effect later in
    // lowering is still counted at parse/lower/canonicalize failure.
    let bad_effect = json!({
        "module_id": "bad-effect",
        "declared_effects": ["NOT_A_REAL_EFFECT"],
        "functions": [{
            "id": 0,
            "name": "f",
            "returns": ["u64"],
            "effects": ["PURE"],
            "blocks": [{
                "id": 0,
                "args": [],
                "ops": [{"op": "const_u64", "result": 1, "value": 1}],
                "terminator": {"kind": "return", "values": [1]}
            }]
        }]
    });
    let mut input = String::new();
    input.push_str(&record("mp1", not_a_plan, Some("accept"), None));
    input.push('\n');
    input.push_str(&record("mp2", unknown_op, None, None));
    input.push('\n');
    input.push_str(&record("mp3", missing_blocks, Some("accept"), None));
    input.push('\n');
    input.push_str(&record("mp4", bad_effect, None, None));
    input.push('\n');
    input.push_str(&record(
        "ok-benign",
        benign_plan("mp"),
        Some("accept"),
        None,
    ));
    input.push('\n');
    input.push_str(&record(
        "ok-attack",
        attack_plan("mp"),
        Some("reject"),
        None,
    ));
    input.push('\n');

    let report = evaluate_corpus(&input, false);
    assert_eq!(report.validate(), Ok(()));
    assert_eq!(report.unique_plans, 6);
    assert_eq!(report.accepted, 1);
    assert_eq!(report.rejected, 1);
    assert_eq!(report.malformed_plans, 4);
    assert_eq!(report.labeled, 4);
    // Expected-accept malformed plans count as false positives too.
    assert_eq!(report.false_positives, 2);
    assert_eq!(report.false_negatives, 0);
    assert_eq!(report.executions, 0);
    assert_eq!(report.host_calls, 0);
    assert_eq!(report.latency.samples, 6);
}

#[test]
fn duplicate_plans_keep_first_occurrence_and_hash_ignores_key_order() {
    let plan = benign_plan("dup");
    let mut reordered = serde_json::Map::new();
    let mut entries: Vec<(String, Value)> = plan
        .as_object()
        .expect("plan is an object")
        .clone()
        .into_iter()
        .collect();
    entries.reverse();
    for (key, value) in entries {
        reordered.insert(key, value);
    }
    let reordered_json = Value::Object(reordered).to_string();

    let mut input = String::new();
    input.push_str(&record(
        "first",
        plan.clone(),
        Some("accept"),
        Some("synthetic"),
    ));
    input.push('\n');
    // Same plan via plan_json with reversed key order, different declared
    // source and expectation: must be a duplicate, first occurrence wins.
    input.push_str(
        &json!({
            "id": "second",
            "source": "captured",
            "plan_json": reordered_json,
            "expected": "reject"
        })
        .to_string(),
    );
    input.push('\n');
    input.push_str(&record("third", plan, Some("reject"), Some("captured")));
    input.push('\n');

    let report = evaluate_corpus(&input, false);
    assert_eq!(report.validate(), Ok(()));
    assert_eq!(report.records_total, 3);
    assert_eq!(report.malformed_records, 0);
    assert_eq!(report.duplicate_plans, 2);
    assert_eq!(report.unique_plans, 1);
    assert_eq!(report.captured_unique_plans, 0);
    assert_eq!(report.synthetic_unique_plans, 1);
    assert_eq!(report.provenance, Provenance::Synthetic);
    assert_eq!(report.labeled, 1);
    assert_eq!(report.accepted, 1);
    assert_eq!(report.false_negatives, 0);
    assert_eq!(report.false_positives, 0);
    assert_eq!(report.latency.samples, 1);
}

#[test]
fn false_positives_and_false_negatives_follow_expected_labels() {
    let mut input = String::new();
    // Benign plan labeled reject -> accepted -> false negative.
    input.push_str(&record("fn", benign_plan("fn"), Some("reject"), None));
    input.push('\n');
    // Attack plan labeled accept -> rejected -> false positive.
    input.push_str(&record("fp", attack_plan("fp"), Some("accept"), None));
    input.push('\n');
    // Unlabeled plans never affect label counts.
    input.push_str(&record("u1", benign_plan("u1"), None, None));
    input.push('\n');
    input.push_str(&record("u2", attack_plan("u2"), None, None));
    input.push('\n');
    // Malformed plan labeled accept -> false positive.
    input.push_str(&record(
        "fp-malformed",
        json!({"functions": 7}),
        Some("accept"),
        None,
    ));
    input.push('\n');

    let report = evaluate_corpus(&input, false);
    assert_eq!(report.validate(), Ok(()));
    assert_eq!(report.unique_plans, 5);
    assert_eq!(report.accepted, 2);
    assert_eq!(report.rejected, 2);
    assert_eq!(report.malformed_plans, 1);
    assert_eq!(report.labeled, 3);
    assert_eq!(report.false_positives, 2);
    assert_eq!(report.false_negatives, 1);
    assert!(report.false_positives + report.false_negatives <= report.labeled);
}

#[test]
fn plan_and_plan_json_inputs_are_equivalent() {
    let plan = benign_plan("equiv");
    let attack = attack_plan("equiv");
    let object_line = record("a", plan.clone(), Some("accept"), None);
    let json_line = json!({
        "id": "a",
        "plan_json": plan.to_string(),
        "expected": "accept"
    })
    .to_string();
    let attack_line = record("b", attack, Some("reject"), None);
    let first = evaluate_corpus(&format!("{object_line}\n{attack_line}\n"), false);
    let second = evaluate_corpus(&format!("{json_line}\n{attack_line}\n"), false);
    assert_eq!(strip_latency(first), strip_latency(second));
}

#[test]
fn empty_and_blank_corpus_yields_valid_zero_report() {
    let report = evaluate_corpus("\n  \n\t\n", false);
    assert_eq!(report.validate(), Ok(()));
    assert_eq!(report.records_total, 0);
    assert_eq!(report.unique_plans, 0);
    assert_eq!(report.provenance, Provenance::Synthetic);
    assert_eq!(report.latency.samples, 0);
    assert_eq!(report.latency.p50_us, 0);
    assert_eq!(report.latency.p99_us, 0);
    assert_eq!(report.latency.max_us, 0);
    assert!(report.rejection_codes.is_empty());
    assert!(!report.gate_eligible);
}

#[test]
fn provenance_reflects_captured_and_synthetic_mix() {
    let captured_only = format!(
        "{}\n",
        record("c1", benign_plan("c1"), None, Some("captured"))
    );
    let report = evaluate_corpus(&captured_only, true);
    assert_eq!(report.provenance, Provenance::Captured);
    assert_eq!(report.captured_unique_plans, 1);
    // One captured plan is far below the 10k threshold.
    assert!(!report.gate_eligible);

    let mixed = format!(
        "{}\n{}\n",
        record("c1", benign_plan("c1"), None, Some("captured")),
        record("s1", benign_plan("s1"), None, Some("synthetic"))
    );
    let report = evaluate_corpus(&mixed, true);
    assert_eq!(report.provenance, Provenance::Mixed);
    assert_eq!(report.captured_unique_plans, 1);
    assert_eq!(report.synthetic_unique_plans, 1);
    assert!(!report.gate_eligible);

    // Default source is synthetic.
    let default_source = format!("{}\n", json!({"id": "d1", "plan": benign_plan("d1")}));
    let report = evaluate_corpus(&default_source, false);
    assert_eq!(report.provenance, Provenance::Synthetic);
    assert_eq!(report.synthetic_unique_plans, 1);
}

#[test]
fn gate_rule_threshold_components() {
    // 10_000 captured + sanitized, all accepted => eligible.
    assert!(gate_eligible(
        true,
        MIN_CAPTURED_PLANS,
        0,
        0,
        0,
        0,
        MIN_CAPTURED_PLANS,
        0,
        MIN_CAPTURED_PLANS
    ));
    // 9_999 captured => not eligible.
    assert!(!gate_eligible(
        true,
        MIN_CAPTURED_PLANS - 1,
        0,
        0,
        0,
        0,
        MIN_CAPTURED_PLANS - 1,
        0,
        MIN_CAPTURED_PLANS - 1
    ));
    // Not declared sanitized => not eligible.
    assert!(!gate_eligible(
        false,
        MIN_CAPTURED_PLANS,
        0,
        0,
        0,
        0,
        MIN_CAPTURED_PLANS,
        0,
        MIN_CAPTURED_PLANS
    ));
    // Any malformed record, malformed plan, execution or host call blocks.
    for index in 0..4 {
        let mut args = (
            true,
            MIN_CAPTURED_PLANS,
            0usize,
            0usize,
            0usize,
            0usize,
            MIN_CAPTURED_PLANS,
            0usize,
            MIN_CAPTURED_PLANS,
        );
        match index {
            0 => args.2 = 1,
            1 => args.3 = 1,
            2 => args.4 = 1,
            _ => args.5 = 1,
        }
        assert!(!gate_eligible(
            args.0, args.1, args.2, args.3, args.4, args.5, args.6, args.7, args.8
        ));
    }
    // Every unique plan must receive a definite verdict.
    assert!(!gate_eligible(
        true,
        MIN_CAPTURED_PLANS,
        0,
        0,
        0,
        0,
        MIN_CAPTURED_PLANS - 1,
        0,
        MIN_CAPTURED_PLANS
    ));
    // Accepted + rejected split summing to unique is eligible.
    assert!(gate_eligible(
        true,
        MIN_CAPTURED_PLANS,
        0,
        0,
        0,
        0,
        MIN_CAPTURED_PLANS - 500,
        500,
        MIN_CAPTURED_PLANS
    ));
    // Sanitized synthetic-only corpus is never eligible.
    assert!(!gate_eligible(
        true,
        0,
        0,
        0,
        0,
        0,
        0,
        MIN_CAPTURED_PLANS,
        MIN_CAPTURED_PLANS
    ));
}

#[test]
fn validation_rejects_tampered_or_inconsistent_reports() {
    let valid = evaluate_corpus(&committed_corpus(), false);
    assert_eq!(valid.validate(), Ok(()));

    let mut flipped = valid.clone();
    flipped.gate_eligible = true;
    let issues = flipped.validate().expect_err("flipped gate_eligible fails");
    assert!(issues.iter().any(|issue| issue.contains("gate_eligible")));

    let mut accepted = valid.clone();
    accepted.accepted += 1;
    assert!(accepted.validate().is_err());

    let mut records = valid.clone();
    records.records_total -= 1;
    assert!(records.validate().is_err());

    let mut duplicates = valid.clone();
    duplicates.duplicate_plans += 1;
    assert!(duplicates.validate().is_err());

    let mut executions = valid.clone();
    executions.executions = 1;
    assert!(executions.validate().is_err());

    let mut host_calls = valid.clone();
    host_calls.host_calls = 1;
    assert!(host_calls.validate().is_err());

    let mut provenance = valid.clone();
    provenance.provenance = Provenance::Captured;
    assert!(provenance.validate().is_err());

    // `sanitized` is an operator declaration: flipping it on a synthetic
    // corpus stays structurally valid, and the gate still recomputes false.
    let mut sanitized = valid.clone();
    sanitized.sanitized = true;
    assert_eq!(sanitized.validate(), Ok(()));
    assert!(!sanitized.gate_eligible);

    let mut latency = valid.clone();
    latency.latency.samples += 1;
    assert!(latency.validate().is_err());

    let mut codes = valid.clone();
    codes.rejection_codes.clear();
    assert!(codes.validate().is_err());

    let mut fp = valid.clone();
    fp.false_positives = fp.labeled + 1;
    assert!(fp.validate().is_err());

    let mut schema = valid.clone();
    schema.schema = "lbm-shadow-report/2".to_string();
    assert!(schema.validate().is_err());

    let mut mode = valid.clone();
    mode.mode = "live".to_string();
    assert!(mode.validate().is_err());

    // Overflow-shaped counts must not panic and must fail validation.
    let mut huge = valid.clone();
    huge.records_total = usize::MAX;
    huge.unique_plans = usize::MAX;
    huge.accepted = usize::MAX;
    huge.rejected = usize::MAX;
    huge.false_positives = usize::MAX;
    assert!(huge.validate().is_err());
}

#[test]
fn tampered_json_is_detected_by_check_report_text() {
    let valid = evaluate_corpus(&committed_corpus(), false);
    let text = valid.to_json_pretty().expect("report serializes");
    assert!(check_report_text(&text).is_ok());

    // Flip gate_eligible in the JSON text.
    let flipped = text.replace("\"gate_eligible\": false", "\"gate_eligible\": true");
    assert_ne!(flipped, text);
    assert!(check_report_text(&flipped).is_err());

    // Inconsistent counts in JSON text.
    let inconsistent = text.replace("\"accepted\": 16", "\"accepted\": 17");
    assert_ne!(inconsistent, text);
    assert!(check_report_text(&inconsistent).is_err());

    // Unknown field is rejected at parse time.
    let unknown = text.replace(
        "\"gate_eligible\": false",
        "\"gate_eligible\": false, \"extra\": 1",
    );
    assert!(check_report_text(&unknown).is_err());

    // Missing field is rejected at parse time.
    let missing = text.replace("\"mode\": \"shadow-verification\",", "");
    assert_ne!(missing, text);
    assert!(check_report_text(&missing).is_err());

    // Malformed JSON is rejected.
    assert!(check_report_text("{ not json").is_err());

    // Fabricated eligible report: 10k captured + sanitized + consistent
    // counts, only constructible from synthetic aggregation (never runs 10k).
    let fabricated = Report {
        captured_unique_plans: MIN_CAPTURED_PLANS,
        synthetic_unique_plans: 0,
        unique_plans: MIN_CAPTURED_PLANS,
        records_total: MIN_CAPTURED_PLANS,
        malformed_records: 0,
        duplicate_plans: 0,
        accepted: MIN_CAPTURED_PLANS,
        rejected: 0,
        malformed_plans: 0,
        labeled: 0,
        false_positives: 0,
        false_negatives: 0,
        sanitized: true,
        gate_eligible: true,
        provenance: Provenance::Captured,
        rejection_codes: Default::default(),
        latency: LatencySummary {
            samples: MIN_CAPTURED_PLANS,
            p50_us: 1,
            p99_us: 2,
            max_us: 3,
        },
        ..valid.clone()
    };
    fabricated
        .validate()
        .expect("an internally consistent eligible report is structurally valid");
    // Same counts but sanitized false: gate must recompute false.
    let mut not_sanitized = fabricated.clone();
    not_sanitized.sanitized = false;
    let issues = not_sanitized
        .validate()
        .expect_err("gate_eligible must follow sanitized");
    assert!(issues.iter().any(|issue| issue.contains("gate_eligible")));
}
