//! CLI for sanitized graded rollout evidence capture and validation.

#![forbid(unsafe_code)]

use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use lbm_rollout::{
    CHECK_RESULT_SCHEMA, CheckResult, EvidenceReference, RecordOptions, RolloutError, RolloutPhase,
    check_report_file, check_result_json, record_from_phases, report_json, sha256_file,
    write_report,
};

fn usage() {
    println!(
        "Sanitized graded rollout evidence (lbm-rollout-report/1)\n\n\
         Usage:\n\
         \x20 lbm-rollout record --records FILE.jsonl --tag TAG --commit SHA \\\n\
         \x20   --policy-hash HEX --policy-signer ID --evidence-signer ID \\\n\
         \x20   --broker-config-digest HEX|none --proof-budget-micros N \\\n\
         \x20   --evidence-ref PATH [--evidence-ref PATH ...] --out PATH [--recorded-at-unix N] [--json]\n\
         \x20 lbm-rollout check --report FILE [--json]\n\
         \x20 lbm-rollout --help\n\n\
         Commands:\n\
         \x20 record   Aggregate sanitized phase records into one lbm-rollout-report/1 report.\n\
         \x20          Companion evidence SHA-256 digests are computed from the referenced files.\n\
         \x20 check    Parse a report, validate all invariants and recompute gate eligibility.\n\n\
         Exit codes:\n\
         \x20 0  record: report written (inspect gate_eligible). check: report is structurally valid.\n\
         \x20 1  invalid input or invalid report.\n\n\
         See docs/guide/ROLLOUT.md and docs/operations/PILOT-ROLLOUT.md §6.2."
    );
}

fn fail(message: &str) -> ExitCode {
    eprintln!("lbm-rollout: {message}");
    ExitCode::FAILURE
}

fn fail_error(error: RolloutError) -> ExitCode {
    fail(&error.to_string())
}

fn next_value(args: &[String], index: &mut usize, option: &str) -> Result<String, String> {
    if *index < args.len() {
        let value = args[*index].clone();
        *index += 1;
        Ok(value)
    } else {
        Err(format!("{option} needs a value"))
    }
}

fn read_phases(path: &Path) -> Result<Vec<RolloutPhase>, RolloutError> {
    let text = fs::read_to_string(path).map_err(|source| RolloutError::File {
        path: path.to_path_buf(),
        source,
    })?;
    let mut phases = Vec::new();
    for (index, line) in text.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let phase: RolloutPhase = serde_json::from_str(trimmed).map_err(|error| {
            RolloutError::InvalidInput(format!(
                "{}:{}: invalid phase record: {error}",
                path.display(),
                index + 1
            ))
        })?;
        phases.push(phase);
    }
    Ok(phases)
}

fn run_record(args: &[String]) -> ExitCode {
    let mut records: Option<String> = None;
    let mut tag: Option<String> = None;
    let mut commit: Option<String> = None;
    let mut policy_hash: Option<String> = None;
    let mut policy_signer: Option<String> = None;
    let mut evidence_signer: Option<String> = None;
    let mut broker_config_digest: Option<String> = None;
    let mut proof_budget: Option<u64> = None;
    let mut evidence_refs: Vec<String> = Vec::new();
    let mut out: Option<String> = None;
    let mut recorded_at_unix: Option<u64> = None;
    let mut json = false;

    let mut index = 0;
    while index < args.len() {
        let arg = args[index].as_str();
        index += 1;
        let value = match arg {
            "-h" | "--help" => {
                usage();
                return ExitCode::SUCCESS;
            }
            "--records" => &mut records,
            "--tag" => &mut tag,
            "--commit" => &mut commit,
            "--policy-hash" => &mut policy_hash,
            "--policy-signer" => &mut policy_signer,
            "--evidence-signer" => &mut evidence_signer,
            "--broker-config-digest" => &mut broker_config_digest,
            "--out" => &mut out,
            other => {
                if other == "--json" {
                    json = true;
                    continue;
                }
                if other == "--evidence-ref" {
                    match next_value(args, &mut index, other) {
                        Ok(value) => evidence_refs.push(value),
                        Err(message) => return fail(&message),
                    }
                    continue;
                }
                if other == "--recorded-at-unix" {
                    match next_value(args, &mut index, other) {
                        Ok(value) => match value.parse::<u64>() {
                            Ok(parsed) => recorded_at_unix = Some(parsed),
                            Err(_) => {
                                return fail("--recorded-at-unix must be an unsigned integer");
                            }
                        },
                        Err(message) => return fail(&message),
                    }
                    continue;
                }
                if other == "--proof-budget-micros" {
                    match next_value(args, &mut index, other) {
                        Ok(value) => match value.parse::<u64>() {
                            Ok(parsed) => proof_budget = Some(parsed),
                            Err(_) => {
                                return fail("--proof-budget-micros must be an unsigned integer");
                            }
                        },
                        Err(message) => return fail(&message),
                    }
                    continue;
                }
                return fail(&format!("unknown record option: {other}"));
            }
        };
        match next_value(args, &mut index, arg) {
            Ok(parsed) => *value = Some(parsed),
            Err(message) => return fail(&message),
        }
    }

    let (
        Some(records),
        Some(tag),
        Some(commit),
        Some(policy_hash),
        Some(policy_signer),
        Some(evidence_signer),
        Some(broker_config_digest),
        Some(proof_budget),
        Some(out),
    ) = (
        records,
        tag,
        commit,
        policy_hash,
        policy_signer,
        evidence_signer,
        broker_config_digest,
        proof_budget,
        out,
    )
    else {
        return fail(
            "record requires --records --tag --commit --policy-hash --policy-signer \
             --evidence-signer --broker-config-digest --proof-budget-micros --out",
        );
    };
    if evidence_refs.is_empty() {
        return fail("record requires at least one --evidence-ref PATH");
    }

    let mut refs = Vec::new();
    for rel in &evidence_refs {
        let path = PathBuf::from(rel);
        let sha256 = match sha256_file(&path) {
            Ok(digest) => digest,
            Err(error) => return fail_error(error),
        };
        refs.push(EvidenceReference {
            path: rel.clone(),
            sha256,
        });
    }

    let phases = match read_phases(Path::new(&records)) {
        Ok(phases) => phases,
        Err(error) => return fail_error(error),
    };
    let options = RecordOptions {
        tag,
        commit,
        policy_hash,
        policy_signer_id: policy_signer,
        evidence_signer_id: evidence_signer,
        broker_config_digest,
        proof_turnaround_budget_micros: proof_budget,
        recorded_at_unix,
        evidence_refs: refs,
    };
    let report = match record_from_phases(phases, &options) {
        Ok(report) => report,
        Err(error) => return fail_error(error),
    };
    if let Err(error) = write_report(Path::new(&out), &report) {
        return fail_error(error);
    }
    if json {
        match report_json(&report) {
            Ok(text) => println!("{text}"),
            Err(error) => return fail_error(error),
        }
    } else {
        println!(
            "lbm-rollout: wrote {out} (phases={}, gate_eligible={})",
            report.phases.len(),
            report.gate_eligible
        );
    }
    ExitCode::SUCCESS
}

fn run_check(args: &[String]) -> ExitCode {
    let mut report: Option<String> = None;
    let mut json = false;
    let mut index = 0;
    while index < args.len() {
        let arg = args[index].as_str();
        index += 1;
        match arg {
            "-h" | "--help" => {
                usage();
                return ExitCode::SUCCESS;
            }
            "--report" => match next_value(args, &mut index, arg) {
                Ok(value) => report = Some(value),
                Err(message) => return fail(&message),
            },
            "--json" => json = true,
            other => return fail(&format!("unknown check option: {other}")),
        }
    }
    let Some(report) = report else {
        return fail("check requires --report FILE");
    };
    let result: CheckResult = match check_report_file(Path::new(&report)) {
        Ok(result) => result,
        Err(error) => {
            if json {
                let fallback = CheckResult {
                    schema: CHECK_RESULT_SCHEMA.to_string(),
                    report,
                    valid: false,
                    gate_eligible: false,
                    failures: vec![error.to_string()],
                };
                if let Ok(text) = check_result_json(&fallback) {
                    println!("{text}");
                }
            }
            return fail_error(error);
        }
    };
    if json {
        match check_result_json(&result) {
            Ok(text) => println!("{text}"),
            Err(error) => return fail_error(error),
        }
    } else {
        println!(
            "lbm-rollout check: valid={} gate_eligible={} failures={}",
            result.valid,
            result.gate_eligible,
            result.failures.len()
        );
        for failure in &result.failures {
            eprintln!("  - {failure}");
        }
    }
    if result.valid {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        Some("record") => run_record(&args[1..]),
        Some("check") => run_check(&args[1..]),
        Some("-h") | Some("--help") | None => {
            usage();
            ExitCode::SUCCESS
        }
        Some(other) => fail(&format!("unknown command: {other}")),
    }
}
