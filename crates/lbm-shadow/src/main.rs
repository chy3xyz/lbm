//! CLI for the shadow-mode verification gateway.
//!
//! `lbm-shadow run` consumes a JSONL corpus of untrusted `ProgramPlan`
//! candidates and emits one `lbm-shadow-report/1` report. It never executes a
//! module or calls a capability host. `lbm-shadow check` reloads an existing
//! report and re-validates its schema, invariants and gate-eligibility rule
//! from the raw counts (drift/tamper check).

#![forbid(unsafe_code)]

use std::fs;
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use lbm_shadow::{Report, ReportError, check_report_text, evaluate_corpus};
use serde_json::json;

const USAGE: &str = "\
Usage:
  lbm-shadow run --corpus FILE|- [--sanitized] [--out DIR] [--json]
  lbm-shadow check --report FILE | --dir DIR [--json]
  lbm-shadow --help

Commands:
  run      Verify every unique plan in a JSONL corpus (never executes; host calls = 0).
           --corpus FILE|-   Input JSONL records ('-' reads stdin)
           --sanitized       Operator declares the corpus was sanitized (recorded, not verifiable)
           --out DIR         Create DIR and write pretty report.json into it
           --json            Print the report JSON to stdout instead of a summary
  check    Validate an existing lbm-shadow-report/1 report (schema, invariants,
           gate_eligible recomputed from raw counts). Exit 0 if valid, 1 if invalid.
           --report FILE     Report JSON path
           --dir DIR         Read DIR/report.json
           --json            Print a JSON {valid, issues} result
  -h, --help                Show this help

Exit codes: 0 success / valid report, 1 invalid report, 2 CLI or I/O error.
The report is emitted with exit 0 whenever it is produced, even when it is not
gate eligible. See docs/guide/SHADOW-GATEWAY.md.";

fn usage_error(message: &str) -> ExitCode {
    eprintln!("{message}");
    eprintln!();
    eprintln!("{USAGE}");
    ExitCode::from(2)
}

fn read_corpus(path: &str) -> io::Result<String> {
    if path == "-" {
        let mut buffer = String::new();
        io::stdin().read_to_string(&mut buffer)?;
        Ok(buffer)
    } else {
        fs::read_to_string(path)
    }
}

fn write_report(dir: &Path, report: &Report) -> Result<PathBuf, String> {
    fs::create_dir_all(dir).map_err(|error| format!("cannot create {}: {error}", dir.display()))?;
    let text = report
        .to_json_pretty()
        .map_err(|error| format!("cannot serialize report: {error}"))?;
    let path = dir.join("report.json");
    fs::write(&path, text).map_err(|error| format!("cannot write {}: {error}", path.display()))?;
    Ok(path)
}

fn print_summary(report: &Report, written: Option<&Path>) {
    println!(
        "shadow report: schema={} mode={} provenance={:?} records={} unique={} accepted={} rejected={} malformed_records={} duplicates={} malformed_plans={}",
        report.schema,
        report.mode,
        report.provenance,
        report.records_total,
        report.unique_plans,
        report.accepted,
        report.rejected,
        report.malformed_records,
        report.duplicate_plans,
        report.malformed_plans
    );
    println!(
        "sources: captured_unique={} synthetic_unique={} sanitized={} gate_eligible={}",
        report.captured_unique_plans,
        report.synthetic_unique_plans,
        report.sanitized,
        report.gate_eligible
    );
    println!(
        "labels: labeled={} false_positives={} false_negatives={}",
        report.labeled, report.false_positives, report.false_negatives
    );
    println!(
        "isolation: executions={} host_calls={}",
        report.executions, report.host_calls
    );
    if report.rejection_codes.is_empty() {
        println!("rejection_codes: none");
    } else {
        let codes: Vec<String> = report
            .rejection_codes
            .iter()
            .map(|(code, count)| format!("{code}={count}"))
            .collect();
        println!("rejection_codes: {}", codes.join(" "));
    }
    println!(
        "latency_us: samples={} p50={} p99={} max={}",
        report.latency.samples, report.latency.p50_us, report.latency.p99_us, report.latency.max_us
    );
    match written {
        Some(path) => println!("report written to {}", path.display()),
        None => println!("report not written (no --out DIR)"),
    }
}

fn run_command(args: &[String]) -> ExitCode {
    let mut corpus: Option<String> = None;
    let mut sanitized = false;
    let mut out: Option<PathBuf> = None;
    let mut json = false;
    let mut index = 0usize;
    while index < args.len() {
        match args[index].as_str() {
            "-h" | "--help" => {
                println!("{USAGE}");
                return ExitCode::SUCCESS;
            }
            "--sanitized" => sanitized = true,
            "--json" => json = true,
            "--corpus" | "--out" => {
                let flag = args[index].as_str();
                index += 1;
                let Some(value) = args.get(index) else {
                    return usage_error(&format!("{flag} needs a value"));
                };
                if flag == "--corpus" {
                    if corpus.is_some() {
                        return usage_error("--corpus given more than once");
                    }
                    corpus = Some(value.clone());
                } else {
                    if out.is_some() {
                        return usage_error("--out given more than once");
                    }
                    out = Some(PathBuf::from(value));
                }
            }
            other => return usage_error(&format!("unknown argument for run: {other}")),
        }
        index += 1;
    }
    let Some(corpus) = corpus else {
        return usage_error("run requires --corpus FILE|-");
    };
    let input = match read_corpus(&corpus) {
        Ok(input) => input,
        Err(error) => {
            return usage_error(&format!("cannot read corpus '{corpus}': {error}"));
        }
    };
    let report = evaluate_corpus(&input, sanitized);
    let mut written: Option<PathBuf> = None;
    if let Some(dir) = &out {
        match write_report(dir, &report) {
            Ok(path) => written = Some(path),
            Err(error) => {
                eprintln!("{error}");
                return ExitCode::from(2);
            }
        }
    }
    if json {
        match report.to_json_pretty() {
            Ok(text) => print!("{text}"),
            Err(error) => {
                eprintln!("cannot serialize report: {error}");
                return ExitCode::from(2);
            }
        }
    } else {
        print_summary(&report, written.as_deref());
    }
    ExitCode::SUCCESS
}

fn check_command(args: &[String]) -> ExitCode {
    let mut report_path: Option<PathBuf> = None;
    let mut dir_path: Option<PathBuf> = None;
    let mut json = false;
    let mut index = 0usize;
    while index < args.len() {
        match args[index].as_str() {
            "-h" | "--help" => {
                println!("{USAGE}");
                return ExitCode::SUCCESS;
            }
            "--json" => json = true,
            "--report" | "--dir" => {
                let flag = args[index].as_str();
                index += 1;
                let Some(value) = args.get(index) else {
                    return usage_error(&format!("{flag} needs a value"));
                };
                if flag == "--report" {
                    if report_path.is_some() {
                        return usage_error("--report given more than once");
                    }
                    report_path = Some(PathBuf::from(value));
                } else {
                    if dir_path.is_some() {
                        return usage_error("--dir given more than once");
                    }
                    dir_path = Some(PathBuf::from(value));
                }
            }
            other => return usage_error(&format!("unknown argument for check: {other}")),
        }
        index += 1;
    }
    let path = match (report_path, dir_path) {
        (Some(path), None) => path,
        (None, Some(dir)) => dir.join("report.json"),
        (None, None) => return usage_error("check requires --report FILE or --dir DIR"),
        (Some(_), Some(_)) => {
            return usage_error("check accepts --report FILE or --dir DIR, not both");
        }
    };
    let text = match fs::read_to_string(&path) {
        Ok(text) => text,
        Err(error) => {
            eprintln!("cannot read report '{}': {error}", path.display());
            return ExitCode::from(2);
        }
    };
    match check_report_text(&text) {
        Ok(report) => {
            if json {
                println!(
                    "{}",
                    json!({
                        "valid": true,
                        "issues": [],
                        "schema": report.schema,
                        "gate_eligible": report.gate_eligible,
                    })
                );
            } else {
                println!(
                    "report valid: schema={} gate_eligible={} provenance={:?}",
                    report.schema, report.gate_eligible, report.provenance
                );
            }
            ExitCode::SUCCESS
        }
        Err(error) => {
            let issues: Vec<String> = match &error {
                ReportError::Invalid(issues) => issues.clone(),
                ReportError::Json(parse_error) => vec![parse_error.to_string()],
            };
            if json {
                println!(
                    "{}",
                    json!({
                        "valid": false,
                        "issues": issues,
                    })
                );
            } else {
                eprintln!("report invalid: {}", path.display());
                for issue in &issues {
                    eprintln!("  - {issue}");
                }
            }
            ExitCode::from(1)
        }
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let Some((first, rest)) = args.split_first() else {
        return usage_error("missing command");
    };
    match first.as_str() {
        "-h" | "--help" | "help" => {
            println!("{USAGE}");
            ExitCode::SUCCESS
        }
        "run" => run_command(rest),
        "check" => check_command(rest),
        other => usage_error(&format!("unknown command: {other}")),
    }
}
