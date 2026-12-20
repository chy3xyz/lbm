//! CLI for the aggregated release gate.

#![forbid(unsafe_code)]

use std::fs;
use std::path::PathBuf;
use std::process::ExitCode;

use lbm_release_gate::{GateMode, evaluate};

fn usage() {
    eprintln!(
        "Usage: lbm-release-gate [--root DIR] [--mode pilot|production] [--out DIR] [--json] [-h, --help]\n\n\
         Options:\n\
           --root DIR   Repository root holding the evidence (default: current directory)\n\
           --mode MODE  pilot (waivers accepted) or production (all checks required)\n\
           --out DIR    Write report.json into DIR\n\
           --json       Print the full report as JSON to stdout\n\
           -h, --help   Show this help"
    );
}

fn main() -> ExitCode {
    let mut root = PathBuf::from(".");
    let mut mode = GateMode::Pilot;
    let mut out_dir = None;
    let mut json = false;
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "-h" | "--help" => {
                usage();
                return ExitCode::SUCCESS;
            }
            "--json" => json = true,
            "--root" => {
                let Some(value) = args.next() else {
                    eprintln!("--root needs a directory");
                    return ExitCode::FAILURE;
                };
                root = PathBuf::from(value);
            }
            "--mode" => {
                let Some(value) = args.next() else {
                    eprintln!("--mode needs pilot or production");
                    return ExitCode::FAILURE;
                };
                mode = match value.as_str() {
                    "pilot" => GateMode::Pilot,
                    "production" => GateMode::Production,
                    other => {
                        eprintln!("unknown mode: {other}");
                        return ExitCode::FAILURE;
                    }
                };
            }
            "--out" => {
                let Some(value) = args.next() else {
                    eprintln!("--out needs a directory");
                    return ExitCode::FAILURE;
                };
                out_dir = Some(PathBuf::from(value));
            }
            other => {
                eprintln!("unknown option: {other}");
                usage();
                return ExitCode::FAILURE;
            }
        }
    }

    let report = match evaluate(&root, mode) {
        Ok(report) => report,
        Err(error) => {
            eprintln!("release gate evaluation failed: {error}");
            return ExitCode::FAILURE;
        }
    };

    if let Some(dir) = out_dir {
        if let Err(error) = fs::create_dir_all(&dir) {
            eprintln!("cannot create {}: {error}", dir.display());
            return ExitCode::FAILURE;
        }
        let path = dir.join("report.json");
        let text = serde_json::to_string_pretty(&report).unwrap_or_default();
        if let Err(error) = fs::write(&path, text) {
            eprintln!("cannot write {}: {error}", path.display());
            return ExitCode::FAILURE;
        }
    }

    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(&report).unwrap_or_default()
        );
    } else {
        println!(
            "release gate: mode={} verdict={} pass={} fail={} waived={} open={} digest={}",
            report.mode.as_str(),
            report.verdict.as_str(),
            report.summary.pass,
            report.summary.fail,
            report.summary.waived,
            report.summary.open,
            report.evidence_digest
        );
        for check in &report.checks {
            println!(
                "  [{:>10}] {:24} {}",
                check.status.as_str(),
                check.id,
                check.detail
            );
        }
    }

    if report.verdict == lbm_release_gate::Verdict::Ready {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}
