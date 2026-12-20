//! CLI for the Stage 3 local SLO baseline.

#![forbid(unsafe_code)]

use std::fs;
use std::path::PathBuf;
use std::process::ExitCode;

use lbm_slo::run_campaign;

fn usage() {
    eprintln!(
        "Usage: lbm-slo [--out DIR] [--json] [-h, --help]\n\n\
         Options:\n\
           --out DIR   Write report.json into DIR\n\
           --json      Print the full report as JSON to stdout\n\
           -h, --help  Show this help"
    );
}

fn main() -> ExitCode {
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

    let report = match run_campaign() {
        Ok(report) => report,
        Err(error) => {
            eprintln!("SLO baseline failed: {error}");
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
            "slo baseline: pass={} profile={} modules={} verify_p99_ns={} proof_p99_ns={}",
            report.pass,
            report.profile,
            report.corpus_modules,
            report.latency.verify.p99_ns,
            report.latency.proof_static.p99_ns
        );
        for slo in &report.slos {
            println!(
                "  {:28} {} {:>12} / target {:>12} {}",
                slo.name,
                if slo.pass { "PASS" } else { "FAIL" },
                slo.observed,
                slo.target,
                slo.unit
            );
        }
    }
    if report.pass {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}
