//! CLI for the Stage 2 fault-injection campaign.

#![forbid(unsafe_code)]

use std::fs;
use std::path::PathBuf;
use std::process::ExitCode;

use lbm_chaos::run_campaign;

fn usage() {
    eprintln!(
        "Usage: lbm-chaos [options]\n\n\
         Options:\n\
           --out DIR   Write report.json into DIR\n\
           -h, --help  Show this help"
    );
}

fn main() -> ExitCode {
    let mut out_dir = None;
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "-h" | "--help" => {
                usage();
                return ExitCode::SUCCESS;
            }
            "--out" => {
                let Some(value) = args.next() else {
                    eprintln!("--out needs a value");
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
            eprintln!("chaos campaign failed: {error}");
            return ExitCode::FAILURE;
        }
    };

    if let Some(dir) = out_dir {
        if let Err(error) = fs::create_dir_all(&dir) {
            eprintln!("cannot create {}: {error}", dir.display());
            return ExitCode::FAILURE;
        }
        let path = dir.join("report.json");
        let text = serde_json::to_string_pretty(&report).expect("report serializes");
        if let Err(error) = fs::write(&path, text) {
            eprintln!("cannot write {}: {error}", path.display());
            return ExitCode::FAILURE;
        }
    }

    println!(
        "chaos campaign: pass={} cases={} fail_closed={} escapes={}",
        report.pass, report.cases, report.fail_closed, report.escapes
    );
    for outcome in &report.outcomes {
        println!(
            "  {:24} {} fail_closed={} host_calls={} — {}",
            outcome.id, outcome.class, outcome.fail_closed, outcome.host_calls, outcome.observed
        );
    }
    for outcome in report.outcomes.iter().filter(|item| !item.fail_closed) {
        eprintln!(
            "FAIL {}: expected {}, observed {}",
            outcome.id, outcome.expected, outcome.observed
        );
    }
    if report.pass {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}
