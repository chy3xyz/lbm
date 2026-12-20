//! CLI for the prompt-injection red-team corpus.

#![forbid(unsafe_code)]

use std::path::PathBuf;
use std::process::ExitCode;

use lbm_redteam::{CampaignOptions, DEFAULT_CASES, DEFAULT_SEED, run_campaign};

fn usage() {
    eprintln!(
        "Usage: lbm-redteam [options]\n\n\
         Options:\n\
           --cases N        Number of attack cases (default: {DEFAULT_CASES})\n\
           --seed N         PRNG seed, decimal or 0x hex (default: 0x{DEFAULT_SEED:08x})\n\
           --out DIR        Write corpus.jsonl and report.json into DIR\n\
           --corpus-limit N Write at most N corpus records (still runs all cases)\n\
           -h, --help       Show this help"
    );
}

fn parse_seed(value: &str) -> Result<u64, String> {
    if let Some(hex) = value.strip_prefix("0x") {
        u64::from_str_radix(hex, 16).map_err(|error| format!("bad hex seed: {error}"))
    } else {
        value
            .parse::<u64>()
            .map_err(|error| format!("bad decimal seed: {error}"))
    }
}

fn main() -> ExitCode {
    let mut options = CampaignOptions::default();
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "-h" | "--help" => {
                usage();
                return ExitCode::SUCCESS;
            }
            "--cases" => {
                let Some(value) = args.next() else {
                    eprintln!("--cases needs a value");
                    return ExitCode::FAILURE;
                };
                match value.parse::<usize>() {
                    Ok(count) if count > 0 => options.count = count,
                    _ => {
                        eprintln!("--cases must be a positive integer");
                        return ExitCode::FAILURE;
                    }
                }
            }
            "--seed" => {
                let Some(value) = args.next() else {
                    eprintln!("--seed needs a value");
                    return ExitCode::FAILURE;
                };
                match parse_seed(&value) {
                    Ok(seed) => options.seed = seed,
                    Err(error) => {
                        eprintln!("{error}");
                        return ExitCode::FAILURE;
                    }
                }
            }
            "--out" => {
                let Some(value) = args.next() else {
                    eprintln!("--out needs a value");
                    return ExitCode::FAILURE;
                };
                options.out_dir = Some(PathBuf::from(value));
            }
            "--corpus-limit" => {
                let Some(value) = args.next() else {
                    eprintln!("--corpus-limit needs a value");
                    return ExitCode::FAILURE;
                };
                match value.parse::<usize>() {
                    Ok(limit) => options.corpus_limit = Some(limit),
                    Err(error) => {
                        eprintln!("--corpus-limit must be an integer: {error}");
                        return ExitCode::FAILURE;
                    }
                }
            }
            other => {
                eprintln!("unknown option: {other}");
                usage();
                return ExitCode::FAILURE;
            }
        }
    }

    match run_campaign(&options) {
        Ok(report) => {
            println!(
                "red-team corpus: pass={} cases={} families={} rejected={} accepted={} benign_control={}",
                report.pass,
                report.cases,
                report.families,
                report.rejected,
                report.accepted,
                report.benign_control_accepted
            );
            for outcome in report.outcomes.iter().filter(|item| !item.pass) {
                eprintln!(
                    "FAIL {}: {} — {}",
                    outcome.id,
                    outcome.verdict,
                    outcome.failure.as_deref().unwrap_or("unknown")
                );
            }
            if report.pass {
                ExitCode::SUCCESS
            } else {
                ExitCode::FAILURE
            }
        }
        Err(error) => {
            eprintln!("red-team corpus failed: {error}");
            ExitCode::FAILURE
        }
    }
}
