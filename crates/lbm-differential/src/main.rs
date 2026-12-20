//! CLI for the Stage 1 differential oracle.

#![forbid(unsafe_code)]

use std::path::PathBuf;
use std::process::ExitCode;

use lbm_differential::{CampaignOptions, DEFAULT_CASES, DEFAULT_SEED, run_campaign};

fn usage() {
    eprintln!(
        "Usage: lbm-differential [options]\n\n\
         Options:\n\
           --cases N        Number of generated cases (default: {DEFAULT_CASES})\n\
           --seed N         PRNG seed, decimal or 0x hex (default: 0x{DEFAULT_SEED:08x})\n\
           --out DIR        Write corpus.jsonl and report.json into DIR\n\
           --corpus-limit N Write at most N corpus records (still runs all cases)\n\
           --no-wasm        Skip the Node.js WASM cross-check\n\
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
            "--no-wasm" => options.wasm = false,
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
                "differential oracle: pass={} cases={} interpreter={} wasm={} divergences={} invariants={}",
                report.pass,
                report.counts.generated,
                report.counts.interpreter_comparisons,
                report.counts.wasm_comparisons,
                report.divergence_total,
                report.invariants.failures
            );
            if report.pass {
                ExitCode::SUCCESS
            } else {
                ExitCode::FAILURE
            }
        }
        Err(error) => {
            eprintln!("differential oracle failed: {error}");
            ExitCode::FAILURE
        }
    }
}
