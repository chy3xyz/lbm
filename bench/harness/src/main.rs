//! CLI entry point for the cross-language workload comparison harness.

#![forbid(unsafe_code)]
#![deny(missing_docs)]

use std::env;
use std::fs;
use std::path::PathBuf;
use std::process::ExitCode;

use lbm_compare::{Options, render_markdown, run_comparison};

fn usage() -> ! {
    eprintln!(
        "usage: lbm-compare [--repo-root <path>] [--cold-runs <n>] [--min-ms <n>] [--skip-competitors] [--report <json>] [--md <markdown>] [--json]"
    );
    std::process::exit(2);
}

fn main() -> ExitCode {
    let mut options = Options {
        repo_root: PathBuf::from("."),
        ..Options::default()
    };
    let mut args = env::args().skip(1);
    let mut report_path: Option<PathBuf> = None;
    let mut md_path: Option<PathBuf> = None;
    let mut json_stdout = false;
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--repo-root" => {
                options.repo_root = PathBuf::from(args.next().unwrap_or_else(|| usage()));
            }
            "--cold-runs" => {
                let raw = args.next().unwrap_or_else(|| usage());
                options.cold_runs = raw.parse::<usize>().unwrap_or_else(|_| usage()).max(1);
            }
            "--min-ms" => {
                let raw = args.next().unwrap_or_else(|| usage());
                options.min_ms = raw.parse::<u64>().unwrap_or_else(|_| usage()).max(1);
            }
            "--skip-competitors" => options.skip_competitors = true,
            "--report" => report_path = Some(PathBuf::from(args.next().unwrap_or_else(|| usage()))),
            "--md" => md_path = Some(PathBuf::from(args.next().unwrap_or_else(|| usage()))),
            "--json" => json_stdout = true,
            "--help" | "-h" => usage(),
            other => {
                eprintln!("unknown argument: {other}");
                usage();
            }
        }
    }

    match run_comparison(&options) {
        Ok(report) => {
            if let Some(path) = report_path {
                let body = serde_json::to_string_pretty(&report).expect("serializable report");
                if let Err(err) = fs::write(&path, format!("{body}\n")) {
                    eprintln!("lbm-compare: cannot write {}: {err}", path.display());
                    return ExitCode::FAILURE;
                }
            }
            if let Some(path) = md_path {
                if let Err(err) = fs::write(&path, render_markdown(&report)) {
                    eprintln!("lbm-compare: cannot write {}: {err}", path.display());
                    return ExitCode::FAILURE;
                }
            }
            if json_stdout {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&report).expect("serializable report")
                );
            } else {
                print!("{}", render_markdown(&report));
            }
            let available = report.entries.iter().filter(|e| e.available).count();
            for entry in report.entries.iter().filter(|e| !e.available) {
                eprintln!("lbm-compare: {} unavailable ({})", entry.id, entry.note);
            }
            if available < 2 {
                eprintln!("lbm-compare: fewer than 2 verified implementations");
                return ExitCode::FAILURE;
            }
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("lbm-compare: {err}");
            ExitCode::FAILURE
        }
    }
}
