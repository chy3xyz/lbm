//! CLI for offline release-integrity verification and the tamper campaign.

#![forbid(unsafe_code)]

use std::fs;
use std::path::PathBuf;
use std::process::ExitCode;

use lbm_release_proof::{ExpectedRelease, run_campaign, verify_release};

fn usage() {
    eprintln!(
        "Usage:\n\
         \x20 lbm-release-proof --campaign [--out DIR]\n\
         \x20 lbm-release-proof --verify DIR --tag TAG --archive NAME [--archive NAME ...]\n\n\
         Options:\n\
           --campaign       Run the deterministic tamper campaign\n\
           --verify DIR     Offline integrity check of a release directory\n\
           --tag TAG        Expected release tag\n\
           --archive NAME   Expected archive file name (repeatable)\n\
           --out DIR        Write report.json / verification.json into DIR\n\
           -h, --help       Show this help"
    );
}

fn main() -> ExitCode {
    let mut campaign = false;
    let mut verify: Option<PathBuf> = None;
    let mut tag: Option<String> = None;
    let mut archives: Vec<String> = Vec::new();
    let mut out: Option<PathBuf> = None;

    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "-h" | "--help" => {
                usage();
                return ExitCode::SUCCESS;
            }
            "--campaign" => campaign = true,
            "--verify" => {
                let Some(value) = args.next() else {
                    eprintln!("--verify needs a directory");
                    return ExitCode::FAILURE;
                };
                verify = Some(PathBuf::from(value));
            }
            "--tag" => {
                let Some(value) = args.next() else {
                    eprintln!("--tag needs a value");
                    return ExitCode::FAILURE;
                };
                tag = Some(value);
            }
            "--archive" => {
                let Some(value) = args.next() else {
                    eprintln!("--archive needs a value");
                    return ExitCode::FAILURE;
                };
                archives.push(value);
            }
            "--out" => {
                let Some(value) = args.next() else {
                    eprintln!("--out needs a directory");
                    return ExitCode::FAILURE;
                };
                out = Some(PathBuf::from(value));
            }
            other => {
                eprintln!("unknown option: {other}");
                usage();
                return ExitCode::FAILURE;
            }
        }
    }

    if campaign == verify.is_some() {
        eprintln!("choose exactly one of --campaign or --verify");
        usage();
        return ExitCode::FAILURE;
    }

    if let Some(dir) = verify {
        let (Some(tag), false) = (tag, archives.is_empty()) else {
            eprintln!("--verify requires --tag and at least one --archive");
            return ExitCode::FAILURE;
        };
        let expected = ExpectedRelease { tag, archives };
        let result = match verify_release(&dir, &expected) {
            Ok(result) => result,
            Err(error) => {
                eprintln!("verification failed: {error}");
                return ExitCode::FAILURE;
            }
        };
        if let Some(dir) = out {
            if let Err(error) = fs::create_dir_all(&dir) {
                eprintln!("cannot create {}: {error}", dir.display());
                return ExitCode::FAILURE;
            }
            let path = dir.join("verification.json");
            let text = serde_json::to_string_pretty(&result).unwrap_or_default();
            if let Err(error) = fs::write(&path, text) {
                eprintln!("cannot write {}: {error}", path.display());
                return ExitCode::FAILURE;
            }
        }
        println!(
            "release proof: accepted={} diagnostics={}",
            result.accepted,
            result.diagnostics.len()
        );
        for item in &result.diagnostics {
            eprintln!("  {} {} — {}", item.code.as_str(), item.path, item.detail);
        }
        return if result.accepted {
            ExitCode::SUCCESS
        } else {
            ExitCode::FAILURE
        };
    }

    let report = match run_campaign() {
        Ok(report) => report,
        Err(error) => {
            eprintln!("release-proof campaign failed: {error}");
            return ExitCode::FAILURE;
        }
    };
    if let Some(dir) = out {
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
    println!(
        "release-proof campaign: pass={} cases={} baseline_accepted={} rejected={}",
        report.pass, report.cases, report.baseline_accepted, report.rejected
    );
    for item in &report.outcomes {
        println!(
            "  {:24} accepted={} expected={} observed={:?}",
            item.id, item.accepted, item.expected_code, item.observed_codes
        );
    }
    if report.pass {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}
