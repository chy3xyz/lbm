//! CLI for the offline install verification check.

#![forbid(unsafe_code)]

use std::path::PathBuf;
use std::process::ExitCode;

use lbm_install_check::{REPORT_SCHEMA, run_install_check, write_report};

fn usage() {
    eprintln!(
        "Usage: lbm-install-check [--root DIR] [--binary target/release/lbm] [--out DIR] [--json] [-h, --help]\n\n\
         Options:\n\
           --root DIR      Repository root (default: current directory)\n\
           --binary REL    Release binary path relative to root (default: target/release/lbm,\n\
                           target/release/lbm.exe on Windows)\n\
           --out DIR       Write report.json into DIR\n\
           --json          Print the full report as JSON to stdout\n\
           -h, --help      Show this help"
    );
}

fn main() -> ExitCode {
    let mut root = PathBuf::from(".");
    let default_binary = if cfg!(windows) {
        "target/release/lbm.exe"
    } else {
        "target/release/lbm"
    };
    let mut binary = default_binary.to_string();
    let mut out_dir = None;
    let mut json = false;
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "-h" | "--help" => {
                usage();
                return ExitCode::SUCCESS;
            }
            "--root" => {
                let Some(value) = args.next() else {
                    eprintln!("--root needs a directory");
                    return ExitCode::FAILURE;
                };
                root = PathBuf::from(value);
            }
            "--binary" => {
                let Some(value) = args.next() else {
                    eprintln!("--binary needs a path");
                    return ExitCode::FAILURE;
                };
                binary = value;
            }
            "--out" => {
                let Some(value) = args.next() else {
                    eprintln!("--out needs a directory");
                    return ExitCode::FAILURE;
                };
                out_dir = Some(PathBuf::from(value));
            }
            "--json" => json = true,
            other => {
                eprintln!("unknown option: {other}");
                usage();
                return ExitCode::FAILURE;
            }
        }
    }

    // Scratch staging/install/work dirs always live under target/ so an
    // --out pointing at a committed evidence dir never captures a binary copy.
    let scratch = root.join("target").join("install-check");
    let report = match run_install_check(&root, &binary, &scratch) {
        Ok(report) => report,
        Err(error) => {
            eprintln!("install check failed: {error}");
            return ExitCode::FAILURE;
        }
    };

    if let Some(dir) = out_dir {
        let path = dir.join("report.json");
        if let Err(error) = write_report(&path, &report) {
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
            "install check: pass={} platform={} binary={} sha256={}",
            report.pass, report.platform, report.binary, report.binary_sha256
        );
        println!(
            "  version: cli={} format={} abi={}",
            report.cli_version, report.format_version, report.abi_version
        );
        for step in &report.steps {
            println!(
                "  [{:>4}] {:8} {}",
                if step.pass { "PASS" } else { "FAIL" },
                step.name,
                step.detail
            );
        }
    }

    debug_assert_eq!(report.schema, REPORT_SCHEMA);
    ExitCode::SUCCESS
}
