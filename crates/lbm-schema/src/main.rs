//! CLI for validating committed machine-readable artifacts against JSON Schemas.

#![forbid(unsafe_code)]

use std::path::PathBuf;
use std::process::ExitCode;

use lbm_schema::{ARTIFACTS, REPORT_SCHEMA, validate_root};

fn usage() {
    eprintln!(
        "Usage: lbm-schema [--root DIR] [--json] [--list] [-h, --help]\n\n\
         Validate every committed artifact in the schema manifest.\n\n\
         Options:\n\
           --root DIR   Resolve relative paths against DIR (default: current directory)\n\
           --json       Print the lbm-schema-report/1 summary as JSON\n\
           --list       List manifest entries and exit\n\
           -h, --help   Show this help"
    );
}

fn main() -> ExitCode {
    let mut root = PathBuf::from(".");
    let mut json = false;
    let mut list = false;
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "-h" | "--help" => {
                usage();
                return ExitCode::SUCCESS;
            }
            "--json" => json = true,
            "--list" => list = true,
            "--root" => {
                let Some(value) = args.next() else {
                    eprintln!("lbm-schema: --root needs a directory");
                    return ExitCode::FAILURE;
                };
                root = PathBuf::from(value);
            }
            other => {
                eprintln!("lbm-schema: unknown option {other}");
                usage();
                return ExitCode::FAILURE;
            }
        }
    }
    if list {
        for spec in ARTIFACTS {
            println!(
                "{} {} {}",
                spec.schema, spec.schema_path, spec.artifact_path
            );
        }
        return ExitCode::SUCCESS;
    }
    let report = match validate_root(&root) {
        Ok(report) => report,
        Err(error) => {
            eprintln!("lbm-schema: {error}");
            return ExitCode::FAILURE;
        }
    };
    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(&report).unwrap_or_default()
        );
    } else {
        println!(
            "schema check: schema={} dialect={} artifacts={} pass={}",
            report.schema, report.dialect, report.artifacts, report.pass
        );
        for check in &report.checks {
            println!(
                "  [{}] {:28} {} ({})",
                if check.pass { "PASS" } else { "FAIL" },
                check.schema,
                check.artifact_path,
                check.schema_path
            );
            for error in &check.errors {
                println!("    {}: {} ({})", error.path, error.message, error.keyword);
            }
        }
    }
    if report.pass && report.schema == REPORT_SCHEMA {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}
