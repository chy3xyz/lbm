//! CLI for the P2-6 forward-compatibility analysis tool.

#![forbid(unsafe_code)]

use std::path::PathBuf;
use std::process::ExitCode;

use lbm_compat::{REPORT_SCHEMA, UnknownPolicy, run_campaign, run_full_campaign};

fn usage() {
    eprintln!(
        "Usage: lbm-compat [--root DIR] [--policy reject|skip_optional] [--out DIR] [--json] [--full] [--fixtures] [-h, --help]\n\n\
         Options:\n\
           --root DIR        Repository root (default: current directory)\n\
           --policy POLICY   reject (default) or skip_optional\n\
           --out DIR         Write report.json into DIR\n\
           --json            Print the full report as JSON\n\
           --full            Run the deterministic campaign (fixtures + synthetic cases)\n\
           --fixtures        Inspect the five committed 0.1 fixtures\n\
           FILE ...          Inspect explicit module files\n\
           -h, --help        Show this help"
    );
}

fn main() -> ExitCode {
    let mut root = PathBuf::from(".");
    let mut policy = UnknownPolicy::Reject;
    let mut out_dir = None;
    let mut json = false;
    let mut fixtures = false;
    let mut full = false;
    let mut files: Vec<String> = Vec::new();
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "-h" | "--help" => {
                usage();
                return ExitCode::SUCCESS;
            }
            "--json" => json = true,
            "--fixtures" => fixtures = true,
            "--full" => full = true,
            "--root" => {
                let Some(value) = args.next() else {
                    eprintln!("--root needs a directory");
                    return ExitCode::FAILURE;
                };
                root = PathBuf::from(value);
            }
            "--policy" => {
                let Some(value) = args.next() else {
                    eprintln!("--policy needs a value");
                    return ExitCode::FAILURE;
                };
                policy = match value.as_str() {
                    "reject" => UnknownPolicy::Reject,
                    "skip_optional" => UnknownPolicy::SkipOptional,
                    other => {
                        eprintln!("unknown policy: {other}");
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
            other if other.starts_with('-') => {
                eprintln!("unknown option: {other}");
                usage();
                return ExitCode::FAILURE;
            }
            other => files.push(other.to_string()),
        }
    }

    if full {
        let (report, expectations) = match run_full_campaign(&root) {
            Ok(value) => value,
            Err(error) => {
                eprintln!("compat campaign failed: {error}");
                return ExitCode::FAILURE;
            }
        };
        let mismatches: Vec<_> = expectations
            .iter()
            .zip(report.inspections.iter())
            .filter(|(expectation, inspection)| {
                expectation.source == inspection.source
                    && expectation.expected == inspection.negotiation.as_str()
                    && expectation.migratable == inspection.migratable
            })
            .collect();
        if mismatches.len() != expectations.len() {
            eprintln!(
                "compat campaign: {} of {} outcomes matched expectations",
                mismatches.len(),
                expectations.len()
            );
            return ExitCode::FAILURE;
        }
        if let Some(dir) = out_dir {
            if let Err(error) = std::fs::create_dir_all(&dir) {
                eprintln!("cannot create {}: {error}", dir.display());
                return ExitCode::FAILURE;
            }
            let path = dir.join("report.json");
            let text = serde_json::to_string_pretty(&report).unwrap_or_default();
            if let Err(error) = std::fs::write(&path, text) {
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
                "compat campaign: schema={} compatible={} skippable={} incompatible={} outcomes={}/{}",
                report.schema,
                report.compatible,
                report.skippable,
                report.incompatible,
                mismatches.len(),
                expectations.len()
            );
            for inspection in &report.inspections {
                println!(
                    "  [{:>12}] {} migratable={}",
                    inspection.negotiation.as_str(),
                    inspection.source,
                    inspection.migratable
                );
            }
        }
        return ExitCode::SUCCESS;
    }

    if fixtures {
        for name in ["arithmetic", "branch", "division", "emit", "file-digest"] {
            files.push(format!("tests/fixtures/{name}.lbm"));
        }
    }
    if files.is_empty() {
        eprintln!("no modules to inspect; pass --fixtures or file paths");
        usage();
        return ExitCode::FAILURE;
    }

    let paths: Vec<String> = files
        .iter()
        .map(|f| {
            let p = PathBuf::from(f);
            if p.is_absolute() {
                p.to_string_lossy().into_owned()
            } else {
                root.join(p).to_string_lossy().into_owned()
            }
        })
        .collect();
    let report = match run_campaign(&paths, policy) {
        Ok(report) => report,
        Err(error) => {
            eprintln!("compat inspection failed: {error}");
            return ExitCode::FAILURE;
        }
    };

    if let Some(dir) = out_dir {
        if let Err(error) = std::fs::create_dir_all(&dir) {
            eprintln!("cannot create {}: {error}", dir.display());
            return ExitCode::FAILURE;
        }
        let path = dir.join("report.json");
        let text = serde_json::to_string_pretty(&report).unwrap_or_default();
        if let Err(error) = std::fs::write(&path, text) {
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
            "compat: schema={} policy={} compatible={} skippable={} incompatible={}",
            report.schema,
            report.unknown_policy,
            report.compatible,
            report.skippable,
            report.incompatible
        );
        for inspection in &report.inspections {
            println!(
                "  [{:>12}] {} version={} abi={} sections={}",
                inspection.negotiation.as_str(),
                inspection.source,
                inspection.framing.version,
                inspection.framing.abi_version,
                inspection.framing.section_count
            );
        }
    }

    debug_assert_eq!(report.schema, REPORT_SCHEMA);
    ExitCode::SUCCESS
}
