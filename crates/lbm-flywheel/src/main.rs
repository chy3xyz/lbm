//! CLI for the Stage 4 data flywheel.

#![forbid(unsafe_code)]

use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use lbm_flywheel::{
    check_seeds, derive_seeds, render_transparency, replay_seeds, write_report, write_seeds,
    write_transparency,
};

fn usage() {
    eprintln!(
        "Usage: lbm-flywheel [--root DIR] [--write] [--check] [--replay] [--transparency] [--json] [-h, --help]\n\n\
         Options:\n\
           --root DIR       Repository root holding evidence (default: current directory)\n\
           --write          Derive seeds and write corpus + report + transparency doc\n\
           --check          Verify committed seeds match the report\n\
           --replay         Replay committed seeds through parser/verifier fuzz boundaries\n\
           --transparency   Regenerate docs/TRANSPARENCY.md from committed reports\n\
           --json           Print the flywheel report as JSON\n\
           -h, --help       Show this help\n\n\
         With no action flag, --check and --replay both run."
    );
}

fn load_report(root: &Path) -> Result<lbm_flywheel::Report, String> {
    let path = root.join("tests").join("flywheel").join("report.json");
    let text = fs::read_to_string(&path).map_err(|e| format!("{}: {e}", path.display()))?;
    serde_json::from_str(&text).map_err(|e| format!("{}: {e}", path.display()))
}

fn main() -> ExitCode {
    let mut root = PathBuf::from(".");
    let mut write = false;
    let mut check = false;
    let mut replay = false;
    let mut transparency = false;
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
            "--write" => write = true,
            "--check" => check = true,
            "--replay" => replay = true,
            "--transparency" => transparency = true,
            "--json" => json = true,
            other => {
                eprintln!("unknown option: {other}");
                usage();
                return ExitCode::FAILURE;
            }
        }
    }
    if !write && !check && !replay && !transparency {
        check = true;
        replay = true;
    }

    if write {
        let (report, seeds) = match derive_seeds(&root) {
            Ok(value) => value,
            Err(error) => {
                eprintln!("derive seeds failed: {error}");
                return ExitCode::FAILURE;
            }
        };
        if let Err(error) = write_seeds(&root, &seeds) {
            eprintln!("write seeds failed: {error}");
            return ExitCode::FAILURE;
        }
        if let Err(error) = write_report(&root, &report) {
            eprintln!("write report failed: {error}");
            return ExitCode::FAILURE;
        }
        let markdown = render_transparency(&root);
        if let Err(error) = write_transparency(&root, &markdown) {
            eprintln!("write transparency failed: {error}");
            return ExitCode::FAILURE;
        }
        if json {
            println!(
                "{}",
                serde_json::to_string_pretty(&report).unwrap_or_default()
            );
        } else {
            println!(
                "flywheel: seeds={} families={} source_cases={} deduplicated={}",
                report.seed_count, report.families, report.source_cases, report.deduplicated
            );
        }
    } else if transparency {
        let markdown = render_transparency(&root);
        if let Err(error) = write_transparency(&root, &markdown) {
            eprintln!("write transparency failed: {error}");
            return ExitCode::FAILURE;
        }
        println!("transparency report regenerated");
    }

    if check || replay {
        let report = match load_report(&root) {
            Ok(report) => report,
            Err(error) => {
                eprintln!("load report failed: {error}");
                return ExitCode::FAILURE;
            }
        };
        if check {
            if let Err(error) = check_seeds(&root, &report) {
                eprintln!("seed check failed: {error}");
                return ExitCode::FAILURE;
            }
            println!("seed check: OK ({} seeds)", report.seed_count);
        }
        if replay {
            match replay_seeds(&root, &report) {
                Ok(replays) => println!("replay: OK ({replays} boundary runs)"),
                Err(error) => {
                    eprintln!("replay failed: {error}");
                    return ExitCode::FAILURE;
                }
            }
        }
        if json && !write {
            println!(
                "{}",
                serde_json::to_string_pretty(&report).unwrap_or_default()
            );
        }
    }

    ExitCode::SUCCESS
}
