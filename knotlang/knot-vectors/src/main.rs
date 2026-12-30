//! CLI for KnotLang golden vectors.

#![forbid(unsafe_code)]
#![deny(missing_docs)]

use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use knot_vectors::{REPORT_SCHEMA, VECTORS_PATH, VectorDocument, check, replay, write};

fn usage() {
    eprintln!(
        "Usage: knot-vectors [--root DIR] [--write] [--check] [--replay] [--json] [-h, --help]\n\n\
         Options:\n\
           --root DIR       Repository root holding fixtures and tests/vectors (default: current directory)\n\
           --write          Regenerate tests/vectors/knotlang.json\n\
           --check          Verify the committed vector file matches a fresh generation\n\
           --replay         Replay every vector from the file alone (verify + execute)\n\
           --json           Print a machine-readable summary\n\
           -h, --help       Show this help\n\n\
         With no action flag, --check and --replay both run."
    );
}

fn load_document(root: &Path) -> Result<VectorDocument, String> {
    let path = root.join(VECTORS_PATH);
    let text = fs::read_to_string(&path).map_err(|error| format!("{}: {error}", path.display()))?;
    serde_json::from_str(&text).map_err(|error| format!("{}: {error}", path.display()))
}

fn main() -> ExitCode {
    let mut root = PathBuf::from(".");
    let mut write_mode = false;
    let mut check_mode = false;
    let mut replay_mode = false;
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
            "--write" => write_mode = true,
            "--check" => check_mode = true,
            "--replay" => replay_mode = true,
            "--json" => json = true,
            other => {
                eprintln!("unknown option: {other}");
                usage();
                return ExitCode::FAILURE;
            }
        }
    }
    if !write_mode && !check_mode && !replay_mode {
        check_mode = true;
        replay_mode = true;
    }

    let mut summary = serde_json::Map::new();

    if write_mode {
        match write(&root) {
            Ok((document, path)) => {
                println!(
                    "vectors written: {} ({} vectors, digest {})",
                    path.display(),
                    document.vectors.len(),
                    document.digest
                );
                summary.insert(
                    "write".into(),
                    serde_json::json!({
                        "path": VECTORS_PATH,
                        "vectors": document.vectors.len(),
                        "digest": document.digest,
                    }),
                );
            }
            Err(error) => {
                eprintln!("write failed: {error}");
                return ExitCode::FAILURE;
            }
        }
    }

    if check_mode {
        match check(&root) {
            Ok(report) => {
                if !report.matches {
                    eprintln!(
                        "vector check failed: committed digest {} != regenerated {}",
                        report.committed_digest, report.regenerated_digest
                    );
                    return ExitCode::FAILURE;
                }
                println!(
                    "vector check: OK ({} vectors, digest {})",
                    report.vectors, report.committed_digest
                );
                summary.insert(
                    "check".into(),
                    serde_json::json!({
                        "path": report.path,
                        "matches": report.matches,
                        "vectors": report.vectors,
                        "digest": report.committed_digest,
                    }),
                );
            }
            Err(error) => {
                eprintln!("vector check failed: {error}");
                return ExitCode::FAILURE;
            }
        }
    }

    if replay_mode {
        let document = match load_document(&root) {
            Ok(document) => document,
            Err(error) => {
                eprintln!("load vectors failed: {error}");
                return ExitCode::FAILURE;
            }
        };
        match replay(&document) {
            Ok(result) => {
                println!(
                    "replay: OK ({} vectors, {} compiled, {} diagnostics, {} verify, {} execute)",
                    result.vectors,
                    result.compiled,
                    result.diagnostics,
                    result.verify_checks,
                    result.execute_checks
                );
                summary.insert(
                    "replay".into(),
                    serde_json::json!({
                        "vectors": result.vectors,
                        "compiled": result.compiled,
                        "diagnostics": result.diagnostics,
                        "verify_checks": result.verify_checks,
                        "execute_checks": result.execute_checks,
                    }),
                );
            }
            Err(error) => {
                eprintln!("replay failed: {error}");
                return ExitCode::FAILURE;
            }
        }
    }

    if json {
        let document = serde_json::json!({
            "schema": REPORT_SCHEMA,
            "results": serde_json::Value::Object(summary),
        });
        println!(
            "{}",
            serde_json::to_string_pretty(&document).unwrap_or_else(|_| "{}".to_string())
        );
    }

    ExitCode::SUCCESS
}
