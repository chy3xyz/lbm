//! CLI for KnotLang golden vectors (0.1 and 0.2 Stage A).

#![forbid(unsafe_code)]
#![deny(missing_docs)]

use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use knot_vectors::{
    CheckReport, REPORT_SCHEMA, SC_REPORT_SCHEMA, SC_VECTORS_PATH, VECTORS_PATH, VectorDocument,
    check, check_sc, generate, render, replay, replay_sc, write, write_sc,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Target {
    Lbm01,
    Lbm02Sc,
}

fn usage() {
    eprintln!(
        "Usage: knot-vectors [--target <lbm01|lbm02-sc>] [--output PATH] [--root DIR] [--write] [--check] [--replay] [--json] [-h, --help]\n\n\
         Options:\n\
           --target PATH    Target ABI (default lbm01; lbm02-sc for LBM 0.2 Stage A)\n\
           --output PATH    Override the vector file path (default tests/vectors/knotlang.json or knotlang-0.2.json)\n\
           --root DIR       Repository root holding fixtures and tests/vectors (default: current directory)\n\
           --write          Regenerate the vector file\n\
           --check          Verify the committed vector file matches a fresh generation\n\
           --replay         Replay every vector from the file alone (verify + execute)\n\
           --json           Print a machine-readable summary\n\
           -h, --help       Show this help\n\n\
         With no action flag, --check and --replay both run."
    );
}

fn resolve_path(root: &Path, output: Option<&str>, target: Target) -> PathBuf {
    match output {
        Some(value) => {
            let path = PathBuf::from(value);
            if path.is_absolute() {
                path
            } else {
                root.join(path)
            }
        }
        None => match target {
            Target::Lbm01 => root.join(VECTORS_PATH),
            Target::Lbm02Sc => root.join(SC_VECTORS_PATH),
        },
    }
}

fn load_document(
    root: &Path,
    output: Option<&str>,
    target: Target,
) -> Result<VectorDocument, String> {
    let path = resolve_path(root, output, target);
    let text = fs::read_to_string(&path).map_err(|error| format!("{}: {error}", path.display()))?;
    serde_json::from_str(&text).map_err(|error| format!("{}: {error}", path.display()))
}

fn write_01_at(root: &Path, output: &str) -> Result<(VectorDocument, PathBuf), String> {
    let document = generate(root).map_err(|error| error.to_string())?;
    let text = render(&document).map_err(|error| error.to_string())?;
    let path = resolve_path(root, Some(output), Target::Lbm01);
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|error| format!("{}: {error}", parent.display()))?;
    }
    fs::write(&path, text).map_err(|error| format!("{}: {error}", path.display()))?;
    Ok((document, path))
}

fn check_01_at(root: &Path, output: &str) -> Result<CheckReport, String> {
    let path = resolve_path(root, Some(output), Target::Lbm01);
    let label = path
        .strip_prefix(root)
        .unwrap_or(&path)
        .to_string_lossy()
        .replace('\\', "/");
    let text = fs::read_to_string(&path).map_err(|error| format!("{}: {error}", path.display()))?;
    let committed: VectorDocument =
        serde_json::from_str(&text).map_err(|error| format!("{}: {error}", path.display()))?;
    let regenerated = generate(root).map_err(|error| error.to_string())?;
    let matches = render(&committed).map_err(|error| error.to_string())
        == render(&regenerated).map_err(|error| error.to_string());
    Ok(CheckReport {
        path: label,
        matches,
        committed_digest: committed.digest,
        regenerated_digest: regenerated.digest,
        vectors: regenerated.vectors.len(),
    })
}

fn check_01(root: &Path, output: Option<&str>) -> Result<CheckReport, String> {
    match output {
        Some(custom) => check_01_at(root, custom),
        None => check(root).map_err(|error| error.to_string()),
    }
}

fn write_01(root: &Path, output: Option<&str>) -> Result<(VectorDocument, PathBuf), String> {
    match output {
        Some(custom) => write_01_at(root, custom),
        None => write(root).map_err(|error| error.to_string()),
    }
}

fn main() -> ExitCode {
    let mut root = PathBuf::from(".");
    let mut output: Option<String> = None;
    let mut target = Target::Lbm01;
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
            "--output" => {
                let Some(value) = args.next() else {
                    eprintln!("--output needs a path");
                    return ExitCode::FAILURE;
                };
                output = Some(value);
            }
            "--target" => {
                let Some(value) = args.next() else {
                    eprintln!("--target needs a value");
                    return ExitCode::FAILURE;
                };
                target = match value.as_str() {
                    "lbm01" | "0.1" => Target::Lbm01,
                    "lbm02-sc" | "0.2" => Target::Lbm02Sc,
                    other => {
                        eprintln!("unknown target: {other} (expected lbm01 or lbm02-sc)");
                        return ExitCode::FAILURE;
                    }
                };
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

    let output_ref = output.as_deref();
    let schema = match target {
        Target::Lbm01 => REPORT_SCHEMA,
        Target::Lbm02Sc => SC_REPORT_SCHEMA,
    };
    let mut summary = serde_json::Map::new();

    if write_mode {
        let result = match target {
            Target::Lbm01 => {
                write_01(&root, output_ref).map(|(doc, path)| (doc.vectors.len(), doc.digest, path))
            }
            Target::Lbm02Sc => write_sc(&root, output_ref)
                .map(|(doc, path)| (doc.vectors.len(), doc.digest, path))
                .map_err(|error| error.to_string()),
        };
        match result {
            Ok((count, digest, path)) => {
                println!(
                    "vectors written: {} ({count} vectors, digest {digest})",
                    path.display()
                );
                summary.insert(
                    "write".into(),
                    serde_json::json!({
                        "path": path.to_string_lossy(),
                        "vectors": count,
                        "digest": digest,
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
        let result = match target {
            Target::Lbm01 => check_01(&root, output_ref),
            Target::Lbm02Sc => check_sc(&root, output_ref).map_err(|error| error.to_string()),
        };
        match result {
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
        let document = match load_document(&root, output_ref, target) {
            Ok(document) => document,
            Err(error) => {
                eprintln!("load vectors failed: {error}");
                return ExitCode::FAILURE;
            }
        };
        let result = match target {
            Target::Lbm01 => replay(&document),
            Target::Lbm02Sc => replay_sc(&document),
        };
        match result {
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
            "schema": schema,
            "results": serde_json::Value::Object(summary),
        });
        println!(
            "{}",
            serde_json::to_string_pretty(&document).unwrap_or_else(|_| "{}".to_string())
        );
    }

    ExitCode::SUCCESS
}
