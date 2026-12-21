//! CLI for the non-normative 0.2 capability-values prototype.

#![forbid(unsafe_code)]

use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use lbm_capval::DRAFT_VERSION;
use lbm_capval::campaign::{Report, demo_modules, run_campaign};
use lbm_capval::codec::encode;
use lbm_capval::eval::{RecordingHost, execute};
use lbm_capval::verify::verify;
use lbm_hash::sha256;
use serde_json::json;

fn usage() {
    eprintln!(
        "Usage: lbm-capval [--root DIR] <COMMAND> [OPTIONS]\n\n\
         Non-normative 0.2 draft prototype (capability values). Not an LBM 0.1 tool.\n\n\
         Commands:\n\
           campaign [--out DIR] [--check] [--json]\n\
               Run the deterministic 60-case campaign; --check fails on drift from\n\
               tests/capval/report.json; --out writes report.json into DIR\n\
           demo [--json]\n\
               Verify, encode and execute the flagship accepted module\n\n\
         Global options:\n\
           --root DIR    Resolve relative paths against DIR (default: current directory)\n\
           -h, --help    Show this help"
    );
}

fn resolve(root: &Path, value: &str) -> PathBuf {
    let path = PathBuf::from(value);
    if path.is_absolute() {
        path
    } else {
        root.join(path)
    }
}

fn fail(message: impl std::fmt::Display) -> ExitCode {
    eprintln!("lbm-capval: {message}");
    ExitCode::FAILURE
}

fn string_arg(args: &mut impl Iterator<Item = String>, flag: &str) -> Result<String, String> {
    args.next().ok_or_else(|| format!("{flag} needs a value"))
}

fn command_campaign(args: Vec<String>, root: &Path) -> ExitCode {
    let mut out_dir: Option<PathBuf> = None;
    let mut json = false;
    let mut check = false;
    let mut iter = args.into_iter();
    while let Some(arg) = iter.next() {
        match arg.as_str() {
            "--json" => json = true,
            "--check" => check = true,
            "--out" => match string_arg(&mut iter, "--out") {
                Ok(value) => out_dir = Some(resolve(root, &value)),
                Err(message) => return fail(message),
            },
            other => return fail(format!("unknown campaign option: {other}")),
        }
    }
    let report = run_campaign();
    if check {
        let path = root.join("tests/capval/report.json");
        let text = match fs::read_to_string(&path) {
            Ok(text) => text,
            Err(error) => return fail(format!("cannot read {}: {error}", path.display())),
        };
        let committed: Report = match serde_json::from_str(&text) {
            Ok(report) => report,
            Err(error) => return fail(format!("invalid committed report: {error}")),
        };
        if committed != report {
            return fail(format!(
                "committed report {} differs from a fresh run; regenerate with `--out tests/capval`",
                path.display()
            ));
        }
    }
    if let Some(dir) = out_dir {
        if let Err(error) = fs::create_dir_all(&dir) {
            return fail(format!("cannot create {}: {error}", dir.display()));
        }
        let path = dir.join("report.json");
        let text = serde_json::to_string_pretty(&report).unwrap_or_default();
        if let Err(error) = fs::write(&path, text) {
            return fail(format!("cannot write {}: {error}", path.display()));
        }
    }
    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(&report).unwrap_or_default()
        );
    } else {
        println!(
            "capval campaign: schema={} status={} accepted={} runtime_rejected={} rejected={} total={}",
            report.schema,
            report.status,
            report.accepted,
            report.runtime_rejected,
            report.rejected,
            report.total
        );
        for case in &report.cases {
            println!(
                "  [{:>14}] {:<42} stage={:<6} code={}",
                case.outcome, case.case, case.stage, case.code
            );
        }
        println!(
            "codec: roundtrip={} rejected={} ({} accepted fixtures pinned by proto_hash)",
            report.codec_roundtrip,
            report.codec_rejected,
            report.fixtures.len()
        );
    }
    ExitCode::SUCCESS
}

fn command_demo(args: Vec<String>) -> ExitCode {
    let mut json = false;
    for arg in args {
        match arg.as_str() {
            "--json" => json = true,
            other => return fail(format!("unknown demo option: {other}")),
        }
    }
    let (module, policy) = demo_modules();
    let diagnostics = verify(&module, &policy);
    let mut host = RecordingHost::new();
    let outcome = execute(&module, &mut host, 7);
    let bytes = encode(&module);
    let hash = sha256(&bytes).to_hex();
    let value = json!({
        "schema": "lbm-capval-demo/1",
        "draft": DRAFT_VERSION,
        "case": "capability_return_and_quota_lineage",
        "proto_bytes": bytes.len(),
        "proto_hash": hash,
        "verified": diagnostics.is_empty(),
        "ok": outcome.is_ok(),
        "returned_hex": outcome.as_ref().ok().map(|ok| hex::encode(&ok.returned)),
        "emitted_hex": outcome.as_ref().ok().map(|ok| {
            ok.emitted.iter().map(hex::encode).collect::<Vec<_>>()
        }),
        "host_calls": host.calls().iter().map(|call| json!({
            "operation": call.operation,
            "resource_id": call.resource_id,
            "scope": call.scope,
            "argument_hex": hex::encode(&call.argument),
        })).collect::<Vec<_>>(),
        "root_used": outcome.as_ref().ok().map(|ok| {
            ok.root_used.iter().map(|(grant, calls)| json!({"grant": grant, "calls": calls})).collect::<Vec<_>>()
        }),
        "error": outcome.as_ref().err().map(|error| error.code),
    });
    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(&value).unwrap_or_default()
        );
    } else {
        println!("capval demo: (non-normative prototype, draft {DRAFT_VERSION})");
        println!("case: capability_return_and_quota_lineage");
        println!("proto_bytes: {}", bytes.len());
        println!("proto_hash: {hash}");
        match &outcome {
            Ok(ok) => {
                println!(
                    "emitted: {:?}",
                    ok.emitted
                        .iter()
                        .map(|bytes| String::from_utf8_lossy(bytes).into_owned())
                        .collect::<Vec<_>>()
                );
                println!("returned: {} bytes", ok.returned.len());
                println!("host_calls: {}", host.calls().len());
                for call in host.calls() {
                    println!(
                        "  {} {} scope={} argument={:?}",
                        call.operation,
                        call.resource_id,
                        call.scope,
                        String::from_utf8_lossy(&call.argument)
                    );
                }
                for (grant, calls) in &ok.root_used {
                    println!("root grant #{grant} charged calls: {calls}");
                }
            }
            Err(error) => println!("error: {}", error.code),
        }
    }
    ExitCode::SUCCESS
}

fn main() -> ExitCode {
    let mut args: Vec<String> = std::env::args().skip(1).collect();
    let mut root = PathBuf::from(".");
    let mut index = 0;
    while index < args.len() {
        if args[index] == "--root" {
            if index + 1 >= args.len() {
                return fail("--root needs a directory");
            }
            root = PathBuf::from(&args[index + 1]);
            args.drain(index..=index + 1);
        } else {
            index += 1;
        }
    }
    let Some((command, rest)) = args.split_first() else {
        usage();
        return ExitCode::FAILURE;
    };
    match command.as_str() {
        "campaign" => command_campaign(rest.to_vec(), &root),
        "demo" => command_demo(rest.to_vec()),
        "-h" | "--help" | "help" => {
            usage();
            ExitCode::SUCCESS
        }
        other => fail(format!("unknown command: {other}")),
    }
}
