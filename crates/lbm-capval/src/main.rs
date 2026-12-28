//! CLI for the non-normative 0.2 capability-values prototype.

#![forbid(unsafe_code)]

use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use lbm_capval::DRAFT_VERSION;
use lbm_capval::campaign::{Report, demo_modules, run_campaign};
use lbm_capval::codec::{encode, encode_component};
use lbm_capval::codes::{Catalog, catalog};
use lbm_capval::component_campaign::{ComponentReport, component_demo, run_component_campaign};
use lbm_capval::eval::{ComponentOutcome, RecordingHost, execute, execute_component};
use lbm_capval::fuzz::{FuzzConfig, run_campaign as run_fuzz_campaign, seed_inputs};
use lbm_capval::link::{LinkedComponent, link};
use lbm_capval::verify::verify;
use lbm_hash::sha256;
use serde_json::json;

fn usage() {
    eprintln!(
        "Usage: lbm-capval [--root DIR] <COMMAND> [OPTIONS]\n\n\
         Non-normative 0.2 draft prototype (capability values). Not an LBM 0.1 tool.\n\n\
         Commands:\n\
           campaign [--out DIR] [--check] [--json]\n\
               Run the deterministic 100-case module campaign, 21-case component\n\
               campaign and export the diagnostic catalog; --check fails on drift\n\
               from tests/capval/report.json, tests/capval/components.json or\n\
               tests/capval/diagnostics.json; --out writes all three into DIR\n\
           demo [--json]\n\
               Verify, encode and execute the flagship accepted module and the\n\
               flagship linked component\n\n\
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

fn read_committed<T: serde::de::DeserializeOwned>(path: &Path, what: &str) -> Result<T, String> {
    let text = fs::read_to_string(path)
        .map_err(|error| format!("cannot read {}: {error}", path.display()))?;
    serde_json::from_str(&text).map_err(|error| format!("invalid committed {what}: {error}"))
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
    let components = run_component_campaign();
    if check {
        let report_path = root.join("tests/capval/report.json");
        let committed: Report = match read_committed(&report_path, "report") {
            Ok(value) => value,
            Err(message) => return fail(message),
        };
        if committed != report {
            return fail(format!(
                "committed report {} differs from a fresh run; regenerate with `--out tests/capval`",
                report_path.display()
            ));
        }
        let component_path = root.join("tests/capval/components.json");
        let committed: ComponentReport = match read_committed(&component_path, "component report") {
            Ok(value) => value,
            Err(message) => return fail(message),
        };
        if committed != components {
            return fail(format!(
                "committed component report {} differs from a fresh run; regenerate with `--out tests/capval`",
                component_path.display()
            ));
        }
        let diagnostics = catalog();
        let diagnostics_path = root.join("tests/capval/diagnostics.json");
        let committed: Catalog = match read_committed(&diagnostics_path, "diagnostic catalog") {
            Ok(value) => value,
            Err(message) => return fail(message),
        };
        if committed != diagnostics {
            return fail(format!(
                "committed diagnostic catalog {} differs from a fresh build; regenerate with `--out tests/capval`",
                diagnostics_path.display()
            ));
        }
    }
    let diagnostics = catalog();
    if let Some(dir) = out_dir {
        if let Err(error) = fs::create_dir_all(&dir) {
            return fail(format!("cannot create {}: {error}", dir.display()));
        }
        for (name, text) in [
            (
                "report.json",
                serde_json::to_string_pretty(&report).unwrap_or_default(),
            ),
            (
                "components.json",
                serde_json::to_string_pretty(&components).unwrap_or_default(),
            ),
            (
                "diagnostics.json",
                serde_json::to_string_pretty(&diagnostics).unwrap_or_default(),
            ),
        ] {
            let path = dir.join(name);
            if let Err(error) = fs::write(&path, text) {
                return fail(format!("cannot write {}: {error}", path.display()));
            }
        }
    }
    if json {
        let value = json!({
            "schema": "lbm-capval-campaign/1",
            "module_report": report,
            "component_report": components,
            "diagnostic_catalog": diagnostics,
        });
        println!(
            "{}",
            serde_json::to_string_pretty(&value).unwrap_or_default()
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
        println!(
            "capval components: schema={} accepted={} runtime_rejected={} rejected={} total={}",
            components.schema,
            components.accepted,
            components.runtime_rejected,
            components.rejected,
            components.total
        );
        for case in &components.cases {
            println!(
                "  [{:>14}] {:<46} stage={:<6} code={}",
                case.outcome, case.case, case.stage, case.code
            );
        }
        println!(
            "component codec: checks={} ({} accepted components pinned by component hash)",
            components.codec_checks.len(),
            components.fixtures.len()
        );
    }
    ExitCode::SUCCESS
}

fn component_demo_value(
    linked: &Result<LinkedComponent, Vec<lbm_capval::link::LinkDiagnostic>>,
) -> serde_json::Value {
    match linked {
        Ok(component) => {
            let bytes = encode_component(component);
            let mut host = RecordingHost::new();
            let outcome: Result<ComponentOutcome, _> = execute_component(component, &mut host, 7);
            json!({
                "linked": true,
                "ok": outcome.is_ok(),
                "component_bytes": bytes.len(),
                "component_hash": sha256(&bytes).to_hex(),
                "modules": component.modules.iter().enumerate().map(|(index, linked)| json!({
                    "index": index,
                    "hash": linked.hash.to_hex(),
                    "grants": linked.module.grants.len(),
                    "exports": linked.module.exports.len(),
                    "imports": linked.imports.iter().map(|edge| json!({
                        "import": edge.import,
                        "target_module": edge.target_module,
                        "target_function": edge.target_function,
                    })).collect::<Vec<_>>(),
                })).collect::<Vec<_>>(),
                "emitted_hex": outcome.as_ref().ok().map(|ok| {
                    ok.emitted.iter().map(hex::encode).collect::<Vec<_>>()
                }),
                "root_used": outcome.as_ref().ok().map(|ok| {
                    ok.root_used.iter().map(|((module, grant), calls)| {
                        json!({"module": module, "grant": grant, "calls": calls})
                    }).collect::<Vec<_>>()
                }),
                "error": outcome.as_ref().err().map(|error| error.code),
            })
        }
        Err(diagnostics) => json!({
            "linked": false,
            "error": diagnostics.first().map(|diagnostic| diagnostic.code),
        }),
    }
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
    let (component_root, component_deps, component_policy) = component_demo();
    let linked = link(&component_root, &component_deps, &component_policy);
    let component_value = component_demo_value(&linked);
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
        "component": component_value,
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
        println!("component demo: root imports relay::f and base::g (3 modules)");
        match &linked {
            Ok(component) => {
                let bytes = encode_component(component);
                println!("component_bytes: {}", bytes.len());
                println!("component_hash: {}", sha256(&bytes).to_hex());
                for (index, linked) in component.modules.iter().enumerate() {
                    println!(
                        "  module #{index} {} grants={} exports={} imports={}",
                        linked.hash,
                        linked.module.grants.len(),
                        linked.module.exports.len(),
                        linked.imports.len()
                    );
                    for edge in &linked.imports {
                        println!(
                            "    import #{} -> module #{} function #{}",
                            edge.import, edge.target_module, edge.target_function
                        );
                    }
                }
                let mut host = RecordingHost::new();
                match execute_component(component, &mut host, 7) {
                    Ok(ok) => {
                        println!(
                            "component emitted: {:?}",
                            ok.emitted
                                .iter()
                                .map(|bytes| String::from_utf8_lossy(bytes).into_owned())
                                .collect::<Vec<_>>()
                        );
                        for ((module, grant), calls) in &ok.root_used {
                            println!(
                                "component root grant module #{module} grant #{grant} charged calls: {calls}"
                            );
                        }
                    }
                    Err(error) => println!("component error: {}", error.code),
                }
            }
            Err(diagnostics) => println!(
                "component link error: {}",
                diagnostics
                    .first()
                    .map(|diagnostic| diagnostic.code)
                    .unwrap_or("UNKNOWN")
            ),
        }
    }
    ExitCode::SUCCESS
}

fn command_fuzz(args: Vec<String>) -> ExitCode {
    let mut config = FuzzConfig::default();
    let mut seeds_dir: Option<PathBuf> = None;
    let mut json = false;
    let mut iter = args.into_iter();
    while let Some(arg) = iter.next() {
        match arg.as_str() {
            "--json" => json = true,
            "--iterations" => match string_arg(&mut iter, "--iterations") {
                Ok(value) => match value.parse::<u64>() {
                    Ok(iterations) => config.iterations = iterations,
                    Err(_) => return fail("--iterations needs a non-negative integer"),
                },
                Err(message) => return fail(message),
            },
            "--seed" => match string_arg(&mut iter, "--seed") {
                Ok(value) => {
                    let hex = value.strip_prefix("0x").unwrap_or(&value);
                    match u64::from_str_radix(hex, 16) {
                        Ok(seed) => config.base_seed = seed,
                        Err(_) => return fail("--seed needs a hexadecimal u64 (0x...)"),
                    }
                }
                Err(message) => return fail(message),
            },
            "--seeds" => match string_arg(&mut iter, "--seeds") {
                Ok(value) => seeds_dir = Some(PathBuf::from(value)),
                Err(message) => return fail(message),
            },
            other => return fail(format!("unknown fuzz option: {other}")),
        }
    }
    if let Some(dir) = seeds_dir {
        if let Err(error) = fs::create_dir_all(&dir) {
            return fail(format!("cannot create {}: {error}", dir.display()));
        }
        for (index, input) in seed_inputs().iter().enumerate() {
            let path = dir.join(format!("seed-{index:03}.bin"));
            if let Err(error) = fs::write(&path, input) {
                return fail(format!("cannot write {}: {error}", path.display()));
            }
        }
        println!(
            "capval fuzz seeds: {} written to {}",
            seed_inputs().len(),
            dir.display()
        );
        return ExitCode::SUCCESS;
    }
    match run_fuzz_campaign(&config) {
        Ok(stats) => {
            if json {
                println!(
                    "{}",
                    json!({
                        "status": "prototype-non-normative",
                        "draft": DRAFT_VERSION,
                        "base_seed": format!("0x{:016x}", config.base_seed),
                        "iterations": stats.iterations,
                        "modules_decoded": stats.modules_decoded,
                        "modules_verified": stats.modules_verified,
                        "components_decoded": stats.components_decoded,
                        "executed": stats.executed,
                    })
                );
            } else {
                println!(
                    "capval fuzz: PASS seed=0x{:016x} iterations={} modules_decoded={} modules_verified={} components_decoded={} executed={}",
                    config.base_seed,
                    stats.iterations,
                    stats.modules_decoded,
                    stats.modules_verified,
                    stats.components_decoded,
                    stats.executed
                );
            }
            ExitCode::SUCCESS
        }
        Err(failure) => fail(failure),
    }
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
        "fuzz" => command_fuzz(rest.to_vec()),
        "-h" | "--help" | "help" => {
            usage();
            ExitCode::SUCCESS
        }
        other => fail(format!("unknown command: {other}")),
    }
}
