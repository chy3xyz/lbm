#![forbid(unsafe_code)]

//! KnotLang command line interface (ARCH-003 §10.3).

use std::process::ExitCode;

use knot_compiler::{CompilerConfig, analyze_source, compile};
use knot_diagnostics::{CATALOG, Diagnostic};
use knot_harmony::HarmonyStatus;
use knot_ksir::ksir_hash_hex;
use lbm_canonical::CodecLimits;
use lbm_capability::DenyAllHost;
use lbm_interpreter::ExecutionConfig;
use lbm_parser::ParserConfig;
use lbm_runtime::Runtime;
use lbm_verifier::{VerifiedModule, VerifyPolicy, verify};
use serde_json::{Value as Json, json};

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let json = has_flag(&args, "--json");
    let Some(command) = args.first().cloned() else {
        print_help();
        return ExitCode::from(2);
    };
    let rest = args[1..].to_vec();
    let result = match command.as_str() {
        "check" => cmd_check(&rest, json),
        "build" => cmd_build(&rest, json),
        "explain" => cmd_explain(&rest, json),
        "inspect" => cmd_inspect(&rest, json),
        "verify" => cmd_verify(&rest, json),
        "run" => cmd_run(&rest, json),
        "-h" | "--help" | "help" => {
            print_help();
            return ExitCode::SUCCESS;
        }
        other => Err(format!("unknown command `{other}`")),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            if json {
                emit(json!({"ok": false, "error": message}));
            } else {
                eprintln!("knot: {message}");
            }
            ExitCode::FAILURE
        }
    }
}

fn print_help() {
    println!("KnotLang CLI (ARCH-003 v0.3, target LBM 0.1)");
    println!();
    println!("Usage: knot <command> [options] <file>");
    println!();
    println!("Commands:");
    println!("  check <file>    syntax, type and three-source semantic checks");
    println!("  build <file>    compile and emit canonical LBM binary (--out <path>)");
    println!("  explain [file]  explain diagnostic codes and semantic relations");
    println!("  inspect <file>  inspect KSIR / BSIR / binary structure");
    println!("  verify <file>   independently verify the LBM binary");
    println!("  run <file>      execute only after LBM verification succeeds");
    println!();
    println!("Options:");
    println!("  --json            structured JSON output");
    println!("  --out <path>      output path for `build`");
    println!("  --effect <NAME>   allow an LBM effect bit in the host policy");
    println!("  --input <u64,..>  u64 inputs for `run`");
}

fn has_flag(args: &[String], flag: &str) -> bool {
    args.iter().any(|item| item == flag)
}

fn take_option(args: &[String], name: &str) -> Option<String> {
    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        if arg == name {
            return iter.next().cloned();
        }
    }
    None
}

fn take_options(args: &[String], name: &str) -> Vec<String> {
    let mut values = Vec::new();
    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        if arg == name {
            if let Some(value) = iter.next() {
                values.push(value.clone());
            }
        }
    }
    values
}

fn positional(args: &[String]) -> Vec<String> {
    let flags = ["--json", "--out", "--effect", "--input"];
    let mut result = Vec::new();
    let mut skip = false;
    for arg in args {
        if skip {
            skip = false;
            continue;
        }
        if flags.contains(&arg.as_str()) {
            if *arg != "--json" {
                skip = true;
            }
            continue;
        }
        result.push(arg.clone());
    }
    result
}

fn config_from(args: &[String]) -> Result<CompilerConfig, String> {
    let mut config = CompilerConfig::default();
    for effect in take_options(args, "--effect") {
        let bits =
            knot_types_effect(&effect).ok_or_else(|| format!("unknown effect `{effect}`"))?;
        config.policy.allowed_effects |= bits;
    }
    Ok(config)
}

fn knot_types_effect(name: &str) -> Option<lbm_core::EffectSet> {
    Some(match name {
        "PURE" => lbm_core::EffectSet::PURE,
        "FS_READ" => lbm_core::EffectSet::FS_READ,
        "FS_WRITE" => lbm_core::EffectSet::FS_WRITE,
        "NET_CONNECT" => lbm_core::EffectSet::NET_CONNECT,
        "NET_SEND" => lbm_core::EffectSet::NET_SEND,
        "CLOCK_READ" => lbm_core::EffectSet::CLOCK_READ,
        "RANDOM_READ" => lbm_core::EffectSet::RANDOM_READ,
        "PROCESS_SPAWN" => lbm_core::EffectSet::PROCESS_SPAWN,
        "CRYPTO_SIGN" => lbm_core::EffectSet::CRYPTO_SIGN,
        "STATE_MUTATE" => lbm_core::EffectSet::STATE_MUTATE,
        _ => return None,
    })
}

fn read_source(path: &str) -> Result<String, String> {
    std::fs::read_to_string(path).map_err(|error| format!("cannot read `{path}`: {error}"))
}

fn is_lbm_binary(bytes: &[u8]) -> bool {
    bytes.starts_with(b"LBM0")
}

fn verified_from_bytes(bytes: &[u8], policy: &VerifyPolicy) -> Result<VerifiedModule, String> {
    let parsed = lbm_parser::parse_module(bytes, &ParserConfig::default())
        .map_err(|error| format!("LBM binary parse failed: {error}"))?;
    let canonical = lbm_canonical::from_parsed(&parsed, CodecLimits::default())
        .map_err(|error| format!("LBM canonicalization failed: {error}"))?;
    verify(&canonical, policy).map_err(|error| format!("{error}"))
}

fn diagnostic_json(diagnostic: &Diagnostic) -> Json {
    json!({
        "code": diagnostic.code.as_str(),
        "category": diagnostic.category.as_str(),
        "severity": diagnostic.severity.as_str(),
        "message": diagnostic.message,
        "span": diagnostic.span.map(|span| span.to_string()),
        "help": diagnostic.help,
    })
}

fn emit(value: Json) {
    println!(
        "{}",
        serde_json::to_string_pretty(&value).expect("JSON is serializable")
    );
}

fn fail(command: &str, json: bool, message: impl AsRef<str>) -> Result<(), String> {
    let message = message.as_ref();
    if json {
        emit(json!({"command": command, "ok": false, "error": message}));
        Ok(())
    } else {
        Err(message.to_string())
    }
}

fn cmd_check(args: &[String], json: bool) -> Result<(), String> {
    let files = positional(args);
    let Some(path) = files.first() else {
        return Err("usage: knot check <file> [--json]".into());
    };
    let config = config_from(args)?;
    let source = read_source(path)?;
    let (ksir, harmony, diagnostics) = analyze_source(&source, &config);
    let errors: Vec<_> = diagnostics.iter().filter(|d| d.is_error()).collect();
    let statuses: Vec<Json> = harmony
        .as_ref()
        .map(|result| {
            result
                .statuses
                .iter()
                .map(|(check, status)| json!({"check": check.as_str(), "status": status.as_str()}))
                .collect()
        })
        .unwrap_or_default();
    if json {
        emit(json!({
            "command": "check",
            "ok": errors.is_empty(),
            "file": path,
            "diagnostics": diagnostics.iter().map(diagnostic_json).collect::<Vec<_>>(),
            "harmony": statuses,
            "ksir_hash": ksir.as_ref().map(ksir_hash_hex),
        }));
        return Ok(());
    }
    if diagnostics.is_empty() {
        println!("check: OK ({path})");
    } else {
        for diagnostic in &diagnostics {
            println!("{diagnostic}");
        }
    }
    if let Some(harmony) = &harmony {
        println!(
            "Harmony Sema: {}",
            if harmony.passed { "Valid" } else { "REJECTED" }
        );
        for (check, status) in &harmony.statuses {
            if *status != HarmonyStatus::Valid {
                println!("  {}: {}", check.as_str(), status.as_str());
            }
        }
    }
    if !errors.is_empty() {
        return Err(format!("check failed with {} error(s)", errors.len()));
    }
    Ok(())
}

fn cmd_build(args: &[String], json: bool) -> Result<(), String> {
    let files = positional(args);
    let Some(path) = files.first() else {
        return Err("usage: knot build <file> [--out <path>] [--json]".into());
    };
    let config = config_from(args)?;
    let artifact = match compile(&read_source(path)?, &config) {
        Ok(artifact) => artifact,
        Err(error) => return fail("build", json, error.to_string()),
    };
    let out_path = take_option(args, "--out").unwrap_or_else(|| format!("{path}.lbm"));
    std::fs::write(&out_path, &artifact.binary)
        .map_err(|error| format!("cannot write `{out_path}`: {error}"))?;
    if json {
        emit(json!({
            "command": "build",
            "ok": true,
            "input": path,
            "output": out_path,
            "source_hash": hex(&artifact.source_hash),
            "ksir_hash": hex(&artifact.ksir_hash),
            "binary_hash": hex(&artifact.binary_hash),
            "bytes": artifact.binary.len(),
            "harmony_passed": artifact.evidence_metadata.harmony.as_ref().map(|h| h.passed),
            "verified": artifact.evidence_metadata.verification.is_some(),
            "semantic_mappings": artifact
                .evidence_metadata
                .lowering
                .as_ref()
                .map(|m| m.semantic_mapping.len())
                .unwrap_or(0),
        }));
    } else {
        println!("built: {out_path} ({} bytes)", artifact.binary.len());
        println!("binary_hash: {}", hex(&artifact.binary_hash));
        println!("ksir_hash:   {}", hex(&artifact.ksir_hash));
    }
    Ok(())
}

fn cmd_explain(args: &[String], json: bool) -> Result<(), String> {
    let files = positional(args);
    let Some(path) = files.first() else {
        if json {
            emit(json!({
                "command": "explain",
                "ok": true,
                "catalog": CATALOG.iter().map(|code| json!({
                    "code": code.as_str(),
                    "category": code.category().as_str(),
                    "meaning": code.meaning(),
                })).collect::<Vec<_>>(),
            }));
        } else {
            println!("KnotLang diagnostic catalog (ARCH-003 §12.2):");
            for code in CATALOG {
                println!(
                    "  {} [{:12}] {}",
                    code.as_str(),
                    code.category().as_str(),
                    code.meaning()
                );
            }
        }
        return Ok(());
    };
    let config = config_from(args)?;
    let source = read_source(path)?;
    let (ksir, harmony, diagnostics) = analyze_source(&source, &config);
    if json {
        emit(json!({
                "command": "explain",
                "ok": true,
                "file": path,
            "diagnostics": diagnostics.iter().map(diagnostic_json).collect::<Vec<_>>(),
            "materials": ksir.as_ref().map(|k| k.materials.iter().map(|m| m.id.0.clone()).collect::<Vec<_>>()),
            "symbols": ksir.as_ref().map(|k| k.symbols.iter().map(|s| s.id.0.clone()).collect::<Vec<_>>()),
            "meanings": ksir.as_ref().map(|k| k.meanings.iter().map(|m| m.id.0.clone()).collect::<Vec<_>>()),
            "relations": ksir.as_ref().map(|k| k.relations.iter().map(|r| json!({
                "id": r.id.0, "kind": r.kind.as_str(), "source": r.source.0, "target": r.target.0,
                "mapping": r.mapping.rule,
            })).collect::<Vec<_>>()),
            "harmony": harmony.as_ref().map(|h| h.statuses.iter().map(|(c, s)| json!({
                "check": c.as_str(), "status": s.as_str(),
            })).collect::<Vec<_>>()),
        }));
        return Ok(());
    }
    println!("explain: {path}");
    for diagnostic in &diagnostics {
        println!("  {diagnostic}");
        if let Some(help) = &diagnostic.help {
            println!("    help: {help}");
        }
    }
    if let Some(ksir) = &ksir {
        println!(
            "Materials: {}",
            ksir.materials
                .iter()
                .map(|m| m.id.0.as_str())
                .collect::<Vec<_>>()
                .join(", ")
        );
        println!(
            "Symbols:   {}",
            ksir.symbols
                .iter()
                .map(|s| s.id.0.as_str())
                .collect::<Vec<_>>()
                .join(", ")
        );
        println!(
            "Meanings:  {}",
            ksir.meanings
                .iter()
                .map(|m| m.id.0.as_str())
                .collect::<Vec<_>>()
                .join(", ")
        );
        for relation in &ksir.relations {
            println!(
                "Relation: {} {} -> {} ({})",
                relation.kind.as_str(),
                relation.source.0,
                relation.target.0,
                relation.mapping.rule
            );
        }
    }
    if let Some(harmony) = &harmony {
        for (check, status) in &harmony.statuses {
            println!("Harmony {}: {}", check.as_str(), status.as_str());
        }
    }
    Ok(())
}

fn cmd_inspect(args: &[String], json: bool) -> Result<(), String> {
    let files = positional(args);
    let Some(path) = files.first() else {
        return Err("usage: knot inspect <file> [--json]".into());
    };
    let config = config_from(args)?;
    let bytes = std::fs::read(path).map_err(|error| format!("cannot read `{path}`: {error}"))?;
    if is_lbm_binary(&bytes) {
        let parsed = lbm_parser::parse_module(&bytes, &ParserConfig::default())
            .map_err(|error| format!("LBM binary parse failed: {error}"))?;
        let canonical = lbm_canonical::from_parsed(&parsed, CodecLimits::default())
            .map_err(|error| format!("LBM canonicalization failed: {error}"))?;
        let module = canonical.module();
        let functions: Vec<String> = module
            .functions
            .iter()
            .map(|function| format!("{}:{}", function.id.0, function.name_id))
            .collect();
        if json {
            emit(json!({
                "command": "inspect", "ok": true, "kind": "lbm_binary", "file": path,
                "magic": "LBM0", "abi": module.header.abi_version,
                "module_id": module.header.module_id.0,
                "module_hash": hex(&canonical.module_hash()),
                "functions": functions,
                "effects": module.effects.declared.names(),
                "capabilities": module.capabilities.entries.len(),
                "sections": parsed.sections.len(),
            }));
        } else {
            println!(
                "LBM binary: {} (ABI {})",
                module.header.module_id, module.header.abi_version
            );
            println!("module_hash: {}", hex(&canonical.module_hash()));
            println!("functions:   {}", functions.join(", "));
            println!("effects:     {}", module.effects.declared);
            println!("capabilities: {}", module.capabilities.entries.len());
            println!("sections:    {}", parsed.sections.len());
        }
        return Ok(());
    }
    let source = String::from_utf8(bytes)
        .map_err(|_| format!("`{path}` is neither UTF-8 source nor LBM0 binary"))?;
    let artifact = match compile(&source, &config) {
        Ok(artifact) => artifact,
        Err(error) => return fail("inspect", json, error.to_string()),
    };
    let canonical = artifact
        .canonical()
        .ok_or("inspection could not parse generated binary")?;
    let module = canonical.module();
    let functions: Vec<String> = module
        .functions
        .iter()
        .map(|function| format!("{} blocks={}", function.name_id, function.blocks.len()))
        .collect();
    if json {
        emit(json!({
            "command": "inspect", "ok": true, "kind": "knot_source", "file": path,
            "ksir_hash": hex(&artifact.ksir_hash),
            "binary_hash": hex(&artifact.binary_hash),
            "materials": artifact.evidence_metadata.harmony.as_ref().map(|_| 0),
            "bsir": {
                "module_id": module.header.module_id.0,
                "types": module.types.len(),
                "functions": functions,
                "effects": module.effects.declared.names(),
                "capabilities": module.capabilities.entries.len(),
            },
            "semantic_mappings": artifact
                .evidence_metadata
                .lowering
                .as_ref()
                .map(|metadata| metadata.semantic_mapping.len())
                .unwrap_or(0),
        }));
    } else {
        println!("KSIR hash:   {}", hex(&artifact.ksir_hash));
        println!("Binary hash: {}", hex(&artifact.binary_hash));
        println!("BSIR module: {}", module.header.module_id);
        println!("types:       {}", module.types.len());
        println!("functions:   {}", functions.join(", "));
        println!("effects:     {}", module.effects.declared);
        println!("capabilities: {}", module.capabilities.entries.len());
        println!(
            "semantic mappings: {}",
            artifact
                .evidence_metadata
                .lowering
                .as_ref()
                .map(|metadata| metadata.semantic_mapping.len())
                .unwrap_or(0)
        );
    }
    Ok(())
}

fn cmd_verify(args: &[String], json: bool) -> Result<(), String> {
    let files = positional(args);
    let Some(path) = files.first() else {
        return Err("usage: knot verify <file> [--json]".into());
    };
    let config = config_from(args)?;
    let bytes = std::fs::read(path).map_err(|error| format!("cannot read `{path}`: {error}"))?;
    let verified = if is_lbm_binary(&bytes) {
        verified_from_bytes(&bytes, &config.policy)?
    } else {
        match compile(
            &String::from_utf8(bytes).map_err(|_| "invalid UTF-8 source".to_string())?,
            &config,
        ) {
            Ok(artifact) => verified_from_bytes(&artifact.binary, &config.policy)?,
            Err(error) => return fail("verify", json, error.to_string()),
        }
    };
    let report = verified.report();
    if json {
        emit(json!({
            "command": "verify", "ok": report.accepted(), "file": path,
            "module_hash": hex(&report.module_hash), "policy_hash": hex(&report.policy_hash),
            "checks_performed": report.checks_performed,
            "syntax_valid": report.syntax_valid,
            "type_valid": report.type_valid,
            "control_flow_valid": report.control_flow_valid,
            "effect_valid": report.effect_valid,
            "capability_valid": report.capability_valid,
            "resource_valid": report.resource_valid,
            "diagnostics": report.diagnostics.iter().map(|d| format!("{:?}: {}", d.code, d.message)).collect::<Vec<_>>(),
        }));
        return Ok(());
    }
    print!("{report}");
    if !report.accepted() {
        return Err("LBM verification failed".into());
    }
    Ok(())
}

fn cmd_run(args: &[String], json: bool) -> Result<(), String> {
    let files = positional(args);
    let Some(path) = files.first() else {
        return Err("usage: knot run <file> [--input u64,..] [--json]".into());
    };
    let config = config_from(args)?;
    let bytes = std::fs::read(path).map_err(|error| format!("cannot read `{path}`: {error}"))?;
    let verified = if is_lbm_binary(&bytes) {
        verified_from_bytes(&bytes, &config.policy)?
    } else {
        match compile(
            &String::from_utf8(bytes).map_err(|_| "invalid UTF-8 source".to_string())?,
            &config,
        ) {
            Ok(artifact) => verified_from_bytes(&artifact.binary, &config.policy)?,
            Err(error) => return fail("run", json, error.to_string()),
        }
    };
    // `run` always re-verifies before execution (§10.3).
    let inputs = parse_inputs(&take_option(args, "--input").unwrap_or_default())?;
    let runtime = Runtime::new(ExecutionConfig::default()).bind_policy(&config.policy);
    let mut host = DenyAllHost;
    let outcome = runtime
        .run_with_inputs(&verified, &inputs, &mut host)
        .map_err(|error| format!("runtime refused execution: {error}"))?;
    let outputs: Vec<String> = outcome
        .result
        .outputs
        .iter()
        .map(|value| format!("{value:?}"))
        .collect();
    if json {
        emit(json!({
            "command": "run", "ok": true, "file": path,
            "status": format!("{:?}", outcome.result.status),
            "outputs": outputs,
            "fuel_consumed": outcome.result.fuel_consumed,
            "memory_peak": outcome.result.memory_peak,
            "evidence_digest": hex(&lbm_evidence::evidence_digest(&outcome.evidence)),
        }));
    } else {
        println!("run: {:?}", outcome.result.status);
        println!("outputs: {}", outputs.join(", "));
        println!("fuel:    {}", outcome.result.fuel_consumed);
        println!("memory:  {}", outcome.result.memory_peak);
        println!(
            "evidence: {}",
            hex(&lbm_evidence::evidence_digest(&outcome.evidence))
        );
    }
    Ok(())
}

fn parse_inputs(text: &str) -> Result<Vec<lbm_interpreter::Value>, String> {
    if text.trim().is_empty() {
        return Ok(Vec::new());
    }
    text.split(',')
        .map(|item| {
            let value = item
                .trim()
                .parse::<u64>()
                .map_err(|_| format!("invalid u64 input `{item}`"))?;
            Ok(lbm_interpreter::Value::U64(value))
        })
        .collect()
}

fn hex(hash: &lbm_core::Hash256) -> String {
    hex::encode(hash.0)
}
