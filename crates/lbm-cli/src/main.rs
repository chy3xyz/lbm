//! `lbm` command line tool for LBM 0.1.

#![forbid(unsafe_code)]

use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use lbm_sdk::*;
use serde_json::json;

/// Stable machine-readable CLI schema (ADR-017). Every `--json` invocation
/// prints one document: `{ schema, command, ok, data, error }`.
const CLI_JSON_SCHEMA: &str = "lbm-cli/1";

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    if args.is_empty() {
        print_help();
        return ExitCode::from(2);
    }
    match args[0].as_str() {
        "build" => cmd_build(&args[1..]),
        "plan" => cmd_plan(&args[1..]),
        "hash" => cmd_hash(&args[1..]),
        "inspect" => cmd_inspect(&args[1..]),
        "verify" => cmd_verify(&args[1..]),
        "run" => cmd_run(&args[1..]),
        "prove" => cmd_prove(&args[1..]),
        "wasm" => cmd_wasm(&args[1..]),
        "capsule" => cmd_capsule(&args[1..]),
        "registry" => cmd_registry(&args[1..]),
        "policy" => cmd_policy(&args[1..]),
        "help" | "--help" | "-h" => {
            print_help();
            ExitCode::SUCCESS
        }
        "version" | "--version" | "-V" => {
            if args[1..].iter().any(|arg| arg == "--json") {
                emit_json(
                    "version",
                    true,
                    json!({
                        "cli_version": env!("CARGO_PKG_VERSION"),
                        "format_version": format!(
                            "{}.{}.{}",
                            lbm_sdk::SPEC_VERSION_MAJOR,
                            lbm_sdk::SPEC_VERSION_MINOR,
                            lbm_sdk::SPEC_VERSION_PATCH
                        ),
                        "abi_version": lbm_sdk::ABI_VERSION,
                    }),
                    None,
                );
            } else {
                println!("{}", version_line());
            }
            ExitCode::SUCCESS
        }
        other => {
            eprintln!("unknown command: {other}");
            print_help();
            ExitCode::from(2)
        }
    }
}

fn version_line() -> String {
    format!(
        "lbm {} (module format {}.{}.{}, ABI {})",
        env!("CARGO_PKG_VERSION"),
        lbm_sdk::SPEC_VERSION_MAJOR,
        lbm_sdk::SPEC_VERSION_MINOR,
        lbm_sdk::SPEC_VERSION_PATCH,
        lbm_sdk::ABI_VERSION
    )
}

fn print_help() {
    println!(
        r#"lbm 0.1 - reference command line tool

USAGE:
  lbm build <example> [-o out.lbm] [--json]   build a built-in example module
  lbm plan build <plan.json> [-o out.lbm] [--mode ir|binary] [--goal <text>]
            [--max-fuel N] [--max-memory N] [--json]
      lower a declarative ProgramPlan JSON to a canonical module
      (default output: <plan>.lbm next to the plan; binary mode is parsed
      and canonicalized before writing)
  lbm hash <module.lbm> [--json]     print canonical module hash and section table
  lbm inspect <module.lbm> [--json]  render HumanView
  lbm verify <module.lbm> [--json] [--example-policy <name>] [--max-fuel N] [--max-memory N]
  lbm run <module.lbm> [--function N] [--input <type:value>]... [--json]
            [--now N] [--revoke <revocation-id>]...
            [--evidence-key <64-hex-seed> [--evidence-signer <id>]]
            [--example-policy <name>] [--fuel N] [--memory N] [--timeout-ms N]
      inputs (repeatable, in parameter order):
        u64:<n> | bool:<true|false> | bytes:<text> | bytes:hex:<hex> |
        hash256:<64 hex>
      capability lifecycle (enforced before the host is invoked):
        --now N supplies the host clock; timed grants fail closed (expired)
        without it. --revoke <id> marks a revocation id as revoked
      execution budgets: --fuel and --memory are deterministic ceilings.
        --timeout-ms N enables an opt-in wall-clock guard (default 0 = no
        wall-clock deadline, deterministic fuel-only mode); when enabled it
        is capped by the module budget and host calls receive the remaining
        budget.
      --evidence-key signs the execution evidence with that Ed25519 seed
        (default signer id "local.example", override with --evidence-signer)
        and prints the evidence digest and signature.
  lbm prove <module.lbm> --function N --property <P> [--json]
            [--example-policy <name>] [--max-u64 N] [--smt] [--record out.json]
      properties: no-trap | no-overflow | no-div | returns:<u64,...>
      --smt prints an SMT-LIB2 script instead of running the built-in engines
  lbm wasm <module.lbm> --function N -o <out.wasm> [--json] [--example-policy <name>]
  lbm capsule build <out.scp> <name>=<module.lbm> [...] [--json]
  lbm capsule inspect <capsule.scp> [--json]
  lbm registry add <dir> <module.lbm> --name <name> [--json] [policy options]
  lbm registry list <dir> [--json]
  lbm registry instantiate <dir> <module-hash> [--json] [policy options]
  lbm registry revoke <dir> <module-hash> <reason> [--json]
  lbm policy hash [policy options] [--json]
      print the canonical policy hash and policy fields
  lbm policy sign <out.policy> [policy options] --key <64-hex-seed> [--signer <id>] [--json]
      write a signed policy bundle (Ed25519 over the policy hash)
  lbm policy inspect <out.policy> [--json]
      decode a signed policy bundle and print its policy and signer
  lbm policy verify <out.policy> [--key <64-hex-pubkey>] [--hash <64-hex>]
            [--signer <id>] [--json]
      check the signature under a verifying key and/or pin the policy hash
  lbm help
  lbm --version [--json]             print CLI, spec and ABI versions

JSON OUTPUT:
  every command accepts --json and prints one document:
  {{"schema":"lbm-cli/1","command":"verify","ok":true,"data":{{...}},"error":null}}
  Errors keep the envelope (ok=false, error=<message>) and the exit code.
  See docs/guide/observability.md for the per-command data schema.

POLICY OPTIONS (inspect / verify / run / prove / wasm / registry add|instantiate):
  [--example-policy <name>] [--max-fuel N] [--max-memory N]
  [--allow-effects <name[,name...]>]...
      add effects to the allowed set (PURE, FS_READ, FS_WRITE, NET_CONNECT,
      NET_SEND, CLOCK_READ, RANDOM_READ, PROCESS_SPAWN, CRYPTO_SIGN,
      STATE_MUTATE)
  [--allow-capability <OPERATION>[:<revocation-id>[:<quota>]]]...
      add a wildcard host grant; quota 0 means unlimited
  [--policy-bundle <file> [--policy-key <64-hex> | --policy-hash <64-hex>]
   [--policy-signer <id>]]
      load the policy from a signed bundle instead of the flags above;
      --policy-key checks the signer's Ed25519 signature, --policy-hash pins
      the expected policy hash (at least one is required)

EXIT CODES:
  0 success (accepted / proved); 1 rejected, refuted, trap or runtime failure;
  2 usage or malformed command line

EXAMPLES:
  arithmetic, file-digest, branch, division, emit"#
    );
}

fn take_option(args: &[String], name: &str) -> Option<String> {
    let position = args.iter().position(|arg| arg == name)?;
    args.get(position + 1).cloned()
}

fn take_all_options(args: &[String], name: &str) -> Result<Vec<String>, String> {
    let mut values = Vec::new();
    let mut index = 0;
    while index < args.len() {
        if args[index] == name {
            let Some(value) = args.get(index + 1) else {
                return Err(format!("missing value for {name}"));
            };
            values.push(value.clone());
            index += 2;
        } else {
            index += 1;
        }
    }
    Ok(values)
}

fn positional(args: &[String]) -> Vec<String> {
    let mut out = Vec::new();
    let mut index = 0;
    while index < args.len() {
        let arg = &args[index];
        if arg == "--json" || arg == "--smt" {
            index += 1;
            continue;
        }
        if arg.starts_with("--") || arg == "-o" {
            index += 2;
            continue;
        }
        out.push(arg.clone());
        index += 1;
    }
    out
}

fn parse_u64(text: &str) -> Result<u64, String> {
    text.parse::<u64>()
        .map_err(|_| format!("invalid integer: {text}"))
}

fn format_value(value: &Value) -> String {
    match value {
        Value::Unit => "unit".into(),
        Value::Bool(inner) => format!("bool({inner})"),
        Value::U64(inner) => format!("u64({inner})"),
        Value::Bytes(bytes) => format!("bytes[{}]", bytes.len()),
        Value::Hash256(hash) => format!("hash256({hash})"),
    }
}

fn wants_json(args: &[String]) -> bool {
    args.iter().any(|arg| arg == "--json")
}

/// Emit the stable JSON envelope (one object per invocation).
fn emit_json(command: &str, ok: bool, data: serde_json::Value, error: Option<&str>) {
    let document = json!({
        "schema": CLI_JSON_SCHEMA,
        "command": command,
        "ok": ok,
        "data": data,
        "error": error,
    });
    println!(
        "{}",
        serde_json::to_string(&document).unwrap_or_else(|_| "{}".to_string())
    );
}

fn fail(command: &str, json: bool, code: u8, message: impl AsRef<str>) -> ExitCode {
    let message = message.as_ref();
    if json {
        emit_json(command, false, serde_json::Value::Null, Some(message));
    } else {
        eprintln!("{message}");
    }
    ExitCode::from(code)
}

fn load_for(command: &str, json: bool, args: &[String]) -> Result<CanonicalModule, ExitCode> {
    load(args).map_err(|error| fail(command, json, 1, error))
}

fn policy_or_usage_for(
    command: &str,
    json: bool,
    args: &[String],
) -> Result<VerifyPolicy, ExitCode> {
    build_policy(args).map_err(|error| fail(command, json, 2, error))
}

fn value_json(value: &Value) -> serde_json::Value {
    match value {
        Value::Unit => json!({"type": "unit", "value": null}),
        Value::Bool(inner) => json!({"type": "bool", "value": inner}),
        Value::U64(inner) => json!({"type": "u64", "value": inner.to_string()}),
        Value::Bytes(bytes) => {
            json!({"type": "bytes", "length": bytes.len(), "hex": hex::encode(bytes)})
        }
        Value::Hash256(hash) => json!({"type": "hash256", "value": hash.to_string()}),
    }
}

fn sections_json(module: &CanonicalModule) -> serde_json::Value {
    serde_json::Value::Array(
        module
            .present_sections()
            .iter()
            .map(|section| json!({"name": section.name(), "code": section.code()}))
            .collect(),
    )
}

fn report_json(report: &VerificationReport) -> serde_json::Value {
    json!({
        "module_hash": report.module_hash.to_string(),
        "policy_hash": report.policy_hash.to_string(),
        "accepted": report.accepted(),
        "checks": report.checks_performed,
        "syntax_valid": report.syntax_valid,
        "type_valid": report.type_valid,
        "control_flow_valid": report.control_flow_valid,
        "effect_valid": report.effect_valid,
        "capability_valid": report.capability_valid,
        "resource_valid": report.resource_valid,
        "diagnostics": report
            .diagnostics
            .iter()
            .map(|diagnostic| json!({
                "code": diagnostic.code.as_str(),
                "function": diagnostic.function.map(|id| id.raw()),
                "block": diagnostic.block.map(|id| id.raw()),
                "instruction": diagnostic.instruction,
                "opcode": diagnostic.opcode.map(|opcode| opcode.raw()),
                "message": diagnostic.message,
            }))
            .collect::<Vec<_>>(),
    })
}

fn event_json(event: &ExecutionEvent) -> serde_json::Value {
    match event {
        ExecutionEvent::FunctionEntered { function, depth } => {
            json!({"event": "function_entered", "function": function.raw(), "depth": depth})
        }
        ExecutionEvent::FunctionReturned {
            function,
            depth,
            outputs,
        } => {
            json!({"event": "function_returned", "function": function.raw(), "depth": depth, "outputs": outputs})
        }
        ExecutionEvent::CapabilityRequested {
            capability,
            operation,
        } => {
            json!({"event": "capability_requested", "capability": capability, "operation": operation})
        }
        ExecutionEvent::TrapRaised { code } => {
            json!({"event": "trap_raised", "code": code.raw()})
        }
        ExecutionEvent::Finished {
            status,
            fuel_consumed,
            memory_peak,
        } => {
            json!({"event": "finished", "status": status, "fuel_consumed": fuel_consumed, "memory_peak": memory_peak})
        }
    }
}

fn build_policy(args: &[String]) -> Result<VerifyPolicy, String> {
    if let Some(path) = take_option(args, "--policy-bundle") {
        return load_policy_bundle(args, &path);
    }
    let mut policy = match take_option(args, "--example-policy") {
        Some(name) => example_policy(&name),
        None => VerifyPolicy::default(),
    };
    if let Some(value) = take_option(args, "--max-fuel") {
        policy.max_fuel = parse_u64(&value)?;
    }
    if let Some(value) = take_option(args, "--max-memory") {
        policy.max_memory = parse_u64(&value)?;
    }
    for raw in take_all_options(args, "--allow-effects")? {
        let names: Vec<String> = raw
            .split(',')
            .map(str::trim)
            .filter(|name| !name.is_empty())
            .map(str::to_string)
            .collect();
        let effects = parse_effects(&names).map_err(|error| error.to_string())?;
        policy.allowed_effects = policy.allowed_effects.union(effects);
    }
    for raw in take_all_options(args, "--allow-capability")? {
        policy
            .allowed_capabilities
            .push(parse_capability_grant(&raw)?);
    }
    Ok(policy)
}

fn parse_seed_hex(text: &str) -> Result<[u8; 32], String> {
    let bytes = hex::decode(text.trim()).map_err(|_| {
        "invalid signing seed: expected 64 hex characters (32-byte Ed25519 seed)".to_string()
    })?;
    let mut seed = [0u8; 32];
    if bytes.len() != 32 {
        return Err(
            "invalid signing seed: expected 64 hex characters (32-byte Ed25519 seed)".into(),
        );
    }
    seed.copy_from_slice(&bytes);
    Ok(seed)
}

fn parse_verifying_key_hex(text: &str) -> Result<[u8; 32], String> {
    let bytes = hex::decode(text.trim()).map_err(|_| {
        "invalid verifying key: expected 64 hex characters (32-byte Ed25519 public key)".to_string()
    })?;
    if bytes.len() != 32 {
        return Err(
            "invalid verifying key: expected 64 hex characters (32-byte Ed25519 public key)".into(),
        );
    }
    let mut key = [0u8; 32];
    key.copy_from_slice(&bytes);
    Ok(key)
}

/// Load a signed policy bundle for any policy-taking command. The receiver
/// must authenticate it: either verify the signer's Ed25519 signature with
/// `--policy-key` or pin the expected `--policy-hash` (or both). Signing only
/// proves distribution origin; the receiver's own verifier still checks the
/// module under the resulting policy.
fn load_policy_bundle(args: &[String], path: &str) -> Result<VerifyPolicy, String> {
    let conflicting = [
        "--example-policy",
        "--max-fuel",
        "--max-memory",
        "--allow-effects",
        "--allow-capability",
    ]
    .iter()
    .any(|flag| args.iter().any(|arg| arg == flag));
    if conflicting {
        return Err(
            "--policy-bundle cannot be combined with individual policy options".to_string(),
        );
    }
    let bytes =
        fs::read(path).map_err(|error| format!("cannot read policy bundle '{path}': {error}"))?;
    let bundle = SignedPolicy::decode(&bytes)
        .map_err(|error| format!("invalid policy bundle '{path}': {error}"))?;
    let key_hex = take_option(args, "--policy-key");
    let pin_hex = take_option(args, "--policy-hash");
    let expected_signer = take_option(args, "--policy-signer");
    if key_hex.is_none() && pin_hex.is_none() {
        return Err(
            "--policy-bundle requires --policy-key <64-hex> or --policy-hash <64-hex>".into(),
        );
    }
    if let Some(expected) = expected_signer {
        if bundle.signer_id != expected {
            return Err(format!(
                "policy bundle signer '{}' does not match expected '{expected}'",
                bundle.signer_id
            ));
        }
    }
    if let Some(raw) = key_hex {
        let key = parse_verifying_key_hex(&raw)?;
        if !bundle.verify_key_bytes(&key) {
            return Err(format!(
                "policy bundle '{path}' signature is not valid for the supplied key"
            ));
        }
    }
    if let Some(raw) = pin_hex {
        let expected = Hash256::from_hex(raw.trim())
            .ok_or_else(|| format!("invalid pinned policy hash '{raw}'"))?;
        if bundle.policy.hash() != expected {
            return Err(format!(
                "policy bundle hash {} does not match pinned hash {expected}",
                bundle.policy.hash()
            ));
        }
    }
    Ok(bundle.policy)
}

fn capability_json(grant: &CapabilityGrant) -> serde_json::Value {
    json!({
        "capability_id": grant.capability_id,
        "resource_id": grant.resource_id,
        "operation": grant.operation,
        "scope": grant.scope,
        "quota": grant.quota,
        "expiry": grant.expiry,
        "delegation_policy": grant.delegation_policy,
        "revocation_id": grant.revocation_id,
    })
}

fn policy_json(policy: &VerifyPolicy) -> serde_json::Value {
    json!({
        "policy_hash": policy.hash().to_string(),
        "allowed_effects": format!("{:016x}", policy.allowed_effects.bits()),
        "effect_names": policy.allowed_effects.names(),
        "max_fuel": policy.max_fuel,
        "max_memory": policy.max_memory,
        "capabilities": policy
            .allowed_capabilities
            .iter()
            .map(capability_json)
            .collect::<Vec<_>>(),
    })
}

fn print_policy(policy: &VerifyPolicy) {
    println!("policy_hash   : {}", policy.hash());
    println!(
        "allowed_effects: {:016x} ({})",
        policy.allowed_effects.bits(),
        policy.allowed_effects.names().join(",")
    );
    println!("max_fuel      : {}", policy.max_fuel);
    println!("max_memory    : {}", policy.max_memory);
    println!("capabilities  : {}", policy.allowed_capabilities.len());
    for grant in &policy.allowed_capabilities {
        println!(
            "  {} {} {} {} quota={} expiry={} delegation={} revocation={}",
            grant.operation,
            grant.capability_id,
            grant.resource_id,
            grant.scope,
            grant.quota,
            grant.expiry,
            grant.delegation_policy,
            grant.revocation_id
        );
    }
}

/// `OPERATION[:REVOCATION_ID[:QUOTA]]` -> wildcard host grant. An empty
/// revocation id covers capabilities with any revocation id; quota 0 is
/// unlimited.
fn parse_capability_grant(text: &str) -> Result<CapabilityGrant, String> {
    let mut parts = text.split(':');
    let operation = parts.next().unwrap_or("").trim();
    if operation.is_empty() {
        return Err(format!(
            "invalid capability grant '{text}' (expected OPERATION[:REVOCATION_ID[:QUOTA]])"
        ));
    }
    let revocation_id = parts.next().unwrap_or("").trim().to_string();
    let quota = match parts.next() {
        Some(raw) => raw
            .trim()
            .parse::<u64>()
            .map_err(|_| format!("invalid capability quota: {raw}"))?,
        None => 0,
    };
    if parts.next().is_some() {
        return Err(format!(
            "invalid capability grant '{text}' (expected OPERATION[:REVOCATION_ID[:QUOTA]])"
        ));
    }
    Ok(host_grant(operation, &revocation_id, quota))
}

fn load(args: &[String]) -> Result<CanonicalModule, String> {
    let path = positional(args)
        .into_iter()
        .next()
        .ok_or_else(|| "missing module path".to_string())?;
    let bytes = fs::read(&path).map_err(|error| format!("cannot read {path}: {error}"))?;
    decode_module(&bytes).map_err(|error| format!("cannot decode {path}: {error}"))
}

fn cmd_build(args: &[String]) -> ExitCode {
    let json_mode = wants_json(args);
    let Some(name) = positional(args).into_iter().next() else {
        return fail(
            "build",
            json_mode,
            2,
            "usage: lbm build <example> [-o out.lbm]",
        );
    };
    let module = match build_example(&name) {
        Ok(module) => module,
        Err(error) => return fail("build", json_mode, 1, format!("build failed: {error}")),
    };
    let output = take_option(args, "-o")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(format!("{name}.lbm")));
    if let Err(error) = fs::write(&output, module.bytes()) {
        return fail(
            "build",
            json_mode,
            1,
            format!("cannot write {}: {error}", output.display()),
        );
    }
    if json_mode {
        emit_json(
            "build",
            true,
            json!({
                "example": name,
                "output": output.display().to_string(),
                "module_hash": module.module_hash().to_string(),
                "size": module.bytes().len(),
                "sections": sections_json(&module),
            }),
            None,
        );
    } else {
        println!("built {}", output.display());
        println!("module_hash : {}", module.module_hash());
        println!("size        : {} bytes", module.bytes().len());
        println!("sections    : {:?}", module.present_sections());
    }
    ExitCode::SUCCESS
}

fn cmd_hash(args: &[String]) -> ExitCode {
    let json_mode = wants_json(args);
    let module = match load_for("hash", json_mode, args) {
        Ok(module) => module,
        Err(code) => return code,
    };
    if json_mode {
        emit_json(
            "hash",
            true,
            json!({
                "module_hash": module.module_hash().to_string(),
                "module_id": module.module().header.module_id.to_string(),
                "version": module.module().header.version.to_string(),
                "size": module.bytes().len(),
                "sections": sections_json(&module),
            }),
            None,
        );
    } else {
        println!("module_hash : {}", module.module_hash());
        println!("module_id   : {}", module.module().header.module_id);
        println!("version     : {}", module.module().header.version);
        println!("size        : {} bytes", module.bytes().len());
        for section in module.present_sections() {
            println!(
                "section     : {} (0x{:04x})",
                section.name(),
                section.code()
            );
        }
    }
    ExitCode::SUCCESS
}

fn cmd_inspect(args: &[String]) -> ExitCode {
    let json_mode = wants_json(args);
    let module = match load_for("inspect", json_mode, args) {
        Ok(module) => module,
        Err(code) => return code,
    };
    let policy_requested = [
        "--example-policy",
        "--max-fuel",
        "--max-memory",
        "--allow-effects",
        "--allow-capability",
        "--policy-bundle",
    ]
    .iter()
    .any(|flag| args.iter().any(|arg| arg == flag));
    let report = if policy_requested {
        let policy = match policy_or_usage_for("inspect", json_mode, args) {
            Ok(policy) => policy,
            Err(code) => return code,
        };
        verify(&module, &policy).ok().map(|v| v.report().clone())
    } else {
        None
    };
    let Some(view) = generate_checked(&module, report.as_ref()) else {
        return fail(
            "inspect",
            json_mode,
            1,
            "HumanView failed its module hash traceability check",
        );
    };
    if json_mode {
        let view_json = serde_json::from_str(&view.to_json())
            .unwrap_or_else(|_| json!({"raw": view.to_json()}));
        emit_json("inspect", true, view_json, None);
    } else {
        print!("{}", view.render_text());
    }
    ExitCode::SUCCESS
}

fn cmd_verify(args: &[String]) -> ExitCode {
    let json_mode = wants_json(args);
    let module = match load_for("verify", json_mode, args) {
        Ok(module) => module,
        Err(code) => return code,
    };
    let policy = match policy_or_usage_for("verify", json_mode, args) {
        Ok(policy) => policy,
        Err(code) => return code,
    };
    match verify(&module, &policy) {
        Ok(verified) => {
            if json_mode {
                emit_json(
                    "verify",
                    true,
                    json!({
                        "verdict": "ACCEPTED",
                        "module_hash": verified.module_hash().to_string(),
                        "report": report_json(verified.report()),
                    }),
                    None,
                );
            } else {
                print!("{}", verified.report());
                println!("verdict     : ACCEPTED");
            }
            ExitCode::SUCCESS
        }
        Err(error) => {
            if json_mode {
                emit_json(
                    "verify",
                    false,
                    json!({
                        "verdict": "REJECTED",
                        "report": report_json(&error.report),
                    }),
                    Some(&error.to_string()),
                );
            } else {
                print!("{}", error.report);
                println!("verdict     : REJECTED");
            }
            ExitCode::from(1)
        }
    }
}

fn cmd_run(args: &[String]) -> ExitCode {
    let json_mode = wants_json(args);
    let module = match load_for("run", json_mode, args) {
        Ok(module) => module,
        Err(code) => return code,
    };
    let policy = match policy_or_usage_for("run", json_mode, args) {
        Ok(policy) => policy,
        Err(code) => return code,
    };
    let verified = match verify(&module, &policy) {
        Ok(verified) => verified,
        Err(error) => {
            return fail(
                "run",
                json_mode,
                1,
                format!("verification rejected the module: {error}"),
            );
        }
    };
    let mut config = ExecutionConfig::default();
    if let Some(value) = take_option(args, "--fuel").and_then(|v| parse_u64(&v).ok()) {
        config.fuel_limit = value;
    }
    if let Some(value) = take_option(args, "--memory").and_then(|v| parse_u64(&v).ok()) {
        config.memory_limit = value;
    }
    if let Some(value) = take_option(args, "--timeout-ms").and_then(|v| parse_u64(&v).ok()) {
        config.timeout_ms = value;
    }
    let raw_inputs = match take_all_options(args, "--input") {
        Ok(values) => values,
        Err(error) => return fail("run", json_mode, 2, error),
    };
    let mut inputs = Vec::with_capacity(raw_inputs.len());
    for raw in &raw_inputs {
        match parse_input(raw) {
            Ok(value) => inputs.push(value),
            Err(error) => return fail("run", json_mode, 2, error),
        }
    }
    let function = match take_option(args, "--function") {
        Some(raw) => match raw.parse::<u32>() {
            Ok(id) => Some(FunctionId(id)),
            Err(_) => return fail("run", json_mode, 2, format!("invalid function id: {raw}")),
        },
        None if args.iter().any(|arg| arg == "--function") => {
            return fail("run", json_mode, 2, "missing value for --function");
        }
        None => None,
    };
    let mut host = LocalHost::new(".");
    if args.iter().any(|arg| arg == "--now") {
        let Some(raw) = take_option(args, "--now") else {
            return fail("run", json_mode, 2, "missing value for --now");
        };
        match parse_u64(&raw) {
            Ok(now) => host = host.with_clock(now),
            Err(error) => return fail("run", json_mode, 2, format!("invalid --now: {error}")),
        }
    }
    let revoked = match take_all_options(args, "--revoke") {
        Ok(values) => values,
        Err(error) => return fail("run", json_mode, 2, error),
    };
    for revocation_id in revoked {
        if revocation_id.is_empty() {
            return fail(
                "run",
                json_mode,
                2,
                "invalid --revoke: revocation id must not be empty",
            );
        }
        host = host.with_revoked(revocation_id);
    }
    let evidence_key = match take_option(args, "--evidence-key") {
        Some(raw) => match hex::decode(raw.trim()) {
            Ok(bytes) if bytes.len() == 32 => {
                let mut seed = [0u8; 32];
                seed.copy_from_slice(&bytes);
                Some(signing_key_from_seed(seed))
            }
            _ => {
                return fail(
                    "run",
                    json_mode,
                    2,
                    "invalid --evidence-key: expected 64 hex characters (32-byte seed)",
                );
            }
        },
        None if args.iter().any(|arg| arg == "--evidence-key") => {
            return fail("run", json_mode, 2, "missing value for --evidence-key");
        }
        None => None,
    };
    let evidence_signer =
        take_option(args, "--evidence-signer").unwrap_or_else(|| "local.example".into());
    let runtime = Runtime::new(config).bind_policy(&policy);
    let mut events: Vec<ExecutionEvent> = Vec::new();
    let outcome = if json_mode {
        match function {
            Some(function) => runtime.run_function_with_events(
                &verified,
                function,
                &inputs,
                &mut host,
                &mut events,
            ),
            None => runtime.run_with_inputs_and_events(&verified, &inputs, &mut host, &mut events),
        }
    } else {
        match function {
            Some(function) => runtime.run_function(&verified, function, &inputs, &mut host),
            None => runtime.run_with_inputs(&verified, &inputs, &mut host),
        }
    };
    match outcome {
        Ok(outcome) => {
            let digest = evidence_digest(&outcome.evidence);
            let signed = evidence_key
                .as_ref()
                .map(|key| SignedEvidence::sign(key, &evidence_signer, &outcome.evidence));
            if json_mode {
                let mut data = json!({
                    "status": outcome.result.status.label(),
                    "succeeded": outcome.result.succeeded(),
                    "fuel_used": outcome.result.fuel_consumed,
                    "memory_peak": outcome.result.memory_peak,
                    "outputs": outcome
                        .result
                        .outputs
                        .iter()
                        .map(value_json)
                        .collect::<Vec<_>>(),
                    "emitted": outcome.result.emitted.len(),
                    "evidence_digest": digest,
                    "evidence": outcome.evidence,
                    "events": events.iter().map(event_json).collect::<Vec<_>>(),
                });
                if let Some(signed) = &signed {
                    data["evidence_signer"] = json!(signed.signer_id);
                    data["evidence_signature"] = json!(hex::encode(signed.signature));
                }
                let succeeded = outcome.result.succeeded();
                let failure = if succeeded {
                    None
                } else {
                    Some(outcome.result.status.label())
                };
                emit_json("run", succeeded, data, failure.as_deref());
            } else {
                println!("status      : {}", outcome.result.status.label());
                println!("fuel_used   : {}", outcome.result.fuel_consumed);
                println!("memory_peak : {}", outcome.result.memory_peak);
                for (index, value) in outcome.result.outputs.iter().enumerate() {
                    println!("output[{index}]   : {}", format_value(value));
                }
                println!("emitted     : {}", outcome.result.emitted.len());
                println!("evidence_digest : {}", digest);
                println!(
                    "evidence    : {}",
                    serde_json::to_string_pretty(&outcome.evidence).unwrap_or_default()
                );
                if let Some(signed) = &signed {
                    println!("evidence_signer : {}", signed.signer_id);
                    println!("evidence_signature : {}", hex::encode(signed.signature));
                }
            }
            if outcome.result.succeeded() {
                ExitCode::SUCCESS
            } else {
                ExitCode::from(1)
            }
        }
        Err(error) => fail("run", json_mode, 1, format!("runtime error: {error}")),
    }
}

// ---------------------------------------------------------------------------
// Declarative plan authoring (`lbm plan build`)
// ---------------------------------------------------------------------------

fn parse_input(text: &str) -> Result<Value, String> {
    let Some((kind, raw)) = text.split_once(':') else {
        return Err(format!("invalid input '{text}' (expected <type>:<value>)"));
    };
    match kind {
        "u64" => raw
            .parse::<u64>()
            .map(Value::U64)
            .map_err(|_| format!("invalid u64 input value: {raw}")),
        "bool" => match raw {
            "true" => Ok(Value::Bool(true)),
            "false" => Ok(Value::Bool(false)),
            _ => Err(format!(
                "invalid bool input value: {raw} (expected true or false)"
            )),
        },
        "bytes" => match raw.strip_prefix("hex:") {
            Some(encoded) => hex::decode(encoded)
                .map(Value::Bytes)
                .map_err(|error| format!("invalid hex bytes input: {error}")),
            None => Ok(Value::Bytes(raw.as_bytes().to_vec())),
        },
        "hash256" => raw
            .parse::<Hash256>()
            .map(Value::Hash256)
            .map_err(|error| error.to_string()),
        other => Err(format!(
            "unknown input type '{other}' (expected u64, bool, bytes or hash256)"
        )),
    }
}

fn cmd_plan(args: &[String]) -> ExitCode {
    let Some(subcommand) = args.first().map(String::as_str) else {
        eprintln!("usage: lbm plan build <plan.json> [-o out.lbm] [--mode ir|binary]");
        return ExitCode::from(2);
    };
    match subcommand {
        "build" => cmd_plan_build(&args[1..]),
        other => {
            eprintln!("unknown plan command: {other}");
            ExitCode::from(2)
        }
    }
}

fn cmd_plan_build(args: &[String]) -> ExitCode {
    let json_mode = wants_json(args);
    let Some(path) = positional(args).into_iter().next() else {
        return fail(
            "plan build",
            json_mode,
            2,
            "usage: lbm plan build <plan.json> [-o out.lbm] [--mode ir|binary] [--goal <text>] [--max-fuel N] [--max-memory N]",
        );
    };
    let mode = match take_option(args, "--mode").as_deref() {
        None | Some("ir") => "ir",
        Some("binary") => "binary",
        Some(other) => {
            return fail(
                "plan build",
                json_mode,
                2,
                format!("unknown plan mode '{other}' (expected ir or binary)"),
            );
        }
    };
    let text = match fs::read_to_string(&path) {
        Ok(text) => text,
        Err(error) => {
            return fail(
                "plan build",
                json_mode,
                1,
                format!("cannot read {path}: {error}"),
            );
        }
    };
    let plan = match ProgramPlan::from_json(&text) {
        Ok(plan) => plan,
        Err(error) => return fail("plan build", json_mode, 1, format!("invalid plan: {error}")),
    };
    let goal = take_option(args, "--goal")
        .unwrap_or_else(|| "program authored as a declarative plan".into());
    let intent = IntentContract {
        intent_id: "lbm.plan.authored".into(),
        goal,
        input_contract: "entry arguments declared by the plan".into(),
        output_contract: "return values declared by the plan".into(),
        policy_hash: None,
    };
    // The operator authoring the plan is the generation authority: the plan's
    // declared effects are allowed, and the generation policy ceilings default
    // to the plan's own declared resource budget. The verifier still applies
    // the receiver's policy separately.
    let mut generation_policy = GenerationPolicy {
        allowed_effects: EffectSet::ALL,
        fuel_limit: plan.resources.fuel_limit,
        memory_limit: plan.resources.memory_limit,
    };
    if let Some(value) = take_option(args, "--max-fuel").and_then(|raw| parse_u64(&raw).ok()) {
        generation_policy.fuel_limit = value;
    }
    if let Some(value) = take_option(args, "--max-memory").and_then(|raw| parse_u64(&raw).ok()) {
        generation_policy.memory_limit = value;
    }
    let generator = ModelGenerator::new(PlanModel { plan });
    let built: Result<CanonicalModule, String> = match mode {
        "ir" => generator
            .generate_ir(&intent, &generation_policy)
            .map_err(|error| error.to_string())
            .and_then(|module| canonicalize(module).map_err(|error| error.to_string())),
        _ => generator
            .generate_binary(&intent, &generation_policy)
            .map_err(|error| error.to_string())
            .and_then(|raw| decode_module(&raw).map_err(|error| error.to_string())),
    };
    let module = match built {
        Ok(module) => module,
        Err(error) => {
            return fail(
                "plan build",
                json_mode,
                1,
                format!("plan build failed: {error}"),
            );
        }
    };
    let output = take_option(args, "-o")
        .map(PathBuf::from)
        .unwrap_or_else(|| Path::new(&path).with_extension("lbm"));
    if let Err(error) = fs::write(&output, module.bytes()) {
        return fail(
            "plan build",
            json_mode,
            1,
            format!("cannot write {}: {error}", output.display()),
        );
    }
    if json_mode {
        emit_json(
            "plan build",
            true,
            json!({
                "output": output.display().to_string(),
                "mode": mode,
                "module_hash": module.module_hash().to_string(),
                "size": module.bytes().len(),
                "sections": sections_json(&module),
            }),
            None,
        );
    } else {
        println!("built         : {}", output.display());
        println!(
            "mode          : {}",
            if mode == "ir" {
                "ir"
            } else {
                "direct-binary (parsed + canonicalized)"
            }
        );
        println!("module_hash   : {}", module.module_hash());
        println!("size          : {} bytes", module.bytes().len());
        println!("sections      : {:?}", module.present_sections());
        println!("next          : lbm verify {}", output.display());
    }
    ExitCode::SUCCESS
}

// ---------------------------------------------------------------------------
// Proof, WASM backend, capsule exchange and registry commands
// ---------------------------------------------------------------------------

fn parse_function_id(args: &[String]) -> Result<FunctionId, String> {
    let raw =
        take_option(args, "--function").ok_or_else(|| "missing --function <id>".to_string())?;
    let id = raw
        .parse::<u32>()
        .map_err(|_| format!("invalid function id: {raw}"))?;
    Ok(FunctionId(id))
}

fn parse_u64_list(text: &str) -> Result<Vec<u64>, String> {
    if text.is_empty() {
        return Ok(Vec::new());
    }
    text.split(',').map(|part| parse_u64(part.trim())).collect()
}

fn parse_property(text: &str) -> Result<Property, String> {
    match text {
        "no-trap" | "NO_TRAP" => Ok(Property::NoTrap),
        "no-overflow" | "NO_OVERFLOW" => Ok(Property::NoOverflow),
        "no-div" | "no-division-by-zero" | "NO_DIVISION_BY_ZERO" => Ok(Property::NoDivisionByZero),
        other => match other.strip_prefix("returns:") {
            Some(list) => Ok(Property::ReturnsConstant(parse_u64_list(list)?)),
            None => Err(format!(
                "unknown property '{other}' (expected no-trap, no-overflow, no-div, returns:<u64,...>)"
            )),
        },
    }
}

fn format_method(method: &ProofMethod) -> String {
    match method {
        ProofMethod::StaticInterval { blocks } => format!("static-interval(blocks={blocks})"),
        ProofMethod::BoundedEnumeration { domain, cases } => {
            format!(
                "bounded-enumeration(max-u64={},cases={cases})",
                domain.max_u64
            )
        }
    }
}

fn format_concrete(value: &ConcreteValue) -> String {
    match value {
        ConcreteValue::U64(inner) => format!("u64({inner})"),
        ConcreteValue::Bool(inner) => format!("bool({inner})"),
        ConcreteValue::Other(text) => text.clone(),
    }
}

fn concrete_json(value: &ConcreteValue) -> serde_json::Value {
    match value {
        ConcreteValue::U64(inner) => json!({"type": "u64", "value": inner.to_string()}),
        ConcreteValue::Bool(inner) => json!({"type": "bool", "value": inner}),
        ConcreteValue::Other(text) => json!({"type": "other", "value": text}),
    }
}

fn maybe_write_record(
    args: &[String],
    record: &ProofRecord,
    json_mode: bool,
) -> Result<(), String> {
    let Some(path) = take_option(args, "--record") else {
        return Ok(());
    };
    let json = serde_json::to_string_pretty(record)
        .map_err(|error| format!("cannot serialize proof record: {error}"))?;
    fs::write(&path, json).map_err(|error| format!("cannot write {path}: {error}"))?;
    if !json_mode {
        println!("record        : {path}");
    }
    Ok(())
}

fn cmd_prove(args: &[String]) -> ExitCode {
    let json_mode = wants_json(args);
    let module = match load_for("prove", json_mode, args) {
        Ok(module) => module,
        Err(code) => return code,
    };
    let policy = match policy_or_usage_for("prove", json_mode, args) {
        Ok(policy) => policy,
        Err(code) => return code,
    };
    let verified = match verify(&module, &policy) {
        Ok(verified) => verified,
        Err(error) => {
            return fail(
                "prove",
                json_mode,
                1,
                format!("verification rejected the module: {error}"),
            );
        }
    };
    let function = match parse_function_id(args) {
        Ok(function) => function,
        Err(error) => return fail("prove", json_mode, 2, error),
    };
    let Some(property_text) = take_option(args, "--property") else {
        return fail("prove", json_mode, 2, "missing --property <name>");
    };
    let property = match parse_property(&property_text) {
        Ok(property) => property,
        Err(error) => return fail("prove", json_mode, 2, error),
    };

    if args.iter().any(|arg| arg == "--smt") {
        return match smtlib2(&verified, function, &property) {
            Ok(script) => {
                if json_mode {
                    emit_json(
                        "prove",
                        true,
                        json!({
                            "function": function.raw(),
                            "property": property.name(),
                            "smt": script,
                        }),
                        None,
                    );
                } else {
                    print!("{script}");
                }
                ExitCode::SUCCESS
            }
            Err(error) => fail("prove", json_mode, 1, format!("SMT export failed: {error}")),
        };
    }

    let max_u64 = match take_option(args, "--max-u64") {
        Some(raw) => match parse_u64(&raw) {
            Ok(value) => value,
            Err(error) => return fail("prove", json_mode, 2, error),
        },
        None => 16,
    };
    let domain = BoundedDomain::new(max_u64);

    match prove(&verified, function, &property, &domain) {
        Ok(ProofResult::Proved(record)) => {
            if json_mode {
                if let Err(error) = maybe_write_record(args, &record, true) {
                    return fail("prove", true, 1, error);
                }
                emit_json(
                    "prove",
                    true,
                    json!({
                        "function": record.function,
                        "property": property.name(),
                        "verdict": "PROVED",
                        "method": format_method(&record.method),
                        "digest": record.digest,
                        "record": record,
                    }),
                    None,
                );
            } else {
                println!("function      : {function}");
                println!("property      : {}", property.name());
                println!("verdict       : PROVED");
                println!("method        : {}", format_method(&record.method));
                println!("digest        : {}", record.digest);
                if let Err(error) = maybe_write_record(args, &record, false) {
                    eprintln!("{error}");
                    return ExitCode::from(1);
                }
            }
            ExitCode::SUCCESS
        }
        Ok(ProofResult::Refuted(counterexample, record)) => {
            if json_mode {
                if let Err(error) = maybe_write_record(args, &record, true) {
                    return fail("prove", true, 1, error);
                }
                emit_json(
                    "prove",
                    false,
                    json!({
                        "function": record.function,
                        "property": property.name(),
                        "verdict": "REFUTED",
                        "method": format_method(&record.method),
                        "digest": record.digest,
                        "record": record,
                        "counterexample": {
                            "inputs": counterexample.inputs.iter().map(concrete_json).collect::<Vec<_>>(),
                            "status": counterexample.status,
                            "outputs": counterexample.outputs.iter().map(concrete_json).collect::<Vec<_>>(),
                        },
                    }),
                    Some("property refuted"),
                );
            } else {
                println!("function      : {function}");
                println!("property      : {}", property.name());
                println!("verdict       : REFUTED");
                println!("method        : {}", format_method(&record.method));
                for (index, value) in counterexample.inputs.iter().enumerate() {
                    println!("input[{index}]      : {}", format_concrete(value));
                }
                println!("status        : {}", counterexample.status);
                println!(
                    "outputs       : [{}]",
                    counterexample
                        .outputs
                        .iter()
                        .map(format_concrete)
                        .collect::<Vec<_>>()
                        .join(", ")
                );
                println!("digest        : {}", record.digest);
                if let Err(error) = maybe_write_record(args, &record, false) {
                    eprintln!("{error}");
                    return ExitCode::from(1);
                }
            }
            ExitCode::from(1)
        }
        Ok(ProofResult::Unknown(reason)) => {
            if json_mode {
                emit_json(
                    "prove",
                    false,
                    json!({
                        "function": function.raw(),
                        "property": property.name(),
                        "verdict": "UNKNOWN",
                        "reason": reason,
                    }),
                    Some(&reason),
                );
            } else {
                println!("function      : {function}");
                println!("property      : {}", property.name());
                println!("verdict       : UNKNOWN");
                println!("reason        : {reason}");
            }
            ExitCode::from(1)
        }
        Err(error) => fail("prove", json_mode, 1, format!("proof failed: {error}")),
    }
}

fn cmd_wasm(args: &[String]) -> ExitCode {
    let json_mode = wants_json(args);
    let module = match load_for("wasm", json_mode, args) {
        Ok(module) => module,
        Err(code) => return code,
    };
    let policy = match policy_or_usage_for("wasm", json_mode, args) {
        Ok(policy) => policy,
        Err(code) => return code,
    };
    let verified = match verify(&module, &policy) {
        Ok(verified) => verified,
        Err(error) => {
            return fail(
                "wasm",
                json_mode,
                1,
                format!("verification rejected the module: {error}"),
            );
        }
    };
    let function = match parse_function_id(args) {
        Ok(function) => function,
        Err(error) => return fail("wasm", json_mode, 2, error),
    };
    let Some(output) = take_option(args, "-o") else {
        return fail(
            "wasm",
            json_mode,
            2,
            "usage: lbm wasm <module.lbm> --function <id> -o <out.wasm>",
        );
    };
    match emit_wasm(&verified, function) {
        Ok(bytes) => {
            if let Err(error) = fs::write(&output, &bytes) {
                return fail(
                    "wasm",
                    json_mode,
                    1,
                    format!("cannot write {output}: {error}"),
                );
            }
            if json_mode {
                emit_json(
                    "wasm",
                    true,
                    json!({
                        "output": output,
                        "function": function.raw(),
                        "size": bytes.len(),
                        "diagnostic_only": true,
                    }),
                    None,
                );
            } else {
                println!("wrote         : {output}");
                println!("function      : {function}");
                println!("size          : {} bytes", bytes.len());
            }
            ExitCode::SUCCESS
        }
        Err(error) => fail(
            "wasm",
            json_mode,
            1,
            format!("WASM translation failed: {error}"),
        ),
    }
}

fn evidence_kind_name(kind: EvidenceKind) -> &'static str {
    match kind {
        EvidenceKind::VerificationCertificate => "verification-certificate",
        EvidenceKind::ExecutionAttestation => "execution-attestation",
        EvidenceKind::FormalProof => "formal-proof",
        EvidenceKind::TestAttestation => "test-attestation",
    }
}

fn cmd_capsule(args: &[String]) -> ExitCode {
    match args.first().map(String::as_str) {
        Some("build") => cmd_capsule_build(&args[1..]),
        Some("inspect") => cmd_capsule_inspect(&args[1..]),
        _ => {
            eprintln!("usage: lbm capsule <build|inspect> ...");
            ExitCode::from(2)
        }
    }
}

fn cmd_policy(args: &[String]) -> ExitCode {
    match args.first().map(String::as_str) {
        Some("hash") => cmd_policy_hash(&args[1..]),
        Some("sign") => cmd_policy_sign(&args[1..]),
        Some("inspect") => cmd_policy_inspect(&args[1..]),
        Some("verify") => cmd_policy_verify(&args[1..]),
        _ => fail(
            "policy",
            wants_json(args),
            2,
            "usage: lbm policy <hash|sign|inspect|verify> ...",
        ),
    }
}

fn cmd_policy_hash(args: &[String]) -> ExitCode {
    let json_mode = wants_json(args);
    let policy = match build_policy(args) {
        Ok(policy) => policy,
        Err(error) => return fail("policy hash", json_mode, 2, error),
    };
    if json_mode {
        emit_json("policy hash", true, policy_json(&policy), None);
    } else {
        print_policy(&policy);
    }
    ExitCode::SUCCESS
}

fn cmd_policy_sign(args: &[String]) -> ExitCode {
    let json_mode = wants_json(args);
    let Some(output) = positional(args).into_iter().next() else {
        return fail(
            "policy sign",
            json_mode,
            2,
            "usage: lbm policy sign <out.policy> [policy options] --key <64-hex-seed> [--signer <id>]",
        );
    };
    let policy = match build_policy(args) {
        Ok(policy) => policy,
        Err(error) => return fail("policy sign", json_mode, 2, error),
    };
    let Some(key_hex) = take_option(args, "--key") else {
        return fail(
            "policy sign",
            json_mode,
            2,
            "missing --key <64-hex-seed> (Ed25519 signing seed)",
        );
    };
    let seed = match parse_seed_hex(&key_hex) {
        Ok(seed) => seed,
        Err(error) => return fail("policy sign", json_mode, 2, error),
    };
    let signing_key = signing_key_from_seed(seed);
    let signer_id = take_option(args, "--signer").unwrap_or_else(|| "local.example".into());
    let signed = match SignedPolicy::sign(&signing_key, signer_id, policy) {
        Ok(signed) => signed,
        Err(error) => {
            return fail(
                "policy sign",
                json_mode,
                1,
                format!("cannot sign policy: {error}"),
            );
        }
    };
    let wire = match signed.encode() {
        Ok(wire) => wire,
        Err(error) => {
            return fail(
                "policy sign",
                json_mode,
                1,
                format!("cannot encode policy bundle: {error}"),
            );
        }
    };
    if let Err(error) = fs::write(&output, &wire) {
        return fail(
            "policy sign",
            json_mode,
            1,
            format!("cannot write {output}: {error}"),
        );
    }
    let verifying_key = hex::encode(signing_key.verifying_key().to_bytes());
    if json_mode {
        emit_json(
            "policy sign",
            true,
            json!({
                "output": output,
                "size": wire.len(),
                "policy_hash": signed.policy_hash.to_string(),
                "signer_id": signed.signer_id,
                "algorithm": signed.algorithm,
                "signature": hex::encode(signed.signature),
                "verifying_key": verifying_key,
                "policy": policy_json(&signed.policy),
            }),
            None,
        );
    } else {
        println!("wrote         : {output}");
        println!("size          : {} bytes", wire.len());
        println!("policy_hash   : {}", signed.policy_hash);
        println!("signer_id     : {}", signed.signer_id);
        println!("verifying_key : {verifying_key}");
        println!("signature     : {}", hex::encode(signed.signature));
    }
    ExitCode::SUCCESS
}

fn cmd_policy_inspect(args: &[String]) -> ExitCode {
    let json_mode = wants_json(args);
    let Some(path) = positional(args).into_iter().next() else {
        return fail(
            "policy inspect",
            json_mode,
            2,
            "usage: lbm policy inspect <bundle.policy>",
        );
    };
    let bytes = match fs::read(&path) {
        Ok(bytes) => bytes,
        Err(error) => {
            return fail(
                "policy inspect",
                json_mode,
                1,
                format!("cannot read {path}: {error}"),
            );
        }
    };
    let bundle = match SignedPolicy::decode(&bytes) {
        Ok(bundle) => bundle,
        Err(error) => {
            return fail(
                "policy inspect",
                json_mode,
                1,
                format!("cannot decode policy bundle: {error}"),
            );
        }
    };
    if json_mode {
        emit_json(
            "policy inspect",
            true,
            json!({
                "size": bytes.len(),
                "policy_hash": bundle.policy_hash.to_string(),
                "signer_id": bundle.signer_id,
                "algorithm": bundle.algorithm,
                "signature": hex::encode(bundle.signature),
                "policy": policy_json(&bundle.policy),
            }),
            None,
        );
    } else {
        println!("policy_hash   : {}", bundle.policy_hash);
        println!("signer_id     : {}", bundle.signer_id);
        println!("algorithm     : {}", bundle.algorithm);
        println!("signature     : {}", hex::encode(bundle.signature));
        print_policy(&bundle.policy);
    }
    ExitCode::SUCCESS
}

fn cmd_policy_verify(args: &[String]) -> ExitCode {
    let json_mode = wants_json(args);
    let Some(path) = positional(args).into_iter().next() else {
        return fail(
            "policy verify",
            json_mode,
            2,
            "usage: lbm policy verify <bundle.policy> [--key <64-hex-pubkey>] [--hash <64-hex>] [--signer <id>]",
        );
    };
    let key_hex = take_option(args, "--key");
    let pin_hex = take_option(args, "--hash");
    let expected_signer = take_option(args, "--signer");
    if key_hex.is_none() && pin_hex.is_none() {
        return fail(
            "policy verify",
            json_mode,
            2,
            "policy verify requires --key <64-hex-pubkey> and/or --hash <64-hex>",
        );
    }
    let bytes = match fs::read(&path) {
        Ok(bytes) => bytes,
        Err(error) => {
            return fail(
                "policy verify",
                json_mode,
                1,
                format!("cannot read {path}: {error}"),
            );
        }
    };
    let bundle = match SignedPolicy::decode(&bytes) {
        Ok(bundle) => bundle,
        Err(error) => {
            return fail(
                "policy verify",
                json_mode,
                1,
                format!("cannot decode policy bundle: {error}"),
            );
        }
    };
    let mut valid = true;
    let mut problems: Vec<String> = Vec::new();
    if let Some(expected) = &expected_signer {
        if bundle.signer_id != *expected {
            valid = false;
            problems.push(format!(
                "signer '{}' does not match expected '{expected}'",
                bundle.signer_id
            ));
        }
    }
    let mut key_checked = false;
    if let Some(raw) = key_hex {
        let key = match parse_verifying_key_hex(&raw) {
            Ok(key) => key,
            Err(error) => return fail("policy verify", json_mode, 2, error),
        };
        key_checked = true;
        if !bundle.verify_key_bytes(&key) {
            valid = false;
            problems.push("signature does not verify under the supplied key".into());
        }
    }
    let mut hash_checked = false;
    if let Some(raw) = pin_hex {
        let expected = match Hash256::from_hex(raw.trim()) {
            Some(hash) => hash,
            None => {
                return fail(
                    "policy verify",
                    json_mode,
                    2,
                    format!("invalid pinned policy hash: {raw}"),
                );
            }
        };
        hash_checked = true;
        if bundle.policy.hash() != expected {
            valid = false;
            problems.push(format!(
                "policy hash {} does not match pinned hash {expected}",
                bundle.policy.hash()
            ));
        }
    }
    if valid {
        if json_mode {
            emit_json(
                "policy verify",
                true,
                json!({
                    "valid": true,
                    "policy_hash": bundle.policy_hash.to_string(),
                    "signer_id": bundle.signer_id,
                    "key_checked": key_checked,
                    "hash_checked": hash_checked,
                }),
                None,
            );
        } else {
            println!("valid         : true");
            println!("policy_hash   : {}", bundle.policy_hash);
            println!("signer_id     : {}", bundle.signer_id);
        }
        ExitCode::SUCCESS
    } else {
        fail(
            "policy verify",
            json_mode,
            1,
            format!("policy bundle verification failed: {}", problems.join("; ")),
        )
    }
}

fn cmd_capsule_build(args: &[String]) -> ExitCode {
    let json_mode = wants_json(args);
    let items = positional(args);
    if items.len() < 2 {
        return fail(
            "capsule build",
            json_mode,
            2,
            "usage: lbm capsule build <out.scp> <name>=<module.lbm> [<name>=<module.lbm> ...]",
        );
    }
    let output = &items[0];
    let mut capsule = Capsule::new();
    for spec in &items[1..] {
        let Some((name, path)) = spec.split_once('=') else {
            return fail(
                "capsule build",
                json_mode,
                2,
                format!("invalid module spec '{spec}' (expected name=path)"),
            );
        };
        if name.is_empty() || path.is_empty() {
            return fail(
                "capsule build",
                json_mode,
                2,
                format!("invalid module spec '{spec}' (expected name=path)"),
            );
        }
        let bytes = match fs::read(path) {
            Ok(bytes) => bytes,
            Err(error) => {
                return fail(
                    "capsule build",
                    json_mode,
                    1,
                    format!("cannot read {path}: {error}"),
                );
            }
        };
        let module = match decode_module(&bytes) {
            Ok(module) => module,
            Err(error) => {
                return fail(
                    "capsule build",
                    json_mode,
                    1,
                    format!("cannot decode {path}: {error}"),
                );
            }
        };
        if let Err(error) = capsule.add_module(name, &module) {
            return fail(
                "capsule build",
                json_mode,
                1,
                format!("cannot add module '{name}': {error}"),
            );
        }
    }
    match capsule.encode() {
        Ok(wire) => {
            if let Err(error) = fs::write(output, &wire) {
                return fail(
                    "capsule build",
                    json_mode,
                    1,
                    format!("cannot write {output}: {error}"),
                );
            }
            if json_mode {
                emit_json(
                    "capsule build",
                    true,
                    json!({
                        "output": output,
                        "size": wire.len(),
                        "capsule_id": capsule_id(&wire),
                        "modules": capsule.modules().len(),
                        "requests": capsule.capability_requests().len(),
                        "evidence": capsule.evidence_refs().len(),
                    }),
                    None,
                );
            } else {
                println!("wrote         : {output}");
                println!("size          : {} bytes", wire.len());
                println!("capsule_id    : {}", capsule_id(&wire));
                println!("modules       : {}", capsule.modules().len());
                println!("requests      : {}", capsule.capability_requests().len());
                println!("evidence      : {}", capsule.evidence_refs().len());
            }
            ExitCode::SUCCESS
        }
        Err(error) => fail(
            "capsule build",
            json_mode,
            1,
            format!("cannot encode capsule: {error}"),
        ),
    }
}

fn cmd_capsule_inspect(args: &[String]) -> ExitCode {
    let json_mode = wants_json(args);
    let Some(path) = positional(args).into_iter().next() else {
        return fail(
            "capsule inspect",
            json_mode,
            2,
            "usage: lbm capsule inspect <capsule.scp>",
        );
    };
    let bytes = match fs::read(&path) {
        Ok(bytes) => bytes,
        Err(error) => {
            return fail(
                "capsule inspect",
                json_mode,
                1,
                format!("cannot read {path}: {error}"),
            );
        }
    };
    let capsule = match Capsule::decode(&bytes) {
        Ok(capsule) => capsule,
        Err(error) => {
            return fail(
                "capsule inspect",
                json_mode,
                1,
                format!("cannot decode capsule: {error}"),
            );
        }
    };
    let id = match capsule.capsule_id() {
        Ok(id) => id,
        Err(error) => {
            return fail(
                "capsule inspect",
                json_mode,
                1,
                format!("cannot hash capsule: {error}"),
            );
        }
    };
    if json_mode {
        emit_json(
            "capsule inspect",
            true,
            json!({
                "capsule_id": id,
                "size": bytes.len(),
                "modules": capsule
                    .modules()
                    .iter()
                    .map(|entry| json!({
                        "name": entry.name,
                        "module_id": entry.module_id.to_string(),
                        "version": entry.version.to_string(),
                        "module_hash": entry.module_hash.to_string(),
                        "bytes": entry.bytes.len(),
                    }))
                    .collect::<Vec<_>>(),
                "requests": capsule
                    .capability_requests()
                    .iter()
                    .map(|request| json!({
                        "capability_id": request.capability_id,
                        "resource_id": request.resource_id,
                        "operation": request.operation,
                        "scope": request.scope,
                        "justification": request.justification,
                    }))
                    .collect::<Vec<_>>(),
                "evidence": capsule
                    .evidence_refs()
                    .iter()
                    .map(|evidence| json!({
                        "kind": evidence_kind_name(evidence.kind),
                        "signer": evidence.signer,
                        "digest": evidence.digest.to_string(),
                        "payload": evidence.payload.len(),
                    }))
                    .collect::<Vec<_>>(),
            }),
            None,
        );
        return ExitCode::SUCCESS;
    }
    println!("capsule_id    : {id}");
    println!("size          : {} bytes", bytes.len());
    println!("modules       : {}", capsule.modules().len());
    println!("requests      : {}", capsule.capability_requests().len());
    println!("evidence      : {}", capsule.evidence_refs().len());
    for (index, entry) in capsule.modules().iter().enumerate() {
        println!(
            "module[{index}]    : name={} id={} version={} hash={} bytes={}",
            entry.name,
            entry.module_id,
            entry.version,
            entry.module_hash,
            entry.bytes.len()
        );
    }
    for (index, request) in capsule.capability_requests().iter().enumerate() {
        println!(
            "request[{index}]   : capability={} resource={} operation={} scope={} justification={}",
            request.capability_id,
            request.resource_id,
            request.operation,
            request.scope,
            request.justification
        );
    }
    for (index, evidence) in capsule.evidence_refs().iter().enumerate() {
        println!(
            "evidence[{index}]  : kind={} signer={} digest={} payload={}",
            evidence_kind_name(evidence.kind),
            evidence.signer,
            evidence.digest,
            evidence.payload.len()
        );
    }
    ExitCode::SUCCESS
}

fn registry_open(dir: &Path) -> Result<Registry, String> {
    if dir.join("registry.lbmreg").exists() {
        Registry::load_from_dir(dir)
            .map_err(|error| format!("cannot load registry at {}: {error}", dir.display()))
    } else {
        Ok(Registry::new())
    }
}

/// Load the registry for a read-modify-write command while holding the
/// directory's writer lock for the whole cycle, so concurrent writers are
/// rejected instead of silently overwriting each other's updates.
fn registry_open_locked(dir: &Path) -> Result<(Registry, RegistryLock), String> {
    let lock = RegistryLock::acquire(dir)
        .map_err(|error| format!("cannot lock registry at {}: {error}", dir.display()))?;
    let registry = if dir.join(REGISTRY_FILE).exists() {
        Registry::load_from_dir(dir)
            .map_err(|error| format!("cannot load registry at {}: {error}", dir.display()))?
    } else {
        Registry::new()
    };
    Ok((registry, lock))
}

fn registry_save_locked(
    registry: &Registry,
    dir: &Path,
    lock: &RegistryLock,
) -> Result<(), String> {
    registry
        .save_to_dir_locked(dir, lock)
        .map_err(|error| format!("cannot save registry at {}: {error}", dir.display()))
}

fn cmd_registry(args: &[String]) -> ExitCode {
    match args.first().map(String::as_str) {
        Some("add") => cmd_registry_add(&args[1..]),
        Some("list") => cmd_registry_list(&args[1..]),
        Some("instantiate") => cmd_registry_instantiate(&args[1..]),
        Some("revoke") => cmd_registry_revoke(&args[1..]),
        _ => {
            eprintln!("usage: lbm registry <add|list|instantiate|revoke> ...");
            ExitCode::from(2)
        }
    }
}

fn cmd_registry_add(args: &[String]) -> ExitCode {
    let json_mode = wants_json(args);
    let items = positional(args);
    if items.len() != 2 {
        return fail(
            "registry add",
            json_mode,
            2,
            "usage: lbm registry add <dir> <module.lbm> --name <name> [policy options]",
        );
    }
    let dir = PathBuf::from(&items[0]);
    let module_path = &items[1];
    let Some(name) = take_option(args, "--name") else {
        return fail("registry add", json_mode, 2, "missing --name <name>");
    };
    let bytes = match fs::read(module_path) {
        Ok(bytes) => bytes,
        Err(error) => {
            return fail(
                "registry add",
                json_mode,
                1,
                format!("cannot read {module_path}: {error}"),
            );
        }
    };
    let module = match decode_module(&bytes) {
        Ok(module) => module,
        Err(error) => {
            return fail(
                "registry add",
                json_mode,
                1,
                format!("cannot decode {module_path}: {error}"),
            );
        }
    };
    let policy = match policy_or_usage_for("registry add", json_mode, args) {
        Ok(policy) => policy,
        Err(code) => return code,
    };
    let (mut registry, lock) = match registry_open_locked(&dir) {
        Ok(opened) => opened,
        Err(error) => return fail("registry add", json_mode, 1, error),
    };
    let result = registry.register(&name, &module, &policy);
    // Persist even on rejection: a failed verification attempt is part of the
    // audit history the registry records.
    if let Err(error) = registry_save_locked(&registry, &dir, &lock) {
        return fail("registry add", json_mode, 1, error);
    }
    match result {
        Ok(registration) => {
            if json_mode {
                emit_json(
                    "registry add",
                    true,
                    json!({
                        "module_hash": registration.module_hash.to_string(),
                        "name": name,
                        "new": registration.newly_registered,
                        "sequence": registration.record.sequence,
                        "accepted": registration.record.accepted,
                    }),
                    None,
                );
            } else {
                println!("module_hash   : {}", registration.module_hash);
                println!("name          : {name}");
                println!("new           : {}", registration.newly_registered);
                println!("sequence      : {}", registration.record.sequence);
                println!("accepted      : {}", registration.record.accepted);
            }
            ExitCode::SUCCESS
        }
        Err(error) => fail(
            "registry add",
            json_mode,
            1,
            format!("registration rejected: {error}"),
        ),
    }
}

fn cmd_registry_list(args: &[String]) -> ExitCode {
    let json_mode = wants_json(args);
    let items = positional(args);
    let Some(dir_text) = items.first() else {
        return fail(
            "registry list",
            json_mode,
            2,
            "usage: lbm registry list <dir>",
        );
    };
    let dir = PathBuf::from(dir_text);
    let registry = match registry_open(&dir) {
        Ok(registry) => registry,
        Err(error) => return fail("registry list", json_mode, 1, error),
    };
    let entries: Vec<_> = registry.entries().collect();
    if json_mode {
        emit_json(
            "registry list",
            true,
            json!({
                "modules": entries
                    .iter()
                    .map(|entry| json!({
                        "name": entry.name,
                        "module_id": entry.module_id.to_string(),
                        "version": entry.version.to_string(),
                        "module_hash": entry.module_hash.to_string(),
                        "declared_effects": entry.declared_effects.to_string(),
                        "intent_id": entry.intent_id,
                        "revoked": entry.revoke_reason().is_some(),
                        "revoke_reason": entry.revoke_reason(),
                    }))
                    .collect::<Vec<_>>(),
                "records": registry
                    .records()
                    .iter()
                    .map(|record| json!({
                        "sequence": record.sequence,
                        "purpose": format!("{:?}", record.purpose),
                        "accepted": record.accepted,
                        "module_hash": record.module_hash.to_string(),
                        "policy_hash": record.policy_hash.to_string(),
                        "digest_ok": record.digest_valid(),
                    }))
                    .collect::<Vec<_>>(),
            }),
            None,
        );
        return ExitCode::SUCCESS;
    }
    println!("modules       : {}", entries.len());
    for (index, entry) in entries.iter().enumerate() {
        let revoked = match entry.revoke_reason() {
            Some(reason) => format!("true ({reason})"),
            None => "false".into(),
        };
        println!(
            "entry[{index}]    : name={} id={} version={} hash={} effects={} intent={} revoked={revoked}",
            entry.name,
            entry.module_id,
            entry.version,
            entry.module_hash,
            entry.declared_effects,
            entry.intent_id
        );
    }
    println!("records       : {}", registry.records().len());
    for (index, record) in registry.records().iter().enumerate() {
        println!(
            "record[{index}]   : seq={} purpose={:?} accepted={} module={} policy={} digest_ok={}",
            record.sequence,
            record.purpose,
            record.accepted,
            record.module_hash,
            record.policy_hash,
            record.digest_valid()
        );
    }
    ExitCode::SUCCESS
}

fn cmd_registry_instantiate(args: &[String]) -> ExitCode {
    let json_mode = wants_json(args);
    let items = positional(args);
    if items.len() != 2 {
        return fail(
            "registry instantiate",
            json_mode,
            2,
            "usage: lbm registry instantiate <dir> <module-hash> [policy options]",
        );
    }
    let dir = PathBuf::from(&items[0]);
    let Some(hash) = Hash256::from_hex(&items[1]) else {
        return fail(
            "registry instantiate",
            json_mode,
            2,
            format!("invalid module hash: {}", items[1]),
        );
    };
    let policy = match policy_or_usage_for("registry instantiate", json_mode, args) {
        Ok(policy) => policy,
        Err(code) => return code,
    };
    let (mut registry, lock) = match registry_open_locked(&dir) {
        Ok(opened) => opened,
        Err(error) => return fail("registry instantiate", json_mode, 1, error),
    };
    let result = registry.instantiate(&hash, &policy);
    // Every attempt is appended to the audit log, so persist either way.
    if let Err(error) = registry_save_locked(&registry, &dir, &lock) {
        return fail("registry instantiate", json_mode, 1, error);
    }
    match result {
        Ok(verified) => {
            if json_mode {
                emit_json(
                    "registry instantiate",
                    true,
                    json!({
                        "module_hash": verified.module_hash().to_string(),
                        "verdict": "ACCEPTED",
                        "checks": verified.report().checks_performed,
                    }),
                    None,
                );
            } else {
                println!("module_hash   : {}", verified.module_hash());
                println!("verdict       : ACCEPTED");
                println!(
                    "checks        : {}",
                    verified.report().checks_performed.join(", ")
                );
            }
            ExitCode::SUCCESS
        }
        Err(error) => fail(
            "registry instantiate",
            json_mode,
            1,
            format!("instantiation rejected: {error}"),
        ),
    }
}

fn cmd_registry_revoke(args: &[String]) -> ExitCode {
    let json_mode = wants_json(args);
    let items = positional(args);
    if items.len() < 3 {
        return fail(
            "registry revoke",
            json_mode,
            2,
            "usage: lbm registry revoke <dir> <module-hash> <reason>",
        );
    }
    let dir = PathBuf::from(&items[0]);
    let Some(hash) = Hash256::from_hex(&items[1]) else {
        return fail(
            "registry revoke",
            json_mode,
            2,
            format!("invalid module hash: {}", items[1]),
        );
    };
    let reason = items[2..].join(" ");
    let (mut registry, lock) = match registry_open_locked(&dir) {
        Ok(opened) => opened,
        Err(error) => return fail("registry revoke", json_mode, 1, error),
    };
    match registry.revoke(&hash, &reason) {
        Ok(()) => {
            if let Err(error) = registry_save_locked(&registry, &dir, &lock) {
                return fail("registry revoke", json_mode, 1, error);
            }
            if json_mode {
                emit_json(
                    "registry revoke",
                    true,
                    json!({"revoked": hash.to_string(), "reason": reason}),
                    None,
                );
            } else {
                println!("revoked       : {hash}");
                println!("reason        : {reason}");
            }
            ExitCode::SUCCESS
        }
        Err(error) => fail(
            "registry revoke",
            json_mode,
            1,
            format!("revocation failed: {error}"),
        ),
    }
}
