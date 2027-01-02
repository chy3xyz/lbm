#![forbid(unsafe_code)]

//! KnotLang command line interface (ARCH-003 §10.3).

use std::process::ExitCode;

use knot_compiler::{
    COMPILER_VERSION, CompilationArtifact, CompilationError, CompilerConfig, LANGUAGE_VERSION,
    LoadedModules, ModuleLimits, SourceMap, analyze_loaded, compile_loaded,
    load_modules_with_sources,
};
use knot_diagnostics::{CATALOG, Diagnostic, DiagnosticCode};
use knot_harmony::{HarmonyResult, HarmonyStatus, coverage as harmony_coverage};
use knot_ksir::{KSIR_VERSION, KsirModule, ksir_hash_hex};
use knot_lowering::TargetVersion;
use knot_source::SourceId;
use lbm_canonical::CodecLimits;
use lbm_capability::DenyAllHost;
use lbm_core::{SPEC_VERSION_MAJOR, SPEC_VERSION_MINOR};
use lbm_interpreter::ExecutionConfig;
use lbm_ir::CapabilityGrant;
use lbm_parser::ParserConfig;
use lbm_runtime::Runtime;
use lbm_sc_core::{MAGIC as SC_MAGIC, ScHash, ScSpan, ScValue, sha256_domain};
use lbm_sc_runtime::{
    DenyAllHost as ScDenyAllHost, ExecutionEvidence, RunStatus,
    evidence_digest as sc_evidence_digest, run as sc_run,
};
use lbm_sc_verifier::{
    VERIFIER_VERSION as SC_VERIFIER_VERSION, VerifyPolicy as ScVerifyPolicy, verify as sc_verify,
};
use lbm_verifier::{VerifiedModule, VerifyPolicy, verify};
use serde_json::{Value as Json, json};

/// Upper bound on `--input` options and comma-separated input values (§11.2).
const MAX_INPUTS: usize = 64;
/// Upper bound on `--grant` options and comma-separated grants (§9.3, §11.2).
const MAX_GRANTS: usize = 64;
const VALUE_FLAGS: &[&str] = &[
    "--out",
    "--effect",
    "--input",
    "--grant",
    "--module-path",
    "--target",
];

/// Uniform CLI failure, rendered into the §10.3 JSON envelope by `main`.
struct CliError {
    command: String,
    message: String,
    diagnostics: Vec<Json>,
    explanations: Vec<Json>,
}

impl CliError {
    fn new(command: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            command: command.into(),
            message: message.into(),
            diagnostics: Vec::new(),
            explanations: Vec::new(),
        }
    }

    fn with_diagnostics(
        command: impl Into<String>,
        message: impl Into<String>,
        diagnostics: &[Diagnostic],
    ) -> Self {
        Self::with_json_diagnostics(
            command,
            message,
            diagnostics.iter().map(diagnostic_json).collect(),
        )
    }

    fn with_json_diagnostics(
        command: impl Into<String>,
        message: impl Into<String>,
        diagnostics: Vec<Json>,
    ) -> Self {
        Self {
            command: command.into(),
            message: message.into(),
            diagnostics,
            explanations: Vec::new(),
        }
    }

    fn envelope(&self) -> Json {
        let mut body = json!({
            "command": self.command,
            "ok": false,
            "compiler_version": COMPILER_VERSION,
            "error": self.message,
            "diagnostics": self.diagnostics,
        });
        if !self.explanations.is_empty() {
            body["explanations"] = Json::Array(self.explanations.clone());
        }
        body
    }
}

type CliResult = Result<(), CliError>;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let json = has_flag(&args, "--json");
    if has_flag(&args, "--version") || has_flag(&args, "-V") {
        emit_version(json);
        return ExitCode::SUCCESS;
    }
    let Some(command) = args.first().cloned() else {
        if json {
            emit(CliError::new("", "missing command").envelope());
            return ExitCode::FAILURE;
        }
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
        "fmt" => cmd_fmt(&rest, json),
        "-h" | "--help" | "help" => {
            print_help();
            return ExitCode::SUCCESS;
        }
        other => Err(CliError::new(other, format!("unknown command `{other}`"))),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            if json {
                emit(error.envelope());
            } else {
                eprintln!("knot: {}", error.message);
            }
            ExitCode::FAILURE
        }
    }
}

fn print_help() {
    println!("KnotLang CLI (ARCH-003 v0.3, targets LBM 0.1 / LBM 0.2 Semantic Contract Stage A)");
    println!();
    println!("Usage: knot <command> [options] <file>");
    println!();
    println!("Commands:");
    println!("  check <file>    syntax, type and three-source semantic checks");
    println!("  build <file>    compile and emit canonical LBM binary (--out <path>)");
    println!("  explain [file]  explain diagnostic codes and semantic relations");
    println!("  inspect <file>  inspect KSIR / BSIR / binary structure");
    println!(
        "  verify <file>   independently verify an LBM0 or LBM02SC binary (dispatch by magic)"
    );
    println!("  run <file>      execute only after independent verification succeeds");
    println!("  fmt <file>      deterministic whitespace-only formatting (--check / --write)");
    println!();
    println!("Options:");
    println!("  --json            structured JSON output");
    println!("  --version, -V     print compiler and language versions");
    println!("  --out <path>      output path for `build`");
    println!("  --effect <NAME>   allow an LBM effect bit in the host policy");
    println!(
        "  --grant <OP[:REV[:QUOTA]]>  wildcard host capability grant (repeatable or comma-separated, max {MAX_GRANTS})"
    );
    println!(
        "  --input <u64,..|[json]>  u64 inputs for LBM 0.1, or a JSON array of typed inputs for --target lbm02-sc (at most {MAX_INPUTS} scalar values)"
    );
    println!(
        "  --module-path <dir>  search directory for `import \"name\"` -> `<dir>/name.knot` (repeatable, max {}; default: entry file directory)",
        knot_compiler::MAX_MODULE_PATHS
    );
    println!("  --target <lbm01|lbm02-sc>  target ABI (default lbm01; aliases 0.1 / 0.2)");
    println!(
        "  --require-pub     require explicit `pub` for cross-module references (ADR-036; default off)"
    );
    println!("  --check, --write  `fmt`: verify formatting or update the file in place");
}

fn version_string() -> String {
    format!(
        "knot {} (KnotLang {}, KSIR {}, LBM {}.{})",
        COMPILER_VERSION, LANGUAGE_VERSION, KSIR_VERSION, SPEC_VERSION_MAJOR, SPEC_VERSION_MINOR
    )
}

fn emit_version(json: bool) {
    if json {
        emit(json!({
            "command": "version",
            "ok": true,
            "compiler_version": COMPILER_VERSION,
            "language_version": LANGUAGE_VERSION,
            "ksir_version": KSIR_VERSION,
            "lbm_version": format!("{SPEC_VERSION_MAJOR}.{SPEC_VERSION_MINOR}"),
            "version": version_string(),
        }));
    } else {
        println!("{}", version_string());
    }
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

/// Reject unknown flags, missing flag values and excessive `--input`/`--grant` options.
fn validate_options(args: &[String]) -> Result<(), String> {
    let mut iter = args.iter();
    let mut input_options = 0usize;
    let mut grant_values = 0usize;
    let mut module_path_options = 0usize;
    while let Some(arg) = iter.next() {
        match arg.as_str() {
            "--json" | "--version" | "-V" | "--require-pub" | "--check" | "--write" => {}
            "--out" | "--effect" | "--input" | "--grant" | "--module-path" | "--target" => {
                let value = iter
                    .next()
                    .ok_or_else(|| format!("missing value for `{arg}`"))?;
                if value.starts_with("--") || value.is_empty() {
                    return Err(format!("missing value for `{arg}`"));
                }
                if arg == "--target" && parse_target(value).is_none() {
                    return Err(format!(
                        "unknown target `{value}` (expected lbm01, lbm02-sc, 0.1 or 0.2)"
                    ));
                }
                if arg == "--input" {
                    input_options += 1;
                    if input_options > MAX_INPUTS {
                        return Err(format!("too many `--input` options (max {MAX_INPUTS})"));
                    }
                }
                if arg == "--grant" {
                    grant_values += value.split(',').count();
                    if grant_values > MAX_GRANTS {
                        return Err(format!("too many `--grant` values (max {MAX_GRANTS})"));
                    }
                }
                if arg == "--module-path" {
                    module_path_options += 1;
                    if module_path_options > knot_compiler::MAX_MODULE_PATHS {
                        return Err(format!(
                            "too many `--module-path` options (max {})",
                            knot_compiler::MAX_MODULE_PATHS
                        ));
                    }
                }
            }
            other if other.starts_with('-') => return Err(format!("unknown option `{other}`")),
            _ => {}
        }
    }
    Ok(())
}

/// Strict untrusted-input boundary: only known flags and at most `max` files.
fn positional(args: &[String], max: usize) -> Result<Vec<String>, String> {
    validate_options(args)?;
    let mut result = Vec::new();
    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        if matches!(
            arg.as_str(),
            "--json" | "--version" | "-V" | "--require-pub" | "--check" | "--write"
        ) {
            continue;
        }
        if VALUE_FLAGS.contains(&arg.as_str()) {
            iter.next();
            continue;
        }
        result.push(arg.clone());
    }
    if result.len() > max {
        return Err(format!(
            "unexpected extra argument `{}` (expected at most {max} positional argument(s))",
            result[max]
        ));
    }
    Ok(result)
}

fn parse_target(value: &str) -> Option<TargetVersion> {
    match value {
        "lbm01" | "0.1" => Some(TargetVersion::Lbm01),
        "lbm02-sc" | "0.2" => Some(TargetVersion::Lbm02Sc),
        _ => None,
    }
}

fn config_from(command: &str, args: &[String]) -> Result<CompilerConfig, CliError> {
    let mut config = CompilerConfig::default();
    if let Some(raw) = take_option(args, "--target") {
        config.target = parse_target(&raw).ok_or_else(|| {
            CliError::new(
                command,
                format!("unknown target `{raw}` (expected lbm01, lbm02-sc, 0.1 or 0.2)"),
            )
        })?;
    }
    for effect in take_options(args, "--effect") {
        let bits = knot_types_effect(&effect)
            .ok_or_else(|| CliError::new(command, format!("unknown effect `{effect}`")))?;
        config.policy.allowed_effects |= bits;
    }
    // §9.3 / §10.3: host grants are explicit authorization supplied by the
    // host and feed the same policy used for independent verification in
    // `build`/`check`/`verify`/`run`. `cmd_run` still executes with DenyAllHost.
    for raw in take_options(args, "--grant") {
        for item in raw.split(',') {
            let grant =
                parse_capability_grant(item).map_err(|error| CliError::new(command, error))?;
            config.policy.allowed_capabilities.push(grant);
        }
    }
    if config.policy.allowed_capabilities.len() > MAX_GRANTS {
        return Err(CliError::new(
            command,
            format!("too many `--grant` values (max {MAX_GRANTS})"),
        ));
    }
    Ok(config)
}

/// `OPERATION[:REVOCATION_ID[:QUOTA]]` -> wildcard host grant (§9.3).
/// An empty revocation id covers capabilities with any revocation id; quota 0
/// is unlimited. Mirrors `crates/lbm-cli/src/main.rs:518-540`.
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

/// Wildcard host grant equivalent to `lbm_sdk::host_grant` (§9.3).
fn host_grant(operation: &str, revocation_id: &str, quota: u64) -> CapabilityGrant {
    CapabilityGrant {
        capability_id: "*".into(),
        resource_id: "*".into(),
        operation: operation.into(),
        scope: "*".into(),
        quota,
        expiry: 0,
        delegation_policy: 1,
        revocation_id: revocation_id.into(),
    }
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

fn is_lbm_binary(bytes: &[u8]) -> bool {
    bytes.starts_with(b"LBM0") && !is_sc_binary(bytes)
}

const SC_POLICY_HASH_DOMAIN: &str = "LBM02SC-POLICY-V0.1";

fn is_sc_binary(bytes: &[u8]) -> bool {
    bytes.starts_with(SC_MAGIC)
}

fn sc_policy(config: &CompilerConfig) -> ScVerifyPolicy {
    knot_compiler::sc_policy_from(&config.policy)
}

fn sc_policy_hash(policy: &ScVerifyPolicy) -> ScHash {
    let mut bytes = Vec::new();
    bytes.extend_from_slice(&policy.allowed_effects.to_le_bytes());
    bytes.extend_from_slice(
        &u32::try_from(policy.allowed_capabilities.len())
            .unwrap_or(u32::MAX)
            .to_le_bytes(),
    );
    for capability in &policy.allowed_capabilities {
        bytes.extend_from_slice(
            &u32::try_from(capability.len())
                .unwrap_or(u32::MAX)
                .to_le_bytes(),
        );
        bytes.extend_from_slice(capability.as_bytes());
    }
    bytes.extend_from_slice(&policy.max_fuel.to_le_bytes());
    bytes.extend_from_slice(&policy.max_memory.to_le_bytes());
    sha256_domain(SC_POLICY_HASH_DOMAIN, &bytes)
}

fn hex_sc(hash: &ScHash) -> String {
    hex::encode(hash)
}

fn sc_verifier_diagnostic_json(failure: String) -> Json {
    json!({
        "code": DiagnosticCode::K1001.as_str(),
        "category": "verification",
        "severity": "error",
        "message": failure,
        "span": Json::Null,
        "related": [],
        "help": Json::Null,
    })
}

/// Reject a binary whose magic contradicts the explicitly requested target.
fn explicit_target_magic_check(
    command: &str,
    args: &[String],
    bytes: &[u8],
) -> Result<(), CliError> {
    let Some(raw) = take_option(args, "--target") else {
        return Ok(());
    };
    let Some(target) = parse_target(&raw) else {
        return Ok(());
    };
    if target == TargetVersion::Lbm02Sc && is_lbm_binary(bytes) {
        return Err(CliError::new(
            command,
            "unsupported-format: frozen LBM0 (ABI 1) binary rejected by the LBM 0.2 verifier; use --target lbm01",
        ));
    }
    if target == TargetVersion::Lbm01 && is_sc_binary(bytes) {
        return Err(CliError::new(
            command,
            "unsupported-format: LBM02SC (ABI 2) binary rejected by the LBM 0.1 verifier; use --target lbm02-sc",
        ));
    }
    Ok(())
}

fn sc_analysis_json(ksir: Option<&KsirModule>, harmony: Option<&HarmonyResult>) -> Json {
    json!({
        "ksir": ksir.map(|k| json!({
            "hash": ksir_hash_hex(k),
            "target_abi": k.header.target_abi,
            "materials": k.materials.len(),
            "symbols": k.symbols.len(),
            "meanings": k.meanings.len(),
            "relations": k.relations.len(),
            "constraints": k.constraints.len(),
            "functions": k.functions.iter().map(|f| f.name.clone()).collect::<Vec<_>>(),
        })),
        "harmony": harmony.map(|h| json!({
            "passed": h.passed,
            "has_undetermined": h.has_undetermined,
            "statuses": h.statuses.iter().map(|(c, s)| json!({
                "check": c.as_str(), "status": s.as_str(),
            })).collect::<Vec<_>>(),
        })),
    })
}

/// Structured Stage A summary shared by `check`, `build`, `explain`, `inspect`.
fn sc_artifact_json(artifact: &CompilationArtifact) -> Json {
    let analysis = sc_analysis_json(
        artifact.ksir.as_ref(),
        artifact.evidence_metadata.harmony.as_ref(),
    );
    let semantic_contract_hash = artifact
        .semantic_contract_hash
        .map(|hash| hex_sc(&hash))
        .unwrap_or_default();
    json!({
        "abi_version": 2,
        "module_hash": hex(&artifact.binary_hash),
        "semantic_contract_hash": semantic_contract_hash,
        "ksir": analysis["ksir"],
        "harmony": analysis["harmony"],
    })
}

/// Canonical entry signature and runnable typed JSON input template for a
/// Stage A module, shared by source and binary `inspect`.
fn sc_entry_json(module: &lbm_sc_core::ScModule) -> Result<Json, String> {
    let signature = lbm_sc_core::entry_signature(module)?;
    let template = lbm_sc_core::input_template(module)?;
    Ok(json!({
        "entry_function": signature.entry_function,
        "name": signature.name,
        "params": signature.params,
        "returns": signature.returns,
        "input_template": template,
    }))
}

fn sc_entry_display(entry: &Json) -> String {
    let params = entry["params"].as_array().map_or_else(
        || "?".to_string(),
        |items| {
            items
                .iter()
                .map(|item| item.as_str().unwrap_or("?"))
                .collect::<Vec<_>>()
                .join(", ")
        },
    );
    format!(
        "{}({params}) -> {}",
        entry["name"].as_str().unwrap_or("?"),
        entry["returns"].as_str().unwrap_or("?")
    )
}

fn sc_verify_bytes(
    command: &str,
    bytes: &[u8],
    policy: &ScVerifyPolicy,
) -> Result<lbm_sc_verifier::VerifiedModule, CliError> {
    sc_verify(bytes, policy).map_err(|failures| {
        CliError::with_json_diagnostics(
            command,
            "LBM 0.2 verification failed",
            failures
                .into_iter()
                .map(sc_verifier_diagnostic_json)
                .collect(),
        )
    })
}

fn sc_evidence_json(evidence: &ExecutionEvidence) -> Json {
    json!({
        "abi_version": evidence.abi_version,
        "module_hash": hex_sc(&evidence.module_hash),
        "semantic_contract_hash": hex_sc(&evidence.semantic_contract_hash),
        "policy_hash": hex_sc(&evidence.policy_hash),
        "verifier_version": evidence.verifier_version,
        "status": evidence.status,
        "outputs_digest": hex_sc(&evidence.outputs_digest),
        "emitted_count": evidence.emitted_count,
        "fuel_consumed": evidence.fuel_consumed,
        "memory_peak": evidence.memory_peak,
        "outputs_count": evidence.outputs_count,
        "timestamp": evidence.timestamp,
    })
}

fn sc_value_json(value: &ScValue) -> Json {
    match value {
        ScValue::Unit => Json::Null,
        ScValue::Bool(v) => json!(v),
        ScValue::U64(v) => json!(v),
        ScValue::Bytes(v) => json!(hex::encode(v)),
        ScValue::Hash256(v) => json!(hex_sc(v)),
        ScValue::Tuple(items) => Json::Array(items.iter().map(sc_value_json).collect()),
        ScValue::Array(_, items) => Json::Array(items.iter().map(sc_value_json).collect()),
        ScValue::Struct(_, fields) => Json::Array(fields.iter().map(sc_value_json).collect()),
        ScValue::Enum(type_index, variant_index, payload) => json!({
            "type_index": type_index,
            "variant_index": variant_index,
            "payload": payload.as_ref().map(|v| sc_value_json(v)).unwrap_or(Json::Null),
        }),
    }
}

/// Render a diagnostic-only source location for a trapped `LBM02SC` instruction.
///
/// `ScSpan` carries byte offsets only; the first source file whose text covers
/// `span.start` is selected. When no source map is available (binary input) or
/// no file matches, only `byte_range` is reported — never a fabricated path.
fn sc_trap_location(sources: Option<&SourceMap>, span: Option<ScSpan>) -> Option<Json> {
    let span = span?;
    let mut location = sources.and_then(|sources| {
        (0..sources.len()).find_map(|index| {
            let file = sources.get(SourceId(index as u32))?;
            if (span.start as usize) <= file.text.len() {
                let (line, column) = file.line_col(span.start);
                Some(json!({
                    "file": file.name,
                    "line": line,
                    "column": column,
                    "byte_range": [span.start, span.end],
                }))
            } else {
                None
            }
        })
    });
    if location.is_none() {
        location = Some(json!({ "byte_range": [span.start, span.end] }));
    }
    location
}

fn sc_run_verified(
    verified: &lbm_sc_verifier::VerifiedModule,
    policy: &ScVerifyPolicy,
    sc_inputs: &[ScValue],
    sources: Option<&SourceMap>,
) -> Json {
    let mut host = ScDenyAllHost;
    let outcome = sc_run(verified, sc_inputs, &mut host, sc_policy_hash(policy));
    let digest = sc_evidence_digest(&outcome.evidence);
    let ok = outcome.result.status == RunStatus::Returned;
    let mut body = json!({
        "command": "run",
        "ok": ok,
        "abi_version": 2,
        "compiler_version": COMPILER_VERSION,
        "status": format!("{:?}", outcome.result.status),
        "outputs": outcome.result.outputs.iter().map(sc_value_json).collect::<Vec<_>>(),
        "fuel_consumed": outcome.result.fuel_consumed,
        "memory_peak": outcome.result.memory_peak,
        "evidence_digest": hex_sc(&digest),
        "evidence": sc_evidence_json(&outcome.evidence),
    });
    if !ok {
        if let Some(location) = sc_trap_location(sources, outcome.result.trap_span) {
            body["trap_location"] = location;
        }
    }
    body
}

fn compilation_failure(
    command: &str,
    error: CompilationError,
    sources: Option<&SourceMap>,
) -> CliError {
    let diagnostics: Vec<Diagnostic> = match &error {
        CompilationError::Diagnostics(diagnostics)
        | CompilationError::Verification(diagnostics) => diagnostics.clone(),
        CompilationError::Encoding(diagnostic) => vec![diagnostic.clone()],
    };
    let mut message = match error {
        CompilationError::Encoding(diagnostic) => format!("encoding failed: {diagnostic}"),
        _ => format!(
            "compilation failed with {} diagnostic(s)",
            diagnostics.len()
        ),
    };
    for diagnostic in &diagnostics {
        let rendered = match sources {
            Some(sources) => sources.render(diagnostic),
            None => diagnostic.to_string(),
        };
        message.push_str("\n  - ");
        message.push_str(&rendered);
    }
    CliError::with_json_diagnostics(
        command,
        message,
        diagnostics
            .iter()
            .map(|diagnostic| diagnostic_json_with(diagnostic, sources))
            .collect(),
    )
}

/// Load the entry file and its transitive imports using `--module-path`,
/// passing the optional `--require-pub` visibility policy through the loaded
/// compilation unit (ADR-036 D3).
fn load_entry(command: &str, path: &str, args: &[String]) -> Result<LoadedModules, CliError> {
    let module_paths = take_options(args, "--module-path");
    let mut loaded = load_modules_with_sources(path, &module_paths, &ModuleLimits::default())
        .map_err(|(sources, error)| compilation_failure(command, error, Some(&sources)))?;
    loaded.require_pub = has_flag(args, "--require-pub");
    Ok(loaded)
}

fn render_diagnostics(diagnostics: &[Diagnostic], sources: &SourceMap) -> Vec<String> {
    diagnostics.iter().map(|d| sources.render(d)).collect()
}

fn verified_from_bytes(
    command: &str,
    bytes: &[u8],
    policy: &VerifyPolicy,
) -> Result<VerifiedModule, CliError> {
    let parsed = lbm_parser::parse_module(bytes, &ParserConfig::default()).map_err(|error| {
        let message = format!("LBM binary parse failed: {error}");
        CliError::with_diagnostics(
            command,
            message.clone(),
            &[Diagnostic::error(DiagnosticCode::K901, message, None)],
        )
    })?;
    let canonical =
        lbm_canonical::from_parsed(&parsed, CodecLimits::default()).map_err(|error| {
            let message = format!("LBM canonicalization failed: {error}");
            CliError::with_diagnostics(
                command,
                message.clone(),
                &[Diagnostic::error(DiagnosticCode::K901, message, None)],
            )
        })?;
    verify(&canonical, policy).map_err(|error| {
        CliError::with_json_diagnostics(
            command,
            error.to_string(),
            error
                .diagnostics()
                .iter()
                .map(verifier_diagnostic_json)
                .collect(),
        )
    })
}

/// §12.2 diagnostic JSON, including secondary `related` locations and
/// `file:line:column` locations resolved through the source map.
fn diagnostic_json(diagnostic: &Diagnostic) -> Json {
    diagnostic_json_with(diagnostic, None)
}

fn diagnostic_json_with(diagnostic: &Diagnostic, sources: Option<&SourceMap>) -> Json {
    json!({
        "code": diagnostic.code.as_str(),
        "category": diagnostic.category.as_str(),
        "severity": diagnostic.severity.as_str(),
        "description": diagnostic.code.description(),
        "message": diagnostic.message,
        "span": diagnostic.span.map(|span| span.to_string()),
        "location": diagnostic.span.and_then(|span| sources.and_then(|s| s.location(span))),
        "related": diagnostic.related.iter().map(|related| json!({
            "code": related.code.as_str(),
            "message": related.message,
            "span": related.span.map(|span| span.to_string()),
            "location": related.span.and_then(|span| sources.and_then(|s| s.location(span))),
        })).collect::<Vec<_>>(),
        "help": diagnostic.help,
    })
}

/// Stable explanations for the diagnostic codes observed in a file.
fn explain_codes(diagnostics: &[Diagnostic]) -> Vec<Json> {
    let mut codes: Vec<DiagnosticCode> = diagnostics.iter().map(|d| d.code).collect();
    codes.sort();
    codes.dedup();
    codes
        .iter()
        .map(|code| {
            json!({
                "code": code.as_str(),
                "category": code.category().as_str(),
                "meaning": code.meaning(),
                "description": code.description(),
            })
        })
        .collect()
}

/// Structured JSON view of an LBM verifier diagnostic (never a bare string).
fn verifier_diagnostic_json(diagnostic: &lbm_core::Diagnostic) -> Json {
    json!({
        "code": DiagnosticCode::K1001.as_str(),
        "lbm_code": format!("{:?}", diagnostic.code),
        "category": "verification",
        "severity": "error",
        "message": diagnostic.message,
        "function": diagnostic.function.map(|value| format!("{value:?}")),
        "block": diagnostic.block.map(|value| format!("{value:?}")),
        "instruction": diagnostic.instruction,
        "opcode": diagnostic.opcode.map(|value| format!("{value:?}")),
        "span": Json::Null,
        "related": [],
        "help": Json::Null,
    })
}

fn emit(value: Json) {
    println!(
        "{}",
        serde_json::to_string_pretty(&value).expect("JSON is serializable")
    );
}

fn cmd_check(args: &[String], json: bool) -> CliResult {
    let files = positional(args, 1).map_err(|error| CliError::new("check", error))?;
    let Some(path) = files.first() else {
        return Err(CliError::new("check", "usage: knot check <file> [--json]"));
    };
    let config = config_from("check", args)?;
    let loaded = load_entry("check", path, args)?;
    let (ksir, harmony, diagnostics) = analyze_loaded(&loaded, &config);
    let sources = &loaded.sources;
    let errors: Vec<_> = diagnostics.iter().filter(|d| d.is_error()).collect();
    let harmony_rejected = harmony.as_ref().is_some_and(|h| !h.passed);

    if !json {
        if diagnostics.is_empty() {
            println!("check: OK ({path})");
        } else {
            for line in render_diagnostics(&diagnostics, sources) {
                println!("{line}");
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
        if let (Some(ksir), Some(harmony)) = (&ksir, &harmony) {
            let cov = harmony_coverage(ksir, harmony);
            println!(
                "Harmony capability coverage: {}/{}",
                cov.covered_cap_calls, cov.total_cap_calls
            );
        }
    }
    if !errors.is_empty() || harmony_rejected {
        let message = if errors.is_empty() {
            "check failed: Harmony Sema did not pass".to_string()
        } else {
            format!("check failed with {} error(s)", errors.len())
        };
        return Err(CliError::with_json_diagnostics(
            "check",
            message,
            diagnostics
                .iter()
                .map(|d| diagnostic_json_with(d, Some(sources)))
                .collect(),
        ));
    }
    if json {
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
        let capability_coverage = match (&ksir, &harmony) {
            (Some(ksir), Some(harmony)) => {
                let cov = harmony_coverage(ksir, harmony);
                json!({
                    "passed": cov.passed,
                    "total_cap_calls": cov.total_cap_calls,
                    "covered_cap_calls": cov.covered_cap_calls,
                    "uncovered_capabilities": cov.uncovered_capabilities,
                    "capabilities": cov.capabilities.iter().map(|entry| json!({
                        "capability_index": entry.capability_index,
                        "capability_id": entry.capability_id,
                        "operation": entry.operation,
                        "call_count": entry.call_count,
                        "covered": entry.covered,
                        "covering_evidence": entry.covering_evidence.iter().map(|check| check.as_str()).collect::<Vec<_>>(),
                    })).collect::<Vec<_>>(),
                })
            }
            _ => Json::Null,
        };
        let mut body = json!({
            "command": "check",
            "ok": true,
            "compiler_version": COMPILER_VERSION,
            "file": path,
            "modules": loaded.order,
            "diagnostics": diagnostics.iter().map(|d| diagnostic_json_with(d, Some(sources))).collect::<Vec<_>>(),
            "harmony": statuses,
            "harmony_coverage": capability_coverage,
            "ksir_hash": ksir.as_ref().map(ksir_hash_hex),
        });
        if config.target == TargetVersion::Lbm02Sc {
            let artifact = compile_loaded(&loaded, &config)
                .map_err(|error| compilation_failure("check", error, Some(sources)))?;
            let sc = sc_artifact_json(&artifact);
            body["abi_version"] = sc["abi_version"].clone();
            body["module_hash"] = sc["module_hash"].clone();
            body["semantic_contract_hash"] = sc["semantic_contract_hash"].clone();
            body["ksir_summary"] = sc["ksir"].clone();
            body["harmony_summary"] = sc["harmony"].clone();
        }
        emit(body);
    }
    Ok(())
}

fn cmd_fmt(args: &[String], json: bool) -> CliResult {
    let check = has_flag(args, "--check");
    let write = has_flag(args, "--write");
    if check && write {
        return Err(CliError::new(
            "fmt",
            "--check and --write are mutually exclusive",
        ));
    }
    let files = positional(args, 1).map_err(|error| CliError::new("fmt", error))?;
    let Some(path) = files.first() else {
        return Err(CliError::new(
            "fmt",
            "usage: knot fmt <file> [--check] [--write] [--json]",
        ));
    };
    let source = std::fs::read_to_string(path)
        .map_err(|error| CliError::new("fmt", format!("cannot read `{path}`: {error}")))?;
    let formatted =
        knot_fmt::format_source(&source).map_err(|error| CliError::new("fmt", error.message))?;
    let changed = formatted != source;
    if check {
        if changed {
            return Err(CliError::new(
                "fmt",
                format!("`{path}` is not formatted; run `knot fmt --write {path}`"),
            ));
        }
    } else if write && changed {
        std::fs::write(path, &formatted)
            .map_err(|error| CliError::new("fmt", format!("cannot write `{path}`: {error}")))?;
    }
    if json {
        emit(json!({
            "command": "fmt",
            "ok": true,
            "compiler_version": COMPILER_VERSION,
            "input": path,
            "changed": changed,
            "check": check,
            "write": write,
            "formatted": formatted,
        }));
    } else if !check && !write {
        print!("{formatted}");
    } else if check {
        println!("formatted: {path}");
    } else {
        println!("formatted: {path} (changed={changed})");
    }
    Ok(())
}

fn cmd_build(args: &[String], json: bool) -> CliResult {
    let files = positional(args, 1).map_err(|error| CliError::new("build", error))?;
    let Some(path) = files.first() else {
        return Err(CliError::new(
            "build",
            "usage: knot build <file> [--out <path>] [--json]",
        ));
    };
    let config = config_from("build", args)?;
    let loaded = load_entry("build", path, args)?;
    let artifact = compile_loaded(&loaded, &config)
        .map_err(|error| compilation_failure("build", error, Some(&loaded.sources)))?;
    let default_ext = if config.target == TargetVersion::Lbm02Sc {
        ".lbm02sc"
    } else {
        ".lbm"
    };
    let out_path = take_option(args, "--out").unwrap_or_else(|| format!("{path}{default_ext}"));
    std::fs::write(&out_path, &artifact.binary)
        .map_err(|error| CliError::new("build", format!("cannot write `{out_path}`: {error}")))?;
    if json {
        let mut body = json!({
            "command": "build",
            "ok": true,
            "compiler_version": COMPILER_VERSION,
            "input": path,
            "output": out_path,
            "source_hash": hex(&artifact.source_hash),
            "ksir_hash": hex(&artifact.ksir_hash),
            "binary_hash": hex(&artifact.binary_hash),
            "bytes": artifact.binary.len(),
            "harmony_passed": artifact.evidence_metadata.harmony.as_ref().map(|h| h.passed),
            "verified": artifact.evidence_metadata.verification.is_some()
                || artifact.evidence_metadata.sc_verification.is_some(),
            "semantic_mappings": artifact
                .evidence_metadata
                .lowering
                .as_ref()
                .map(|m| m.semantic_mapping.len())
                .unwrap_or(0),
        });
        if config.target == TargetVersion::Lbm02Sc {
            let sc = sc_artifact_json(&artifact);
            body["abi_version"] = sc["abi_version"].clone();
            body["module_hash"] = sc["module_hash"].clone();
            body["semantic_contract_hash"] = sc["semantic_contract_hash"].clone();
            body["ksir_summary"] = sc["ksir"].clone();
            body["harmony_summary"] = sc["harmony"].clone();
        }
        emit(body);
    } else {
        println!("built: {out_path} ({} bytes)", artifact.binary.len());
        println!("binary_hash: {}", hex(&artifact.binary_hash));
        println!("ksir_hash:   {}", hex(&artifact.ksir_hash));
    }
    Ok(())
}

fn cmd_explain(args: &[String], json: bool) -> CliResult {
    let files = positional(args, 1).map_err(|error| CliError::new("explain", error))?;
    let Some(path) = files.first() else {
        if json {
            emit(json!({
                "command": "explain",
                "ok": true,
                "compiler_version": COMPILER_VERSION,
                "catalog": CATALOG.iter().map(|code| json!({
                    "code": code.as_str(),
                    "category": code.category().as_str(),
                    "meaning": code.meaning(),
                    "description": code.description(),
                })).collect::<Vec<_>>(),
            }));
        } else {
            println!("KnotLang diagnostic catalog (ARCH-003 §12.2):");
            for code in CATALOG {
                println!(
                    "  {} [{:12}] {}",
                    code.as_str(),
                    code.category().as_str(),
                    code.description()
                );
            }
        }
        return Ok(());
    };
    let config = config_from("explain", args)?;
    let loaded = load_entry("explain", path, args)?;
    let (ksir, harmony, diagnostics) = analyze_loaded(&loaded, &config);
    let sources = &loaded.sources;
    let errors: Vec<_> = diagnostics.iter().filter(|d| d.is_error()).collect();
    let harmony_rejected = harmony.as_ref().is_some_and(|h| !h.passed);

    if !json {
        println!("explain: {path}");
        for diagnostic in &diagnostics {
            println!("  {}", sources.render(diagnostic));
            println!("    explanation: {}", diagnostic.code.description());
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
    }
    if !errors.is_empty() || harmony_rejected {
        let message = if errors.is_empty() {
            "explain failed: Harmony Sema did not pass".to_string()
        } else {
            format!("explain failed with {} error(s)", errors.len())
        };
        let mut error = CliError::with_json_diagnostics(
            "explain",
            message,
            diagnostics
                .iter()
                .map(|d| diagnostic_json_with(d, Some(sources)))
                .collect(),
        );
        error.explanations = explain_codes(&diagnostics);
        return Err(error);
    }
    if json {
        let mut body = json!({
            "command": "explain",
            "ok": true,
            "compiler_version": COMPILER_VERSION,
            "file": path,
            "explanations": explain_codes(&diagnostics),
            "diagnostics": diagnostics.iter().map(|d| diagnostic_json_with(d, Some(sources))).collect::<Vec<_>>(),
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
        });
        if config.target == TargetVersion::Lbm02Sc {
            let artifact = compile_loaded(&loaded, &config)
                .map_err(|error| compilation_failure("explain", error, Some(sources)))?;
            let sc = sc_artifact_json(&artifact);
            body["abi_version"] = sc["abi_version"].clone();
            body["module_hash"] = sc["module_hash"].clone();
            body["semantic_contract_hash"] = sc["semantic_contract_hash"].clone();
            body["ksir_summary"] = sc["ksir"].clone();
            body["harmony_summary"] = sc["harmony"].clone();
        }
        emit(body);
    }
    Ok(())
}

fn cmd_inspect(args: &[String], json: bool) -> CliResult {
    let files = positional(args, 1).map_err(|error| CliError::new("inspect", error))?;
    let Some(path) = files.first() else {
        return Err(CliError::new(
            "inspect",
            "usage: knot inspect <file> [--json]",
        ));
    };
    let config = config_from("inspect", args)?;
    let bytes = std::fs::read(path)
        .map_err(|error| CliError::new("inspect", format!("cannot read `{path}`: {error}")))?;
    explicit_target_magic_check("inspect", args, &bytes)?;
    if is_sc_binary(&bytes) {
        use lbm_sc_core::decode_module;
        let module = decode_module(&bytes).map_err(|error| {
            CliError::with_json_diagnostics(
                "inspect",
                format!("LBM02SC decode failed: {error}"),
                vec![sc_verifier_diagnostic_json(format!("V1: {error}"))],
            )
        })?;
        let entry = sc_entry_json(&module).map_err(|error| {
            CliError::new("inspect", format!("entry signature unavailable: {error}"))
        })?;
        if json {
            emit(json!({
                "command": "inspect", "ok": true, "compiler_version": COMPILER_VERSION,
                "kind": "lbm02sc_binary", "file": path,
                "magic": "LBM02SC0", "abi_version": 2,
                "module_hash": hex_sc(&module.evidence_binding.module_hash),
                "semantic_contract_hash": hex_sc(&module.evidence_binding.semantic_contract_hash),
                "ksir_hash": hex_sc(&module.contract.ksir_hash),
                "module_name": module.header.module_name,
                "type_count": module.type_table.len(),
                "constant_count": module.constant_pool.len(),
                "entry_function": module.header.entry_function,
                "entry_signature": {
                    "entry_function": entry["entry_function"],
                    "name": entry["name"],
                    "params": entry["params"],
                    "returns": entry["returns"],
                },
                "input_template": entry["input_template"],
                "functions": module.functions.iter().map(|f| json!({
                    "name": f.name, "params": f.params.len(), "returns": f.returns.len(),
                    "blocks": f.blocks.len(),
                })).collect::<Vec<_>>(),
                "semantic_type_entries": module.contract.semantic_type_registry.len(),
                "harmony_relations": module.contract.harmony_relations.len(),
                "harmony_constraints": module.contract.harmony_constraints.len(),
                "provenance": module.contract.provenance.len(),
                "authority": module.contract.authority.len(),
                "effects": format!("{:x}", module.effects.effects),
                "grants": module.effects.grants.len(),
            }));
        } else {
            println!("LBM02SC binary: {} (ABI 2)", module.header.module_name);
            println!(
                "module_hash:            {}",
                hex_sc(&module.evidence_binding.module_hash)
            );
            println!(
                "semantic_contract_hash: {}",
                hex_sc(&module.evidence_binding.semantic_contract_hash)
            );
            println!("entry:                  {}", sc_entry_display(&entry));
            println!("functions:              {}", module.functions.len());
        }
        return Ok(());
    }
    if is_lbm_binary(&bytes) {
        let parsed =
            lbm_parser::parse_module(&bytes, &ParserConfig::default()).map_err(|error| {
                let message = format!("LBM binary parse failed: {error}");
                CliError::with_diagnostics(
                    "inspect",
                    message.clone(),
                    &[Diagnostic::error(DiagnosticCode::K901, message, None)],
                )
            })?;
        let canonical =
            lbm_canonical::from_parsed(&parsed, CodecLimits::default()).map_err(|error| {
                let message = format!("LBM canonicalization failed: {error}");
                CliError::with_diagnostics(
                    "inspect",
                    message.clone(),
                    &[Diagnostic::error(DiagnosticCode::K901, message, None)],
                )
            })?;
        let module = canonical.module();
        let functions: Vec<String> = module
            .functions
            .iter()
            .map(|function| format!("{}:{}", function.id.0, function.name_id))
            .collect();
        if json {
            emit(json!({
                "command": "inspect", "ok": true, "compiler_version": COMPILER_VERSION,
                "kind": "lbm_binary", "file": path,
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
    if std::str::from_utf8(&bytes).is_err() {
        return Err(CliError::new(
            "inspect",
            format!("`{path}` is neither UTF-8 source nor LBM0 binary"),
        ));
    }
    let loaded = load_entry("inspect", path, args)?;
    let artifact = compile_loaded(&loaded, &config)
        .map_err(|error| compilation_failure("inspect", error, Some(&loaded.sources)))?;
    if let Some(module) = artifact.sc_module() {
        let sc = sc_artifact_json(&artifact);
        let entry = sc_entry_json(module).map_err(|error| {
            CliError::new("inspect", format!("entry signature unavailable: {error}"))
        })?;
        if json {
            emit(json!({
                "command": "inspect", "ok": true, "compiler_version": COMPILER_VERSION,
                "kind": "knot_source", "file": path,
                "magic": "LBM02SC0", "abi_version": 2,
                "module_hash": sc["module_hash"],
                "semantic_contract_hash": sc["semantic_contract_hash"],
                "ksir_hash": hex(&artifact.ksir_hash),
                "ksir_summary": sc["ksir"],
                "harmony_summary": sc["harmony"],
                "module_name": module.header.module_name,
                "type_count": module.type_table.len(),
                "constant_count": module.constant_pool.len(),
                "entry_function": module.header.entry_function,
                "entry_signature": {
                    "entry_function": entry["entry_function"],
                    "name": entry["name"],
                    "params": entry["params"],
                    "returns": entry["returns"],
                },
                "input_template": entry["input_template"],
                "functions": module.functions.iter().map(|f| json!({
                    "name": f.name, "params": f.params.len(), "returns": f.returns.len(),
                    "blocks": f.blocks.len(),
                })).collect::<Vec<_>>(),
                "semantic_type_entries": module.contract.semantic_type_registry.len(),
                "harmony_relations": module.contract.harmony_relations.len(),
                "harmony_constraints": module.contract.harmony_constraints.len(),
                "provenance": module.contract.provenance.len(),
                "authority": module.contract.authority.len(),
                "effects": format!("{:x}", module.effects.effects),
                "grants": module.effects.grants.len(),
            }));
        } else {
            println!("KSIR hash:              {}", hex(&artifact.ksir_hash));
            println!("module_hash:            {}", sc["module_hash"]);
            println!("semantic_contract_hash: {}", sc["semantic_contract_hash"]);
            println!("STAGE A module:         {}", module.header.module_name);
            println!("entry:                  {}", sc_entry_display(&entry));
            println!("types:                  {}", module.type_table.len());
            println!("functions:              {}", module.functions.len());
        }
        return Ok(());
    }
    let canonical = artifact
        .canonical()
        .ok_or_else(|| CliError::new("inspect", "inspection could not parse generated binary"))?;
    let module = canonical.module();
    let functions: Vec<String> = module
        .functions
        .iter()
        .map(|function| format!("{} blocks={}", function.name_id, function.blocks.len()))
        .collect();
    let materials = artifact
        .ksir
        .as_ref()
        .map(|ksir| ksir.materials.len())
        .unwrap_or(0);
    if json {
        emit(json!({
            "command": "inspect", "ok": true, "compiler_version": COMPILER_VERSION,
            "kind": "knot_source", "file": path,
            "ksir_hash": hex(&artifact.ksir_hash),
            "binary_hash": hex(&artifact.binary_hash),
            "materials": materials,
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
        println!("materials:   {materials}");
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

fn cmd_verify(args: &[String], json: bool) -> CliResult {
    let files = positional(args, 1).map_err(|error| CliError::new("verify", error))?;
    let Some(path) = files.first() else {
        return Err(CliError::new(
            "verify",
            "usage: knot verify <file> [--json]",
        ));
    };
    let config = config_from("verify", args)?;
    if path.ends_with(".knot") {
        return Err(CliError::new(
            "verify",
            format!(
                "`{path}` is KnotLang source, not an LBM0 binary; compile with `knot build` first"
            ),
        ));
    }
    let bytes = std::fs::read(path)
        .map_err(|error| CliError::new("verify", format!("cannot read `{path}`: {error}")))?;
    explicit_target_magic_check("verify", args, &bytes)?;
    if is_sc_binary(&bytes) {
        let policy = sc_policy(&config);
        let verified = sc_verify_bytes("verify", &bytes, &policy)?;
        let report = verified.report();
        if json {
            emit(json!({
                "command": "verify", "ok": true, "compiler_version": COMPILER_VERSION,
                "file": path, "abi_version": 2,
                "module_hash": hex_sc(&report.module_hash),
                "semantic_contract_hash": hex_sc(&report.semantic_contract_hash),
                "policy_hash": hex_sc(&sc_policy_hash(&policy)),
                "verifier_version": SC_VERIFIER_VERSION,
                "accepted": report.accepted,
                "diagnostics": [],
            }));
        } else {
            println!("LBM 0.2 verification: OK");
            println!("module_hash:            {}", hex_sc(&report.module_hash));
            println!(
                "semantic_contract_hash: {}",
                hex_sc(&report.semantic_contract_hash)
            );
            println!("verifier_version:       {}", SC_VERIFIER_VERSION);
        }
        return Ok(());
    }
    if !is_lbm_binary(&bytes) {
        return Err(CliError::new(
            "verify",
            format!(
                "`{path}` is not an LBM0 or LBM02SC binary; `verify` accepts only LBM Binary (compile source with `knot build` first)"
            ),
        ));
    }
    let verified = verified_from_bytes("verify", &bytes, &config.policy)?;
    let report = verified.report();
    if !report.accepted() {
        return Err(CliError::with_json_diagnostics(
            "verify",
            "LBM verification failed",
            report
                .diagnostics
                .iter()
                .map(verifier_diagnostic_json)
                .collect(),
        ));
    }
    if json {
        emit(json!({
            "command": "verify", "ok": true, "compiler_version": COMPILER_VERSION, "file": path,
            "module_hash": hex(&report.module_hash), "policy_hash": hex(&report.policy_hash),
            "checks_performed": report.checks_performed,
            "syntax_valid": report.syntax_valid,
            "type_valid": report.type_valid,
            "control_flow_valid": report.control_flow_valid,
            "effect_valid": report.effect_valid,
            "capability_valid": report.capability_valid,
            "resource_valid": report.resource_valid,
            "diagnostics": report.diagnostics.iter().map(verifier_diagnostic_json).collect::<Vec<_>>(),
        }));
        return Ok(());
    }
    print!("{report}");
    Ok(())
}

fn cmd_run(args: &[String], json: bool) -> CliResult {
    let files = positional(args, 1).map_err(|error| CliError::new("run", error))?;
    let Some(path) = files.first() else {
        return Err(CliError::new(
            "run",
            "usage: knot run <file> [--input u64,..|[json]] [--json]",
        ));
    };
    let config = config_from("run", args)?;
    let bytes = std::fs::read(path)
        .map_err(|error| CliError::new("run", format!("cannot read `{path}`: {error}")))?;
    explicit_target_magic_check("run", args, &bytes)?;
    let sc_bytes = if is_sc_binary(&bytes) {
        Some((bytes.clone(), None))
    } else if config.target == TargetVersion::Lbm02Sc && std::str::from_utf8(&bytes).is_ok() {
        let loaded = load_entry("run", path, args)?;
        let artifact = compile_loaded(&loaded, &config)
            .map_err(|error| compilation_failure("run", error, Some(&loaded.sources)))?;
        Some((artifact.binary, Some(loaded.sources)))
    } else {
        None
    };
    if let Some((sc_bytes, sources)) = sc_bytes {
        let policy = sc_policy(&config);
        let verified = sc_verify_bytes("run", &sc_bytes, &policy)?;
        let inputs = parse_sc_inputs(
            &take_option(args, "--input").unwrap_or_default(),
            verified.module(),
        )
        .map_err(|error| CliError::new("run", error))?;
        let mut body = sc_run_verified(&verified, &policy, &inputs, sources.as_ref());
        body["file"] = json!(path);
        let trapped = body["ok"] == false;
        if json {
            emit(body);
        } else {
            println!("run: {:?}", body["status"]);
            println!("outputs: {}", body["outputs"]);
            println!("fuel:    {}", body["fuel_consumed"]);
            println!("memory:  {}", body["memory_peak"]);
            println!("evidence_digest: {}", body["evidence_digest"]);
            println!("module_hash:     {}", body["evidence"]["module_hash"]);
            println!("policy_hash:     {}", body["evidence"]["policy_hash"]);
            println!("outputs_digest:  {}", body["evidence"]["outputs_digest"]);
            println!("verifier:        {}", body["evidence"]["verifier_version"]);
            if trapped {
                if let Some(location) = body.get("trap_location") {
                    println!("trap_location: {}", location);
                }
                eprintln!("knot: 0.2 execution trapped");
            }
        }
        // Uniform envelope contract: `ok:false` must imply exit code 1 while
        // preserving the full structured evidence and trap classification.
        if trapped {
            std::process::exit(1);
        }
        return Ok(());
    }
    let verified = if is_lbm_binary(&bytes) {
        verified_from_bytes("run", &bytes, &config.policy)?
    } else {
        if std::str::from_utf8(&bytes).is_err() {
            return Err(CliError::new("run", "invalid UTF-8 source"));
        }
        let loaded = load_entry("run", path, args)?;
        let artifact = compile_loaded(&loaded, &config)
            .map_err(|error| compilation_failure("run", error, Some(&loaded.sources)))?;
        verified_from_bytes("run", &artifact.binary, &config.policy)?
    };
    // `run` always re-verifies before execution (§10.3).
    let inputs = parse_inputs(&take_option(args, "--input").unwrap_or_default())
        .map_err(|error| CliError::new("run", error))?;
    let runtime = Runtime::new(ExecutionConfig::default()).bind_policy(&config.policy);
    let mut host = DenyAllHost;
    let outcome = runtime
        .run_with_inputs(&verified, &inputs, &mut host)
        .map_err(|error| CliError::new("run", format!("runtime refused execution: {error}")))?;
    let outputs: Vec<String> = outcome
        .result
        .outputs
        .iter()
        .map(|value| format!("{value:?}"))
        .collect();
    let evidence_digest = lbm_evidence::evidence_digest(&outcome.evidence);
    let evidence = &outcome.evidence;
    if json {
        emit(json!({
            "command": "run", "ok": true, "compiler_version": COMPILER_VERSION, "file": path,
            "status": format!("{:?}", outcome.result.status),
            "outputs": outputs,
            "fuel_consumed": outcome.result.fuel_consumed,
            "memory_peak": outcome.result.memory_peak,
            "evidence_digest": hex(&evidence_digest),
            "evidence": {
                "module_hash": hex(&evidence.module_hash),
                "policy_hash": hex(&evidence.policy_hash),
                "verifier_version": evidence.verifier_version,
                "status": evidence.status,
                "fuel_consumed": evidence.fuel_consumed,
                "memory_peak": evidence.memory_peak,
                "outputs_digest": hex(&evidence.outputs_digest),
                "outputs_count": evidence.outputs_count,
                "emitted_count": evidence.emitted_count,
                "timestamp": evidence.timestamp,
            },
        }));
    } else {
        println!("run: {:?}", outcome.result.status);
        println!("outputs: {}", outputs.join(", "));
        println!("fuel:    {}", outcome.result.fuel_consumed);
        println!("memory:  {}", outcome.result.memory_peak);
        println!("evidence_digest: {}", hex(&evidence_digest));
        println!("module_hash:     {}", hex(&evidence.module_hash));
        println!("policy_hash:     {}", hex(&evidence.policy_hash));
        println!("outputs_digest:  {}", hex(&evidence.outputs_digest));
        println!("verifier:        {}", evidence.verifier_version);
    }
    Ok(())
}

/// Parse 0.2 Stage A entry inputs: legacy comma-separated `u64` values, or a
/// JSON array of canonical typed structured values decoded against the entry
/// signature of `module`.
fn parse_sc_inputs(text: &str, module: &lbm_sc_core::ScModule) -> Result<Vec<ScValue>, String> {
    if text.trim().starts_with('[') {
        lbm_sc_core::parse_typed_inputs(text, module)
    } else {
        Ok(parse_u64_inputs(text)?
            .into_iter()
            .map(ScValue::U64)
            .collect())
    }
}

fn parse_u64_inputs(text: &str) -> Result<Vec<u64>, String> {
    if text.trim().is_empty() {
        return Ok(Vec::new());
    }
    let items: Vec<_> = text.split(',').collect();
    if items.len() > MAX_INPUTS {
        return Err(format!(
            "too many --input values: {} (max {MAX_INPUTS})",
            items.len()
        ));
    }
    items
        .iter()
        .map(|item| {
            item.trim()
                .parse::<u64>()
                .map_err(|_| format!("invalid u64 input `{item}`"))
        })
        .collect()
}

fn parse_inputs(text: &str) -> Result<Vec<lbm_interpreter::Value>, String> {
    Ok(parse_u64_inputs(text)?
        .into_iter()
        .map(lbm_interpreter::Value::U64)
        .collect())
}

fn hex(hash: &lbm_core::Hash256) -> String {
    hex::encode(hash.0)
}
