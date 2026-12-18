#![forbid(unsafe_code)]
#![deny(missing_docs)]

//! A Model Context Protocol (MCP) server that exposes LBM 0.1 to AI agents.
//!
//! The server speaks JSON-RPC 2.0 over newline-delimited stdio. Tools map to
//! the existing `lbm` CLI commands (`build`, `verify`, `run`, `prove`), which
//! are invoked as child processes. Because the child emits the stable
//! `lbm-cli/1` JSON envelope, tool results are byte-for-byte consistent with
//! running the CLI by hand — no command logic is duplicated here.
//!
//! This crate adds no dependencies beyond `serde_json`, keeps the module
//! format and ABI untouched, and never grants authority: policy, budgets and
//! capability grants remain host-side decisions made by the `lbm` binary.

use std::io::{self, BufRead, Write};
use std::path::PathBuf;
use std::process::{Command, Output};

use serde_json::{Map, Value, json};

/// The MCP protocol version this server negotiates.
pub const PROTOCOL_VERSION: &str = "2024-11-05";
/// Server identity reported during `initialize`.
pub const SERVER_NAME: &str = "lbm-mcp";
/// Marker used in the `lbm-cli/1` envelope produced by child commands.
pub const CLI_SCHEMA: &str = "lbm-cli/1";

/// Result of running one `lbm` child process.
#[derive(Debug, Clone)]
pub struct CliResult {
    /// Process exit code (`0` success, `1` rejected/trapped, `2` usage error).
    pub exit_code: i32,
    /// Captured standard output.
    pub stdout: String,
    /// Captured standard error.
    pub stderr: String,
}

/// Runs the `lbm` CLI. Injectable so protocol tests need no real binary.
pub trait CommandRunner: Send + Sync {
    /// Execute `lbm` with the given argument list (without `lbm` itself).
    fn run(&self, args: &[String]) -> CliResult;
}

/// A [`CommandRunner`] that spawns the real `lbm` binary.
#[derive(Debug, Clone)]
pub struct ProcessRunner {
    binary: PathBuf,
}

impl ProcessRunner {
    /// Discover the `lbm` binary: `LBM_BIN`, then the sibling of the current
    /// executable (works for `target/debug/lbm-mcp` next to `target/debug/lbm`),
    /// then `lbm` on `PATH`.
    pub fn discover() -> Self {
        if let Ok(path) = std::env::var("LBM_BIN") {
            if !path.is_empty() {
                return Self::new(PathBuf::from(path));
            }
        }
        if let Ok(exe) = std::env::current_exe() {
            if let Some(dir) = exe.parent() {
                let candidate = dir.join(if cfg!(windows) { "lbm.exe" } else { "lbm" });
                if candidate.is_file() {
                    return Self::new(candidate);
                }
            }
        }
        Self::new(PathBuf::from(if cfg!(windows) { "lbm.exe" } else { "lbm" }))
    }

    /// Build a runner for an explicit binary path.
    pub fn new(binary: PathBuf) -> Self {
        Self { binary }
    }

    /// The binary this runner invokes.
    pub fn binary(&self) -> &PathBuf {
        &self.binary
    }
}

impl CommandRunner for ProcessRunner {
    fn run(&self, args: &[String]) -> CliResult {
        match Command::new(&self.binary).args(args).output() {
            Ok(output) => cli_result(output),
            Err(error) => CliResult {
                exit_code: -1,
                stdout: String::new(),
                stderr: format!("failed to spawn {}: {error}", self.binary.display()),
            },
        }
    }
}

fn cli_result(output: Output) -> CliResult {
    CliResult {
        exit_code: output.status.code().unwrap_or(-1),
        stdout: String::from_utf8_lossy(&output.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
    }
}

/// The four tools exposed to MCP clients, with JSON Schemas for their inputs.
pub fn tool_definitions() -> Vec<Value> {
    vec![
        json!({
            "name": "lbm_build",
            "description": "Build a canonical .lbm module from a declarative plan.json or a built-in example. Returns the module hash, size and section table.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "plan": { "type": "string", "description": "Path to a ProgramPlan JSON file." },
                    "example": { "type": "string", "description": "Built-in example: arithmetic, file-digest, branch, division or emit. Used when plan is absent." },
                    "output": { "type": "string", "description": "Output .lbm path." },
                    "mode": { "type": "string", "enum": ["ir", "binary"], "description": "Lowering mode (default ir)." },
                    "goal": { "type": "string", "description": "Optional intent goal text." },
                    "max_fuel": { "type": "integer", "minimum": 0 },
                    "max_memory": { "type": "integer", "minimum": 0 }
                },
                "additionalProperties": false
            }
        }),
        json!({
            "name": "lbm_verify",
            "description": "Verify a module against the verifier and host policy. Returns ACCEPTED/REJECTED with diagnostics; a rejection is a result, not a tool failure.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "module": { "type": "string", "description": "Path to a .lbm module." },
                    "max_fuel": { "type": "integer", "minimum": 0 },
                    "max_memory": { "type": "integer", "minimum": 0 },
                    "example_policy": { "type": "string", "description": "Named example policy." },
                    "allow_effects": { "type": "array", "items": { "type": "string" } },
                    "allow_capability": { "type": "array", "items": { "type": "string" } },
                    "policy_bundle": { "type": "string" },
                    "policy_key": { "type": "string" },
                    "policy_hash": { "type": "string" },
                    "policy_signer": { "type": "string" }
                },
                "required": ["module"],
                "additionalProperties": false
            }
        }),
        json!({
            "name": "lbm_run",
            "description": "Execute a verified module under host-controlled policy, budgets and clock. Returns status, outputs, fuel, events and optional signed evidence.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "module": { "type": "string", "description": "Path to a .lbm module." },
                    "function": { "type": "integer", "minimum": 0 },
                    "inputs": { "type": "array", "items": { "type": "string" }, "description": "u64:<n>, bool:<true|false>, bytes:<text>, bytes:hex:<hex> or hash256:<64 hex>." },
                    "now": { "type": "integer", "description": "Host logical clock for capability expiry (fail-closed when absent)." },
                    "revoke": { "type": "array", "items": { "type": "string" } },
                    "fuel": { "type": "integer", "minimum": 0 },
                    "memory": { "type": "integer", "minimum": 0 },
                    "timeout_ms": { "type": "integer", "minimum": 0, "description": "Opt-in wall-clock guard; 0 is deterministic fuel-only mode." },
                    "evidence_key": { "type": "string", "description": "64-hex Ed25519 seed for signed evidence." },
                    "evidence_signer": { "type": "string" },
                    "example_policy": { "type": "string" },
                    "allow_effects": { "type": "array", "items": { "type": "string" } },
                    "allow_capability": { "type": "array", "items": { "type": "string" } },
                    "policy_bundle": { "type": "string" },
                    "policy_key": { "type": "string" },
                    "policy_hash": { "type": "string" },
                    "policy_signer": { "type": "string" }
                },
                "required": ["module"],
                "additionalProperties": false
            }
        }),
        json!({
            "name": "lbm_prove",
            "description": "Prove or refute a property of a module function. Returns PROVED/REFUTED/UNKNOWN with method, digest and optional counterexample.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "module": { "type": "string", "description": "Path to a .lbm module." },
                    "function": { "type": "integer", "minimum": 0 },
                    "property": { "type": "string", "description": "no-trap, no-overflow, no-div or returns:<u64,...>." },
                    "max_u64": { "type": "integer", "minimum": 0 },
                    "smt": { "type": "boolean", "description": "Emit an SMT-LIB2 script instead of running the built-in engines." },
                    "record": { "type": "string", "description": "Path to write a replayable proof record." },
                    "example_policy": { "type": "string" },
                    "allow_effects": { "type": "array", "items": { "type": "string" } },
                    "allow_capability": { "type": "array", "items": { "type": "string" } },
                    "policy_bundle": { "type": "string" },
                    "policy_key": { "type": "string" },
                    "policy_hash": { "type": "string" },
                    "policy_signer": { "type": "string" }
                },
                "required": ["module", "function", "property"],
                "additionalProperties": false
            }
        }),
    ]
}

/// Handle one newline-delimited JSON-RPC request and return the response line.
/// Notifications (requests without an `id`) return `None`.
pub fn handle_request(line: &str, runner: &dyn CommandRunner) -> Option<String> {
    let request: Value = match serde_json::from_str(line) {
        Ok(value) => value,
        Err(_) => return Some(error(Value::Null, -32700, "Parse error")),
    };
    if !request.is_object() {
        return Some(error(Value::Null, -32600, "Invalid Request"));
    }
    let id = request.get("id").cloned().unwrap_or(Value::Null);
    let notification = request.get("id").is_none();
    let method = request.get("method").and_then(Value::as_str).unwrap_or("");
    let params = request.get("params").cloned().unwrap_or_else(|| json!({}));

    let result: Result<Value, (i32, String)> = match method {
        "initialize" => Ok(json!({
            "protocolVersion": PROTOCOL_VERSION,
            "capabilities": { "tools": { "listChanged": false } },
            "serverInfo": { "name": SERVER_NAME, "version": env!("CARGO_PKG_VERSION") }
        })),
        "ping" => Ok(json!({})),
        "tools/list" => Ok(json!({ "tools": tool_definitions() })),
        "tools/call" => Ok(call_tool(&params, runner)),
        method if method.starts_with("notifications/") => return None,
        _ => Err((-32601, format!("Method not found: {method}"))),
    };

    if notification {
        return None;
    }
    Some(match result {
        Ok(value) => json!({ "jsonrpc": "2.0", "id": id, "result": value }).to_string(),
        Err((code, message)) => error(id, code, &message),
    })
}

fn error(id: Value, code: i32, message: &str) -> String {
    json!({ "jsonrpc": "2.0", "id": id, "error": { "code": code, "message": message } }).to_string()
}

fn call_tool(params: &Value, runner: &dyn CommandRunner) -> Value {
    let name = match params.get("name").and_then(Value::as_str) {
        Some(name) => name,
        None => return tool_result(false, "tools/call requires a tool name"),
    };
    let arguments = params
        .get("arguments")
        .cloned()
        .unwrap_or_else(|| json!({}));
    let args = match build_args(name, &arguments) {
        Ok(args) => args,
        Err(message) => return tool_result(false, &message),
    };
    let result = runner.run(&args);
    let text = if !result.stdout.trim().is_empty() {
        result.stdout
    } else if !result.stderr.trim().is_empty() {
        result.stderr
    } else {
        format!("(no output; exit code {})", result.exit_code)
    };
    tool_result(result.exit_code == 0, &text)
}

fn tool_result(ok: bool, text: &str) -> Value {
    json!({
        "content": [{ "type": "text", "text": text }],
        "isError": !ok
    })
}

fn build_args(tool: &str, arguments: &Value) -> Result<Vec<String>, String> {
    let map = arguments
        .as_object()
        .ok_or_else(|| "tool arguments must be a JSON object".to_string())?;
    let mut args = Vec::<String>::new();
    match tool {
        "lbm_build" => {
            if let Some(plan) = scalar(map, "plan") {
                args.push("plan".into());
                args.push("build".into());
                args.push(plan);
                option(&mut args, map, "output", "-o");
                option(&mut args, map, "mode", "--mode");
                option(&mut args, map, "goal", "--goal");
                option(&mut args, map, "max_fuel", "--max-fuel");
                option(&mut args, map, "max_memory", "--max-memory");
            } else if let Some(example) = scalar(map, "example") {
                args.push("build".into());
                args.push(example);
                option(&mut args, map, "output", "-o");
            } else {
                return Err("lbm_build requires 'plan' or 'example'".into());
            }
        }
        "lbm_verify" => {
            args.push("verify".into());
            args.push(required(map, "module")?);
            option(&mut args, map, "example_policy", "--example-policy");
            option(&mut args, map, "max_fuel", "--max-fuel");
            option(&mut args, map, "max_memory", "--max-memory");
            policy_options(&mut args, map);
        }
        "lbm_run" => {
            args.push("run".into());
            args.push(required(map, "module")?);
            option(&mut args, map, "function", "--function");
            repeat(&mut args, map, "inputs", "--input");
            option(&mut args, map, "now", "--now");
            repeat(&mut args, map, "revoke", "--revoke");
            option(&mut args, map, "fuel", "--fuel");
            option(&mut args, map, "memory", "--memory");
            option(&mut args, map, "timeout_ms", "--timeout-ms");
            option(&mut args, map, "evidence_key", "--evidence-key");
            option(&mut args, map, "evidence_signer", "--evidence-signer");
            policy_options(&mut args, map);
        }
        "lbm_prove" => {
            args.push("prove".into());
            args.push(required(map, "module")?);
            args.push("--function".into());
            args.push(required(map, "function")?);
            args.push("--property".into());
            args.push(required(map, "property")?);
            option(&mut args, map, "example_policy", "--example-policy");
            option(&mut args, map, "max_u64", "--max-u64");
            option(&mut args, map, "record", "--record");
            if flag(map, "smt") {
                args.push("--smt".into());
            }
            policy_options(&mut args, map);
        }
        other => return Err(format!("Unknown tool: {other}")),
    }
    args.push("--json".into());
    Ok(args)
}

fn policy_options(args: &mut Vec<String>, map: &Map<String, Value>) {
    option(args, map, "example_policy", "--example-policy");
    repeat(args, map, "allow_effects", "--allow-effects");
    repeat(args, map, "allow_capability", "--allow-capability");
    option(args, map, "policy_bundle", "--policy-bundle");
    option(args, map, "policy_key", "--policy-key");
    option(args, map, "policy_hash", "--policy-hash");
    option(args, map, "policy_signer", "--policy-signer");
}

fn scalar(map: &Map<String, Value>, key: &str) -> Option<String> {
    match map.get(key) {
        Some(Value::String(value)) => Some(value.clone()),
        Some(Value::Number(value)) => Some(value.to_string()),
        Some(Value::Bool(value)) => Some(value.to_string()),
        _ => None,
    }
}

fn required(map: &Map<String, Value>, key: &str) -> Result<String, String> {
    scalar(map, key).ok_or_else(|| format!("missing required argument '{key}'"))
}

fn flag(map: &Map<String, Value>, key: &str) -> bool {
    matches!(map.get(key), Some(Value::Bool(true)))
}

fn option(args: &mut Vec<String>, map: &Map<String, Value>, key: &str, flag_name: &str) {
    if let Some(value) = scalar(map, key) {
        args.push(flag_name.into());
        args.push(value);
    }
}

fn repeat(args: &mut Vec<String>, map: &Map<String, Value>, key: &str, flag_name: &str) {
    if let Some(Value::Array(values)) = map.get(key) {
        for value in values {
            if let Some(text) = scalar_from(value) {
                args.push(flag_name.into());
                args.push(text);
            }
        }
    }
}

fn scalar_from(value: &Value) -> Option<String> {
    match value {
        Value::String(text) => Some(text.clone()),
        Value::Number(number) => Some(number.to_string()),
        Value::Bool(boolean) => Some(boolean.to_string()),
        _ => None,
    }
}

/// Serve newline-delimited JSON-RPC on stdin/stdout until EOF.
pub fn serve(runner: &dyn CommandRunner) -> io::Result<()> {
    let stdin = io::stdin();
    let stdout = io::stdout();
    let mut output = stdout.lock();
    for line in stdin.lock().lines() {
        let line = line?;
        if line.trim().is_empty() {
            continue;
        }
        if let Some(response) = handle_request(&line, runner) {
            writeln!(output, "{response}")?;
            output.flush()?;
        }
    }
    Ok(())
}
