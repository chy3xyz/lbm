//! MCP protocol and tool-integration tests.
//!
//! Protocol tests use a mock [`CommandRunner`] so they need no real binary and
//! can assert the exact argv produced for each tool. One end-to-end test spawns
//! the real `lbm` binary (built by `cargo test --workspace`) to confirm the
//! full CLI-envelope round trip.

use std::path::PathBuf;
use std::sync::Mutex;

use lbm_mcp::{
    CliResult, CommandRunner, PROTOCOL_VERSION, ProcessRunner, SERVER_NAME, handle_request,
};

#[derive(Debug)]
struct MockRunner {
    captured: Mutex<Vec<String>>,
    result: CliResult,
}

impl MockRunner {
    fn ok() -> Self {
        Self {
            captured: Mutex::new(Vec::new()),
            result: CliResult {
                exit_code: 0,
                stdout: r#"{"schema":"lbm-cli/1","command":"run","ok":true,"data":{"status":"RETURNED"},"error":null}"#.into(),
                stderr: String::new(),
            },
        }
    }

    fn with_result(exit_code: i32, stdout: &str, stderr: &str) -> Self {
        Self {
            captured: Mutex::new(Vec::new()),
            result: CliResult {
                exit_code,
                stdout: stdout.into(),
                stderr: stderr.into(),
            },
        }
    }

    fn args(&self) -> Vec<String> {
        self.captured.lock().unwrap().clone()
    }
}

impl CommandRunner for MockRunner {
    fn run(&self, args: &[String]) -> CliResult {
        *self.captured.lock().unwrap() = args.to_vec();
        self.result.clone()
    }
}

fn call(line: &str, runner: &dyn CommandRunner) -> serde_json::Value {
    let response = handle_request(line, runner).expect("request has a response");
    serde_json::from_str(&response).expect("valid JSON-RPC response")
}

fn tool_call(
    name: &str,
    arguments: serde_json::Value,
    runner: &dyn CommandRunner,
) -> serde_json::Value {
    let request = serde_json::json!({
        "jsonrpc": "2.0", "id": 1, "method": "tools/call",
        "params": { "name": name, "arguments": arguments }
    });
    call(&request.to_string(), runner)["result"].clone()
}

#[test]
fn initialize_advertises_protocol_and_server() {
    let runner = MockRunner::ok();
    let response = call(
        r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}"#,
        &runner,
    );
    assert_eq!(response["jsonrpc"], "2.0");
    assert_eq!(response["id"], 1);
    let result = &response["result"];
    assert_eq!(result["protocolVersion"], PROTOCOL_VERSION);
    assert_eq!(result["serverInfo"]["name"], SERVER_NAME);
    assert_eq!(result["serverInfo"]["version"], "0.1.0");
    assert_eq!(result["capabilities"]["tools"]["listChanged"], false);
}

#[test]
fn notifications_have_no_response() {
    let runner = MockRunner::ok();
    let response = handle_request(
        r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#,
        &runner,
    );
    assert!(response.is_none());
}

#[test]
fn tools_list_exposes_four_tools_with_required_args() {
    let runner = MockRunner::ok();
    let response = call(r#"{"jsonrpc":"2.0","id":2,"method":"tools/list"}"#, &runner);
    let tools = response["result"]["tools"].as_array().expect("tools array");
    let names: Vec<&str> = tools.iter().map(|t| t["name"].as_str().unwrap()).collect();
    assert_eq!(
        names,
        vec!["lbm_build", "lbm_verify", "lbm_run", "lbm_prove"]
    );
    let required = |name: &str| -> Vec<&str> {
        tools.iter().find(|t| t["name"] == name).unwrap()["inputSchema"]["required"]
            .as_array()
            .map(|a| a.iter().map(|v| v.as_str().unwrap()).collect())
            .unwrap_or_default()
    };
    assert!(required("lbm_build").is_empty());
    assert_eq!(required("lbm_verify"), vec!["module"]);
    assert_eq!(required("lbm_run"), vec!["module"]);
    assert_eq!(
        required("lbm_prove"),
        vec!["module", "function", "property"]
    );
}

#[test]
fn ping_and_unknown_method() {
    let runner = MockRunner::ok();
    let pong = call(r#"{"jsonrpc":"2.0","id":3,"method":"ping"}"#, &runner);
    assert_eq!(pong["result"], serde_json::json!({}));

    let missing = call(
        r#"{"jsonrpc":"2.0","id":4,"method":"bogus/method"}"#,
        &runner,
    );
    assert_eq!(missing["error"]["code"], -32601);
}

#[test]
fn malformed_and_invalid_requests() {
    let runner = MockRunner::ok();
    let parse = call("not json", &runner);
    assert_eq!(parse["error"]["code"], -32700);
    let invalid = call("[1,2,3]", &runner);
    assert_eq!(invalid["error"]["code"], -32600);
}

#[test]
fn build_maps_plan_arguments() {
    let runner = MockRunner::ok();
    let result = tool_call(
        "lbm_build",
        serde_json::json!({
            "plan": "/tmp/plan.json",
            "output": "/tmp/out.lbm",
            "mode": "binary",
            "max_fuel": 100
        }),
        &runner,
    );
    assert_eq!(result["isError"], false);
    assert_eq!(
        runner.args(),
        vec![
            "plan",
            "build",
            "/tmp/plan.json",
            "-o",
            "/tmp/out.lbm",
            "--mode",
            "binary",
            "--max-fuel",
            "100",
            "--json"
        ]
    );
}

#[test]
fn build_accepts_builtin_example() {
    let runner = MockRunner::ok();
    tool_call(
        "lbm_build",
        serde_json::json!({"example": "arithmetic"}),
        &runner,
    );
    assert_eq!(runner.args(), vec!["build", "arithmetic", "--json"]);
}

#[test]
fn build_requires_plan_or_example() {
    let runner = MockRunner::ok();
    let result = tool_call("lbm_build", serde_json::json!({}), &runner);
    assert_eq!(result["isError"], true);
    assert!(
        result["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("plan")
    );
}

#[test]
fn run_maps_repeatable_and_policy_arguments() {
    let runner = MockRunner::ok();
    tool_call(
        "lbm_run",
        serde_json::json!({
            "module": "/tmp/m.lbm",
            "function": 1,
            "inputs": ["u64:40", "u64:2"],
            "revoke": ["r1"],
            "now": 99,
            "fuel": 500,
            "evidence_key": "aa",
            "allow_capability": ["FILE_READ:r1:0"],
            "policy_bundle": "/tmp/policy.bin",
            "policy_hash": "bb"
        }),
        &runner,
    );
    assert_eq!(
        runner.args(),
        vec![
            "run",
            "/tmp/m.lbm",
            "--function",
            "1",
            "--input",
            "u64:40",
            "--input",
            "u64:2",
            "--now",
            "99",
            "--revoke",
            "r1",
            "--fuel",
            "500",
            "--evidence-key",
            "aa",
            "--allow-capability",
            "FILE_READ:r1:0",
            "--policy-bundle",
            "/tmp/policy.bin",
            "--policy-hash",
            "bb",
            "--json"
        ]
    );
}

#[test]
fn prove_maps_smt_flag_and_required_args() {
    let runner = MockRunner::ok();
    tool_call(
        "lbm_prove",
        serde_json::json!({
            "module": "/tmp/m.lbm",
            "function": 0,
            "property": "no-overflow",
            "smt": true,
            "record": "/tmp/proof.json"
        }),
        &runner,
    );
    assert_eq!(
        runner.args(),
        vec![
            "prove",
            "/tmp/m.lbm",
            "--function",
            "0",
            "--property",
            "no-overflow",
            "--record",
            "/tmp/proof.json",
            "--smt",
            "--json"
        ]
    );
}

#[test]
fn missing_required_argument_is_a_tool_error() {
    let runner = MockRunner::ok();
    let result = tool_call("lbm_verify", serde_json::json!({}), &runner);
    assert_eq!(result["isError"], true);
    assert!(
        result["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("module")
    );
}

#[test]
fn unknown_tool_is_a_tool_error() {
    let runner = MockRunner::ok();
    let result = tool_call("lbm_explode", serde_json::json!({}), &runner);
    assert_eq!(result["isError"], true);
}

#[test]
fn cli_envelope_is_preserved_in_text() {
    let envelope = r#"{"schema":"lbm-cli/1","command":"run","ok":true,"data":{"status":"RETURNED"},"error":null}"#;
    let runner = MockRunner::with_result(0, envelope, "");
    let result = tool_call(
        "lbm_run",
        serde_json::json!({"module": "/tmp/m.lbm"}),
        &runner,
    );
    assert_eq!(result["isError"], false);
    assert_eq!(result["content"][0]["type"], "text");
    assert_eq!(result["content"][0]["text"], envelope);
}

#[test]
fn nonzero_exit_marks_error_and_falls_back_to_stderr() {
    let runner = MockRunner::with_result(1, "", "policy rejected");
    let result = tool_call(
        "lbm_verify",
        serde_json::json!({"module": "/tmp/m.lbm"}),
        &runner,
    );
    assert_eq!(result["isError"], true);
    assert_eq!(result["content"][0]["text"], "policy rejected");
}

fn lbm_binary() -> Option<PathBuf> {
    if let Ok(path) = std::env::var("LBM_BIN") {
        let path = PathBuf::from(path);
        if path.is_file() {
            return Some(path);
        }
    }
    let manifest = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let root = manifest.parent()?.parent()?;
    let profile = if cfg!(debug_assertions) {
        "debug"
    } else {
        "release"
    };
    for name in ["lbm", "lbm.exe"] {
        let candidate = root.join("target").join(profile).join(name);
        if candidate.is_file() {
            return Some(candidate);
        }
    }
    None
}

#[test]
fn end_to_end_build_verify_run_prove() {
    let Some(binary) = lbm_binary() else {
        // The real binary is built by `cargo test --workspace`; protocol tests
        // above still cover the server without it.
        eprintln!("skipping end-to-end: lbm binary not built in target/debug");
        return;
    };
    let runner = ProcessRunner::new(binary);
    let module = std::env::temp_dir().join(format!("lbm-mcp-e2e-{}.lbm", std::process::id()));

    let built = tool_call(
        "lbm_build",
        serde_json::json!({"example": "arithmetic", "output": module.to_string_lossy()}),
        &runner,
    );
    assert_eq!(built["isError"], false, "{}", built["content"][0]["text"]);
    let envelope: serde_json::Value =
        serde_json::from_str(built["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(
        envelope["data"]["module_hash"],
        "5fbdceb9734dd2d4131295f0b46efccd1d17555efd356da9ee813f1de9ae8e5e"
    );

    let verified = tool_call(
        "lbm_verify",
        serde_json::json!({"module": module.to_string_lossy()}),
        &runner,
    );
    assert_eq!(verified["isError"], false);
    let envelope: serde_json::Value =
        serde_json::from_str(verified["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(envelope["data"]["verdict"], "ACCEPTED");

    let ran = tool_call(
        "lbm_run",
        serde_json::json!({"module": module.to_string_lossy()}),
        &runner,
    );
    assert_eq!(ran["isError"], false);
    let envelope: serde_json::Value =
        serde_json::from_str(ran["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(envelope["data"]["status"], "RETURNED");
    assert_eq!(envelope["data"]["outputs"][0]["value"], "2097152");

    let proved = tool_call(
        "lbm_prove",
        serde_json::json!({
            "module": module.to_string_lossy(),
            "function": 0,
            "property": "returns:2097152"
        }),
        &runner,
    );
    assert_eq!(proved["isError"], false);
    let envelope: serde_json::Value =
        serde_json::from_str(proved["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(envelope["data"]["verdict"], "PROVED");

    let _ = std::fs::remove_file(&module);
}
