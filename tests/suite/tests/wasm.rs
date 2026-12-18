//! Numeric WASM backend conformance: structural validity, rejection of
//! non-numeric features and differential execution against the interpreter
//! (through Node.js when available).

mod common;

use std::process::Command;

use common::*;
use lbm_capability::DenyAllHost;
use lbm_core::{BlockId, EffectSet, ValueId};
use lbm_core::{FunctionId, TrapCode, trap};
use lbm_generator::{ProgramPlan, lower_plan};
use lbm_interpreter::{ExecutionConfig, ExecutionStatus, Value};
use lbm_ir::{
    BasicBlock, BlockArgument, Function, FunctionSignature, Immediate, Instruction, IntentContract,
    Terminator,
};
use lbm_verifier::{VerifiedModule, VerifyPolicy};
use lbm_wasm::{EXPORT_FUNCTION, WasmError, emit_wasm};

fn sample_plan(name: &str) -> VerifiedModule {
    let plan = match name {
        "arithmetic" | "branch" | "division" => {
            let module = example_module(name);
            canonical(&module)
        }
        _ => panic!("unknown sample {name}"),
    };
    lbm_verifier::verify(&plan, &VerifyPolicy::default()).expect("sample verifies")
}

fn verified_from_json(json: &str) -> VerifiedModule {
    let plan = ProgramPlan::from_json(json).expect("plan JSON parses");
    let intent = IntentContract {
        intent_id: "intent.wasm.test".into(),
        goal: "wasm backend differential test".into(),
        input_contract: "per plan".into(),
        output_contract: "per plan".into(),
        policy_hash: None,
    };
    let module = lower_plan(&plan, &intent).expect("plan lowers");
    let canonical = canonical(&module);
    lbm_verifier::verify(&canonical, &VerifyPolicy::default()).expect("plan verifies")
}

fn binary_plan(op: &str) -> VerifiedModule {
    let json = format!(
        r#"{{
            "module_id": "lbm.plan.{op}",
            "declared_effects": ["PURE"],
            "functions": [{{
                "id": 0, "name": "f",
                "params": ["u64", "u64"], "returns": ["u64"],
                "blocks": [{{
                    "id": 0,
                    "args": [{{"value": 1, "ty": "u64"}}, {{"value": 2, "ty": "u64"}}],
                    "ops": [{{"op": "{op}", "result": 3, "lhs": 1, "rhs": 2}}],
                    "terminator": {{"kind": "return", "values": [3]}}
                }}]
            }}]
        }}"#
    );
    verified_from_json(&json)
}

/// sum_to(n) = 1 + 2 + ... + n with an explicit loop bound of 8.
fn sum_plan(bound: u64) -> VerifiedModule {
    let json = format!(
        r#"{{
            "module_id": "lbm.plan.sum",
            "declared_effects": ["PURE"],
            "functions": [{{
                "id": 0, "name": "sum_to",
                "params": ["u64"], "returns": ["u64"],
                "blocks": [
                    {{
                        "id": 0,
                        "args": [{{"value": 1, "ty": "u64"}}],
                        "ops": [{{"op": "const_u64", "result": 2, "value": 0}}],
                        "terminator": {{"kind": "branch", "target": 1, "args": [1, 2]}}
                    }},
                    {{
                        "id": 1,
                        "args": [{{"value": 10, "ty": "u64"}}, {{"value": 11, "ty": "u64"}}],
                        "ops": [
                            {{"op": "loop_bound", "max_iterations": {bound}}},
                            {{"op": "eq_u64", "result": 14, "lhs": 10, "rhs": 2}}
                        ],
                        "terminator": {{
                            "kind": "cond_branch", "condition": 14,
                            "then_block": 2, "then_args": [11],
                            "else_block": 3, "else_args": [10, 11]
                        }}
                    }},
                    {{
                        "id": 2,
                        "args": [{{"value": 16, "ty": "u64"}}],
                        "ops": [],
                        "terminator": {{"kind": "return", "values": [16]}}
                    }},
                    {{
                        "id": 3,
                        "args": [{{"value": 17, "ty": "u64"}}, {{"value": 18, "ty": "u64"}}],
                        "ops": [
                            {{"op": "const_u64", "result": 12, "value": 1}},
                            {{"op": "sub_u64", "result": 13, "lhs": 17, "rhs": 12}},
                            {{"op": "add_u64", "result": 19, "lhs": 18, "rhs": 17}}
                        ],
                        "terminator": {{"kind": "branch", "target": 1, "args": [13, 19]}}
                    }}
                ]
            }}]
        }}"#
    );
    verified_from_json(&json)
}

fn node_available() -> bool {
    Command::new("node")
        .arg("--version")
        .output()
        .map(|output| output.status.success())
        .unwrap_or(false)
}

/// Pure-Rust structural check of the section framing (independent of Node).
fn assert_wellformed(bytes: &[u8]) {
    assert_eq!(&bytes[..4], b"\0asm", "WASM magic");
    assert_eq!(&bytes[4..8], &[1, 0, 0, 0], "WASM version 1");
    let mut cursor = 8;
    let mut ids = Vec::new();
    while cursor < bytes.len() {
        let id = bytes[cursor];
        cursor += 1;
        let mut length: u64 = 0;
        let mut shift = 0;
        loop {
            let byte = bytes[cursor];
            cursor += 1;
            length |= u64::from(byte & 0x7F) << shift;
            if byte & 0x80 == 0 {
                break;
            }
            shift += 7;
            assert!(shift <= 63, "malformed LEB in section length");
        }
        ids.push(id);
        cursor += length as usize;
    }
    assert_eq!(cursor, bytes.len(), "sections cover the whole file");
    assert!(
        ids.windows(2).all(|pair| pair[0] < pair[1]),
        "sections are strictly ordered: {ids:?}"
    );
    assert_eq!(
        ids,
        vec![1, 3, 6, 7, 10],
        "expected type/function/global/export/code"
    );
}

#[derive(Debug, PartialEq, Eq)]
enum Observed {
    Value(String),
    Trap(u32),
    Invalid,
}

/// Run the emitted module under Node.js. `inputs` are u64 arguments passed as
/// BigInt to an `i64` function.
fn run_in_node(bytes: &[u8], inputs: &[u64], tag: &str) -> Observed {
    let dir = std::env::temp_dir().join(format!("lbm-wasm-{tag}-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("temp dir");
    let path = dir.join("module.wasm");
    std::fs::write(&path, bytes).expect("write wasm");
    let script = r#"
const fs = require('fs');
const wasmPath = process.argv[1];
const args = process.argv.slice(2).map((x) => BigInt(x));
const bytes = fs.readFileSync(wasmPath);
if (!WebAssembly.validate(bytes)) { console.log('INVALID'); process.exit(0); }
const module = new WebAssembly.Module(bytes);
const instance = new WebAssembly.Instance(module, {});
try {
  const result = instance.exports.run(...args);
  console.log('OK ' + (typeof result === 'bigint' ? BigInt.asUintN(64, result).toString() : String(result)));
} catch (error) {
  console.log('TRAP ' + instance.exports.trap.value + ' ' + error.constructor.name);
}
"#;
    let output = Command::new("node")
        .arg("-e")
        .arg(script)
        .arg(&path)
        .args(inputs.iter().map(|value| value.to_string()))
        .output()
        .expect("node runs");
    let _ = std::fs::remove_dir_all(&dir);
    assert!(
        output.status.success(),
        "node exited with {:?}: {}",
        output.status.code(),
        String::from_utf8_lossy(&output.stderr)
    );
    let text = String::from_utf8_lossy(&output.stdout).trim().to_string();
    if text == "INVALID" {
        return Observed::Invalid;
    }
    if let Some(rest) = text.strip_prefix("OK ") {
        return Observed::Value(rest.trim().to_string());
    }
    if let Some(rest) = text.strip_prefix("TRAP ") {
        let code: u32 = rest
            .split_whitespace()
            .next()
            .and_then(|token| token.parse().ok())
            .unwrap_or_else(|| panic!("unexpected trap line: {text}"));
        return Observed::Trap(code);
    }
    panic!("unexpected node output: {text}");
}

fn interpret(verified: &VerifiedModule, inputs: &[u64]) -> Observed {
    let values: Vec<Value> = inputs.iter().map(|value| Value::U64(*value)).collect();
    let outcome = lbm_interpreter::execute(
        verified,
        FunctionId(0),
        &values,
        &ExecutionConfig::default(),
        &mut DenyAllHost,
    )
    .expect("interpreter executes");
    match outcome.status {
        ExecutionStatus::Returned => {
            assert_eq!(outcome.outputs.len(), 1, "test functions return one value");
            let value = match &outcome.outputs[0] {
                Value::U64(value) => value.to_string(),
                Value::Bool(value) => String::from(if *value { "1" } else { "0" }),
                other => panic!("unexpected output value {other:?}"),
            };
            Observed::Value(value)
        }
        ExecutionStatus::Trapped(code) => Observed::Trap(code.raw()),
        other => panic!("unexpected status {other:?}"),
    }
}

#[track_caller]
fn assert_differential(verified: &VerifiedModule, bytes: &[u8], cases: &[&[u64]], tag: &str) {
    for (index, inputs) in cases.iter().enumerate() {
        let expected = interpret(verified, inputs);
        let observed = run_in_node(bytes, inputs, &format!("{tag}-{index}"));
        assert_eq!(observed, expected, "{tag}: inputs {inputs:?}");
    }
}

#[test]
fn emits_structurally_valid_wasm_for_pure_numeric_functions() {
    let samples: [(&str, VerifiedModule); 4] = [
        ("arithmetic", sample_plan("arithmetic")),
        ("branch", sample_plan("branch")),
        ("division", sample_plan("division")),
        ("sum", sum_plan(8)),
    ];
    let has_node = node_available();
    for (name, verified) in &samples {
        let bytes = emit_wasm(verified, FunctionId(0)).unwrap_or_else(|error| {
            panic!("{name}: emission failed: {error}");
        });
        assert_eq!(&bytes[..8], b"\0asm\x01\0\0\0", "{name}: WASM header");
        assert_eq!(
            emit_wasm(verified, FunctionId(0)).unwrap(),
            bytes,
            "{name}: emission is deterministic"
        );
        assert_wellformed(&bytes);
        if has_node {
            let dump = std::env::temp_dir()
                .join(format!("lbm-wasm-check-{name}-{}.wasm", std::process::id()));
            std::fs::write(&dump, &bytes).unwrap();
            let output = Command::new("node")
                .arg("-e")
                .arg("const fs=require('fs');process.exit(WebAssembly.validate(fs.readFileSync(process.argv[1]))?0:1)")
                .arg(&dump)
                .output()
                .expect("node runs");
            let _ = std::fs::remove_file(&dump);
            assert!(
                output.status.success(),
                "{name}: WebAssembly.validate rejected emitted bytes"
            );
        }
    }
}

#[test]
fn wasm_execution_matches_interpreter_on_numeric_examples() {
    if !node_available() {
        eprintln!("node is not available; skipping differential WASM execution");
        return;
    }

    // arithmetic: (1024 + 1024) * 1024
    let arithmetic = sample_plan("arithmetic");
    let bytes = emit_wasm(&arithmetic, FunctionId(0)).unwrap();
    assert_differential(&arithmetic, &bytes, &[&[]], "arithmetic");
    assert_eq!(
        interpret(&arithmetic, &[]),
        Observed::Value("2097152".into())
    );

    // branch: x < 10 ? x * 2 : x + 1 (including an overflow on the else arm)
    let branch = sample_plan("branch");
    let bytes = emit_wasm(&branch, FunctionId(0)).unwrap();
    assert_differential(
        &branch,
        &bytes,
        &[&[0], &[3], &[5], &[9], &[10], &[11], &[99], &[u64::MAX]],
        "branch",
    );

    // division: a / b, trapping on b == 0
    let division = sample_plan("division");
    let bytes = emit_wasm(&division, FunctionId(0)).unwrap();
    assert_differential(
        &division,
        &bytes,
        &[
            &[10, 2],
            &[10, 0],
            &[0, 7],
            &[u64::MAX, 3],
            &[u64::MAX, 1],
            &[1, u64::MAX],
        ],
        "division",
    );
    assert_eq!(interpret(&division, &[10, 0]), Observed::Trap(2));
}

#[test]
fn wasm_arithmetic_overflow_and_underflow_traps_match_interpreter() {
    if !node_available() {
        eprintln!("node is not available; skipping differential WASM execution");
        return;
    }
    for (op, cases) in [
        (
            "add_u64",
            vec![
                vec![1, 2],
                vec![u64::MAX, 0],
                vec![u64::MAX, 1],
                vec![u64::MAX, u64::MAX],
                vec![1 << 63, 1 << 63],
            ],
        ),
        (
            "sub_u64",
            vec![
                vec![5, 5],
                vec![5, 3],
                vec![0, 0],
                vec![0, 1],
                vec![u64::MAX, u64::MAX],
            ],
        ),
        (
            "mul_u64",
            vec![
                vec![3, 5],
                vec![u64::MAX, 0],
                vec![0, u64::MAX],
                vec![u64::MAX, 1],
                vec![u64::MAX, 2],
                vec![1 << 32, 1 << 32],
                vec![1 << 32, (1 << 32) - 1],
            ],
        ),
    ] {
        let verified = binary_plan(op);
        let bytes = emit_wasm(&verified, FunctionId(0))
            .unwrap_or_else(|error| panic!("{op}: emission failed: {error}"));
        let refs: Vec<&[u64]> = cases.iter().map(|case| case.as_slice()).collect();
        assert_differential(&verified, &bytes, &refs, op);
    }

    let add = binary_plan("add_u64");
    assert_eq!(
        interpret(&add, &[u64::MAX, 1]),
        Observed::Trap(trap::OVERFLOW.raw())
    );
    let mul = binary_plan("mul_u64");
    assert_eq!(
        interpret(&mul, &[1 << 32, 1 << 32]),
        Observed::Trap(trap::OVERFLOW.raw())
    );
}

#[test]
fn wasm_enforces_bounded_loops_like_the_interpreter() {
    if !node_available() {
        eprintln!("node is not available; skipping differential WASM execution");
        return;
    }
    let verified = sum_plan(8);
    let bytes = emit_wasm(&verified, FunctionId(0)).unwrap();
    assert_differential(
        &verified,
        &bytes,
        &[&[0], &[1], &[2], &[5], &[7], &[8], &[9], &[100]],
        "sum",
    );
    // The header is entered n + 1 times (including the i == 0 exit check), so
    // a bound of 8 admits n <= 7 and traps on n == 8.
    assert_eq!(interpret(&verified, &[5]), Observed::Value("15".into()));
    assert_eq!(interpret(&verified, &[7]), Observed::Value("28".into()));
    assert_eq!(
        interpret(&verified, &[8]),
        Observed::Trap(trap::LOOP_BOUND.raw())
    );
    assert_eq!(
        interpret(&verified, &[9]),
        Observed::Trap(trap::LOOP_BOUND.raw())
    );
    // The WASM global receives the LBM trap code, not just an opaque WASM trap.
    assert_eq!(
        run_in_node(&bytes, &[8], "sum-trap-code"),
        Observed::Trap(TrapCode(4).raw())
    );
}

#[test]
fn backend_rejects_non_numeric_features_and_missing_functions() {
    // Effectful module: rejected before code generation.
    let digest = canonical(&example_module("file-digest"));
    let verified_digest =
        lbm_verifier::verify(&digest, &lbm_sdk::example_policy("file-digest")).unwrap();
    assert!(matches!(
        emit_wasm(&verified_digest, FunctionId(0)),
        Err(WasmError::UnsupportedEffect(_))
    ));

    // The emit example returns hash256 and calls a capability: it is rejected
    // before any code is emitted, on whichever check comes first.
    let emit = canonical(&example_module("emit"));
    let verified_emit = lbm_verifier::verify(&emit, &lbm_sdk::example_policy("emit")).unwrap();
    match emit_wasm(&verified_emit, FunctionId(0)) {
        Err(WasmError::UnsupportedType(name)) => assert_eq!(name, "hash256"),
        Err(WasmError::UnsupportedOpcode(opcode)) => {
            assert!(
                opcode == 0x0002 || opcode == 0x0701,
                "expected CONST.BYTES or CAP.CALL, got 0x{opcode:04X}"
            );
        }
        other => panic!("emit module must be rejected, got {other:?}"),
    }

    // A numeric function that still uses a non-numeric instruction is
    // rejected at the opcode level.
    let bytes_opcode = verified_from_json(
        r#"{
            "module_id": "lbm.plan.bytesop",
            "declared_effects": ["PURE"],
            "functions": [{
                "id": 0, "name": "f", "params": [], "returns": ["u64"],
                "blocks": [{
                    "id": 0,
                    "ops": [
                        {"op": "const_bytes", "result": 1, "bytes": "hi"},
                        {"op": "const_u64", "result": 2, "value": 7}
                    ],
                    "terminator": {"kind": "return", "values": [2]}
                }]
            }]
        }"#,
    );
    assert_eq!(
        emit_wasm(&bytes_opcode, FunctionId(0)),
        Err(WasmError::UnsupportedOpcode(0x0002))
    );

    // Unknown function id.
    let arithmetic = sample_plan("arithmetic");
    assert_eq!(
        emit_wasm(&arithmetic, FunctionId(7)),
        Err(WasmError::MissingFunction(FunctionId(7)))
    );

    // Non-numeric return type: bytes are outside the numeric fragment.
    let bytes_return = verified_from_json(
        r#"{
            "module_id": "lbm.plan.bytes",
            "declared_effects": ["PURE"],
            "functions": [{
                "id": 0, "name": "f", "params": [], "returns": ["bytes"],
                "blocks": [{
                    "id": 0, "ops": [{"op": "const_bytes", "result": 1, "bytes": "hi"}],
                    "terminator": {"kind": "return", "values": [1]}
                }]
            }]
        }"#,
    );
    match emit_wasm(&bytes_return, FunctionId(0)) {
        Err(WasmError::UnsupportedType(name)) => assert_eq!(name, "bytes"),
        other => panic!("expected UnsupportedType(bytes), got {other:?}"),
    }

    // Functions returning zero or several values are out of scope.
    let void_return = verified_from_json(
        r#"{
            "module_id": "lbm.plan.void",
            "declared_effects": ["PURE"],
            "functions": [{
                "id": 0, "name": "nop", "params": [], "returns": [],
                "blocks": [{"id": 0, "ops": [], "terminator": {"kind": "return", "values": []}}]
            }]
        }"#,
    );
    assert_eq!(
        emit_wasm(&void_return, FunctionId(0)),
        Err(WasmError::UnsupportedReturn(0))
    );
    let two_returns = verified_from_json(
        r#"{
            "module_id": "lbm.plan.pair",
            "declared_effects": ["PURE"],
            "functions": [{
                "id": 0, "name": "pair", "params": ["u64"], "returns": ["u64", "u64"],
                "blocks": [{
                    "id": 0, "args": [{"value": 1, "ty": "u64"}], "ops": [],
                    "terminator": {"kind": "return", "values": [1, 1]}
                }]
            }]
        }"#,
    );
    assert_eq!(
        emit_wasm(&two_returns, FunctionId(0)),
        Err(WasmError::UnsupportedReturn(2))
    );

    // Unsupported type in a parameter position.
    let bool_param_plan = verified_from_json(
        r#"{
            "module_id": "lbm.plan.boolarg",
            "declared_effects": ["PURE"],
            "functions": [{
                "id": 0, "name": "f", "params": ["bool"], "returns": ["u64"],
                "blocks": [{
                    "id": 0, "args": [{"value": 1, "ty": "bool"}],
                    "ops": [{"op": "const_u64", "result": 2, "value": 0}],
                    "terminator": {"kind": "return", "values": [2]}
                }]
            }]
        }"#,
    );
    // A pure bool-parameter function is supported (i32 parameter -> i64
    // return); emitting it still succeeds and yields valid WASM.
    let emitted = emit_wasm(&bool_param_plan, FunctionId(0)).expect("bool params are supported");
    assert_wellformed(&emitted);
    assert!(EXPORT_FUNCTION == "run");
}

/// `run(n) = sum_to(n) + sum_to(n)` where `sum_to` (renumbered to function 1)
/// owns the bounded loop: the entry function reaches its callee by `CALL`.
fn call_plan(bound: u64) -> VerifiedModule {
    let base = sum_plan(bound);
    let mut module = base.module().module().clone();
    let u64_ty = module.functions[0].signature.returns[0];
    module.functions[0].id = FunctionId(1);
    module.functions.push(Function {
        id: FunctionId(0),
        name_id: "caller".into(),
        signature: FunctionSignature {
            params: vec![u64_ty],
            returns: vec![u64_ty],
            effects: EffectSet::PURE,
        },
        entry: BlockId(0),
        blocks: vec![BasicBlock {
            id: BlockId(0),
            arguments: vec![BlockArgument {
                value: ValueId(1),
                ty: u64_ty,
            }],
            instructions: vec![
                Instruction {
                    result: Some(ValueId(2)),
                    opcode: lbm_opcode::ids::CALL,
                    operands: vec![ValueId(1)],
                    immediate: Immediate::U64(1),
                },
                Instruction {
                    result: Some(ValueId(3)),
                    opcode: lbm_opcode::ids::CALL,
                    operands: vec![ValueId(1)],
                    immediate: Immediate::U64(1),
                },
                Instruction {
                    result: Some(ValueId(4)),
                    opcode: lbm_opcode::ids::ADD_U64,
                    operands: vec![ValueId(2), ValueId(3)],
                    immediate: Immediate::None,
                },
            ],
            terminator: Terminator::Return {
                values: vec![ValueId(4)],
            },
        }],
    });
    let canonical = canonical(&module);
    lbm_verifier::verify(&canonical, &VerifyPolicy::default()).expect("call plan verifies")
}

#[test]
fn internal_calls_translate_to_separate_wasm_functions() {
    let verified = call_plan(8);
    let bytes = emit_wasm(&verified, FunctionId(0)).expect("call plan emits");
    assert_eq!(&bytes[..8], b"\0asm\x01\0\0\0");
    assert_eq!(emit_wasm(&verified, FunctionId(0)).unwrap(), bytes);
    assert_wellformed(&bytes);

    // caller(n) = sum_to(n) + sum_to(n): 3 -> 6 + 6 = 12, 7 -> 28 + 28 = 56.
    assert_eq!(interpret(&verified, &[3]), Observed::Value("12".into()));
    assert_eq!(interpret(&verified, &[7]), Observed::Value("56".into()));
    // The callee's loop bound traps inside the WASM callee and crosses frames.
    assert_eq!(interpret(&verified, &[8]), Observed::Trap(4));

    if node_available() {
        assert_differential(
            &verified,
            &bytes,
            &[&[0], &[1], &[3], &[7], &[8], &[9]],
            "calls",
        );
    }
}

#[test]
fn shipped_plan_with_loop_and_call_matches_interpreter_in_wasm() {
    let verified = verified_from_json(include_str!(
        "../../../examples/plans/sum_with_helper.plan.json"
    ));
    let bytes = emit_wasm(&verified, FunctionId(0)).expect("shipped plan emits");
    assert_wellformed(&bytes);
    assert_eq!(emit_wasm(&verified, FunctionId(0)).unwrap(), bytes);
    for (input, expected) in [(0u64, "0"), (1, "1"), (4, "10"), (7, "28")] {
        assert_eq!(
            interpret(&verified, &[input]),
            Observed::Value(expected.into()),
            "sum_to({input})"
        );
    }
    // The loop bound traps identically in both engines.
    assert_eq!(interpret(&verified, &[8]), Observed::Trap(4));
    if node_available() {
        assert_differential(
            &verified,
            &bytes,
            &[&[0], &[1], &[4], &[7], &[8], &[9]],
            "plan-loop-call",
        );
    }
}
