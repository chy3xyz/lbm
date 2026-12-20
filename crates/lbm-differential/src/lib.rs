//! Stage 1 differential oracle for LBM 0.1.
//!
//! This crate generates a deterministic corpus of synthetic `ProgramPlan`
//! candidates, lowers them through the real plan pipeline, and cross-checks
//! three independent execution paths:
//!
//! 1. the reference `lbm-interpreter` on a verified module;
//! 2. a small native evaluator that reads the generated operations directly
//!    and uses Rust's `checked_*` arithmetic (no LBM runtime code);
//! 3. the `lbm-wasm` numeric backend executed by Node.js.
//!
//! It also asserts the Stage 1 invariants: canonical encoding uniqueness,
//! module-hash stability, and deterministic verification verdicts.
//!
//! The corpus is **synthetic and adversarial**, not sanitized agent traffic.
//! A real traffic corpus is a separate production gate and is not claimed here.

#![forbid(unsafe_code)]
#![deny(missing_docs)]

use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

use lbm_canonical::{CodecLimits, canonicalize, from_parsed};
use lbm_capability::DenyAllHost;
use lbm_core::{FunctionId, trap};
use lbm_generator::{ProgramPlan, lower_plan};
use lbm_interpreter::{ExecutionConfig, ExecutionStatus, Value, execute};
use lbm_ir::{IntentContract, Module};
use lbm_parser::{ParserConfig, parse_module};
use lbm_verifier::{VerifyPolicy, verify};
use lbm_wasm::emit_wasm;
use serde::{Deserialize, Serialize};
use serde_json::{Value as JsonValue, json};
use thiserror::Error;

/// Default PRNG seed (`0x4c424d31`, ASCII "LBM1").
pub const DEFAULT_SEED: u64 = 0x4c42_4d31;
/// Default number of generated cases.
pub const DEFAULT_CASES: usize = 10_000;
/// Report schema identifier.
pub const REPORT_SCHEMA: &str = "lbm-differential-oracle/1";

/// Errors raised by the differential oracle.
#[derive(Debug, Error)]
pub enum OracleError {
    /// The output directory could not be created or written.
    #[error("filesystem error at {path}: {source}")]
    File {
        /// Affected path.
        path: PathBuf,
        /// Underlying error.
        source: std::io::Error,
    },
    /// A generated plan could not be parsed or lowered.
    #[error("plan generation failed for {id}: {message}")]
    Plan {
        /// Case identifier.
        id: String,
        /// Failure detail.
        message: String,
    },
    /// A canonical module could not be verified.
    #[error("verification failed for {id}: {message}")]
    Verify {
        /// Case identifier.
        id: String,
        /// Failure detail.
        message: String,
    },
    /// The interpreter returned a non-deterministic runtime error.
    #[error("interpreter error for {id}: {message}")]
    Interpreter {
        /// Case identifier.
        id: String,
        /// Failure detail.
        message: String,
    },
    /// WASM emission failed.
    #[error("WASM emission failed for {id}: {message}")]
    Wasm {
        /// Case identifier.
        id: String,
        /// Failure detail.
        message: String,
    },
    /// The Node.js WASM batch runner failed.
    #[error("Node.js WASM batch failed: {0}")]
    Node(String),
}

/// Campaign configuration.
#[derive(Clone, Debug)]
pub struct CampaignOptions {
    /// Number of generated cases.
    pub count: usize,
    /// PRNG seed; the same seed and count reproduce the same corpus.
    pub seed: u64,
    /// Whether to cross-check the WASM backend (requires Node.js).
    pub wasm: bool,
    /// Directory for `corpus.jsonl` and `report.json`; `None` writes nothing.
    pub out_dir: Option<PathBuf>,
    /// If set, write at most this many corpus records (for a compact committed baseline).
    pub corpus_limit: Option<usize>,
    /// Maximum number of divergence records kept in the report.
    pub max_divergences: usize,
}

impl Default for CampaignOptions {
    fn default() -> Self {
        Self {
            count: DEFAULT_CASES,
            seed: DEFAULT_SEED,
            wasm: true,
            out_dir: None,
            corpus_limit: None,
            max_divergences: 100,
        }
    }
}

/// Terminal outcome of a case, normalized across all three engines.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", content = "value", rename_all = "snake_case")]
pub enum Outcome {
    /// The function returned a `u64` value.
    Value(u64),
    /// The function trapped with the given LBM trap code.
    Trap(u32),
}

impl Outcome {
    /// Stable textual rendering used in reports.
    pub fn label(&self) -> String {
        match self {
            Self::Value(value) => format!("value:{value}"),
            Self::Trap(code) => format!("trap:{code}"),
        }
    }
}

/// One generated operation in the SSA-style expression tree.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
enum Op {
    /// `result = constant`.
    ConstU64 {
        /// Defined value number.
        result: u32,
        /// Constant value.
        value: u64,
    },
    /// `result = lhs + rhs`.
    AddU64 {
        /// Defined value number.
        result: u32,
        /// Left operand.
        lhs: u32,
        /// Right operand.
        rhs: u32,
    },
    /// `result = lhs - rhs`.
    SubU64 {
        /// Defined value number.
        result: u32,
        /// Left operand.
        lhs: u32,
        /// Right operand.
        rhs: u32,
    },
    /// `result = lhs * rhs`.
    MulU64 {
        /// Defined value number.
        result: u32,
        /// Left operand.
        lhs: u32,
        /// Right operand.
        rhs: u32,
    },
    /// `result = lhs / rhs`.
    DivU64 {
        /// Defined value number.
        result: u32,
        /// Left operand.
        lhs: u32,
        /// Right operand.
        rhs: u32,
    },
}

impl Op {
    fn as_json(&self) -> JsonValue {
        match self {
            Self::ConstU64 { result, value } => {
                json!({"op": "const_u64", "result": result, "value": value})
            }
            Self::AddU64 { result, lhs, rhs } => {
                json!({"op": "add_u64", "result": result, "lhs": lhs, "rhs": rhs})
            }
            Self::SubU64 { result, lhs, rhs } => {
                json!({"op": "sub_u64", "result": result, "lhs": lhs, "rhs": rhs})
            }
            Self::MulU64 { result, lhs, rhs } => {
                json!({"op": "mul_u64", "result": result, "lhs": lhs, "rhs": rhs})
            }
            Self::DivU64 { result, lhs, rhs } => {
                json!({"op": "div_u64", "result": result, "lhs": lhs, "rhs": rhs})
            }
        }
    }
}

/// A single generated candidate before lowering.
#[derive(Clone, Debug)]
struct Case {
    id: String,
    inputs: (u64, u64),
    adversarial: bool,
    plan: JsonValue,
    plan_json: String,
    expected: Outcome,
}

/// Divergence between the native oracle and one of the engines.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Divergence {
    /// Case identifier.
    pub id: String,
    /// Engine that diverged (`interpreter` or `wasm`).
    pub engine: String,
    /// Inputs used for the case.
    pub inputs: [u64; 2],
    /// Native expectation.
    pub expected: String,
    /// Engine observation.
    pub observed: String,
}

/// Invariant results.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Invariants {
    /// `canonicalize(module)` and `canonicalize(parse(bytes))` agree byte for byte.
    pub canonical_encoding_unique: bool,
    /// Module hash is stable across canonical re-encoding.
    pub module_hash_stable: bool,
    /// Verifying the same `(module, policy)` twice yields identical verdicts.
    pub verdict_deterministic: bool,
    /// Number of invariant failures observed.
    pub failures: usize,
}

/// Campaign counts.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Counts {
    /// Cases generated.
    pub generated: usize,
    /// Cases that lowered, canonicalized and verified.
    pub verified: usize,
    /// Cases compared against the reference interpreter.
    pub interpreter_comparisons: usize,
    /// Cases compared against the WASM backend.
    pub wasm_comparisons: usize,
    /// Cases with a deliberately adversarial constant or divisor.
    pub adversarial: usize,
    /// Cases that trapped under all compared engines.
    pub trapped: usize,
}

/// Full campaign report.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Report {
    /// Report schema.
    pub schema: String,
    /// PRNG seed.
    pub seed: u64,
    /// Requested case count.
    pub requested_cases: usize,
    /// Report generation time (Unix seconds).
    pub generated_at: u64,
    /// Toolchain versions recorded for reproducibility.
    pub toolchain: Toolchain,
    /// Corpus and comparison counts.
    pub counts: Counts,
    /// Invariant results.
    pub invariants: Invariants,
    /// Observed divergences (capped by `max_divergences`).
    pub divergences: Vec<Divergence>,
    /// Total number of divergences, including any omitted from the list.
    pub divergence_total: usize,
    /// Whether the campaign passed all checks.
    pub pass: bool,
}

/// Toolchain metadata for reproducibility.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Toolchain {
    /// Rust compiler version reported by `rustc -Vv`.
    pub rustc: String,
    /// Node.js version, or `absent`.
    pub node: String,
    /// LBM verifier version string.
    pub verifier: String,
}

/// A xorshift64* PRNG; deterministic and dependency-free.
struct Rng(u64);

impl Rng {
    fn new(seed: u64) -> Self {
        Self(seed | 1)
    }

    fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }

    fn below(&mut self, n: u64) -> u64 {
        self.next_u64() % n
    }

    fn edge(&mut self) -> u64 {
        const EDGE: [u64; 8] = [
            0,
            1,
            2,
            u64::MAX,
            u64::MAX - 1,
            1u64 << 63,
            (1u64 << 63) | 1,
            1_000_000,
        ];
        EDGE[self.below(EDGE.len() as u64) as usize]
    }
}

fn intent() -> IntentContract {
    IntentContract {
        intent_id: "intent.differential.oracle".into(),
        goal: "Stage 1 numeric differential corpus".into(),
        input_contract: "two u64 parameters".into(),
        output_contract: "one u64 result or trap".into(),
        policy_hash: None,
    }
}

fn generate_case(rng: &mut Rng, seed: u64, index: usize) -> Case {
    let adversarial = index % 7 == 0;
    let op_count = 2 + rng.below(6) as usize;
    let mut ops = Vec::with_capacity(op_count + 1);
    let mut defined = vec![1u32, 2u32];
    let mut next = 3u32;

    let first_constant = if adversarial {
        rng.edge()
    } else {
        rng.next_u64()
    };
    ops.push(Op::ConstU64 {
        result: next,
        value: first_constant,
    });
    defined.push(next);
    next += 1;

    let mut zero_value = if first_constant == 0 { Some(3) } else { None };
    for _ in 1..op_count {
        let kind = rng.below(4);
        let lhs = defined[rng.below(defined.len() as u64) as usize];
        let rhs = if adversarial && kind == 3 && rng.below(2) == 0 {
            let result = next;
            ops.push(Op::ConstU64 { result, value: 0 });
            defined.push(result);
            next += 1;
            zero_value = Some(result);
            result
        } else if adversarial && kind == 2 && rng.below(3) == 0 {
            let result = next;
            ops.push(Op::ConstU64 {
                result,
                value: rng.edge(),
            });
            defined.push(result);
            next += 1;
            result
        } else {
            defined[rng.below(defined.len() as u64) as usize]
        };
        let result = next;
        next += 1;
        ops.push(match kind {
            0 => Op::AddU64 { result, lhs, rhs },
            1 => Op::SubU64 { result, lhs, rhs },
            2 => Op::MulU64 { result, lhs, rhs },
            _ => Op::DivU64 { result, lhs, rhs },
        });
        defined.push(result);
    }
    // Keep the zero divisor referenced by at least one `div` in adversarial
    // cases so the trap path is exercised deterministically.
    if adversarial {
        if let Some(zero) = zero_value {
            let referenced = ops
                .iter()
                .any(|op| matches!(op, Op::DivU64 { rhs, .. } if *rhs == zero));
            if !referenced {
                let result = next;
                ops.push(Op::DivU64 {
                    result,
                    lhs: defined[rng.below(defined.len() as u64) as usize],
                    rhs: zero,
                });
                next += 1;
            }
        }
    }

    let result = next - 1;
    let inputs = if adversarial {
        (rng.edge(), rng.edge())
    } else {
        (rng.next_u64(), rng.next_u64())
    };
    let id = format!("case-{seed:08x}-{index:05}");
    let plan = json!({
        "module_id": format!("lbm.diff.{seed:x}.{index}"),
        "declared_effects": ["PURE"],
        "functions": [{
            "id": 0,
            "name": "f",
            "params": ["u64", "u64"],
            "returns": ["u64"],
            "effects": [],
            "blocks": [{
                "id": 0,
                "args": [
                    {"value": 1, "ty": "u64"},
                    {"value": 2, "ty": "u64"}
                ],
                "ops": ops.iter().map(Op::as_json).collect::<Vec<_>>(),
                "terminator": {"kind": "return", "values": [result]}
            }]
        }]
    });
    let plan_json = plan.to_string();
    let expected = eval_native(&ops, result, inputs);
    Case {
        id,
        inputs,
        adversarial,
        plan,
        plan_json,
        expected,
    }
}

fn eval_native(ops: &[Op], result: u32, inputs: (u64, u64)) -> Outcome {
    let mut values: HashMap<u32, u64> = HashMap::new();
    values.insert(1, inputs.0);
    values.insert(2, inputs.1);
    for op in ops {
        match op {
            Op::ConstU64 { result, value } => {
                values.insert(*result, *value);
            }
            Op::AddU64 { result, lhs, rhs } => {
                let Some(value) = values[lhs].checked_add(values[rhs]) else {
                    return Outcome::Trap(trap::OVERFLOW.raw());
                };
                values.insert(*result, value);
            }
            Op::SubU64 { result, lhs, rhs } => {
                let Some(value) = values[lhs].checked_sub(values[rhs]) else {
                    return Outcome::Trap(trap::OVERFLOW.raw());
                };
                values.insert(*result, value);
            }
            Op::MulU64 { result, lhs, rhs } => {
                let Some(value) = values[lhs].checked_mul(values[rhs]) else {
                    return Outcome::Trap(trap::OVERFLOW.raw());
                };
                values.insert(*result, value);
            }
            Op::DivU64 { result, lhs, rhs } => {
                let divisor = values[rhs];
                if divisor == 0 {
                    return Outcome::Trap(trap::DIVISION_BY_ZERO.raw());
                }
                values.insert(*result, values[lhs] / divisor);
            }
        }
    }
    Outcome::Value(*values.get(&result).unwrap_or(&0))
}

fn eval_interpreter(
    module: &lbm_verifier::VerifiedModule,
    inputs: (u64, u64),
) -> Result<Outcome, String> {
    let values = vec![Value::U64(inputs.0), Value::U64(inputs.1)];
    let outcome = execute(
        module,
        FunctionId(0),
        &values,
        &ExecutionConfig::default(),
        &mut DenyAllHost,
    )
    .map_err(|error| format!("{error:?}"))?;
    match outcome.status {
        ExecutionStatus::Returned => {
            let value = outcome
                .outputs
                .first()
                .and_then(Value::as_u64)
                .ok_or_else(|| "expected one u64 output".to_string())?;
            Ok(Outcome::Value(value))
        }
        ExecutionStatus::Trapped(code) => Ok(Outcome::Trap(code.raw())),
        other => Err(format!("unexpected status {}", other.label())),
    }
}

const NODE_RUNNER: &str = r#"
const fs = require('fs');
const path = require('path');
const dir = process.argv[2];
const manifest = JSON.parse(fs.readFileSync(path.join(dir, 'manifest.json'), 'utf8'));
for (const item of manifest) {
  const bytes = fs.readFileSync(path.join(dir, item.file));
  if (!WebAssembly.validate(bytes)) { console.log(item.id + ' INVALID'); continue; }
  const module = new WebAssembly.Module(bytes);
  const instance = new WebAssembly.Instance(module, {});
  try {
    const result = instance.exports.run(BigInt(item.inputs[0]), BigInt(item.inputs[1]));
    console.log(item.id + ' OK ' + BigInt.asUintN(64, result).toString());
  } catch (error) {
    console.log(item.id + ' TRAP ' + instance.exports.trap.value);
  }
}
"#;

fn tool_version(binary: &str, arg: &str) -> Option<String> {
    let output = Command::new(binary).arg(arg).output().ok()?;
    output
        .status
        .success()
        .then(|| String::from_utf8_lossy(&output.stdout).trim().to_string())
}

fn node_version() -> Option<String> {
    tool_version("node", "--version")
}

fn rustc_version() -> String {
    tool_version("rustc", "-V").unwrap_or_else(|| "rustc (unavailable)".into())
}

fn run_wasm_batch(
    entries: &[(String, Vec<u8>, (u64, u64))],
    dir: &Path,
) -> Result<HashMap<String, Outcome>, OracleError> {
    fs::create_dir_all(dir).map_err(|source| OracleError::File {
        path: dir.to_path_buf(),
        source,
    })?;
    let runner = dir.join("runner.js");
    fs::write(&runner, NODE_RUNNER).map_err(|source| OracleError::File {
        path: runner.clone(),
        source,
    })?;
    let manifest: Vec<JsonValue> = entries
        .iter()
        .enumerate()
        .map(|(index, (id, _, inputs))| {
            json!({
                "id": id,
                "file": format!("{index}.wasm"),
                "inputs": [inputs.0.to_string(), inputs.1.to_string()]
            })
        })
        .collect();
    let manifest_path = dir.join("manifest.json");
    fs::write(
        &manifest_path,
        serde_json::to_vec(&manifest).expect("manifest serializes"),
    )
    .map_err(|source| OracleError::File {
        path: manifest_path.clone(),
        source,
    })?;
    for (index, (_, bytes, _)) in entries.iter().enumerate() {
        let path = dir.join(format!("{index}.wasm"));
        fs::write(&path, bytes).map_err(|source| OracleError::File { path, source })?;
    }
    let output = Command::new("node")
        .arg(&runner)
        .arg(dir)
        .output()
        .map_err(|error| OracleError::Node(error.to_string()))?;
    if !output.status.success() {
        return Err(OracleError::Node(format!(
            "exit {:?}: {}",
            output.status.code(),
            String::from_utf8_lossy(&output.stderr)
        )));
    }
    let mut results = HashMap::new();
    for line in String::from_utf8_lossy(&output.stdout).lines() {
        let mut parts = line.split_whitespace();
        let id = parts.next().unwrap_or_default().to_string();
        let status = parts.next().unwrap_or_default();
        let value = parts.next().unwrap_or_default();
        let outcome = match status {
            "OK" => value
                .parse::<u64>()
                .ok()
                .map(Outcome::Value)
                .ok_or_else(|| OracleError::Node(format!("bad value for {id}: {value}")))?,
            "TRAP" => value
                .parse::<u32>()
                .ok()
                .map(Outcome::Trap)
                .ok_or_else(|| OracleError::Node(format!("bad trap for {id}: {value}")))?,
            "INVALID" => return Err(OracleError::Node(format!("invalid WASM for {id}"))),
            other => {
                return Err(OracleError::Node(format!(
                    "unexpected status for {id}: {other}"
                )));
            }
        };
        results.insert(id, outcome);
    }
    Ok(results)
}

/// Run a complete differential campaign.
pub fn run_campaign(options: &CampaignOptions) -> Result<Report, OracleError> {
    let mut rng = Rng::new(options.seed);
    let mut cases = Vec::with_capacity(options.count);
    for index in 0..options.count {
        cases.push(generate_case(&mut rng, options.seed, index));
    }

    let node = node_version();
    let mut counts = Counts {
        generated: cases.len(),
        verified: 0,
        interpreter_comparisons: 0,
        wasm_comparisons: 0,
        adversarial: 0,
        trapped: 0,
    };
    let mut invariant_failures = 0usize;
    let mut canonical_ok = true;
    let mut hash_ok = true;
    let mut verdict_ok = true;
    let mut divergences = Vec::new();
    let mut divergence_total = 0usize;
    let mut wasm_entries: Vec<(String, Vec<u8>, (u64, u64))> = Vec::new();

    for case in &cases {
        let parsed =
            ProgramPlan::from_json(&case.plan_json).map_err(|error| OracleError::Plan {
                id: case.id.clone(),
                message: error.to_string(),
            })?;
        let module: Module = lower_plan(&parsed, &intent()).map_err(|error| OracleError::Plan {
            id: case.id.clone(),
            message: error.to_string(),
        })?;
        let canonical = canonicalize(module.clone()).map_err(|error| OracleError::Plan {
            id: case.id.clone(),
            message: error.to_string(),
        })?;
        let bytes = canonical.bytes().to_vec();
        let reparsed =
            parse_module(&bytes, &ParserConfig::default()).map_err(|error| OracleError::Plan {
                id: case.id.clone(),
                message: error.to_string(),
            })?;
        let reparsed =
            from_parsed(&reparsed, CodecLimits::default()).map_err(|error| OracleError::Plan {
                id: case.id.clone(),
                message: error.to_string(),
            })?;
        if reparsed.bytes() != bytes.as_slice() {
            canonical_ok = false;
            invariant_failures += 1;
        }
        if reparsed.module_hash() != canonical.module_hash() {
            hash_ok = false;
            invariant_failures += 1;
        }
        let verified =
            verify(&canonical, &VerifyPolicy::default()).map_err(|error| OracleError::Verify {
                id: case.id.clone(),
                message: error.to_string(),
            })?;
        let verified_again =
            verify(&canonical, &VerifyPolicy::default()).map_err(|error| OracleError::Verify {
                id: case.id.clone(),
                message: error.to_string(),
            })?;
        if verified.module_hash() != verified_again.module_hash()
            || verified.policy_hash() != verified_again.policy_hash()
        {
            verdict_ok = false;
            invariant_failures += 1;
        }
        counts.verified += 1;
        if case.adversarial {
            counts.adversarial += 1;
        }
        if matches!(case.expected, Outcome::Trap(_)) {
            counts.trapped += 1;
        }

        let observed = eval_interpreter(&verified, case.inputs).map_err(|message| {
            OracleError::Interpreter {
                id: case.id.clone(),
                message,
            }
        })?;
        counts.interpreter_comparisons += 1;
        if observed != case.expected {
            divergence_total += 1;
            if divergences.len() < options.max_divergences {
                divergences.push(Divergence {
                    id: case.id.clone(),
                    engine: "interpreter".into(),
                    inputs: [case.inputs.0, case.inputs.1],
                    expected: case.expected.label(),
                    observed: observed.label(),
                });
            }
        }

        if options.wasm {
            let wasm = emit_wasm(&verified, FunctionId(0)).map_err(|error| OracleError::Wasm {
                id: case.id.clone(),
                message: error.to_string(),
            })?;
            wasm_entries.push((case.id.clone(), wasm, case.inputs));
        }
    }

    if options.wasm && !wasm_entries.is_empty() {
        if node.is_none() {
            return Err(OracleError::Node(
                "node is required for WASM differential checks".into(),
            ));
        }
        let dir = std::env::temp_dir().join(format!("lbm-diff-{}", std::process::id()));
        let results = run_wasm_batch(&wasm_entries, &dir)?;
        let _ = fs::remove_dir_all(&dir);
        for (id, _, inputs) in &wasm_entries {
            let case = cases
                .iter()
                .find(|case| &case.id == id)
                .expect("case exists");
            let Some(observed) = results.get(id) else {
                return Err(OracleError::Node(format!("missing result for {id}")));
            };
            counts.wasm_comparisons += 1;
            if observed != &case.expected {
                divergence_total += 1;
                if divergences.len() < options.max_divergences {
                    divergences.push(Divergence {
                        id: id.clone(),
                        engine: "wasm".into(),
                        inputs: [inputs.0, inputs.1],
                        expected: case.expected.label(),
                        observed: observed.label(),
                    });
                }
            }
        }
    }

    if let Some(out_dir) = &options.out_dir {
        fs::create_dir_all(out_dir).map_err(|source| OracleError::File {
            path: out_dir.clone(),
            source,
        })?;
        let corpus_path = out_dir.join("corpus.jsonl");
        let mut corpus = String::new();
        let limit = options.corpus_limit.unwrap_or(cases.len());
        for case in cases.iter().take(limit) {
            corpus.push_str(
                &serde_json::to_string(&json!({
                    "id": case.id,
                    "plan": case.plan,
                    "inputs": [case.inputs.0, case.inputs.1],
                    "expected": case.expected,
                    "adversarial": case.adversarial
                }))
                .expect("corpus record serializes"),
            );
            corpus.push('\n');
        }
        fs::write(&corpus_path, corpus).map_err(|source| OracleError::File {
            path: corpus_path,
            source,
        })?;
    }

    let report = Report {
        schema: REPORT_SCHEMA.into(),
        seed: options.seed,
        requested_cases: options.count,
        generated_at: SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs(),
        toolchain: Toolchain {
            rustc: rustc_version(),
            node: node.unwrap_or_else(|| "absent".into()),
            verifier: lbm_core::VERIFIER_VERSION.into(),
        },
        counts,
        invariants: Invariants {
            canonical_encoding_unique: canonical_ok,
            module_hash_stable: hash_ok,
            verdict_deterministic: verdict_ok,
            failures: invariant_failures,
        },
        pass: divergence_total == 0 && invariant_failures == 0,
        divergence_total,
        divergences,
    };

    if let Some(out_dir) = &options.out_dir {
        let report_path = out_dir.join("report.json");
        fs::write(
            &report_path,
            serde_json::to_vec_pretty(&report).expect("report serializes"),
        )
        .map_err(|source| OracleError::File {
            path: report_path,
            source,
        })?;
    }

    Ok(report)
}
