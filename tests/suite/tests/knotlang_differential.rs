//! Differential tests for the KnotLang → KSIR → Harmony → BSIR → LBM 0.1
//! pipeline (ARCH-003 §13.1 "Differential Tests", §8.5, §11.1).
//!
//! Each case compiles a structured three-source KnotLang program, independently
//! verifies the canonical LBM 0.1 module, executes it through the LBM runtime,
//! and compares the outcome with an independent Rust reference computation over
//! a deterministic input matrix. Compilation and canonical encoding are also
//! checked for byte-for-byte determinism.
#![allow(non_snake_case)]

use knot_compiler::{CompilationStatus, CompilerConfig, compile};
use knot_diagnostics::CATALOG;
use lbm_capability::DenyAllHost;
use lbm_interpreter::{ExecutionConfig, Value};
use lbm_runtime::Runtime;

const HEADER: &str = r#"module "knot.example.differential";
effect PURE;
material Counter {
    property value: u64;
    state Ready;
    effect PURE;
}
symbol CountView {
    representation Scalar;
    source Counter;
}
meaning Compute {
    intent "differential evaluation";
    scope Counter;
    priority 1;
    authority Declared;
    evidence PURE;
    condition "pure state";
}
harmony material_symbol Counter -> CountView {
    mapping "scalar projection";
}
harmony symbol_meaning CountView -> Compute {
    condition "declared intent";
}
harmony material_meaning Counter -> Compute {
    condition "pure state";
}
"#;

const INPUTS: &[(u64, u64)] = &[(0, 0), (0, 5), (3, 5), (7, 11), (12, 4), (17, 9), (64, 64)];

fn program(body: &str) -> String {
    format!("{HEADER}\n{body}\n")
}

/// Compile, independently verify, assert canonical byte determinism, and
/// compare runtime outputs to an independent Rust oracle for every input pair.
fn assert_differential(body: &str, reference: impl Fn(u64, u64) -> Value) {
    let source = program(body);
    let config = CompilerConfig::default();
    let first = compile(&source, &config).expect("differential program compiles");
    let second = compile(&source, &config).expect("repeat compilation succeeds");

    assert_eq!(first.status, CompilationStatus::Success);
    assert!(first.is_trusted());
    assert!(first.diagnostics.iter().all(|d| CATALOG.contains(&d.code)));
    assert_eq!(first.binary, second.binary);
    assert_eq!(first.binary_hash, second.binary_hash);
    assert_eq!(first.ksir_hash, second.ksir_hash);

    let canonical = first.canonical().expect("canonical LBM 0.1 module");
    let verified = lbm_verifier::verify(&canonical, &config.policy)
        .expect("independent LBM verifier accepts the module");
    assert_eq!(verified.report().module_hash, first.binary_hash);
    assert_eq!(
        lbm_encoder::encode_canonical(&canonical),
        first.binary.as_slice(),
        "canonical re-encoding must reproduce the compiled binary"
    );

    for &(a, b) in INPUTS {
        let mut host = DenyAllHost;
        let outcome = Runtime::new(ExecutionConfig::default())
            .bind_policy(&config.policy)
            .run_with_inputs(&verified, &[Value::U64(a), Value::U64(b)], &mut host)
            .unwrap_or_else(|error| panic!("runtime failed for ({a}, {b}): {error}"));
        assert_eq!(
            outcome.result.outputs,
            vec![reference(a, b)],
            "divergence for ({a}, {b}) in:\n{body}"
        );
        assert_eq!(outcome.evidence.module_hash, first.binary_hash);
    }
}

#[test]
fn differential_arithmetic_and_modulo_match_rust_reference() {
    assert_differential(
        "fn main(a: u64, b: u64) -> u64 {\n    return (a + b) * 3 + (a % (b + 1));\n}",
        |a, b| Value::U64((a + b) * 3 + (a % (b + 1))),
    );
}

#[test]
fn differential_comparisons_and_short_circuit_match_rust_reference() {
    assert_differential(
        "fn main(a: u64, b: u64) -> bool {\n    return (b > 0 && a / b > 0) || !(a >= b) || a != b;\n}",
        |a, b| Value::Bool((b > 0 && a / b > 0) || a < b || a != b),
    );
}

#[test]
fn differential_control_flow_join_matches_rust_reference() {
    assert_differential(
        "fn main(a: u64, b: u64) -> u64 {\n    if a < b {\n        return a + 10;\n    } else {\n        return b + 20;\n    }\n}",
        |a, b| {
            if a < b {
                Value::U64(a + 10)
            } else {
                Value::U64(b + 20)
            }
        },
    );
}

#[test]
fn differential_helper_functions_and_entry_order_match_rust_reference() {
    // Helpers intentionally precede `main` so the entry-function ordering rule
    // is exercised by the differential corpus as well.
    assert_differential(
        "fn square(x: u64) -> u64 {\n    return x * x;\n}\n\
         fn sum(x: u64, y: u64) -> u64 {\n    return x + y;\n}\n\
         fn main(a: u64, b: u64) -> u64 {\n    return sum(square(a % 10), b % 10);\n}",
        |a, b| Value::U64((a % 10) * (a % 10) + (b % 10)),
    );
}

#[test]
fn differential_division_by_zero_trap_matches_rust_reference() {
    let source = program("fn main(a: u64, b: u64) -> u64 {\n    return a / b;\n}");
    let config = CompilerConfig::default();
    let artifact = compile(&source, &config).expect("division program compiles");
    let canonical = artifact.canonical().expect("canonical module");
    let verified = lbm_verifier::verify(&canonical, &config.policy)
        .expect("independent verifier accepts division");

    for &(a, b) in INPUTS {
        let mut host = DenyAllHost;
        let outcome = Runtime::new(ExecutionConfig::default())
            .bind_policy(&config.policy)
            .run_with_inputs(&verified, &[Value::U64(a), Value::U64(b)], &mut host)
            .unwrap_or_else(|error| panic!("unexpected runtime failure for ({a}, {b}): {error}"));
        match a.checked_div(b) {
            None => {
                assert!(
                    format!("{:?}", outcome.result.status).contains("Trapped")
                        && format!("{:?}", outcome.result.status)
                            .contains(&lbm_core::trap::DIVISION_BY_ZERO.0.to_string()),
                    "division by zero must trap, got {:?} for ({a}, {b})",
                    outcome.result.status
                );
                assert_eq!(
                    outcome.evidence.status,
                    format!("TRAPPED({})", lbm_core::trap::DIVISION_BY_ZERO.0)
                );
            }
            Some(quotient) => {
                assert_eq!(outcome.result.outputs, vec![Value::U64(quotient)]);
                assert_eq!(outcome.evidence.status, "RETURNED");
            }
        }
    }
}
