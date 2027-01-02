//! Differential tests for the KnotLang -> KSIR -> Harmony -> LBM 0.2 Semantic
//! Contract Stage A pipeline (ARCH-003 §13.1 "Differential Tests", §8.5, §11.1;
//! ADR-034 D3/D4/D6).
//!
//! Each case compiles a structured three-source program for `--target
//! lbm02-sc`, independently decodes, re-encodes and verifies the canonical
//! `LBM02SC\0` binary, executes it through the 0.2 interpreter, and compares
//! the outcome with an independent Rust reference computation over a
//! deterministic input matrix. Compilation, canonical encoding and execution
//! evidence are checked for byte-for-byte determinism.
#![allow(non_snake_case)]

use knot_compiler::{CompilerConfig, compile, sc_policy_from};
use knot_diagnostics::CATALOG;
use knot_lowering::TargetVersion;
use lbm_sc_core::{decode_module, decode_sections, digest_outputs, encode_module, sha256_domain};
use lbm_sc_runtime::{DenyAllHost, RunStatus, evidence_digest, run};
use lbm_sc_verifier::verify;

const SC_POLICY_HASH_DOMAIN: &str = "LBM02SC-POLICY-V0.1";

const HEADER: &str = r#"module "knot.example.sc.differential";
effect PURE;
budget fuel 100000 memory 65536 timeout 1000 input 4096 output 4096 capcalls 0;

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

fn config() -> CompilerConfig {
    CompilerConfig {
        target: TargetVersion::Lbm02Sc,
        ..CompilerConfig::default()
    }
}

fn policy_hash(config: &CompilerConfig) -> [u8; 32] {
    let policy = sc_policy_from(&config.policy);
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

/// Compile independently twice, assert canonical determinism, decode/re-encode
/// stability, independent verification and evidence binding, then compare every
/// execution against an independent Rust reference.
fn assert_differential(body: &str, reference: impl Fn(u64, u64) -> lbm_sc_core::ScValue) {
    use lbm_sc_core::ScValue;

    let source = program(body);
    let config = config();
    let first = compile(&source, &config).expect("Stage A program compiles");
    let second = compile(&source, &config).expect("repeat compilation succeeds");

    assert_eq!(first.status, knot_compiler::CompilationStatus::Success);
    assert!(first.is_trusted());
    assert!(first.diagnostics.iter().all(|d| CATALOG.contains(&d.code)));
    assert_eq!(first.binary, second.binary);
    assert_eq!(first.binary_hash, second.binary_hash);
    assert_eq!(first.ksir_hash, second.ksir_hash);
    assert_eq!(first.semantic_contract_hash, second.semantic_contract_hash);
    assert!(
        first.canonical().is_none(),
        "Stage A must not fabricate an LBM 0.1 canonical module"
    );
    assert_eq!(first.sc_binary.as_deref(), Some(first.binary.as_slice()));

    let sections = decode_sections(&first.binary[16..]).expect("sections decode");
    assert_eq!(
        sections.iter().map(|(code, _)| *code).collect::<Vec<_>>(),
        vec![1, 2, 3, 4, 5, 6, 7, 8],
        "all eight sections must be present in strict ascending order"
    );
    let module = decode_module(&first.binary).expect("canonical module decodes");
    assert_eq!(Some(&module), first.sc_module());
    assert_eq!(encode_module(&module).expect("re-encode"), first.binary);

    let sc_policy = sc_policy_from(&config.policy);
    let verified = verify(&first.binary, &sc_policy).expect("independent 0.2 verifier accepts");
    assert_eq!(verified.report().module_hash, first.binary_hash.0);
    assert_eq!(
        verified.report().semantic_contract_hash,
        first
            .semantic_contract_hash
            .expect("Stage A semantic contract hash")
    );

    let ph = policy_hash(&config);
    for &(a, b) in INPUTS {
        let mut host = DenyAllHost;
        let inputs = [ScValue::U64(a), ScValue::U64(b)];
        let outcome = run(&verified, &inputs, &mut host, ph);
        let repeat = run(&verified, &inputs, &mut host, ph);
        assert_eq!(
            evidence_digest(&outcome.evidence),
            evidence_digest(&repeat.evidence),
            "evidence digest must be deterministic for ({a}, {b})"
        );
        let expected = reference(a, b);
        assert_eq!(
            outcome.result.status,
            RunStatus::Returned,
            "unexpected status for ({a}, {b}) in:\n{body}"
        );
        assert_eq!(
            outcome.result.outputs,
            vec![expected],
            "divergence for ({a}, {b}) in:\n{body}"
        );
        assert_eq!(outcome.evidence.abi_version, 2);
        assert_eq!(outcome.evidence.module_hash, first.binary_hash.0);
        assert_eq!(outcome.evidence.policy_hash, ph);
        assert_eq!(
            outcome.evidence.semantic_contract_hash,
            first
                .semantic_contract_hash
                .expect("semantic contract hash")
        );
        assert_eq!(outcome.evidence.timestamp, 0);
        assert_eq!(outcome.evidence.outputs_count, 1);
        assert_eq!(
            outcome.evidence.outputs_digest,
            digest_outputs(&outcome.result.outputs, &module.type_table)
                .expect("canonical outputs digest")
        );
    }
}

#[test]
fn differential_nested_struct_projection_matches_rust_reference() {
    assert_differential(
        "type Inner { property v: u64; }\n\
         type Outer { property left: Inner; property right: Inner; }\n\
         fn main(a: u64, b: u64) -> u64 {\n    \
             let o: Outer = Outer { left: Inner { v: a }, right: Inner { v: b } };\n    \
             return o.left.v * 2 + o.right.v;\n}",
        |a, b| lbm_sc_core::ScValue::U64(a * 2 + b),
    );
}

#[test]
fn differential_enum_option_result_and_payloads_match_rust_reference() {
    assert_differential(
        "type Shape { Circle(u64); Rect; }\n\
         fn main(a: u64, b: u64) -> u64 {\n    \
             let c: Shape = Shape::Circle(a);\n    \
             let r: Shape = Shape::Rect;\n    \
             let o: Option<u64> = Option::Some(b);\n    \
             let res: Result<u64, unit> = Result::Ok(a + b);\n    \
             return case_of(c) * 100 + payload_of(c, Shape::Circle)\n        \
                 + case_of(r) * 10 + case_of(o) + payload_of(o, Option::Some)\n        \
                 + case_of(res) + payload_of(res, Result::Ok);\n}",
        |a, b| lbm_sc_core::ScValue::U64(a + 10 + 1 + b + (a + b)),
    );
}

#[test]
fn differential_array_set_is_functional_and_matches_rust_reference() {
    assert_differential(
        "fn main(a: u64, b: u64) -> u64 {\n    \
             let orig: [u64; 3] = [a, b, 7];\n    \
             let updated: [u64; 3] = array_set(orig, 1, a + b);\n    \
             return orig[1] + updated[0] + updated[1] + updated[2];\n}",
        |a, b| lbm_sc_core::ScValue::U64(b + a + (a + b) + 7),
    );
}

#[test]
fn differential_nested_tuple_structural_return_matches_rust_reference() {
    assert_differential(
        "fn main(a: u64, b: u64) -> (u64, (u64, bool)) {\n    \
             let t: (u64, (u64, bool)) = (a, (b, a < b));\n    \
             return t;\n}",
        |a, b| {
            lbm_sc_core::ScValue::Tuple(vec![
                lbm_sc_core::ScValue::U64(a),
                lbm_sc_core::ScValue::Tuple(vec![
                    lbm_sc_core::ScValue::U64(b),
                    lbm_sc_core::ScValue::Bool(a < b),
                ]),
            ])
        },
    );
}

#[test]
fn differential_structured_control_flow_matches_rust_reference() {
    assert_differential(
        "type Shape { Circle(u64); Rect; }\n\
         fn main(a: u64, b: u64) -> u64 {\n    \
             if a < b {\n        \
                 let s: Shape = Shape::Circle(a + 1);\n        \
                 return case_of(s) * 10 + payload_of(s, Shape::Circle) + b;\n    \
             } else {\n        \
                 let s: Shape = Shape::Rect;\n        \
                 return case_of(s) * 10 + a;\n    \
             }\n}",
        |a, b| {
            if a < b {
                lbm_sc_core::ScValue::U64(a + 1 + b)
            } else {
                lbm_sc_core::ScValue::U64(10 + a)
            }
        },
    );
}

fn assert_trap(body: &str, expected: lbm_sc_core::ScTrap) {
    use lbm_sc_core::ScValue;

    let source = program(body);
    let config = config();
    let artifact = compile(&source, &config).expect("trap program compiles");
    let verified = verify(&artifact.binary, &sc_policy_from(&config.policy))
        .expect("independent 0.2 verifier accepts");
    let ph = policy_hash(&config);
    for &(a, b) in INPUTS {
        let mut host = DenyAllHost;
        let outcome = run(
            &verified,
            &[ScValue::U64(a), ScValue::U64(b)],
            &mut host,
            ph,
        );
        assert_eq!(
            outcome.result.status,
            RunStatus::Trapped(expected),
            "trap divergence for ({a}, {b}) in:\n{body}"
        );
        assert!(outcome.result.outputs.is_empty());
        assert_eq!(outcome.evidence.abi_version, 2);
        assert_eq!(
            outcome.evidence.semantic_contract_hash,
            artifact
                .semantic_contract_hash
                .expect("semantic contract hash")
        );
    }
}

#[test]
fn differential_divide_by_zero_trap_matches_rust_reference() {
    assert_trap(
        "fn main(a: u64, b: u64) -> u64 {\n    return a / (b - b);\n}",
        lbm_sc_core::ScTrap::DivideByZero,
    );
}

#[test]
fn differential_array_out_of_bounds_trap_matches_rust_reference() {
    assert_trap(
        "fn main(a: u64, b: u64) -> u64 {\n    \
             let arr: [u64; 2] = [a, b];\n    \
             return arr[3];\n}",
        lbm_sc_core::ScTrap::OutOfBounds,
    );
}

#[test]
fn differential_invalid_enum_payload_trap_matches_rust_reference() {
    assert_trap(
        "fn main(a: u64, b: u64) -> unit {\n    \
             let o: Option<unit> = Option::None;\n    \
             return payload_of(o, Option::Some);\n}",
        lbm_sc_core::ScTrap::InvalidCase,
    );
}

#[test]
fn differential_same_named_helper_parameters_match_rust_reference() {
    use lbm_sc_core::ScValue;

    // Caller and callee share the parameter names `a` and `b`; the inline
    // environment must bind each to the runtime argument slot without
    // self-referential Var expansion.
    assert_differential(
        "fn add(a: u64, b: u64) -> u64 {\n    \
             return a + b * 2;\n}\n\
         fn main(a: u64, b: u64) -> u64 {\n    \
             return add(a, b) + add(b, a);\n}",
        |a, b| ScValue::U64(a + b * 2 + b + a * 2),
    );
}

#[test]
fn differential_structured_inputs_and_branch_join_match_rust_reference() {
    use lbm_sc_core::parse_typed_inputs;

    let source = program(
        r#"type Point { property x: u64; property y: u64; }
type Shape { Circle(u64); Rect; }

fn main(p: Point, s: Shape, a: [u64; 2], t: (u64, bool), b: bytes, h: hash256) -> u64 {
    let base: u64 = p.x + p.y + a[0] + a[1] + t.0 + case_of(s) + payload_of(s, Shape::Circle);
    let hash_ok: bool = h == hash(b);
    if hash_ok {
        return base + 1;
    }
    return base;
}"#,
    );
    let config = config();
    let artifact = compile(&source, &config).expect("structured input program compiles");
    let verified = verify(&artifact.binary, &sc_policy_from(&config.policy))
        .expect("independent 0.2 verifier accepts");
    let ph = policy_hash(&config);
    let sha_0102 = "0xa12871fee210fb8619291eaea194581cbd2531e4b23759d225f6806923f63222";
    let mismatch = format!("0x{}", "0".repeat(64));
    let matrix = [
        (0, 0, 0, 0, 0, 0, false, false),
        (1, 2, 3, 4, 5, 6, true, true),
        (7, 11, 13, 17, 19, 23, false, true),
        (3, 5, 7, 11, 13, 17, true, false),
        (64, 64, 64, 64, 64, 64, false, true),
        (u64::MAX / 4, 1, 2, 3, 4, 5, true, false),
        (9, 8, 7, 6, 5, 4, false, false),
    ];
    for (x, y, payload, a0, a1, t0, flag, hash_ok) in matrix {
        let hash_hex = if hash_ok { sha_0102 } else { mismatch.as_str() };
        let json = serde_json::json!([
            {"x": x, "y": y},
            {"case": "Circle", "payload": payload},
            [a0, a1],
            [t0, flag],
            "0x0102",
            hash_hex,
        ])
        .to_string();
        let inputs =
            parse_typed_inputs(&json, verified.module()).expect("typed structured inputs decode");
        let mut host = DenyAllHost;
        let outcome = run(&verified, &inputs, &mut host, ph);
        let expected = x + y + a0 + a1 + t0 + payload + u64::from(hash_ok);
        assert_eq!(
            outcome.result.status,
            RunStatus::Returned,
            "input JSON: {json}"
        );
        assert_eq!(
            outcome.result.outputs,
            vec![lbm_sc_core::ScValue::U64(expected)],
            "differential divergence for input JSON: {json}"
        );
        assert_eq!(outcome.evidence.abi_version, 2);
        assert_eq!(
            outcome.evidence.semantic_contract_hash,
            artifact
                .semantic_contract_hash
                .expect("semantic contract hash")
        );
    }
    // Canonical JSON requires the `0x` prefix on every hex value.
    let bare_hex = serde_json::json!([
        {"x": 0, "y": 0},
        {"case": "Circle", "payload": 0},
        [0, 0],
        [0, false],
        "0102",
        sha_0102,
    ])
    .to_string();
    assert!(parse_typed_inputs(&bare_hex, verified.module()).is_err());
}

#[test]
fn stage_a_local_composite_types_resolve_declared_elements() {
    use lbm_sc_core::{ScValue, parse_typed_inputs};

    let source = program(
        r#"type Point { property x: u64; property y: u64; }
type Receipt { property id: u64; property amount: u64; }

fn main(p: Point, receipts: [Receipt; 2]) -> u64 {
    let patch: Receipt = Receipt { id: 1, amount: p.x + p.y };
    let updated: [Receipt; 2] = array_set(receipts, 0, patch);
    let first: Receipt = updated[0];
    return receipts[0].amount + receipts[1].amount + first.id + first.amount;
}"#,
    );
    let config = config();
    let artifact = compile(&source, &config).expect("local composite types compile");
    let verified = verify(&artifact.binary, &sc_policy_from(&config.policy))
        .expect("independent 0.2 verifier accepts local composite types");
    let ph = policy_hash(&config);
    for &(x, y, a0, a1) in &[(0, 0, 0, 0), (3, 4, 10, 20), (7, 11, 13, 17)] {
        let json = serde_json::json!([
            {"x": x, "y": y},
            [{"id": 9, "amount": a0}, {"id": 8, "amount": a1}]
        ])
        .to_string();
        let inputs = parse_typed_inputs(&json, verified.module()).expect("typed inputs decode");
        let mut host = DenyAllHost;
        let outcome = run(&verified, &inputs, &mut host, ph);
        assert_eq!(
            outcome.result.status,
            RunStatus::Returned,
            "input JSON: {json}"
        );
        assert_eq!(
            outcome.result.outputs,
            vec![ScValue::U64(a0 + a1 + 1 + x + y)],
            "differential divergence for input JSON: {json}"
        );
    }
}

#[test]
fn stage_a_cfg_fallthrough_local_slots_and_same_name_parameters() {
    use lbm_sc_core::{ScValue, parse_typed_inputs};

    // Exercises three Stage A codegen repairs at once:
    //   1. A 5-term short-circuit OR chain whose terms contain AND (V3 CFG
    //      fallthrough must be `block_index + 1` on every nested branch).
    //   2. `let` materialised into LOAD_LOCAL/STORE_LOCAL slots instead of
    //      exponential expression substitution (MAX_INLINE_DEPTH).
    //   3. Callee parameters sharing names with caller parameters and locals
    //      (resolve_vars must not self-capture on runtime slots).
    let source = program(
        r#"type Flags { property a: bool; property b: bool; property c: bool; property d: bool; property e: bool; }

fn turn_dir(dir: u64, turn: u64) -> u64 {
    let table: [u64; 12] = [0, 1, 2, 3, 3, 0, 1, 2, 1, 2, 3, 0];
    return table[turn * 4 + dir];
}

fn bump(shifted: u64, turn: u64) -> u64 {
    let next: u64 = turn_dir(shifted, turn);
    return next + 1;
}

fn any_flag(f: Flags) -> bool {
    let p0: bool = f.a && f.b;
    let p1: bool = f.b && f.c;
    let p2: bool = f.c && f.d;
    let p3: bool = f.d && f.e;
    let p4: bool = f.e && f.a;
    return p0 || p1 || p2 || p3 || p4;
}

fn main(dir: u64, turn: u64, f: Flags) -> u64 {
    let d0: u64 = turn_dir(dir, turn);
    let d1: u64 = turn_dir(dir, turn);
    let d2: u64 = bump(d0, turn);
    let d3: u64 = bump(d1, turn);
    let d4: u64 = d2 + d3;
    let d5: u64 = d4 + d0;
    let d6: u64 = d5 + d1;
    let d7: u64 = d6 + d2;
    let d8: u64 = d7 + d3;
    let shifted: u64 = turn_dir(dir, turn);
    let bumped: u64 = bump(shifted, turn);
    let total: u64 = d8 + bumped;
    if any_flag(f) {
        return total + 100;
    }
    return total;
}"#,
    );
    let config = config();
    let artifact = compile(&source, &config).expect("nested short-circuit + local slots compile");
    let verified = verify(&artifact.binary, &sc_policy_from(&config.policy))
        .expect("independent 0.2 verifier accepts nested short-circuit CFG");
    let ph = policy_hash(&config);
    let table = [0u64, 1, 2, 3, 3, 0, 1, 2, 1, 2, 3, 0];
    for dir in 0..4u64 {
        for turn in 0..3u64 {
            for mask in 0..32u64 {
                let (a, b, c, d, e) = (
                    mask & 1 != 0,
                    mask & 2 != 0,
                    mask & 4 != 0,
                    mask & 8 != 0,
                    mask & 16 != 0,
                );
                let json = serde_json::json!([
                    dir, turn,
                    {"a": a, "b": b, "c": c, "d": d, "e": e}
                ])
                .to_string();
                let inputs =
                    parse_typed_inputs(&json, verified.module()).expect("typed inputs decode");
                let mut host = DenyAllHost;
                let outcome = run(&verified, &inputs, &mut host, ph);
                let d0 = table[(turn * 4 + dir) as usize];
                let d1 = d0;
                let d2 = table[(turn * 4 + d0) as usize] + 1;
                let d3 = d2;
                let d8 = ((((d2 + d3) + d0) + d1) + d2) + d3;
                let bumped = table[(turn * 4 + d0) as usize] + 1;
                let mut expected = d8 + bumped;
                let mut any = false;
                for pair in [(a, b), (b, c), (c, d), (d, e), (e, a)] {
                    any |= pair.0 && pair.1;
                }
                if any {
                    expected += 100;
                }
                assert_eq!(
                    outcome.result.status,
                    RunStatus::Returned,
                    "input JSON: {json}"
                );
                assert_eq!(
                    outcome.result.outputs,
                    vec![ScValue::U64(expected)],
                    "differential divergence for input JSON: {json}"
                );
                assert_eq!(outcome.evidence.abi_version, 2);
            }
        }
    }
}

/// CFG-spliced helper calls must preserve surrounding operand stack values,
/// short-circuit conditions, structured arguments and local-slot isolation.
#[test]
fn stage_a_cfg_inlined_helpers_match_rust_reference() {
    use lbm_sc_core::{ScValue, parse_typed_inputs};

    let source = program(
        r#"type Pair { property x: u64; property y: u64; }

fn clamp(v: u64, lo: u64, hi: u64) -> u64 {
    if v < lo {
        return lo;
    }
    if v > hi {
        return hi;
    }
    return v;
}

fn gt(a: u64, b: u64) -> bool {
    if a > b {
        return true;
    }
    return false;
}

fn score(p: Pair, limit: u64) -> u64 {
    let c: u64 = clamp(p.x, 2, limit);
    if gt(c, limit) && gt(p.y, 3) {
        let boosted: u64 = c + p.y;
        return boosted;
    }
    if p.x == p.y || p.y >= limit {
        return clamp(p.y + 1, 0, limit);
    }
    return c + p.y;
}

fn main(a: u64, b: u64, limit: u64) -> u64 {
    let p: Pair = Pair { x: a, y: b };
    let s: u64 = score(p, limit);
    let t: u64 = score(Pair { x: b, y: a }, limit);
    return clamp(s + t + clamp(limit, 0, 20), 0, 1000);
}"#,
    );
    let config = config();
    let artifact = compile(&source, &config).expect("CFG-inlined helpers compile");
    let verified = verify(&artifact.binary, &sc_policy_from(&config.policy))
        .expect("independent 0.2 verifier accepts spliced CFG");
    let decoded = decode_module(&artifact.binary).expect("canonical decode");
    assert_eq!(
        encode_module(&decoded).expect("canonical re-encode"),
        artifact.binary
    );
    let ph = policy_hash(&config);

    fn clamp(v: u64, lo: u64, hi: u64) -> u64 {
        if v < lo {
            lo
        } else if v > hi {
            hi
        } else {
            v
        }
    }
    fn gt(a: u64, b: u64) -> bool {
        a > b
    }
    fn score(x: u64, y: u64, limit: u64) -> u64 {
        let c = clamp(x, 2, limit);
        if gt(c, limit) && gt(y, 3) {
            c + y
        } else if x == y || y >= limit {
            clamp(y + 1, 0, limit)
        } else {
            c + y
        }
    }
    fn oracle(a: u64, b: u64, limit: u64) -> u64 {
        clamp(
            score(a, b, limit) + score(b, a, limit) + clamp(limit, 0, 20),
            0,
            1000,
        )
    }

    for a in [0u64, 1, 2, 3, 7, 12] {
        for b in [0u64, 1, 2, 3, 7, 12] {
            for limit in [1u64, 3, 7, 10] {
                let json = serde_json::json!([a, b, limit]).to_string();
                let inputs = parse_typed_inputs(&json, verified.module()).expect("typed inputs");
                let mut host = DenyAllHost;
                let outcome = run(&verified, &inputs, &mut host, ph);
                assert_eq!(outcome.result.status, RunStatus::Returned, "JSON: {json}");
                assert_eq!(
                    outcome.result.outputs,
                    vec![ScValue::U64(oracle(a, b, limit))],
                    "differential divergence for JSON: {json}"
                );
                assert_eq!(outcome.evidence.abi_version, 2);
                assert_eq!(
                    outcome.evidence.outputs_digest,
                    digest_outputs(&outcome.result.outputs, &verified.module().type_table)
                        .expect("outputs digest")
                );
                let mut host2 = DenyAllHost;
                let again = run(&verified, &inputs, &mut host2, ph);
                assert_eq!(
                    evidence_digest(&again.evidence),
                    evidence_digest(&outcome.evidence)
                );
            }
        }
    }
}

/// Recursive and non-returning CFG helpers must fail closed with K301 rather
/// than looping or emitting unverified binaries.
#[test]
fn stage_a_cfg_inlining_rejects_recursion_and_missing_returns() {
    use knot_compiler::CompilationError;
    use knot_diagnostics::DiagnosticCode;

    let cases = [
        (
            "direct recursion",
            "fn f(x: u64) -> u64 { if x > 0 { return f(x - 1); } return x; }\n\
             fn main(x: u64) -> u64 { return f(x); }",
            "recursive call to `f`",
        ),
        (
            "mutual recursion",
            "fn f(x: u64) -> u64 { if x > 0 { return g(x - 1); } return x; }\n\
             fn g(x: u64) -> u64 { if x > 0 { return f(x - 1); } return x; }\n\
             fn main(x: u64) -> u64 { return f(x); }",
            "recursive call to `f`",
        ),
        (
            "missing return path",
            "fn f(x: u64) -> u64 { if x > 0 { return x; } }\n\
             fn main(x: u64) -> u64 { return f(x); }",
            "every control-flow path",
        ),
    ];
    for (name, body, expected) in cases {
        let err = match compile(&program(body), &config()) {
            Err(err) => err,
            Ok(_) => panic!("{name} must be rejected"),
        };
        let CompilationError::Diagnostics(diagnostics) = err else {
            panic!("{name} expected lowering diagnostics, got {err:?}");
        };
        assert!(
            diagnostics
                .iter()
                .any(|d| d.code == DiagnosticCode::K301 && d.message.contains(expected)),
            "{name}: unexpected diagnostics {diagnostics:?}"
        );
    }
}

/// CFG-spliced helpers returning structured values must work inside structured
/// constructors and `array_set` expressions (non-empty incoming stack).
#[test]
fn stage_a_cfg_helpers_return_structured_values_inside_expressions() {
    use lbm_sc_core::{ScValue, parse_typed_inputs};

    let source = program(
        r#"type Pair { property x: u64; property y: u64; }

fn choose(a: u64, b: u64, flag: bool) -> Pair {
    if flag {
        return Pair { x: a, y: b };
    }
    return Pair { x: b, y: a };
}

fn add_pair(p: Pair, delta: u64) -> Pair {
    if delta > 10 {
        return Pair { x: p.x + delta, y: p.y };
    }
    return Pair { x: p.x, y: p.y + delta };
}

fn main(a: u64, b: u64, flag: bool) -> u64 {
    let p: Pair = choose(a, b, flag);
    let q: Pair = add_pair(p, a + b);
    let arr: [Pair; 2] = [choose(a, b, flag), choose(b, a, !flag)];
    let updated: [Pair; 2] = array_set(arr, 1, q);
    return updated[0].x * 10 + updated[0].y + updated[1].x * 100 + updated[1].y;
}"#,
    );
    let config = config();
    let artifact = compile(&source, &config).expect("structured CFG helpers compile");
    let verified = verify(&artifact.binary, &sc_policy_from(&config.policy))
        .expect("independent 0.2 verifier accepts structured CFG");
    let ph = policy_hash(&config);

    for a in [0u64, 3, 9] {
        for b in [0u64, 2, 7] {
            for flag in [false, true] {
                let json = serde_json::json!([a, b, flag]).to_string();
                let inputs = parse_typed_inputs(&json, verified.module()).expect("typed inputs");
                let mut host = DenyAllHost;
                let outcome = run(&verified, &inputs, &mut host, ph);
                let p0 = if flag { (a, b) } else { (b, a) };
                let delta = a + b;
                let q = if delta > 10 {
                    (p0.0 + delta, p0.1)
                } else {
                    (p0.0, p0.1 + delta)
                };
                let expected = p0.0 * 10 + p0.1 + q.0 * 100 + q.1;
                assert_eq!(outcome.result.status, RunStatus::Returned, "JSON: {json}");
                assert_eq!(
                    outcome.result.outputs,
                    vec![ScValue::U64(expected)],
                    "differential divergence for JSON: {json}"
                );
            }
        }
    }
}

#[test]
fn stage_a_inlined_callers_with_different_local_types_do_not_alias_slots() {
    use lbm_sc_core::{ScValue, parse_typed_inputs};

    let source = program(
        r#"fn pick_bool(b: bool) -> bool {
    if b {
        return true;
    }
    return false;
}

fn pick_enum(b: bool) -> Option<u64> {
    if b {
        return Option::Some(7);
    }
    return Option::Some(0);
}

fn pick_u64(v: u64) -> u64 {
    if v > 3 {
        return v + 1;
    }
    return v + 2;
}

fn main(b: bool, v: u64) -> u64 {
    let x: bool = pick_bool(b);
    let y: Option<u64> = pick_enum(b);
    let z: u64 = pick_u64(v);
    let w: bool = pick_bool(!b);
    let q: Option<u64> = pick_enum(!b);
    return select_bool(x, 1, 0) + case_of(y) + payload_of(y, Option::Some)
        + z + select_bool(w, 2, 0) + case_of(q) + payload_of(q, Option::Some);
}

fn select_bool(flag: bool, a: u64, b: u64) -> u64 {
    if flag {
        return a;
    }
    return b;
}"#,
    );
    let config = config();
    let artifact = compile(&source, &config).expect("differently typed inlined calls compile");
    let verified = verify(&artifact.binary, &sc_policy_from(&config.policy))
        .expect("independent verifier accepts non-aliased local slots");
    let ph = policy_hash(&config);

    for b in [false, true] {
        for v in [0u64, 3, 9] {
            let json = serde_json::json!([b, v]).to_string();
            let inputs = parse_typed_inputs(&json, verified.module()).expect("typed inputs");
            let mut host = DenyAllHost;
            let outcome = run(&verified, &inputs, &mut host, ph);
            let y = if b { (1u64, 7u64) } else { (1u64, 0u64) };
            let q = if !b { (1u64, 7u64) } else { (1u64, 0u64) };
            let z = if v > 3 { v + 1 } else { v + 2 };
            let expected = u64::from(b) + y.0 + y.1 + z + u64::from(!b) * 2 + q.0 + q.1;
            assert_eq!(outcome.result.status, RunStatus::Returned, "JSON: {json}");
            assert_eq!(
                outcome.result.outputs,
                vec![ScValue::U64(expected)],
                "differential divergence for JSON: {json}"
            );
        }
    }
}

#[test]
fn stage_a_option_none_and_result_variants_infer_contextual_type_parameters() {
    use lbm_sc_core::{ScValue, parse_typed_inputs};

    let source = program(
        r#"fn none_u64() -> Option<u64> {
    return Option::None;
}

fn err_u64() -> Result<u64, u64> {
    return Result::Err(9);
}

fn main() -> u64 {
    let o: Option<u64> = Option::None;
    let ok: Result<u64, u64> = Result::Ok(5);
    let err: Result<u64, u64> = Result::Err(3);
    return case_of(o) * 100 + case_of(ok) * 10 + case_of(err)
        + payload_of(ok, Result::Ok) + payload_of(err, Result::Err)
        + case_of(none_u64()) + payload_of(err_u64(), Result::Err);
}"#,
    );
    let config = config();
    let artifact = compile(&source, &config).expect("contextual Option/Result sugar compiles");
    let verified = verify(&artifact.binary, &sc_policy_from(&config.policy))
        .expect("independent verifier accepts contextual sugar");
    let inputs = parse_typed_inputs("[]", verified.module()).expect("empty typed inputs");
    let mut host = DenyAllHost;
    let outcome = run(&verified, &inputs, &mut host, policy_hash(&config));
    assert_eq!(outcome.result.status, RunStatus::Returned);
    // Option::None -> case 0; Result::Ok -> case 0 payload 5; Result::Err -> case 1 payload 3.
    assert_eq!(outcome.result.outputs, vec![ScValue::U64(18)]);
}

#[test]
fn differential_u64_arithmetic_overflow_matches_checked_rust_reference() {
    use lbm_sc_core::{ScValue, parse_typed_inputs};

    type CheckedOp = fn(u64, u64) -> Option<u64>;
    let cases: [(&str, CheckedOp); 3] = [
        (
            "fn main(a: u64, b: u64) -> u64 { return a + b; }",
            u64::checked_add,
        ),
        (
            "fn main(a: u64, b: u64) -> u64 { return a - b; }",
            u64::checked_sub,
        ),
        (
            "fn main(a: u64, b: u64) -> u64 { return a * b; }",
            u64::checked_mul,
        ),
    ];
    let inputs = [
        (0u64, 0u64),
        (7, 3),
        (u64::MAX, 0),
        (u64::MAX, 1),
        (0, 1),
        (u64::MAX, 2),
        (1u64 << 63, 2),
    ];
    let config = config();
    let ph = policy_hash(&config);

    for (body, oracle) in cases {
        let source = program(body);
        let artifact = compile(&source, &config).expect("arithmetic program compiles");
        let verified = verify(&artifact.binary, &sc_policy_from(&config.policy))
            .expect("independent verifier accepts arithmetic program");
        for (a, b) in inputs {
            let json = serde_json::json!([a, b]).to_string();
            let parsed = parse_typed_inputs(&json, verified.module()).expect("typed inputs");
            let outcome = run(&verified, &parsed, &mut DenyAllHost, ph);
            match oracle(a, b) {
                Some(expected) => {
                    assert_eq!(outcome.result.status, RunStatus::Returned, "{body} {json}");
                    assert_eq!(
                        outcome.result.outputs,
                        vec![ScValue::U64(expected)],
                        "{body} {json}"
                    );
                    assert_eq!(outcome.evidence.status, "RETURNED");
                }
                None => {
                    assert_eq!(
                        outcome.result.status,
                        RunStatus::Trapped(lbm_sc_core::ScTrap::ArithmeticOverflow),
                        "{body} {json}"
                    );
                    assert_eq!(outcome.evidence.status, "TRAPPED(SC-T007)");
                    assert!(outcome.result.outputs.is_empty());
                }
            }
        }
    }
}

#[test]
fn differential_match_literal_patterns_match_rust_reference() {
    assert_differential(
        "fn main(a: u64, b: u64) -> u64 {\n    \
             match a {\n        \
                 0 => b + 1,\n        \
                 3 => b * 2,\n        \
                 7 => b - 1,\n        \
                 _ => a + b,\n    \
             }\n}",
        |a, b| {
            lbm_sc_core::ScValue::U64(match a {
                0 => b + 1,
                3 => b * 2,
                7 => b - 1,
                _ => a + b,
            })
        },
    );
}

#[test]
fn differential_match_range_patterns_match_rust_reference() {
    assert_differential(
        "fn main(a: u64, b: u64) -> u64 {\n    \
             match a {\n        \
                 0..=3 => b + 10,\n        \
                 4..9 => b + 20,\n        \
                 9..=20 => b + 30,\n        \
                 _ => b + 40,\n    \
             }\n}",
        |a, b| {
            lbm_sc_core::ScValue::U64(match a {
                0..=3 => b + 10,
                4..9 => b + 20,
                9..=20 => b + 30,
                _ => b + 40,
            })
        },
    );
}

#[test]
fn differential_match_guard_with_enum_binding_matches_rust_reference() {
    assert_differential(
        "fn main(a: u64, b: u64) -> u64 {\n    \
             let o: Option<u64> = Option::Some(a);\n    \
             match o {\n        \
                 Option::Some(v) if v > 10 => v + b,\n        \
                 Option::Some(v) if v > 3 => v * b,\n        \
                 Option::Some(v) => v + 1,\n        \
                 _ => 0,\n    \
             }\n}",
        |a, b| {
            let o: Option<u64> = Some(a);
            lbm_sc_core::ScValue::U64(match o {
                Some(v) if v > 10 => v + b,
                Some(v) if v > 3 => v * b,
                Some(v) => v + 1,
                None => 0,
            })
        },
    );
}

#[test]
fn differential_match_block_arms_and_literal_guards_match_rust_reference() {
    assert_differential(
        "fn main(a: u64, b: u64) -> u64 {\n    \
             match a {\n        \
                 0 if b > 5 => { let t = a + b; return t * 2; }\n        \
                 0 => 100,\n        \
                 _ if b < 4 => { return b + 1; }\n        \
                 _ => { let t = a - a; if b < 9 { return a + b + t; } else { return a; } }\n    \
             }\n}",
        |a, b| {
            lbm_sc_core::ScValue::U64(match (a, b) {
                (0, _) if b > 5 => (a + b) * 2,
                (0, _) => 100,
                (_, _) if b < 4 => b + 1,
                (_, _) if b < 9 => a + b,
                (_, _) => a,
            })
        },
    );
}

fn cli_binary(name: &str) -> std::path::PathBuf {
    let root = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..");
    let target = std::env::var_os("CARGO_TARGET_DIR")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| root.join("target"));
    let profile = if cfg!(debug_assertions) {
        "debug"
    } else {
        "release"
    };
    target
        .join(profile)
        .join(format!("{name}{}", std::env::consts::EXE_SUFFIX))
}

fn ensure_cli_binary(name: &str, package: &str) -> std::path::PathBuf {
    let path = cli_binary(name);
    if !path.exists() {
        let root = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .join("..");
        let status = std::process::Command::new("cargo")
            .args(["build", "-q", "-p", package])
            .current_dir(&root)
            .status()
            .expect("cargo build for CLI binary");
        assert!(status.success(), "failed to build `{package}`");
    }
    assert!(path.exists(), "missing CLI binary: {}", path.display());
    path
}

#[test]
fn differential_match_cli_evidence_matches_lbm_sc_cli() {
    use std::process::Command;

    let body = "fn main(a: u64, b: u64) -> u64 {\n    \
        match a {\n            \
            0..=3 => b + 10,\n            \
            4..9 if b > 4 => b * 2,\n            \
            4..=9 => b,\n            \
            _ => { let t = b + 1; return t; }\n        \
        }\n}";
    let oracle = |a: u64, b: u64| match (a, b) {
        (0..=3, _) => b + 10,
        (4..9, _) if b > 4 => b * 2,
        (4..=9, _) => b,
        (_, _) => b + 1,
    };

    let dir = std::env::temp_dir().join(format!(
        "lbm-match-cli-evidence-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("clock")
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).expect("temp dir");
    let src = dir.join("match.knot");
    let bin = dir.join("match.lbm02sc");
    std::fs::write(&src, program(body)).expect("write source");

    let knot = ensure_cli_binary("knot", "knot-cli");
    let sc_cli = ensure_cli_binary("lbm-sc-cli", "lbm-sc-cli");

    let build = Command::new(&knot)
        .args(["build", "--target", "lbm02-sc", "--json", "--out"])
        .arg(&bin)
        .arg(&src)
        .output()
        .expect("knot build");
    assert!(
        build.status.success(),
        "knot build failed: {}",
        String::from_utf8_lossy(&build.stderr)
    );

    for &(a, b) in INPUTS {
        let input_json = serde_json::json!([a, b]).to_string();
        let input_csv = format!("{a},{b}");
        let knot_run = Command::new(&knot)
            .args([
                "run",
                "--target",
                "lbm02-sc",
                "--json",
                "--input",
                &input_json,
            ])
            .arg(&bin)
            .output()
            .expect("knot run");
        assert!(
            knot_run.status.success(),
            "knot run failed: {}",
            String::from_utf8_lossy(&knot_run.stderr)
        );
        let knot_value: serde_json::Value =
            serde_json::from_slice(&knot_run.stdout).expect("knot run JSON");
        let sc_run = Command::new(&sc_cli)
            .arg("run")
            .arg(&bin)
            .args(["--input", &input_csv])
            .output()
            .expect("lbm-sc-cli run");
        assert!(
            sc_run.status.success(),
            "lbm-sc-cli run failed: {}",
            String::from_utf8_lossy(&sc_run.stderr)
        );
        let sc_value: serde_json::Value =
            serde_json::from_slice(&sc_run.stdout).expect("lbm-sc-cli JSON");
        assert_eq!(knot_value["ok"], true);
        assert_eq!(sc_value["ok"], true);
        assert_eq!(
            knot_value["outputs"],
            serde_json::json!([oracle(a, b)]),
            "oracle divergence for ({a}, {b})"
        );
        assert_eq!(
            sc_value["outputs"],
            serde_json::json!([oracle(a, b)]),
            "oracle divergence for ({a}, {b})"
        );
        assert_eq!(
            knot_value["evidence_digest"], sc_value["evidence_digest"],
            "knot run / lbm-sc-cli evidence diverged for ({a}, {b})"
        );
        assert_eq!(
            knot_value["evidence"]["outputs_digest"],
            sc_value["evidence"]["outputs_digest"]
        );
        assert_eq!(
            knot_value["evidence"]["module_hash"],
            sc_value["evidence"]["module_hash"]
        );
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn differential_block_expressions_match_rust_reference() {
    assert_differential(
        "fn main(a: u64, b: u64) -> u64 {\n    \
             let v: u64 = { let y = a * 2; y + b };\n    \
             return { let t = v + 1; t } * 2 + { let z = b; z };\n}",
        |a, b| {
            let v = a * 2 + b;
            lbm_sc_core::ScValue::U64((v + 1) * 2 + b)
        },
    );
}

#[test]
fn differential_tuple_destructuring_matches_rust_reference() {
    assert_differential(
        "fn main(a: u64, b: u64) -> u64 {\n    \
             let (p, _, q) = (a + 1, b, a * b);\n    \
             let (r, s) = (p, q);\n    \
             return r * 3 + s;\n}",
        |a, b| lbm_sc_core::ScValue::U64((a + 1) * 3 + a * b),
    );
}

#[test]
fn differential_struct_destructuring_matches_rust_reference() {
    assert_differential(
        "type Point { property x: u64; property y: u64; }\n\
         fn main(a: u64, b: u64) -> u64 {\n    \
             let p: Point = Point { x: a, y: b };\n    \
             let Point { x, y: renamed } = p;\n    \
             let Point { x: second_x, y } = Point { x: renamed, y: x };\n    \
             return x * 10 + y + second_x;\n}",
        |a, b| lbm_sc_core::ScValue::U64(a * 10 + a + b),
    );
}

#[test]
fn differential_block_and_destructure_cli_evidence_matches_lbm_sc_cli() {
    use std::process::Command;

    let body = "type Point { property x: u64; property y: u64; }\n\
        fn main(a: u64, b: u64) -> u64 {\n    \
            let (p, q) = { let y = a * 2; (y, b) };\n    \
            let Point { x, y: renamed } = Point { x: p, y: q };\n    \
            return { let z = x + renamed; z };\n}";
    let oracle = |a: u64, b: u64| a * 2 + b;

    let dir = std::env::temp_dir().join(format!(
        "lbm-block-cli-evidence-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("clock")
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).expect("temp dir");
    let src = dir.join("block.knot");
    let bin = dir.join("block.lbm02sc");
    std::fs::write(&src, program(body)).expect("write source");

    let knot = ensure_cli_binary("knot", "knot-cli");
    let sc_cli = ensure_cli_binary("lbm-sc-cli", "lbm-sc-cli");

    let build = Command::new(&knot)
        .args(["build", "--target", "lbm02-sc", "--json", "--out"])
        .arg(&bin)
        .arg(&src)
        .output()
        .expect("knot build");
    assert!(
        build.status.success(),
        "knot build failed: {}",
        String::from_utf8_lossy(&build.stderr)
    );

    for &(a, b) in INPUTS {
        let input_json = serde_json::json!([a, b]).to_string();
        let input_csv = format!("{a},{b}");
        let knot_run = Command::new(&knot)
            .args([
                "run",
                "--target",
                "lbm02-sc",
                "--json",
                "--input",
                &input_json,
            ])
            .arg(&bin)
            .output()
            .expect("knot run");
        assert!(
            knot_run.status.success(),
            "knot run failed: {}",
            String::from_utf8_lossy(&knot_run.stderr)
        );
        let knot_value: serde_json::Value =
            serde_json::from_slice(&knot_run.stdout).expect("knot run JSON");
        let sc_run = Command::new(&sc_cli)
            .arg("run")
            .arg(&bin)
            .args(["--input", &input_csv])
            .output()
            .expect("lbm-sc-cli run");
        assert!(
            sc_run.status.success(),
            "lbm-sc-cli run failed: {}",
            String::from_utf8_lossy(&sc_run.stderr)
        );
        let sc_value: serde_json::Value =
            serde_json::from_slice(&sc_run.stdout).expect("lbm-sc-cli JSON");
        assert_eq!(knot_value["ok"], true);
        assert_eq!(sc_value["ok"], true);
        assert_eq!(
            knot_value["outputs"],
            serde_json::json!([oracle(a, b)]),
            "oracle divergence for ({a}, {b})"
        );
        assert_eq!(
            sc_value["outputs"], knot_value["outputs"],
            "lbm-sc-cli divergence for ({a}, {b})"
        );
        assert_eq!(
            knot_value["evidence_digest"], sc_value["evidence_digest"],
            "knot run / lbm-sc-cli evidence diverged for ({a}, {b})"
        );
        assert_eq!(
            knot_value["evidence"]["outputs_digest"],
            sc_value["evidence"]["outputs_digest"]
        );
        assert_eq!(
            knot_value["evidence"]["module_hash"],
            sc_value["evidence"]["module_hash"]
        );
    }
    let _ = std::fs::remove_dir_all(&dir);
}

// ---------------------------------------------------------------------------
// ADR-038: append-only bitwise operators and bytes primitives (opcode 35..43)
// ---------------------------------------------------------------------------

fn compile_verified_sc(header: &str, body: &str) -> (lbm_sc_verifier::VerifiedModule, [u8; 32]) {
    let source = format!("{header}\n{body}\n");
    let config = config();
    let compiled = compile(&source, &config).expect("Stage A program compiles");
    assert_eq!(
        compiled.status,
        knot_compiler::CompilationStatus::Success,
        "unexpected diagnostics: {:?}",
        compiled.diagnostics
    );
    let sc_policy = sc_policy_from(&config.policy);
    let verified = verify(&compiled.binary, &sc_policy).expect("independent 0.2 verifier accepts");
    (verified, policy_hash(&config))
}

fn assert_sc_trap(header: &str, body: &str, inputs: &[lbm_sc_core::ScValue], expected_code: &str) {
    let (verified, ph) = compile_verified_sc(header, body);
    let mut host = DenyAllHost;
    let outcome = run(&verified, inputs, &mut host, ph);
    let repeat = run(&verified, inputs, &mut host, ph);
    assert!(
        matches!(outcome.result.status, RunStatus::Trapped(_)),
        "expected trap in:\n{body}"
    );
    assert_eq!(outcome.evidence.status, format!("TRAPPED({expected_code})"));
    assert!(
        outcome.result.outputs.is_empty(),
        "traps must not emit outputs"
    );
    assert!(
        outcome.result.trap_span.is_some(),
        "trap must report a precise source span"
    );
    assert_eq!(
        evidence_digest(&outcome.evidence),
        evidence_digest(&repeat.evidence),
        "trapped evidence must be deterministic"
    );
}

#[test]
fn differential_adr038_bitwise_and_shift_match_rust_reference() {
    assert_differential(
        "fn main(a: u64, b: u64) -> u64 {\n    \
             return ((a & b) | (a ^ b)) + ((a & 63) << (b % 8)) + ((a | b) >> (b % 8));\n}",
        |a, b| {
            lbm_sc_core::ScValue::U64(
                ((a & b) | (a ^ b)) + ((a & 63) << (b % 8)) + ((a | b) >> (b % 8)),
            )
        },
    );
}

#[test]
fn differential_adr038_bytes_builtins_match_rust_reference() {
    use lbm_sc_core::ScValue;

    let body = "fn main(a: bytes, a_idx: u64, x: bytes, lo: u64, hi: u64) -> u64 {\n    \
        let z: bytes = bytes_concat(a, x);\n    \
        let s: bytes = bytes_slice(z, lo, hi);\n    \
        return bytes_len(z) * 100000 + bytes_get(a, a_idx) * 1000\n        \
            + bytes_len(s) * 100 + bytes_get(s, 0);\n}";
    let (verified, ph) = compile_verified_sc(HEADER, body);
    struct BytesCase {
        a: Vec<u8>,
        a_idx: u64,
        x: Vec<u8>,
        lo: u64,
        hi: u64,
    }
    let cases = [
        BytesCase {
            a: vec![1, 2, 3, 4],
            a_idx: 0,
            x: vec![0xaa, 0xbb],
            lo: 0,
            hi: 3,
        },
        BytesCase {
            a: vec![1, 2, 3, 4],
            a_idx: 3,
            x: vec![0xaa, 0xbb],
            lo: 2,
            hi: 6,
        },
        BytesCase {
            a: vec![1],
            a_idx: 0,
            x: vec![9, 8, 7],
            lo: 1,
            hi: 3,
        },
        BytesCase {
            a: vec![0xff, 0x00, 0x7f],
            a_idx: 1,
            x: vec![],
            lo: 0,
            hi: 2,
        },
        BytesCase {
            a: vec![5; 16],
            a_idx: 15,
            x: vec![6; 16],
            lo: 8,
            hi: 24,
        },
    ];
    for BytesCase {
        a,
        a_idx,
        x,
        lo,
        hi,
    } in cases
    {
        let z = [a.as_slice(), x.as_slice()].concat();
        let s = &z[lo as usize..hi as usize];
        let expected = ScValue::U64(
            (z.len() as u64) * 100000
                + (a[a_idx as usize] as u64) * 1000
                + (s.len() as u64) * 100
                + s[0] as u64,
        );
        let inputs = [
            ScValue::Bytes(a),
            ScValue::U64(a_idx),
            ScValue::Bytes(x),
            ScValue::U64(lo),
            ScValue::U64(hi),
        ];
        let mut host = DenyAllHost;
        let outcome = run(&verified, &inputs, &mut host, ph);
        let repeat = run(&verified, &inputs, &mut host, ph);
        assert_eq!(outcome.result.status, RunStatus::Returned);
        assert_eq!(outcome.result.outputs, vec![expected.clone()]);
        assert_eq!(outcome.evidence.status, "RETURNED");
        assert_eq!(
            evidence_digest(&outcome.evidence),
            evidence_digest(&repeat.evidence)
        );
    }
}

#[test]
fn differential_adr038_traps_match_stable_codes_and_evidence() {
    use lbm_sc_core::ScValue;

    assert_sc_trap(
        HEADER,
        "fn main(a: u64, b: u64) -> u64 { return a << b; }",
        &[ScValue::U64(1), ScValue::U64(64)],
        "SC-T008",
    );
    assert_sc_trap(
        HEADER,
        "fn main(a: u64, b: u64) -> u64 { return a >> b; }",
        &[ScValue::U64(1), ScValue::U64(64)],
        "SC-T008",
    );
    assert_sc_trap(
        HEADER,
        "fn main(a: u64, b: u64) -> u64 { let x: bytes = b\"ab\"; return bytes_get(x, a); }",
        &[ScValue::U64(2), ScValue::U64(0)],
        "SC-T001",
    );
    assert_sc_trap(
        HEADER,
        "fn main(a: u64, b: u64) -> u64 { let x: bytes = b\"abc\"; let s: bytes = bytes_slice(x, a, b); return bytes_len(s); }",
        &[ScValue::U64(2), ScValue::U64(1)],
        "SC-T001",
    );

    let big_header = HEADER.replace(
        "budget fuel 100000 memory 65536 timeout 1000 input 4096 output 4096 capcalls 0;",
        "budget fuel 100000 memory 1000000 timeout 1000 input 200000 output 4096 capcalls 0;",
    );
    let concat_body =
        "fn main(a: bytes, b: bytes) -> u64 { return bytes_len(bytes_concat(a, b)); }";
    assert_sc_trap(
        &big_header,
        concat_body,
        &[
            ScValue::Bytes(vec![0xab; 32768]),
            ScValue::Bytes(vec![0xcd; 32769]),
        ],
        "SC-T009",
    );

    // Boundary: exactly MAX_BYTES_LEN (65536 bytes) succeeds with canonical u64 output.
    let (verified, ph) = compile_verified_sc(&big_header, concat_body);
    let mut host = DenyAllHost;
    let outcome = run(
        &verified,
        &[
            ScValue::Bytes(vec![0xab; 32768]),
            ScValue::Bytes(vec![0xcd; 32768]),
        ],
        &mut host,
        ph,
    );
    assert_eq!(outcome.result.status, RunStatus::Returned);
    assert_eq!(outcome.result.outputs, vec![ScValue::U64(65536)]);
    assert_eq!(outcome.evidence.status, "RETURNED");
}

#[test]
fn differential_adr038_cli_evidence_matches_lbm_sc_cli() {
    use std::process::Command;

    let body = "fn main(a: bytes) -> u64 {\n    \
        let t: bytes = b\"XY\";\n    \
        let c: bytes = bytes_concat(a, t);\n    \
        return bytes_len(c) * 1000 + bytes_get(c, 0) + bytes_get(c, bytes_len(a));\n}";
    let input_json = serde_json::json!(["0x010204"]).to_string();
    let dir = std::env::temp_dir().join(format!("knot-adr038-diff-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("create temp dir");
    let src = dir.join("bytes.knot");
    let bin = dir.join("bytes.lbm02sc");
    std::fs::write(&src, program(body)).expect("write source");

    let knot = ensure_cli_binary("knot", "knot-cli");
    let sc_cli = ensure_cli_binary("lbm-sc-cli", "lbm-sc-cli");
    let build = Command::new(&knot)
        .args(["build", "--target", "lbm02-sc", "--json", "--out"])
        .arg(&bin)
        .arg(&src)
        .output()
        .expect("knot build");
    assert!(
        build.status.success(),
        "build failed: {}",
        String::from_utf8_lossy(&build.stderr)
    );

    let knot_run = Command::new(&knot)
        .args([
            "run",
            "--target",
            "lbm02-sc",
            "--json",
            "--input",
            &input_json,
        ])
        .arg(&bin)
        .output()
        .expect("knot run");
    assert!(
        knot_run.status.success(),
        "knot run failed: {}",
        String::from_utf8_lossy(&knot_run.stderr)
    );
    let kv: serde_json::Value = serde_json::from_slice(&knot_run.stdout).expect("knot JSON");

    let sc_run = Command::new(&sc_cli)
        .arg("run")
        .arg(&bin)
        .args(["--input", &input_json])
        .output()
        .expect("lbm-sc-cli run");
    assert!(
        sc_run.status.success(),
        "lbm-sc-cli failed: {}",
        String::from_utf8_lossy(&sc_run.stderr)
    );
    let sv: serde_json::Value = serde_json::from_slice(&sc_run.stdout).expect("sc CLI JSON");

    assert_eq!(kv["ok"], true);
    assert_eq!(kv["outputs"], serde_json::json!([5089]));
    assert_eq!(sv["outputs"], kv["outputs"]);
    assert_eq!(kv["evidence_digest"], sv["evidence_digest"]);
    assert_eq!(
        kv["evidence"]["outputs_digest"],
        sv["evidence"]["outputs_digest"]
    );
    assert_eq!(kv["evidence"]["module_hash"], sv["evidence"]["module_hash"]);
    assert_eq!(
        kv["evidence"]["semantic_contract_hash"],
        sv["evidence"]["semantic_contract_hash"]
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn differential_adr039_inferred_and_explicit_generic_functions_match_rust_reference() {
    assert_differential(
        "fn identity<T>(x: T) -> T { return x; }\n\
         fn choose<T, U>(a: T, b: U) -> T { return a; }\n\
         fn wrap<T>(x: T) -> Option<T> { return Option::Some(x); }\n\
         fn main(a: u64, b: u64) -> u64 {\n    \
             let x = identity(a);\n    \
             let y = identity<u64>(b);\n    \
             let z = choose<u64, bool>(a + b, true);\n    \
             let o: Option<u64> = wrap(x);\n    \
             let q = identity(o);\n    \
             return y + z + payload_of(q, Option::Some);\n}",
        |a, b| lbm_sc_core::ScValue::U64(2 * a + 2 * b),
    );
}

#[test]
fn differential_adr039_generic_match_and_cfg_inlining_match_rust_reference() {
    assert_differential(
        "fn unwrap_or<T>(o: Option<T>, fallback: T) -> T {\n    \
             match o {\n        \
                 Option::Some(v) => v,\n        \
                 _ => fallback,\n    \
             }\n}\n\
         fn main(a: u64, b: u64) -> u64 {\n    \
             let some: Option<u64> = Option::Some(a);\n    \
             let none: Option<u64> = Option::None;\n    \
             return unwrap_or(some, b) + unwrap_or(none, b);\n}",
        |a, b| lbm_sc_core::ScValue::U64(a + b),
    );
}

#[test]
fn differential_adr039_nested_cfg_calls_reserve_disjoint_local_slots() {
    assert_differential(
        "fn id<T>(x: T) -> T {\n    \
             if true { return x; }\n    \
             return x;\n}\n\
         fn first<T, U>(a: T, b: U) -> T {\n    \
             if true { return a; }\n    \
             return a;\n}\n\
         fn main(a: u64, b: u64) -> u64 {\n    \
             return first<u64, bool>(id(a + b), a > b);\n}",
        |a, b| lbm_sc_core::ScValue::U64(a + b),
    );
}
