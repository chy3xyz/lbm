//! Golden vectors for the LBM 0.2 Semantic Contract (Stage A / ABI 2).
//!
//! The committed `tests/vectors/knotlang-0.2.json` (`knot-vectors-0.2/1`) is
//! independent of the frozen 0.1 corpus (`tests/vectors/knotlang.json`). It
//! covers Stage A structured programs, runtime traps, `K301` rejection under
//! the 0.1 target and tampered `LBM02SC` binaries.
//!
//! `--check` compares the committed file byte-for-byte with a fresh generation.
//! `--replay` reconstructs each source or mutated binary from the document
//! alone, independently verifies with [`lbm_sc_verifier::verify`] and executes
//! with [`lbm_sc_runtime::run`], and compares every recorded expectation.

use std::fs;
use std::path::Path;

use knot_compiler::{COMPILER_VERSION, CompilationError, CompilerConfig, analyze_source, compile};
use knot_diagnostics::Diagnostic;
use knot_harmony::HarmonyResult;
use knot_ksir::ksir_hash_hex;
use knot_lowering::TargetVersion;
use lbm_sc_core::{ScHash, ScValue, decode_module, hex_hash, sha256_domain};
use lbm_sc_runtime::{DenyAllHost, RunStatus, evidence_digest, run as sc_run};
use lbm_sc_verifier::{VerifyPolicy as ScVerifyPolicy, verify as sc_verify};
use lbm_verifier::VerifyPolicy;
use serde_json::{Value as Json, json};
use sha2::{Digest, Sha256};

use crate::{CheckReport, ReplaySummary, Vector, VectorDocument, VectorError, vectors_digest};

/// Schema identifier of the committed 0.2 vector file.
pub const SC_REPORT_SCHEMA: &str = "knot-vectors-0.2/1";
/// Path of the committed 0.2 vector file, relative to the repository root.
pub const SC_VECTORS_PATH: &str = "tests/vectors/knotlang-0.2.json";
/// Target ABI label recorded in the 0.2 document.
pub const SC_TARGET_ABI: &str = "LBM02SC/2";
/// Language version label recorded in the 0.2 document.
pub const SC_LANGUAGE_VERSION: &str = "0.2.0-stage-a";
/// Generator name recorded in the 0.2 document.
pub const SC_GENERATOR: &str = "knot-vectors";

const SC_POLICY_HASH_DOMAIN: &str = "LBM02SC-POLICY-V0.1";

// ---------------------------------------------------------------------------
// Case catalogue
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug)]
enum ScTarget {
    Lbm02Sc,
    Lbm01,
}

impl ScTarget {
    fn as_str(self) -> &'static str {
        match self {
            Self::Lbm02Sc => "lbm02-sc",
            Self::Lbm01 => "lbm01",
        }
    }

    fn compiler_target(self) -> TargetVersion {
        match self {
            Self::Lbm02Sc => TargetVersion::Lbm02Sc,
            Self::Lbm01 => TargetVersion::Lbm01,
        }
    }
}

#[derive(Clone, Debug)]
enum Mutation {
    Truncate(usize),
    MagicTamper,
    Lbm0Magic,
    AbiTamper,
    VersionTamper,
    SectionCodeTamper,
    BindingBitFlip,
    TrailingByte,
}

impl Mutation {
    fn label(&self) -> String {
        match self {
            Self::Truncate(len) => format!("truncate:{len}"),
            Self::MagicTamper => "magic-tamper".to_string(),
            Self::Lbm0Magic => "lbm0-magic".to_string(),
            Self::AbiTamper => "abi-tamper".to_string(),
            Self::VersionTamper => "version-tamper".to_string(),
            Self::SectionCodeTamper => "section-code-tamper".to_string(),
            Self::BindingBitFlip => "binding-bit-flip".to_string(),
            Self::TrailingByte => "trailing-byte".to_string(),
        }
    }

    fn apply(&self, bytes: &[u8]) -> Vec<u8> {
        let mut out = bytes.to_vec();
        match *self {
            Self::Truncate(len) => out.truncate(len.min(out.len())),
            Self::MagicTamper => out[0] ^= 0x01,
            Self::Lbm0Magic => out[0..8].copy_from_slice(b"LBM0\0\0\0\0"),
            Self::AbiTamper => out[14..16].copy_from_slice(&1u16.to_le_bytes()),
            Self::VersionTamper => out[11] = b'3',
            Self::SectionCodeTamper => out[16] ^= 0x01,
            Self::BindingBitFlip => {
                let last = out.len() - 1;
                out[last] ^= 0x01;
            }
            Self::TrailingByte => out.push(0x00),
        }
        out
    }
}

struct ScCase {
    id: &'static str,
    description: &'static str,
    family: &'static str,
    policy: Option<Json>,
    kind: ScCaseKind,
}

enum ScCaseKind {
    Source { source: String, target: ScTarget },
    Mutation { mutation: Mutation },
}

const HEADER: &str = r#"module "knot.vector.stage_a";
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
    intent "compute deterministic result";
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

fn with_header(body: &str) -> String {
    format!("{HEADER}{body}")
}

/// Reference Stage A program exercising every structured type family and
/// producing the documented output `34`.
const STAGE_A_34: &str = r#"type Point { property x: u64; property y: u64; }
type Shape { Circle(u64); Rect; }

fn main() -> u64 {
    let p: Point = Point { x: 3, y: 4 };
    let s: Shape = Shape::Circle(7);
    let a: [u64; 2] = [10, 20];
    let t: (u64, bool) = (1, true);
    let o: Option<u64> = Option::Some(0);
    let r: Result<u64, unit> = Result::Ok(0);
    let v: u64 = p.x + p.y + a[1] + payload_of(s, Shape::Circle) + payload_of(o, Option::Some) + payload_of(r, Result::Ok);
    return v;
}
"#;

const NESTED_STRUCT: &str = r#"type Inner { property v: u64; }
type Outer { property left: Inner; property right: Inner; }

fn main() -> u64 {
    let i: Inner = Inner { v: 5 };
    let o: Outer = Outer { left: i, right: Inner { v: 9 } };
    return o.left.v * 2 + o.right.v;
}
"#;

const ENUM_CASE_PAYLOAD: &str = r#"type Shape { Circle(u64); Rect; }

fn main() -> u64 {
    let c: Shape = Shape::Circle(11);
    let r: Shape = Shape::Rect;
    return case_of(c) * 10 + payload_of(c, Shape::Circle) + case_of(r);
}
"#;

const ARRAY_SET: &str = r#"fn main() -> u64 {
    let a: [u64; 3] = [1, 2, 3];
    let b: [u64; 3] = array_set(a, 1, 40);
    return b[0] + b[1] + b[2];
}
"#;

const TUPLE_NESTED: &str = r#"fn main() -> u64 {
    let t: (u64, (u64, bool)) = (2, (7, true));
    let inner: (u64, bool) = t.1;
    return t.0 + inner.0;
}
"#;

const OPTION_RESULT_NESTED: &str = r#"fn main() -> u64 {
    let o: Option<u64> = Option::Some(6);
    let r: Result<u64, unit> = Result::Ok(12);
    return case_of(o) * 100 + payload_of(o, Option::Some) + case_of(r) * 10 + payload_of(r, Result::Ok);
}
"#;

const STRUCTURAL_RETURN: &str = r#"type Point { property x: u64; property y: u64; }

fn main() -> Point {
    let p: Point = Point { x: 8, y: 13 };
    return Point { x: p.y, y: p.x };
}
"#;

const HASH_STAGE_A: &str = r#"fn main() -> hash256 {
    return hash(b"knot stage a golden vector");
}
"#;

const DIVIDE_TRAP: &str = r#"fn main() -> u64 {
    let divisor: u64 = 0;
    return 100 / divisor;
}
"#;

const ARRAY_OOB_TRAP: &str = r#"fn main() -> u64 {
    let a: [u64; 2] = [1, 2];
    return a[5];
}
"#;

const ENUM_CASE_TRAP: &str = r#"fn main() -> unit {
    let o: Option<unit> = Option::None;
    return payload_of(o, Option::Some);
}
"#;

const TYPE_MISMATCH: &str = r#"fn main() -> u64 {
    return 1 + true;
}
"#;

fn cases() -> Vec<ScCase> {
    let source = |id, description, family, body, target| ScCase {
        id,
        description,
        family,
        policy: None,
        kind: ScCaseKind::Source {
            source: with_header(body),
            target,
        },
    };
    let mut out = vec![
        source(
            "compile/stage-a-34",
            "Stage A structured program covering struct, enum, array, tuple, Option, Result and payload_of (outputs 34)",
            "compile",
            STAGE_A_34,
            ScTarget::Lbm02Sc,
        ),
        source(
            "compile/nested-struct",
            "Nested struct values and chained field projection",
            "compile",
            NESTED_STRUCT,
            ScTarget::Lbm02Sc,
        ),
        source(
            "compile/enum-case-payload",
            "case_of and payload_of on payload-carrying and unit variants",
            "compile",
            ENUM_CASE_PAYLOAD,
            ScTarget::Lbm02Sc,
        ),
        source(
            "compile/array-set",
            "Functional array_set update followed by indexed reads",
            "compile",
            ARRAY_SET,
            ScTarget::Lbm02Sc,
        ),
        source(
            "compile/nested-tuple",
            "Nested tuple packing and chained projection",
            "compile",
            TUPLE_NESTED,
            ScTarget::Lbm02Sc,
        ),
        source(
            "compile/nested-option-result",
            "Nested Option/Result enum tags and payload projections",
            "compile",
            OPTION_RESULT_NESTED,
            ScTarget::Lbm02Sc,
        ),
        source(
            "compile/structural-return",
            "Structured struct value returned directly as main output",
            "compile",
            STRUCTURAL_RETURN,
            ScTarget::Lbm02Sc,
        ),
        source(
            "compile/hash-builtin",
            "Stage A hash(bytes) returning hash256",
            "compile",
            HASH_STAGE_A,
            ScTarget::Lbm02Sc,
        ),
        source(
            "trap/divide-by-zero",
            "Valid Stage A module that traps with SC-T006 (DivideByZero)",
            "compile",
            DIVIDE_TRAP,
            ScTarget::Lbm02Sc,
        ),
        source(
            "trap/array-out-of-bounds",
            "Valid Stage A module that traps with SC-T001 (OutOfBounds)",
            "compile",
            ARRAY_OOB_TRAP,
            ScTarget::Lbm02Sc,
        ),
        source(
            "trap/invalid-enum-case",
            "Valid Stage A module that traps with SC-T005 (InvalidCase)",
            "compile",
            ENUM_CASE_TRAP,
            ScTarget::Lbm02Sc,
        ),
        source(
            "diagnostic/abi1-rejects-structure-k301",
            "Structured Stage A source under --target lbm01 is rejected with K301 (ADR-034)",
            "diagnostic",
            STAGE_A_34,
            ScTarget::Lbm01,
        ),
        source(
            "diagnostic/abi1-rejects-array-set-k301",
            "array_set under --target lbm01 is rejected with K301 (ADR-034)",
            "diagnostic",
            ARRAY_SET,
            ScTarget::Lbm01,
        ),
        source(
            "diagnostic/type-mismatch-k301",
            "Adding u64 and bool under --target lbm02-sc reports K301",
            "diagnostic",
            TYPE_MISMATCH,
            ScTarget::Lbm02Sc,
        ),
    ];
    let mutations: &[(&str, Mutation)] = &[
        ("binary/truncate-empty", Mutation::Truncate(0)),
        ("binary/truncate-header", Mutation::Truncate(12)),
        ("binary/truncate-section", Mutation::Truncate(48)),
        ("binary/magic-tamper", Mutation::MagicTamper),
        ("binary/lbm0-magic", Mutation::Lbm0Magic),
        ("binary/abi-tamper", Mutation::AbiTamper),
        ("binary/version-tamper", Mutation::VersionTamper),
        ("binary/section-code-tamper", Mutation::SectionCodeTamper),
        ("binary/binding-bit-flip", Mutation::BindingBitFlip),
        ("binary/trailing-byte", Mutation::TrailingByte),
    ];
    for (id, mutation) in mutations {
        out.push(ScCase {
            id,
            description: "Tampered LBM02SC binary rejected deterministically by decode and verify",
            family: "binary",
            policy: None,
            kind: ScCaseKind::Mutation {
                mutation: mutation.clone(),
            },
        });
    }
    out
}

// ---------------------------------------------------------------------------
// Shared encodings
// ---------------------------------------------------------------------------

fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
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

fn default_sc_policy() -> ScVerifyPolicy {
    ScVerifyPolicy::default()
}

fn compiler_config(target: ScTarget, policy: &VerifyPolicy) -> CompilerConfig {
    CompilerConfig {
        target: target.compiler_target(),
        policy: policy.clone(),
        ..CompilerConfig::default()
    }
}

fn diagnostic_json(diagnostic: &Diagnostic) -> Json {
    json!({
        "code": diagnostic.code.as_str(),
        "category": diagnostic.category.as_str(),
        "severity": diagnostic.severity.as_str(),
        "message": diagnostic.message,
        "span": diagnostic.span.map(|span| span.to_string()),
        "related": diagnostic.related.iter().map(|related| json!({
            "code": related.code.as_str(),
            "message": related.message,
            "span": related.span.map(|span| span.to_string()),
        })).collect::<Vec<_>>(),
        "help": diagnostic.help,
    })
}

fn error_diagnostics(error: &CompilationError) -> Vec<Diagnostic> {
    match error {
        CompilationError::Diagnostics(diagnostics)
        | CompilationError::Verification(diagnostics) => diagnostics.clone(),
        CompilationError::Encoding(diagnostic) => vec![diagnostic.clone()],
    }
}

fn harmony_json(harmony: Option<&HarmonyResult>) -> Json {
    match harmony {
        Some(result) => {
            let mut statuses = serde_json::Map::new();
            for (check, status) in &result.statuses {
                statuses.insert(check.as_str().to_string(), Json::from(status.as_str()));
            }
            json!({"passed": result.passed, "statuses": statuses})
        }
        None => Json::Null,
    }
}

fn sc_value_to_json(value: &ScValue) -> Json {
    match value {
        ScValue::Unit => json!({"type": "unit", "value": null}),
        ScValue::Bool(inner) => json!({"type": "bool", "value": inner}),
        ScValue::U64(inner) => json!({"type": "u64", "value": inner.to_string()}),
        ScValue::Bytes(bytes) => json!({
            "type": "bytes", "length": bytes.len(), "hex": hex::encode(bytes),
        }),
        ScValue::Hash256(hash) => json!({"type": "hash256", "value": hex_hash(hash)}),
        ScValue::Struct(index, fields) => json!({
            "type": "struct", "type_index": index,
            "fields": fields.iter().map(sc_value_to_json).collect::<Vec<_>>(),
        }),
        ScValue::Enum(type_index, variant_index, payload) => json!({
            "type": "enum", "type_index": type_index, "variant_index": variant_index,
            "payload": payload.as_ref().map(|v| sc_value_to_json(v)).unwrap_or(Json::Null),
        }),
        ScValue::Tuple(items) => json!({
            "type": "tuple",
            "items": items.iter().map(sc_value_to_json).collect::<Vec<_>>(),
        }),
        ScValue::Array(index, items) => json!({
            "type": "array", "elem_type_index": index,
            "items": items.iter().map(sc_value_to_json).collect::<Vec<_>>(),
        }),
    }
}

fn json_to_sc_value(value: &Json) -> Result<ScValue, String> {
    let kind = value
        .get("type")
        .and_then(Json::as_str)
        .ok_or_else(|| "value missing string `type`".to_string())?;
    match kind {
        "unit" => Ok(ScValue::Unit),
        "bool" => value
            .get("value")
            .and_then(Json::as_bool)
            .map(ScValue::Bool)
            .ok_or_else(|| "bool value missing boolean `value`".to_string()),
        "u64" => value
            .get("value")
            .and_then(Json::as_str)
            .ok_or_else(|| "u64 value missing decimal string `value`".to_string())?
            .parse::<u64>()
            .map(ScValue::U64)
            .map_err(|error| format!("invalid u64 value: {error}")),
        "bytes" => {
            let raw = value
                .get("hex")
                .and_then(Json::as_str)
                .ok_or_else(|| "bytes value missing `hex`".to_string())?;
            let bytes = hex::decode(raw).map_err(|error| format!("invalid bytes hex: {error}"))?;
            if let Some(len) = value.get("length").and_then(Json::as_u64) {
                if len as usize != bytes.len() {
                    return Err("bytes length disagrees with hex".to_string());
                }
            }
            Ok(ScValue::Bytes(bytes))
        }
        "hash256" => {
            let raw = value
                .get("value")
                .and_then(Json::as_str)
                .ok_or_else(|| "hash256 value missing `value`".to_string())?;
            let bytes =
                hex::decode(raw).map_err(|error| format!("invalid hash256 hex: {error}"))?;
            let hash: ScHash = bytes
                .try_into()
                .map_err(|_| "hash256 must be 32 bytes".to_string())?;
            Ok(ScValue::Hash256(hash))
        }
        "struct" => {
            let index = value
                .get("type_index")
                .and_then(Json::as_u64)
                .ok_or_else(|| "struct missing `type_index`".to_string())?
                as u32;
            let fields = value
                .get("fields")
                .and_then(Json::as_array)
                .ok_or_else(|| "struct missing `fields`".to_string())?
                .iter()
                .map(json_to_sc_value)
                .collect::<Result<Vec<_>, _>>()?;
            Ok(ScValue::Struct(index, fields))
        }
        "enum" => {
            let type_index = value
                .get("type_index")
                .and_then(Json::as_u64)
                .ok_or_else(|| "enum missing `type_index`".to_string())?
                as u32;
            let variant_index = value
                .get("variant_index")
                .and_then(Json::as_u64)
                .ok_or_else(|| "enum missing `variant_index`".to_string())?
                as u32;
            let payload = match value.get("payload") {
                Some(Json::Null) | None => None,
                Some(item) => Some(Box::new(json_to_sc_value(item)?)),
            };
            Ok(ScValue::Enum(type_index, variant_index, payload))
        }
        "tuple" => {
            let items = value
                .get("items")
                .and_then(Json::as_array)
                .ok_or_else(|| "tuple missing `items`".to_string())?
                .iter()
                .map(json_to_sc_value)
                .collect::<Result<Vec<_>, _>>()?;
            Ok(ScValue::Tuple(items))
        }
        "array" => {
            let index = value
                .get("elem_type_index")
                .and_then(Json::as_u64)
                .ok_or_else(|| "array missing `elem_type_index`".to_string())?
                as u32;
            let items = value
                .get("items")
                .and_then(Json::as_array)
                .ok_or_else(|| "array missing `items`".to_string())?
                .iter()
                .map(json_to_sc_value)
                .collect::<Result<Vec<_>, _>>()?;
            Ok(ScValue::Array(index, items))
        }
        other => Err(format!("unknown ScValue type {other:?}")),
    }
}

fn verify_json(module_hash: ScHash, contract_hash: ScHash) -> Json {
    json!({
        "accepted": true,
        "verifier_version": lbm_sc_verifier::VERIFIER_VERSION,
        "module_hash": hex_hash(&module_hash),
        "semantic_contract_hash": hex_hash(&contract_hash),
    })
}

fn execution_json(outcome: &lbm_sc_runtime::RunOutcome) -> Json {
    let evidence = &outcome.evidence;
    let status = match &outcome.result.status {
        RunStatus::Returned => "RETURNED".to_string(),
        RunStatus::Trapped(trap) => format!("TRAPPED({})", trap.code()),
    };
    json!({
        "status": status,
        "outputs": outcome.result.outputs.iter().map(sc_value_to_json).collect::<Vec<_>>(),
        "fuel_consumed": outcome.result.fuel_consumed,
        "memory_peak": outcome.result.memory_peak,
        "evidence": {
            "abi_version": evidence.abi_version,
            "module_hash": hex_hash(&evidence.module_hash),
            "semantic_contract_hash": hex_hash(&evidence.semantic_contract_hash),
            "policy_hash": hex_hash(&evidence.policy_hash),
            "verifier_version": evidence.verifier_version,
            "status": evidence.status,
            "outputs_digest": hex_hash(&evidence.outputs_digest),
            "outputs_count": evidence.outputs_count,
            "emitted_count": evidence.emitted_count,
            "fuel_consumed": evidence.fuel_consumed,
            "memory_peak": evidence.memory_peak,
            "timestamp": evidence.timestamp,
        },
        "evidence_digest": hex_hash(&evidence_digest(evidence)),
    })
}

fn string_field<'a>(object: &'a Json, key: &str, id: &str) -> Result<&'a str, VectorError> {
    object
        .get(key)
        .and_then(Json::as_str)
        .ok_or_else(|| VectorError::Schema {
            detail: format!("vector {id}: missing string field `{key}`"),
        })
}

fn require_field<'a>(object: &'a Json, key: &str, id: &str) -> Result<&'a Json, VectorError> {
    object.get(key).ok_or_else(|| VectorError::Schema {
        detail: format!("vector {id}: missing field `{key}`"),
    })
}

fn require_match(actual: Json, expected: &Json, id: &str, field: &str) -> Result<(), VectorError> {
    if &actual != expected {
        return Err(VectorError::Mismatch {
            id: id.to_string(),
            detail: format!("{field}: got {actual}, expected {expected}"),
        });
    }
    Ok(())
}

fn run_sc(
    id: &str,
    binary: &[u8],
    sc_policy: &ScVerifyPolicy,
    inputs: &[ScValue],
) -> Result<(Json, Json), VectorError> {
    let verified = sc_verify(binary, sc_policy).map_err(|failures| VectorError::Pipeline {
        id: id.to_string(),
        detail: format!("independent 0.2 verification failed: {failures:?}"),
    })?;
    let report = verified.report();
    let outcome = sc_run(
        &verified,
        inputs,
        &mut DenyAllHost,
        sc_policy_hash(sc_policy),
    );
    Ok((
        execution_json(&outcome),
        verify_json(report.module_hash, report.semantic_contract_hash),
    ))
}

// ---------------------------------------------------------------------------
// Generation
// ---------------------------------------------------------------------------

fn build_source_vector(
    case: &ScCase,
    source: &str,
    target: ScTarget,
) -> Result<Vector, VectorError> {
    let id = case.id;
    let policy = VerifyPolicy::default();
    let config = compiler_config(target, &policy);
    let (ksir, harmony, _) = analyze_source(source, &config);
    let source_hash = sha256_hex(source.as_bytes());
    let input = json!({
        "encoding": "utf-8",
        "source_sha256": source_hash,
        "origin": "inline",
        "target": target.as_str(),
        "source": source,
    });
    let mut expect = serde_json::Map::new();
    expect.insert("source_hash".into(), Json::from(source_hash));
    expect.insert(
        "ksir_hash".into(),
        Json::from(
            ksir.as_ref()
                .map(ksir_hash_hex)
                .unwrap_or_else(|| "0".repeat(64)),
        ),
    );
    expect.insert("harmony".into(), harmony_json(harmony.as_ref()));
    expect.insert("inputs".into(), json!([]));
    expect.insert("outputs".into(), json!([]));
    expect.insert("binary_hash".into(), Json::Null);
    expect.insert("binary_hex".into(), Json::Null);
    expect.insert("module_hash".into(), Json::Null);
    expect.insert("semantic_contract_hash".into(), Json::Null);

    match compile(source, &config) {
        Ok(artifact) => {
            let module = artifact.sc_module().ok_or_else(|| VectorError::Pipeline {
                id: id.to_string(),
                detail: "Stage A compile produced no ScModule".to_string(),
            })?;
            let sc_policy = default_sc_policy();
            let (execution, verification) = run_sc(id, &artifact.binary, &sc_policy, &[])?;
            let status = match execution["status"].as_str() {
                Some("RETURNED") => "SUCCESS",
                Some(s) if s.starts_with("TRAPPED(") => "TRAPPED",
                other => {
                    return Err(VectorError::Pipeline {
                        id: id.to_string(),
                        detail: format!("unexpected execution status {other:?}"),
                    });
                }
            };
            expect.insert("status".into(), Json::from(status));
            expect.insert(
                "binary_hash".into(),
                Json::from(hex::encode(artifact.binary_hash.0)),
            );
            expect.insert(
                "binary_hex".into(),
                Json::from(hex::encode(&artifact.binary)),
            );
            expect.insert(
                "module_hash".into(),
                Json::from(hex_hash(&module.evidence_binding.module_hash)),
            );
            expect.insert(
                "semantic_contract_hash".into(),
                Json::from(hex_hash(
                    &artifact
                        .semantic_contract_hash
                        .unwrap_or(module.evidence_binding.semantic_contract_hash),
                )),
            );
            expect.insert(
                "diagnostics".into(),
                Json::from(
                    artifact
                        .diagnostics
                        .iter()
                        .map(diagnostic_json)
                        .collect::<Vec<_>>(),
                ),
            );
            expect.insert("verification".into(), verification);
            expect.insert("execution".into(), execution.clone());
            expect.insert("outputs".into(), execution["outputs"].clone());
        }
        Err(error) => {
            let diagnostics: Vec<Json> = error_diagnostics(&error)
                .iter()
                .map(diagnostic_json)
                .collect();
            expect.insert("status".into(), Json::from("FAILED"));
            expect.insert("diagnostics".into(), Json::from(diagnostics));
        }
    }
    Ok(Vector {
        id: id.to_string(),
        family: case.family.to_string(),
        description: case.description.to_string(),
        input,
        policy: case.policy.clone(),
        expect: Json::Object(expect),
    })
}

fn build_mutation_vector(
    case: &ScCase,
    base_binary: &[u8],
    base_source: &str,
    mutation: &Mutation,
) -> Result<Vector, VectorError> {
    let id = case.id;
    let bytes = mutation.apply(base_binary);
    let sc_policy = default_sc_policy();
    let decode_error = match decode_module(&bytes) {
        Ok(_) => Json::Null,
        Err(error) => Json::from(error.to_string()),
    };
    let failures = match sc_verify(&bytes, &sc_policy) {
        Err(failures) => failures,
        Ok(_) => {
            return Err(VectorError::Pipeline {
                id: id.to_string(),
                detail: "mutated LBM02SC binary was unexpectedly accepted".to_string(),
            });
        }
    };
    let input = json!({
        "encoding": "lbm02sc-binary",
        "origin": "inline",
        "target": "lbm02-sc",
        "mutation": mutation.label(),
        "base_source_sha256": sha256_hex(base_source.as_bytes()),
        "binary_sha256": sha256_hex(&bytes),
        "binary_hex": hex::encode(&bytes),
    });
    let expect = json!({
        "status": "REJECTED",
        "source_hash": sha256_hex(base_source.as_bytes()),
        "ksir_hash": Json::Null,
        "binary_hash": Json::Null,
        "binary_hex": Json::Null,
        "module_hash": Json::Null,
        "semantic_contract_hash": Json::Null,
        "harmony": Json::Null,
        "diagnostics": [],
        "inputs": [],
        "outputs": [],
        "decode_error": decode_error,
        "verify_failures": failures,
    });
    Ok(Vector {
        id: id.to_string(),
        family: case.family.to_string(),
        description: case.description.to_string(),
        input,
        policy: case.policy.clone(),
        expect,
    })
}

fn ensure_baseline(
    binary: &mut Option<Vec<u8>>,
    source: &mut Option<String>,
) -> Result<(), VectorError> {
    if binary.is_none() {
        let text = with_header(STAGE_A_34);
        let artifact = compile(
            &text,
            &compiler_config(ScTarget::Lbm02Sc, &VerifyPolicy::default()),
        )
        .map_err(|error| VectorError::Pipeline {
            id: "compile/stage-a-34".to_string(),
            detail: format!("baseline Stage A compile failed: {error}"),
        })?;
        *binary = Some(artifact.binary);
        *source = Some(text);
    }
    Ok(())
}

/// Generate the full 0.2 golden-vector document.
pub fn generate() -> Result<VectorDocument, VectorError> {
    let catalogue = cases();
    let mut base_binary: Option<Vec<u8>> = None;
    let mut base_source: Option<String> = None;
    let mut vectors = Vec::with_capacity(catalogue.len());
    for case in &catalogue {
        let vector = match &case.kind {
            ScCaseKind::Source { source, target, .. } => {
                if case.id == "compile/stage-a-34" {
                    let artifact =
                        compile(source, &compiler_config(*target, &VerifyPolicy::default()))
                            .map_err(|error| VectorError::Pipeline {
                                id: case.id.to_string(),
                                detail: format!("baseline Stage A compile failed: {error}"),
                            })?;
                    base_binary = Some(artifact.binary);
                    base_source = Some(source.clone());
                }
                build_source_vector(case, source, *target)?
            }
            ScCaseKind::Mutation { mutation, .. } => {
                ensure_baseline(&mut base_binary, &mut base_source)?;
                build_mutation_vector(
                    case,
                    base_binary.as_deref().expect("baseline binary"),
                    base_source.as_deref().expect("baseline source"),
                    mutation,
                )?
            }
        };
        vectors.push(vector);
    }
    let digest = vectors_digest(&vectors)?;
    Ok(VectorDocument {
        schema: SC_REPORT_SCHEMA.to_string(),
        compiler_version: COMPILER_VERSION.to_string(),
        language_version: SC_LANGUAGE_VERSION.to_string(),
        target_abi: SC_TARGET_ABI.to_string(),
        generator: SC_GENERATOR.to_string(),
        digest,
        vectors,
    })
}

fn render_sc(document: &VectorDocument) -> Result<String, VectorError> {
    let mut text = serde_json::to_string_pretty(document).map_err(|error| VectorError::Json {
        path: SC_VECTORS_PATH.to_string(),
        detail: error.to_string(),
    })?;
    text.push('\n');
    Ok(text)
}

fn resolve_path(root: &Path, output: Option<&str>) -> std::path::PathBuf {
    match output {
        Some(path) => {
            let path = std::path::PathBuf::from(path);
            if path.is_absolute() {
                path
            } else {
                root.join(path)
            }
        }
        None => root.join(SC_VECTORS_PATH),
    }
}

fn relative_label(root: &Path, path: &Path) -> String {
    path.strip_prefix(root)
        .unwrap_or(path)
        .to_string_lossy()
        .replace('\\', "/")
}

/// Generate and write the committed 0.2 vector file.
pub fn write(
    root: &Path,
    output: Option<&str>,
) -> Result<(VectorDocument, std::path::PathBuf), VectorError> {
    let document = generate()?;
    let text = render_sc(&document)?;
    let path = resolve_path(root, output);
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|source| VectorError::Write {
            path: parent.to_path_buf(),
            source,
        })?;
    }
    fs::write(&path, text).map_err(|source| VectorError::Write {
        path: path.clone(),
        source,
    })?;
    Ok((document, path))
}

fn load(root: &Path, output: Option<&str>) -> Result<(VectorDocument, String), VectorError> {
    let path = resolve_path(root, output);
    let label = relative_label(root, &path);
    let text = fs::read_to_string(&path).map_err(|source| VectorError::Read {
        path: path.clone(),
        source,
    })?;
    let document = serde_json::from_str(&text).map_err(|error| VectorError::Json {
        path: label.clone(),
        detail: error.to_string(),
    })?;
    Ok((document, label))
}

/// Compare the committed 0.2 vector file with a fresh generation.
pub fn check(root: &Path, output: Option<&str>) -> Result<CheckReport, VectorError> {
    let (committed, label) = load(root, output)?;
    let regenerated = generate()?;
    let matches = render_sc(&committed)? == render_sc(&regenerated)?;
    Ok(CheckReport {
        path: label,
        matches,
        committed_digest: committed.digest,
        regenerated_digest: regenerated.digest,
        vectors: regenerated.vectors.len(),
    })
}

// ---------------------------------------------------------------------------
// Replay from the document alone
// ---------------------------------------------------------------------------

fn replay_source_vector(vector: &Vector, policy: &VerifyPolicy) -> Result<(), VectorError> {
    let id = vector.id.as_str();
    let input = &vector.input;
    let expect = &vector.expect;
    if string_field(input, "encoding", id)? != "utf-8" {
        return Err(VectorError::Schema {
            detail: format!("vector {id}: unsupported encoding"),
        });
    }
    let target = match string_field(input, "target", id)? {
        "lbm02-sc" => ScTarget::Lbm02Sc,
        "lbm01" => ScTarget::Lbm01,
        other => {
            return Err(VectorError::Schema {
                detail: format!("vector {id}: unknown target {other:?}"),
            });
        }
    };
    let source = string_field(input, "source", id)?;
    let source_hash = sha256_hex(source.as_bytes());
    if source_hash != string_field(input, "source_sha256", id)? {
        return Err(VectorError::Mismatch {
            id: id.to_string(),
            detail: "source_sha256 differs from source".to_string(),
        });
    }
    require_match(
        Json::from(source_hash),
        require_field(expect, "source_hash", id)?,
        id,
        "source_hash",
    )?;
    let config = compiler_config(target, policy);
    let (ksir, harmony, _) = analyze_source(source, &config);
    require_match(
        harmony_json(harmony.as_ref()),
        require_field(expect, "harmony", id)?,
        id,
        "harmony",
    )?;
    require_match(
        Json::from(
            ksir.as_ref()
                .map(ksir_hash_hex)
                .unwrap_or_else(|| "0".repeat(64)),
        ),
        require_field(expect, "ksir_hash", id)?,
        id,
        "ksir_hash",
    )?;
    let status = string_field(expect, "status", id)?;
    match status {
        "SUCCESS" | "TRAPPED" => {
            let artifact = compile(source, &config).map_err(|error| VectorError::Mismatch {
                id: id.to_string(),
                detail: format!("expected {status}, compile failed: {error}"),
            })?;
            let module = artifact.sc_module().ok_or_else(|| VectorError::Schema {
                detail: format!("vector {id}: missing ScModule"),
            })?;
            let binary_hex = hex::encode(&artifact.binary);
            require_match(
                Json::from(binary_hex),
                require_field(expect, "binary_hex", id)?,
                id,
                "binary_hex",
            )?;
            require_match(
                Json::from(hex::encode(artifact.binary_hash.0)),
                require_field(expect, "binary_hash", id)?,
                id,
                "binary_hash",
            )?;
            require_match(
                Json::from(hex_hash(&module.evidence_binding.module_hash)),
                require_field(expect, "module_hash", id)?,
                id,
                "module_hash",
            )?;
            require_match(
                Json::from(hex_hash(
                    &artifact
                        .semantic_contract_hash
                        .unwrap_or(module.evidence_binding.semantic_contract_hash),
                )),
                require_field(expect, "semantic_contract_hash", id)?,
                id,
                "semantic_contract_hash",
            )?;
            require_match(
                Json::from(
                    artifact
                        .diagnostics
                        .iter()
                        .map(diagnostic_json)
                        .collect::<Vec<_>>(),
                ),
                require_field(expect, "diagnostics", id)?,
                id,
                "diagnostics",
            )?;
            require_match(
                json!([]),
                require_field(expect, "inputs", id)?,
                id,
                "inputs",
            )?;
            let inputs = expect
                .get("inputs")
                .and_then(Json::as_array)
                .map(|items| {
                    items
                        .iter()
                        .map(json_to_sc_value)
                        .collect::<Result<Vec<_>, _>>()
                })
                .transpose()
                .map_err(|detail| VectorError::Schema {
                    detail: format!("vector {id}: {detail}"),
                })?
                .unwrap_or_default();
            let sc_policy = default_sc_policy();
            let (execution, verification) = run_sc(id, &artifact.binary, &sc_policy, &inputs)?;
            require_match(
                verification,
                require_field(expect, "verification", id)?,
                id,
                "verification",
            )?;
            require_match(
                execution.clone(),
                require_field(expect, "execution", id)?,
                id,
                "execution",
            )?;
            require_match(
                execution["outputs"].clone(),
                require_field(expect, "outputs", id)?,
                id,
                "outputs",
            )?;
            let expected_status = match status {
                "SUCCESS" => "RETURNED",
                _ => "TRAPPED(",
            };
            let actual = execution["status"].as_str().unwrap_or("");
            if !actual.starts_with(expected_status) {
                return Err(VectorError::Mismatch {
                    id: id.to_string(),
                    detail: format!("status: got {actual}, expected {expected_status}*"),
                });
            }
            Ok(())
        }
        "FAILED" => {
            let error = match compile(source, &config) {
                Ok(_) => {
                    return Err(VectorError::Mismatch {
                        id: id.to_string(),
                        detail: "expected FAILED, compilation succeeded".to_string(),
                    });
                }
                Err(error) => error,
            };
            let diagnostics: Vec<Json> = error_diagnostics(&error)
                .iter()
                .map(diagnostic_json)
                .collect();
            require_match(
                Json::from(diagnostics),
                require_field(expect, "diagnostics", id)?,
                id,
                "diagnostics",
            )?;
            for field in [
                "binary_hash",
                "binary_hex",
                "module_hash",
                "semantic_contract_hash",
            ] {
                require_match(Json::Null, require_field(expect, field, id)?, id, field)?;
            }
            require_match(
                json!([]),
                require_field(expect, "outputs", id)?,
                id,
                "outputs",
            )?;
            Ok(())
        }
        other => Err(VectorError::Schema {
            detail: format!("vector {id}: unsupported status {other:?}"),
        }),
    }
}

fn replay_binary_vector(vector: &Vector) -> Result<(), VectorError> {
    let id = vector.id.as_str();
    let input = &vector.input;
    let expect = &vector.expect;
    if string_field(input, "encoding", id)? != "lbm02sc-binary" {
        return Err(VectorError::Schema {
            detail: format!("vector {id}: unsupported binary encoding"),
        });
    }
    let raw_hex = string_field(input, "binary_hex", id)?;
    let bytes = hex::decode(raw_hex).map_err(|error| VectorError::Schema {
        detail: format!("vector {id}: invalid binary_hex: {error}"),
    })?;
    require_match(
        Json::from(sha256_hex(&bytes)),
        require_field(input, "binary_sha256", id)?,
        id,
        "input.binary_sha256",
    )?;
    require_match(
        Json::from(string_field(input, "base_source_sha256", id)?),
        require_field(expect, "source_hash", id)?,
        id,
        "source_hash",
    )?;
    let decode_result = match decode_module(&bytes) {
        Ok(module) => Json::from(hex_hash(&module.evidence_binding.module_hash)),
        Err(error) => Json::from(error.to_string()),
    };
    require_match(
        decode_result,
        require_field(expect, "decode_error", id)?,
        id,
        "decode_error",
    )?;
    let sc_policy = default_sc_policy();
    let failures = match sc_verify(&bytes, &sc_policy) {
        Ok(_) => {
            return Err(VectorError::Mismatch {
                id: id.to_string(),
                detail: "tampered binary was unexpectedly verified".to_string(),
            });
        }
        Err(failures) => failures,
    };
    require_match(
        Json::from(failures.clone()),
        require_field(expect, "verify_failures", id)?,
        id,
        "verify_failures",
    )?;
    // Deterministic failure: replaying the exact bytes must yield the exact
    // same rejection reasons.
    let second = sc_verify(&bytes, &sc_policy).expect_err("deterministic rejection");
    if second != failures {
        return Err(VectorError::Mismatch {
            id: id.to_string(),
            detail: "non-deterministic verifier rejection".to_string(),
        });
    }
    require_match(
        json!([]),
        require_field(expect, "outputs", id)?,
        id,
        "outputs",
    )?;
    Ok(())
}

/// Replay every 0.2 vector using only the committed document.
pub fn replay(document: &VectorDocument) -> Result<ReplaySummary, VectorError> {
    if document.schema != SC_REPORT_SCHEMA
        || document.compiler_version != COMPILER_VERSION
        || document.language_version != SC_LANGUAGE_VERSION
        || document.target_abi != SC_TARGET_ABI
        || document.generator != SC_GENERATOR
    {
        return Err(VectorError::Schema {
            detail: format!(
                "document header does not match {SC_REPORT_SCHEMA} / {COMPILER_VERSION} / {SC_LANGUAGE_VERSION} / {SC_TARGET_ABI} / {SC_GENERATOR}"
            ),
        });
    }
    let recomputed = vectors_digest(&document.vectors)?;
    if recomputed != document.digest {
        return Err(VectorError::Mismatch {
            id: "document".to_string(),
            detail: format!(
                "digest {} differs from recomputed {recomputed}",
                document.digest
            ),
        });
    }
    let mut compiled = 0usize;
    let mut diagnostics = 0usize;
    let mut verify_checks = 0usize;
    let mut execute_checks = 0usize;
    for vector in &document.vectors {
        let policy = match &vector.policy {
            Some(value) => {
                crate::policy_from_json(value).map_err(|detail| VectorError::Schema {
                    detail: format!("vector {}: {detail}", vector.id),
                })?
            }
            None => VerifyPolicy::default(),
        };
        match vector.family.as_str() {
            "compile" | "diagnostic" => {
                replay_source_vector(vector, &policy)?;
                match string_field(&vector.expect, "status", &vector.id)? {
                    "SUCCESS" | "TRAPPED" => {
                        compiled += 1;
                        verify_checks += 1;
                        execute_checks += 1;
                    }
                    "FAILED" => diagnostics += 1,
                    other => {
                        return Err(VectorError::Schema {
                            detail: format!("vector {}: unknown status {other:?}", vector.id),
                        });
                    }
                }
            }
            "binary" => {
                replay_binary_vector(vector)?;
                diagnostics += 1;
                verify_checks += 1;
            }
            other => {
                return Err(VectorError::Schema {
                    detail: format!("vector {}: unknown family {other:?}", vector.id),
                });
            }
        }
    }
    Ok(ReplaySummary {
        vectors: document.vectors.len(),
        compiled,
        diagnostics,
        verify_checks,
        execute_checks,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sc_schema_constants_are_stable() {
        assert_eq!(SC_REPORT_SCHEMA, "knot-vectors-0.2/1");
        assert_eq!(SC_VECTORS_PATH, "tests/vectors/knotlang-0.2.json");
        assert_eq!(SC_TARGET_ABI, "LBM02SC/2");
        assert_eq!(SC_LANGUAGE_VERSION, "0.2.0-stage-a");
        assert_eq!(SC_GENERATOR, "knot-vectors");
        assert_ne!(SC_REPORT_SCHEMA, crate::REPORT_SCHEMA);
        assert_ne!(SC_VECTORS_PATH, crate::VECTORS_PATH);
    }

    #[test]
    fn sc_value_json_round_trips_every_variant() {
        let values = [
            ScValue::Unit,
            ScValue::Bool(true),
            ScValue::U64(34),
            ScValue::Bytes(vec![1, 2, 255]),
            ScValue::Hash256([7u8; 32]),
            ScValue::Struct(0, vec![ScValue::U64(3), ScValue::Bool(false)]),
            ScValue::Enum(1, 0, Some(Box::new(ScValue::U64(7)))),
            ScValue::Enum(1, 1, None),
            ScValue::Tuple(vec![ScValue::U64(1), ScValue::Bool(true)]),
            ScValue::Array(0, vec![ScValue::U64(10), ScValue::U64(20)]),
        ];
        for value in values {
            let encoded = sc_value_to_json(&value);
            assert_eq!(json_to_sc_value(&encoded).expect("round trip"), value);
        }
    }

    #[test]
    fn committed_sc_vectors_match_fresh_generation_and_replay() {
        let root = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
        let report = check(&root, None)
            .expect("committed 0.2 vectors stale; run knot-vectors --target lbm02-sc --write");
        assert!(report.matches, "committed digest differs from regenerated");
        let (document, _) = load(&root, None).expect("load 0.2 vectors");
        let summary = replay(&document).expect("replay failed");
        assert_eq!(summary.vectors, document.vectors.len());
        assert_eq!(summary.verify_checks, summary.compiled + 10);
        assert_eq!(summary.execute_checks, summary.compiled);
        assert!(
            document
                .vectors
                .iter()
                .any(|v| v.id == "compile/stage-a-34")
        );
        assert!(
            document
                .vectors
                .iter()
                .any(|v| v.expect["status"] == "TRAPPED")
        );
        assert!(
            document
                .vectors
                .iter()
                .any(|v| v.expect["status"] == "REJECTED")
        );
    }

    #[test]
    fn tampered_sc_expectation_fails_closed() {
        let root = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
        let (mut document, _) = load(&root, None).expect("load 0.2 vectors");
        let index = document
            .vectors
            .iter()
            .position(|vector| vector.expect["status"] == "SUCCESS")
            .expect("at least one successful vector");
        document.vectors[index].expect["status"] = Json::from("FAILED");
        document.digest = vectors_digest(&document.vectors).expect("recompute digest");
        assert!(
            replay(&document).is_err(),
            "tampered expectation must fail closed"
        );
    }
}
