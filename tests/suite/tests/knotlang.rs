//! KnotLang + LBM unified Rust architecture conformance (ARCH-003 §13, §16).
#![allow(non_snake_case)]

use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};

use knot_compiler::{CompilationError, CompilerConfig, compile};
use knot_diagnostics::{CATALOG, Diagnostic, Severity};
use knot_harmony::HarmonyStatus;
use knot_ksir::{canonical_bytes, from_canonical_bytes, ksir_hash};
use knot_lowering::{LoweringContext, TargetVersion, lower_ksir};
use knot_sema::{SemaConfig, analyze};
use knot_source::{SourceFile, SourceId};
use lbm_capability::DenyAllHost;
use lbm_interpreter::{ExecutionConfig, Value};
use lbm_runtime::Runtime;

const VALID_PROGRAM: &str = include_str!("../../fixtures/knot/hello.knot");

/// Fixture with normalized LF line endings so exact string replacements in
/// negative tests work on Windows CRLF checkouts as well as Unix checkouts.
fn valid_program() -> &'static str {
    static NORMALIZED: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    NORMALIZED.get_or_init(|| VALID_PROGRAM.replace("\r\n", "\n"))
}

fn root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
}

fn config() -> CompilerConfig {
    CompilerConfig::default()
}

fn compile_ok(source: &str) -> knot_compiler::CompilationArtifact {
    compile(source, &config()).expect("valid KnotLang program compiles")
}

fn error_diagnostics(error: &CompilationError) -> Vec<Diagnostic> {
    match error {
        CompilationError::Diagnostics(diagnostics)
        | CompilationError::Verification(diagnostics) => diagnostics.clone(),
        CompilationError::Encoding(diagnostic) => vec![diagnostic.clone()],
    }
}

fn codes(error: &CompilationError) -> HashSet<String> {
    error_diagnostics(error)
        .into_iter()
        .map(|diagnostic| diagnostic.code.as_str().to_string())
        .collect()
}

/// Assert that a negative program fails with a stable diagnostic code emitted
/// at `error` severity (§12.2).
fn assert_error_code(source: &str, code: &str) {
    let error = compile(source, &config()).expect_err("invalid program must be rejected");
    let diagnostics = error_diagnostics(&error);
    assert!(!diagnostics.is_empty(), "expected diagnostics for {code}");
    assert!(
        diagnostics.iter().all(|d| CATALOG.contains(&d.code)),
        "diagnostic outside stable catalog: {error}"
    );
    assert!(
        diagnostics
            .iter()
            .any(|d| d.code.as_str() == code && d.severity == Severity::Error),
        "expected error diagnostic {code}, got: {error}"
    );
}

fn ksir_of(source: &str) -> (knot_ksir::KsirModule, knot_harmony::HarmonyResult) {
    let file = SourceFile::new(SourceId(0), "<test>", source);
    let parsed = knot_parser::parse(&file);
    assert!(
        parsed.diagnostics.is_empty(),
        "parser diagnostics: {:?}",
        parsed.diagnostics
    );
    let sema = analyze(
        parsed.module.as_ref().expect("module parsed"),
        &SemaConfig {
            source_hash: "00".repeat(32),
            target_abi: 1,
        },
    );
    (
        sema.ksir.expect("ksir constructed"),
        sema.harmony.expect("harmony evaluated"),
    )
}

#[test]
fn knotlang_crates_keep_safety_and_doc_gates() {
    let mut count = 0usize;
    for entry in fs::read_dir(root().join("knotlang")).expect("knotlang/ exists") {
        let dir = entry.expect("readable entry").path();
        if !dir.join("Cargo.toml").is_file() {
            continue;
        }
        count += 1;
        for name in ["lib.rs", "main.rs"] {
            let path = dir.join("src").join(name);
            if path.is_file() {
                let text = fs::read_to_string(&path).expect("readable source");
                assert!(
                    text.contains("#![forbid(unsafe_code)]"),
                    "{} must forbid unsafe code",
                    path.display()
                );
                if name == "lib.rs" {
                    assert!(
                        text.contains("#![deny(missing_docs)]"),
                        "{} must deny missing docs",
                        path.display()
                    );
                }
            }
        }
    }
    // 16 ARCH-003 §3.1 crates plus `knot-vectors`, `knot-sc-lower` (ADR-034 Stage A)
    // and `knot-fmt` (deterministic formatter).
    assert_eq!(
        count, 19,
        "ARCH-003 §3.1 crates plus knot-vectors, knot-sc-lower and knot-fmt"
    );
}

#[test]
fn dependency_direction_is_strict_and_acyclic() {
    let mut graph: HashMap<String, Vec<String>> = HashMap::new();
    for entry in fs::read_dir(root().join("crates")).expect("crates/ exists") {
        let manifest = entry.expect("readable entry").path().join("Cargo.toml");
        if !manifest.is_file() {
            continue;
        }
        let text = fs::read_to_string(&manifest).expect("readable Cargo.toml");
        assert!(
            !text.contains("knot-"),
            "LBM crate {} must not depend on KnotLang (ARCH-003 §3.3)",
            manifest.display()
        );
    }
    for entry in fs::read_dir(root().join("knotlang")).expect("knotlang/ exists") {
        let dir = entry.expect("readable entry").path();
        let manifest = dir.join("Cargo.toml");
        if !manifest.is_file() {
            continue;
        }
        let name = dir.file_name().unwrap().to_string_lossy().into_owned();
        let text = fs::read_to_string(&manifest).expect("readable Cargo.toml");
        let deps: Vec<String> = text
            .lines()
            .filter(|line| line.starts_with("knot-") && line.contains(".workspace = true"))
            .filter_map(|line| line.split('.').next().map(str::to_string))
            .collect();
        graph.insert(name, deps);
    }
    assert_eq!(graph.len(), 19);
    let mut visiting = HashSet::new();
    let mut visited = HashSet::new();
    fn dfs(
        node: &str,
        graph: &HashMap<String, Vec<String>>,
        visiting: &mut HashSet<String>,
        visited: &mut HashSet<String>,
    ) {
        assert!(
            visiting.insert(node.to_string()),
            "dependency cycle at {node}"
        );
        for dep in graph.get(node).map(Vec::as_slice).unwrap_or(&[]) {
            if !visited.contains(dep) {
                dfs(dep, graph, visiting, visited);
            }
        }
        visiting.remove(node);
        visited.insert(node.to_string());
    }
    for node in graph.keys() {
        if !visited.contains(node) {
            dfs(node, &graph, &mut visiting, &mut visited);
        }
    }
}

#[test]
fn diagnostic_catalog_is_stable() {
    let expected = [
        "K001", "K101", "K201", "K301", "K401", "K501", "K601", "K701", "K702", "K703", "K704",
        "K801", "K901", "K1001",
    ];
    let actual: Vec<&str> = CATALOG.iter().map(|code| code.as_str()).collect();
    assert_eq!(actual, expected);
    assert_eq!(CATALOG.len(), 14);
}

#[test]
fn T1_legal_three_source_program() {
    let artifact = compile_ok(valid_program());
    assert_eq!(artifact.status, knot_compiler::CompilationStatus::Success);
    assert!(artifact.binary.starts_with(b"LBM0"));
    let harmony = artifact
        .evidence_metadata
        .harmony
        .as_ref()
        .expect("harmony evidence");
    assert!(harmony.passed);
    assert!(
        harmony
            .statuses
            .iter()
            .all(|(_, status)| *status == HarmonyStatus::Valid)
    );
    let lowering = artifact
        .evidence_metadata
        .lowering
        .as_ref()
        .expect("lowering evidence");
    assert!(!lowering.semantic_mapping.is_empty());
    assert!(artifact.evidence_metadata.verification.is_some());

    let canonical = artifact.canonical().expect("generated binary parses");
    let verified =
        lbm_verifier::verify(&canonical, &config().policy).expect("LBM 0.1 verifier accepts");
    let mut host = DenyAllHost;
    let outcome = Runtime::new(ExecutionConfig::default())
        .bind_policy(&config().policy)
        .run(&verified, &mut host)
        .expect("runtime executes verified artifact");
    assert_eq!(outcome.result.outputs, vec![Value::U64(2_097_152)]);
}

#[test]
fn T2_material_symbol_mapping_error() {
    let source = valid_program().replace("    mapping \"scalar projection\";\n", "");
    let error = compile(&source, &config()).expect_err("missing mapping rejected");
    assert!(codes(&error).contains("K701"), "diagnostics: {error}");

    // Mapping text is present, but the material property type is incompatible
    // with the `Scalar` representation (§13.2 T2).
    let incompatible =
        valid_program().replace("    property value: u64;", "    property value: f64;");
    assert!(
        incompatible.contains("mapping \"scalar projection\";"),
        "mapping text must remain present"
    );
    assert_error_code(&incompatible, "K701");
}

#[test]
fn T3_symbol_meaning_assignment_error() {
    let source = valid_program().replace(
        "harmony symbol_meaning CountView -> Compute {\n    condition \"declared intent\";\n}",
        "harmony symbol_meaning CountView -> Compute {\n}",
    );
    let error = compile(&source, &config()).expect_err("missing assignment condition rejected");
    assert!(codes(&error).contains("K702"), "diagnostics: {error}");
}

#[test]
fn T4_material_meaning_conflict() {
    let source = valid_program().replace("    scope Counter;", "    scope CountView;");
    let error = compile(&source, &config()).expect_err("scope conflict rejected");
    let diagnostics = error_diagnostics(&error);
    let (_, harmony) = ksir_of(&source);
    // §13.2 T4 allows either K703 or Undetermined, depending on rule definition.
    assert!(
        diagnostics
            .iter()
            .any(|d| d.code.as_str() == "K703" && d.severity == Severity::Error)
            || harmony
                .statuses
                .iter()
                .any(|(_, status)| *status == HarmonyStatus::Undetermined),
        "diagnostics: {error}"
    );
}

#[test]
fn T5_capability_missing() {
    let source = valid_program()
        .replace("effect PURE;", "effect FS_READ;")
        .replace(
            "    let a: u64 = 1024;",
            "    let data = cap(0, b\"request\");\n    let a: u64 = 1024;",
        );
    let error = compile(&source, &config()).expect_err("missing capability rejected");
    assert!(
        codes(&error).contains("K601"),
        "capability-missing path must emit K601: {error}"
    );
    assert!(
        error_diagnostics(&error)
            .iter()
            .any(|d| d.message.contains("capability index 0 is not declared")),
        "diagnostics: {error}"
    );
}

#[test]
fn T6_undetermined_semantics_are_never_promoted() {
    let source = valid_program()
        .replace("effect PURE;\n\nmaterial", "effect FS_READ;\ncapability \"cap-read\" FILE_READ \"example.txt\" quota 1;\n\nmaterial")
        .replace("    effect PURE;\n}\n\nsymbol", "    effect FS_READ;\n}\n\nsymbol")
        .replace("    evidence PURE;", "    evidence FS_READ;");
    let (ksir, harmony) = ksir_of(&source);
    assert!(
        harmony
            .statuses
            .iter()
            .any(|(_, status)| *status == HarmonyStatus::Undetermined),
        "external material effects must remain Undetermined"
    );
    assert!(!harmony.passed, "Undetermined must never become Valid");
    let error = lower_ksir(&ksir, &harmony, &LoweringContext::default())
        .expect_err("lowering must reject Undetermined harmony");
    assert!(
        error
            .diagnostics
            .iter()
            .all(|diagnostic| diagnostic.code.as_str() == "K801")
    );
}

#[test]
fn T7_lbm_01_compatibility() {
    let artifact = compile_ok(valid_program());
    assert_eq!(
        artifact.binary_hash,
        lbm_hash::module_hash(&artifact.binary)
    );
    let canonical = artifact.canonical().expect("canonical LBM 0.1 module");
    assert_eq!(canonical.module().header.abi_version, 1);
    assert_eq!(
        canonical.module().header.schema_hash,
        lbm_hash::schema_hash()
    );
    let report = lbm_verifier::verify(&canonical, &config().policy)
        .expect("existing LBM 0.1 verifier accepts")
        .report()
        .clone();
    assert!(report.accepted());
    assert_eq!(report.checks_performed.len(), 6);
}

#[test]
fn T8_deterministic_build() {
    let first = compile_ok(valid_program());
    let second = compile_ok(valid_program());
    assert_eq!(first.binary, second.binary);
    assert_eq!(first.binary_hash, second.binary_hash);
    assert_eq!(first.ksir_hash, second.ksir_hash);
    assert_eq!(first.source_hash, second.source_hash);
}

#[test]
fn ksir_canonical_hash_is_deterministic() {
    let (first, _) = ksir_of(valid_program());
    let (second, _) = ksir_of(valid_program());
    assert_eq!(ksir_hash(&first), ksir_hash(&second));
}

#[test]
fn verified_authority_is_rejected_by_compiler() {
    let source = valid_program().replace("authority Declared;", "authority Verified;");
    let error = compile(&source, &config()).expect_err("Verified authority must be rejected");
    assert!(codes(&error).contains("K601"), "diagnostics: {error}");
    let (ksir, _) = ksir_of(&source);
    assert_ne!(
        ksir.meanings[0].authority,
        knot_meaning::MeaningAuthority::Verified,
        "compiler must never emit Verified authority into KSIR"
    );
}

#[test]
fn lowering_rejects_unsupported_types() {
    let (mut ksir, harmony) = ksir_of(valid_program());
    assert!(harmony.passed);
    ksir.functions[0].returns = vec![knot_types::Type::Vector(Box::new(knot_types::Type::u64()))];
    let error = lower_ksir(&ksir, &harmony, &LoweringContext::default())
        .expect_err("non-executable return type must be rejected");
    assert!(error.diagnostics.iter().any(|d| d.code.as_str() == "K801"));
}

#[test]
fn architecture_spec_is_recorded() {
    let spec = fs::read_to_string(root().join("docs/architecture/KNOT-LBM-ARCH-003.md"))
        .expect("architecture baseline exists");
    assert!(spec.contains("KNOT-LBM-ARCH-003"));
    assert!(spec.contains("语义先于执行，约束先于授权，验证先于运行，证据先于信任"));
    let lang_spec = fs::read_to_string(root().join("docs/specification/KNOTLANG-0.1.md"))
        .expect("language specification exists");
    assert!(lang_spec.contains("KNOT-LANG-0.1"));
    let readme = fs::read_to_string(root().join("README.md")).expect("README exists");
    assert!(readme.contains("KNOT-LBM-ARCH-003.md"));
    assert!(readme.contains("KNOTLANG-0.1.md"));
}

#[test]
fn ksir_canonical_round_trip_from_compiled_source() {
    let (ksir, _) = ksir_of(valid_program());
    let bytes = canonical_bytes(&ksir);
    let decoded = from_canonical_bytes(&bytes).expect("canonical KSIR must decode");
    assert_eq!(decoded, ksir);
    assert_eq!(canonical_bytes(&decoded), bytes);
    assert_eq!(ksir_hash(&decoded), ksir_hash(&ksir));
    assert!(from_canonical_bytes(&bytes[..bytes.len() - 1]).is_err());
}

#[test]
fn lowering_target_is_lbm_01() {
    assert_eq!(TargetVersion::Lbm01.abi(), 1);
}

// §12.2 diagnostic-code trigger coverage. K601 is covered by
// `verified_authority_is_rejected_by_compiler` and T5, K701 by T2, K702 by T3,
// K703 by T4, K801 by T6 and `lowering_rejects_unsupported_types`, and the
// remaining reachable codes by the negative tests below.
//
// K901 (LBM canonical encoding failure) is defense-in-depth only: `compile`
// reaches `encode_to_canonical` after lowering has accepted the KSIR module and
// produced a canonicalizable BSIR. No KnotLang source can force the encoder to
// fail, so no synthetic trigger is fabricated.

#[test]
fn diagnostic_K001_lexical_error() {
    let source = format!("{}\n@", valid_program());
    assert_error_code(&source, "K001");
}

#[test]
fn diagnostic_K101_syntax_error() {
    let source = valid_program().replace("fn main() -> u64 {", "fn main( -> u64 {");
    assert_error_code(&source, "K101");
}

#[test]
fn diagnostic_K201_name_resolution_error() {
    let source = valid_program().replace("    source Counter;", "    source MissingMaterial;");
    assert_error_code(&source, "K201");
}

#[test]
fn diagnostic_K301_type_mismatch() {
    let source = valid_program().replace("    let a: u64 = 1024;", "    let a: u64 = true;");
    assert_error_code(&source, "K301");
}

#[test]
fn diagnostic_K401_material_definition_incomplete() {
    let source = valid_program().replace("    state Ready;\n", "");
    assert_error_code(&source, "K401");
}

#[test]
fn diagnostic_K501_symbol_mapping_incomplete() {
    let source = valid_program().replace(
        "symbol CountView {\n    representation Scalar;\n    source Counter;\n}",
        "symbol CountView {\n    representation Scalar;\n    source Counter;\n    property view: string;\n}",
    );
    assert_error_code(&source, "K501");
}

#[test]
fn diagnostic_K704_global_harmony_failure() {
    let source = valid_program().replace(
        "harmony material_meaning Counter -> Compute {\n    condition \"pure state\";\n}\n",
        "",
    );
    assert_error_code(&source, "K704");
}

#[test]
fn diagnostic_K1001_independent_verification_failure() {
    let mut strict = config();
    strict.policy = lbm_verifier::VerifyPolicy {
        max_fuel: 1,
        ..lbm_verifier::VerifyPolicy::default()
    };
    let error = compile(valid_program(), &strict).expect_err("strict policy must reject");
    let diagnostics = error_diagnostics(&error);
    assert!(
        diagnostics
            .iter()
            .any(|d| d.code.as_str() == "K1001" && d.severity == Severity::Error),
        "diagnostics: {error}"
    );
}

/// Program exercising the Wave 2 frontend syntax that can be statically
/// validated under Harmony Sema: imports, struct/enum type declarations,
/// structured type expressions in `type` items, `Derived` authority with an
/// explicit `authorized_by` identity and `require_runtime_check false;`.
/// `provenance` declares an external resource and therefore remains
/// `Undetermined` under H4 (ARCH-003 §7.5), so it cannot appear in a pure
/// compiled program; it is covered by the parser corpus tests.
const NEW_SYNTAX_PROGRAM: &str = r#"module "knot.example.extended";
import "knot.core.types";

type Pair {
    first: u64;
    second: [u8; 2];
}
type Status = Ok | Err(u64);

effect PURE;

material Counter {
    type Option<u64>;
    property value: u64;
    state Ready;
    effect PURE;
}

symbol CountView {
    representation Scalar;
    source Counter;
    type [u64; 4];
}

meaning Compute {
    intent "compute deterministic result";
    scope Counter;
    priority 1;
    authority Derived;
    authorized_by "operator-1";
    require_runtime_check false;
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

fn main() -> u64 {
    let a: u64 = 1024;
    let b: u64 = a + a;
    if b < 4096 {
        return b * a;
    } else {
        return b + a;
    }
}
"#;

#[test]
fn new_syntax_program_compiles_verifies_and_runs() {
    let artifact = compile_ok(NEW_SYNTAX_PROGRAM);
    assert_eq!(artifact.status, knot_compiler::CompilationStatus::Success);
    assert!(artifact.binary.starts_with(b"LBM0"));
    let harmony = artifact
        .evidence_metadata
        .harmony
        .as_ref()
        .expect("harmony evidence");
    assert!(harmony.passed);
    assert!(
        harmony
            .statuses
            .iter()
            .all(|(_, status)| *status == HarmonyStatus::Valid)
    );
    assert!(artifact.evidence_metadata.verification.is_some());

    let canonical = artifact.canonical().expect("generated binary parses");
    let verified =
        lbm_verifier::verify(&canonical, &config().policy).expect("LBM 0.1 verifier accepts");
    assert!(verified.report().accepted());
    let mut host = DenyAllHost;
    let outcome = Runtime::new(ExecutionConfig::default())
        .bind_policy(&config().policy)
        .run(&verified, &mut host)
        .expect("runtime executes verified artifact");
    assert_eq!(outcome.result.outputs, vec![Value::U64(2_097_152)]);
}

#[test]
fn new_syntax_program_builds_deterministically() {
    let first = compile_ok(NEW_SYNTAX_PROGRAM);
    let second = compile_ok(NEW_SYNTAX_PROGRAM);
    assert_eq!(first.binary, second.binary);
    assert_eq!(first.binary_hash, second.binary_hash);
    assert_eq!(first.ksir_hash, second.ksir_hash);
}

#[test]
fn new_syntax_rejects_invalid_import_and_unsupported_executable_type() {
    let duplicate_import = NEW_SYNTAX_PROGRAM.replace(
        "import \"knot.core.types\";",
        "import \"knot.core.types\";\nimport \"knot.core.types\";",
    );
    assert_error_code(&duplicate_import, "K201");

    let unsupported_type = NEW_SYNTAX_PROGRAM.replace(
        "    let a: u64 = 1024;",
        "    let s: Option<u64> = 1024;\n    let a: u64 = 1024;",
    );
    assert_error_code(&unsupported_type, "K301");
}

// --- Full KnotLang operator set (LBM 0.1 synthesized, ABI frozen) ----------

/// A pure three-source module whose `main(a: u64, b: u64) -> <ret>` returns
/// `body`, used to evaluate operators on concrete inputs end-to-end.
fn operator_program(ret: &str, body: &str) -> String {
    format!(
        r#"module "knot.example.operators";
effect PURE;
material Counter {{
    property value: u64;
    state Ready;
    effect PURE;
}}
symbol CountView {{
    representation Scalar;
    source Counter;
}}
meaning Compute {{
    intent "evaluate operators";
    scope Counter;
    priority 1;
    authority Declared;
    evidence PURE;
    condition "pure state";
}}
harmony material_symbol Counter -> CountView {{
    mapping "scalar projection";
}}
harmony symbol_meaning CountView -> Compute {{
    condition "declared intent";
}}
harmony material_meaning Counter -> Compute {{
    condition "pure state";
}}
fn main(a: u64, b: u64) -> {ret} {{
    {body}
}}
"#
    )
}

fn run_operator_program(ret: &str, body: &str, a: u64, b: u64) -> Value {
    let artifact = compile_ok(&operator_program(ret, body));
    let canonical = artifact.canonical().expect("canonical LBM 0.1 module");
    let verified = lbm_verifier::verify(&canonical, &config().policy)
        .expect("LBM 0.1 verifier accepts synthesized operators");
    let mut host = DenyAllHost;
    let outcome = Runtime::new(ExecutionConfig::default())
        .bind_policy(&config().policy)
        .run_with_inputs(&verified, &[Value::U64(a), Value::U64(b)], &mut host)
        .expect("runtime executes verified artifact");
    assert_eq!(
        outcome.result.status,
        lbm_interpreter::ExecutionStatus::Returned
    );
    assert_eq!(outcome.result.outputs.len(), 1);
    outcome.result.outputs[0].clone()
}

fn assert_operator_cases(ret: &str, body: &str, cases: &[(u64, u64, Value)]) {
    for &(a, b, ref expected) in cases {
        assert_eq!(
            run_operator_program(ret, body, a, b),
            expected.clone(),
            "unexpected result for `{body}` with a={a}, b={b}"
        );
    }
}

#[test]
fn operators_modulo_evaluates_and_preserves_division_by_zero_trap() {
    assert_operator_cases(
        "u64",
        "return a % b;",
        &[
            (17, 5, Value::U64(2)),
            (20, 4, Value::U64(0)),
            (3, 5, Value::U64(3)),
            (u64::MAX, 2, Value::U64(1)),
        ],
    );

    let artifact = compile_ok(&operator_program("u64", "return a % b;"));
    let canonical = artifact.canonical().expect("canonical module");
    let verified = lbm_verifier::verify(&canonical, &config().policy).expect("verified");
    let mut host = DenyAllHost;
    let outcome = Runtime::new(ExecutionConfig::default())
        .bind_policy(&config().policy)
        .run_with_inputs(&verified, &[Value::U64(7), Value::U64(0)], &mut host)
        .expect("runtime executes verified artifact");
    assert_eq!(
        outcome.result.status,
        lbm_interpreter::ExecutionStatus::Trapped(lbm_core::trap::DIVISION_BY_ZERO)
    );
}

#[test]
fn operators_inequality_and_ordering_cover_true_and_false_branches() {
    assert_operator_cases(
        "bool",
        "return a != b;",
        &[(3, 4, Value::Bool(true)), (3, 3, Value::Bool(false))],
    );
    assert_operator_cases(
        "bool",
        "return a <= b;",
        &[
            (3, 4, Value::Bool(true)),
            (4, 4, Value::Bool(true)),
            (5, 4, Value::Bool(false)),
        ],
    );
    assert_operator_cases(
        "bool",
        "return a >= b;",
        &[
            (5, 4, Value::Bool(true)),
            (4, 4, Value::Bool(true)),
            (3, 4, Value::Bool(false)),
        ],
    );
    // `>` desugars to swapped `<` in the AST while keeping precedence.
    assert_operator_cases(
        "bool",
        "return a > b;",
        &[(5, 4, Value::Bool(true)), (4, 4, Value::Bool(false))],
    );
}

#[test]
fn operators_logical_and_or_not_cover_truth_tables() {
    assert_operator_cases(
        "bool",
        "return (a < 10) && (b < 10);",
        &[
            (3, 4, Value::Bool(true)),
            (3, 12, Value::Bool(false)),
            (12, 4, Value::Bool(false)),
            (12, 12, Value::Bool(false)),
        ],
    );
    assert_operator_cases(
        "bool",
        "return (a < 10) || (b < 10);",
        &[
            (3, 4, Value::Bool(true)),
            (3, 12, Value::Bool(true)),
            (12, 4, Value::Bool(true)),
            (12, 12, Value::Bool(false)),
        ],
    );
    assert_operator_cases(
        "bool",
        "return !(a < b);",
        &[(3, 4, Value::Bool(false)), (5, 4, Value::Bool(true))],
    );
    assert_operator_cases(
        "u64",
        "if !!(a == b) { return 1; } else { return 0; }",
        &[(7, 7, Value::U64(1)), (7, 8, Value::U64(0))],
    );
}

#[test]
fn operators_precedence_and_new_type_rules_are_enforced() {
    // `!` > `* / %` > `+ -` > `< <= > >=` > `== !=` > `&&` > `||`.
    assert_operator_cases(
        "bool",
        "return !(a + 2 * 3 > 10) && (b % 4 <= 2 || a != b);",
        &[
            (3, 5, Value::Bool(true)),
            (5, 7, Value::Bool(false)),
            (3, 7, Value::Bool(true)),
        ],
    );
    for body in [
        "return true + 1;",
        "return 1 && true;",
        "return !1;",
        "return true <= false;",
        "return a % true;",
    ] {
        assert_error_code(&operator_program("bool", body), "K301");
    }
}

#[test]
fn operators_compile_deterministically_and_ksir_round_trips() {
    let source = operator_program(
        "bool",
        "return !(a + 2 * 3 > 10) && (b % 4 <= 2 || a != b) || (a >= b && (a < 10 || b < 10));",
    );
    let first = compile_ok(&source);
    let second = compile_ok(&source);
    assert_eq!(first.binary, second.binary);
    assert_eq!(first.binary_hash, second.binary_hash);
    assert_eq!(first.ksir_hash, second.ksir_hash);

    let (ksir, _) = ksir_of(&source);
    let bytes = canonical_bytes(&ksir);
    let decoded = from_canonical_bytes(&bytes).expect("new operator tags must decode");
    assert_eq!(decoded, ksir);
    assert_eq!(canonical_bytes(&decoded), bytes);

    let canonical = first.canonical().expect("canonical module");
    let verified =
        lbm_verifier::verify(&canonical, &config().policy).expect("verifier accepts operators");
    let mut host = DenyAllHost;
    let first_run = Runtime::new(ExecutionConfig::default())
        .bind_policy(&config().policy)
        .run_with_inputs(&verified, &[Value::U64(3), Value::U64(5)], &mut host)
        .expect("first run");
    let mut host = DenyAllHost;
    let second_run = Runtime::new(ExecutionConfig::default())
        .bind_policy(&config().policy)
        .run_with_inputs(&verified, &[Value::U64(3), Value::U64(5)], &mut host)
        .expect("second run");
    assert_eq!(first_run.result.outputs, second_run.result.outputs);
    assert_eq!(first_run.result.outputs, vec![Value::Bool(true)]);
}

// --- Entry function ordering and builtin expressions (§5.2, §8.3, §9.4) -----

/// §8.3 / §9.4: LBM 0.1 enters at `FunctionId(0)`. Helper functions declared
/// before `main` must not steal the entry slot, otherwise `knot run` executes
/// the helper with the wrong input arity.
#[test]
fn main_is_entry_function_even_when_helpers_precede_it() {
    let source = valid_program().replace(
        "fn main() -> u64 {\n    let a: u64 = 1024;\n    let b: u64 = a + a;\n    if b < 4096 {\n        return b * a;\n    } else {\n        return b + a;\n    }\n}",
        "fn double(x: u64) -> u64 {\n    return x + x;\n}\n\nfn main() -> u64 {\n    let a: u64 = double(21);\n    if a == 42 {\n        return double(a) + 1;\n    } else {\n        return 0;\n    }\n}",
    );
    let artifact = compile_ok(&source);
    let canonical = artifact.canonical().expect("canonical module");
    let module = canonical.module();
    assert_eq!(module.functions[0].name_id, "main");
    assert_eq!(module.functions[0].signature.params.len(), 0);
    assert_eq!(module.functions[1].name_id, "double");
    assert_eq!(module.functions[1].signature.params.len(), 1);

    let verified = lbm_verifier::verify(&canonical, &config().policy)
        .expect("independent verifier accepts ordered functions");
    let mut host = DenyAllHost;
    let outcome = Runtime::new(ExecutionConfig::default())
        .bind_policy(&config().policy)
        .run_with_inputs(&verified, &[], &mut host)
        .expect("entry `main` executes with zero inputs");
    assert_eq!(outcome.result.outputs, vec![Value::U64(85)]);
    assert_eq!(compile_ok(&source).binary, artifact.binary);
}

/// §5.2: `hash(bytes)` lowers through the frozen `HASH_SHA256` opcode and
/// produces a `Hash256` value verified and executable by LBM 0.1.
#[test]
fn hash_builtin_compiles_verifies_and_runs() {
    let source = valid_program().replace(
        "    let a: u64 = 1024;",
        "    let digest: hash256 = hash(b\"abc\");\n    let a: u64 = 1024;",
    );
    let artifact = compile_ok(&source);
    let canonical = artifact.canonical().expect("canonical module");
    let has_sha256 = canonical.module().functions.iter().any(|function| {
        function.blocks.iter().any(|block| {
            block
                .instructions
                .iter()
                .any(|instruction| instruction.opcode == lbm_opcode::ids::HASH_SHA256)
        })
    });
    assert!(has_sha256, "hash(...) must emit HASH_SHA256");
    let verified = lbm_verifier::verify(&canonical, &config().policy)
        .expect("independent verifier accepts hash builtin");
    let mut host = DenyAllHost;
    let outcome = Runtime::new(ExecutionConfig::default())
        .bind_policy(&config().policy)
        .run_with_inputs(&verified, &[], &mut host)
        .expect("hash program executes");
    assert_eq!(outcome.result.outputs, vec![Value::U64(2097152)]);
}

/// §9.3 / §11.3: a declared capability with a matching host grant compiles and
/// verifies, but the default `DenyAllHost` still refuses the runtime side
/// effect; without the grant, compilation fails closed with `K601`.
#[test]
fn cap_builtin_requires_matching_host_grant_and_deny_all_host() {
    let source = valid_program()
        .replacen(
            "effect PURE;",
            "effect FS_READ;\ncapability \"cap-read\" FILE_READ \"example.txt\" quota 1;",
            1,
        )
        .replace(
            "    let a: u64 = 1024;",
            "    let data = cap(0, b\"request\");\n    let a: u64 = 1024;",
        );
    let denied = compile(&source, &config()).expect_err("missing host grant must be rejected");
    assert!(
        codes(&denied).contains("K1001")
            && error_diagnostics(&denied)
                .iter()
                .any(|d| d.message.contains("CapabilityNotAllowed")),
        "expected independent verifier capability rejection, got: {denied}"
    );

    let grant = lbm_ir::CapabilityGrant {
        capability_id: "*".into(),
        resource_id: "*".into(),
        operation: "FILE_READ".into(),
        scope: "*".into(),
        quota: 0,
        expiry: 0,
        delegation_policy: 1,
        revocation_id: String::new(),
    };
    let mut granted = config();
    granted.policy.allowed_effects = lbm_core::EffectSet::FS_READ;
    granted.policy.allowed_capabilities.push(grant);
    let artifact = compile(&source, &granted).expect("host grant enables compilation");
    let canonical = artifact.canonical().expect("canonical module");
    let verified = lbm_verifier::verify(&canonical, &granted.policy)
        .expect("independent verifier accepts granted capability");
    let mut host = DenyAllHost;
    let error = Runtime::new(ExecutionConfig::default())
        .bind_policy(&granted.policy)
        .run_with_inputs(&verified, &[], &mut host)
        .expect_err("DenyAllHost must refuse the side effect");
    assert!(
        error.to_string().contains("CAPABILITY_DENIED"),
        "expected host denial, got: {error}"
    );
}

// --- Multi-file module linking (Work Package A) ----------------------------

fn knot_fixture(relative: &str) -> PathBuf {
    root().join("tests/fixtures/knot").join(relative)
}

fn multi_main() -> PathBuf {
    knot_fixture("multi/main.knot")
}

fn error_fixture(name: &str) -> PathBuf {
    knot_fixture("errors").join(name)
}

fn assert_link_error(path: &Path, code: &str, needle: &str) -> Vec<Diagnostic> {
    let error = knot_compiler::load_modules(
        &path.to_string_lossy(),
        &[],
        &knot_compiler::ModuleLimits::default(),
    )
    .expect_err("invalid module graph must be rejected");
    let diagnostics = error_diagnostics(&error);
    assert!(
        diagnostics
            .iter()
            .any(|d| d.code.as_str() == code && d.message.contains(needle)),
        "expected {code} containing `{needle}`, got: {error}"
    );
    diagnostics
}

#[test]
fn multi_module_linking_merges_all_declarations_into_one_binary() {
    let artifact = knot_compiler::compile_file(&multi_main().to_string_lossy(), &config())
        .expect("multi-module program compiles");
    assert_eq!(artifact.status, knot_compiler::CompilationStatus::Success);
    assert!(artifact.binary.starts_with(b"LBM0"));

    let ksir = artifact.ksir.as_ref().expect("merged KSIR");
    assert_eq!(ksir.header.module_id, "knot.example.multi.main");
    assert_eq!(ksir.materials.len(), 1);
    assert_eq!(ksir.symbols.len(), 1);
    assert_eq!(ksir.meanings.len(), 1);
    assert_eq!(ksir.relations.len(), 3);
    assert_eq!(ksir.functions.len(), 3);
    let names: HashSet<&str> = ksir.functions.iter().map(|f| f.name.as_str()).collect();
    assert_eq!(names, HashSet::from(["main", "base_number", "double"]));
    let harmony = artifact
        .evidence_metadata
        .harmony
        .as_ref()
        .expect("harmony evidence");
    assert!(harmony.passed);
    assert!(
        harmony
            .statuses
            .iter()
            .all(|(_, status)| *status == HarmonyStatus::Valid)
    );

    let canonical = artifact.canonical().expect("canonical module");
    // Entry module's `main` stays stable at BSIR FunctionId(0) even though
    // dependencies are merged in topological order before the entry module.
    assert_eq!(canonical.module().functions[0].name_id, "main");
    let verified = lbm_verifier::verify(&canonical, &config().policy)
        .expect("independent verifier accepts linked binary");
    let mut host = DenyAllHost;
    let outcome = Runtime::new(ExecutionConfig::default())
        .bind_policy(&config().policy)
        .run_with_inputs(&verified, &[], &mut host)
        .expect("linked binary executes");
    assert_eq!(outcome.result.outputs, vec![Value::U64(3072)]);
}

#[test]
fn multi_module_rejects_missing_cycle_traversal_and_name_mismatch() {
    let missing = assert_link_error(
        &error_fixture("missing_import.knot"),
        "K201",
        "unknown module",
    );
    assert!(missing[0].message.contains("missing_import.knot:2:8"));

    let cycle = assert_link_error(&error_fixture("cycle_a.knot"), "K201", "circular import");
    assert!(cycle[0].message.contains("cycle_b.knot:2:8"));

    let traversal = assert_link_error(&error_fixture("traversal.knot"), "K201", "invalid import");
    assert_eq!(traversal.len(), 5);
    assert!(traversal[0].message.contains("traversal.knot:2:8"));

    let mismatch = assert_link_error(
        &error_fixture("name_mismatch.knot"),
        "K201",
        "module name mismatch",
    );
    assert!(mismatch[0].message.contains("name_mismatch.knot:2:8"));
    assert_eq!(mismatch[0].related.len(), 1);
    assert_eq!(
        mismatch[0].related[0].code,
        knot_diagnostics::DiagnosticCode::K201
    );
}

#[test]
fn multi_module_rejects_duplicates_with_real_file_locations() {
    for (name, needle) in [
        ("duplicate_main.knot", "duplicate function `main`"),
        ("duplicate_module_name.knot", "duplicate module name"),
    ] {
        let path = error_fixture(name);
        let (sources, diagnostics) = match knot_compiler::load_modules_with_sources(
            &path.to_string_lossy(),
            &[],
            &knot_compiler::ModuleLimits::default(),
        ) {
            Ok(loaded) => {
                let (_, _, diagnostics) = knot_compiler::analyze_loaded(&loaded, &config());
                (loaded.sources, diagnostics)
            }
            Err((sources, error)) => (sources, error_diagnostics(&error)),
        };
        assert!(
            diagnostics
                .iter()
                .any(|d| d.code.as_str() == "K201" && d.message.contains(needle)),
            "expected `{needle}` in {diagnostics:?}"
        );
        for diagnostic in &diagnostics {
            if let Some(span) = diagnostic.span {
                let location = sources.location(span).unwrap_or_else(|| {
                    panic!("span must resolve to a real source file: {diagnostic}")
                });
                assert!(location.contains(".knot:"), "{location}");
                assert!(!location.contains("<input>"), "{location}");
            }
        }
    }
}

#[test]
fn multi_module_deterministic_rebuild_and_dependency_hash_propagation() {
    let work = std::env::temp_dir().join(format!("knot-suite-multi-{}", std::process::id()));
    let _ = fs::remove_dir_all(&work);
    fs::create_dir_all(&work).expect("create work dir");
    for name in ["base.knot", "helper.knot", "main.knot"] {
        let content = fs::read_to_string(knot_fixture("multi").join(name)).expect("fixture");
        fs::write(work.join(name), content).expect("copy fixture");
    }
    let entry = work.join("main.knot").to_string_lossy().into_owned();

    let first =
        knot_compiler::compile_file_with_paths(&entry, &[], &config()).expect("first linked build");
    let second = knot_compiler::compile_file_with_paths(&entry, &[], &config())
        .expect("second linked build");
    assert_eq!(first.binary, second.binary);
    assert_eq!(first.source_hash, second.source_hash);
    assert_eq!(first.ksir_hash, second.ksir_hash);
    assert_eq!(first.binary_hash, second.binary_hash);

    // Changing a transitive dependency must change the merged unit's hashes.
    let base = work.join("base.knot");
    let updated = fs::read_to_string(&base)
        .expect("base")
        .replace("return 1024;", "return 2048;");
    fs::write(&base, updated).expect("update base dependency");
    let third =
        knot_compiler::compile_file_with_paths(&entry, &[], &config()).expect("third linked build");
    assert_ne!(first.source_hash, third.source_hash);
    assert_ne!(first.ksir_hash, third.ksir_hash);
    assert_ne!(first.binary_hash, third.binary_hash);

    let canonical = third.canonical().expect("canonical module");
    let verified = lbm_verifier::verify(&canonical, &config().policy)
        .expect("independent verifier accepts updated binary");
    let mut host = DenyAllHost;
    let outcome = Runtime::new(ExecutionConfig::default())
        .bind_policy(&config().policy)
        .run_with_inputs(&verified, &[], &mut host)
        .expect("updated binary executes");
    assert_eq!(outcome.result.outputs, vec![Value::U64(6144)]);

    let _ = fs::remove_dir_all(&work);
}

#[test]
fn multi_module_module_paths_and_resource_limits_are_enforced() {
    let dir = knot_fixture("multi").to_string_lossy().into_owned();
    let loaded = knot_compiler::load_modules(
        &multi_main().to_string_lossy(),
        &[dir.clone(), dir],
        &knot_compiler::ModuleLimits::default(),
    )
    .expect("explicit module paths resolve deterministically");
    assert_eq!(
        loaded.order,
        vec!["base", "helper", "knot.example.multi.main"]
    );
    assert_eq!(loaded.sources.len(), 3);
    assert_eq!(loaded.known_modules.len(), 3);

    let entry = multi_main().to_string_lossy().into_owned();
    for (limits, code) in [
        (
            knot_compiler::ModuleLimits {
                max_modules: 2,
                ..Default::default()
            },
            "K201",
        ),
        (
            knot_compiler::ModuleLimits {
                max_depth: 1,
                ..Default::default()
            },
            "K201",
        ),
        (
            knot_compiler::ModuleLimits {
                max_total_bytes: 128,
                ..Default::default()
            },
            "K201",
        ),
    ] {
        let error = knot_compiler::load_modules(&entry, &[], &limits)
            .expect_err("resource ceiling must reject the module graph");
        assert!(
            codes(&error).contains(code),
            "expected {code} for limits {limits:?}, got: {error}"
        );
    }
}
