//! Syntax ergonomics and tree normalization (P0–P3 grammar improvements).
//!
//! Every new syntactic form normalizes to the existing AST/KSIR boundary so
//! frozen 0.1 canonical bytes and both golden-vector digests stay unchanged.
//! Note that KSIR canonical bytes encode source spans, so only the emitted
//! LBM binary is expected to be byte-identical across equivalent spellings.
#![allow(non_snake_case)]

use std::collections::HashSet;

use knot_compiler::{
    CompilationArtifact, CompilationError, CompilationStatus, CompilerConfig, compile,
    sc_policy_from,
};
use knot_diagnostics::Diagnostic;
use knot_ksir::{KsirExpr, KsirModule, KsirStmt};
use knot_lowering::TargetVersion;
use knot_parser::parse;
use knot_sema::{SemaConfig, analyze};
use knot_source::{SourceFile, SourceId};
use lbm_hash::module_hash;
use lbm_sc_core::{ScValue, encode_module, semantic_contract_hash};
use lbm_sc_runtime::{DenyAllHost, run};
use lbm_sc_verifier::verify;

const HELLO: &str = include_str!("../../fixtures/knot/hello.knot");

/// Minimal three-source header required by every compiled module.
const HEADER: &str = r#"
module "knot.syntax";
effect PURE;
material Counter { property value: u64; state Ready; effect PURE; }
symbol CountView { representation Scalar; source Counter; }
meaning Compute {
    intent "compute deterministic result";
    scope Counter;
    priority 1;
    authority Declared;
    evidence PURE;
    condition "pure state";
}
harmony material_symbol Counter -> CountView { mapping "scalar projection"; }
harmony symbol_meaning CountView -> Compute { condition "declared intent"; }
harmony material_meaning Counter -> Compute { condition "pure state"; }
"#;

fn base() -> String {
    HELLO.replace("\r\n", "\n")
}

fn cfg01() -> CompilerConfig {
    CompilerConfig::default()
}

fn cfg02() -> CompilerConfig {
    CompilerConfig {
        target: TargetVersion::Lbm02Sc,
        ..CompilerConfig::default()
    }
}

fn granted_cfg() -> CompilerConfig {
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
    let mut cfg = cfg01();
    cfg.policy.allowed_effects = lbm_core::EffectSet::FS_READ;
    cfg.policy.allowed_capabilities.push(grant);
    cfg
}

fn diagnostics(error: &CompilationError) -> Vec<Diagnostic> {
    match error {
        CompilationError::Diagnostics(items) | CompilationError::Verification(items) => {
            items.clone()
        }
        CompilationError::Encoding(item) => vec![item.clone()],
    }
}

fn codes(error: &CompilationError) -> HashSet<String> {
    diagnostics(error)
        .into_iter()
        .map(|d| d.code.as_str().to_string())
        .collect()
}

fn assert_same_binary(
    a: &knot_compiler::CompilationArtifact,
    b: &knot_compiler::CompilationArtifact,
) {
    assert_eq!(a.binary, b.binary, "canonical LBM binary diverged");
    assert_eq!(a.binary_hash, b.binary_hash, "binary_hash diverged");
    assert_eq!(a.semantic_contract_hash, b.semantic_contract_hash);
}

fn cap_call_indices(ksir: &KsirModule) -> Vec<u32> {
    fn from_expr(expr: &KsirExpr, out: &mut Vec<u32>) {
        match expr {
            KsirExpr::CapCall { index, .. } => out.push(*index),
            KsirExpr::Unary { expr, .. } => from_expr(expr, out),
            KsirExpr::Binary { lhs, rhs, .. } => {
                from_expr(lhs, out);
                from_expr(rhs, out);
            }
            KsirExpr::Hash(inner, ..) => from_expr(inner, out),
            KsirExpr::Call { args, .. } => args.iter().for_each(|a| from_expr(a, out)),
            _ => {}
        }
    }
    let mut out = Vec::new();
    for function in &ksir.functions {
        for stmt in &function.body {
            match stmt {
                KsirStmt::Let { value, .. } => from_expr(value, &mut out),
                KsirStmt::Return { value, .. } => {
                    if let Some(value) = value {
                        from_expr(value, &mut out);
                    }
                }
                KsirStmt::If {
                    condition,
                    then_body,
                    else_body,
                    ..
                } => {
                    from_expr(condition, &mut out);
                    for body in [then_body, else_body] {
                        for inner in body {
                            if let KsirStmt::Return {
                                value: Some(value), ..
                            } = inner
                            {
                                from_expr(value, &mut out);
                            }
                        }
                    }
                }
            }
        }
    }
    out
}

#[test]
fn explicit_struct_and_enum_keywords_match_legacy_type_declarations() {
    let body = r#"
fn main(p: Point, s: Status) -> u64 {
    let total: u64 = p.x + p.y;
    if case_of(s) == 1 {
        return total;
    }
    return total + payload_of(s, Status::Ok);
}
"#;
    let legacy = format!(
        "{HEADER}\ntype Point {{ property x: u64; property y: u64; }}\ntype Status = Ok(u64) | Rejected;\n{body}"
    );
    let explicit = format!(
        "{HEADER}\nstruct Point {{ property x: u64; property y: u64; }}\nenum Status = Ok(u64) | Rejected;\n{body}"
    );
    let braced = format!(
        "{HEADER}\nstruct Point {{ x: u64; y: u64; }}\nenum Status {{ Ok(u64); Rejected; }}\n{body}"
    );
    let a = compile(&legacy, &cfg02()).expect("legacy type declarations compile");
    let b = compile(&explicit, &cfg02()).expect("struct/enum declarations compile");
    let c = compile(&braced, &cfg02()).expect("braced enum declarations compile");
    // KSIR canonical bytes encode source spans, so equivalent spellings bind
    // different KSIR hashes; the generated type tables and code must match.
    let base = a.sc_module().expect("Stage A module");
    let ops = |m: &lbm_sc_core::ScModule| -> Vec<Vec<lbm_sc_core::ScOp>> {
        m.functions
            .iter()
            .flat_map(|f| {
                f.blocks
                    .iter()
                    .map(|b| b.instructions.iter().map(|i| i.op).collect::<Vec<_>>())
            })
            .collect()
    };
    for other in [&b, &c] {
        let module = other.sc_module().expect("Stage A module");
        assert_eq!(base.type_table, module.type_table);
        assert_eq!(base.constant_pool, module.constant_pool);
        assert_eq!(base.functions.len(), module.functions.len());
        assert_eq!(ops(base), ops(module), "generated opcode sequence diverged");
    }

    // Explicit keywords enforce their own shape.
    let bad_struct = explicit.replace(
        "struct Point { property x: u64; property y: u64; }",
        "struct Point { Only(u64); }",
    );
    let bad_enum = explicit.replace(
        "enum Status = Ok(u64) | Rejected;",
        "enum Status { property x: u64; }",
    );
    assert!(
        diagnostics(&compile(&bad_struct, &cfg02()).expect_err("struct must not contain variants"))
            .iter()
            .any(|d| d.message.contains("expected struct field"))
    );
    assert!(
        diagnostics(&compile(&bad_enum, &cfg02()).expect_err("enum must not contain fields"))
            .iter()
            .any(|d| d.message.contains("expected enum variant"))
    );
}

#[test]
fn generic_type_arguments_normalize_builtins_and_reject_applied_types() {
    let builtins = format!(
        "{HEADER}\ntype Point {{ property x: u64; }}\n\
fn main(o: Option<u64>, r: Result<u64, bytes>, p: Point, t: (u64, bool), a: [u64; 2]) -> u64 {{\n\
    let base: u64 = a[0] + a[1];\n\
    if case_of(o) == 1 {{ return base; }}\n\
    if case_of(r) == 1 {{ return base + 1; }}\n\
    return base + p.x + t.0;\n\
}}\n"
    );
    compile(&builtins, &cfg02()).expect("Option/Result/tuple/array type arguments compile");

    let applied = format!("{HEADER}\nfn main(v: Box<u64>) -> u64 {{ return 0; }}\n");
    let err = compile(&applied, &cfg02()).expect_err("generic application must be rejected");
    assert!(codes(&err).contains("K301"));
    assert!(diagnostics(&err).iter().any(|d| {
        d.message
            .contains("generic type `Box<...>` is not supported")
    }));

    let bad_option = format!("{HEADER}\nfn main(o: Option<u64, bool>) -> u64 {{ return 0; }}\n");
    let err = compile(&bad_option, &cfg02()).expect_err("Option arity must be checked");
    assert!(diagnostics(&err).iter().any(|d| {
        d.message
            .contains("`Option` expects exactly 1 type argument")
    }));
}

#[test]
fn ast_preserves_gt_and_ksir_matches_flipped_lt() {
    let lt_src = base();
    let gt_src = lt_src.replace(
        "if b < 4096 {\n        return b * a;\n    } else {\n        return b + a;\n    }",
        "if 4096 > b {\n        return b * a;\n    } else {\n        return b + a;\n    }",
    );
    assert!(gt_src.contains("4096 > b"));
    let gt = compile(&gt_src, &cfg01()).expect(">` compiles");
    let lt = compile(&lt_src, &cfg01()).expect("`<` compiles");
    assert_same_binary(&gt, &lt);
}

#[test]
fn else_if_sugar_matches_nested_else_blocks() {
    let sugar = base().replace(
        "    if b < 4096 {\n        return b * a;\n    } else {\n        return b + a;\n    }",
        "    if b < 4096 {\n        return b * a;\n    } else if b == 4096 {\n        return b;\n    } else {\n        return b + a;\n    }",
    );
    let nested = base().replace(
        "    if b < 4096 {\n        return b * a;\n    } else {\n        return b + a;\n    }",
        "    if b < 4096 {\n        return b * a;\n    } else {\n        if b == 4096 {\n            return b;\n        } else {\n            return b + a;\n        }\n    }",
    );
    let a = compile(&sugar, &cfg01()).expect("else if compiles");
    let b = compile(&nested, &cfg01()).expect("nested else compiles");
    assert_same_binary(&a, &b);
}

#[test]
fn symbolic_capability_id_operation_and_index_are_hash_identical() {
    let header = "effect FS_READ;\ncapability \"cap-read\" FILE_READ \"example.txt\" quota 1;";
    let by_index = base().replacen("effect PURE;", header, 1).replace(
        "    let a: u64 = 1024;",
        "    let data = cap(0, b\"request\");\n    let a: u64 = 1024;",
    );
    let by_id = by_index.replace("cap(0, b\"request\")", "cap(\"cap-read\", b\"request\")");
    let by_operation = by_index.replace("cap(0, b\"request\")", "cap(FILE_READ, b\"request\")");
    let cfg = granted_cfg();
    let a = compile(&by_index, &cfg).expect("index capability compiles");
    let b = compile(&by_id, &cfg).expect("quoted capability id compiles");
    let c = compile(&by_operation, &cfg).expect("capability operation compiles");
    assert_same_binary(&a, &b);
    assert_same_binary(&a, &c);
}

#[test]
fn symbolic_capability_rejects_missing_and_ambiguous_targets() {
    let make = |cap: &str| {
        base()
            .replacen(
                "effect PURE;",
                "effect FS_READ;\ncapability \"cap-read\" FILE_READ \"a.txt\";\ncapability \"cap-other\" FILE_READ \"b.txt\";",
                1,
            )
            .replace("    let a: u64 = 1024;", &format!("    let data = {cap};\n    let a: u64 = 1024;"))
    };
    let unknown_id = compile(&make("cap(\"missing\", b\"x\")"), &cfg01())
        .expect_err("unknown capability id must fail closed");
    assert!(codes(&unknown_id).contains("K201"));
    assert!(
        diagnostics(&unknown_id)
            .iter()
            .any(|d| d.message.contains("undeclared capability id `missing`"))
    );

    let unknown_op = compile(&make("cap(NETWORK_WRITE, b\"x\")"), &cfg01())
        .expect_err("unknown capability operation must fail closed");
    assert!(codes(&unknown_op).contains("K201"));
    assert!(
        diagnostics(&unknown_op)
            .iter()
            .any(|d| d.message.contains("undeclared capability operation"))
    );

    let ambiguous = compile(&make("cap(FILE_READ, b\"x\")"), &cfg01())
        .expect_err("ambiguous capability operation must fail closed");
    assert!(codes(&ambiguous).contains("K201"));
    assert!(
        diagnostics(&ambiguous)
            .iter()
            .any(|d| d.message.contains("ambiguous capability operation"))
    );
}

#[test]
fn symbolic_capability_binding_survives_declaration_reordering() {
    let make = |decls: &str| {
        base().replacen("effect PURE;", decls, 1).replace(
            "    let a: u64 = 1024;",
            "    let data = cap(\"cap-read\", b\"request\");\n    let a: u64 = 1024;",
        )
    };
    let order_a = "effect FS_READ;\neffect FS_WRITE;\ncapability \"cap-read\" FILE_READ \"a.txt\";\ncapability \"cap-write\" FILE_WRITE \"b.txt\";";
    let order_b = "effect FS_READ;\neffect FS_WRITE;\ncapability \"cap-write\" FILE_WRITE \"b.txt\";\ncapability \"cap-read\" FILE_READ \"a.txt\";";
    let mut cfg = granted_cfg();
    cfg.policy.allowed_effects = lbm_core::EffectSet::FS_READ | lbm_core::EffectSet::FS_WRITE;
    cfg.policy
        .allowed_capabilities
        .push(lbm_ir::CapabilityGrant {
            capability_id: "*".into(),
            resource_id: "*".into(),
            operation: "FILE_WRITE".into(),
            scope: "*".into(),
            quota: 0,
            expiry: 0,
            delegation_policy: 1,
            revocation_id: String::new(),
        });
    let a = compile(&make(order_a), &cfg).expect("order A compiles");
    let b = compile(&make(order_b), &cfg).expect("order B compiles");
    let ksir_a = a.ksir.expect("ksir A");
    let ksir_b = b.ksir.expect("ksir B");
    assert_ne!(ksir_a.capabilities[0].id, ksir_b.capabilities[0].id);
    for ksir in [&ksir_a, &ksir_b] {
        let indices = cap_call_indices(ksir);
        assert_eq!(indices.len(), 1);
        assert_eq!(ksir.capabilities[indices[0] as usize].id, "cap-read");
        assert_eq!(
            ksir.capabilities[indices[0] as usize].operation,
            "FILE_READ"
        );
    }
}

#[test]
fn documentation_comments_do_not_affect_canonical_binary() {
    let plain = base();
    let documented = format!("//! module-level doc\n/// function-level doc\n{plain}");
    let a = compile(&plain, &cfg01()).expect("plain compiles");
    let b = compile(&documented, &cfg01()).expect("documented compiles");
    assert_same_binary(&a, &b);
}

/// `module_hash` and `semantic_contract_hash` bind `SHA-256(source)` and source
/// spans, so two different source spellings cannot share raw hashes. This
/// helper clears those source-bound fields to compare the compiled semantic
/// contract, generated ops and canonical module bytes modulo spelling.
fn normalized_hash_basis(artifact: &CompilationArtifact) -> ([u8; 32], [u8; 32]) {
    let mut module = artifact.sc_module().expect("Stage A module").clone();
    module.header.source_hash = [0; 32];
    module.contract.ksir_hash = [0; 32];
    for relation in &mut module.contract.harmony_relations {
        relation.span = None;
    }
    for constraint in &mut module.contract.harmony_constraints {
        constraint.span = None;
    }
    module
        .contract
        .provenance
        .retain(|p| !p.origin.starts_with("ksir_hash="));
    for provenance in &mut module.contract.provenance {
        provenance.span = None;
    }
    for function in &mut module.functions {
        for block in &mut function.blocks {
            for instr in &mut block.instructions {
                instr.span = None;
            }
        }
    }
    module.evidence_binding =
        lbm_sc_core::compute_evidence_binding(&module).expect("recompute normalized binding");
    let binary = encode_module(&module).expect("normalized module encodes");
    let contract_hash = semantic_contract_hash(&module.contract).expect("contract hash");
    (module_hash(&binary).0, contract_hash)
}

fn stage_a_evidence(source: &str, inputs: &[ScValue]) -> ([u8; 32], Vec<ScValue>) {
    let artifact = compile(source, &cfg02()).expect("Stage A source compiles");
    assert_eq!(artifact.status, CompilationStatus::Success);
    let verified = verify(&artifact.binary, &sc_policy_from(&cfg02().policy))
        .expect("independent verifier accepts");
    let outcome = run(&verified, inputs, &mut DenyAllHost, [0; 32]);
    (outcome.evidence.outputs_digest, outcome.result.outputs)
}

fn sc_ops(artifact: &CompilationArtifact) -> Vec<Vec<lbm_sc_core::ScOp>> {
    artifact
        .sc_module()
        .expect("Stage A module")
        .functions
        .iter()
        .flat_map(|f| {
            f.blocks
                .iter()
                .map(|b| b.instructions.iter().map(|i| i.op).collect::<Vec<_>>())
        })
        .collect()
}

#[test]
fn match_normalizes_to_let_and_if_chain_in_ksir() {
    let source = format!(
        "{HEADER}\nenum Status = Ok(u64) | Rejected;\n\
         fn main(s: Status) -> u64 {{\n\
             match s {{\n\
                 Status::Ok(v) => v + 1,\n\
                 Status::Rejected => 7,\n\
             }}\n\
         }}\n"
    );
    let parsed = parse(&SourceFile::new(SourceId(3), "match.knot", &source));
    assert!(parsed.diagnostics.is_empty(), "{:?}", parsed.diagnostics);
    let module = parsed.module.expect("module");
    let debug = format!("{:?}", module);
    assert!(debug.contains("Match {"), "expected AST match statement");
    assert!(
        debug.contains("Enum(\"Status\", \"Ok\", Some(\"v\"))"),
        "expected payload binding pattern"
    );
    assert!(
        debug.contains("Enum(\"Status\", \"Rejected\", None)"),
        "expected plain variant pattern"
    );

    let outcome = analyze(
        &module,
        &SemaConfig {
            source_hash: "0".repeat(64),
            target_abi: 2,
        },
    );
    assert!(outcome.diagnostics.is_empty(), "{:?}", outcome.diagnostics);
    let ksir = outcome.ksir.expect("ksir");
    let body = &ksir.functions[0].body;
    let KsirStmt::Let { name, .. } = &body[0] else {
        panic!("expected temporary let binding");
    };
    assert_eq!(name, "__match_tmp_0");
    let KsirStmt::If {
        condition,
        then_body,
        else_body,
        ..
    } = &body[1]
    else {
        panic!("expected normalized if chain");
    };
    let KsirExpr::Binary { lhs, rhs, .. } = condition else {
        panic!("expected case comparison");
    };
    assert!(matches!(lhs.as_ref(), KsirExpr::EnumCase(_, _, _)));
    assert!(matches!(rhs.as_ref(), KsirExpr::Int(0, _, _)));
    let KsirStmt::Let { value, .. } = &then_body[0] else {
        panic!("expected payload binding let");
    };
    assert!(matches!(value, KsirExpr::EnumPayload(..)));
    assert!(matches!(then_body[1], KsirStmt::Return { .. }));
    assert!(matches!(else_body[0], KsirStmt::Return { .. }));
}

const MATCH_DECLS: &str = "enum Status = Ok(u64) | Rejected;\n";

const MATCH_SUGAR: &str = r#"
fn f_status(s: Status) -> u64 {
    match s {
        Status::Ok(v) => v + 1,
        Status::Rejected => 7,
    }
}
fn f_option(o: Option<u64>) -> u64 {
    match o {
        Option::Some(x) => x,
        _ => 0,
    }
}
fn f_result(r: Result<u64, u64>) -> u64 {
    match r {
        Result::Ok(v) => v,
        Result::Err(_) => 0,
    }
}
fn main(s: Status, o: Option<u64>, r: Result<u64, u64>) -> u64 {
    return f_status(s) + f_option(o) + f_result(r);
}
"#;

const MATCH_MANUAL: &str = r#"
fn f_status(s: Status) -> u64 {
    let __match_tmp_0 = s;
    if case_of(__match_tmp_0) == 0 {
        let v = payload_of(__match_tmp_0, Status::Ok);
        return v + 1;
    } else {
        return 7;
    }
}
fn f_option(o: Option<u64>) -> u64 {
    let __match_tmp_0 = o;
    if case_of(__match_tmp_0) == 1 {
        let x = payload_of(__match_tmp_0, Option::Some);
        return x;
    } else {
        return 0;
    }
}
fn f_result(r: Result<u64, u64>) -> u64 {
    let __match_tmp_0 = r;
    if case_of(__match_tmp_0) == 0 {
        let v = payload_of(__match_tmp_0, Result::Ok);
        return v;
    } else {
        return 0;
    }
}
fn main(s: Status, o: Option<u64>, r: Result<u64, u64>) -> u64 {
    return f_status(s) + f_option(o) + f_result(r);
}
"#;

fn enum_type_index(module: &lbm_sc_core::ScModule, prefix: &str) -> u32 {
    module
        .type_table
        .iter()
        .position(|descriptor| {
            matches!(descriptor, lbm_sc_core::TypeDescriptor::Enum { name, .. } if name.starts_with(prefix))
        })
        .unwrap_or_else(|| panic!("enum descriptor starting with `{prefix}`"))
        .try_into()
        .expect("enum index fits u32")
}

#[test]
fn match_enum_option_result_and_wildcard_match_handwritten_case_of_payload_of() {
    let match_src = format!("{HEADER}\n{MATCH_DECLS}{MATCH_SUGAR}");
    let manual_src = format!("{HEADER}\n{MATCH_DECLS}{MATCH_MANUAL}");
    let sugar = compile(&match_src, &cfg02()).expect("match source compiles");
    let manual = compile(&manual_src, &cfg02()).expect("handwritten source compiles");
    assert_eq!(sugar.status, CompilationStatus::Success);
    assert_eq!(manual.status, CompilationStatus::Success);
    assert_eq!(
        sc_ops(&sugar),
        sc_ops(&manual),
        "generated opcode sequence diverged"
    );
    assert_eq!(
        normalized_hash_basis(&sugar),
        normalized_hash_basis(&manual),
        "source-independent module_hash / semantic_contract_hash diverged"
    );
    let module = sugar.sc_module().expect("Stage A module");
    let status = enum_type_index(module, "Status");
    let option = enum_type_index(module, "Option_");
    let result = enum_type_index(module, "Result_");
    let inputs = [
        vec![
            ScValue::Enum(status, 0, Some(Box::new(ScValue::U64(5)))),
            ScValue::Enum(option, 1, Some(Box::new(ScValue::U64(3)))),
            ScValue::Enum(result, 0, Some(Box::new(ScValue::U64(4)))),
        ],
        vec![
            ScValue::Enum(status, 1, None),
            ScValue::Enum(option, 0, None),
            ScValue::Enum(result, 1, Some(Box::new(ScValue::U64(9)))),
        ],
    ];
    for input in &inputs {
        assert_eq!(
            stage_a_evidence(&match_src, input),
            stage_a_evidence(&manual_src, input),
            "outputs_digest / outputs diverged for {input:?}"
        );
    }
}

#[test]
fn match_rejects_incomplete_unknown_duplicate_and_non_enum_cases() {
    let check = |body: &str| -> (HashSet<String>, Vec<Diagnostic>) {
        let src =
            format!("{HEADER}\n{MATCH_DECLS}fn main(s: Status, x: u64) -> u64 {{\n{body}\n}}\n");
        match compile(&src, &cfg02()) {
            Ok(_) => (HashSet::new(), Vec::new()),
            Err(error) => (codes(&error), diagnostics(&error)),
        }
    };
    let (missing_codes, missing_diags) = check("match s { Status::Ok(v) => v, }");
    assert!(missing_codes.contains("K301"), "{missing_codes:?}");
    assert!(
        missing_diags
            .iter()
            .any(|d| d.message.contains("non-exhaustive") && d.message.contains("Rejected")),
        "{missing_diags:?}"
    );

    let (unknown_codes, unknown_diags) = check("match s { Status::Missing => 1, _ => 0 }");
    assert!(unknown_codes.contains("K201"), "{unknown_codes:?}");
    assert!(
        unknown_diags
            .iter()
            .any(|d| d.message.contains("unknown variant `Status::Missing`")),
        "{unknown_diags:?}"
    );

    let (wrong_enum_codes, wrong_enum_diags) = check("match s { Option::Some(v) => v, _ => 0 }");
    assert!(wrong_enum_codes.contains("K201"), "{wrong_enum_codes:?}");
    assert!(
        wrong_enum_diags
            .iter()
            .any(|d| d.message.contains("unknown enum `Option`")),
        "{wrong_enum_diags:?}"
    );

    let (dup_codes, dup_diags) =
        check("match s { Status::Ok(v) => v, Status::Ok(_) => 1, _ => 0 }");
    assert!(dup_codes.contains("K201"), "{dup_codes:?}");
    assert!(
        dup_diags
            .iter()
            .any(|d| d.message.contains("duplicate `match` arm")),
        "{dup_diags:?}"
    );

    let (non_enum_codes, non_enum_diags) = check("match x { Status::Ok(v) => v, _ => 0 }");
    assert!(non_enum_codes.contains("K301"), "{non_enum_codes:?}");
    assert!(
        non_enum_diags
            .iter()
            .any(|d| d.message.contains("must be an enum, `Option` or `Result`")),
        "{non_enum_diags:?}"
    );

    let (after_codes, after_diags) = check("match s { _ => 0, Status::Rejected => 1 }");
    assert!(after_codes.contains("K201"), "{after_codes:?}");
    assert!(
        after_diags
            .iter()
            .any(|d| d.message.contains("unreachable arm after `_`")),
        "{after_diags:?}"
    );

    let (double_codes, double_diags) = check("match s { _ => 0, _ => 1 }");
    assert!(double_codes.contains("K201"), "{double_codes:?}");
    assert!(
        double_diags
            .iter()
            .any(|d| d.message.contains("duplicate `_` wildcard arm")),
        "{double_diags:?}"
    );

    let (payload_codes, payload_diags) =
        check("match s { Status::Ok(v) => v, Status::Rejected(bad) => 1 }");
    assert!(payload_codes.contains("K301"), "{payload_codes:?}");
    assert!(
        payload_diags
            .iter()
            .any(|d| d.message.contains("has no payload for binding `bad`")),
        "{payload_diags:?}"
    );
}

#[test]
fn match_under_01_preserves_adr_034_boundary_and_soft_identifier() {
    let src = format!(
        "{HEADER}\n{MATCH_DECLS}fn main(s: Status) -> u64 {{\n    match s {{ Status::Ok(v) => v, Status::Rejected => 7 }}\n}}\n"
    );
    let err = compile(&src, &cfg01()).expect_err("0.1 must reject enum match");
    assert!(codes(&err).contains("K301"), "{:?}", codes(&err));
    assert!(
        diagnostics(&err)
            .iter()
            .any(|d| d.message.contains("ADR-034") || d.message.contains("non-executable")),
        "{:?}",
        diagnostics(&err)
    );

    let soft_ident =
        format!("{HEADER}\nfn main() -> u64 {{\n    let match = 1;\n    return match;\n}}\n");
    let artifact = compile(&soft_ident, &cfg01()).expect("`match` remains a valid identifier");
    assert_eq!(artifact.status, CompilationStatus::Success);
}

#[test]
fn visibility_export_table_is_deterministic_and_link_metadata_only() {
    let root = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../fixtures/knot-sc/visibility/main.knot")
        .canonicalize()
        .expect("visibility fixture");
    let src = root.to_string_lossy().into_owned();
    let first = knot_compiler::load_modules_with_sources(
        &src,
        &[],
        &knot_compiler::ModuleLimits::default(),
    )
    .expect("load visibility fixture");
    let second = knot_compiler::load_modules_with_sources(
        &src,
        &[],
        &knot_compiler::ModuleLimits::default(),
    )
    .expect("reload visibility fixture");
    assert_eq!(first.source_hash, second.source_hash);
    assert_eq!(first.export_table, second.export_table);
    assert_eq!(first.order, vec!["lib", "visibility.main"]);
    assert!(!first.export_table.is_empty());

    let point = first
        .export_table
        .get("PublicPoint")
        .expect("pub struct entry");
    assert_eq!(point.kind, knot_compiler::ExportKind::Type);
    assert_eq!(point.visibility, knot_compiler::Visibility::Pub);
    assert_eq!(point.owner_module, "lib");
    assert_eq!(first.export_table.owner_of(point.span), Some("lib"));

    let helper = first
        .export_table
        .get("private_helper")
        .expect("private fn entry");
    assert_eq!(helper.kind, knot_compiler::ExportKind::Function);
    assert_eq!(helper.visibility, knot_compiler::Visibility::Private);
    assert_eq!(helper.owner_module, "lib");

    let unannotated = first
        .export_table
        .get("unannotated_helper")
        .expect("inherited fn entry");
    assert_eq!(unannotated.visibility, knot_compiler::Visibility::Inherited);

    let entry = first.export_table.get("main").expect("entry function");
    assert_eq!(
        first.export_table.owner_of(entry.span),
        Some("visibility.main")
    );

    let artifact = knot_compiler::compile_loaded(&first, &cfg02())
        .expect("default mode compiles annotated fixture");
    assert_eq!(artifact.status, CompilationStatus::Success);
    let mut strict = first;
    strict.require_pub = true;
    let strict_artifact = knot_compiler::compile_loaded(&strict, &cfg02())
        .expect("strict mode compiles fixture with only pub cross-module refs");
    assert_eq!(strict_artifact.binary, artifact.binary);
}

#[test]
fn visibility_private_and_require_pub_gates_preserve_duplicate_rejection() {
    let dir = std::env::temp_dir().join(format!("knot-visibility-suite-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("create dir");
    let lib = "fn plain(a: u64) -> u64 { return a + 1; }\nprivate fn secret(a: u64) -> u64 { return a + 2; }\n";
    let main =
        format!("{HEADER}\nimport \"lib\";\nfn main() -> u64 {{\n    return plain(1);\n}}\n");
    std::fs::write(
        dir.join("lib.knot"),
        format!("module \"lib\";\neffect PURE;\n{lib}"),
    )
    .expect("write lib");
    std::fs::write(dir.join("main.knot"), &main).expect("write main");
    let entry = dir.join("main.knot").to_string_lossy().into_owned();
    let loaded = knot_compiler::load_modules_with_sources(
        &entry,
        &[],
        &knot_compiler::ModuleLimits::default(),
    )
    .expect("load");
    assert!(knot_compiler::compile_loaded(&loaded, &cfg01()).is_ok());
    let mut strict = loaded.clone();
    strict.require_pub = true;
    let error = knot_compiler::compile_loaded(&strict, &cfg01())
        .expect_err("--require-pub rejects unannotated cross-module call");
    let messages: Vec<String> = match &error {
        CompilationError::Diagnostics(diags) => diags.iter().map(|d| d.message.clone()).collect(),
        other => panic!("unexpected error: {other}"),
    };
    assert!(
        messages
            .iter()
            .any(|m| m.contains("requires an explicit `pub`")),
        "{messages:?}"
    );

    std::fs::write(
        dir.join("main.knot"),
        format!("{HEADER}\nimport \"lib\";\nfn main() -> u64 {{\n    return secret(1);\n}}\n"),
    )
    .expect("rewrite main");
    let loaded = knot_compiler::load_modules_with_sources(
        &entry,
        &[],
        &knot_compiler::ModuleLimits::default(),
    )
    .expect("reload");
    let error = knot_compiler::compile_loaded(&loaded, &cfg01())
        .expect_err("private cross-module call rejected by default");
    let messages: Vec<String> = match &error {
        CompilationError::Diagnostics(diags) => diags.iter().map(|d| d.message.clone()).collect(),
        other => panic!("unexpected error: {other}"),
    };
    assert!(
        messages.iter().any(|m| m.contains("is `private`")),
        "{messages:?}"
    );

    // ADR-036 D4: duplicate declarations are still rejected with existing K201 text.
    std::fs::write(
        dir.join("lib.knot"),
        "module \"lib\";\neffect PURE;\npub fn dup() -> u64 { return 1; }\n",
    )
    .expect("rewrite lib");
    std::fs::write(
        dir.join("main.knot"),
        format!("{HEADER}\nimport \"lib\";\nfn dup() -> u64 {{ return 2; }}\nfn main() -> u64 {{ return dup(); }}\n"),
    )
    .expect("rewrite main with duplicate");
    let loaded = knot_compiler::load_modules_with_sources(
        &entry,
        &[],
        &knot_compiler::ModuleLimits::default(),
    )
    .expect("reload duplicate");
    let error = knot_compiler::compile_loaded(&loaded, &cfg01())
        .expect_err("duplicate function still rejected");
    let messages: Vec<String> = match &error {
        CompilationError::Diagnostics(diags) => diags.iter().map(|d| d.message.clone()).collect(),
        other => panic!("unexpected error: {other}"),
    };
    assert!(
        messages
            .iter()
            .any(|m| m.contains("duplicate function `dup`")),
        "{messages:?}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

const ENHANCED_MATCH_SUGAR: &str = r#"
fn main(x: u64) -> u64 {
    match x {
        0 => 10,
        1..=3 => 20,
        4..9 => 30,
        _ => 40,
    }
}
"#;

const ENHANCED_MATCH_MANUAL: &str = r#"
fn main(x: u64) -> u64 {
    let __match_tmp_0 = x;
    if __match_tmp_0 == 0 {
        return 10;
    } else {
        if __match_tmp_0 >= 1 && __match_tmp_0 <= 3 {
            return 20;
        } else {
            if __match_tmp_0 >= 4 && __match_tmp_0 < 9 {
                return 30;
            } else {
                return 40;
            }
        }
    }
}
"#;

#[test]
fn enhanced_match_literal_and_range_normalize_to_handwritten_if_chain() {
    let sugar = format!("{HEADER}{ENHANCED_MATCH_SUGAR}");
    let manual = format!("{HEADER}{ENHANCED_MATCH_MANUAL}");
    let parsed = parse(&SourceFile::new(SourceId(9), "match.knot", &sugar));
    assert!(parsed.diagnostics.is_empty(), "{:?}", parsed.diagnostics);
    let module = parsed.module.expect("module");
    let debug = format!("{:?}", module);
    assert!(debug.contains("Literal(Int(0))"), "{debug}");
    assert!(
        debug.contains("Range { lo: 1, hi: 3, inclusive: true }"),
        "{debug}"
    );
    assert!(
        debug.contains("Range { lo: 4, hi: 9, inclusive: false }"),
        "{debug}"
    );

    let outcome = analyze(
        &module,
        &SemaConfig {
            source_hash: "0".repeat(64),
            target_abi: 2,
        },
    );
    assert!(outcome.diagnostics.is_empty(), "{:?}", outcome.diagnostics);
    let ksir = outcome.ksir.expect("ksir");
    assert!(matches!(ksir.functions[0].body[0], KsirStmt::Let { .. }));
    assert!(matches!(ksir.functions[0].body[1], KsirStmt::If { .. }));

    for config in [cfg01(), cfg02()] {
        let a = compile(&sugar, &config).expect("sugar compiles on both targets");
        let b = compile(&manual, &config).expect("manual compiles on both targets");
        assert_eq!(a.status, CompilationStatus::Success);
        assert_eq!(b.status, CompilationStatus::Success);
        if config.target == TargetVersion::Lbm02Sc {
            assert_eq!(sc_ops(&a), sc_ops(&b), "generated ScOp sequence diverged");
            assert_eq!(normalized_hash_basis(&a), normalized_hash_basis(&b));
        } else {
            assert_same_binary(&a, &b);
        }
        let inputs = [
            vec![ScValue::U64(0)],
            vec![ScValue::U64(2)],
            vec![ScValue::U64(4)],
            vec![ScValue::U64(9)],
        ];
        for input in &inputs {
            if config.target == TargetVersion::Lbm02Sc {
                assert_eq!(
                    stage_a_evidence(&sugar, input),
                    stage_a_evidence(&manual, input)
                );
            }
        }
    }
}

#[test]
fn enhanced_match_guards_and_block_arms_normalize_and_evaluate() {
    let sugar = format!(
        "{HEADER}{MATCH_DECLS}fn main(o: Option<u64>, x: u64) -> u64 {{\n\
         match o {{\n\
             Option::Some(v) if v > 10 => {{\n\
                 let bonus = v + 1;\n\
                 match x {{ 0 => bonus, _ => bonus + x }}\n\
             }}\n\
             Option::Some(v) => v,\n\
             _ if x >= 5 => {{ if x < 9 {{ return x; }} else {{ return 9; }} }}\n\
             _ => 0,\n\
         }}\n}}\n"
    );
    let manual = format!(
        "{HEADER}{MATCH_DECLS}fn main(o: Option<u64>, x: u64) -> u64 {{\n\
         let __match_tmp_0 = o;\n\
         if case_of(__match_tmp_0) == 1 && 10 < payload_of(__match_tmp_0, Option::Some) {{\n\
             let v = payload_of(__match_tmp_0, Option::Some);\n\
             let bonus = v + 1;\n\
             match x {{ 0 => bonus, _ => bonus + x }}\n\
         }} else {{\n\
             if case_of(__match_tmp_0) == 1 {{\n\
                 let v = payload_of(__match_tmp_0, Option::Some);\n\
                 return v;\n\
             }} else {{\n\
                 if x >= 5 {{\n\
                     if x < 9 {{ return x; }} else {{ return 9; }}\n\
                 }} else {{\n\
                     return 0;\n\
                 }}\n\
             }}\n\
         }}\n}}\n"
    );
    let a = compile(&sugar, &cfg02()).expect("guarded/block sugar compiles");
    let b = compile(&manual, &cfg02()).expect("handwritten equivalent compiles");
    assert_eq!(a.status, CompilationStatus::Success);
    assert_eq!(
        sc_ops(&a),
        sc_ops(&b),
        "guarded/block normalization diverged"
    );
    assert_eq!(normalized_hash_basis(&a), normalized_hash_basis(&b));

    let option = a
        .sc_module()
        .and_then(|module| module.type_table.iter().position(|descriptor| {
            matches!(descriptor, lbm_sc_core::TypeDescriptor::Enum { name, .. } if name.starts_with("Option_"))
        }))
        .expect("Option descriptor")
        as u32;
    for input in [
        vec![
            ScValue::Enum(option, 1, Some(Box::new(ScValue::U64(12)))),
            ScValue::U64(0),
        ],
        vec![
            ScValue::Enum(option, 1, Some(Box::new(ScValue::U64(12)))),
            ScValue::U64(3),
        ],
        vec![
            ScValue::Enum(option, 1, Some(Box::new(ScValue::U64(4)))),
            ScValue::U64(0),
        ],
        vec![ScValue::Enum(option, 0, None), ScValue::U64(7)],
        vec![ScValue::Enum(option, 0, None), ScValue::U64(9)],
        vec![ScValue::Enum(option, 0, None), ScValue::U64(2)],
    ] {
        assert_eq!(
            stage_a_evidence(&sugar, &input),
            stage_a_evidence(&manual, &input),
            "divergence for {input:?}"
        );
    }
}

#[test]
fn enhanced_match_rejects_type_bounds_exhaustiveness_guards_and_blocks() {
    let check = |body: &str| -> (HashSet<String>, Vec<Diagnostic>) {
        let src = format!(
            "{HEADER}{MATCH_DECLS}fn main(s: Status, x: u64, f: bool) -> u64 {{\n{body}\n}}\n"
        );
        match compile(&src, &cfg02()) {
            Ok(_) => (HashSet::new(), Vec::new()),
            Err(error) => (codes(&error), diagnostics(&error)),
        }
    };
    let cases: &[(&str, &str)] = &[
        ("match f { 0 => 1, _ => 0 }", "K301"),
        ("match x { 0 => 1, true => 2, _ => 0 }", "K301"),
        ("match x { 5..=3 => 1, _ => 0 }", "K301"),
        ("match x { 0 => 1, 1..=3 => 2 }", "K301 non-exhaustive"),
        ("match x { 0 => 1, 0 => 2, _ => 0 }", "K201"),
        ("match x { 0..=5 => 1, 3..=9 => 2, _ => 0 }", "K201"),
        ("match x { 1..3 => 1, 1..3 => 2, _ => 0 }", "K201"),
        ("match x { _ => 0, 1 => 1 }", "K201"),
        ("match x { _ => 0, _ => 1 }", "K201"),
        ("match f { true => 1, true => 2, _ => 0 }", "K201"),
        ("match x { 0 if x => 1, _ => 0 }", "K301"),
        ("match x { 0 => { let y = x; } _ => 0 }", "K301"),
        (
            "match s { Status::Ok(v) if v > 10 => v }",
            "K301 non-exhaustive",
        ),
        (
            "match s { Status::Ok(v) if v > 10 => v, Status::Rejected => 0 }",
            "K301 non-exhaustive",
        ),
    ];
    for (body, expectation) in cases {
        let (found, diags) = check(body);
        let (code, needle) = expectation.split_once(' ').unwrap_or((expectation, ""));
        assert!(found.contains(code), "{body} => {found:?} ({diags:?})");
        if !needle.is_empty() {
            assert!(
                diags.iter().any(|d| d.message.contains(needle)),
                "{body} => {diags:?} missing `{needle}`"
            );
        }
    }
}

#[test]
fn enhanced_match_under_01_preserves_adr_034_boundary() {
    let scalar = format!("{HEADER}{ENHANCED_MATCH_SUGAR}");
    let manual = format!("{HEADER}{ENHANCED_MATCH_MANUAL}");
    assert_same_binary(
        &compile(&scalar, &cfg01()).expect("scalar match compiles under 0.1"),
        &compile(&manual, &cfg01()).expect("manual compiles under 0.1"),
    );

    let structured = format!(
        "{HEADER}{MATCH_DECLS}fn main(s: Status) -> u64 {{\n\
         match s {{ Status::Ok(v) if v > 1 => {{ return v; }} _ => 0 }}\n}}\n"
    );
    let error =
        compile(&structured, &cfg01()).expect_err("structured match stays DEFERRED under 0.1");
    assert!(codes(&error).contains("K301"), "{:?}", codes(&error));
    assert!(
        diagnostics(&error)
            .iter()
            .any(|d| d.message.contains("ADR-034") || d.message.contains("non-executable")),
        "{:?}",
        diagnostics(&error)
    );
}

const BLOCK_DECLS: &str = "type Point { property x: u64; property y: u64; }\n\
fn helper(v: u64) -> u64 { return v + 1; }\n";

const BLOCK_SUGAR: &str = r#"
fn main(a: u64, b: u64) -> u64 {
    let v: u64 = { let y = a * 2; let (p, q) = (y, b); p + q };
    let Point { x, y: renamed } = Point { x: v, y: b };
    return helper({ let z = renamed + x; z }) + { let t = a; t } + v;
}
"#;

const BLOCK_MANUAL: &str = r#"
fn main(a: u64, b: u64) -> u64 {
    let y = a * 2;
    let __destructure_tmp_0 = (y, b);
    let p = __destructure_tmp_0.0;
    let q = __destructure_tmp_0.1;
    let v: u64 = p + q;
    let __destructure_tmp_1 = Point { x: v, y: b };
    let x = __destructure_tmp_1.x;
    let renamed = __destructure_tmp_1.y;
    let z = renamed + x;
    let t = a;
    return helper(z) + t + v;
}
"#;

#[test]
fn block_expressions_and_destructuring_normalize_to_handwritten_statements() {
    let sugar = format!("{HEADER}{BLOCK_DECLS}{BLOCK_SUGAR}");
    let manual = format!("{HEADER}{BLOCK_DECLS}{BLOCK_MANUAL}");
    let a = compile(&sugar, &cfg02()).expect("block/destructure sugar compiles");
    let b = compile(&manual, &cfg02()).expect("handwritten equivalent compiles");
    assert_eq!(a.status, CompilationStatus::Success);
    assert_eq!(
        sc_ops(&a),
        sc_ops(&b),
        "block expression / destructuring normalization diverged"
    );
    assert_eq!(normalized_hash_basis(&a), normalized_hash_basis(&b));
    for input in [
        vec![ScValue::U64(0), ScValue::U64(0)],
        vec![ScValue::U64(3), ScValue::U64(5)],
        vec![ScValue::U64(7), ScValue::U64(11)],
    ] {
        assert_eq!(
            stage_a_evidence(&sugar, &input),
            stage_a_evidence(&manual, &input),
            "divergence for {input:?}"
        );
    }
}

#[test]
fn block_expression_return_and_scope_rules_are_enforced() {
    let check = |body: &str| -> (HashSet<String>, Vec<Diagnostic>) {
        let src = format!("{HEADER}{BLOCK_DECLS}fn main(a: u64, b: u64) -> u64 {{\n{body}\n}}\n");
        match compile(&src, &cfg02()) {
            Ok(_) => (HashSet::new(), Vec::new()),
            Err(error) => (codes(&error), diagnostics(&error)),
        }
    };
    let cases: &[(&str, &str)] = &[
        ("let v = { let local = a; 0 }; return local;", "K201"),
        ("return { let side = a + b; };", "K301"),
        ("let v = { let side = a + b; }; return 0;", "K301"),
        ("let x: u64 = { let side = a + b; }; return x;", "K301"),
        (
            "let ok: bool = true && { let t = b; t > 0 }; if ok { return 1; } else { return 0; }",
            "K301",
        ),
    ];
    for (body, expectation) in cases {
        let (found, diags) = check(body);
        assert!(
            found.contains(*expectation),
            "{body} => {found:?} ({diags:?})"
        );
    }
    // `return { stmt* };` in a unit-returning function normalizes to `<stmts>; return;`.
    let unit_fn = format!(
        "{HEADER}{BLOCK_DECLS}fn noop() {{\n\
         return {{ let unused: u64 = 1; }};\n\
         }}\n\
         fn main(a: u64, b: u64) -> u64 {{ return a + b; }}\n"
    );
    compile(&unit_fn, &cfg02()).expect("unit block return compiles");
}

#[test]
fn let_destructure_rejects_type_field_arity_and_duplicate_bindings() {
    let check = |body: &str| -> (HashSet<String>, Vec<Diagnostic>) {
        let src = format!("{HEADER}{BLOCK_DECLS}fn main(a: u64, b: u64) -> u64 {{\n{body}\n}}\n");
        match compile(&src, &cfg02()) {
            Ok(_) => (HashSet::new(), Vec::new()),
            Err(error) => (codes(&error), diagnostics(&error)),
        }
    };
    let cases: &[(&str, &str, &str)] = &[
        ("let (p, q) = a; return p;", "K301", "requires tuple"),
        (
            "let (p, q) = (a, b, 1); return p;",
            "K301",
            "expects 3 elements",
        ),
        (
            "let (p, p) = (a, b); return p;",
            "K201",
            "duplicate binding",
        ),
        (
            "let Point { x, y } = (a, b); return x;",
            "K301",
            "requires struct value",
        ),
        (
            "let Point { x, z } = Point { x: a, y: b }; return x;",
            "K301",
            "unknown field",
        ),
        (
            "let Point { x, x } = Point { x: a, y: b }; return x;",
            "K201",
            "duplicate binding",
        ),
        (
            "let Other { x } = Point { x: a, y: b }; return x;",
            "K201",
            "",
        ),
    ];
    for (body, code, needle) in cases {
        let (found, diags) = check(body);
        assert!(found.contains(*code), "{body} => {found:?} ({diags:?})");
        if !needle.is_empty() {
            assert!(
                diags.iter().any(|d| d.message.contains(needle)),
                "{body} => {diags:?} missing `{needle}`"
            );
        }
    }
}

#[test]
fn block_and_destructure_under_01_preserves_adr_034_boundary() {
    let scalar_sugar = format!(
        "{HEADER}fn main(a: u64, b: u64) -> u64 {{\n\
         let v: u64 = {{ let y = a * 2; y + b }};\n\
         return helper({{ let z = v + 1; z }}) + v;\n\
         }}\n\
         fn helper(v: u64) -> u64 {{ return v + 1; }}\n"
    );
    let scalar_manual = format!(
        "{HEADER}fn main(a: u64, b: u64) -> u64 {{\n\
         let y = a * 2;\n\
         let v: u64 = y + b;\n\
         let z = v + 1;\n\
         return helper(z) + v;\n\
         }}\n\
         fn helper(v: u64) -> u64 {{ return v + 1; }}\n"
    );
    assert_same_binary(
        &compile(&scalar_sugar, &cfg01()).expect("scalar sugar compiles under 0.1"),
        &compile(&scalar_manual, &cfg01()).expect("manual compiles under 0.1"),
    );

    let structured = format!("{HEADER}{BLOCK_DECLS}{BLOCK_SUGAR}");
    let error =
        compile(&structured, &cfg01()).expect_err("structured sugar stays DEFERRED under 0.1");
    assert!(codes(&error).contains("K301"), "{:?}", codes(&error));
    assert!(
        diagnostics(&error)
            .iter()
            .any(|d| d.message.contains("ADR-034")),
        "{:?}",
        diagnostics(&error)
    );
}
