//! Syntax ergonomics and tree normalization (P0–P3 grammar improvements).
//!
//! Every new syntactic form normalizes to the existing AST/KSIR boundary so
//! frozen 0.1 canonical bytes and both golden-vector digests stay unchanged.
//! Note that KSIR canonical bytes encode source spans, so only the emitted
//! LBM binary is expected to be byte-identical across equivalent spellings.
#![allow(non_snake_case)]

use std::collections::HashSet;

use knot_compiler::{CompilationError, CompilerConfig, compile};
use knot_diagnostics::Diagnostic;
use knot_ksir::{KsirExpr, KsirModule, KsirStmt};
use knot_lowering::TargetVersion;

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
