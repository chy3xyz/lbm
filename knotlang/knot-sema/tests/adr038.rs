//! ADR-038 (Stage A bitwise / bytes primitives) semantic analysis coverage.

use knot_ast::{
    BitOp, BytesBuiltin, Expr, FunctionDecl, Item, Module, ModuleHeader, ParamDecl, Stmt,
    StructuredType, TypeExpr, TypeExpression, Word,
};
use knot_diagnostics::{DiagnosticCode, Span};
use knot_ksir::{KsirBitOp, KsirBytesBuiltin, KsirExpr, KsirStmt};
use knot_sema::{SemaConfig, analyze};
use knot_types::{PrimitiveType, Type};

fn span(start: u32, end: u32) -> Span {
    Span {
        start,
        end,
        ..Span::default()
    }
}

fn word(text: &str) -> Word {
    Word {
        text: text.into(),
        span: span(0, 0),
    }
}

fn type_expr(name: &str) -> TypeExpr {
    TypeExpr {
        name: name.into(),
        structured: Some(TypeExpression {
            kind: StructuredType::Base(name.into()),
            span: span(0, 0),
        }),
        span: span(0, 0),
    }
}

fn param(name: &str, ty: &str) -> ParamDecl {
    ParamDecl {
        name: word(name),
        ty: type_expr(ty),
        span: span(0, 10),
        type_expr: Some(TypeExpression {
            kind: StructuredType::Base(ty.into()),
            span: span(0, 10),
        }),
    }
}

fn module_with_return(expr: Expr, ret: &str) -> Module {
    Module {
        header: ModuleHeader {
            name: "adr038.sema".into(),
            name_span: span(8, 20),
            effects: vec![word("PURE")],
            capabilities: Vec::new(),
            budget: None,
            span: span(0, 20),
        },
        items: vec![Item::Function(FunctionDecl {
            name: word("main"),
            type_params: Vec::new(),
            params: vec![param("x", "u64"), param("b", "bytes")],
            returns: type_expr(ret),
            body: vec![Stmt::Return {
                value: Some(expr),
                span: span(0, 40),
            }],
            span: span(0, 60),
            return_type_span: span(0, 4),
            return_type_explicit: true,
            type_expr: Some(TypeExpression {
                kind: StructuredType::Base(ret.into()),
                span: span(0, 4),
            }),
        })],
        span: span(0, 60),
        imports: Vec::new(),
        type_decls: Vec::new(),
    }
}

fn config(target_abi: u16) -> SemaConfig {
    SemaConfig {
        source_hash: "11".repeat(32),
        target_abi,
    }
}

fn k301_messages(abi: u16, expr: Expr) -> Vec<String> {
    let outcome = analyze(&module_with_return(expr, "u64"), &config(abi));
    outcome
        .diagnostics
        .iter()
        .filter(|d| d.code == DiagnosticCode::K301)
        .map(|d| d.message.clone())
        .collect()
}

fn returned_expr(abi: u16, expr: Expr, ret: &str) -> KsirExpr {
    let outcome = analyze(&module_with_return(expr, ret), &config(abi));
    assert!(
        !outcome
            .diagnostics
            .iter()
            .any(|d| d.code == DiagnosticCode::K301),
        "{:?}",
        outcome.diagnostics
    );
    let ksir = outcome.ksir.expect("KSIR module");
    let KsirStmt::Return {
        value: Some(value), ..
    } = &ksir.functions[0].body[0]
    else {
        panic!("expected return statement");
    };
    value.clone()
}

fn var(name: &str) -> Expr {
    Expr::Var(name.into(), span(1, 2))
}

fn int(value: u64) -> Expr {
    Expr::Int(value, span(1, 2))
}

#[test]
fn abi2_bitops_emit_typed_ksir() {
    let cases = [
        (BitOp::And, KsirBitOp::And),
        (BitOp::Or, KsirBitOp::Or),
        (BitOp::Xor, KsirBitOp::Xor),
        (BitOp::Shl, KsirBitOp::Shl),
        (BitOp::Shr, KsirBitOp::Shr),
    ];
    for (ast_op, ksir_op) in cases {
        let ksir = returned_expr(
            2,
            Expr::BitOp(ast_op, Box::new(var("x")), Box::new(int(3)), span(0, 8)),
            "u64",
        );
        match ksir {
            KsirExpr::BitOp {
                op,
                lhs,
                rhs,
                ty,
                span: expr_span,
            } => {
                assert_eq!(op, ksir_op);
                assert!(matches!(lhs.as_ref(), KsirExpr::Var(name, _, _) if name == "x"));
                assert!(matches!(rhs.as_ref(), KsirExpr::Int(3, _, _)));
                assert_eq!(ty, Type::u64());
                assert_eq!(expr_span, span(0, 8));
            }
            other => panic!("expected KsirExpr::BitOp, got {other:?}"),
        }
    }
}

#[test]
fn abi2_bytes_builtins_emit_typed_ksir() {
    let bytes_ty = Type::Primitive(PrimitiveType::Bytes);
    type BytesCase = (BytesBuiltin, Vec<Expr>, KsirBytesBuiltin, Vec<Type>, Type);
    let cases: Vec<BytesCase> = vec![
        (
            BytesBuiltin::Len,
            vec![var("b")],
            KsirBytesBuiltin::Len,
            vec![bytes_ty.clone()],
            Type::u64(),
        ),
        (
            BytesBuiltin::Get,
            vec![var("b"), int(0)],
            KsirBytesBuiltin::Get,
            vec![bytes_ty.clone(), Type::u64()],
            Type::u64(),
        ),
        (
            BytesBuiltin::Slice,
            vec![var("b"), int(0), int(1)],
            KsirBytesBuiltin::Slice,
            vec![bytes_ty.clone(), Type::u64(), Type::u64()],
            bytes_ty.clone(),
        ),
        (
            BytesBuiltin::Concat,
            vec![var("b"), Expr::Bytes(vec![7], span(2, 5))],
            KsirBytesBuiltin::Concat,
            vec![bytes_ty.clone(), bytes_ty.clone()],
            bytes_ty,
        ),
    ];
    for (ast_op, args, ksir_op, expected_types, expected_ty) in cases {
        let ret = if expected_ty == Type::u64() {
            "u64"
        } else {
            "bytes"
        };
        let ksir = returned_expr(2, Expr::BytesBuiltin(ast_op, args, span(0, 20)), ret);
        match ksir {
            KsirExpr::BytesBuiltin {
                op,
                args,
                ty,
                span: expr_span,
            } => {
                assert_eq!(op, ksir_op);
                assert_eq!(
                    args.iter().map(|a| a.ty().clone()).collect::<Vec<_>>(),
                    expected_types
                );
                assert_eq!(ty, expected_ty);
                assert_eq!(expr_span, span(0, 20));
            }
            other => panic!("expected KsirExpr::BytesBuiltin, got {other:?}"),
        }
    }
}

#[test]
fn abi2_adr038_type_mismatches_report_k301() {
    for expr in [
        Expr::BitOp(
            BitOp::And,
            Box::new(Expr::Bool(true, span(1, 5))),
            Box::new(var("x")),
            span(0, 10),
        ),
        Expr::BitOp(
            BitOp::Shl,
            Box::new(var("x")),
            Box::new(var("b")),
            span(0, 10),
        ),
        Expr::BytesBuiltin(BytesBuiltin::Len, vec![var("x")], span(0, 10)),
        Expr::BytesBuiltin(BytesBuiltin::Get, vec![var("b"), var("b")], span(0, 10)),
        Expr::BytesBuiltin(
            BytesBuiltin::Slice,
            vec![var("b"), int(0), var("b")],
            span(0, 10),
        ),
        Expr::BytesBuiltin(BytesBuiltin::Concat, vec![var("b"), int(1)], span(0, 10)),
    ] {
        let errors = k301_messages(2, expr.clone());
        assert!(
            errors
                .iter()
                .any(|m| m.contains("expects") || m.contains("requires")),
            "{expr:?}: {errors:?}"
        );
    }
}

#[test]
fn abi1_adr038_syntax_is_deferred_with_explicit_hint() {
    let exprs = vec![
        Expr::BitOp(
            BitOp::And,
            Box::new(var("x")),
            Box::new(int(1)),
            span(0, 10),
        ),
        Expr::BitOp(
            BitOp::Shr,
            Box::new(var("x")),
            Box::new(int(1)),
            span(0, 10),
        ),
        Expr::BytesBuiltin(BytesBuiltin::Len, vec![var("b")], span(0, 10)),
        Expr::BytesBuiltin(BytesBuiltin::Concat, vec![var("b"), var("b")], span(0, 10)),
    ];
    for expr in exprs {
        let errors = k301_messages(1, expr);
        assert!(
            errors.iter().any(|m| m.contains("ADR-038")
                && m.contains("--target lbm02-sc")
                && m.contains("deferred")),
            "{errors:?}"
        );
    }
}
