//! ADR-038 (Stage A bitwise / bytes primitives) parser syntax and span coverage.

use knot_ast::{BitOp, BytesBuiltin, Expr, Item, Stmt};
use knot_diagnostics::DiagnosticCode;
use knot_parser::{MAX_DEPTH, parse};
use knot_source::{SourceFile, SourceId};

fn parse_body(body: &str) -> (SourceFile, knot_parser::ParseResult) {
    let text = format!("module \"adr038\";\neffect PURE;\nfn main() -> u64 {{\n{body}\n}}\n");
    let file = SourceFile::new(SourceId(9), "adr038.knot", &text);
    let result = parse(&file);
    (file, result)
}

fn returned<'a>(file: &'a SourceFile, result: &'a knot_parser::ParseResult) -> &'a Expr {
    assert!(result.diagnostics.is_empty(), "{:?}", result.diagnostics);
    let module = result.module.as_ref().expect("module");
    let Item::Function(function) = &module.items[0] else {
        panic!("expected function");
    };
    let Stmt::Return {
        value: Some(expr), ..
    } = function.body.last().expect("return statement")
    else {
        panic!("expected return expression");
    };
    assert!(file.slice(expr.span()).is_some(), "invalid expression span");
    expr
}

fn has_error(result: &knot_parser::ParseResult) -> bool {
    result
        .diagnostics
        .iter()
        .any(|d| d.code == DiagnosticCode::K001 || d.code == DiagnosticCode::K101)
}

#[test]
fn bitwise_precedence_matches_adr038() {
    let (file, result) = parse_body("return a || b && c | d ^ e & f == g < h << i + j * k;");
    let expr = returned(&file, &result);
    // `||` at the root, then `&&`, then `|`, `^`, `&`, `==`, `<`, `<<`, `+`, `*`.
    let Expr::Binary {
        op: knot_ast::BinOp::Or,
        lhs: or_lhs,
        rhs: or_rhs,
        ..
    } = expr
    else {
        panic!("expected || root, got {expr:?}");
    };
    assert!(matches!(or_lhs.as_ref(), Expr::Var(name, _) if name == "a"));
    let Expr::Binary {
        op: knot_ast::BinOp::And,
        lhs: and_lhs,
        rhs: and_rhs,
        ..
    } = or_rhs.as_ref()
    else {
        panic!("expected && right operand");
    };
    assert!(matches!(and_lhs.as_ref(), Expr::Var(name, _) if name == "b"));
    let Expr::BitOp(BitOp::Or, bit_or_lhs, bit_or_rhs, _) = and_rhs.as_ref() else {
        panic!("expected bitwise | operand");
    };
    assert!(matches!(bit_or_lhs.as_ref(), Expr::Var(name, _) if name == "c"));
    let Expr::BitOp(BitOp::Xor, xor_lhs, xor_rhs, _) = bit_or_rhs.as_ref() else {
        panic!("expected bitwise ^ operand");
    };
    assert!(matches!(xor_lhs.as_ref(), Expr::Var(name, _) if name == "d"));
    let Expr::BitOp(BitOp::And, and_bit_lhs, and_bit_rhs, _) = xor_rhs.as_ref() else {
        panic!("expected bitwise & operand");
    };
    assert!(matches!(and_bit_lhs.as_ref(), Expr::Var(name, _) if name == "e"));
    let Expr::Binary {
        op: knot_ast::BinOp::Eq,
        lhs: eq_lhs,
        rhs: eq_rhs,
        ..
    } = and_bit_rhs.as_ref()
    else {
        panic!("expected == operand");
    };
    assert!(matches!(eq_lhs.as_ref(), Expr::Var(name, _) if name == "f"));
    let Expr::Binary {
        op: knot_ast::BinOp::Lt,
        lhs: lt_lhs,
        rhs: lt_rhs,
        ..
    } = eq_rhs.as_ref()
    else {
        panic!("expected < operand");
    };
    assert!(matches!(lt_lhs.as_ref(), Expr::Var(name, _) if name == "g"));
    let Expr::BitOp(BitOp::Shl, shl_lhs, shl_rhs, shl_span) = lt_rhs.as_ref() else {
        panic!("expected << operand");
    };
    assert!(matches!(shl_lhs.as_ref(), Expr::Var(name, _) if name == "h"));
    assert_eq!(file.slice(*shl_span), Some("h << i + j * k"));
    let Expr::Binary {
        op: knot_ast::BinOp::Add,
        lhs: add_lhs,
        rhs: add_rhs,
        ..
    } = shl_rhs.as_ref()
    else {
        panic!("expected + operand");
    };
    assert!(matches!(add_lhs.as_ref(), Expr::Var(name, _) if name == "i"));
    assert!(matches!(
        add_rhs.as_ref(),
        Expr::Binary {
            op: knot_ast::BinOp::Mul,
            ..
        }
    ));
}

#[test]
fn shifts_are_left_associative_and_shr_parses() {
    let (file, result) = parse_body("return 64 >> 2 << 1;");
    let expr = returned(&file, &result);
    assert_eq!(file.slice(expr.span()), Some("64 >> 2 << 1"));
    let Expr::BitOp(BitOp::Shl, lhs, rhs, _) = expr else {
        panic!("expected outer <<");
    };
    assert!(matches!(lhs.as_ref(), Expr::BitOp(BitOp::Shr, _, _, _)));
    assert!(matches!(rhs.as_ref(), Expr::Int(1, _)));
}

#[test]
fn adr038_bytes_builtins_parse_with_exact_spans() {
    let (file, result) = parse_body(
        "return bytes_len(bytes_concat(bytes_slice(b\"abc\", 0, 2), b\"de\")) + bytes_get(b\"abc\", 1);",
    );
    let expr = returned(&file, &result);
    let Expr::Binary { lhs, rhs, .. } = expr else {
        panic!("expected additive expression");
    };
    let Expr::BytesBuiltin(BytesBuiltin::Len, args, len_span) = lhs.as_ref() else {
        panic!("expected bytes_len");
    };
    assert_eq!(args.len(), 1);
    assert_eq!(
        file.slice(*len_span),
        Some("bytes_len(bytes_concat(bytes_slice(b\"abc\", 0, 2), b\"de\"))")
    );
    let Expr::BytesBuiltin(BytesBuiltin::Concat, concat_args, _) = &args[0] else {
        panic!("expected bytes_concat");
    };
    assert_eq!(concat_args.len(), 2);
    let Expr::BytesBuiltin(BytesBuiltin::Slice, slice_args, slice_span) = &concat_args[0] else {
        panic!("expected bytes_slice");
    };
    assert_eq!(slice_args.len(), 3);
    assert_eq!(file.slice(*slice_span), Some("bytes_slice(b\"abc\", 0, 2)"));
    let Expr::BytesBuiltin(BytesBuiltin::Get, get_args, get_span) = rhs.as_ref() else {
        panic!("expected bytes_get");
    };
    assert_eq!(get_args.len(), 2);
    assert_eq!(file.slice(*get_span), Some("bytes_get(b\"abc\", 1)"));
}

#[test]
fn adr038_bytes_builtin_arity_errors_fail_closed() {
    for body in [
        "return bytes_len();",
        "return bytes_len(b\"a\", b\"b\");",
        "return bytes_get(b\"a\");",
        "return bytes_get(b\"a\", 0, 1);",
        "return bytes_slice(b\"a\", 0);",
        "return bytes_slice(b\"a\", 0, 1, 2);",
        "return bytes_concat(b\"a\");",
        "return bytes_concat(b\"a\", b\"b\", b\"c\");",
    ] {
        let (_, result) = parse_body(body);
        assert!(has_error(&result), "expected K001 for `{body}`");
        assert!(
            result
                .diagnostics
                .iter()
                .any(|d| d.message.contains("expects exactly")),
            "{body}: {:?}",
            result.diagnostics
        );
    }
}

#[test]
fn adr038_bitwise_span_covers_whole_expression_and_respects_depth() {
    let (file, result) = parse_body("return a ^ b;");
    let expr = returned(&file, &result);
    assert_eq!(file.slice(expr.span()), Some("a ^ b"));
    let nested = format!(
        "return {}1{};",
        "(".repeat(MAX_DEPTH + 8),
        ")".repeat(MAX_DEPTH + 8)
    );
    let (_, result) = parse_body(&nested);
    assert!(has_error(&result));
}
