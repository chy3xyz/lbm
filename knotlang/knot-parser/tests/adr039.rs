//! ADR-039 parser coverage for generic function declarations and calls.

use knot_ast::{Expr, Item, Stmt, StructuredType};
use knot_diagnostics::DiagnosticCode;
use knot_parser::parse;
use knot_source::{SourceFile, SourceId};

fn parse_source(text: &str) -> knot_parser::ParseResult {
    let file = SourceFile::new(SourceId(9), "adr039.knot", text);
    parse(&file)
}

fn function(text: &str) -> knot_ast::FunctionDecl {
    let result = parse_source(text);
    assert!(result.diagnostics.is_empty(), "{:?}", result.diagnostics);
    let module = result.module.expect("module");
    let Item::Function(decl) = &module.items[0] else {
        panic!("expected function declaration");
    };
    decl.clone()
}

fn returned_expr(text: &str) -> Expr {
    let decl = function(text);
    let Stmt::Return {
        value: Some(expr), ..
    } = decl.body.last().expect("return statement")
    else {
        panic!("expected return expression");
    };
    expr.clone()
}

#[test]
fn generic_function_declaration_records_type_params() {
    let decl = function("module \"adr039\";\nfn choose<T, U>(a: T, b: U) -> T { return a; }\n");
    let names: Vec<&str> = decl.type_params.iter().map(|w| w.text.as_str()).collect();
    assert_eq!(names, vec!["T", "U"]);
    assert!(
        decl.params[0]
            .type_expr
            .as_ref()
            .is_some_and(|ty| ty.kind == StructuredType::Base("T".into()))
    );
    assert!(
        decl.type_expr
            .as_ref()
            .is_some_and(|ty| ty.kind == StructuredType::Base("T".into()))
    );
}

#[test]
fn explicit_generic_call_records_type_arguments_and_span() {
    let expr = returned_expr("module \"adr039\";\nfn main() -> u64 { return id<u64>(7); }\n");
    let Expr::Call {
        name,
        type_args,
        args,
        span,
    } = expr
    else {
        panic!("expected call, got {expr:?}");
    };
    assert_eq!(name, "id");
    assert_eq!(args.len(), 1);
    let args = type_args.expect("explicit type arguments");
    assert_eq!(args.len(), 1);
    assert_eq!(args[0].kind, StructuredType::Base("u64".into()));
    assert!(span.end > span.start);
}

#[test]
fn composite_generic_type_arguments_are_parsed() {
    let expr =
        returned_expr("module \"adr039\";\nfn main() -> u64 { return wrap<[u64; 2]>(7); }\n");
    let Expr::Call { type_args, .. } = expr else {
        panic!("expected call");
    };
    let args = type_args.expect("explicit type arguments");
    assert_eq!(
        args[0].kind,
        StructuredType::Array(Box::new(StructuredType::Base("u64".into())), 2)
    );
}

#[test]
fn comparison_operators_are_not_mistaken_for_generic_calls() {
    let expr = returned_expr("module \"adr039\";\nfn main() -> bool { return a < b; }\n");
    assert!(matches!(expr, Expr::Binary { .. }), "got {expr:?}");
    let expr =
        returned_expr("module \"adr039\";\nfn main() -> bool { return a < b && c > (d); }\n");
    assert!(matches!(expr, Expr::Binary { .. }), "got {expr:?}");
    let expr = returned_expr("module \"adr039\";\nfn main() -> bool { return a <= b; }\n");
    assert!(matches!(expr, Expr::Binary { .. }), "got {expr:?}");
}

#[test]
fn malformed_generic_syntax_fails_closed() {
    for source in [
        "module \"adr039\";\nfn main() -> u64 { return id<u64>(7; }\n",
        "module \"adr039\";\nfn bad<T>(x: T) -> T { return x; \n",
    ] {
        let result = parse_source(source);
        assert!(
            result
                .diagnostics
                .iter()
                .any(|d| d.code == DiagnosticCode::K101),
            "expected K101 for {source:?}, got {:?}",
            result.diagnostics
        );
    }
}
