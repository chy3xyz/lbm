//! Stage A (ADR-034 / ABI 2) parser corpus: positive and negative syntax cases.

use knot_ast::{Expr, Item, Stmt};
use knot_diagnostics::DiagnosticCode;
use knot_parser::{MAX_DEPTH, parse};
use knot_source::{SourceFile, SourceId};

fn parse_text(text: &str) -> knot_parser::ParseResult {
    parse(&SourceFile::new(SourceId(9), "stage_a.knot", text))
}

fn fn_body(body: &str) -> knot_parser::ParseResult {
    parse_text(&format!(
        "module \"stage.a\";\neffect PURE;\nfn main() -> u64 {{\n{body}\n}}\n"
    ))
}

fn returned(result: &knot_parser::ParseResult) -> &Expr {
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
    expr
}

fn has_error(result: &knot_parser::ParseResult) -> bool {
    result
        .diagnostics
        .iter()
        .any(|d| d.code == DiagnosticCode::K101 || d.code == DiagnosticCode::K001)
}

#[test]
fn struct_pack_parses_fields_in_order() {
    let result = fn_body("return Point { x: 1, y: 2 };");
    assert!(!has_error(&result), "{:?}", result.diagnostics);
    match returned(&result) {
        Expr::StructPack(name, fields, _) => {
            assert_eq!(name, "Point");
            assert_eq!(fields.len(), 2);
            assert_eq!(fields[0].0, "x");
            assert_eq!(fields[1].0, "y");
            assert!(matches!(fields[0].1, Expr::Int(1, _)));
            assert!(matches!(fields[1].1, Expr::Int(2, _)));
        }
        other => panic!("expected StructPack, got {other:?}"),
    }
}

#[test]
fn struct_pack_allows_trailing_comma_and_nested_values() {
    let result = fn_body("return Pair { a: Point { x: 1, y: 2, }, b: 3, };");
    assert!(!has_error(&result), "{:?}", result.diagnostics);
    assert!(matches!(returned(&result), Expr::StructPack(..)));
}

#[test]
fn struct_pack_rejects_missing_colon_and_value() {
    assert!(has_error(&fn_body("return Point { x 1 };")));
    assert!(has_error(&fn_body("return Point { x: };")));
    assert!(has_error(&fn_body("return Point { x: 1, y: };")));
}

#[test]
fn dot_field_and_tuple_index_projections_parse() {
    let result = fn_body("return p.field.0;");
    assert!(!has_error(&result), "{:?}", result.diagnostics);
    match returned(&result) {
        Expr::TupleGet(inner, index, _) => {
            assert_eq!(*index, 0);
            assert!(matches!(inner.as_ref(), Expr::StructGet(_, field, _) if field == "field"));
        }
        other => panic!("expected TupleGet, got {other:?}"),
    }
}

#[test]
fn float_literal_does_not_swallow_dot_projection() {
    // `1.5` is a Float token (Stage A has no float expressions).
    assert!(has_error(&fn_body("return 1.5;")));
    // `.0` after an identifier remains a tuple projection.
    let result = fn_body("return arr.0;");
    assert!(!has_error(&result), "{:?}", result.diagnostics);
    assert!(matches!(returned(&result), Expr::TupleGet(_, 0, _)));
}

#[test]
fn enum_make_unit_and_payload_parse() {
    let result = fn_body("return Option::None;");
    assert!(!has_error(&result), "{:?}", result.diagnostics);
    assert!(matches!(
        returned(&result),
        Expr::EnumMake(name, variant, None, _) if name == "Option" && variant == "None"
    ));

    let result = fn_body("return Result::Ok(Option::Some(7));");
    assert!(!has_error(&result), "{:?}", result.diagnostics);
    assert!(matches!(
        returned(&result),
        Expr::EnumMake(name, variant, Some(_), _) if name == "Result" && variant == "Ok"
    ));
}

#[test]
fn enum_braces_declaration_parses_as_enum() {
    let result = parse_text(
        "module \"stage.a\";\ntype Shape { Circle(u64); Square; }\nfn main() -> u64 { return 1; }\n",
    );
    assert!(!has_error(&result), "{:?}", result.diagnostics);
    let decl = &result.module.as_ref().expect("module").type_decls[0];
    assert_eq!(decl.name.text, "Shape");
    assert!(decl.fields.is_empty());
    assert_eq!(decl.variants.len(), 2);
    assert_eq!(decl.variants[0].name.text, "Circle");
    assert_eq!(decl.variants[1].name.text, "Square");
    assert!(decl.variants[1].payload.is_none());
}

#[test]
fn struct_braces_optional_property_keyword_parses() {
    let result = parse_text(
        "module \"stage.a\";\ntype Point { property x: u64; property y: u64; }\nfn main() -> u64 { return 1; }\n",
    );
    assert!(!has_error(&result), "{:?}", result.diagnostics);
    let decl = &result.module.as_ref().expect("module").type_decls[0];
    assert_eq!(decl.fields.len(), 2);
    assert_eq!(decl.fields[0].name.text, "x");
}

#[test]
fn mixed_struct_and_enum_declaration_rejected() {
    let result = parse_text(
        "module \"stage.a\";\ntype Bad { x: u64; Variant; }\nfn main() -> u64 { return 1; }\n",
    );
    assert!(has_error(&result));
}

#[test]
fn stage_a_builtins_parse() {
    let result = fn_body("return case_of(e) + payload_of(e, Option::Some) + array_set(a, 0, 1).0;");
    assert!(!has_error(&result), "{:?}", result.diagnostics);
    let text = format!("{:?}", returned(&result));
    assert!(text.contains("EnumCase"));
    assert!(text.contains("EnumPayload"));
    assert!(text.contains("ArraySet"));
}

#[test]
fn payload_of_rejects_invalid_second_argument() {
    assert!(has_error(&fn_body("return payload_of(e, 7);")));
    assert!(has_error(&fn_body(
        "return payload_of(e, Option::Some(1));"
    )));
    assert!(has_error(&fn_body("return payload_of(e);")));
}

#[test]
fn tuple_pack_requires_two_elements_and_grouping_stays_grouping() {
    let result = fn_body("return (1);");
    assert!(!has_error(&result), "{:?}", result.diagnostics);
    assert!(matches!(returned(&result), Expr::Int(1, _)));

    let result = fn_body("return (1, true);");
    assert!(!has_error(&result), "{:?}", result.diagnostics);
    assert!(matches!(returned(&result), Expr::TuplePack(items, _) if items.len() == 2));

    assert!(has_error(&fn_body("return (1,);")));
}

#[test]
fn array_literal_and_index_parse() {
    let result = fn_body("return [1, 2, 3][1];");
    assert!(!has_error(&result), "{:?}", result.diagnostics);
    match returned(&result) {
        Expr::ArrayGet(array, index, _) => {
            assert!(matches!(index.as_ref(), Expr::Int(1, _)));
            assert!(matches!(array.as_ref(), Expr::ArrayNew(items, _) if items.len() == 3));
        }
        other => panic!("expected ArrayGet, got {other:?}"),
    }
}

#[test]
fn if_condition_does_not_consume_struct_brace() {
    let result = fn_body("if flag { return 1; } else { return 2; } return Point { x: 1, y: 2 }.x;");
    assert!(!has_error(&result), "{:?}", result.diagnostics);
    assert!(matches!(returned(&result), Expr::StructGet(..)));
}

#[test]
fn malformed_postfix_dot_and_index_fail_closed() {
    assert!(has_error(&fn_body("return p.;")));
    assert!(has_error(&fn_body("return a[1;")));
    assert!(has_error(&fn_body("return Option::;")));
}

#[test]
fn deep_nesting_respects_parser_depth_limit() {
    let nested = format!(
        "return {}1{};",
        "(".repeat(MAX_DEPTH + 8),
        ")".repeat(MAX_DEPTH + 8)
    );
    let result = fn_body(&nested);
    assert!(has_error(&result));
    assert!(
        result
            .diagnostics
            .iter()
            .any(|d| d.message.contains("recursion depth")),
        "{:?}",
        result.diagnostics
    );
}
