//! Parser-level checks for the P0–P3 grammar improvements.

use knot_ast::{BinOp, CapabilityRef, Expr, Item, Stmt, StructuredType};
use knot_parser::parse;
use knot_source::{SourceFile, SourceId};

fn parse_text(text: &str) -> knot_parser::ParseResult {
    parse(&SourceFile::new(SourceId(11), "syntax.knot", text))
}

fn fn_body(body: &str) -> knot_parser::ParseResult {
    parse_text(&format!(
        "module \"syntax\";\neffect PURE;\nfn main() -> u64 {{\n{body}\n}}\n"
    ))
}

#[test]
fn gt_is_preserved_in_ast_with_source_operand_order() {
    let result = fn_body("return 7 > 3;");
    let module = result.module.as_ref().expect("module");
    let Item::Function(function) = &module.items[0] else {
        panic!("expected function");
    };
    let Stmt::Return {
        value: Some(Expr::Binary { op, lhs, rhs, .. }),
        ..
    } = function.body.last().expect("return")
    else {
        panic!("expected binary return");
    };
    assert_eq!(*op, BinOp::Gt);
    assert!(matches!(lhs.as_ref(), Expr::Int(7, _)));
    assert!(matches!(rhs.as_ref(), Expr::Int(3, _)));
    assert!(result.diagnostics.is_empty());
}

#[test]
fn cap_accepts_index_quoted_id_and_operation() {
    let result = parse_text(
        r#"
module "syntax";
effect FS_READ;
capability "cap-read" FILE_READ "example.txt";
fn main() -> u64 {
    let a = cap(0, b"a");
    let b = cap("cap-read", b"b");
    let c = cap(FILE_READ, b"c");
    return 0;
}
"#,
    );
    let module = result.module.as_ref().expect("module");
    let Item::Function(function) = &module.items[0] else {
        panic!("expected function");
    };
    let caps: Vec<_> = function
        .body
        .iter()
        .filter_map(|stmt| match stmt {
            Stmt::Let {
                value: Expr::CapCall {
                    index, capability, ..
                },
                ..
            } => Some((*index, capability.clone())),
            _ => None,
        })
        .collect();
    assert_eq!(caps.len(), 3);
    assert_eq!(caps[0], (0, None));
    assert_eq!(caps[1], (0, Some(CapabilityRef::Id("cap-read".into()))));
    assert_eq!(
        caps[2],
        (0, Some(CapabilityRef::Operation("FILE_READ".into())))
    );
    assert!(result.diagnostics.is_empty());
}

#[test]
fn generic_type_arguments_parse_into_builtins_and_applied() {
    let result = parse_text(
        r#"
module "syntax";
effect PURE;
fn main(a: Option<u64>, b: Result<u64, bytes>, c: Box<u64>, d: (u64, bool), e: [u64; 2]) -> u64 {
    return 0;
}
"#,
    );
    let module = result.module.as_ref().expect("module");
    let Item::Function(function) = &module.items[0] else {
        panic!("expected function");
    };
    let types: Vec<_> = function
        .params
        .iter()
        .map(|param| param.type_expr.as_ref().expect("type expr").kind.clone())
        .collect();
    assert!(matches!(types[0], StructuredType::Option(_)));
    assert!(matches!(types[1], StructuredType::Result(_, _)));
    assert!(matches!(
        &types[2],
        StructuredType::Applied(name, args) if name == "Box" && matches!(args[0], StructuredType::Base(ref b) if b == "u64")
    ));
    assert_eq!(types[2].display(), "Box<u64>");
    assert!(matches!(types[3], StructuredType::Tuple(_)));
    assert!(matches!(types[4], StructuredType::Array(_, 2)));
    assert!(result.diagnostics.is_empty());
}

#[test]
fn else_if_normalizes_to_nested_if_statement() {
    let result = fn_body("if 1 < 2 { return 1; } else if 2 < 3 { return 2; } else { return 3; }");
    let module = result.module.as_ref().expect("module");
    let Item::Function(function) = &module.items[0] else {
        panic!("expected function");
    };
    let Stmt::If { else_body, .. } = &function.body[0] else {
        panic!("expected outer if");
    };
    assert_eq!(else_body.len(), 1);
    assert!(matches!(else_body[0], Stmt::If { .. }));
    assert!(result.diagnostics.is_empty());
}

#[test]
fn struct_and_enum_declarations_normalize_to_type_decls() {
    let result = parse_text(
        r#"
module "syntax";
effect PURE;
struct Point { property x: u64; property y: u64; }
enum Status = Ok(u64) | Rejected;
fn main() -> u64 { return 0; }
"#,
    );
    let module = result.module.as_ref().expect("module");
    assert_eq!(module.type_decls.len(), 2);
    assert_eq!(module.type_decls[0].fields.len(), 2);
    assert!(module.type_decls[0].variants.is_empty());
    assert_eq!(module.type_decls[1].variants.len(), 2);
    assert!(module.type_decls[1].fields.is_empty());
    assert!(result.diagnostics.is_empty());
}

#[test]
fn doc_comments_are_skipped() {
    let result = parse_text(
        "//! module doc\n/// item doc\nmodule \"syntax\";\neffect PURE;\nfn main() -> u64 { return 0; }\n",
    );
    assert!(result.module.is_some());
    assert!(result.diagnostics.is_empty());
}
