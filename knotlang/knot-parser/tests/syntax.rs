//! Parser-level checks for the P0–P3 grammar improvements.

use knot_ast::{
    BinOp, CapabilityRef, Expr, Item, MatchArmBody, MatchPattern, Stmt, StructuredType, Visibility,
};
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

#[test]
fn match_statement_parses_arms_with_payload_binding_and_trailing_comma() {
    let result = fn_body("match s { Status::Ok(v) => v, Status::Rejected => 7, _ => 0, }");
    let module = result.module.as_ref().expect("module");
    let Item::Function(function) = &module.items[0] else {
        panic!("expected function");
    };
    let Stmt::Match {
        scrutinee, arms, ..
    } = &function.body[0]
    else {
        panic!("expected match statement");
    };
    assert!(matches!(scrutinee, Expr::Var(name, _) if name == "s"));
    assert_eq!(arms.len(), 3);
    assert_eq!(
        arms[0].pattern,
        MatchPattern::Enum("Status".into(), "Ok".into(), Some("v".into()))
    );
    assert!(matches!(
        arms[0].body,
        MatchArmBody::Expr(Expr::Var(ref name, _)) if name == "v"
    ));
    assert_eq!(
        arms[1].pattern,
        MatchPattern::Enum("Status".into(), "Rejected".into(), None)
    );
    assert!(matches!(arms[1].body, MatchArmBody::Expr(Expr::Int(7, _))));
    assert_eq!(arms[2].pattern, MatchPattern::Wildcard);
    assert!(matches!(arms[2].body, MatchArmBody::Expr(Expr::Int(0, _))));
    assert!(result.diagnostics.is_empty());
}

#[test]
fn match_patterns_accept_soft_keywords_as_variant_and_binding_names() {
    let result = fn_body("match s { Status::type(enum) => enum, Status::match => 1, _ => 0 }");
    let module = result.module.as_ref().expect("module");
    let Item::Function(function) = &module.items[0] else {
        panic!("expected function");
    };
    let Stmt::Match { arms, .. } = &function.body[0] else {
        panic!("expected match statement");
    };
    assert_eq!(
        arms[0].pattern,
        MatchPattern::Enum("Status".into(), "type".into(), Some("enum".into()))
    );
    assert_eq!(
        arms[1].pattern,
        MatchPattern::Enum("Status".into(), "match".into(), None)
    );
    assert!(result.diagnostics.is_empty());
}

#[test]
fn match_remains_usable_as_an_identifier() {
    let result = fn_body("let match = 1; return match + 2;");
    let module = result.module.as_ref().expect("module");
    let Item::Function(function) = &module.items[0] else {
        panic!("expected function");
    };
    let Stmt::Let { name, .. } = &function.body[0] else {
        panic!("expected let statement");
    };
    assert_eq!(name.text, "match");
    let Stmt::Return {
        value: Some(Expr::Binary { lhs, .. }),
        ..
    } = &function.body[1]
    else {
        panic!("expected binary return");
    };
    assert!(matches!(lhs.as_ref(), Expr::Var(name, _) if name == "match"));
    assert!(result.diagnostics.is_empty());
}

#[test]
fn visibility_soft_keywords_decorate_fn_type_struct_enum() {
    let source = r#"module "syntax.visibility";
effect PURE;
pub fn exported() -> u64 { return 1; }
private fn hidden() -> u64 { return 2; }
pub type PublicAmount { property value: u64; }
private type HiddenAmount { property value: u64; }
pub struct PublicPoint { property x: u64; }
private struct InternalTag { property tag: u64; }
pub enum PublicMode = On | Off;
private enum InternalMode = A | B;
"#;
    let result = parse_text(source);
    assert!(result.diagnostics.is_empty(), "{:?}", result.diagnostics);
    let module = result.module.as_ref().expect("module");
    assert_eq!(module.type_decls.len(), 6);
    assert_eq!(module.items.len(), 2);
    let annotations: Vec<(Visibility, String)> = result
        .visibility
        .iter()
        .map(|entry| {
            let text = source[entry.keyword_span.start as usize..entry.keyword_span.end as usize]
                .to_string();
            (entry.visibility, text)
        })
        .collect();
    assert_eq!(
        annotations,
        vec![
            (Visibility::Pub, "pub".into()),
            (Visibility::Private, "private".into()),
            (Visibility::Pub, "pub".into()),
            (Visibility::Private, "private".into()),
            (Visibility::Pub, "pub".into()),
            (Visibility::Private, "private".into()),
            (Visibility::Pub, "pub".into()),
            (Visibility::Private, "private".into()),
        ]
    );
    let decl_starts: Vec<u32> = result
        .visibility
        .iter()
        .map(|entry| entry.decl_span.start)
        .collect();
    assert!(
        module
            .type_decls
            .iter()
            .all(|decl| decl_starts.contains(&decl.span.start))
    );
    assert!(module.items.iter().all(|item| match item {
        Item::Function(decl) => decl_starts.contains(&decl.span.start),
        _ => false,
    }));
}

#[test]
fn pub_and_private_remain_valid_identifiers() {
    let result = fn_body("let pub = 1; let private = 2; return pub + private;");
    assert!(result.diagnostics.is_empty(), "{:?}", result.diagnostics);
    assert!(result.visibility.is_empty());
    let module = result.module.as_ref().expect("module");
    let Item::Function(function) = &module.items[0] else {
        panic!("expected function");
    };
    let Stmt::Let { name, .. } = &function.body[0] else {
        panic!("expected let statement");
    };
    assert_eq!(name.text, "pub");
    let Stmt::Let { name, .. } = &function.body[1] else {
        panic!("expected let statement");
    };
    assert_eq!(name.text, "private");
    let Stmt::Return {
        value: Some(Expr::Binary { lhs, rhs, .. }),
        ..
    } = &function.body[2]
    else {
        panic!("expected return");
    };
    assert!(matches!(lhs.as_ref(), Expr::Var(name, _) if name == "pub"));
    assert!(matches!(rhs.as_ref(), Expr::Var(name, _) if name == "private"));
}

#[test]
fn block_expressions_parse_in_let_return_argument_and_operand_positions() {
    let result = fn_body(
        "let a: u64 = { let y = x * 2; y + 1 }; \
         return helper({ let z = a; z }) + (1 + { let w = a; w });",
    );
    assert!(result.diagnostics.is_empty(), "{:?}", result.diagnostics);
    let module = result.module.as_ref().expect("module");
    let Item::Function(function) = &module.items[0] else {
        panic!("expected function");
    };
    let Stmt::Let { value, .. } = &function.body[0] else {
        panic!("expected let");
    };
    assert!(matches!(value, Expr::Block(stmts, Some(_), _) if stmts.len() == 1));
    let Stmt::Return {
        value: Some(Expr::Binary { lhs, rhs, .. }),
        ..
    } = &function.body[1]
    else {
        panic!("expected return binary");
    };
    let Expr::Call { args, .. } = lhs.as_ref() else {
        panic!("expected call");
    };
    assert!(matches!(args[0], Expr::Block(..)));
    assert!(
        matches!(rhs.as_ref(), Expr::Binary { rhs, .. } if matches!(rhs.as_ref(), Expr::Block(..)))
    );
}

#[test]
fn struct_literals_and_if_conditions_remain_unambiguous_with_block_expressions() {
    let result = fn_body(
        "let p = Point { x: 1, y: 2 }; \
         if p.x > 0 { return { let y = p.y; y }; } \
         return 0;",
    );
    assert!(result.diagnostics.is_empty(), "{:?}", result.diagnostics);
    let module = result.module.as_ref().expect("module");
    let Item::Function(function) = &module.items[0] else {
        panic!("expected function");
    };
    let Stmt::Let { value, .. } = &function.body[0] else {
        panic!("expected let");
    };
    assert!(matches!(value, Expr::StructPack(..)));
    let Stmt::If { then_body, .. } = &function.body[1] else {
        panic!("expected if");
    };
    assert!(matches!(
        then_body[0],
        Stmt::Return {
            value: Some(Expr::Block(..)),
            ..
        }
    ));
}

#[test]
fn tuple_and_struct_destructuring_patterns_parse() {
    let result = fn_body(
        "let (a, _, c) = t; \
         let Point { x, y: other } = p; \
         return a + c + x + other;",
    );
    assert!(result.diagnostics.is_empty(), "{:?}", result.diagnostics);
    let module = result.module.as_ref().expect("module");
    let Item::Function(function) = &module.items[0] else {
        panic!("expected function");
    };
    let Stmt::LetDestructure { pattern, .. } = &function.body[0] else {
        panic!("expected tuple destructure");
    };
    let knot_ast::LetPattern::Tuple(items, _) = pattern else {
        panic!("expected tuple pattern");
    };
    assert_eq!(items.len(), 3);
    assert_eq!(items[0].as_ref().unwrap().text, "a");
    assert!(items[1].is_none());
    assert_eq!(items[2].as_ref().unwrap().text, "c");
    let Stmt::LetDestructure { pattern, .. } = &function.body[1] else {
        panic!("expected struct destructure");
    };
    let knot_ast::LetPattern::Struct(name, fields, _) = pattern else {
        panic!("expected struct pattern");
    };
    assert_eq!(name, "Point");
    assert_eq!(fields[0].0, "x");
    assert_eq!(fields[1].0, "y");
    assert_eq!(fields[1].1.as_ref().unwrap().text, "other");
}
