//! Parser test corpus: syntax validity, source spans and recoverable errors (§15 Phase 1).

use knot_ast::{
    BinOp, Expr, Item, MatchArmBody, MatchLiteral, MatchPattern, Module, Stmt, StructuredType,
    TypeExpr, TypeExpression, UnaryOp, Word,
};
use knot_diagnostics::{DiagnosticCode, Severity};
use knot_lexer::{MAX_LITERAL_BYTES, MAX_TOKENS};
use knot_parser::{MAX_DEPTH, MAX_SOURCE_BYTES, parse};
use knot_source::{SourceFile, SourceId, Span};

fn source(text: &str) -> SourceFile {
    SourceFile::new(SourceId(7), "corpus.knot", text)
}

fn word_span(spans: &mut Vec<Span>, word: &Word) {
    spans.push(word.span);
}

fn type_span(spans: &mut Vec<Span>, ty: &TypeExpr) {
    spans.push(ty.span);
}

fn type_expression_span(spans: &mut Vec<Span>, ty: &TypeExpression) {
    spans.push(ty.span);
}

fn assert_all_spans_valid(file: &SourceFile, module: &Module) {
    let mut spans = vec![module.span, module.header.span, module.header.name_span];
    for import in &module.imports {
        spans.push(import.span);
        spans.push(import.path_span);
    }
    for decl in &module.type_decls {
        spans.push(decl.span);
        word_span(&mut spans, &decl.name);
        for field in &decl.fields {
            spans.push(field.span);
            word_span(&mut spans, &field.name);
            type_expression_span(&mut spans, &field.ty);
        }
        for variant in &decl.variants {
            spans.push(variant.span);
            word_span(&mut spans, &variant.name);
            if let Some(payload) = &variant.payload {
                type_expression_span(&mut spans, payload);
            }
        }
    }
    for effect in &module.header.effects {
        word_span(&mut spans, effect);
    }
    for capability in &module.header.capabilities {
        spans.push(capability.span);
        spans.push(capability.id_span);
        word_span(&mut spans, &capability.id);
        word_span(&mut spans, &capability.operation);
        word_span(&mut spans, &capability.resource);
        if let Some(resource_span) = capability.resource_span {
            spans.push(resource_span);
        }
    }
    if let Some(budget) = &module.header.budget {
        spans.push(budget.span);
    }
    for item in &module.items {
        match item {
            Item::Material(decl) => {
                spans.push(decl.span);
                word_span(&mut spans, &decl.name);
                if let Some(state) = &decl.state {
                    word_span(&mut spans, state);
                }
                for effect in &decl.effects {
                    word_span(&mut spans, effect);
                }
                for property in &decl.properties {
                    spans.push(property.span);
                    word_span(&mut spans, &property.name);
                    type_span(&mut spans, &property.ty);
                    if let Some(expr) = &property.type_expr {
                        type_expression_span(&mut spans, expr);
                    }
                }
                if let Some(provenance) = &decl.provenance {
                    spans.push(provenance.span);
                    spans.push(provenance.source_span);
                    spans.push(provenance.description_span);
                }
                if let Some(expr) = &decl.type_expr {
                    type_expression_span(&mut spans, expr);
                }
            }
            Item::Symbol(decl) => {
                spans.push(decl.span);
                word_span(&mut spans, &decl.name);
                word_span(&mut spans, &decl.representation);
                if let Some(source) = &decl.source {
                    word_span(&mut spans, source);
                }
                for property in &decl.properties {
                    spans.push(property.span);
                    word_span(&mut spans, &property.name);
                    type_span(&mut spans, &property.ty);
                    if let Some(expr) = &property.type_expr {
                        type_expression_span(&mut spans, expr);
                    }
                }
                if let Some(expr) = &decl.type_expr {
                    type_expression_span(&mut spans, expr);
                }
            }
            Item::Meaning(decl) => {
                spans.push(decl.span);
                spans.push(decl.intent_span);
                word_span(&mut spans, &decl.name);
                if let Some(scope_span) = decl.scope_span {
                    spans.push(scope_span);
                }
                word_span(&mut spans, &decl.scope);
                word_span(&mut spans, &decl.authority);
                for effect in &decl.evidence {
                    word_span(&mut spans, effect);
                }
                for condition in &decl.conditions {
                    word_span(&mut spans, condition);
                }
                if let Some(conditions_span) = decl.conditions_span {
                    spans.push(conditions_span);
                }
                if let Some(authorized_by_span) = decl.authorized_by_span {
                    spans.push(authorized_by_span);
                }
                if let Some(require_runtime_check_span) = decl.require_runtime_check_span {
                    spans.push(require_runtime_check_span);
                }
            }
            Item::Harmony(decl) => {
                spans.push(decl.span);
                word_span(&mut spans, &decl.source);
                word_span(&mut spans, &decl.target);
                if let Some(mapping_span) = decl.mapping_span {
                    spans.push(mapping_span);
                }
                if let Some(condition_span) = decl.condition_span {
                    spans.push(condition_span);
                }
            }
            Item::Function(decl) => {
                spans.push(decl.span);
                spans.push(decl.return_type_span);
                word_span(&mut spans, &decl.name);
                type_span(&mut spans, &decl.returns);
                if let Some(expr) = &decl.type_expr {
                    type_expression_span(&mut spans, expr);
                }
                for param in &decl.params {
                    spans.push(param.span);
                    word_span(&mut spans, &param.name);
                    type_span(&mut spans, &param.ty);
                    if let Some(expr) = &param.type_expr {
                        type_expression_span(&mut spans, expr);
                    }
                }
                for stmt in &decl.body {
                    push_stmt_spans(&mut spans, stmt);
                }
            }
        }
    }
    for span in spans {
        assert_eq!(
            span.source_id, file.id,
            "span must reference its source file"
        );
        assert!(
            span.start <= span.end && (span.end as usize) <= file.text.len(),
            "span exceeds source bounds: {span}"
        );
        assert!(
            file.slice(span).is_some(),
            "span must slice valid UTF-8: {span}"
        );
    }
}

fn push_stmt_spans(spans: &mut Vec<Span>, stmt: &Stmt) {
    match stmt {
        Stmt::Let {
            name,
            ty,
            value,
            span,
        } => {
            spans.push(*span);
            word_span(spans, name);
            if let Some(ty) = ty {
                type_span(spans, ty);
            }
            push_expr_spans(spans, value);
        }
        Stmt::Return { span, value } => {
            spans.push(*span);
            if let Some(value) = value {
                push_expr_spans(spans, value);
            }
        }
        Stmt::If {
            span,
            condition,
            then_body,
            else_body,
        } => {
            spans.push(*span);
            push_expr_spans(spans, condition);
            for item in then_body.iter().chain(else_body.iter()) {
                push_stmt_spans(spans, item);
            }
        }
        Stmt::Match {
            scrutinee,
            arms,
            span,
        } => {
            spans.push(*span);
            push_expr_spans(spans, scrutinee);
            for arm in arms {
                spans.push(arm.span);
                if let Some(guard) = &arm.guard {
                    push_expr_spans(spans, guard);
                }
                match &arm.body {
                    MatchArmBody::Expr(body) => push_expr_spans(spans, body),
                    MatchArmBody::Block(stmts) => {
                        for stmt in stmts {
                            push_stmt_spans(spans, stmt);
                        }
                    }
                }
            }
        }
        Stmt::LetDestructure {
            pattern,
            value,
            span,
        } => {
            spans.push(*span);
            match pattern {
                knot_ast::LetPattern::Tuple(items, pattern_span) => {
                    spans.push(*pattern_span);
                    for item in items.iter().flatten() {
                        word_span(spans, item);
                    }
                }
                knot_ast::LetPattern::Struct(_, fields, pattern_span) => {
                    spans.push(*pattern_span);
                    for (_, binding) in fields {
                        if let Some(binding) = binding {
                            word_span(spans, binding);
                        }
                    }
                }
            }
            push_expr_spans(spans, value);
        }
    }
}

fn push_expr_spans(spans: &mut Vec<Span>, expr: &Expr) {
    spans.push(expr.span());
    match expr {
        Expr::Int(_, _)
        | Expr::Bool(_, _)
        | Expr::Str(_, _)
        | Expr::Bytes(_, _)
        | Expr::Var(_, _) => {}
        Expr::Unary { expr, .. } => push_expr_spans(spans, expr),
        Expr::Binary { lhs, rhs, .. } => {
            push_expr_spans(spans, lhs);
            push_expr_spans(spans, rhs);
        }
        Expr::Hash(inner, _) => push_expr_spans(spans, inner),
        Expr::CapCall { arg, .. } => push_expr_spans(spans, arg),
        Expr::Call { args, .. } => {
            for arg in args {
                push_expr_spans(spans, arg);
            }
        }
        Expr::StructPack(_, fields, _) => {
            for (_, value) in fields {
                push_expr_spans(spans, value);
            }
        }
        Expr::StructGet(expr, _, _) | Expr::TupleGet(expr, _, _) | Expr::EnumCase(expr, _) => {
            push_expr_spans(spans, expr);
        }
        Expr::EnumMake(_, _, payload, _) => {
            if let Some(payload) = payload {
                push_expr_spans(spans, payload);
            }
        }
        Expr::EnumPayload(expr, _, _, _) => push_expr_spans(spans, expr),
        Expr::TuplePack(items, _) | Expr::ArrayNew(items, _) => {
            for item in items {
                push_expr_spans(spans, item);
            }
        }
        Expr::ArrayGet(array, index, _) => {
            push_expr_spans(spans, array);
            push_expr_spans(spans, index);
        }
        Expr::ArraySet(array, index, value, _) => {
            push_expr_spans(spans, array);
            push_expr_spans(spans, index);
            push_expr_spans(spans, value);
        }
        Expr::BitOp(_, lhs, rhs, _) => {
            push_expr_spans(spans, lhs);
            push_expr_spans(spans, rhs);
        }
        Expr::BytesBuiltin(_, args, _) => {
            for arg in args {
                push_expr_spans(spans, arg);
            }
        }
        Expr::Block(stmts, tail, _) => {
            for stmt in stmts {
                push_stmt_spans(spans, stmt);
            }
            if let Some(tail) = tail {
                push_expr_spans(spans, tail);
            }
        }
    }
}

const HELLO_KNOT: &str = include_str!("../../../tests/fixtures/knot/hello.knot");

const CORPUS_CASES: &[&str] = &[
    HELLO_KNOT,
    r#"module "knot.corpus.extended";
effect PURE;
capability "reader" FILE_READ "example.txt" quota 2;
budget fuel 50000 memory 32768 timeout 100 input 1024 output 1024 capcalls 2;

material Counter {
    property value: u64;
    state Ready;
    effect PURE;
}
symbol View {
    representation Scalar;
    source Counter;
    property view: u64;
}
meaning Goal {
    intent "compute";
    scope Counter;
    priority 1;
    authority Declared;
    evidence PURE;
    condition "bounded";
}
harmony material_symbol Counter -> View {
    mapping "scalar projection";
}
harmony symbol_meaning View -> Goal {
    condition "declared intent";
}
harmony material_meaning Counter -> Goal {
    condition "pure state";
}
fn helper(n: u64) -> u64 {
    return n + 1;
}
fn main() -> u64 {
    let a: u64 = cap(0, b"example.txt");
    let h: bytes = hash(a);
    let c: bool = true;
    if c {
        return helper(7);
    } else {
        return 0;
    }
}
"#,
];

#[test]
fn valid_corpus_parses_without_diagnostics_and_exact_spans() {
    for text in CORPUS_CASES {
        let file = source(text);
        let result = parse(&file);
        assert!(
            result.diagnostics.is_empty(),
            "valid corpus must parse cleanly: {:?}",
            result.diagnostics
        );
        let module = result.module.as_ref().expect("module declaration required");
        assert_all_spans_valid(&file, module);
        assert_eq!(parse(&file), result, "parsing must be deterministic");
    }
}

#[test]
fn p0_source_spans_slice_exact_literals_and_identifiers() {
    let file = source(HELLO_KNOT);
    let result = parse(&file);
    assert!(result.diagnostics.is_empty(), "{:?}", result.diagnostics);
    let module = result.module.as_ref().expect("module declaration required");

    assert_eq!(
        file.slice(module.header.name_span),
        Some("\"knot.example.hello\"")
    );

    let meaning = module
        .items
        .iter()
        .find_map(|item| match item {
            Item::Meaning(decl) if decl.name.text == "Compute" => Some(decl),
            _ => None,
        })
        .expect("Compute meaning");
    assert_eq!(
        file.slice(meaning.intent_span),
        Some("\"compute deterministic result\"")
    );
    assert_eq!(file.slice(meaning.scope_span.unwrap()), Some("Counter"));
    assert_eq!(
        file.slice(meaning.conditions_span.unwrap()),
        Some("\"pure state\"")
    );

    let harmonies: Vec<_> = module
        .items
        .iter()
        .filter_map(|item| match item {
            Item::Harmony(decl) => Some(decl),
            _ => None,
        })
        .collect();
    assert_eq!(
        file.slice(harmonies[0].mapping_span.unwrap()),
        Some("\"scalar projection\"")
    );
    assert_eq!(harmonies[0].condition_span, None);
    assert_eq!(
        file.slice(harmonies[1].condition_span.unwrap()),
        Some("\"declared intent\"")
    );
    assert_eq!(
        file.slice(harmonies[2].condition_span.unwrap()),
        Some("\"pure state\"")
    );

    let main_fn = module
        .items
        .iter()
        .find_map(|item| match item {
            Item::Function(decl) if decl.name.text == "main" => Some(decl),
            _ => None,
        })
        .expect("main function");
    assert!(main_fn.return_type_explicit);
    assert_eq!(file.slice(main_fn.return_type_span), Some("u64"));

    let extended = source(CORPUS_CASES[1]);
    let extended_result = parse(&extended);
    assert!(
        extended_result.diagnostics.is_empty(),
        "{:?}",
        extended_result.diagnostics
    );
    let extended_module = extended_result
        .module
        .as_ref()
        .expect("module declaration required");
    assert_eq!(
        extended.slice(extended_module.header.name_span),
        Some("\"knot.corpus.extended\"")
    );
    let cap = &extended_module.header.capabilities[0];
    assert_eq!(extended.slice(cap.id_span), Some("\"reader\""));
    assert_eq!(extended.slice(cap.id.span), Some("\"reader\""));
    assert_eq!(
        extended.slice(cap.resource_span.unwrap()),
        Some("\"example.txt\"")
    );
    assert_eq!(extended.slice(cap.resource.span), Some("\"example.txt\""));

    let implicit_source =
        source("module \"knot.corpus.implicit\";\nfn implicit(x: u64) { return; }\n");
    let implicit_result = parse(&implicit_source);
    assert!(
        implicit_result.diagnostics.is_empty(),
        "{:?}",
        implicit_result.diagnostics
    );
    let implicit = &implicit_result.module.as_ref().expect("module").items[0];
    let Item::Function(implicit) = implicit else {
        panic!("expected function");
    };
    assert!(!implicit.return_type_explicit);
    assert_eq!(implicit.returns.name, "unit");
    assert_eq!(implicit_source.slice(implicit.return_type_span), Some("fn"));
    assert_eq!(implicit_source.slice(implicit.returns.span), Some("fn"));
    assert_eq!(implicit.type_expr, None);
}

#[test]
fn structured_type_expressions_parse_with_exact_spans() {
    let text = r#"module "knot.corpus.types";
import "knot.base";
type Pair {
    first: u64;
    second: (u64, bool);
}
type Choice = A | B(u64);
material Store {
    property p_unit: unit;
    property p_bool: bool;
    property p_i8: i8;
    property p_i16: i16;
    property p_i32: i32;
    property p_i64: i64;
    property p_u8: u8;
    property p_u16: u16;
    property p_u32: u32;
    property p_u64: u64;
    property p_f32: f32;
    property p_f64: f64;
    property p_string: string;
    property p_bytes: bytes;
    property p_hash256: hash256;
    property p_tuple: (u64, bool);
    property p_array: [u64; 4];
    property p_option: Option<u64>;
    property p_result: Result<u64, bytes>;
    property p_ref: &u64;
    state Ready;
}
fn transform(x: Option<u64>) -> Result<[u64; 2], bytes> {
    return x;
}
"#;
    let file = source(text);
    let result = parse(&file);
    assert!(result.diagnostics.is_empty(), "{:?}", result.diagnostics);
    let module = result.module.as_ref().expect("module declaration required");
    assert_all_spans_valid(&file, module);

    let store = module
        .items
        .iter()
        .find_map(|item| match item {
            Item::Material(decl) if decl.name.text == "Store" => Some(decl),
            _ => None,
        })
        .expect("Store material");
    let names = [
        "unit", "bool", "i8", "i16", "i32", "i64", "u8", "u16", "u32", "u64", "f32", "f64",
        "string", "bytes", "hash256",
    ];
    for (property, name) in store.properties.iter().zip(names) {
        assert_eq!(property.ty.name, name);
        assert_eq!(
            property.type_expr.as_ref().unwrap().kind,
            StructuredType::Base(name.to_string())
        );
        assert_eq!(
            file.slice(property.type_expr.as_ref().unwrap().span),
            Some(name)
        );
    }
    let composites = &store.properties[names.len()..];
    let expected = [
        ("(u64, bool)", "(u64, bool)"),
        ("[u64; 4]", "[u64; 4]"),
        ("Option<u64>", "Option<u64>"),
        ("Result<u64, bytes>", "Result<u64, bytes>"),
        ("&u64", "&u64"),
    ];
    for (property, (spelling, legacy_name)) in composites.iter().zip(expected) {
        let expr = property
            .type_expr
            .as_ref()
            .expect("structured type expression");
        assert_eq!(file.slice(expr.span), Some(spelling));
        assert_eq!(property.ty.name, legacy_name);
    }
    assert!(matches!(
        composites[0].type_expr.as_ref().unwrap().kind,
        StructuredType::Tuple(_)
    ));
    assert!(matches!(
        composites[1].type_expr.as_ref().unwrap().kind,
        StructuredType::Array(_, 4)
    ));
    assert!(matches!(
        composites[2].type_expr.as_ref().unwrap().kind,
        StructuredType::Option(_)
    ));
    assert!(matches!(
        composites[3].type_expr.as_ref().unwrap().kind,
        StructuredType::Result(_, _)
    ));
    assert!(matches!(
        composites[4].type_expr.as_ref().unwrap().kind,
        StructuredType::Reference(_)
    ));

    let function = module
        .items
        .iter()
        .find_map(|item| match item {
            Item::Function(decl) => Some(decl),
            _ => None,
        })
        .expect("transform function");
    assert_eq!(
        file.slice(function.type_expr.as_ref().unwrap().span),
        Some("Result<[u64; 2], bytes>")
    );
    assert_eq!(
        file.slice(function.params[0].type_expr.as_ref().unwrap().span),
        Some("Option<u64>")
    );
    assert_eq!(
        file.slice(function.return_type_span),
        Some("Result<[u64; 2], bytes>")
    );
}

#[test]
fn import_and_type_declarations_parse_with_exact_spans() {
    let text = r#"module "knot.corpus.decls";
import "knot.core.types";
type Point {
    x: u64;
    y: [u8; 2];
}
type Status = Ok | Err(u64);
"#;
    let file = source(text);
    let result = parse(&file);
    assert!(result.diagnostics.is_empty(), "{:?}", result.diagnostics);
    let module = result.module.as_ref().expect("module declaration required");
    assert_all_spans_valid(&file, module);

    assert_eq!(module.imports.len(), 1);
    assert_eq!(module.imports[0].path, "knot.core.types");
    assert_eq!(
        file.slice(module.imports[0].path_span),
        Some("\"knot.core.types\"")
    );
    assert_eq!(
        file.slice(module.imports[0].span),
        Some("import \"knot.core.types\";")
    );

    assert_eq!(module.type_decls.len(), 2);
    assert_eq!(file.slice(module.type_decls[0].name.span), Some("Point"));
    assert_eq!(module.type_decls[0].fields.len(), 2);
    assert_eq!(
        file.slice(module.type_decls[0].fields[0].name.span),
        Some("x")
    );
    assert_eq!(
        file.slice(module.type_decls[0].fields[1].ty.span),
        Some("[u8; 2]")
    );
    assert_eq!(module.type_decls[1].variants.len(), 2);
    assert_eq!(
        file.slice(module.type_decls[1].variants[0].name.span),
        Some("Ok")
    );
    assert_eq!(
        file.slice(module.type_decls[1].variants[1].name.span),
        Some("Err")
    );
    assert_eq!(
        file.slice(
            module.type_decls[1].variants[1]
                .payload
                .as_ref()
                .unwrap()
                .span
        ),
        Some("u64")
    );
}

#[test]
fn provenance_and_meaning_authority_parse_with_exact_spans() {
    let text = r#"module "knot.corpus.authority";
effect PURE;
material File {
    type FileType;
    property size: u64;
    state Ready;
    effect PURE;
    provenance "fs:///tmp/data" "external input file";
}
symbol View {
    representation Scalar;
    source File;
}
meaning Goal {
    intent "bounded computation";
    scope File;
    priority 1;
    authority Authorized;
    evidence PURE;
    condition "explicit grant";
    authorized_by "operator-1";
    require_runtime_check;
}
"#;
    let file = source(text);
    let result = parse(&file);
    assert!(result.diagnostics.is_empty(), "{:?}", result.diagnostics);
    let module = result.module.as_ref().expect("module declaration required");
    assert_all_spans_valid(&file, module);

    let material = module
        .items
        .iter()
        .find_map(|item| match item {
            Item::Material(decl) if decl.name.text == "File" => Some(decl),
            _ => None,
        })
        .expect("File material");
    assert_eq!(
        file.slice(material.type_expr.as_ref().unwrap().span),
        Some("FileType")
    );
    let provenance = material
        .provenance
        .as_ref()
        .expect("provenance declaration");
    assert_eq!(provenance.source, "fs:///tmp/data");
    assert_eq!(
        file.slice(provenance.source_span),
        Some("\"fs:///tmp/data\"")
    );
    assert_eq!(
        file.slice(provenance.description_span),
        Some("\"external input file\"")
    );
    assert_eq!(
        file.slice(provenance.span),
        Some("provenance \"fs:///tmp/data\" \"external input file\";")
    );

    let meaning = module
        .items
        .iter()
        .find_map(|item| match item {
            Item::Meaning(decl) => Some(decl),
            _ => None,
        })
        .expect("Goal meaning");
    assert_eq!(meaning.authority.text, "Authorized");
    assert_eq!(meaning.authority_kind.as_deref(), Some("Authorized"));
    assert_eq!(meaning.authorized_by.as_deref(), Some("operator-1"));
    assert_eq!(
        file.slice(meaning.authorized_by_span.unwrap()),
        Some("\"operator-1\"")
    );
    assert!(meaning.require_runtime_check);
    assert_eq!(
        file.slice(meaning.require_runtime_check_span.unwrap()),
        Some("require_runtime_check;")
    );

    let verified = source(
        r#"module "knot.corpus.verified";
effect PURE;
material M { property v: u64; state S; effect PURE; }
meaning G {
    intent "i";
    scope M;
    priority 1;
    authority Verified;
    evidence PURE;
    condition "c";
}
"#,
    );
    let verified_result = parse(&verified);
    assert!(
        verified_result.diagnostics.is_empty(),
        "{:?}",
        verified_result.diagnostics
    );
    let verified_meaning = verified_result
        .module
        .as_ref()
        .expect("module")
        .items
        .iter()
        .find_map(|item| match item {
            Item::Meaning(decl) => Some(decl),
            _ => None,
        })
        .expect("meaning");
    assert_eq!(verified_meaning.authority.text, "Verified");
    assert_eq!(
        verified_meaning.authority_kind, None,
        "Verified must not be represented as a supported authority_kind"
    );
    assert!(!verified_meaning.require_runtime_check);
}

#[test]
fn lexical_error_reports_k001_with_exact_location() {
    let text = "module \"knot.corpus.lex\";\n@bad\n";
    let file = source(text);
    let result = parse(&file);
    let diag = result
        .diagnostics
        .iter()
        .find(|d| d.code == DiagnosticCode::K001)
        .expect("K001 lexical error");
    assert_eq!(diag.severity, Severity::Error);
    let span = diag.span.expect("lexical diagnostic must carry span");
    assert_eq!(file.slice(span), Some("@"));
    assert_eq!(file.location(span.start), "corpus.knot:2:1");
}

#[test]
fn syntax_errors_report_k101_with_source_spans() {
    let cases = [
        (
            "module \"knot.corpus.syntax\";\nfn main() -> u64 { let x: u64 = 1 }\n",
            2,
            35,
        ),
        (
            "module \"knot.corpus.syntax\";\nmaterial Broken {\n    property value: u64\n}\n",
            4,
            1,
        ),
    ];
    for (text, line, column) in cases {
        let file = source(text);
        let result = parse(&file);
        let diag = result
            .diagnostics
            .iter()
            .find(|d| d.code == DiagnosticCode::K101)
            .expect("K101 syntax error");
        assert_eq!(diag.severity, Severity::Error);
        let span = diag.span.expect("syntax diagnostic must carry span");
        assert_eq!(span.source_id, file.id);
        assert!(file.slice(span).is_some(), "span must be valid UTF-8");
        assert_eq!(
            file.location(span.start),
            format!("corpus.knot:{line}:{column}")
        );
    }
}

#[test]
fn parser_never_emits_semantic_diagnostics() {
    let file =
        source("module \"knot.corpus.semantics\";\nfn main() -> unknown_type { return 1; }\n");
    let result = parse(&file);
    assert!(
        result.diagnostics.is_empty(),
        "unknown types are semantic errors, not parser errors: {:?}",
        result.diagnostics
    );
    assert!(result.module.is_some());
}

#[test]
fn deep_nested_parentheses_report_k001_without_stack_overflow() {
    let depth = MAX_DEPTH * 2;
    let text = format!(
        "module \"knot.adversarial.parens\";\nfn main() -> u64 {{ return {}1{}; }}\n",
        "(".repeat(depth),
        ")".repeat(depth),
    );
    let result = parse(&source(&text));
    assert!(
        result
            .diagnostics
            .iter()
            .any(|d| d.code == DiagnosticCode::K001),
        "deep parentheses must report K001"
    );
}

#[test]
fn deep_nested_types_report_k001_without_quadratic_copy() {
    let depth = MAX_DEPTH * 2;
    let text = format!(
        "module \"knot.adversarial.types\";\nfn main(x: {}u64{}) {{ return 0; }}\n",
        "Option<".repeat(depth),
        ">".repeat(depth),
    );
    let result = parse(&source(&text));
    assert!(
        result
            .diagnostics
            .iter()
            .any(|d| d.code == DiagnosticCode::K001),
        "deep nested types must report K001"
    );
}

#[test]
fn deep_nested_if_reports_k001_without_stack_overflow() {
    let depth = MAX_DEPTH * 2;
    let text = format!(
        "module \"knot.adversarial.if\";\nfn main() {{ {}return 1;{} }}\n",
        "if true { ".repeat(depth),
        " }".repeat(depth),
    );
    let result = parse(&source(&text));
    assert!(
        result
            .diagnostics
            .iter()
            .any(|d| d.code == DiagnosticCode::K001),
        "deep nested if statements must report K001"
    );
}

#[test]
fn operator_precedence_and_unary_not_parse_with_exact_spans() {
    let text = "module \"knot.corpus.ops\";\nfn main(a: u64, b: u64) -> bool { return !(a + b * 2 % 3 <= 4) && a != b || a >= b; }\n";
    let file = source(text);
    let result = parse(&file);
    assert!(result.diagnostics.is_empty(), "{:?}", result.diagnostics);
    let module = result.module.as_ref().expect("module declaration required");
    assert_all_spans_valid(&file, module);

    let Item::Function(decl) = &module.items[0] else {
        panic!("expected function");
    };
    let Stmt::Return {
        value: Some(expr), ..
    } = &decl.body[0]
    else {
        panic!("expected return expression");
    };
    assert_eq!(
        file.slice(expr.span()),
        Some("!(a + b * 2 % 3 <= 4) && a != b || a >= b")
    );

    // `||` is lowest precedence, `&&` binds tighter than `||`.
    let Expr::Binary {
        op: BinOp::Or,
        lhs: and_expr,
        rhs: ge_expr,
        ..
    } = expr
    else {
        panic!("expected || at the root");
    };
    assert_eq!(file.slice(ge_expr.span()), Some("a >= b"));
    let Expr::Binary {
        op: BinOp::And,
        lhs: not_expr,
        rhs: ne_expr,
        ..
    } = and_expr.as_ref()
    else {
        panic!("expected && on the left of ||");
    };
    assert_eq!(file.slice(ne_expr.span()), Some("a != b"));

    // `!` binds tighter than `<=`, which binds tighter than `+`, `*`, `%`.
    let Expr::Unary {
        op: UnaryOp::Not,
        expr: le_expr,
        ..
    } = not_expr.as_ref()
    else {
        panic!("expected unary !");
    };
    assert_eq!(file.slice(le_expr.span()), Some("a + b * 2 % 3 <= 4"));
    let Expr::Binary {
        op: BinOp::Le,
        lhs: add_expr,
        rhs,
        ..
    } = le_expr.as_ref()
    else {
        panic!("expected <= inside !");
    };
    assert_eq!(file.slice(rhs.span()), Some("4"));
    let Expr::Binary {
        op: BinOp::Add,
        lhs,
        rhs: rem_expr,
        ..
    } = add_expr.as_ref()
    else {
        panic!("expected + inside <=");
    };
    assert_eq!(file.slice(lhs.span()), Some("a"));
    assert_eq!(file.slice(rem_expr.span()), Some("b * 2 % 3"));
    let Expr::Binary {
        op: BinOp::Rem,
        lhs: mul_expr,
        rhs,
        ..
    } = rem_expr.as_ref()
    else {
        panic!("expected % inside +");
    };
    assert_eq!(file.slice(mul_expr.span()), Some("b * 2"));
    assert_eq!(file.slice(rhs.span()), Some("3"));
}

#[test]
fn untrusted_size_limits_report_k101_through_parse_without_panic() {
    let literal = "x".repeat(MAX_LITERAL_BYTES + 1);
    let big_literal = source(&format!(
        "module \"knot.adversarial.literal\";\nfn main() {{ return \"{literal}\"; }}\n"
    ));
    assert!(
        parse(&big_literal)
            .diagnostics
            .iter()
            .any(|d| d.code == DiagnosticCode::K101),
        "oversized literal must report K101"
    );

    let many_tokens = source(&"a ".repeat(MAX_TOKENS + 16));
    assert!(
        parse(&many_tokens)
            .diagnostics
            .iter()
            .any(|d| d.code == DiagnosticCode::K101),
        "excessive tokens must report K101"
    );

    let huge = "a".repeat(MAX_SOURCE_BYTES + 1);
    assert!(
        parse(&source(&huge))
            .diagnostics
            .iter()
            .any(|d| d.code == DiagnosticCode::K101),
        "oversized source must report K101"
    );
}

#[test]
fn visibility_annotations_preserve_exact_declaration_and_keyword_spans() {
    let file = source(
        "module \"corpus\";\npub type Public { property x: u64; }\nprivate fn hidden() -> u64 { return 1; }\n",
    );
    let result = parse(&file);
    assert!(result.diagnostics.is_empty(), "{:?}", result.diagnostics);
    let module = result.module.as_ref().expect("module");
    assert_eq!(result.visibility.len(), 2);
    for annotation in &result.visibility {
        assert_eq!(annotation.decl_span.source_id, SourceId(7));
        assert_eq!(annotation.keyword_span.source_id, SourceId(7));
        assert_eq!(
            file.slice(annotation.keyword_span),
            Some(match annotation.visibility {
                knot_ast::Visibility::Pub => "pub",
                knot_ast::Visibility::Private => "private",
                knot_ast::Visibility::Inherited => panic!("unexpected inherited annotation"),
            })
        );
    }
    assert_eq!(
        result.visibility[0].decl_span.start,
        module.type_decls[0].span.start
    );
    assert_eq!(
        result.visibility[1].decl_span.start,
        match &module.items[0] {
            Item::Function(decl) => decl.span.start,
            _ => panic!("expected function"),
        }
    );
}

#[test]
fn enhanced_match_arms_preserve_exact_spans() {
    let body = r#"match x {
        0 => 10,
        1..=3 => { let y = x + 1; return y; }
        4..9 if x > 5 => 20,
        true if x == 1 => 30,
        b"a" => 40,
        Option::Some(v) if v > 10 => { return v; }
        _ => 0,
    }"#;
    let text = format!("module \"corpus.match\";\nfn main(x: u64) -> u64 {{\n{body}\n}}\n");
    let file = source(&text);
    let result = parse(&file);
    assert!(result.diagnostics.is_empty(), "{:?}", result.diagnostics);
    let module = result.module.as_ref().expect("module");
    assert_all_spans_valid(&file, module);

    let Item::Function(decl) = &module.items[0] else {
        panic!("expected function");
    };
    let Stmt::Match { arms, span, .. } = &decl.body[0] else {
        panic!("expected match statement");
    };
    assert_eq!(file.slice(*span), Some(body));
    assert_eq!(arms.len(), 7);
    assert_eq!(arms[0].pattern, MatchPattern::Literal(MatchLiteral::Int(0)));
    assert_eq!(
        arms[1].pattern,
        MatchPattern::Range {
            lo: 1,
            hi: 3,
            inclusive: true
        }
    );
    assert_eq!(
        arms[2].pattern,
        MatchPattern::Range {
            lo: 4,
            hi: 9,
            inclusive: false
        }
    );
    assert_eq!(
        file.slice(arms[2].guard.as_ref().unwrap().span()),
        Some("x > 5")
    );
    assert_eq!(
        arms[3].pattern,
        MatchPattern::Literal(MatchLiteral::Bool(true))
    );
    assert_eq!(
        arms[4].pattern,
        MatchPattern::Literal(MatchLiteral::Bytes(b"a".to_vec()))
    );
    assert_eq!(
        arms[5].pattern,
        MatchPattern::Enum("Option".into(), "Some".into(), Some("v".into()))
    );
    assert_eq!(arms[6].pattern, MatchPattern::Wildcard);

    assert_eq!(
        file.slice(arms[1].span),
        Some("1..=3 => { let y = x + 1; return y; }")
    );
    let MatchArmBody::Block(stmts) = &arms[1].body else {
        panic!("expected block arm");
    };
    assert_eq!(stmts.len(), 2);
    assert!(
        file.slice(stmts[0].span())
            .unwrap()
            .starts_with("let y = x + 1;")
    );
    assert!(
        file.slice(stmts[1].span())
            .unwrap()
            .starts_with("return y;")
    );
    assert_eq!(
        file.slice(arms[5].guard.as_ref().unwrap().span()),
        Some("v > 10")
    );
    assert_eq!(
        file.slice(arms[5].span),
        Some("Option::Some(v) if v > 10 => { return v; }")
    );
}

#[test]
fn block_expressions_and_destructuring_preserve_exact_spans() {
    let body = r#"let a: u64 = { let y = x * 2; y + 1 };
let (p, _, q) = (a, 1, a + 1);
let Point { x, y: renamed } = Point { x: p, y: q };
return helper({ let z = renamed + x; z }) + (1 + { let w = p; w });"#;
    let text = format!("module \"corpus.p03\";\nfn main(x: u64) -> u64 {{\n{body}\n}}\n");
    let file = source(&text);
    let result = parse(&file);
    assert!(result.diagnostics.is_empty(), "{:?}", result.diagnostics);
    let module = result.module.as_ref().expect("module");
    assert_all_spans_valid(&file, module);

    let Item::Function(decl) = &module.items[0] else {
        panic!("expected function");
    };
    assert_eq!(decl.body.len(), 4);

    let Stmt::Let { value, .. } = &decl.body[0] else {
        panic!("expected let with block expression");
    };
    let Expr::Block(stmts, tail, span) = value else {
        panic!("expected block expression");
    };
    assert_eq!(file.slice(*span), Some("{ let y = x * 2; y + 1 }"));
    assert_eq!(stmts.len(), 1);
    assert_eq!(
        tail.as_ref().map(|expr| file.slice(expr.span())),
        Some(Some("y + 1"))
    );

    let Stmt::LetDestructure {
        pattern,
        value,
        span,
        ..
    } = &decl.body[1]
    else {
        panic!("expected tuple destructure");
    };
    let knot_ast::LetPattern::Tuple(items, pattern_span) = pattern else {
        panic!("expected tuple pattern");
    };
    assert_eq!(file.slice(*pattern_span), Some("(p, _, q)"));
    assert_eq!(items.len(), 3);
    assert!(items[1].is_none());
    assert_eq!(file.slice(items[0].as_ref().unwrap().span), Some("p"));
    assert_eq!(file.slice(items[2].as_ref().unwrap().span), Some("q"));
    assert_eq!(file.slice(*span), Some("let (p, _, q) = (a, 1, a + 1);"));
    assert!(matches!(value, Expr::TuplePack(_, _)));

    let Stmt::LetDestructure { pattern, .. } = &decl.body[2] else {
        panic!("expected struct destructure");
    };
    let knot_ast::LetPattern::Struct(name, fields, pattern_span) = pattern else {
        panic!("expected struct pattern");
    };
    assert_eq!(name, "Point");
    assert_eq!(file.slice(*pattern_span), Some("Point { x, y: renamed }"));
    assert_eq!(fields.len(), 2);
    assert_eq!(fields[0].0, "x");
    assert_eq!(fields[1].0, "y");
    assert_eq!(
        file.slice(fields[1].1.as_ref().unwrap().span),
        Some("renamed")
    );

    let Stmt::Return {
        value: Some(expr), ..
    } = &decl.body[3]
    else {
        panic!("expected return");
    };
    assert!(matches!(expr, Expr::Binary { .. }));
}
