//! Parser test corpus: syntax validity, source spans and recoverable errors (§15 Phase 1).

use knot_ast::{Expr, Item, Module, Stmt, TypeExpr, Word};
use knot_diagnostics::{DiagnosticCode, Severity};
use knot_parser::parse;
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

fn assert_all_spans_valid(file: &SourceFile, module: &Module) {
    let mut spans = vec![module.span, module.header.span];
    for effect in &module.header.effects {
        word_span(&mut spans, effect);
    }
    for capability in &module.header.capabilities {
        spans.push(capability.span);
        word_span(&mut spans, &capability.id);
        word_span(&mut spans, &capability.operation);
        word_span(&mut spans, &capability.resource);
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
                }
            }
            Item::Meaning(decl) => {
                spans.push(decl.span);
                word_span(&mut spans, &decl.name);
                word_span(&mut spans, &decl.scope);
                word_span(&mut spans, &decl.authority);
                for effect in &decl.evidence {
                    word_span(&mut spans, effect);
                }
                for condition in &decl.conditions {
                    word_span(&mut spans, condition);
                }
            }
            Item::Harmony(decl) => {
                spans.push(decl.span);
                word_span(&mut spans, &decl.source);
                word_span(&mut spans, &decl.target);
            }
            Item::Function(decl) => {
                spans.push(decl.span);
                word_span(&mut spans, &decl.name);
                type_span(&mut spans, &decl.returns);
                for param in &decl.params {
                    spans.push(param.span);
                    word_span(&mut spans, &param.name);
                    type_span(&mut spans, &param.ty);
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
    }
}

const CORPUS_CASES: &[&str] = &[
    include_str!("../../../tests/fixtures/knot/hello.knot"),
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
