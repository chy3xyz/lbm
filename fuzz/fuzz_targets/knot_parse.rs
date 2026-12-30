#![no_main]
//! ARCH-003 production KnotLang lexer/parser untrusted-input boundary.
//!
//! Arbitrary bytes are fed to `knot-lexer::tokenize` and `knot-parser::parse`
//! under the §11.2 untrusted-input ceilings (`MAX_SOURCE_BYTES`, `MAX_TOKENS`,
//! `MAX_LITERAL_BYTES`, `MAX_DEPTH`). The target asserts that scanning/parsing
//! never panics, that every token/diagnostic/AST span stays inside the source,
//! and that diagnostics are structured and deterministic.

use libfuzzer_sys::fuzz_target;

use knot_ast::{Expr, Item, Module, Stmt, TypeExpr, TypeExpression, Word};
use knot_diagnostics::{Diagnostic, DiagnosticCode, Severity};
use knot_lexer::{MAX_SOURCE_BYTES, MAX_TOKENS, TokenKind, tokenize};
use knot_parser::parse;
use knot_source::{SourceFile, SourceId, Span};

/// Convert untrusted bytes into a UTF-8 source without unbounded allocation.
///
/// Invalid UTF-8 is mapped to U+FFFD so the lexer's K001 error path still runs;
/// inputs larger than the ceiling are capped to `MAX_SOURCE_BYTES + 1` so the
/// `MAX_SOURCE_BYTES` rejection path is deterministically exercised.
fn untrusted_source(data: &[u8]) -> SourceFile {
    let capped = &data[..data.len().min(MAX_SOURCE_BYTES + 1)];
    let mut text = String::from_utf8_lossy(capped).into_owned();
    if text.len() > MAX_SOURCE_BYTES + 1 {
        let mut end = MAX_SOURCE_BYTES + 1;
        while !text.is_char_boundary(end) {
            end -= 1;
        }
        text.truncate(end);
    }
    if data.len() > MAX_SOURCE_BYTES {
        while text.len() <= MAX_SOURCE_BYTES {
            text.push('x');
        }
    }
    SourceFile::new(SourceId(0), "<fuzz>", text)
}

/// Byte-offset bounds check; diagnostic spans may land inside a multi-byte
/// character when the lexer reports an invalid escape sequence.
fn check_span_bounds(source: &SourceFile, span: Span) {
    assert_eq!(span.source_id, source.id, "span must reference its source");
    assert!(
        span.start <= span.end && (span.end as usize) <= source.text.len(),
        "span exceeds source bounds: {span} (len={})",
        source.text.len()
    );
}

/// Token and AST spans must additionally slice valid UTF-8 source text.
fn check_span(source: &SourceFile, span: Span) {
    check_span_bounds(source, span);
    assert!(
        source.slice(span).is_some(),
        "span must slice valid UTF-8: {span}"
    );
}

fn check_diagnostics(source: &SourceFile, diagnostics: &[Diagnostic]) {
    for diagnostic in diagnostics {
        let code: DiagnosticCode = diagnostic.code;
        assert!(
            matches!(code, DiagnosticCode::K001 | DiagnosticCode::K101),
            "lexer/parser must only emit lexical or syntax diagnostics: {code}"
        );
        assert_eq!(
            diagnostic.category,
            code.category(),
            "diagnostic category must match its stable code"
        );
        assert_eq!(diagnostic.severity, Severity::Error);
        assert!(!diagnostic.message.is_empty(), "diagnostic message required");
        if let Some(span) = diagnostic.span {
            check_span_bounds(source, span);
        }
        for related in &diagnostic.related {
            assert!(!related.message.is_empty());
            if let Some(span) = related.span {
                check_span_bounds(source, span);
            }
        }
        let rendered = diagnostic.render(Some(source));
        assert!(rendered.contains(code.as_str()), "rendered diagnostic lost code");
        assert_eq!(rendered, diagnostic.render(Some(source)), "render must be deterministic");
    }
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

fn push_stmt_spans(spans: &mut Vec<Span>, stmt: &Stmt) {
    match stmt {
        Stmt::Let { name, ty, value, span } => {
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
        Stmt::If { span, condition, then_body, else_body } => {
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
    }
}

fn check_module_spans(source: &SourceFile, module: &Module) {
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
                if let Some(source_word) = &decl.source {
                    word_span(&mut spans, source_word);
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
        check_span(source, span);
    }
}

fuzz_target!(|data: &[u8]| {
    let source = untrusted_source(data);

    let lexed = tokenize(&source);
    assert!(
        lexed.tokens.len() <= MAX_TOKENS,
        "lexer exceeded MAX_TOKENS ({MAX_TOKENS})"
    );
    assert_eq!(
        lexed.tokens.last().map(|token| &token.kind),
        Some(&TokenKind::Eof),
        "token stream must always end with EOF"
    );
    for token in &lexed.tokens {
        check_span(&source, token.span);
    }
    check_diagnostics(&source, &lexed.diagnostics);
    assert_eq!(lexed, tokenize(&source), "lexing must be deterministic");

    let parsed = parse(&source);
    check_diagnostics(&source, &parsed.diagnostics);
    assert_eq!(parsed, parse(&source), "parsing must be deterministic");
    assert!(
        parsed.diagnostics.starts_with(&lexed.diagnostics),
        "parse must preserve all lexer diagnostics in order"
    );
    assert!(source.text.len() <= MAX_SOURCE_BYTES + 1);
    if source.text.len() > MAX_SOURCE_BYTES {
        assert_eq!(
            lexed.tokens.len(),
            1,
            "oversized source must short-circuit to EOF only"
        );
    }
    match parsed.module {
        Some(module) => check_module_spans(&source, &module),
        None => assert!(
            !parsed.diagnostics.is_empty(),
            "a missing module declaration must emit a structured syntax diagnostic"
        ),
    }
});
