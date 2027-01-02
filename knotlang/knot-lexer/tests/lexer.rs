//! Lexer unit tests for numeric literals, keywords and punctuation (§4.1).

use knot_diagnostics::DiagnosticCode;
use knot_lexer::{
    Keyword, MAX_LITERAL_BYTES, MAX_SOURCE_BYTES, MAX_TOKENS, Punct, TokenKind, tokenize,
};
use knot_source::{SourceFile, SourceId};

fn lex(text: &str) -> (SourceFile, knot_lexer::LexResult) {
    let file = SourceFile::new(SourceId(3), "lexer.knot", text);
    let result = tokenize(&file);
    (file, result)
}

#[test]
fn float_literals_keep_exact_spelling_and_span() {
    let text = "1.5 0.0 1e3 2.5E-4 1.25e+2";
    let (file, result) = lex(text);
    assert!(result.diagnostics.is_empty(), "{:?}", result.diagnostics);
    let floats: Vec<_> = result
        .tokens
        .iter()
        .filter(|token| matches!(token.kind, TokenKind::Float(_)))
        .collect();
    let expected = ["1.5", "0.0", "1e3", "2.5E-4", "1.25e+2"];
    assert_eq!(floats.len(), expected.len());
    for (token, spelling) in floats.iter().zip(expected) {
        assert_eq!(token.kind, TokenKind::Float(spelling.to_string()));
        assert_eq!(file.slice(token.span), Some(spelling));
    }
}

#[test]
fn integer_literals_keep_existing_behavior() {
    let text = "0 42 18446744073709551615";
    let (file, result) = lex(text);
    assert!(result.diagnostics.is_empty(), "{:?}", result.diagnostics);
    let ints: Vec<_> = result
        .tokens
        .iter()
        .filter(|token| matches!(token.kind, TokenKind::Int(_)))
        .collect();
    assert_eq!(
        ints.iter().map(|t| t.kind.clone()).collect::<Vec<_>>(),
        vec![
            TokenKind::Int(0),
            TokenKind::Int(42),
            TokenKind::Int(u64::MAX),
        ]
    );
    assert_eq!(file.slice(ints[0].span), Some("0"));
    assert_eq!(file.slice(ints[2].span), Some("18446744073709551615"));
}

#[test]
fn structural_keywords_and_type_punctuation_are_recognized() {
    let text = "type import provenance authorized_by require_runtime_check [ ] | & >";
    let (file, result) = lex(text);
    assert!(result.diagnostics.is_empty(), "{:?}", result.diagnostics);
    let keywords: Vec<_> = result
        .tokens
        .iter()
        .filter(|token| matches!(token.kind, TokenKind::Keyword(_)))
        .map(|token| token.kind.clone())
        .collect();
    assert_eq!(
        keywords,
        vec![
            TokenKind::Keyword(Keyword::Type),
            TokenKind::Keyword(Keyword::Import),
            TokenKind::Keyword(Keyword::Provenance),
            TokenKind::Keyword(Keyword::AuthorizedBy),
            TokenKind::Keyword(Keyword::RequireRuntimeCheck),
        ]
    );
    let puncts: Vec<_> = result
        .tokens
        .iter()
        .filter(|token| matches!(token.kind, TokenKind::Punct(_)))
        .map(|token| token.kind.clone())
        .collect();
    assert_eq!(
        puncts,
        vec![
            TokenKind::Punct(Punct::LBracket),
            TokenKind::Punct(Punct::RBracket),
            TokenKind::Punct(Punct::Pipe),
            TokenKind::Punct(Punct::Amp),
            TokenKind::Punct(Punct::Gt),
        ]
    );
    assert_eq!(file.slice(result.tokens[0].span), Some("type"));
}

#[test]
fn oversized_source_reports_k101_without_panic() {
    let text = "a".repeat(MAX_SOURCE_BYTES + 1);
    let (_, result) = lex(&text);
    assert!(
        result
            .diagnostics
            .iter()
            .any(|d| d.code == DiagnosticCode::K101),
        "source size limit must emit K101"
    );
    assert_eq!(result.tokens.len(), 1);
    assert_eq!(result.tokens[0].kind, TokenKind::Eof);
}

#[test]
fn excessive_token_count_reports_k101_without_panic() {
    let text = "a ".repeat(MAX_TOKENS + 16);
    let (_, result) = lex(&text);
    assert!(
        result
            .diagnostics
            .iter()
            .any(|d| d.code == DiagnosticCode::K101),
        "token count limit must emit K101"
    );
    assert!(result.tokens.len() <= MAX_TOKENS);
}

#[test]
fn oversized_string_and_byte_literals_report_k101_without_panic() {
    let payload = "x".repeat(MAX_LITERAL_BYTES + 1);
    for text in [format!("\"{payload}\""), format!("b\"{payload}\"")] {
        let (_, result) = lex(&text);
        assert!(
            result
                .diagnostics
                .iter()
                .any(|d| d.code == DiagnosticCode::K101),
            "literal size limit must emit K101"
        );
        assert!(
            !result
                .tokens
                .iter()
                .any(|t| matches!(t.kind, TokenKind::Str(_) | TokenKind::Bytes(_))),
            "oversized literal must not be emitted as a token"
        );
    }
    let exact = format!("\"{}\"", "x".repeat(MAX_LITERAL_BYTES));
    let (_, result) = lex(&exact);
    assert!(
        !result
            .diagnostics
            .iter()
            .any(|d| d.code == DiagnosticCode::K101),
        "literal at the limit must be accepted"
    );
}

#[test]
fn range_punctuation_is_additive_and_preserves_dot_and_float_behavior() {
    let (file, result) = lex("1..=3 4..9 p.x 1.5 .");
    assert!(result.diagnostics.is_empty(), "{:?}", result.diagnostics);
    let kinds: Vec<_> = result
        .tokens
        .iter()
        .map(|token| (token.kind.clone(), file.slice(token.span)))
        .collect();
    assert_eq!(
        kinds,
        vec![
            (TokenKind::Int(1), Some("1")),
            (TokenKind::Punct(Punct::DotDotEq), Some("..=")),
            (TokenKind::Int(3), Some("3")),
            (TokenKind::Int(4), Some("4")),
            (TokenKind::Punct(Punct::DotDot), Some("..")),
            (TokenKind::Int(9), Some("9")),
            (TokenKind::Ident("p".into()), Some("p")),
            (TokenKind::Punct(Punct::Dot), Some(".")),
            (TokenKind::Ident("x".into()), Some("x")),
            (TokenKind::Float("1.5".into()), Some("1.5")),
            (TokenKind::Punct(Punct::Dot), Some(".")),
            (TokenKind::Eof, Some("")),
        ]
    );
}
