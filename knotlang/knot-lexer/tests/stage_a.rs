//! Stage A (ADR-034 / ABI 2) lexical coverage: `.` punctuation and float priority.

use knot_lexer::{MAX_TOKENS, Punct, TokenKind, tokenize};
use knot_source::{SourceFile, SourceId};

fn lex(text: &str) -> Vec<TokenKind> {
    let file = SourceFile::new(SourceId(0), "stage_a.knot", text);
    let result = tokenize(&file);
    assert!(result.diagnostics.is_empty(), "{:?}", result.diagnostics);
    result.tokens.into_iter().map(|token| token.kind).collect()
}

#[test]
fn dot_punct_enables_field_and_tuple_projection() {
    assert_eq!(
        lex("p.x"),
        vec![
            TokenKind::Ident("p".into()),
            TokenKind::Punct(Punct::Dot),
            TokenKind::Ident("x".into()),
            TokenKind::Eof,
        ]
    );
    assert_eq!(
        lex("t.0"),
        vec![
            TokenKind::Ident("t".into()),
            TokenKind::Punct(Punct::Dot),
            TokenKind::Int(0),
            TokenKind::Eof,
        ]
    );
}

#[test]
fn float_literals_take_priority_over_dot_punct() {
    assert_eq!(
        lex("1.5"),
        vec![TokenKind::Float("1.5".into()), TokenKind::Eof]
    );
    assert_eq!(
        lex("1.0.x"),
        vec![
            TokenKind::Float("1.0".into()),
            TokenKind::Punct(Punct::Dot),
            TokenKind::Ident("x".into()),
            TokenKind::Eof,
        ]
    );
    assert_eq!(
        lex("1 .0"),
        vec![
            TokenKind::Int(1),
            TokenKind::Punct(Punct::Dot),
            TokenKind::Int(0),
            TokenKind::Eof,
        ]
    );
    assert_eq!(
        lex("2e-3"),
        vec![TokenKind::Float("2e-3".into()), TokenKind::Eof]
    );
}

#[test]
fn colon_colon_and_dot_spans_are_precise() {
    let file = SourceFile::new(SourceId(3), "stage_a.knot", "Option::Some(x.0)");
    let result = tokenize(&file);
    assert!(result.diagnostics.is_empty());
    let kinds: Vec<_> = result.tokens.iter().map(|t| t.kind.clone()).collect();
    assert!(kinds.contains(&TokenKind::Punct(Punct::ColonColon)));
    assert!(kinds.contains(&TokenKind::Punct(Punct::Dot)));
    for token in &result.tokens {
        let spelling = match &token.kind {
            TokenKind::Ident(text) => text.clone(),
            TokenKind::Punct(Punct::ColonColon) => "::".to_string(),
            TokenKind::Punct(Punct::Dot) => ".".to_string(),
            TokenKind::Punct(Punct::LParen) => "(".to_string(),
            TokenKind::Punct(Punct::RParen) => ")".to_string(),
            TokenKind::Int(_) => "0".to_string(),
            TokenKind::Eof => String::new(),
            other => panic!("unexpected token {other:?}"),
        };
        assert_eq!(file.slice(token.span), Some(spelling.as_str()));
    }
}

#[test]
fn stage_a_tokens_respect_max_tokens_limit() {
    let text = format!("{}a.b", "a.b ".repeat(MAX_TOKENS));
    let file = SourceFile::new(SourceId(0), "stage_a.knot", &text);
    let result = tokenize(&file);
    assert_eq!(result.tokens.last().map(|t| &t.kind), Some(&TokenKind::Eof));
    assert!(result.tokens.len() <= MAX_TOKENS);
    assert!(
        result
            .diagnostics
            .iter()
            .any(|d| d.message.contains("MAX_TOKENS"))
    );
}
