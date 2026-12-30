#![forbid(unsafe_code)]
#![deny(missing_docs)]

//! Lexical analysis for KnotLang (ARCH-003 §4.1).
//!
//! Tokens always carry a [`Span`]; source positions are never discarded.

use knot_diagnostics::{Diagnostic, DiagnosticCode};
use knot_source::{SourceFile, SourceId, Span};

/// Structural keywords of KnotLang.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Keyword {
    /// `module`
    Module,
    /// `effect`
    Effect,
    /// `capability`
    Capability,
    /// `budget`
    Budget,
    /// `fuel`
    Fuel,
    /// `memory`
    Memory,
    /// `timeout`
    Timeout,
    /// `input`
    Input,
    /// `output`
    Output,
    /// `capcalls`
    CapCalls,
    /// `material`
    Material,
    /// `symbol`
    Symbol,
    /// `meaning`
    Meaning,
    /// `harmony`
    Harmony,
    /// `fn`
    Fn,
    /// `let`
    Let,
    /// `if`
    If,
    /// `else`
    Else,
    /// `return`
    Return,
    /// `mutable`
    Mutable,
    /// `property`
    Property,
    /// `state`
    State,
    /// `representation`
    Representation,
    /// `source`
    Source,
    /// `intent`
    Intent,
    /// `scope`
    Scope,
    /// `priority`
    Priority,
    /// `authority`
    Authority,
    /// `evidence`
    Evidence,
    /// `mapping`
    Mapping,
    /// `condition`
    Condition,
    /// `cap`
    Cap,
    /// `hash`
    Hash,
    /// `true`
    True,
    /// `false`
    False,
    /// `type`
    Type,
    /// `import`
    Import,
    /// `provenance`
    Provenance,
    /// `authorized_by`
    AuthorizedBy,
    /// `require_runtime_check`
    RequireRuntimeCheck,
}

impl Keyword {
    /// Look up a keyword by exact spelling.
    pub fn from_word(word: &str) -> Option<Self> {
        Some(match word {
            "module" => Self::Module,
            "effect" => Self::Effect,
            "capability" => Self::Capability,
            "budget" => Self::Budget,
            "fuel" => Self::Fuel,
            "memory" => Self::Memory,
            "timeout" => Self::Timeout,
            "input" => Self::Input,
            "output" => Self::Output,
            "capcalls" => Self::CapCalls,
            "material" => Self::Material,
            "symbol" => Self::Symbol,
            "meaning" => Self::Meaning,
            "harmony" => Self::Harmony,
            "fn" => Self::Fn,
            "let" => Self::Let,
            "if" => Self::If,
            "else" => Self::Else,
            "return" => Self::Return,
            "mutable" => Self::Mutable,
            "property" => Self::Property,
            "state" => Self::State,
            "representation" => Self::Representation,
            "source" => Self::Source,
            "intent" => Self::Intent,
            "scope" => Self::Scope,
            "priority" => Self::Priority,
            "authority" => Self::Authority,
            "evidence" => Self::Evidence,
            "mapping" => Self::Mapping,
            "condition" => Self::Condition,
            "cap" => Self::Cap,
            "hash" => Self::Hash,
            "true" => Self::True,
            "false" => Self::False,
            "type" => Self::Type,
            "import" => Self::Import,
            "provenance" => Self::Provenance,
            "authorized_by" => Self::AuthorizedBy,
            "require_runtime_check" => Self::RequireRuntimeCheck,
            _ => return None,
        })
    }
}

/// Punctuation and operator tokens.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Punct {
    /// `{`
    LBrace,
    /// `}`
    RBrace,
    /// `(`
    LParen,
    /// `)`
    RParen,
    /// `[`
    LBracket,
    /// `]`
    RBracket,
    /// `|`
    Pipe,
    /// `:`
    Colon,
    /// `;`
    Semi,
    /// `,`
    Comma,
    /// `->`
    Arrow,
    /// `=`
    Eq,
    /// `==`
    EqEq,
    /// `<`
    Lt,
    /// `>`
    Gt,
    /// `&`
    Amp,
    /// `+`
    Plus,
    /// `-`
    Minus,
    /// `*`
    Star,
    /// `/`
    Slash,
    /// `::`
    ColonColon,
}

/// Token payload.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TokenKind {
    /// Identifier or domain keyword spelled as a word.
    Ident(String),
    /// Structural keyword.
    Keyword(Keyword),
    /// Unsigned 64-bit integer literal.
    Int(u64),
    /// Floating-point literal (exact spelling, e.g. `1.5` or `2e-3`).
    Float(String),
    /// UTF-8 string literal.
    Str(String),
    /// Byte-string literal (`b"..."`).
    Bytes(Vec<u8>),
    /// Punctuation or operator.
    Punct(Punct),
    /// End of input.
    Eof,
}

/// A lexeme with its exact source span.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Token {
    /// Lexical payload.
    pub kind: TokenKind,
    /// Byte span in the source file.
    pub span: Span,
}

/// Output of lexical analysis: tokens plus recoverable diagnostics.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LexResult {
    /// Tokens including a final [`TokenKind::Eof`].
    pub tokens: Vec<Token>,
    /// Diagnostics produced during scanning.
    pub diagnostics: Vec<Diagnostic>,
}

/// Tokenize `source`. An EOF token is always appended.
pub fn tokenize(source: &SourceFile) -> LexResult {
    let mut lexer = Lexer {
        source,
        bytes: source.text.as_bytes(),
        pos: 0,
        tokens: Vec::new(),
        diagnostics: Vec::new(),
    };
    lexer.run();
    LexResult {
        tokens: lexer.tokens,
        diagnostics: lexer.diagnostics,
    }
}

struct Lexer<'a> {
    source: &'a SourceFile,
    bytes: &'a [u8],
    pos: usize,
    tokens: Vec<Token>,
    diagnostics: Vec<Diagnostic>,
}

impl Lexer<'_> {
    fn span(&self, start: usize) -> Span {
        Span::new(self.source.id, start as u32, self.pos as u32)
    }

    fn error(&mut self, start: usize, message: impl Into<String>) {
        self.diagnostics.push(
            Diagnostic::error(DiagnosticCode::K001, message, Some(self.span(start)))
                .with_help("remove or correct the invalid character or literal"),
        );
    }

    fn push(&mut self, kind: TokenKind, start: usize) {
        self.tokens.push(Token {
            kind,
            span: self.span(start),
        });
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn peek_at(&self, offset: usize) -> Option<u8> {
        self.bytes.get(self.pos + offset).copied()
    }

    fn run(&mut self) {
        loop {
            self.skip_trivia();
            let start = self.pos;
            let Some(byte) = self.peek() else {
                break;
            };
            if byte.is_ascii_digit() {
                self.scan_number(start);
            } else if byte == b'b' && self.peek_at(1) == Some(b'"') {
                self.pos += 1;
                self.scan_quoted(start, true);
            } else if byte.is_ascii_alphabetic() || byte == b'_' {
                self.scan_word(start);
            } else if byte == b'"' {
                self.scan_quoted(start, false);
            } else {
                self.scan_punct(start);
            }
        }
        self.push(TokenKind::Eof, self.pos);
    }

    fn skip_trivia(&mut self) {
        loop {
            match (self.peek(), self.peek_at(1)) {
                (Some(b' ' | b'\t' | b'\r' | b'\n'), _) => self.pos += 1,
                (Some(b'/'), Some(b'/')) => {
                    self.pos += 2;
                    while let Some(b) = self.peek() {
                        self.pos += 1;
                        if b == b'\n' {
                            break;
                        }
                    }
                }
                (Some(b'/'), Some(b'*')) => {
                    let start = self.pos;
                    self.pos += 2;
                    let mut closed = false;
                    while let Some(b) = self.peek() {
                        if b == b'*' && self.peek_at(1) == Some(b'/') {
                            self.pos += 2;
                            closed = true;
                            break;
                        }
                        self.pos += 1;
                    }
                    if !closed {
                        self.error(start, "unterminated block comment");
                    }
                }
                _ => break,
            }
        }
    }

    fn scan_number(&mut self, start: usize) {
        while matches!(self.peek(), Some(b) if b.is_ascii_digit()) {
            self.pos += 1;
        }
        let mut is_float = false;
        if self.peek() == Some(b'.') && matches!(self.peek_at(1), Some(b) if b.is_ascii_digit()) {
            is_float = true;
            self.pos += 1;
            while matches!(self.peek(), Some(b) if b.is_ascii_digit()) {
                self.pos += 1;
            }
        }
        if matches!(self.peek(), Some(b'e' | b'E')) {
            let mut offset = 1;
            if matches!(self.peek_at(offset), Some(b'+' | b'-')) {
                offset += 1;
            }
            if matches!(self.peek_at(offset), Some(b) if b.is_ascii_digit()) {
                is_float = true;
                self.pos += offset;
                while matches!(self.peek(), Some(b) if b.is_ascii_digit()) {
                    self.pos += 1;
                }
            }
        }
        let text = &self.source.text[start..self.pos];
        if is_float {
            match text.parse::<f64>() {
                Ok(_) => self.push(TokenKind::Float(text.to_string()), start),
                Err(_) => {
                    self.error(start, format!("invalid float literal `{text}`"));
                    self.push(TokenKind::Float("0.0".into()), start);
                }
            }
        } else {
            match text.parse::<u64>() {
                Ok(value) => self.push(TokenKind::Int(value), start),
                Err(_) => {
                    self.error(start, format!("integer literal `{text}` out of u64 range"));
                    self.push(TokenKind::Int(0), start);
                }
            }
        }
    }

    fn scan_word(&mut self, start: usize) {
        while let Some(b) = self.peek() {
            if b.is_ascii_alphanumeric() || b == b'_' {
                self.pos += 1;
            } else {
                break;
            }
        }
        let word = &self.source.text[start..self.pos];
        let kind = match Keyword::from_word(word) {
            Some(keyword) => TokenKind::Keyword(keyword),
            None => TokenKind::Ident(word.to_string()),
        };
        self.push(kind, start);
    }

    fn scan_quoted(&mut self, start: usize, is_bytes: bool) {
        self.pos += 1; // opening quote
        let mut value: Vec<u8> = Vec::new();
        let mut closed = false;
        while let Some(b) = self.peek() {
            self.pos += 1;
            if b == b'"' {
                closed = true;
                break;
            }
            if b == b'\\' {
                let Some(escaped) = self.peek() else {
                    self.error(start, "unterminated escape sequence");
                    break;
                };
                self.pos += 1;
                match escaped {
                    b'n' => value.push(b'\n'),
                    b'r' => value.push(b'\r'),
                    b't' => value.push(b'\t'),
                    b'"' => value.push(b'"'),
                    b'\\' => value.push(b'\\'),
                    other => {
                        self.error(
                            start,
                            format!("unsupported escape sequence `\\{}`", other as char),
                        );
                    }
                }
            } else {
                value.push(b);
            }
        }
        if !closed {
            self.error(start, "unterminated string literal");
        }
        if is_bytes {
            self.push(TokenKind::Bytes(value), start);
        } else {
            match String::from_utf8(value) {
                Ok(text) => self.push(TokenKind::Str(text), start),
                Err(_) => self.error(start, "string literal is not valid UTF-8"),
            }
        }
    }

    fn scan_punct(&mut self, start: usize) {
        let kind = match (self.peek(), self.peek_at(1)) {
            (Some(b'{'), _) => Some(Punct::LBrace),
            (Some(b'}'), _) => Some(Punct::RBrace),
            (Some(b'('), _) => Some(Punct::LParen),
            (Some(b')'), _) => Some(Punct::RParen),
            (Some(b'['), _) => Some(Punct::LBracket),
            (Some(b']'), _) => Some(Punct::RBracket),
            (Some(b'|'), _) => Some(Punct::Pipe),
            (Some(b':'), Some(b':')) => {
                self.pos += 1;
                Some(Punct::ColonColon)
            }
            (Some(b':'), _) => Some(Punct::Colon),
            (Some(b';'), _) => Some(Punct::Semi),
            (Some(b','), _) => Some(Punct::Comma),
            (Some(b'-'), Some(b'>')) => {
                self.pos += 1;
                Some(Punct::Arrow)
            }
            (Some(b'='), Some(b'=')) => {
                self.pos += 1;
                Some(Punct::EqEq)
            }
            (Some(b'='), _) => Some(Punct::Eq),
            (Some(b'<'), _) => Some(Punct::Lt),
            (Some(b'>'), _) => Some(Punct::Gt),
            (Some(b'&'), _) => Some(Punct::Amp),
            (Some(b'+'), _) => Some(Punct::Plus),
            (Some(b'-'), _) => Some(Punct::Minus),
            (Some(b'*'), _) => Some(Punct::Star),
            (Some(b'/'), _) => Some(Punct::Slash),
            _ => None,
        };
        match kind {
            Some(punct) => {
                self.pos += 1;
                self.push(TokenKind::Punct(punct), start);
            }
            None => {
                let ch = self.source.text[self.pos..].chars().next().unwrap_or('?');
                self.pos += ch.len_utf8();
                self.error(start, format!("unexpected character `{ch}`"));
            }
        }
    }
}

/// First source id used by single-file compilations.
pub const DEFAULT_SOURCE_ID: SourceId = SourceId(0);
