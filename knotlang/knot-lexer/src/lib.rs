#![forbid(unsafe_code)]
#![deny(missing_docs)]

//! Lexical analysis for KnotLang (ARCH-003 §4.1).
//!
//! Tokens always carry a [`Span`]; source positions are never discarded.

use knot_diagnostics::{Diagnostic, DiagnosticCode};
use knot_source::{SourceFile, SourceId, Span};

/// Maximum accepted source size in bytes for untrusted input (§11.2).
pub const MAX_SOURCE_BYTES: usize = 4 * 1024 * 1024;
/// Maximum number of tokens produced by one `tokenize` call, including EOF.
pub const MAX_TOKENS: usize = 20_000;
/// Maximum decoded byte length of a single string, byte-string, number or word lexeme.
pub const MAX_LITERAL_BYTES: usize = 64 * 1024;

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
    /// `struct`
    Struct,
    /// `enum`
    Enum,
    /// `match` (soft keyword; also valid as an identifier)
    Match,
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
            "struct" => Self::Struct,
            "enum" => Self::Enum,
            "match" => Self::Match,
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
    /// `!=`
    BangEq,
    /// `<`
    Lt,
    /// `<=`
    LtEq,
    /// `>`
    Gt,
    /// `>=`
    GtEq,
    /// `&`
    Amp,
    /// `&&`
    AmpAmp,
    /// `|`
    Pipe,
    /// `||`
    PipePipe,
    /// `!`
    Bang,
    /// `+`
    Plus,
    /// `-`
    Minus,
    /// `*`
    Star,
    /// `/`
    Slash,
    /// `%`
    Percent,
    /// `::`
    ColonColon,
    /// `.`
    Dot,
    /// `..`
    DotDot,
    /// `..=`
    DotDotEq,
    /// `^` (ADR-038)
    Caret,
    /// `<<` (ADR-038)
    Shl,
    /// `>>` (ADR-038)
    Shr,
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
///
/// Untrusted sources exceeding [`MAX_SOURCE_BYTES`], [`MAX_TOKENS`] or
/// [`MAX_LITERAL_BYTES`] produce a K101 diagnostic and terminate immediately
/// without panicking or emitting a truncated token stream (§11.2).
pub fn tokenize(source: &SourceFile) -> LexResult {
    if source.text.len() > MAX_SOURCE_BYTES {
        let span = Span::new(source.id, 0, 0);
        return LexResult {
            tokens: vec![Token {
                kind: TokenKind::Eof,
                span,
            }],
            diagnostics: vec![limit_diagnostic(
                format!("source exceeds MAX_SOURCE_BYTES ({MAX_SOURCE_BYTES})"),
                span,
            )],
        };
    }
    let mut lexer = Lexer {
        source,
        bytes: source.text.as_bytes(),
        pos: 0,
        tokens: Vec::new(),
        diagnostics: Vec::new(),
        aborted: false,
    };
    lexer.run();
    LexResult {
        tokens: lexer.tokens,
        diagnostics: lexer.diagnostics,
    }
}

fn limit_diagnostic(message: impl Into<String>, span: Span) -> Diagnostic {
    Diagnostic::error(DiagnosticCode::K101, message, Some(span))
        .with_help("reduce source size or split into smaller units")
}

/// Check before casting a byte offset to `u32`, saturating at `u32::MAX`.
fn checked_u32(offset: usize) -> u32 {
    if offset <= u32::MAX as usize {
        offset as u32
    } else {
        u32::MAX
    }
}

/// Avoid copying an arbitrarily long lexeme into a diagnostic message.
fn clipped(text: &str) -> String {
    const MAX_SHOWN: usize = 64;
    let mut end = text.len();
    for (chars, (index, _)) in text.char_indices().enumerate() {
        if chars == MAX_SHOWN {
            end = index;
            break;
        }
    }
    if end < text.len() {
        format!("{}...", &text[..end])
    } else {
        text.to_string()
    }
}

struct Lexer<'a> {
    source: &'a SourceFile,
    bytes: &'a [u8],
    pos: usize,
    tokens: Vec<Token>,
    diagnostics: Vec<Diagnostic>,
    aborted: bool,
}

impl Lexer<'_> {
    fn span(&self, start: usize) -> Span {
        Span::new(self.source.id, checked_u32(start), checked_u32(self.pos))
    }

    fn error(&mut self, start: usize, message: impl Into<String>) {
        self.diagnostics.push(
            Diagnostic::error(DiagnosticCode::K001, message, Some(self.span(start)))
                .with_help("remove or correct the invalid character or literal"),
        );
    }

    fn limit_error(&mut self, message: impl Into<String>) {
        self.aborted = true;
        let span = self.span(self.pos);
        self.diagnostics.push(limit_diagnostic(message, span));
    }

    fn push(&mut self, kind: TokenKind, start: usize) {
        if self.tokens.len() >= MAX_TOKENS {
            self.limit_error(format!("source exceeds MAX_TOKENS ({MAX_TOKENS})"));
            return;
        }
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
        while !self.aborted {
            self.skip_trivia();
            let start = self.pos;
            let Some(byte) = self.peek() else {
                break;
            };
            // Reserve one slot for the final EOF token.
            if self.tokens.len() + 1 >= MAX_TOKENS {
                self.limit_error(format!("source exceeds MAX_TOKENS ({MAX_TOKENS})"));
                break;
            }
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
        if self.aborted {
            // Keep the token stream well-formed for parser error recovery.
            if self.tokens.len() < MAX_TOKENS {
                self.push(TokenKind::Eof, self.pos);
            }
            return;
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
        if self.pos - start > MAX_LITERAL_BYTES {
            self.limit_error(format!(
                "literal exceeds MAX_LITERAL_BYTES ({MAX_LITERAL_BYTES})"
            ));
            return;
        }
        let text = &self.source.text[start..self.pos];
        if is_float {
            match text.parse::<f64>() {
                Ok(_) => self.push(TokenKind::Float(text.to_string()), start),
                Err(_) => {
                    self.error(start, format!("invalid float literal `{}`", clipped(text)));
                    self.push(TokenKind::Float("0.0".into()), start);
                }
            }
        } else {
            match text.parse::<u64>() {
                Ok(value) => self.push(TokenKind::Int(value), start),
                Err(_) => {
                    self.error(
                        start,
                        format!("integer literal `{}` out of u64 range", clipped(text)),
                    );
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
        if self.pos - start > MAX_LITERAL_BYTES {
            self.limit_error(format!(
                "literal exceeds MAX_LITERAL_BYTES ({MAX_LITERAL_BYTES})"
            ));
            return;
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
            if self.pos - start > MAX_LITERAL_BYTES.saturating_add(2) {
                self.limit_error(format!(
                    "literal exceeds MAX_LITERAL_BYTES ({MAX_LITERAL_BYTES})"
                ));
                return;
            }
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
            if value.len() > MAX_LITERAL_BYTES {
                self.limit_error(format!(
                    "literal exceeds MAX_LITERAL_BYTES ({MAX_LITERAL_BYTES})"
                ));
                return;
            }
        }
        if self.aborted {
            return;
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
            (Some(b'|'), Some(b'|')) => {
                self.pos += 1;
                Some(Punct::PipePipe)
            }
            (Some(b'|'), _) => Some(Punct::Pipe),
            (Some(b':'), Some(b':')) => {
                self.pos += 1;
                Some(Punct::ColonColon)
            }
            (Some(b':'), _) => Some(Punct::Colon),
            (Some(b'.'), Some(b'.')) if self.peek_at(2) == Some(b'=') => {
                self.pos += 2;
                Some(Punct::DotDotEq)
            }
            (Some(b'.'), Some(b'.')) => {
                self.pos += 1;
                Some(Punct::DotDot)
            }
            (Some(b'.'), _) => Some(Punct::Dot),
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
            (Some(b'!'), Some(b'=')) => {
                self.pos += 1;
                Some(Punct::BangEq)
            }
            (Some(b'!'), _) => Some(Punct::Bang),
            (Some(b'<'), Some(b'=')) => {
                self.pos += 1;
                Some(Punct::LtEq)
            }
            (Some(b'<'), Some(b'<')) => {
                self.pos += 1;
                Some(Punct::Shl)
            }
            (Some(b'<'), _) => Some(Punct::Lt),
            (Some(b'>'), Some(b'=')) => {
                self.pos += 1;
                Some(Punct::GtEq)
            }
            (Some(b'>'), Some(b'>')) => {
                self.pos += 1;
                Some(Punct::Shr)
            }
            (Some(b'>'), _) => Some(Punct::Gt),
            (Some(b'&'), Some(b'&')) => {
                self.pos += 1;
                Some(Punct::AmpAmp)
            }
            (Some(b'&'), _) => Some(Punct::Amp),
            (Some(b'^'), _) => Some(Punct::Caret),
            (Some(b'+'), _) => Some(Punct::Plus),
            (Some(b'-'), _) => Some(Punct::Minus),
            (Some(b'*'), _) => Some(Punct::Star),
            (Some(b'/'), _) => Some(Punct::Slash),
            (Some(b'%'), _) => Some(Punct::Percent),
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
