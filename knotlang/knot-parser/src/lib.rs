#![forbid(unsafe_code)]
#![deny(missing_docs)]

//! Recursive-descent parser for KnotLang (ARCH-003 §4.2).
//!
//! The parser builds a stable AST with source spans, reports recoverable syntax
//! errors, performs no semantic checks and emits no LBM instructions.

use std::cell::Cell;
use std::rc::Rc;

use knot_ast::*;
use knot_diagnostics::{Diagnostic, DiagnosticCode};
use knot_lexer::{Keyword, Punct, Token, TokenKind, tokenize};
use knot_source::{SourceFile, Span};

/// Re-export of the untrusted source size limit (§11.2).
pub use knot_lexer::MAX_SOURCE_BYTES;

/// Maximum recursion depth for type, expression and statement parsing (§11.2).
pub const MAX_DEPTH: usize = 64;

/// Bound on the legacy `TypeExpr::name` spelling produced by the parser.
const MAX_TYPE_NAME_BYTES: usize = 4096;

/// Result of parsing a source file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParseResult {
    /// AST when the top-level `module` declaration was present.
    pub module: Option<Module>,
    /// Recoverable syntax diagnostics.
    pub diagnostics: Vec<Diagnostic>,
    /// Explicit `pub` / `private` annotations on top-level declarations (ADR-036 D1).
    pub visibility: Vec<VisibilityAnnotation>,
}

/// Tokenize and parse `source`.
pub fn parse(source: &SourceFile) -> ParseResult {
    let lexed = tokenize(source);
    let mut result = parse_tokens(source, &lexed.tokens);
    let mut diagnostics = lexed.diagnostics;
    diagnostics.append(&mut result.diagnostics);
    result.diagnostics = diagnostics;
    result
}

/// Parse an existing token stream against `source`.
pub fn parse_tokens(source: &SourceFile, tokens: &[Token]) -> ParseResult {
    let mut parser = Parser {
        source,
        tokens,
        pos: 0,
        diagnostics: Vec::new(),
        depth: Rc::new(Cell::new(0)),
        depth_limit_reported: false,
        allow_struct_literal: true,
        visibility: Vec::new(),
    };
    let module = parser.parse_module();
    ParseResult {
        module,
        diagnostics: parser.diagnostics,
        visibility: parser.visibility,
    }
}

struct Parser<'a> {
    source: &'a SourceFile,
    tokens: &'a [Token],
    pos: usize,
    diagnostics: Vec<Diagnostic>,
    depth: Rc<Cell<usize>>,
    depth_limit_reported: bool,
    /// Whether `Ident { ... }` starts a struct literal. Disabled while parsing
    /// an `if` condition so `if flag { ... }` stays unambiguous.
    allow_struct_literal: bool,
    /// Explicit visibility annotations collected at top-level declarations.
    visibility: Vec<VisibilityAnnotation>,
}

/// Decrements the parser's recursion depth on every exit path, including `?`.
struct DepthGuard(Rc<Cell<usize>>);

impl Drop for DepthGuard {
    fn drop(&mut self) {
        self.0.set(self.0.get().saturating_sub(1));
    }
}

enum TypeTask<'a> {
    Node(&'a StructuredType),
    Text(&'static str),
    ArraySuffix(usize),
}

fn bounded_push(out: &mut String, text: &str) -> bool {
    if out.len().saturating_add(text.len()) > MAX_TYPE_NAME_BYTES {
        out.push_str("...");
        return false;
    }
    out.push_str(text);
    true
}

/// Canonical spelling of a type expression in one O(n) pass.
///
/// Avoids `StructuredType::display`, which recursively allocates a fresh
/// `String` at every nesting level and is quadratic on nested types (§11.2).
fn canonical_type_name(expr: &TypeExpression) -> String {
    let mut out = String::new();
    let mut stack = vec![TypeTask::Node(&expr.kind)];
    while let Some(task) = stack.pop() {
        let alive = match task {
            TypeTask::Node(node) => match node {
                StructuredType::Base(name) => bounded_push(&mut out, name),
                StructuredType::Tuple(items) => {
                    if !bounded_push(&mut out, "(") {
                        break;
                    }
                    stack.push(TypeTask::Text(")"));
                    for (index, item) in items.iter().enumerate().rev() {
                        stack.push(TypeTask::Node(item));
                        if index > 0 {
                            stack.push(TypeTask::Text(", "));
                        }
                    }
                    true
                }
                StructuredType::Array(inner, len) => {
                    if !bounded_push(&mut out, "[") {
                        break;
                    }
                    stack.push(TypeTask::ArraySuffix(*len));
                    stack.push(TypeTask::Node(inner));
                    true
                }
                StructuredType::Option(inner) => {
                    if !bounded_push(&mut out, "Option<") {
                        break;
                    }
                    stack.push(TypeTask::Text(">"));
                    stack.push(TypeTask::Node(inner));
                    true
                }
                StructuredType::Result(ok, err) => {
                    if !bounded_push(&mut out, "Result<") {
                        break;
                    }
                    stack.push(TypeTask::Text(">"));
                    stack.push(TypeTask::Node(err));
                    stack.push(TypeTask::Text(", "));
                    stack.push(TypeTask::Node(ok));
                    true
                }
                StructuredType::Reference(inner) => {
                    if !bounded_push(&mut out, "&") {
                        break;
                    }
                    stack.push(TypeTask::Node(inner));
                    true
                }
                StructuredType::Applied(name, args) => {
                    if !bounded_push(&mut out, name) || !bounded_push(&mut out, "<") {
                        break;
                    }
                    stack.push(TypeTask::Text(">"));
                    for (index, item) in args.iter().enumerate().rev() {
                        stack.push(TypeTask::Node(item));
                        if index > 0 {
                            stack.push(TypeTask::Text(", "));
                        }
                    }
                    true
                }
            },
            TypeTask::Text(text) => bounded_push(&mut out, text),
            TypeTask::ArraySuffix(len) => {
                let suffix = format!("; {len}]");
                bounded_push(&mut out, &suffix)
            }
        };
        if !alive {
            break;
        }
    }
    out
}

impl Parser<'_> {
    fn enter_depth(&mut self, span: Span) -> Option<DepthGuard> {
        if self.depth.get() >= MAX_DEPTH {
            if !self.depth_limit_reported {
                self.depth_limit_reported = true;
                self.diagnostics.push(Diagnostic::error(
                    DiagnosticCode::K001,
                    format!("maximum parser recursion depth ({MAX_DEPTH}) exceeded"),
                    Some(span),
                ));
            }
            return None;
        }
        self.depth.set(self.depth.get() + 1);
        Some(DepthGuard(Rc::clone(&self.depth)))
    }

    fn token(&self) -> &Token {
        self.tokens.get(self.pos).unwrap_or_else(|| {
            self.tokens
                .last()
                .expect("tokenize always appends an EOF token")
        })
    }

    fn kind(&self) -> &TokenKind {
        &self.token().kind
    }

    fn span(&self) -> Span {
        self.token().span
    }

    fn bump(&mut self) -> Token {
        let token = self.token().clone();
        if self.pos + 1 < self.tokens.len() {
            self.pos += 1;
        }
        token
    }

    fn error(&mut self, message: impl Into<String>, span: Span) {
        self.diagnostics
            .push(Diagnostic::error(DiagnosticCode::K101, message, Some(span)));
    }

    fn at_keyword(&self, keyword: Keyword) -> bool {
        matches!(self.kind(), TokenKind::Keyword(k) if *k == keyword)
    }

    fn at_punct(&self, punct: Punct) -> bool {
        matches!(self.kind(), TokenKind::Punct(p) if *p == punct)
    }

    fn at_word(&self, word: &str) -> bool {
        match self.kind() {
            TokenKind::Ident(text) => text == word,
            TokenKind::Keyword(keyword) => Keyword::from_word(word) == Some(*keyword),
            _ => false,
        }
    }

    fn eat_keyword(&mut self, keyword: Keyword) -> bool {
        if self.at_keyword(keyword) {
            self.bump();
            true
        } else {
            false
        }
    }

    fn eat_punct(&mut self, punct: Punct) -> bool {
        if self.at_punct(punct) {
            self.bump();
            true
        } else {
            false
        }
    }

    fn expect_keyword(&mut self, keyword: Keyword, label: &str) -> bool {
        if self.eat_keyword(keyword) {
            true
        } else {
            self.error(format!("expected `{label}`"), self.span());
            false
        }
    }

    fn expect_punct(&mut self, punct: Punct, label: &str) -> bool {
        if self.eat_punct(punct) {
            true
        } else {
            self.error(format!("expected `{label}`"), self.span());
            false
        }
    }

    fn expect_punct_span(&mut self, punct: Punct, label: &str) -> Option<Span> {
        if self.at_punct(punct) {
            Some(self.bump().span)
        } else {
            self.error(format!("expected `{label}`"), self.span());
            None
        }
    }

    /// Soft keywords may still be used as identifiers in existing declarations.
    fn at_soft_ident(&self) -> bool {
        matches!(
            self.kind(),
            TokenKind::Ident(_)
                | TokenKind::Keyword(
                    Keyword::Type
                        | Keyword::Provenance
                        | Keyword::AuthorizedBy
                        | Keyword::RequireRuntimeCheck
                        | Keyword::Struct
                        | Keyword::Enum
                        | Keyword::Match
                )
        )
    }

    fn expect_ident(&mut self, label: &str) -> Option<Word> {
        if self.at_soft_ident() {
            let text = self.soft_word_text();
            let span = self.span();
            self.bump();
            Some(Word { text, span })
        } else {
            self.error(format!("expected {label}"), self.span());
            None
        }
    }

    fn soft_word_text(&self) -> String {
        match self.kind() {
            TokenKind::Ident(text) => text.clone(),
            TokenKind::Keyword(keyword) => match keyword {
                Keyword::Type => "type".to_string(),
                Keyword::Provenance => "provenance".to_string(),
                Keyword::AuthorizedBy => "authorized_by".to_string(),
                Keyword::RequireRuntimeCheck => "require_runtime_check".to_string(),
                Keyword::Struct => "struct".to_string(),
                Keyword::Enum => "enum".to_string(),
                Keyword::Match => "match".to_string(),
                _ => unreachable!("soft keyword expected"),
            },
            _ => unreachable!("soft keyword expected"),
        }
    }

    fn expect_str(&mut self, label: &str) -> Option<(String, Span)> {
        match self.kind() {
            TokenKind::Str(text) => {
                let text = text.clone();
                let span = self.span();
                self.bump();
                Some((text, span))
            }
            _ => {
                self.error(format!("expected {label}"), self.span());
                None
            }
        }
    }

    fn expect_int(&mut self, label: &str) -> Option<u64> {
        match self.kind() {
            TokenKind::Int(value) => {
                let value = *value;
                self.bump();
                Some(value)
            }
            _ => {
                self.error(format!("expected {label}"), self.span());
                None
            }
        }
    }

    /// Positional soft visibility prefix (`pub` / `private`) before a top-level
    /// `fn`, `type`, `struct` or `enum` declaration (ADR-036 D1). These words
    /// remain ordinary identifiers everywhere else and are not `Keyword`s.
    fn at_visibility(&self) -> Option<Visibility> {
        let TokenKind::Ident(text) = self.kind() else {
            return None;
        };
        let visibility = match text.as_str() {
            "pub" => Visibility::Pub,
            "private" => Visibility::Private,
            _ => return None,
        };
        let follows_decl = matches!(
            self.tokens.get(self.pos + 1).map(|token| &token.kind),
            Some(TokenKind::Keyword(
                Keyword::Fn | Keyword::Type | Keyword::Struct | Keyword::Enum
            ))
        );
        follows_decl.then_some(visibility)
    }

    fn at_visibility_type_decl(&self) -> bool {
        matches!(
            self.tokens.get(self.pos + 1).map(|token| &token.kind),
            Some(TokenKind::Keyword(
                Keyword::Type | Keyword::Struct | Keyword::Enum
            ))
        ) && self.at_visibility().is_some()
    }

    fn record_visibility(&mut self, visibility: Visibility, keyword_span: Span, decl_span: Span) {
        if visibility != Visibility::Inherited {
            self.visibility.push(VisibilityAnnotation {
                decl_span,
                visibility,
                keyword_span,
            });
        }
    }

    fn at_item_start(&self) -> bool {
        matches!(
            self.kind(),
            TokenKind::Keyword(
                Keyword::Material
                    | Keyword::Symbol
                    | Keyword::Meaning
                    | Keyword::Harmony
                    | Keyword::Fn
                    | Keyword::Effect
                    | Keyword::Capability
                    | Keyword::Budget
                    | Keyword::Module
                    | Keyword::Type
                    | Keyword::Import
                    | Keyword::Struct
                    | Keyword::Enum
            )
        ) || self.at_visibility().is_some()
            || matches!(self.kind(), TokenKind::Eof)
    }

    fn skip_to_item(&mut self) {
        let start = self.pos;
        while !self.at_item_start() {
            self.bump();
            if self.pos >= self.tokens.len().saturating_sub(1) {
                break;
            }
        }
        if self.pos == start {
            self.bump();
        }
    }

    fn skip_to_stmt_boundary(&mut self) {
        let start = self.pos;
        while !matches!(self.kind(), TokenKind::Punct(Punct::Semi | Punct::RBrace))
            && !matches!(self.kind(), TokenKind::Eof)
        {
            self.bump();
        }
        if self.eat_punct(Punct::Semi) {
            return;
        }
        if self.pos == start
            && !matches!(
                self.kind(),
                TokenKind::Eof | TokenKind::Punct(Punct::Semi | Punct::RBrace)
            )
        {
            self.bump();
        }
    }

    fn parse_module(&mut self) -> Option<Module> {
        let start = self.span();
        if !self.expect_keyword(Keyword::Module, "module") {
            self.skip_to_item();
            return None;
        }
        let (name, name_span) = self.expect_str("module name string")?;
        self.expect_punct(Punct::Semi, ";");
        let header_span = Span::new(self.source.id, start.start, self.span().end);

        let mut effects = Vec::new();
        let mut capabilities = Vec::new();
        let mut budget = None;
        let mut imports = Vec::new();
        let mut type_decls = Vec::new();
        while matches!(
            self.kind(),
            TokenKind::Keyword(
                Keyword::Effect
                    | Keyword::Capability
                    | Keyword::Budget
                    | Keyword::Import
                    | Keyword::Type
                    | Keyword::Struct
                    | Keyword::Enum
            )
        ) || self.at_visibility_type_decl()
        {
            let before = self.pos;
            match self.kind() {
                TokenKind::Keyword(Keyword::Effect) => {
                    self.bump();
                    if let Some(word) = self.expect_ident("effect name") {
                        effects.push(word);
                    }
                    self.expect_punct(Punct::Semi, ";");
                }
                TokenKind::Keyword(Keyword::Capability) => {
                    if let Some(decl) = self.parse_capability() {
                        capabilities.push(decl);
                    }
                    self.skip_to_stmt_boundary();
                }
                TokenKind::Keyword(Keyword::Budget) => {
                    if let Some(decl) = self.parse_budget() {
                        budget = Some(decl);
                    }
                    self.skip_to_stmt_boundary();
                }
                TokenKind::Keyword(Keyword::Import) => {
                    if let Some(decl) = self.parse_import() {
                        imports.push(decl);
                    } else {
                        self.skip_to_stmt_boundary();
                    }
                }
                TokenKind::Keyword(Keyword::Type)
                | TokenKind::Keyword(Keyword::Struct)
                | TokenKind::Keyword(Keyword::Enum) => {
                    if let Some(decl) = self.parse_type_decl() {
                        type_decls.push(decl);
                    } else {
                        self.skip_to_stmt_boundary();
                    }
                }
                _ if self.at_visibility_type_decl() => {
                    let visibility = self.at_visibility().expect("visibility prefix");
                    let keyword_span = self.span();
                    self.bump();
                    if let Some(decl) = self.parse_type_decl() {
                        self.record_visibility(visibility, keyword_span, decl.span);
                        type_decls.push(decl);
                    } else {
                        self.skip_to_stmt_boundary();
                    }
                }
                _ => unreachable!(),
            }
            if self.pos == before {
                self.bump();
            }
        }

        let mut items = Vec::new();
        while !matches!(self.kind(), TokenKind::Eof) {
            let before = self.pos;
            match self.kind() {
                TokenKind::Keyword(Keyword::Material) => {
                    if let Some(item) = self.parse_material() {
                        items.push(Item::Material(item));
                    }
                }
                TokenKind::Keyword(Keyword::Symbol) => {
                    if let Some(item) = self.parse_symbol() {
                        items.push(Item::Symbol(item));
                    }
                }
                TokenKind::Keyword(Keyword::Meaning) => {
                    if let Some(item) = self.parse_meaning() {
                        items.push(Item::Meaning(item));
                    }
                }
                TokenKind::Keyword(Keyword::Harmony) => {
                    if let Some(item) = self.parse_harmony() {
                        items.push(Item::Harmony(item));
                    }
                }
                TokenKind::Keyword(Keyword::Fn) => {
                    if let Some(item) = self.parse_function() {
                        items.push(Item::Function(item));
                    }
                }
                TokenKind::Keyword(Keyword::Import) => {
                    if let Some(decl) = self.parse_import() {
                        imports.push(decl);
                    }
                }
                TokenKind::Keyword(Keyword::Type)
                | TokenKind::Keyword(Keyword::Struct)
                | TokenKind::Keyword(Keyword::Enum) => {
                    if let Some(decl) = self.parse_type_decl() {
                        type_decls.push(decl);
                    }
                }
                _ if self.at_visibility().is_some() => {
                    let visibility = self.at_visibility().expect("visibility prefix");
                    let keyword_span = self.span();
                    self.bump();
                    match self.kind() {
                        TokenKind::Keyword(Keyword::Fn) => {
                            if let Some(decl) = self.parse_function() {
                                self.record_visibility(visibility, keyword_span, decl.span);
                                items.push(Item::Function(decl));
                            }
                        }
                        TokenKind::Keyword(Keyword::Type)
                        | TokenKind::Keyword(Keyword::Struct)
                        | TokenKind::Keyword(Keyword::Enum) => {
                            if let Some(decl) = self.parse_type_decl() {
                                self.record_visibility(visibility, keyword_span, decl.span);
                                type_decls.push(decl);
                            }
                        }
                        _ => {
                            self.error("expected a top-level declaration", self.span());
                            self.skip_to_item();
                        }
                    }
                }
                _ => {
                    self.error("expected a top-level declaration", self.span());
                    self.skip_to_item();
                }
            }
            if self.pos == before {
                self.bump();
            }
        }

        Some(Module {
            header: ModuleHeader {
                name,
                name_span,
                effects,
                capabilities,
                budget,
                span: header_span,
            },
            items,
            span: Span::new(self.source.id, start.start, self.span().end),
            imports,
            type_decls,
        })
    }

    /// Soft keywords introducing optional capability clauses (§9.3).
    fn at_capability_clause(&self) -> bool {
        self.at_word("quota")
            || self.at_word("scope")
            || self.at_word("expiry")
            || self.at_word("delegation_policy")
            || self.at_word("revocation_id")
            || self.at_word("authorized_by")
    }

    fn parse_capability(&mut self) -> Option<CapabilityDecl> {
        let start = self.span();
        self.bump(); // capability
        let (id, id_span) = self.expect_str("capability id string")?;
        let operation = self.expect_ident("capability operation")?;
        let (resource, resource_span) = self.expect_str("resource string")?;
        let mut quota = 0u64;
        let mut scope = None;
        let mut expiry = None;
        let mut delegation_policy = None;
        let mut revocation_id = None;
        let mut authorization_source = None;
        while self.at_capability_clause() {
            if self.at_word("quota") {
                self.bump();
                quota = self.expect_int("quota number")?;
            } else if self.at_word("scope") {
                self.bump();
                scope = Some(self.expect_str("scope string")?.0);
            } else if self.at_word("expiry") {
                self.bump();
                expiry = Some(self.expect_int("expiry number")?);
            } else if self.at_word("delegation_policy") {
                self.bump();
                let value_span = self.span();
                let value = self.expect_int("delegation_policy number")?;
                match u8::try_from(value) {
                    Ok(policy) => delegation_policy = Some(policy),
                    Err(_) => self.error(
                        format!("delegation_policy value `{value}` exceeds u8 range"),
                        value_span,
                    ),
                }
            } else if self.at_word("revocation_id") {
                self.bump();
                revocation_id = Some(self.expect_str("revocation id string")?.0);
            } else {
                self.bump(); // authorized_by
                authorization_source = Some(self.expect_str("authorizing identity string")?.0);
            }
        }
        let unexpected = !self.at_punct(Punct::Semi) && !matches!(self.kind(), TokenKind::Eof);
        if unexpected {
            self.error("expected `;` or capability clause", self.span());
        }
        let end = if self.at_punct(Punct::Semi) {
            self.span().end
        } else {
            self.tokens[self.pos.saturating_sub(1)].span.end
        };
        if unexpected {
            return None;
        }
        Some(CapabilityDecl {
            id: Word {
                text: id,
                span: id_span,
            },
            id_span,
            operation,
            resource: Word {
                text: resource,
                span: resource_span,
            },
            resource_span: Some(resource_span),
            quota,
            scope,
            expiry,
            delegation_policy,
            revocation_id,
            authorization_source,
            span: Span::new(self.source.id, start.start, end),
        })
    }

    fn parse_budget(&mut self) -> Option<BudgetDecl> {
        let start = self.span();
        self.bump(); // budget
        let mut fields = [0u64; 6];
        let names = ["fuel", "memory", "timeout", "input", "output", "capcalls"];
        for (index, name) in names.iter().enumerate() {
            if !self.at_word(name) {
                self.error(format!("expected budget field `{name}`"), self.span());
                return None;
            }
            self.bump();
            let value = self.expect_int("budget value")?;
            fields[index] = value;
        }
        Some(BudgetDecl {
            fuel: fields[0],
            memory: fields[1],
            timeout: fields[2],
            input: fields[3],
            output: fields[4],
            capcalls: u32::try_from(fields[5]).unwrap_or(u32::MAX),
            span: Span::new(self.source.id, start.start, self.span().end),
        })
    }

    fn parse_properties(&mut self) -> Vec<PropertyDecl> {
        let mut properties = Vec::new();
        while self.eat_keyword(Keyword::Property) {
            let before = self.pos;
            if let Some(name) = self.expect_ident("property name") {
                self.expect_punct(Punct::Colon, ":");
                if let Some((ty, type_expr)) = self.parse_type_pair() {
                    let mutable = self.eat_keyword(Keyword::Mutable);
                    let span = Span::new(self.source.id, name.span.start, self.span().end);
                    properties.push(PropertyDecl {
                        name,
                        ty,
                        mutable,
                        span,
                        type_expr: Some(type_expr),
                    });
                }
            }
            if !self.expect_punct(Punct::Semi, ";") {
                self.skip_to_stmt_boundary();
            }
            if self.pos == before {
                self.bump();
            }
        }
        properties
    }

    fn parse_type_pair(&mut self) -> Option<(TypeExpr, TypeExpression)> {
        let expr = self.parse_type_expression()?;
        let legacy = TypeExpr {
            name: canonical_type_name(&expr),
            structured: Some(expr.clone()),
            span: expr.span,
        };
        Some((legacy, expr))
    }

    fn parse_type_expression(&mut self) -> Option<TypeExpression> {
        let span = self.span();
        let _guard = self.enter_depth(span)?;
        let start = self.span();
        if self.eat_punct(Punct::Amp) {
            let inner = self.parse_type_expression()?;
            let span = Span::new(self.source.id, start.start, inner.span.end);
            return Some(TypeExpression {
                kind: StructuredType::Reference(Box::new(inner.kind)),
                span,
            });
        }
        let atom = self.parse_type_atom()?;
        if self.at_punct(Punct::Lt) {
            self.bump(); // <
            let mut args = Vec::new();
            loop {
                args.push(self.parse_type_expression()?);
                if !self.eat_punct(Punct::Comma) {
                    break;
                }
            }
            let close = self.expect_punct_span(Punct::Gt, ">")?;
            let span = Span::new(self.source.id, start.start, close.end);
            return match &atom.kind {
                StructuredType::Base(name) if name == "Option" && args.len() != 1 => {
                    self.error("`Option` expects exactly 1 type argument", span);
                    None
                }
                StructuredType::Base(name) if name == "Result" && args.len() != 2 => {
                    self.error("`Result` expects exactly 2 type arguments", span);
                    None
                }
                StructuredType::Base(name) if name == "Option" => Some(TypeExpression {
                    kind: StructuredType::Option(Box::new(args.pop().expect("arity checked").kind)),
                    span,
                }),
                StructuredType::Base(name) if name == "Result" => {
                    let mut it = args.into_iter();
                    Some(TypeExpression {
                        kind: StructuredType::Result(
                            Box::new(it.next().expect("arity checked").kind),
                            Box::new(it.next().expect("arity checked").kind),
                        ),
                        span,
                    })
                }
                StructuredType::Base(name) => Some(TypeExpression {
                    kind: StructuredType::Applied(
                        name.clone(),
                        args.into_iter().map(|arg| arg.kind).collect(),
                    ),
                    span,
                }),
                _ => {
                    self.error("expected a named type before `<`", atom.span);
                    None
                }
            };
        }
        Some(atom)
    }

    fn parse_type_atom(&mut self) -> Option<TypeExpression> {
        let span = self.span();
        let _guard = self.enter_depth(span)?;
        let start = self.span();
        match self.kind() {
            TokenKind::Ident(_)
            | TokenKind::Keyword(
                Keyword::Type
                | Keyword::Provenance
                | Keyword::AuthorizedBy
                | Keyword::RequireRuntimeCheck
                | Keyword::Struct
                | Keyword::Enum
                | Keyword::Match,
            ) => {
                let name = self.soft_word_text();
                let span = self.bump().span;
                Some(TypeExpression {
                    kind: StructuredType::Base(name),
                    span,
                })
            }
            TokenKind::Punct(Punct::LParen) => {
                self.bump();
                let mut items = Vec::new();
                let mut trailing_comma = false;
                while !self.at_punct(Punct::RParen) && !matches!(self.kind(), TokenKind::Eof) {
                    items.push(self.parse_type_expression()?);
                    if self.eat_punct(Punct::Comma) {
                        trailing_comma = true;
                    } else {
                        trailing_comma = false;
                        break;
                    }
                }
                let close = self.expect_punct_span(Punct::RParen, ")")?;
                let span = Span::new(self.source.id, start.start, close.end);
                if items.len() == 1 && !trailing_comma {
                    let inner = items.pop().expect("single tuple item");
                    return Some(TypeExpression {
                        kind: inner.kind,
                        span,
                    });
                }
                Some(TypeExpression {
                    kind: StructuredType::Tuple(items.into_iter().map(|item| item.kind).collect()),
                    span,
                })
            }
            TokenKind::Punct(Punct::LBracket) => {
                self.bump();
                let inner = self.parse_type_expression()?;
                if !self.expect_punct(Punct::Semi, ";") {
                    return None;
                }
                let len = self.expect_int("array length")?;
                let close = self.expect_punct_span(Punct::RBracket, "]")?;
                Some(TypeExpression {
                    kind: StructuredType::Array(Box::new(inner.kind), len as usize),
                    span: Span::new(self.source.id, start.start, close.end),
                })
            }
            _ => {
                self.error("expected a type name", self.span());
                None
            }
        }
    }

    fn parse_import(&mut self) -> Option<ImportDecl> {
        let start = self.span();
        self.bump(); // import
        let (path, path_span) = self.expect_str("import module path")?;
        let semi = self.expect_punct_span(Punct::Semi, ";")?;
        Some(ImportDecl {
            path,
            path_span,
            span: Span::new(self.source.id, start.start, semi.end),
        })
    }

    fn parse_type_decl(&mut self) -> Option<TypeDecl> {
        let start = self.span();
        // Explicit `struct` / `enum` keywords normalize to the same `TypeDecl`
        // shape as legacy `type`, so KSIR, canonical hashes and golden vectors
        // are byte-identical.
        let explicit = match self.kind() {
            TokenKind::Keyword(Keyword::Struct) => Some(true),
            TokenKind::Keyword(Keyword::Enum) => Some(false),
            _ => None,
        };
        self.bump(); // type / struct / enum
        let name = self.expect_ident("type name")?;
        if explicit == Some(true) && !self.at_punct(Punct::LBrace) {
            self.error("expected `{` for `struct` declaration", self.span());
            return None;
        }
        if explicit != Some(true) && self.eat_punct(Punct::Eq) {
            let mut variants = Vec::new();
            loop {
                let variant_start = self.span();
                let variant_name = self.expect_ident("type variant name")?;
                let payload = if self.eat_punct(Punct::LParen) {
                    let ty = self.parse_type_expression()?;
                    self.expect_punct_span(Punct::RParen, ")")?;
                    Some(ty)
                } else {
                    None
                };
                let variant_end = self.tokens[self.pos.saturating_sub(1)].span.end;
                variants.push(TypeVariantDecl {
                    name: variant_name,
                    payload,
                    span: Span::new(self.source.id, variant_start.start, variant_end),
                });
                if !self.eat_punct(Punct::Pipe) {
                    break;
                }
            }
            let semi = self.expect_punct_span(Punct::Semi, ";")?;
            return Some(TypeDecl {
                name,
                fields: Vec::new(),
                variants,
                span: Span::new(self.source.id, start.start, semi.end),
            });
        }
        if !self.expect_punct(Punct::LBrace, "{") {
            return None;
        }
        let mut fields = Vec::new();
        let mut variants = Vec::new();
        // `type Name { field: T; ... }` is a struct declaration;
        // `type Name { VariantA(T); VariantB; }` is the equivalent enum form of
        // `type Name = VariantA(T) | VariantB;`. They cannot be mixed.
        let mut kind: Option<bool> = None; // Some(true) = enum variants
        while !self.at_punct(Punct::RBrace) && !matches!(self.kind(), TokenKind::Eof) {
            let decl_start = self.span();
            self.eat_keyword(Keyword::Property);
            let Some(decl_name) = self.expect_ident("type field or variant name") else {
                break;
            };
            if self.at_punct(Punct::Colon) {
                if explicit == Some(false) {
                    self.error("expected enum variant, not a struct field", decl_name.span);
                    break;
                }
                if kind == Some(true) {
                    self.error(
                        "cannot mix struct fields and enum variants in one type declaration",
                        decl_name.span,
                    );
                    break;
                }
                kind = Some(false);
                self.bump(); // :
                let Some(ty) = self.parse_type_expression() else {
                    break;
                };
                if !self.expect_punct(Punct::Semi, ";") {
                    self.skip_to_stmt_boundary();
                }
                let decl_end = self.tokens[self.pos.saturating_sub(1)].span.end;
                fields.push(TypeFieldDecl {
                    name: decl_name,
                    ty,
                    span: Span::new(self.source.id, decl_start.start, decl_end),
                });
            } else {
                if explicit == Some(true) {
                    self.error(
                        "expected struct field `name: Type;`, not an enum variant",
                        decl_name.span,
                    );
                    break;
                }
                if kind == Some(false) {
                    self.error(
                        "cannot mix struct fields and enum variants in one type declaration",
                        decl_name.span,
                    );
                    break;
                }
                kind = Some(true);
                let payload = if self.eat_punct(Punct::LParen) {
                    let ty = self.parse_type_expression()?;
                    self.expect_punct_span(Punct::RParen, ")")?;
                    Some(ty)
                } else {
                    None
                };
                if !self.expect_punct(Punct::Semi, ";") {
                    self.skip_to_stmt_boundary();
                }
                let decl_end = self.tokens[self.pos.saturating_sub(1)].span.end;
                variants.push(TypeVariantDecl {
                    name: decl_name,
                    payload,
                    span: Span::new(self.source.id, decl_start.start, decl_end),
                });
            }
        }
        let close = self.expect_punct_span(Punct::RBrace, "}")?;
        Some(TypeDecl {
            name,
            fields,
            variants,
            span: Span::new(self.source.id, start.start, close.end),
        })
    }

    fn parse_provenance(&mut self) -> Option<ProvenanceDecl> {
        let start = self.span();
        self.bump(); // provenance
        let (source, source_span) = self.expect_str("provenance source")?;
        let (description, description_span) = self.expect_str("provenance description")?;
        let semi = self.expect_punct_span(Punct::Semi, ";")?;
        Some(ProvenanceDecl {
            source,
            source_span,
            description,
            description_span,
            span: Span::new(self.source.id, start.start, semi.end),
        })
    }

    fn parse_effect_names(&mut self) -> Vec<Word> {
        let mut effects = Vec::new();
        while self.eat_keyword(Keyword::Effect) {
            if let Some(word) = self.expect_ident("effect name") {
                effects.push(word);
            }
            self.expect_punct(Punct::Semi, ";");
        }
        effects
    }

    fn parse_material(&mut self) -> Option<MaterialDecl> {
        let start = self.span();
        self.bump(); // material
        let name = self.expect_ident("material name")?;
        self.expect_punct(Punct::LBrace, "{");
        let mut state = None;
        let mut effects = Vec::new();
        let mut properties = Vec::new();
        let mut provenance = None;
        let mut type_expr = None;
        while !self.at_punct(Punct::RBrace) && !matches!(self.kind(), TokenKind::Eof) {
            let before = self.pos;
            if self.at_keyword(Keyword::Property) {
                properties.extend(self.parse_properties());
            } else if self.eat_keyword(Keyword::State) {
                state = self.expect_ident("state name");
                self.expect_punct(Punct::Semi, ";");
            } else if self.at_keyword(Keyword::Effect) {
                effects.extend(self.parse_effect_names());
            } else if self.at_keyword(Keyword::Provenance) {
                provenance = self.parse_provenance();
            } else if self.eat_keyword(Keyword::Type) {
                type_expr = self.parse_type_expression();
                self.expect_punct(Punct::Semi, ";");
            } else {
                self.error(
                    "expected `property`, `state`, `effect`, `provenance` or `type`",
                    self.span(),
                );
                self.skip_to_stmt_boundary();
            }
            if self.pos == before {
                self.bump();
            }
        }
        self.expect_punct(Punct::RBrace, "}");
        Some(MaterialDecl {
            name,
            properties,
            state,
            effects,
            span: Span::new(self.source.id, start.start, self.span().end),
            provenance,
            type_expr,
        })
    }

    fn parse_symbol(&mut self) -> Option<SymbolDecl> {
        let start = self.span();
        self.bump(); // symbol
        let name = self.expect_ident("symbol name")?;
        self.expect_punct(Punct::LBrace, "{");
        let mut representation = None;
        let mut source = None;
        let mut properties = Vec::new();
        let mut type_expr = None;
        while !self.at_punct(Punct::RBrace) && !matches!(self.kind(), TokenKind::Eof) {
            let before = self.pos;
            if self.eat_keyword(Keyword::Representation) {
                representation = self.expect_ident("representation kind");
                self.expect_punct(Punct::Semi, ";");
            } else if self.eat_keyword(Keyword::Source) {
                source = self.expect_ident("source node name");
                self.expect_punct(Punct::Semi, ";");
            } else if self.at_keyword(Keyword::Property) {
                properties.extend(self.parse_properties());
            } else if self.eat_keyword(Keyword::Type) {
                type_expr = self.parse_type_expression();
                self.expect_punct(Punct::Semi, ";");
            } else {
                self.error(
                    "expected `representation`, `source`, `property` or `type`",
                    self.span(),
                );
                self.skip_to_stmt_boundary();
            }
            if self.pos == before {
                self.bump();
            }
        }
        self.expect_punct(Punct::RBrace, "}");
        Some(SymbolDecl {
            name,
            representation: representation?,
            source,
            properties,
            span: Span::new(self.source.id, start.start, self.span().end),
            type_expr,
        })
    }

    fn parse_meaning(&mut self) -> Option<MeaningDecl> {
        let start = self.span();
        self.bump(); // meaning
        let name = self.expect_ident("meaning name")?;
        self.expect_punct(Punct::LBrace, "{");
        let mut intent = None;
        let mut intent_span = None;
        let mut scope = None;
        let mut priority = 1;
        let mut authority = None;
        let mut authority_kind = None;
        let mut authorized_by = None;
        let mut authorized_by_span = None;
        let mut require_runtime_check = false;
        let mut require_runtime_check_span = None;
        let mut evidence = Vec::new();
        let mut conditions = Vec::new();
        let mut conditions_span: Option<Span> = None;
        while !self.at_punct(Punct::RBrace) && !matches!(self.kind(), TokenKind::Eof) {
            let before = self.pos;
            if self.eat_keyword(Keyword::Intent) {
                if let Some((text, span)) = self.expect_str("intent description") {
                    intent = Some(text);
                    intent_span = Some(span);
                }
                self.expect_punct(Punct::Semi, ";");
            } else if self.eat_keyword(Keyword::Scope) {
                scope = self.expect_ident("scope node name");
                self.expect_punct(Punct::Semi, ";");
            } else if self.eat_keyword(Keyword::Priority) {
                priority = u32::try_from(self.expect_int("priority value")?).unwrap_or(u32::MAX);
                self.expect_punct(Punct::Semi, ";");
            } else if self.eat_keyword(Keyword::Authority) {
                let word = self.expect_ident("authority kind");
                if let Some(word) = word {
                    authority_kind = match word.text.as_str() {
                        "Declared" | "Derived" | "Authorized" => Some(word.text.clone()),
                        // `Verified` is deliberately not supported here (ARCH-003 §6.6).
                        _ => None,
                    };
                    authority = Some(word);
                }
                self.expect_punct(Punct::Semi, ";");
            } else if self.eat_keyword(Keyword::Evidence) {
                if let Some(word) = self.expect_ident("evidence effect") {
                    evidence.push(word);
                }
                self.expect_punct(Punct::Semi, ";");
            } else if self.eat_keyword(Keyword::Condition) {
                if let Some((text, span)) = self.expect_str("condition description") {
                    conditions.push(Word { text, span });
                    conditions_span = Some(match conditions_span {
                        Some(previous) => previous.merge(span),
                        None => span,
                    });
                }
                self.expect_punct(Punct::Semi, ";");
            } else if self.eat_keyword(Keyword::AuthorizedBy) {
                if let Some((id, span)) = self.expect_str("authorizing identity") {
                    authorized_by = Some(id);
                    authorized_by_span = Some(span);
                }
                self.expect_punct(Punct::Semi, ";");
            } else if self.at_keyword(Keyword::RequireRuntimeCheck) {
                let kw_span = self.bump().span;
                let enabled = if self.eat_keyword(Keyword::False) {
                    false
                } else {
                    self.eat_keyword(Keyword::True);
                    true
                };
                let semi = self.expect_punct_span(Punct::Semi, ";");
                require_runtime_check = enabled;
                if let Some(semi) = semi {
                    require_runtime_check_span =
                        Some(Span::new(self.source.id, kw_span.start, semi.end));
                }
            } else {
                self.error(
                    "expected `intent`, `scope`, `priority`, `authority`, `evidence`, `condition`, `authorized_by` or `require_runtime_check`",
                    self.span(),
                );
                self.skip_to_stmt_boundary();
            }
            if self.pos == before {
                self.bump();
            }
        }
        self.expect_punct(Punct::RBrace, "}");
        let scope = scope?;
        Some(MeaningDecl {
            name,
            intent: intent?,
            intent_span: intent_span.unwrap_or(Span::new(self.source.id, start.start, start.end)),
            scope_span: Some(scope.span),
            scope,
            priority,
            authority: authority?,
            evidence,
            conditions,
            conditions_span,
            span: Span::new(self.source.id, start.start, self.span().end),
            authority_kind,
            authorized_by,
            authorized_by_span,
            require_runtime_check,
            require_runtime_check_span,
        })
    }

    fn parse_harmony(&mut self) -> Option<HarmonyDecl> {
        let start = self.span();
        self.bump(); // harmony
        let kind = match self.expect_ident("harmony relation kind")?.text.as_str() {
            "material_symbol" => HarmonyKind::MaterialSymbol,
            "symbol_meaning" => HarmonyKind::SymbolMeaning,
            "material_meaning" => HarmonyKind::MaterialMeaning,
            "cross_source" => HarmonyKind::CrossSource,
            other => {
                self.error(format!("unknown harmony relation kind `{other}`"), start);
                HarmonyKind::CrossSource
            }
        };
        let source = self.expect_ident("relation source")?;
        self.expect_punct(Punct::Arrow, "->");
        let target = self.expect_ident("relation target")?;
        self.expect_punct(Punct::LBrace, "{");
        let mut mapping = None;
        let mut mapping_span = None;
        let mut condition = None;
        let mut condition_span = None;
        while !self.at_punct(Punct::RBrace) && !matches!(self.kind(), TokenKind::Eof) {
            let before = self.pos;
            if self.eat_keyword(Keyword::Mapping) {
                if let Some((text, span)) = self.expect_str("mapping description") {
                    mapping = Some(text);
                    mapping_span = Some(span);
                }
                self.expect_punct(Punct::Semi, ";");
            } else if self.eat_keyword(Keyword::Condition) {
                if let Some((text, span)) = self.expect_str("condition description") {
                    condition = Some(text);
                    condition_span = Some(span);
                }
                self.expect_punct(Punct::Semi, ";");
            } else {
                self.error("expected `mapping` or `condition`", self.span());
                self.skip_to_stmt_boundary();
            }
            if self.pos == before {
                self.bump();
            }
        }
        self.expect_punct(Punct::RBrace, "}");
        Some(HarmonyDecl {
            kind,
            source,
            target,
            mapping,
            mapping_span,
            condition,
            condition_span,
            span: Span::new(self.source.id, start.start, self.span().end),
        })
    }

    fn parse_function(&mut self) -> Option<FunctionDecl> {
        let start = self.span();
        self.bump(); // fn
        let name = self.expect_ident("function name")?;
        let type_params = if self.at_punct(Punct::Lt) {
            self.bump(); // <
            let mut params = Vec::new();
            loop {
                params.push(self.expect_ident("type parameter name")?);
                if !self.eat_punct(Punct::Comma) {
                    break;
                }
            }
            if !self.expect_punct(Punct::Gt, ">") {
                return None;
            }
            params
        } else {
            Vec::new()
        };
        self.expect_punct(Punct::LParen, "(");
        let mut params = Vec::new();
        while !self.at_punct(Punct::RParen) && !matches!(self.kind(), TokenKind::Eof) {
            let param_start = self.span();
            let Some(param_name) = self.expect_ident("parameter name") else {
                break;
            };
            self.expect_punct(Punct::Colon, ":");
            let Some((ty, type_expr)) = self.parse_type_pair() else {
                break;
            };
            params.push(ParamDecl {
                name: param_name,
                ty,
                span: Span::new(self.source.id, param_start.start, self.span().end),
                type_expr: Some(type_expr),
            });
            if !self.eat_punct(Punct::Comma) {
                break;
            }
        }
        self.expect_punct(Punct::RParen, ")");
        let fn_span = Span::new(self.source.id, start.start, start.end);
        let (returns, type_expr, return_type_span, return_type_explicit) =
            if self.eat_punct(Punct::Arrow) {
                let (ty, expr) = self.parse_type_pair()?;
                let span = expr.span;
                (ty, Some(expr), span, true)
            } else {
                (
                    TypeExpr {
                        name: "unit".into(),
                        structured: None,
                        span: fn_span,
                    },
                    None,
                    fn_span,
                    false,
                )
            };
        self.expect_punct(Punct::LBrace, "{");
        let body = self.parse_block_body();
        self.expect_punct(Punct::RBrace, "}");
        Some(FunctionDecl {
            name,
            type_params,
            params,
            returns,
            body,
            span: Span::new(self.source.id, start.start, self.span().end),
            return_type_span,
            return_type_explicit,
            type_expr,
        })
    }

    /// Lookahead for `let Name { ... } = ...` (as opposed to `let name = Name { ... };`).
    fn at_let_struct_pattern(&self) -> bool {
        if !self.at_soft_ident() {
            return false;
        }
        matches!(
            self.tokens.get(self.pos + 1).map(|token| &token.kind),
            Some(TokenKind::Punct(Punct::LBrace))
        )
    }

    fn parse_tuple_destructure(&mut self) -> Option<LetPattern> {
        let open = self.span();
        self.bump(); // (
        let mut items = Vec::new();
        while !self.at_punct(Punct::RParen) && !matches!(self.kind(), TokenKind::Eof) {
            let item = if self.eat_punct(Punct::Comma) {
                self.error("expected binding name in tuple pattern", self.span());
                None
            } else if self.at_word("_") {
                self.bump();
                None
            } else {
                Some(self.expect_ident("tuple binding")?)
            };
            items.push(item);
            if !self.eat_punct(Punct::Comma) {
                break;
            }
        }
        let close = self.expect_punct_span(Punct::RParen, ")")?;
        if items.len() < 2 {
            self.error(
                "tuple destructuring requires at least 2 elements",
                Span::new(self.source.id, open.start, close.end),
            );
            return None;
        }
        Some(LetPattern::Tuple(
            items,
            Span::new(self.source.id, open.start, close.end),
        ))
    }

    fn parse_struct_destructure(&mut self) -> Option<LetPattern> {
        let start = self.span();
        let name = self.soft_word_text();
        self.bump();
        self.expect_punct(Punct::LBrace, "{");
        let mut fields = Vec::new();
        while !self.at_punct(Punct::RBrace) && !matches!(self.kind(), TokenKind::Eof) {
            let field = self.expect_ident("struct field name")?;
            let binding = if self.eat_punct(Punct::Colon) {
                if self.at_word("_") {
                    self.bump();
                    None
                } else {
                    Some(self.expect_ident("struct binding")?)
                }
            } else {
                Some(field.clone())
            };
            fields.push((field.text, binding));
            if !self.eat_punct(Punct::Comma) {
                break;
            }
        }
        let close = self.expect_punct_span(Punct::RBrace, "}")?;
        Some(LetPattern::Struct(
            name,
            fields,
            Span::new(self.source.id, start.start, close.end),
        ))
    }

    /// Parse `{ stmt* expr? }` in expression position.
    fn parse_block_expr(&mut self) -> Option<Expr> {
        let open = self.span();
        self.bump(); // {
        let mut stmts = Vec::new();
        let mut tail = None;
        while !self.at_punct(Punct::RBrace) && !matches!(self.kind(), TokenKind::Eof) {
            let before = self.pos;
            if matches!(
                self.kind(),
                TokenKind::Keyword(Keyword::Let | Keyword::Return | Keyword::If | Keyword::Match)
            ) {
                if let Some(stmt) = self.parse_stmt() {
                    stmts.push(stmt);
                }
            } else {
                let saved = self.allow_struct_literal;
                self.allow_struct_literal = true;
                let expr = self.parse_expr();
                self.allow_struct_literal = saved;
                let Some(expr) = expr else {
                    break;
                };
                tail = Some(Box::new(expr));
                if !self.at_punct(Punct::RBrace) {
                    self.error("expected `}` after block expression tail", self.span());
                    break;
                }
                break;
            }
            if self.pos == before {
                self.bump();
            }
        }
        let close = self.span();
        self.expect_punct(Punct::RBrace, "}");
        Some(Expr::Block(
            stmts,
            tail,
            Span::new(self.source.id, open.start, close.end),
        ))
    }

    fn parse_block_body(&mut self) -> Vec<Stmt> {
        let span = self.span();
        let Some(_guard) = self.enter_depth(span) else {
            return Vec::new();
        };
        let mut body = Vec::new();
        while !self.at_punct(Punct::RBrace) && !matches!(self.kind(), TokenKind::Eof) {
            let before = self.pos;
            if let Some(stmt) = self.parse_stmt() {
                body.push(stmt);
            }
            if self.pos == before {
                self.bump();
            }
        }
        body
    }

    fn parse_stmt(&mut self) -> Option<Stmt> {
        let span = self.span();
        let _guard = self.enter_depth(span)?;
        let start = self.span();
        match self.kind() {
            TokenKind::Keyword(Keyword::Let) => {
                self.bump();
                if self.at_punct(Punct::LParen) {
                    let pattern = self.parse_tuple_destructure()?;
                    self.expect_punct(Punct::Eq, "=");
                    let value = self.parse_expr()?;
                    let semi = self.expect_punct_span(Punct::Semi, ";")?;
                    return Some(Stmt::LetDestructure {
                        pattern,
                        value,
                        span: Span::new(self.source.id, start.start, semi.end),
                    });
                }
                if self.at_let_struct_pattern() {
                    let pattern = self.parse_struct_destructure()?;
                    self.expect_punct(Punct::Eq, "=");
                    let value = self.parse_expr()?;
                    let semi = self.expect_punct_span(Punct::Semi, ";")?;
                    return Some(Stmt::LetDestructure {
                        pattern,
                        value,
                        span: Span::new(self.source.id, start.start, semi.end),
                    });
                }
                let name = self.expect_ident("variable name")?;
                let ty = if self.eat_punct(Punct::Colon) {
                    Some(self.parse_type_pair()?.0)
                } else {
                    None
                };
                self.expect_punct(Punct::Eq, "=");
                let value = self.parse_expr()?;
                self.expect_punct(Punct::Semi, ";");
                Some(Stmt::Let {
                    name,
                    ty,
                    value,
                    span: Span::new(self.source.id, start.start, self.span().end),
                })
            }
            TokenKind::Keyword(Keyword::Return) => {
                self.bump();
                let value = if self.at_punct(Punct::Semi) {
                    None
                } else {
                    Some(self.parse_expr()?)
                };
                self.expect_punct(Punct::Semi, ";");
                Some(Stmt::Return {
                    value,
                    span: Span::new(self.source.id, start.start, self.span().end),
                })
            }
            TokenKind::Keyword(Keyword::If) => {
                self.bump();
                let saved = self.allow_struct_literal;
                self.allow_struct_literal = false;
                let condition = self.parse_expr();
                self.allow_struct_literal = saved;
                let condition = condition?;
                self.expect_punct(Punct::LBrace, "{");
                let then_body = self.parse_block_body();
                self.expect_punct(Punct::RBrace, "}");
                let else_body = if self.eat_keyword(Keyword::Else) {
                    if self.at_keyword(Keyword::If) {
                        let inner = self.parse_stmt()?;
                        vec![inner]
                    } else {
                        self.expect_punct(Punct::LBrace, "{");
                        let body = self.parse_block_body();
                        self.expect_punct(Punct::RBrace, "}");
                        body
                    }
                } else {
                    Vec::new()
                };
                Some(Stmt::If {
                    condition,
                    then_body,
                    else_body,
                    span: Span::new(self.source.id, start.start, self.span().end),
                })
            }
            TokenKind::Keyword(Keyword::Match) => {
                self.bump();
                let saved = self.allow_struct_literal;
                self.allow_struct_literal = false;
                let scrutinee = self.parse_expr();
                self.allow_struct_literal = saved;
                let scrutinee = scrutinee?;
                self.expect_punct(Punct::LBrace, "{");
                let mut arms = Vec::new();
                while !self.at_punct(Punct::RBrace) && !matches!(self.kind(), TokenKind::Eof) {
                    let arm_start = self.span();
                    let Some((pattern, guard)) = self.parse_match_pattern() else {
                        break;
                    };
                    // `=>` is lexed as `=` followed by `>` (the lexer's `->`
                    // arrow is `Punct::Arrow`), so consume both tokens.
                    if !self.expect_punct(Punct::Eq, "=>") || !self.expect_punct(Punct::Gt, "=>") {
                        break;
                    }
                    let (body, end) = if self.at_punct(Punct::LBrace) {
                        self.bump();
                        let stmts = self.parse_block_body();
                        let close = self.span();
                        self.expect_punct(Punct::RBrace, "}");
                        (MatchArmBody::Block(stmts), close.end)
                    } else {
                        let saved = self.allow_struct_literal;
                        self.allow_struct_literal = true;
                        let body = self.parse_expr();
                        self.allow_struct_literal = saved;
                        let Some(body) = body else {
                            break;
                        };
                        let end = body.span().end;
                        (MatchArmBody::Expr(body), end)
                    };
                    let arm_span = Span::new(self.source.id, arm_start.start, end);
                    arms.push(MatchArm {
                        pattern,
                        guard,
                        body,
                        span: arm_span,
                    });
                    if !self.eat_punct(Punct::Comma) && !self.starts_match_pattern() {
                        break;
                    }
                }
                if arms.is_empty() {
                    self.error("`match` requires at least one arm", start);
                }
                let close = self.span();
                self.expect_punct(Punct::RBrace, "}");
                Some(Stmt::Match {
                    scrutinee,
                    arms,
                    span: Span::new(self.source.id, start.start, close.end),
                })
            }
            _ => {
                self.error("expected `let`, `if` or `return` statement", start);
                self.skip_to_stmt_boundary();
                None
            }
        }
    }

    /// True when the current token can start a `match` arm pattern.
    fn starts_match_pattern(&self) -> bool {
        match self.kind() {
            TokenKind::Int(_) | TokenKind::Bytes(_) => true,
            TokenKind::Keyword(Keyword::True | Keyword::False) => true,
            TokenKind::Ident(_) => true,
            _ => self.at_soft_ident(),
        }
    }

    fn parse_match_pattern(&mut self) -> Option<(MatchPattern, Option<Expr>)> {
        let pattern = match self.kind() {
            TokenKind::Int(lo) => {
                let lo = *lo;
                self.bump();
                let inclusive = if self.eat_punct(Punct::DotDotEq) {
                    Some(true)
                } else if self.eat_punct(Punct::DotDot) {
                    Some(false)
                } else {
                    None
                };
                if let Some(inclusive) = inclusive {
                    let TokenKind::Int(hi) = *self.kind() else {
                        self.error("expected integer range upper bound", self.span());
                        return None;
                    };
                    self.bump();
                    MatchPattern::Range { lo, hi, inclusive }
                } else {
                    MatchPattern::Literal(MatchLiteral::Int(lo))
                }
            }
            TokenKind::Keyword(Keyword::True) => {
                self.bump();
                MatchPattern::Literal(MatchLiteral::Bool(true))
            }
            TokenKind::Keyword(Keyword::False) => {
                self.bump();
                MatchPattern::Literal(MatchLiteral::Bool(false))
            }
            TokenKind::Bytes(bytes) => {
                let bytes = bytes.clone();
                self.bump();
                MatchPattern::Literal(MatchLiteral::Bytes(bytes))
            }
            TokenKind::Ident(text) if text == "_" => {
                self.bump();
                MatchPattern::Wildcard
            }
            _ => {
                let enum_name = self.expect_ident("enum name")?;
                if !self.expect_punct(Punct::ColonColon, "::") {
                    return None;
                }
                let variant = self.expect_ident("variant name")?;
                let binding = if self.eat_punct(Punct::LParen) {
                    let name = self.expect_ident("payload binding")?;
                    if !self.expect_punct(Punct::RParen, ")") {
                        return None;
                    }
                    Some(name.text)
                } else {
                    None
                };
                MatchPattern::Enum(enum_name.text, variant.text, binding)
            }
        };
        let guard = if self.eat_keyword(Keyword::If) {
            let saved = self.allow_struct_literal;
            self.allow_struct_literal = false;
            let guard = self.parse_expr();
            self.allow_struct_literal = saved;
            Some(guard?)
        } else {
            None
        };
        Some((pattern, guard))
    }

    fn parse_expr(&mut self) -> Option<Expr> {
        let span = self.span();
        let _guard = self.enter_depth(span)?;
        self.parse_or()
    }

    /// `||` (lowest precedence, left-associative).
    fn parse_or(&mut self) -> Option<Expr> {
        let mut lhs = self.parse_and()?;
        while self.eat_punct(Punct::PipePipe) {
            let start = lhs.span();
            let rhs = self.parse_and()?;
            let span = Span::new(self.source.id, start.start, rhs.span().end);
            lhs = Expr::Binary {
                op: BinOp::Or,
                lhs: Box::new(lhs),
                rhs: Box::new(rhs),
                span,
            };
        }
        Some(lhs)
    }

    /// `&&` (left-associative).
    fn parse_and(&mut self) -> Option<Expr> {
        let mut lhs = self.parse_bit_or()?;
        while self.eat_punct(Punct::AmpAmp) {
            let start = lhs.span();
            let rhs = self.parse_bit_or()?;
            let span = Span::new(self.source.id, start.start, rhs.span().end);
            lhs = Expr::Binary {
                op: BinOp::And,
                lhs: Box::new(lhs),
                rhs: Box::new(rhs),
                span,
            };
        }
        Some(lhs)
    }

    /// `|` bitwise OR (ADR-038, left-associative, below `&&` and above `^`).
    fn parse_bit_or(&mut self) -> Option<Expr> {
        let mut lhs = self.parse_bit_xor()?;
        while self.eat_punct(Punct::Pipe) {
            let start = lhs.span();
            let rhs = self.parse_bit_xor()?;
            let span = Span::new(self.source.id, start.start, rhs.span().end);
            lhs = Expr::BitOp(BitOp::Or, Box::new(lhs), Box::new(rhs), span);
        }
        Some(lhs)
    }

    /// `^` bitwise XOR (ADR-038, left-associative).
    fn parse_bit_xor(&mut self) -> Option<Expr> {
        let mut lhs = self.parse_bit_and()?;
        while self.eat_punct(Punct::Caret) {
            let start = lhs.span();
            let rhs = self.parse_bit_and()?;
            let span = Span::new(self.source.id, start.start, rhs.span().end);
            lhs = Expr::BitOp(BitOp::Xor, Box::new(lhs), Box::new(rhs), span);
        }
        Some(lhs)
    }

    /// `&` bitwise AND (ADR-038, left-associative).
    fn parse_bit_and(&mut self) -> Option<Expr> {
        let mut lhs = self.parse_equality()?;
        while self.eat_punct(Punct::Amp) {
            let start = lhs.span();
            let rhs = self.parse_equality()?;
            let span = Span::new(self.source.id, start.start, rhs.span().end);
            lhs = Expr::BitOp(BitOp::And, Box::new(lhs), Box::new(rhs), span);
        }
        Some(lhs)
    }

    /// `==` and `!=` (left-associative).
    fn parse_equality(&mut self) -> Option<Expr> {
        let mut lhs = self.parse_relational()?;
        loop {
            let op = if self.eat_punct(Punct::EqEq) {
                BinOp::Eq
            } else if self.eat_punct(Punct::BangEq) {
                BinOp::Ne
            } else {
                break;
            };
            let start = lhs.span();
            let rhs = self.parse_relational()?;
            let span = Span::new(self.source.id, start.start, rhs.span().end);
            lhs = Expr::Binary {
                op,
                lhs: Box::new(lhs),
                rhs: Box::new(rhs),
                span,
            };
        }
        Some(lhs)
    }

    /// `<`, `<=`, `>` and `>=` (left-associative). The AST preserves `>` as
    /// `BinOp::Gt`; lowering flips it to `<` so KSIR and canonical hashes stay
    /// identical to the frozen 0.1 encoding (§5.5).
    fn parse_relational(&mut self) -> Option<Expr> {
        let mut lhs = self.parse_shift()?;
        loop {
            let op = if self.eat_punct(Punct::Lt) {
                BinOp::Lt
            } else if self.eat_punct(Punct::LtEq) {
                BinOp::Le
            } else if self.eat_punct(Punct::Gt) {
                BinOp::Gt
            } else if self.eat_punct(Punct::GtEq) {
                BinOp::Ge
            } else {
                break;
            };
            let start = lhs.span();
            let rhs = self.parse_shift()?;
            let span = Span::new(self.source.id, start.start, rhs.span().end);
            lhs = Expr::Binary {
                op,
                lhs: Box::new(lhs),
                rhs: Box::new(rhs),
                span,
            };
        }
        Some(lhs)
    }

    /// `<<` and `>>` shifts (ADR-038, left-associative, above `<`/`<=`).
    fn parse_shift(&mut self) -> Option<Expr> {
        let mut lhs = self.parse_additive()?;
        loop {
            let op = if self.eat_punct(Punct::Shl) {
                BitOp::Shl
            } else if self.eat_punct(Punct::Shr) {
                BitOp::Shr
            } else {
                break;
            };
            let start = lhs.span();
            let rhs = self.parse_additive()?;
            let span = Span::new(self.source.id, start.start, rhs.span().end);
            lhs = Expr::BitOp(op, Box::new(lhs), Box::new(rhs), span);
        }
        Some(lhs)
    }

    fn parse_additive(&mut self) -> Option<Expr> {
        let mut lhs = self.parse_multiplicative()?;
        loop {
            let op = if self.eat_punct(Punct::Plus) {
                BinOp::Add
            } else if self.eat_punct(Punct::Minus) {
                BinOp::Sub
            } else {
                break;
            };
            let start = lhs.span();
            let rhs = self.parse_multiplicative()?;
            let span = Span::new(self.source.id, start.start, rhs.span().end);
            lhs = Expr::Binary {
                op,
                lhs: Box::new(lhs),
                rhs: Box::new(rhs),
                span,
            };
        }
        Some(lhs)
    }

    fn parse_multiplicative(&mut self) -> Option<Expr> {
        let mut lhs = self.parse_unary()?;
        loop {
            let op = if self.eat_punct(Punct::Star) {
                BinOp::Mul
            } else if self.eat_punct(Punct::Slash) {
                BinOp::Div
            } else if self.eat_punct(Punct::Percent) {
                BinOp::Rem
            } else {
                break;
            };
            let start = lhs.span();
            let rhs = self.parse_unary()?;
            let span = Span::new(self.source.id, start.start, rhs.span().end);
            lhs = Expr::Binary {
                op,
                lhs: Box::new(lhs),
                rhs: Box::new(rhs),
                span,
            };
        }
        Some(lhs)
    }

    /// `!` (highest precedence, prefix and right-associative).
    fn parse_unary(&mut self) -> Option<Expr> {
        let span = self.span();
        let _guard = self.enter_depth(span)?;
        if self.eat_punct(Punct::Bang) {
            let start = span.start;
            let expr = self.parse_unary()?;
            let span = Span::new(self.source.id, start, expr.span().end);
            return Some(Expr::Unary {
                op: UnaryOp::Not,
                expr: Box::new(expr),
                span,
            });
        }
        self.parse_primary()
    }

    fn parse_primary(&mut self) -> Option<Expr> {
        let span = self.span();
        let _guard = self.enter_depth(span)?;
        let token = self.token().clone();
        let span = token.span;
        let expr = match token.kind {
            TokenKind::Int(value) => {
                self.bump();
                Expr::Int(value, span)
            }
            TokenKind::Keyword(Keyword::True) => {
                self.bump();
                Expr::Bool(true, span)
            }
            TokenKind::Keyword(Keyword::False) => {
                self.bump();
                Expr::Bool(false, span)
            }
            TokenKind::Str(text) => {
                self.bump();
                Expr::Str(text, span)
            }
            TokenKind::Bytes(bytes) => {
                self.bump();
                Expr::Bytes(bytes, span)
            }
            TokenKind::Ident(_)
            | TokenKind::Keyword(Keyword::Struct | Keyword::Enum | Keyword::Match) => {
                let name = self.soft_word_text();
                self.bump();
                if self.at_punct(Punct::ColonColon) {
                    self.parse_enum_make(name, span)?
                } else if self.at_punct(Punct::Lt) && self.at_generic_call_args() {
                    self.parse_generic_call(name, span)?
                } else if self.at_punct(Punct::LParen) {
                    self.parse_call_or_builtin(name, span)?
                } else if self.at_punct(Punct::LBrace) && self.allow_struct_literal {
                    self.parse_struct_pack(name, span)?
                } else {
                    Expr::Var(name, span)
                }
            }
            TokenKind::Keyword(Keyword::Hash) => {
                self.bump();
                self.expect_punct(Punct::LParen, "(");
                let inner = self.parse_expr()?;
                self.expect_punct(Punct::RParen, ")");
                Expr::Hash(
                    Box::new(inner),
                    Span::new(self.source.id, span.start, self.span().end),
                )
            }
            TokenKind::Keyword(Keyword::Cap) => {
                self.bump();
                self.expect_punct(Punct::LParen, "(");
                let (index, capability) = match self.token().kind.clone() {
                    TokenKind::Int(value) => {
                        self.bump();
                        (u32::try_from(value).unwrap_or(u32::MAX), None)
                    }
                    TokenKind::Str(id) => {
                        self.bump();
                        (0, Some(CapabilityRef::Id(id)))
                    }
                    TokenKind::Ident(operation) => {
                        self.bump();
                        (0, Some(CapabilityRef::Operation(operation)))
                    }
                    _ => {
                        self.error(
                            "expected a capability index, quoted capability id or operation name",
                            self.span(),
                        );
                        (0, None)
                    }
                };
                self.expect_punct(Punct::Comma, ",");
                let arg = self.parse_expr()?;
                self.expect_punct(Punct::RParen, ")");
                Expr::CapCall {
                    index,
                    capability,
                    arg: Box::new(arg),
                    span: Span::new(self.source.id, span.start, self.span().end),
                }
            }
            TokenKind::Punct(Punct::LParen) => {
                self.bump();
                let saved = self.allow_struct_literal;
                self.allow_struct_literal = true;
                let first = self.parse_expr();
                self.allow_struct_literal = saved;
                let first = first?;
                let mut items = vec![first];
                let mut trailing_comma = false;
                while self.eat_punct(Punct::Comma) {
                    trailing_comma = true;
                    if self.at_punct(Punct::RParen) {
                        break;
                    }
                    let saved = self.allow_struct_literal;
                    self.allow_struct_literal = true;
                    let item = self.parse_expr();
                    self.allow_struct_literal = saved;
                    items.push(item?);
                    trailing_comma = false;
                }
                let close = self.expect_punct_span(Punct::RParen, ")")?;
                let full = Span::new(self.source.id, span.start, close.end);
                if items.len() == 1 && !trailing_comma {
                    items.pop().expect("single grouped expression")
                } else {
                    if items.len() < 2 {
                        self.error("tuple expression requires at least 2 elements", full);
                    }
                    Expr::TuplePack(items, full)
                }
            }
            TokenKind::Punct(Punct::LBrace) if self.allow_struct_literal => {
                self.parse_block_expr()?
            }
            TokenKind::Punct(Punct::LBracket) => {
                self.bump();
                let mut items = Vec::new();
                while !self.at_punct(Punct::RBracket) && !matches!(self.kind(), TokenKind::Eof) {
                    let saved = self.allow_struct_literal;
                    self.allow_struct_literal = true;
                    let item = self.parse_expr();
                    self.allow_struct_literal = saved;
                    items.push(item?);
                    if !self.eat_punct(Punct::Comma) {
                        break;
                    }
                }
                let close = self.expect_punct_span(Punct::RBracket, "]")?;
                Expr::ArrayNew(items, Span::new(self.source.id, span.start, close.end))
            }
            _ => {
                self.error("expected an expression", span);
                return None;
            }
        };
        self.parse_postfix(expr)
    }

    fn parse_enum_make(&mut self, name: String, span: Span) -> Option<Expr> {
        self.bump(); // ::
        let variant = self.expect_ident("enum variant name")?;
        let payload = if self.eat_punct(Punct::LParen) {
            let saved = self.allow_struct_literal;
            self.allow_struct_literal = true;
            let inner = self.parse_expr();
            self.allow_struct_literal = saved;
            self.expect_punct(Punct::RParen, ")");
            Some(Box::new(inner?))
        } else {
            None
        };
        let end = self.tokens[self.pos.saturating_sub(1)].span.end;
        Some(Expr::EnumMake(
            name,
            variant.text,
            payload,
            Span::new(self.source.id, span.start, end),
        ))
    }

    /// Conservative lookahead for `name<Type, ...>(` (ADR-039 D3).
    ///
    /// Only punctuation valid inside a type expression is allowed between `<`
    /// and the matching `>`, and the closing `>` must be immediately followed by
    /// `(`. This preserves `a < b` and `a < b && c > (d)` as comparisons.
    fn at_generic_call_args(&self) -> bool {
        let mut depth = 0usize;
        let mut i = self.pos;
        while i < self.tokens.len() && i < self.pos + 32 {
            match &self.tokens[i].kind {
                TokenKind::Punct(Punct::Lt) => depth += 1,
                TokenKind::Punct(Punct::Gt) => {
                    if depth == 0 {
                        return false;
                    }
                    depth -= 1;
                    if depth == 0 {
                        return matches!(
                            self.tokens.get(i + 1).map(|token| &token.kind),
                            Some(TokenKind::Punct(Punct::LParen))
                        );
                    }
                }
                TokenKind::Punct(
                    Punct::Comma
                    | Punct::Semi
                    | Punct::Amp
                    | Punct::LParen
                    | Punct::RParen
                    | Punct::LBracket
                    | Punct::RBracket,
                )
                | TokenKind::Ident(_)
                | TokenKind::Int(_)
                | TokenKind::Keyword(_) => {}
                _ => return false,
            }
            i += 1;
        }
        false
    }

    fn parse_generic_call(&mut self, name: String, span: Span) -> Option<Expr> {
        self.bump(); // <
        let mut type_args = Vec::new();
        loop {
            type_args.push(self.parse_type_expression()?);
            if !self.eat_punct(Punct::Comma) {
                break;
            }
        }
        if !self.expect_punct(Punct::Gt, ">") {
            return None;
        }
        let mut expr = self.parse_call_or_builtin(name, span)?;
        match &mut expr {
            Expr::Call {
                type_args: slot, ..
            } => *slot = Some(type_args),
            _ => {
                self.error(
                    "generic type arguments are only supported on user function calls",
                    span,
                );
                return None;
            }
        }
        Some(expr)
    }

    fn parse_call_or_builtin(&mut self, name: String, span: Span) -> Option<Expr> {
        self.bump(); // (
        let mut args = Vec::new();
        while !self.at_punct(Punct::RParen) && !matches!(self.kind(), TokenKind::Eof) {
            let saved = self.allow_struct_literal;
            self.allow_struct_literal = true;
            let arg = self.parse_expr();
            self.allow_struct_literal = saved;
            args.push(arg?);
            if !self.eat_punct(Punct::Comma) {
                break;
            }
        }
        self.expect_punct(Punct::RParen, ")");
        let end = self.tokens[self.pos.saturating_sub(1)].span.end;
        let full = Span::new(self.source.id, span.start, end);
        match name.as_str() {
            "case_of" => {
                if args.len() != 1 {
                    self.error("`case_of` expects exactly 1 argument", full);
                    return None;
                }
                Some(Expr::EnumCase(
                    Box::new(args.pop().expect("arity checked")),
                    full,
                ))
            }
            "payload_of" => {
                if args.len() != 2 {
                    self.error("`payload_of` expects exactly 2 arguments", full);
                    return None;
                }
                let target = args.pop().expect("arity checked");
                let Expr::EnumMake(enum_name, variant, payload, target_span) = target else {
                    self.error(
                        "`payload_of` second argument must be `Name::Variant`",
                        target.span(),
                    );
                    return None;
                };
                if payload.is_some() {
                    self.error(
                        "`payload_of` second argument must not carry a payload",
                        target_span,
                    );
                    return None;
                }
                Some(Expr::EnumPayload(
                    Box::new(args.pop().expect("arity checked")),
                    enum_name,
                    variant,
                    full,
                ))
            }
            "array_set" => {
                if args.len() != 3 {
                    self.error("`array_set` expects exactly 3 arguments", full);
                    return None;
                }
                let mut it = args.into_iter();
                Some(Expr::ArraySet(
                    Box::new(it.next().expect("arity checked")),
                    Box::new(it.next().expect("arity checked")),
                    Box::new(it.next().expect("arity checked")),
                    full,
                ))
            }
            "bytes_len" => {
                if args.len() != 1 {
                    self.error("`bytes_len` expects exactly 1 argument", full);
                    return None;
                }
                Some(Expr::BytesBuiltin(BytesBuiltin::Len, args, full))
            }
            "bytes_get" => {
                if args.len() != 2 {
                    self.error("`bytes_get` expects exactly 2 arguments", full);
                    return None;
                }
                Some(Expr::BytesBuiltin(BytesBuiltin::Get, args, full))
            }
            "bytes_slice" => {
                if args.len() != 3 {
                    self.error("`bytes_slice` expects exactly 3 arguments", full);
                    return None;
                }
                Some(Expr::BytesBuiltin(BytesBuiltin::Slice, args, full))
            }
            "bytes_concat" => {
                if args.len() != 2 {
                    self.error("`bytes_concat` expects exactly 2 arguments", full);
                    return None;
                }
                Some(Expr::BytesBuiltin(BytesBuiltin::Concat, args, full))
            }
            _ => Some(Expr::Call {
                name,
                type_args: None,
                args,
                span: Span::new(self.source.id, span.start, self.span().end),
            }),
        }
    }

    fn parse_struct_pack(&mut self, name: String, span: Span) -> Option<Expr> {
        self.bump(); // {
        let mut fields = Vec::new();
        while !self.at_punct(Punct::RBrace) && !matches!(self.kind(), TokenKind::Eof) {
            let field = self.expect_ident("struct field name")?;
            if !self.expect_punct(Punct::Colon, ":") {
                return None;
            }
            let saved = self.allow_struct_literal;
            self.allow_struct_literal = true;
            let value = self.parse_expr();
            self.allow_struct_literal = saved;
            fields.push((field.text, value?));
            if !self.eat_punct(Punct::Comma) {
                break;
            }
        }
        let close = self.expect_punct_span(Punct::RBrace, "}")?;
        Some(Expr::StructPack(
            name,
            fields,
            Span::new(self.source.id, span.start, close.end),
        ))
    }

    /// Postfix `.field`, `.N` and `[index]` projections (Stage A / ABI 2).
    fn parse_postfix(&mut self, mut base: Expr) -> Option<Expr> {
        let _guard = self.enter_depth(base.span())?;
        loop {
            if self.eat_punct(Punct::Dot) {
                let start = base.span().start;
                match self.kind().clone() {
                    TokenKind::Int(index) => {
                        let token_span = self.bump().span;
                        base = Expr::TupleGet(
                            Box::new(base),
                            u32::try_from(index).unwrap_or(u32::MAX),
                            Span::new(self.source.id, start, token_span.end),
                        );
                    }
                    TokenKind::Ident(_)
                    | TokenKind::Keyword(
                        Keyword::Type
                        | Keyword::Provenance
                        | Keyword::AuthorizedBy
                        | Keyword::RequireRuntimeCheck
                        | Keyword::Struct
                        | Keyword::Enum
                        | Keyword::Match,
                    ) => {
                        let field = self.expect_ident("field name")?;
                        base = Expr::StructGet(
                            Box::new(base),
                            field.text,
                            Span::new(self.source.id, start, field.span.end),
                        );
                    }
                    _ => {
                        self.error("expected field name or tuple index after `.`", self.span());
                        return None;
                    }
                }
            } else if self.eat_punct(Punct::LBracket) {
                let start = base.span().start;
                let saved = self.allow_struct_literal;
                self.allow_struct_literal = true;
                let index = self.parse_expr();
                self.allow_struct_literal = saved;
                let index = index?;
                let close = self.expect_punct_span(Punct::RBracket, "]")?;
                base = Expr::ArrayGet(
                    Box::new(base),
                    Box::new(index),
                    Span::new(self.source.id, start, close.end),
                );
            } else {
                break;
            }
        }
        Some(base)
    }
}
