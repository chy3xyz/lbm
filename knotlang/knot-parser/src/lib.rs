#![forbid(unsafe_code)]
#![deny(missing_docs)]

//! Recursive-descent parser for KnotLang (ARCH-003 §4.2).
//!
//! The parser builds a stable AST with source spans, reports recoverable syntax
//! errors, performs no semantic checks and emits no LBM instructions.

use knot_ast::*;
use knot_diagnostics::{Diagnostic, DiagnosticCode};
use knot_lexer::{Keyword, Punct, Token, TokenKind, tokenize};
use knot_source::{SourceFile, Span};

/// Result of parsing a source file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParseResult {
    /// AST when the top-level `module` declaration was present.
    pub module: Option<Module>,
    /// Recoverable syntax diagnostics.
    pub diagnostics: Vec<Diagnostic>,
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
    };
    let module = parser.parse_module();
    ParseResult {
        module,
        diagnostics: parser.diagnostics,
    }
}

struct Parser<'a> {
    source: &'a SourceFile,
    tokens: &'a [Token],
    pos: usize,
    diagnostics: Vec<Diagnostic>,
}

impl Parser<'_> {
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

    fn at_ident(&self, word: &str) -> bool {
        matches!(self.kind(), TokenKind::Ident(text) if text == word)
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

    fn expect_ident(&mut self, label: &str) -> Option<Word> {
        match self.kind() {
            TokenKind::Ident(text) => {
                let text = text.clone();
                let span = self.span();
                self.bump();
                Some(Word { text, span })
            }
            _ => {
                self.error(format!("expected {label}"), self.span());
                None
            }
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
            )
        ) || matches!(self.kind(), TokenKind::Eof)
    }

    fn skip_to_item(&mut self) {
        let start = self.pos;
        while !self.at_item_start() {
            self.bump();
            if self.pos >= self.tokens.len() - 1 {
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
        let (name, _) = self.expect_str("module name string")?;
        self.expect_punct(Punct::Semi, ";");
        let header_span = Span::new(self.source.id, start.start, self.span().end);

        let mut effects = Vec::new();
        let mut capabilities = Vec::new();
        let mut budget = None;
        while matches!(
            self.kind(),
            TokenKind::Keyword(Keyword::Effect | Keyword::Capability | Keyword::Budget)
        ) {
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
                effects,
                capabilities,
                budget,
                span: header_span,
            },
            items,
            span: Span::new(self.source.id, start.start, self.span().end),
        })
    }

    fn parse_capability(&mut self) -> Option<CapabilityDecl> {
        let start = self.span();
        self.bump(); // capability
        let (id, _) = self.expect_str("capability id string")?;
        let operation = self.expect_ident("capability operation")?;
        let (resource, _) = self.expect_str("resource string")?;
        let mut quota = 0;
        if self.at_ident("quota") {
            self.bump();
            quota = self.expect_int("quota number")?;
        }
        Some(CapabilityDecl {
            id: Word {
                text: id,
                span: start,
            },
            operation,
            resource: Word {
                text: resource,
                span: start,
            },
            quota,
            span: Span::new(self.source.id, start.start, self.span().end),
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
                if let Some(ty) = self.parse_type() {
                    let mutable = self.eat_keyword(Keyword::Mutable);
                    let span = Span::new(self.source.id, name.span.start, self.span().end);
                    properties.push(PropertyDecl {
                        name,
                        ty,
                        mutable,
                        span,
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

    fn parse_type(&mut self) -> Option<TypeExpr> {
        match self.kind() {
            TokenKind::Ident(text) => {
                let name = text.clone();
                let span = self.span();
                self.bump();
                Some(TypeExpr { name, span })
            }
            _ => {
                self.error("expected a type name", self.span());
                None
            }
        }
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
        while !self.at_punct(Punct::RBrace) && !matches!(self.kind(), TokenKind::Eof) {
            let before = self.pos;
            if self.at_keyword(Keyword::Property) {
                properties.extend(self.parse_properties());
            } else if self.eat_keyword(Keyword::State) {
                state = self.expect_ident("state name");
                self.expect_punct(Punct::Semi, ";");
            } else if self.at_keyword(Keyword::Effect) {
                effects.extend(self.parse_effect_names());
            } else {
                self.error("expected `property`, `state` or `effect`", self.span());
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
            } else {
                self.error(
                    "expected `representation`, `source` or `property`",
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
        })
    }

    fn parse_meaning(&mut self) -> Option<MeaningDecl> {
        let start = self.span();
        self.bump(); // meaning
        let name = self.expect_ident("meaning name")?;
        self.expect_punct(Punct::LBrace, "{");
        let mut intent = None;
        let mut scope = None;
        let mut priority = 1;
        let mut authority = None;
        let mut evidence = Vec::new();
        let mut conditions = Vec::new();
        while !self.at_punct(Punct::RBrace) && !matches!(self.kind(), TokenKind::Eof) {
            let before = self.pos;
            if self.eat_keyword(Keyword::Intent) {
                intent = self.expect_str("intent description").map(|(text, _)| text);
                self.expect_punct(Punct::Semi, ";");
            } else if self.eat_keyword(Keyword::Scope) {
                scope = self.expect_ident("scope node name");
                self.expect_punct(Punct::Semi, ";");
            } else if self.eat_keyword(Keyword::Priority) {
                priority = u32::try_from(self.expect_int("priority value")?).unwrap_or(u32::MAX);
                self.expect_punct(Punct::Semi, ";");
            } else if self.eat_keyword(Keyword::Authority) {
                authority = self.expect_ident("authority kind");
                self.expect_punct(Punct::Semi, ";");
            } else if self.eat_keyword(Keyword::Evidence) {
                if let Some(word) = self.expect_ident("evidence effect") {
                    evidence.push(word);
                }
                self.expect_punct(Punct::Semi, ";");
            } else if self.eat_keyword(Keyword::Condition) {
                if let Some((text, span)) = self.expect_str("condition description") {
                    conditions.push(Word { text, span });
                }
                self.expect_punct(Punct::Semi, ";");
            } else {
                self.error(
                    "expected `intent`, `scope`, `priority`, `authority`, `evidence` or `condition`",
                    self.span(),
                );
                self.skip_to_stmt_boundary();
            }
            if self.pos == before {
                self.bump();
            }
        }
        self.expect_punct(Punct::RBrace, "}");
        Some(MeaningDecl {
            name,
            intent: intent?,
            scope: scope?,
            priority,
            authority: authority?,
            evidence,
            conditions,
            span: Span::new(self.source.id, start.start, self.span().end),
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
        let mut condition = None;
        while !self.at_punct(Punct::RBrace) && !matches!(self.kind(), TokenKind::Eof) {
            let before = self.pos;
            if self.eat_keyword(Keyword::Mapping) {
                mapping = self.expect_str("mapping description").map(|(text, _)| text);
                self.expect_punct(Punct::Semi, ";");
            } else if self.eat_keyword(Keyword::Condition) {
                condition = self
                    .expect_str("condition description")
                    .map(|(text, _)| text);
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
            condition,
            span: Span::new(self.source.id, start.start, self.span().end),
        })
    }

    fn parse_function(&mut self) -> Option<FunctionDecl> {
        let start = self.span();
        self.bump(); // fn
        let name = self.expect_ident("function name")?;
        self.expect_punct(Punct::LParen, "(");
        let mut params = Vec::new();
        while !self.at_punct(Punct::RParen) && !matches!(self.kind(), TokenKind::Eof) {
            let param_start = self.span();
            let Some(param_name) = self.expect_ident("parameter name") else {
                break;
            };
            self.expect_punct(Punct::Colon, ":");
            let Some(ty) = self.parse_type() else {
                break;
            };
            params.push(ParamDecl {
                name: param_name,
                ty,
                span: Span::new(self.source.id, param_start.start, self.span().end),
            });
            if !self.eat_punct(Punct::Comma) {
                break;
            }
        }
        self.expect_punct(Punct::RParen, ")");
        let returns = if self.eat_punct(Punct::Arrow) {
            self.parse_type()?
        } else {
            TypeExpr {
                name: "unit".into(),
                span: Span::new(self.source.id, start.start, start.end),
            }
        };
        self.expect_punct(Punct::LBrace, "{");
        let body = self.parse_block_body();
        self.expect_punct(Punct::RBrace, "}");
        Some(FunctionDecl {
            name,
            params,
            returns,
            body,
            span: Span::new(self.source.id, start.start, self.span().end),
        })
    }

    fn parse_block_body(&mut self) -> Vec<Stmt> {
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
        let start = self.span();
        match self.kind() {
            TokenKind::Keyword(Keyword::Let) => {
                self.bump();
                let name = self.expect_ident("variable name")?;
                let ty = if self.eat_punct(Punct::Colon) {
                    Some(self.parse_type()?)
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
                let condition = self.parse_expr()?;
                self.expect_punct(Punct::LBrace, "{");
                let then_body = self.parse_block_body();
                self.expect_punct(Punct::RBrace, "}");
                let else_body = if self.eat_keyword(Keyword::Else) {
                    self.expect_punct(Punct::LBrace, "{");
                    let body = self.parse_block_body();
                    self.expect_punct(Punct::RBrace, "}");
                    body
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
            _ => {
                self.error("expected `let`, `if` or `return` statement", start);
                self.skip_to_stmt_boundary();
                None
            }
        }
    }

    fn parse_expr(&mut self) -> Option<Expr> {
        self.parse_equality()
    }

    fn parse_equality(&mut self) -> Option<Expr> {
        let mut lhs = self.parse_additive()?;
        loop {
            let op = if self.eat_punct(Punct::EqEq) {
                BinOp::Eq
            } else if self.eat_punct(Punct::Lt) {
                BinOp::Lt
            } else {
                break;
            };
            let start = lhs.span();
            let rhs = self.parse_additive()?;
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
        let mut lhs = self.parse_primary()?;
        loop {
            let op = if self.eat_punct(Punct::Star) {
                BinOp::Mul
            } else if self.eat_punct(Punct::Slash) {
                BinOp::Div
            } else {
                break;
            };
            let start = lhs.span();
            let rhs = self.parse_primary()?;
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

    fn parse_primary(&mut self) -> Option<Expr> {
        let token = self.token().clone();
        let span = token.span;
        match token.kind {
            TokenKind::Int(value) => {
                self.bump();
                Some(Expr::Int(value, span))
            }
            TokenKind::Keyword(Keyword::True) => {
                self.bump();
                Some(Expr::Bool(true, span))
            }
            TokenKind::Keyword(Keyword::False) => {
                self.bump();
                Some(Expr::Bool(false, span))
            }
            TokenKind::Str(text) => {
                self.bump();
                Some(Expr::Str(text, span))
            }
            TokenKind::Bytes(bytes) => {
                self.bump();
                Some(Expr::Bytes(bytes, span))
            }
            TokenKind::Ident(name) => {
                self.bump();
                if self.eat_punct(Punct::LParen) {
                    let mut args = Vec::new();
                    while !self.at_punct(Punct::RParen) && !matches!(self.kind(), TokenKind::Eof) {
                        let Some(arg) = self.parse_expr() else {
                            break;
                        };
                        args.push(arg);
                        if !self.eat_punct(Punct::Comma) {
                            break;
                        }
                    }
                    self.expect_punct(Punct::RParen, ")");
                    Some(Expr::Call {
                        name,
                        args,
                        span: Span::new(self.source.id, span.start, self.span().end),
                    })
                } else {
                    Some(Expr::Var(name, span))
                }
            }
            TokenKind::Keyword(Keyword::Hash) => {
                self.bump();
                self.expect_punct(Punct::LParen, "(");
                let inner = self.parse_expr()?;
                self.expect_punct(Punct::RParen, ")");
                Some(Expr::Hash(
                    Box::new(inner),
                    Span::new(self.source.id, span.start, self.span().end),
                ))
            }
            TokenKind::Keyword(Keyword::Cap) => {
                self.bump();
                self.expect_punct(Punct::LParen, "(");
                let index = u32::try_from(self.expect_int("capability index")?).unwrap_or(u32::MAX);
                self.expect_punct(Punct::Comma, ",");
                let arg = self.parse_expr()?;
                self.expect_punct(Punct::RParen, ")");
                Some(Expr::CapCall {
                    index,
                    arg: Box::new(arg),
                    span: Span::new(self.source.id, span.start, self.span().end),
                })
            }
            TokenKind::Punct(Punct::LParen) => {
                self.bump();
                let inner = self.parse_expr()?;
                self.expect_punct(Punct::RParen, ")");
                Some(inner)
            }
            _ => {
                self.error("expected an expression", span);
                None
            }
        }
    }
}
