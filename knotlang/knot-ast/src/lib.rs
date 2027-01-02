#![forbid(unsafe_code)]
#![deny(missing_docs)]

//! KnotLang abstract syntax tree (ARCH-003 §4.3).
//!
//! The AST is syntactic structure only: it is not KSIR and carries no
//! semantic judgement or executable instructions.

use knot_source::Span;

/// Explicit visibility of a top-level declaration (ADR-036 D1).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum Visibility {
    /// No visibility modifier was written; compatible with pre-ADR-036 sources.
    #[default]
    Inherited,
    /// Explicitly exported for cross-module references (`pub`).
    Pub,
    /// Restricted to its owning module (`private`).
    Private,
}

/// Visibility annotation parsed at a top-level declaration prefix (ADR-036 D1).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VisibilityAnnotation {
    /// Span of the decorated declaration (carries `SourceId` and start offset).
    pub decl_span: Span,
    /// Effective explicit visibility.
    pub visibility: Visibility,
    /// Span of the `pub` / `private` keyword.
    pub keyword_span: Span,
}

/// Symbol kind recorded in the compilation-unit export table (ADR-036 D2).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ExportKind {
    /// Top-level function declaration.
    Function,
    /// Top-level type declaration (`type`, `struct`, `enum`).
    Type,
}

/// One entry of the deterministic compilation-unit export table (ADR-036 D2).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExportEntry {
    /// Declared symbol name.
    pub name: String,
    /// Logical name of the module owning the declaration.
    pub owner_module: String,
    /// Declaration kind.
    pub kind: ExportKind,
    /// Effective visibility.
    pub visibility: Visibility,
    /// Declaration span with `SourceId`, used as the `related` location.
    pub span: Span,
}

/// Link-time export table for one merged compilation unit (ADR-036 D2).
///
/// Built in deterministic topological order by `knot_compiler::module::merge_ast`.
/// It is link metadata only: never serialized into KSIR, BSIR or any binary
/// artifact, and never part of `source_hash`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ExportTable {
    entries: Vec<ExportEntry>,
    module_spans: Vec<(Span, String)>,
}

impl ExportTable {
    /// Create an export table from ordered entries and per-module spans.
    pub fn new(entries: Vec<ExportEntry>, module_spans: Vec<(Span, String)>) -> Self {
        Self {
            entries,
            module_spans,
        }
    }

    /// Entries in deterministic topological declaration order.
    pub fn entries(&self) -> &[ExportEntry] {
        &self.entries
    }

    /// Number of recorded top-level declarations.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// True when no declarations were recorded.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Look up a symbol by name (duplicate declarations are rejected by `K201`).
    pub fn get(&self, name: &str) -> Option<&ExportEntry> {
        self.entries.iter().find(|entry| entry.name == name)
    }

    /// Logical module name owning `span`'s `SourceId`.
    pub fn owner_of(&self, span: Span) -> Option<&str> {
        self.module_spans
            .iter()
            .find(|(module_span, _)| module_span.source_id == span.source_id)
            .map(|(_, name)| name.as_str())
    }

    /// Representative spans of participating modules in topological order.
    pub fn module_spans(&self) -> &[(Span, String)] {
        &self.module_spans
    }
}

/// Top-level syntax node of a KnotLang source file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Module {
    /// Module-level header declarations.
    pub header: ModuleHeader,
    /// Ordered top-level items.
    pub items: Vec<Item>,
    /// Span of the entire module.
    pub span: Span,
    /// Module import declarations (ARCH-003 §4.3).
    pub imports: Vec<ImportDecl>,
    /// Top-level type declarations (ARCH-003 §4.3).
    pub type_decls: Vec<TypeDecl>,
}

/// Module-level declarations (`module`, `effect`, `capability`, `budget`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ModuleHeader {
    /// Logical module name.
    pub name: String,
    /// Span of the module name string literal.
    pub name_span: Span,
    /// Declared effect names.
    pub effects: Vec<Word>,
    /// Declared capability grants.
    pub capabilities: Vec<CapabilityDecl>,
    /// Optional declared resource budget.
    pub budget: Option<BudgetDecl>,
    /// Span of the `module` declaration.
    pub span: Span,
}

/// A word with its source span (identifiers, type names, effect names, ...).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Word {
    /// Exact spelling.
    pub text: String,
    /// Source span.
    pub span: Span,
}

/// Capability declaration in the module header.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CapabilityDecl {
    /// Capability identifier.
    pub id: Word,
    /// Span of the capability id string literal.
    pub id_span: Span,
    /// Operation name, e.g. `FILE_READ`.
    pub operation: Word,
    /// Resource identifier.
    pub resource: Word,
    /// Span of the resource string literal, when present.
    pub resource_span: Option<Span>,
    /// Declared usage quota (0 = unlimited).
    pub quota: u64,
    /// Optional authorization scope (defaults to the module id in KSIR).
    pub scope: Option<String>,
    /// Optional logical expiry time (0 = never expires).
    pub expiry: Option<u64>,
    /// Optional delegation policy bits (0 = no delegation).
    pub delegation_policy: Option<u8>,
    /// Optional revocation identifier (empty = none).
    pub revocation_id: Option<String>,
    /// Optional traceable authorization source identifier (empty = unspecified).
    pub authorization_source: Option<String>,
    /// Span of the whole declaration.
    pub span: Span,
}

/// Resource budget declaration in the module header.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BudgetDecl {
    /// Maximum fuel.
    pub fuel: u64,
    /// Maximum memory in bytes.
    pub memory: u64,
    /// Declared wall-clock timeout in milliseconds.
    pub timeout: u64,
    /// Maximum input size in bytes.
    pub input: u64,
    /// Maximum output size in bytes.
    pub output: u64,
    /// Maximum capability calls.
    pub capcalls: u32,
    /// Span of the whole declaration.
    pub span: Span,
}

/// Top-level item.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Item {
    /// Material domain declaration.
    Material(MaterialDecl),
    /// Symbol domain declaration.
    Symbol(SymbolDecl),
    /// Meaning domain declaration.
    Meaning(MeaningDecl),
    /// Three-source harmony relation declaration.
    Harmony(HarmonyDecl),
    /// Function declaration.
    Function(FunctionDecl),
}

/// Provenance of an external material resource (ARCH-003 §6.4).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProvenanceDecl {
    /// External source identifier.
    pub source: String,
    /// Span of the source string literal.
    pub source_span: Span,
    /// Human-readable provenance description.
    pub description: String,
    /// Span of the description string literal.
    pub description_span: Span,
    /// Span of the whole declaration.
    pub span: Span,
}

/// Material domain declaration.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MaterialDecl {
    /// Material node name.
    pub name: Word,
    /// Typed properties.
    pub properties: Vec<PropertyDecl>,
    /// Declared state name.
    pub state: Option<Word>,
    /// Effects required to observe or mutate this material.
    pub effects: Vec<Word>,
    /// Span of the declaration.
    pub span: Span,
    /// Optional external resource provenance.
    pub provenance: Option<ProvenanceDecl>,
    /// Optional structured type expression written in the declaration.
    pub type_expr: Option<TypeExpression>,
}

/// Typed property of a material or symbol node.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PropertyDecl {
    /// Property name.
    pub name: Word,
    /// Property type expression.
    pub ty: TypeExpr,
    /// Whether the property is mutable.
    pub mutable: bool,
    /// Span of the declaration.
    pub span: Span,
    /// Structured form of the property type expression, when available.
    pub type_expr: Option<TypeExpression>,
}

/// Symbol domain declaration.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SymbolDecl {
    /// Symbol node name.
    pub name: Word,
    /// Representation kind name, e.g. `Scalar`.
    pub representation: Word,
    /// Optional source node name.
    pub source: Option<Word>,
    /// Typed properties.
    pub properties: Vec<PropertyDecl>,
    /// Span of the declaration.
    pub span: Span,
    /// Optional structured type expression written in the declaration.
    pub type_expr: Option<TypeExpression>,
}

/// Meaning domain declaration.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MeaningDecl {
    /// Meaning node name.
    pub name: Word,
    /// Declared intent text.
    pub intent: String,
    /// Span of the intent string literal.
    pub intent_span: Span,
    /// Scope node name.
    pub scope: Word,
    /// Span of the scope identifier, when present.
    pub scope_span: Option<Span>,
    /// Declared priority.
    pub priority: u32,
    /// Authority name (`Declared`, `Derived`, `Authorized`, `Verified`).
    pub authority: Word,
    /// Evidence policy effect names.
    pub evidence: Vec<Word>,
    /// Explicit conditions for this meaning.
    pub conditions: Vec<Word>,
    /// Span covering the condition string literals, when present.
    pub conditions_span: Option<Span>,
    /// Span of the declaration.
    pub span: Span,
    /// Structured authority kind (`Declared`, `Derived`, `Authorized`).
    ///
    /// `Verified` is deliberately not represented here (ARCH-003 §6.6).
    pub authority_kind: Option<String>,
    /// Explicit authorizing identity from `authorized_by "<id>";`.
    pub authorized_by: Option<String>,
    /// Span of the `authorized_by` string literal, when present.
    pub authorized_by_span: Option<Span>,
    /// Whether an explicit runtime check is required by the declaration.
    pub require_runtime_check: bool,
    /// Span of the `require_runtime_check` declaration, when present.
    pub require_runtime_check_span: Option<Span>,
}

/// Harmony relation kind between semantic nodes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum HarmonyKind {
    /// Material-to-symbol mapping.
    MaterialSymbol,
    /// Symbol-to-meaning assignment.
    SymbolMeaning,
    /// Material-to-meaning intent.
    MaterialMeaning,
    /// Multi-source relation.
    CrossSource,
}

impl HarmonyKind {
    /// Stable spelling of the relation keyword.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::MaterialSymbol => "material_symbol",
            Self::SymbolMeaning => "symbol_meaning",
            Self::MaterialMeaning => "material_meaning",
            Self::CrossSource => "cross_source",
        }
    }
}

/// Three-source relation declaration.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HarmonyDecl {
    /// Relation kind.
    pub kind: HarmonyKind,
    /// Source node name.
    pub source: Word,
    /// Target node name.
    pub target: Word,
    /// Optional mapping rule text.
    pub mapping: Option<String>,
    /// Span of the mapping string literal, when present.
    pub mapping_span: Option<Span>,
    /// Optional assignment/consistency condition text.
    pub condition: Option<String>,
    /// Span of the condition string literal, when present.
    pub condition_span: Option<Span>,
    /// Span of the declaration.
    pub span: Span,
}

/// Type expression in the AST.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TypeExpr {
    /// Spelled type, e.g. `u64` or `bytes`.
    pub name: String,
    /// Structured form preserved for Stage A local bindings (ABI 2).
    /// `None` for legacy constructors; ABI 1 always uses `name` verbatim.
    pub structured: Option<TypeExpression>,
    /// Source span.
    pub span: Span,
}

/// Structured type expression (ARCH-003 §5.2–§5.3).
///
/// `Base` covers all 14 primitive names (`unit`, `bool`, `i8`, `i16`, `i32`,
/// `i64`, `u8`, `u16`, `u32`, `u64`, `f32`, `f64`, `string`, `bytes`), `hash256`
/// and user-defined type names.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum StructuredType {
    /// Named base type, e.g. `u64`, `hash256` or a user-defined type.
    Base(String),
    /// Tuple type, e.g. `(u64, bool)`.
    Tuple(Vec<StructuredType>),
    /// Fixed-size array type, e.g. `[u64; 4]`.
    Array(Box<StructuredType>, usize),
    /// Optional value type, e.g. `Option<u64>`.
    Option(Box<StructuredType>),
    /// Fallible result type, e.g. `Result<u64, bytes>`.
    Result(Box<StructuredType>, Box<StructuredType>),
    /// Reference type, e.g. `&u64`.
    Reference(Box<StructuredType>),
    /// Named generic type application, e.g. `Box<u64>` (syntax only; not Stage A executable).
    Applied(String, Vec<StructuredType>),
}

impl StructuredType {
    /// Canonical spelling of this type expression.
    pub fn display(&self) -> String {
        match self {
            Self::Base(name) => name.clone(),
            Self::Tuple(items) => {
                let parts: Vec<String> = items.iter().map(Self::display).collect();
                format!("({})", parts.join(", "))
            }
            Self::Array(inner, len) => format!("[{}; {len}]", inner.display()),
            Self::Option(inner) => format!("Option<{}>", inner.display()),
            Self::Result(ok, err) => format!("Result<{}, {}>", ok.display(), err.display()),
            Self::Reference(inner) => format!("&{}", inner.display()),
            Self::Applied(name, args) => {
                let parts: Vec<String> = args.iter().map(Self::display).collect();
                format!("{}<{}>", name, parts.join(", "))
            }
        }
    }
}

/// A structured type expression together with its exact source span.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TypeExpression {
    /// Structured type shape.
    pub kind: StructuredType,
    /// Span of the entire type expression.
    pub span: Span,
}

/// Named field of a struct-like type declaration.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TypeFieldDecl {
    /// Field name.
    pub name: Word,
    /// Field type expression.
    pub ty: TypeExpression,
    /// Span of the field declaration.
    pub span: Span,
}

/// Variant of an enum-like type declaration.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TypeVariantDecl {
    /// Variant name.
    pub name: Word,
    /// Optional payload type expression.
    pub payload: Option<TypeExpression>,
    /// Span of the variant declaration.
    pub span: Span,
}

/// Type declaration (ARCH-003 §4.3).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TypeDecl {
    /// Declared type name.
    pub name: Word,
    /// Fields of a struct-like `type Name { field: Type; ... }` declaration.
    pub fields: Vec<TypeFieldDecl>,
    /// Variants of an enum-like `type Name = A | B;` declaration.
    pub variants: Vec<TypeVariantDecl>,
    /// Span of the whole declaration.
    pub span: Span,
}

/// Module import declaration (ARCH-003 §4.3).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ImportDecl {
    /// Imported module path.
    pub path: String,
    /// Span of the module path string literal.
    pub path_span: Span,
    /// Span of the whole declaration.
    pub span: Span,
}

/// Function parameter.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParamDecl {
    /// Parameter name.
    pub name: Word,
    /// Parameter type.
    pub ty: TypeExpr,
    /// Span of the declaration.
    pub span: Span,
    /// Structured form of the parameter type expression, when available.
    pub type_expr: Option<TypeExpression>,
}

/// Function declaration.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FunctionDecl {
    /// Function name.
    pub name: Word,
    /// Optional generic type parameters (ADR-039); empty for monomorphic functions.
    pub type_params: Vec<Word>,
    /// Typed parameters.
    pub params: Vec<ParamDecl>,
    /// Return type (defaults to `unit`).
    pub returns: TypeExpr,
    /// Body statements.
    pub body: Vec<Stmt>,
    /// Span of the declaration.
    pub span: Span,
    /// Span of the explicit return type, or of the `fn` keyword when omitted.
    pub return_type_span: Span,
    /// True when an explicit return type was written.
    pub return_type_explicit: bool,
    /// Structured form of the explicit return type expression.
    pub type_expr: Option<TypeExpression>,
}

/// Statement in a function body.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Stmt {
    /// Bind an expression to a local name.
    Let {
        /// Local variable name.
        name: Word,
        /// Optional explicit type annotation.
        ty: Option<TypeExpr>,
        /// Bound expression.
        value: Expr,
        /// Source span.
        span: Span,
    },
    /// Return an optional expression from the function.
    Return {
        /// Returned expression.
        value: Option<Expr>,
        /// Source span.
        span: Span,
    },
    /// Conditional branch with optional else block.
    If {
        /// Boolean condition.
        condition: Expr,
        /// Statements executed when true.
        then_body: Vec<Stmt>,
        /// Statements executed when false.
        else_body: Vec<Stmt>,
        /// Source span.
        span: Span,
    },
    /// Pattern-matching statement (normalized to `Stmt::If` during sema).
    Match {
        /// Expression being matched.
        scrutinee: Expr,
        /// Ordered match arms.
        arms: Vec<MatchArm>,
        /// Source span.
        span: Span,
    },
    /// Destructuring `let` binding (normalized to temporary `let` + projections).
    LetDestructure {
        /// Tuple or struct destructuring pattern.
        pattern: LetPattern,
        /// Bound expression.
        value: Expr,
        /// Source span.
        span: Span,
    },
}

/// Destructuring target of [`Stmt::LetDestructure`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LetPattern {
    /// Tuple destructuring `(a, b)`; `None` ignores a position (`_`).
    Tuple(Vec<Option<Word>>, Span),
    /// Struct destructuring `Name { field, other: name }`; `None` ignores a field.
    Struct(String, Vec<(String, Option<Word>)>, Span),
}

/// Literal value matched by [`MatchPattern::Literal`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MatchLiteral {
    /// Unsigned integer literal (`u64`).
    Int(u64),
    /// Boolean literal (`bool`).
    Bool(bool),
    /// Byte-string literal (`bytes`).
    Bytes(Vec<u8>),
}

/// Pattern of a [`Stmt::Match`] arm.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MatchPattern {
    /// `Name::Variant` or `Name::Variant(binding)` pattern.
    Enum(String, String, Option<String>),
    /// Scalar literal pattern (`u64`, `bool` or `bytes`).
    Literal(MatchLiteral),
    /// `lo..=hi` (closed) or `lo..hi` (half-open) `u64` range pattern.
    Range {
        /// Inclusive lower bound.
        lo: u64,
        /// Upper bound (inclusive or exclusive).
        hi: u64,
        /// True for `lo..=hi`, false for `lo..hi`.
        inclusive: bool,
    },
    /// `_` catch-all pattern.
    Wildcard,
}

/// Body of a [`Stmt::Match`] arm.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MatchArmBody {
    /// Single expression (`Pattern => expr`), normalized to `return expr`.
    Expr(Expr),
    /// Braced statement block (`Pattern => { stmt* return expr; }`).
    Block(Vec<Stmt>),
}

/// One arm of a [`Stmt::Match`] statement.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MatchArm {
    /// Pattern matched against the scrutinee.
    pub pattern: MatchPattern,
    /// Optional `if expr` guard evaluated after the pattern matches.
    pub guard: Option<Expr>,
    /// Body evaluated when the pattern and guard match.
    pub body: MatchArmBody,
    /// Source span of the whole arm.
    pub span: Span,
}

impl Stmt {
    /// Source span of this statement.
    pub fn span(&self) -> Span {
        match self {
            Self::Let { span, .. }
            | Self::Return { span, .. }
            | Self::If { span, .. }
            | Self::Match { span, .. }
            | Self::LetDestructure { span, .. } => *span,
        }
    }
}

/// Binary operator.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum BinOp {
    /// `+`
    Add,
    /// `-`
    Sub,
    /// `*`
    Mul,
    /// `/`
    Div,
    /// `%`
    Rem,
    /// `==`
    Eq,
    /// `!=`
    Ne,
    /// `<`
    Lt,
    /// `<=`
    Le,
    /// `>=`
    Ge,
    /// `&&`
    And,
    /// `||`
    Or,
    /// `>` (preserved in the AST; lowered as flipped `<` to keep KSIR stable)
    Gt,
}

/// Unary operator.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum UnaryOp {
    /// `!` (boolean negation)
    Not,
}

/// Bitwise operator (ADR-038, Stage A / ABI 2).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum BitOp {
    /// `&`
    And,
    /// `|`
    Or,
    /// `^`
    Xor,
    /// `<<`
    Shl,
    /// `>>`
    Shr,
}

/// Stage A `bytes` builtin (ADR-038).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum BytesBuiltin {
    /// `bytes_len(e) -> u64`
    Len,
    /// `bytes_get(e, i) -> u64`
    Get,
    /// `bytes_slice(e, lo, hi) -> bytes`
    Slice,
    /// `bytes_concat(a, b) -> bytes`
    Concat,
}

/// Symbolic capability reference resolved against the merged capability table.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CapabilityRef {
    /// Matches `CapabilityDecl.id` (the quoted capability id).
    Id(String),
    /// Matches `CapabilityDecl.operation` (e.g. `FILE_READ`).
    Operation(String),
}

/// Expression in a function body.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Expr {
    /// Unsigned integer literal.
    Int(u64, Span),
    /// Boolean literal.
    Bool(bool, Span),
    /// UTF-8 string literal.
    Str(String, Span),
    /// Byte-string literal.
    Bytes(Vec<u8>, Span),
    /// Local variable reference.
    Var(String, Span),
    /// Unary operation.
    Unary {
        /// Operator.
        op: UnaryOp,
        /// Operand.
        expr: Box<Expr>,
        /// Source span.
        span: Span,
    },
    /// Binary operation.
    Binary {
        /// Operator.
        op: BinOp,
        /// Left operand.
        lhs: Box<Expr>,
        /// Right operand.
        rhs: Box<Expr>,
        /// Source span.
        span: Span,
    },
    /// `hash(expr)` SHA-256 computation.
    Hash(Box<Expr>, Span),
    /// `cap(index, expr)` or `cap("id", expr)` / `cap(OPERATION, expr)` capability invocation.
    CapCall {
        /// Capability table index in declaration order; ignored when `capability` is set.
        index: u32,
        /// Symbolic capability reference resolved against the merged capability table.
        capability: Option<CapabilityRef>,
        /// Argument expression.
        arg: Box<Expr>,
        /// Source span.
        span: Span,
    },
    /// Call to a function declared in the same module.
    Call {
        /// Callee function name.
        name: String,
        /// Optional explicit generic type arguments (ADR-039); `None` for inferred calls.
        type_args: Option<Vec<TypeExpression>>,
        /// Argument expressions.
        args: Vec<Expr>,
        /// Source span.
        span: Span,
    },
    /// `Name { field: expr, ... }` struct construction (Stage A / ABI 2).
    StructPack(String, Vec<(String, Expr)>, Span),
    /// `expr.field` named field projection (Stage A / ABI 2).
    StructGet(Box<Expr>, String, Span),
    /// `Name::Variant(expr)` or `Name::Variant` enum construction (Stage A / ABI 2).
    EnumMake(String, String, Option<Box<Expr>>, Span),
    /// `case_of(expr)` enum variant index (Stage A / ABI 2).
    EnumCase(Box<Expr>, Span),
    /// `payload_of(expr, Name::Variant)` enum payload projection (Stage A / ABI 2).
    EnumPayload(Box<Expr>, String, String, Span),
    /// `(expr, expr, ...)` tuple construction (Stage A / ABI 2).
    TuplePack(Vec<Expr>, Span),
    /// `expr.N` tuple element projection (Stage A / ABI 2).
    TupleGet(Box<Expr>, u32, Span),
    /// `[expr, expr, ...]` fixed-size array construction (Stage A / ABI 2).
    ArrayNew(Vec<Expr>, Span),
    /// `expr[index]` array element read (Stage A / ABI 2).
    ArrayGet(Box<Expr>, Box<Expr>, Span),
    /// `array_set(expr, index, value)` functional array update (Stage A / ABI 2).
    ArraySet(Box<Expr>, Box<Expr>, Box<Expr>, Span),
    /// `{ stmt* expr? }` block expression; statements then optional tail value.
    Block(Vec<Stmt>, Option<Box<Expr>>, Span),
    /// Bitwise or shift operation (Stage A / ABI 2, ADR-038).
    BitOp(BitOp, Box<Expr>, Box<Expr>, Span),
    /// Stage A `bytes` builtin call (ADR-038).
    BytesBuiltin(BytesBuiltin, Vec<Expr>, Span),
}

impl Expr {
    /// Source span of this expression.
    pub fn span(&self) -> Span {
        match self {
            Self::Int(_, span)
            | Self::Bool(_, span)
            | Self::Str(_, span)
            | Self::Bytes(_, span)
            | Self::Var(_, span)
            | Self::Hash(_, span)
            | Self::StructPack(_, _, span)
            | Self::StructGet(_, _, span)
            | Self::EnumMake(_, _, _, span)
            | Self::EnumCase(_, span)
            | Self::EnumPayload(_, _, _, span)
            | Self::TuplePack(_, span)
            | Self::TupleGet(_, _, span)
            | Self::ArrayNew(_, span)
            | Self::ArrayGet(_, _, span)
            | Self::ArraySet(_, _, _, span)
            | Self::Block(_, _, span)
            | Self::BitOp(_, _, _, span)
            | Self::BytesBuiltin(_, _, span) => *span,
            Self::Unary { span, .. }
            | Self::Binary { span, .. }
            | Self::CapCall { span, .. }
            | Self::Call { span, .. } => *span,
        }
    }
}
