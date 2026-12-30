#![forbid(unsafe_code)]
#![deny(missing_docs)]

//! KnotLang abstract syntax tree (ARCH-003 §4.3).
//!
//! The AST is syntactic structure only: it is not KSIR and carries no
//! semantic judgement or executable instructions.

use knot_source::Span;

/// Top-level syntax node of a KnotLang source file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Module {
    /// Module-level header declarations.
    pub header: ModuleHeader,
    /// Ordered top-level items.
    pub items: Vec<Item>,
    /// Span of the entire module.
    pub span: Span,
}

/// Module-level declarations (`module`, `effect`, `capability`, `budget`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ModuleHeader {
    /// Logical module name.
    pub name: String,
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
    /// Operation name, e.g. `FILE_READ`.
    pub operation: Word,
    /// Resource identifier.
    pub resource: Word,
    /// Declared usage quota (0 = unlimited).
    pub quota: u64,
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
}

/// Meaning domain declaration.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MeaningDecl {
    /// Meaning node name.
    pub name: Word,
    /// Declared intent text.
    pub intent: String,
    /// Scope node name.
    pub scope: Word,
    /// Declared priority.
    pub priority: u32,
    /// Authority name (`Declared`, `Derived`, `Authorized`, `Verified`).
    pub authority: Word,
    /// Evidence policy effect names.
    pub evidence: Vec<Word>,
    /// Explicit conditions for this meaning.
    pub conditions: Vec<Word>,
    /// Span of the declaration.
    pub span: Span,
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
    /// Optional assignment/consistency condition text.
    pub condition: Option<String>,
    /// Span of the declaration.
    pub span: Span,
}

/// Type expression in the AST.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TypeExpr {
    /// Spelled type, e.g. `u64` or `bytes`.
    pub name: String,
    /// Source span.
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
}

/// Function declaration.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FunctionDecl {
    /// Function name.
    pub name: Word,
    /// Typed parameters.
    pub params: Vec<ParamDecl>,
    /// Return type (defaults to `unit`).
    pub returns: TypeExpr,
    /// Body statements.
    pub body: Vec<Stmt>,
    /// Span of the declaration.
    pub span: Span,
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
}

impl Stmt {
    /// Source span of this statement.
    pub fn span(&self) -> Span {
        match self {
            Self::Let { span, .. } | Self::Return { span, .. } | Self::If { span, .. } => *span,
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
    /// `==`
    Eq,
    /// `<`
    Lt,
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
    /// `cap(index, expr)` capability invocation.
    CapCall {
        /// Capability table index in declaration order.
        index: u32,
        /// Argument expression.
        arg: Box<Expr>,
        /// Source span.
        span: Span,
    },
    /// Call to a function declared in the same module.
    Call {
        /// Callee function name.
        name: String,
        /// Argument expressions.
        args: Vec<Expr>,
        /// Source span.
        span: Span,
    },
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
            | Self::Hash(_, span) => *span,
            Self::Binary { span, .. } | Self::CapCall { span, .. } | Self::Call { span, .. } => {
                *span
            }
        }
    }
}
