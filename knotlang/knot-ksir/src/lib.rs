#![forbid(unsafe_code)]
#![deny(missing_docs)]

//! KSIR: Knot Semantic Intermediate Representation (ARCH-003 §6).
//!
//! KSIR describes materials, symbols, meanings and their harmony relations.
//! It never executes machine instructions and is never merged with BSIR.

mod canonical;
mod decode;

pub use canonical::{
    canonical_bytes, constraint_id, ksir_hash, ksir_hash_hex, node_id, relation_id,
    semantic_type_id,
};
pub use decode::{KsirDecodeError, from_canonical_bytes};

use knot_diagnostics::Span;
use knot_material::MaterialNode;
use knot_meaning::MeaningNode;
use knot_symbol::SymbolNode;
use knot_types::{NodeId, Type};

/// Current KSIR version, versioned independently of the language and compiler.
///
/// Frozen at `0.1` so that the 0.1 canonical hash domain and golden KSIR bytes
/// stay byte-identical (ADR-034 D1/D8).
pub const KSIR_VERSION: &str = "0.1";
/// Stage A (ABI 2) KSIR expression codec version (ADR-034 D2).
///
/// New `KsirExpr` discriminants `10..=19` are appended to the frozen 0.1
/// codec without changing the 0.1 hash domain or existing discriminants.
pub const KSIR_STAGE_A_VERSION: u32 = 2;

/// Stable identity of a harmony relation.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RelationId(pub String);

/// Stable identity of a harmony constraint.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ConstraintId(pub String);

/// Stable identity of a function in KSIR.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct FunctionId(pub u32);

/// Header and provenance of a KSIR module.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KsirHeader {
    /// Independent KSIR version.
    pub ksir_version: String,
    /// Logical module identifier.
    pub module_id: String,
    /// SHA-256 hex digest of the source text.
    pub source_hash: String,
    /// Target LBM ABI version.
    pub target_abi: u16,
}

/// Explicit capability declaration of a KSIR module.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CapabilitySpec {
    /// Capability identifier.
    pub id: String,
    /// Required operation name.
    pub operation: String,
    /// Target resource identifier.
    pub resource: String,
    /// Usage quota (0 = unlimited).
    pub quota: u64,
    /// Authorization scope (defaults to the module id).
    pub scope: String,
    /// Logical expiry time (0 = never expires).
    pub expiry: u64,
    /// Delegation policy bits (0 = no delegation, legal range 0x00..=0x0F).
    pub delegation_policy: u8,
    /// Revocation identifier (empty = none).
    pub revocation_id: String,
    /// Traceable authorization source identifier (empty = unspecified).
    pub authorization_source: String,
}

/// Resource budget declaration of a KSIR module.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BudgetSpec {
    /// Fuel ceiling.
    pub fuel: u64,
    /// Memory ceiling in bytes.
    pub memory: u64,
    /// Declared wall-clock timeout in milliseconds.
    pub timeout: u64,
    /// Input size ceiling in bytes.
    pub input: u64,
    /// Output size ceiling in bytes.
    pub output: u64,
    /// Capability call ceiling.
    pub capcalls: u32,
}

impl Default for BudgetSpec {
    fn default() -> Self {
        Self {
            fuel: 100_000,
            memory: 65_536,
            timeout: 1_000,
            input: 4_096,
            output: 4_096,
            capcalls: 4,
        }
    }
}

/// Kind of a three-source relation (§6.7).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum HarmonyRelationKind {
    /// Material-to-symbol mapping.
    MaterialSymbol,
    /// Symbol-to-meaning assignment.
    SymbolMeaning,
    /// Material-to-meaning intent.
    MaterialMeaning,
    /// Multi-source relation.
    CrossSource,
}

impl HarmonyRelationKind {
    /// Stable name of the relation kind.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::MaterialSymbol => "material_symbol",
            Self::SymbolMeaning => "symbol_meaning",
            Self::MaterialMeaning => "material_meaning",
            Self::CrossSource => "cross_source",
        }
    }
}

/// Explicit mapping definition between two semantic nodes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MappingDefinition {
    /// Declared mapping rule text.
    pub rule: String,
    /// Whether the mapping rule was explicitly declared.
    pub declared: bool,
}

/// A three-source relation (§6.7). Declaring a relation does not prove it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HarmonyRelation {
    /// Stable relation identity.
    pub id: RelationId,
    /// Source node.
    pub source: NodeId,
    /// Target node.
    pub target: NodeId,
    /// Relation kind.
    pub kind: HarmonyRelationKind,
    /// Explicit mapping or condition definition.
    pub mapping: MappingDefinition,
    /// Constraint ids attached to this relation.
    pub constraints: Vec<ConstraintId>,
    /// Source span of the declaration.
    pub span: Span,
}

/// A verifiable constraint on a semantic node or relation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HarmonyConstraint {
    /// Stable constraint identity.
    pub id: ConstraintId,
    /// Subject node or relation.
    pub subject: NodeId,
    /// Required LBM effect bits.
    pub required_effect: u64,
    /// Required capability index, when an external side effect is requested.
    pub required_capability: Option<u32>,
    /// Declared condition text.
    pub condition: Option<String>,
    /// Mandatory constraints must be `Valid` before lowering.
    pub mandatory: bool,
    /// Evidence policy effect bits.
    pub evidence_policy: u64,
    /// Source span.
    pub span: Span,
}

/// Typed parameter of a KSIR function.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KsirParam {
    /// Parameter name.
    pub name: String,
    /// Parameter type.
    pub ty: Type,
}

/// Structured KSIR statement; not BSIR instructions.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum KsirStmt {
    /// Bind a typed expression to a local name.
    Let {
        /// Local name.
        name: String,
        /// Declared or inferred type.
        ty: Type,
        /// Bound expression.
        value: KsirExpr,
        /// Source span.
        span: Span,
    },
    /// Return an optional typed expression.
    Return {
        /// Returned expression.
        value: Option<KsirExpr>,
        /// Source span.
        span: Span,
    },
    /// Structured conditional.
    If {
        /// Boolean condition.
        condition: KsirExpr,
        /// True branch statements.
        then_body: Vec<KsirStmt>,
        /// False branch statements.
        else_body: Vec<KsirStmt>,
        /// Source span.
        span: Span,
    },
}

impl KsirStmt {
    /// Source span of this statement.
    pub fn span(&self) -> Span {
        match self {
            Self::Let { span, .. } | Self::Return { span, .. } | Self::If { span, .. } => *span,
        }
    }
}

/// Binary operator at the KSIR level.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum KsirBinaryOp {
    /// Addition.
    Add,
    /// Subtraction.
    Sub,
    /// Multiplication.
    Mul,
    /// Division.
    Div,
    /// Remainder.
    Rem,
    /// Equality.
    Eq,
    /// Inequality.
    Ne,
    /// Less-than.
    Lt,
    /// Less-than-or-equal.
    Le,
    /// Greater-than-or-equal.
    Ge,
    /// Boolean conjunction.
    And,
    /// Boolean disjunction.
    Or,
}

/// Unary operator at the KSIR level.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum KsirUnaryOp {
    /// Boolean negation.
    Not,
}

/// Bitwise operator at the KSIR level (ADR-038, Stage A / ABI 2).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum KsirBitOp {
    /// Bitwise AND.
    And,
    /// Bitwise OR.
    Or,
    /// Bitwise XOR.
    Xor,
    /// Logical left shift.
    Shl,
    /// Logical right shift.
    Shr,
}

/// `bytes` builtin at the KSIR level (ADR-038, Stage A / ABI 2).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum KsirBytesBuiltin {
    /// `bytes_len`.
    Len,
    /// `bytes_get`.
    Get,
    /// `bytes_slice`.
    Slice,
    /// `bytes_concat`.
    Concat,
}

/// Structured, typed KSIR expression.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum KsirExpr {
    /// Unsigned integer constant.
    Int(u64, Type, Span),
    /// Boolean constant.
    Bool(bool, Type, Span),
    /// UTF-8 string constant.
    Str(String, Type, Span),
    /// Byte-string constant.
    Bytes(Vec<u8>, Type, Span),
    /// Typed local variable reference.
    Var(String, Type, Span),
    /// Typed unary operation.
    Unary {
        /// Operator.
        op: KsirUnaryOp,
        /// Operand.
        expr: Box<KsirExpr>,
        /// Result type.
        ty: Type,
        /// Source span.
        span: Span,
    },
    /// Typed binary operation.
    Binary {
        /// Operator.
        op: KsirBinaryOp,
        /// Left operand.
        lhs: Box<KsirExpr>,
        /// Right operand.
        rhs: Box<KsirExpr>,
        /// Result type.
        ty: Type,
        /// Source span.
        span: Span,
    },
    /// SHA-256 hash of a typed expression.
    Hash(Box<KsirExpr>, Type, Span),
    /// Explicit capability invocation.
    CapCall {
        /// Capability table index.
        index: u32,
        /// Argument expression.
        arg: Box<KsirExpr>,
        /// Result type.
        ty: Type,
        /// Source span.
        span: Span,
    },
    /// Call to another KSIR function in the same module.
    Call {
        /// Callee name.
        name: String,
        /// Argument expressions.
        args: Vec<KsirExpr>,
        /// Result type.
        ty: Type,
        /// Source span.
        span: Span,
    },
    /// Construct a named struct from `(field, expr)` pairs in declaration order.
    StructPack(String, Vec<(String, KsirExpr)>, Type, Span),
    /// Project a named field from a struct value.
    StructGet(Box<KsirExpr>, String, Type, Span),
    /// Construct a named enum variant with an optional payload expression.
    EnumMake(String, String, Option<Box<KsirExpr>>, Type, Span),
    /// Return the `u64` variant index of an enum value.
    EnumCase(Box<KsirExpr>, Type, Span),
    /// Project the payload of a named enum variant (traps on case mismatch).
    EnumPayload(Box<KsirExpr>, String, String, Type, Span),
    /// Construct a tuple of two or more expressions.
    TuplePack(Vec<KsirExpr>, Type, Span),
    /// Project tuple element `u32` (zero-based).
    TupleGet(Box<KsirExpr>, u32, Type, Span),
    /// Construct a fixed-size array from element expressions.
    ArrayNew(Vec<KsirExpr>, Type, Span),
    /// Read an array element at a `u64` index.
    ArrayGet(Box<KsirExpr>, Box<KsirExpr>, Type, Span),
    /// Functional array update returning a new array value.
    ArraySet(Box<KsirExpr>, Box<KsirExpr>, Box<KsirExpr>, Type, Span),
    /// Bitwise or shift operation (ADR-038, discriminant 20).
    BitOp {
        /// Operator.
        op: KsirBitOp,
        /// Left operand.
        lhs: Box<KsirExpr>,
        /// Right operand.
        rhs: Box<KsirExpr>,
        /// Result type.
        ty: Type,
        /// Source span.
        span: Span,
    },
    /// Stage A `bytes` builtin call (ADR-038, discriminant 21).
    BytesBuiltin {
        /// Builtin operator.
        op: KsirBytesBuiltin,
        /// Argument expressions.
        args: Vec<KsirExpr>,
        /// Result type.
        ty: Type,
        /// Source span.
        span: Span,
    },
}

impl KsirExpr {
    /// Static type of this expression.
    pub fn ty(&self) -> &Type {
        match self {
            Self::Int(_, ty, _)
            | Self::Bool(_, ty, _)
            | Self::Str(_, ty, _)
            | Self::Bytes(_, ty, _)
            | Self::Var(_, ty, _)
            | Self::Hash(_, ty, _)
            | Self::StructPack(_, _, ty, _)
            | Self::StructGet(_, _, ty, _)
            | Self::EnumMake(_, _, _, ty, _)
            | Self::EnumCase(_, ty, _)
            | Self::EnumPayload(_, _, _, ty, _)
            | Self::TuplePack(_, ty, _)
            | Self::TupleGet(_, _, ty, _)
            | Self::ArrayNew(_, ty, _)
            | Self::ArrayGet(_, _, ty, _)
            | Self::ArraySet(_, _, _, ty, _) => ty,
            Self::Unary { ty, .. }
            | Self::Binary { ty, .. }
            | Self::CapCall { ty, .. }
            | Self::Call { ty, .. }
            | Self::BitOp { ty, .. }
            | Self::BytesBuiltin { ty, .. } => ty,
        }
    }

    /// Source span of this expression.
    pub fn span(&self) -> Span {
        match self {
            Self::Int(_, _, span)
            | Self::Bool(_, _, span)
            | Self::Str(_, _, span)
            | Self::Bytes(_, _, span)
            | Self::Var(_, _, span)
            | Self::Hash(_, _, span)
            | Self::StructPack(_, _, _, span)
            | Self::StructGet(_, _, _, span)
            | Self::EnumMake(_, _, _, _, span)
            | Self::EnumCase(_, _, span)
            | Self::EnumPayload(_, _, _, _, span)
            | Self::TuplePack(_, _, span)
            | Self::TupleGet(_, _, _, span)
            | Self::ArrayNew(_, _, span)
            | Self::ArrayGet(_, _, _, span)
            | Self::ArraySet(_, _, _, _, span) => *span,
            Self::Unary { span, .. }
            | Self::Binary { span, .. }
            | Self::CapCall { span, .. }
            | Self::Call { span, .. }
            | Self::BitOp { span, .. }
            | Self::BytesBuiltin { span, .. } => *span,
        }
    }
}

/// A function in KSIR, with typed structured statements.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KsirFunction {
    /// Stable function id.
    pub id: FunctionId,
    /// Function name.
    pub name: String,
    /// Typed parameters.
    pub params: Vec<KsirParam>,
    /// Return types.
    pub returns: Vec<Type>,
    /// Effect bits the function may exercise.
    pub effects: u64,
    /// Structured statements.
    pub body: Vec<KsirStmt>,
    /// Source span.
    pub span: Span,
}

/// Complete KSIR module.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KsirModule {
    /// Header and provenance.
    pub header: KsirHeader,
    /// Declared effect bits.
    pub effects: u64,
    /// Declared capability specifications.
    pub capabilities: Vec<CapabilitySpec>,
    /// Declared resource budget.
    pub budget: BudgetSpec,
    /// Material-domain nodes.
    pub materials: Vec<MaterialNode>,
    /// Symbol-domain nodes.
    pub symbols: Vec<SymbolNode>,
    /// Meaning-domain nodes.
    pub meanings: Vec<MeaningNode>,
    /// Three-source relations.
    pub relations: Vec<HarmonyRelation>,
    /// Verifiable constraints.
    pub constraints: Vec<HarmonyConstraint>,
    /// Structured functions.
    pub functions: Vec<KsirFunction>,
}
