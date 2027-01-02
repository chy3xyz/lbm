//! Public constants, data model, diagnostics and default values for `LBM02SC`.

use std::fmt;

/// Format magic distinguishing LBM 0.2 Semantic Contract binaries from frozen `LBM0`.
///
/// The 7 printable ASCII bytes `LBM02SC` are NUL-padded to a fixed 8-byte field.
pub const MAGIC: &[u8; 8] = b"LBM02SC\0";
/// Canonical format version string carried after the magic.
pub const FORMAT_VERSION: &str = "0.2.0";
/// ABI version for the 0.2 Semantic Contract format.
pub const ABI_VERSION: u16 = 2;

/// Maximum recursive nesting depth for types, values and contract structures.
pub const MAX_DEPTH: usize = 32;
/// Maximum number of entries in `TYPE_TABLE`.
pub const MAX_TYPE_COUNT: usize = 1024;
/// Maximum total canonical byte size of the constant pool.
pub const MAX_CONSTANT_BYTES: usize = 64 * 1024;
/// Maximum byte length of any dynamically constructed `bytes` value (ADR-038).
///
/// Aligned with `MAX_CONSTANT_BYTES`.
pub const MAX_BYTES_LEN: usize = 64 * 1024;
/// Maximum canonical byte size of a single encoded value.
pub const MAX_VALUE_BYTES: usize = 1024 * 1024;
/// Maximum declared length of an array.
pub const MAX_ARRAY_LEN: u64 = 4096;
/// Maximum number of functions in a module.
pub const MAX_FUNCTIONS: usize = 256;
/// Maximum number of basic blocks in a module.
pub const MAX_BLOCKS: usize = 4096;
/// Maximum number of instructions in a module.
pub const MAX_INSTRUCTIONS: usize = 65536;
/// Maximum payload size of a single section.
pub const MAX_SECTION_BYTES: usize = 4 * 1024 * 1024;
/// Maximum number of entries in any contract table or grant table.
pub const MAX_CONTRACT_ENTRIES: usize = 4096;
/// Maximum number of local variable slots per function (parameters included).
pub const MAX_LOCAL_SLOTS: usize = 256;

/// Maximum byte length of any decoded string (bounded well below a section).
pub(crate) const MAX_STRING_BYTES: usize = 64 * 1024;
/// Maximum number of tuple elements or field/variant declarations in one item.
pub(crate) const MAX_FIELDS: usize = 1024;

/// Section code for the module header.
pub const SECTION_HEADER: u32 = 1;
/// Section code for the structural type table.
pub const SECTION_TYPE_TABLE: u32 = 2;
/// Section code for the canonical constant pool.
pub const SECTION_CONSTANT_POOL: u32 = 3;
/// Section code for functions and basic blocks.
pub const SECTION_FUNCTIONS: u32 = 4;
/// Section code for the KSIR-bound semantic contract.
pub const SECTION_SEMANTIC_CONTRACT: u32 = 5;
/// Section code for execution budgets.
pub const SECTION_BUDGET: u32 = 6;
/// Section code for declared effects and capability grants.
pub const SECTION_EFFECTS: u32 = 7;
/// Section code for hash evidence binding.
pub const SECTION_EVIDENCE_BINDING: u32 = 8;

/// All valid section codes in canonical ascending order.
pub(crate) const ALL_SECTIONS: [u32; 8] = [
    SECTION_HEADER,
    SECTION_TYPE_TABLE,
    SECTION_CONSTANT_POOL,
    SECTION_FUNCTIONS,
    SECTION_SEMANTIC_CONTRACT,
    SECTION_BUDGET,
    SECTION_EFFECTS,
    SECTION_EVIDENCE_BINDING,
];

/// Domain-separated 256-bit digest.
pub type ScHash = [u8; 32];

/// Source span (byte offsets, inclusive start / exclusive end in source text).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ScSpan {
    /// Start byte offset.
    pub start: u32,
    /// End byte offset.
    pub end: u32,
}

/// Executable structural type in the Stage A value universe.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum ScType {
    /// The unit type.
    Unit,
    /// The boolean type.
    Bool,
    /// Unsigned 64-bit integer.
    U64,
    /// Byte string.
    Bytes,
    /// Raw 256-bit hash.
    Hash256,
    /// Named struct descriptor at `type_table` index.
    Struct(u32),
    /// Named enum descriptor at `type_table` index.
    Enum(u32),
    /// Product tuple of the listed element types.
    Tuple(Vec<ScType>),
    /// Fixed-size array of the element type with declared length.
    Array(Box<ScType>, u64),
}

/// Declaration in `TYPE_TABLE`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TypeDescriptor {
    /// Struct with named, ordered fields.
    Struct {
        /// Declared type name.
        name: String,
        /// Ordered `(field_name, field_type)` pairs.
        fields: Vec<(String, ScType)>,
    },
    /// Enum with named variants and optional payload types.
    Enum {
        /// Declared type name.
        name: String,
        /// Ordered `(variant_name, payload_type)` pairs.
        variants: Vec<(String, Option<ScType>)>,
    },
    /// Named alias for a structural type.
    Alias {
        /// Declared alias name.
        name: String,
        /// Aliased structural type.
        ty: ScType,
    },
}

/// Canonical tagged value tree.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ScValue {
    /// Unit value.
    Unit,
    /// Boolean value.
    Bool(bool),
    /// Unsigned 64-bit integer.
    U64(u64),
    /// Raw byte string.
    Bytes(Vec<u8>),
    /// Raw 256-bit hash.
    Hash256(ScHash),
    /// Struct value with `type_table` index and field values in declaration order.
    Struct(u32, Vec<ScValue>),
    /// Enum value with `type_table` index, variant index and optional payload.
    Enum(u32, u32, Option<Box<ScValue>>),
    /// Tuple value.
    Tuple(Vec<ScValue>),
    /// Array value with `type_table` index of its element type and elements.
    Array(u32, Vec<ScValue>),
}

/// Stable runtime trap identifiers for Stage A operations.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ScTrap {
    /// Index outside array bounds.
    OutOfBounds = 1,
    /// Recursive depth ceiling exceeded.
    DepthOverflow = 2,
    /// Fuel or memory budget exhausted.
    BudgetExhausted = 3,
    /// Static or dynamic type mismatch.
    TypeMismatch = 4,
    /// Invalid enum variant or case projection.
    InvalidCase = 5,
    /// Division or remainder by zero.
    DivideByZero = 6,
    /// `u64` addition, subtraction or multiplication overflow (ADR-037).
    ArithmeticOverflow = 7,
    /// Shift amount ≥ 64 in `ShlU64` / `ShrU64` (ADR-038).
    ShiftOverflow = 8,
    /// Dynamically constructed `bytes` exceeds `MAX_BYTES_LEN` (ADR-038).
    BytesLimitExceeded = 9,
}

impl ScTrap {
    /// Stable diagnostic code (`SC-T001` .. `SC-T009`).
    pub fn code(self) -> &'static str {
        match self {
            Self::OutOfBounds => "SC-T001",
            Self::DepthOverflow => "SC-T002",
            Self::BudgetExhausted => "SC-T003",
            Self::TypeMismatch => "SC-T004",
            Self::InvalidCase => "SC-T005",
            Self::DivideByZero => "SC-T006",
            Self::ArithmeticOverflow => "SC-T007",
            Self::ShiftOverflow => "SC-T008",
            Self::BytesLimitExceeded => "SC-T009",
        }
    }
}

/// Deterministic instruction operand set.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ScOp {
    /// Push a constant from the constant pool.
    Const {
        /// Constant pool index.
        index: u32,
    },
    /// Pop the top stack value.
    Pop,
    /// Duplicate the top stack value.
    Dup,
    /// Add two `u64` values.
    AddU64,
    /// Subtract two `u64` values.
    SubU64,
    /// Multiply two `u64` values.
    MulU64,
    /// Divide two `u64` values.
    DivU64,
    /// Remainder of two `u64` values.
    RemU64,
    /// Structural equality.
    Eq,
    /// Structural inequality.
    Ne,
    /// Unsigned less-than.
    LtU64,
    /// Unsigned less-than-or-equal.
    LeU64,
    /// Unsigned greater-than.
    GtU64,
    /// Unsigned greater-than-or-equal.
    GeU64,
    /// Boolean conjunction.
    AndBool,
    /// Boolean disjunction.
    OrBool,
    /// Boolean negation.
    NotBool,
    /// SHA-256 of a `bytes` value producing `hash256`.
    HashSha256,
    /// Invoke a declared capability.
    CapCall {
        /// Capability grant index.
        index: u32,
    },
    /// Construct a struct value.
    StructPack {
        /// `TYPE_TABLE` index.
        type_index: u32,
    },
    /// Project a struct field.
    StructGet {
        /// `TYPE_TABLE` index.
        type_index: u32,
        /// Zero-based field index.
        field_index: u32,
    },
    /// Construct an enum value.
    EnumMake {
        /// `TYPE_TABLE` index.
        type_index: u32,
        /// Zero-based variant index.
        variant_index: u32,
    },
    /// Push the enum case index as `u64`.
    EnumCase {
        /// `TYPE_TABLE` index.
        type_index: u32,
    },
    /// Project an enum variant payload.
    EnumPayload {
        /// `TYPE_TABLE` index.
        type_index: u32,
        /// Zero-based variant index.
        variant_index: u32,
    },
    /// Construct a tuple of `count` elements.
    TuplePack {
        /// Number of elements.
        count: u32,
    },
    /// Project a tuple element.
    TupleGet {
        /// Zero-based element index.
        index: u32,
    },
    /// Construct a fixed-size array.
    ArrayNew {
        /// `TYPE_TABLE` index of the element type.
        elem_type_index: u32,
        /// Declared array length.
        len: u64,
    },
    /// Read an array element.
    ArrayGet {
        /// `TYPE_TABLE` index of the element type.
        elem_type_index: u32,
    },
    /// Write an array element (affine value semantics).
    ArraySet {
        /// `TYPE_TABLE` index of the element type.
        elem_type_index: u32,
    },
    /// Unconditional jump to a block-local instruction offset.
    Jump {
        /// Target instruction index within the block.
        target: u32,
    },
    /// Conditional jump on a boolean condition.
    BranchIf {
        /// Target instruction index within the block.
        target: u32,
    },
    /// Push a copy of local slot `index` onto the stack.
    ///
    /// Parameter slots are initialized by `StoreLocal` at function entry so
    /// every local has a single, verifier-checked definition path.
    LoadLocal {
        /// Zero-based local slot index.
        index: u32,
    },
    /// Pop the stack top into local slot `index`.
    StoreLocal {
        /// Zero-based local slot index.
        index: u32,
    },
    /// Return from the function.
    Return,
    /// Bitwise AND of two `u64` values (ADR-038).
    BitAndU64,
    /// Bitwise OR of two `u64` values (ADR-038).
    BitOrU64,
    /// Bitwise XOR of two `u64` values (ADR-038).
    BitXorU64,
    /// Logical left shift of a `u64` by a `u64` amount (ADR-038).
    ShlU64,
    /// Logical (unsigned) right shift of a `u64` by a `u64` amount (ADR-038).
    ShrU64,
    /// Byte length of a `bytes` value as `u64` (ADR-038).
    BytesLen,
    /// Read the `i`-th byte of a `bytes` value as `u64` (ADR-038).
    BytesGet,
    /// Half-open byte slice `[lo, hi)` of a `bytes` value (ADR-038).
    BytesSlice,
    /// Concatenate two `bytes` values in order (ADR-038).
    BytesConcat,
}

/// One instruction with an optional source span.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScInstr {
    /// Operation and operands.
    pub op: ScOp,
    /// Optional source span for diagnostics.
    pub span: Option<ScSpan>,
}

/// Basic block with declared entry stack types and instructions.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScBlock {
    /// Stack types on entry to the block.
    pub input_types: Vec<ScType>,
    /// Ordered instructions.
    pub instructions: Vec<ScInstr>,
}

/// Function signature and basic blocks.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScFunction {
    /// Function name.
    pub name: String,
    /// Parameter types.
    pub params: Vec<ScType>,
    /// Return types.
    pub returns: Vec<ScType>,
    /// Basic blocks.
    pub blocks: Vec<ScBlock>,
}

/// Module header metadata.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScHeader {
    /// Module name.
    pub module_name: String,
    /// SHA-256 hash of the source artifact.
    pub source_hash: ScHash,
    /// Index of the entry function in `functions`.
    pub entry_function: u32,
}

/// Deterministic execution budgets.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScBudget {
    /// Fuel units.
    pub fuel: u64,
    /// Memory bytes.
    pub memory: u64,
    /// Timeout in host-defined units (opt-in).
    pub timeout: u64,
    /// Input bytes.
    pub input: u64,
    /// Output bytes.
    pub output: u64,
    /// Maximum capability calls.
    pub capcalls: u64,
}

impl Default for ScBudget {
    fn default() -> Self {
        Self {
            fuel: 1_000_000,
            memory: 65536,
            timeout: 1000,
            input: 4096,
            output: 4096,
            capcalls: 0,
        }
    }
}

/// Explicit capability grant (deny-by-default).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScCapabilityGrant {
    /// Grant name.
    pub name: String,
    /// Allowed operation.
    pub operation: String,
    /// Target resource.
    pub resource: String,
    /// Quota units.
    pub quota: u64,
    /// Revocation identifier.
    pub revocation_id: String,
    /// Expiry timestamp or epoch.
    pub expiry: u64,
}

/// Declared effect bits and explicit capability grants.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScEffectTable {
    /// Bitmask of declared effects.
    pub effects: u64,
    /// Capability grant table.
    pub grants: Vec<ScCapabilityGrant>,
}

/// Three-source semantic domain of a KSIR node.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SemanticDomain {
    /// Material source domain.
    Material,
    /// Symbol source domain.
    Symbol,
    /// Meaning source domain.
    Meaning,
}

/// Registry entry binding a KSIR semantic type to an executable type index.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SemanticTypeEntry {
    /// KSIR node identifier.
    pub node_id: String,
    /// Three-source semantic domain.
    pub domain: SemanticDomain,
    /// Semantic type identifier.
    pub type_id: String,
    /// Corresponding `TYPE_TABLE` index.
    pub type_index: u32,
}

/// Harmony verification status.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HarmonyStatus {
    /// Harmony check passed.
    Valid,
    /// Harmony check failed; blocks compilation.
    Invalid,
    /// Harmony check inconclusive; blocks executable emission.
    Undetermined,
}

/// H1–H7 Harmony relation evidence record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HarmonyEvidence {
    /// Relation identifier.
    pub relation_id: String,
    /// Harmony relation kind.
    pub kind: String,
    /// Participating KSIR node identifiers.
    pub endpoints: Vec<String>,
    /// Harmony status.
    pub status: HarmonyStatus,
    /// Descriptive evidence text (never an authority source).
    pub evidence: String,
    /// Optional source span.
    pub span: Option<ScSpan>,
}

/// Harmony constraint with status and source span.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HarmonyConstraint {
    /// Constraint expression.
    pub expression: String,
    /// Harmony status.
    pub status: HarmonyStatus,
    /// Optional source span.
    pub span: Option<ScSpan>,
}

/// Provenance record for a KSIR node.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProvenanceEntry {
    /// KSIR node identifier.
    pub node_id: String,
    /// Declared origin.
    pub origin: String,
    /// Optional source span.
    pub span: Option<ScSpan>,
}

/// Explicit authority declaration for a KSIR node.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuthorityEntry {
    /// KSIR node identifier.
    pub node_id: String,
    /// Declared authority text.
    pub declared: String,
    /// Explicit authorizing identity, if any.
    pub authorized_by: Option<String>,
}

/// KSIR-bound semantic contract carried in `SECTION_SEMANTIC_CONTRACT`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SemanticContract {
    /// Hash of the KSIR from which the module was lowered.
    pub ksir_hash: ScHash,
    /// Three-source semantic type registry.
    pub semantic_type_registry: Vec<SemanticTypeEntry>,
    /// Harmony H1–H7 evidence records.
    pub harmony_relations: Vec<HarmonyEvidence>,
    /// Harmony constraints.
    pub harmony_constraints: Vec<HarmonyConstraint>,
    /// Provenance declarations.
    pub provenance: Vec<ProvenanceEntry>,
    /// Explicit authority declarations.
    pub authority: Vec<AuthorityEntry>,
}

/// Hash binding pinning the contract and module content.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EvidenceBinding {
    /// Hash of the originating KSIR.
    pub ksir_hash: ScHash,
    /// Canonical hash of the semantic contract.
    pub semantic_contract_hash: ScHash,
    /// Canonical hash of the module content.
    pub module_hash: ScHash,
}

/// Complete canonical `LBM02SC` module.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScModule {
    /// Module header.
    pub header: ScHeader,
    /// Structural type descriptors.
    pub type_table: Vec<TypeDescriptor>,
    /// Canonical constant pool.
    pub constant_pool: Vec<ScValue>,
    /// Functions and basic blocks.
    pub functions: Vec<ScFunction>,
    /// KSIR-bound semantic contract.
    pub contract: SemanticContract,
    /// Execution budgets.
    pub budget: ScBudget,
    /// Declared effects and grants.
    pub effects: ScEffectTable,
    /// Hash evidence binding.
    pub evidence_binding: EvidenceBinding,
}

/// Fail-closed error type for all `LBM02SC` core operations.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ScError {
    /// Input does not begin with `LBM02SC`.
    InvalidMagic,
    /// Input uses a different known format (for example frozen `LBM0`).
    UnsupportedFormat,
    /// Version or ABI version does not match `0.2.0` / `2`.
    InvalidVersion,
    /// Section codes are not strictly ascending.
    SectionOrder,
    /// A section code appears more than once.
    DuplicateSection,
    /// A section code outside `1..=8` was encountered.
    UnknownSection,
    /// A required section is missing.
    MissingSection(u32),
    /// Extra bytes remain after a complete canonical item.
    TrailingBytes,
    /// Input ends before the declared structure completes.
    UnexpectedEof,
    /// A length or offset computation overflowed.
    LengthOverflow,
    /// Recursive depth exceeded `MAX_DEPTH`.
    DepthExceeded,
    /// A declared count or byte size exceeded a format ceiling.
    LimitExceeded,
    /// Unknown canonical tag byte.
    InvalidTag,
    /// Boolean byte was neither `0x00` nor `0x01`.
    InvalidBool,
    /// Value shape does not match its declared type.
    TypeMismatch,
    /// Declared or recomputed hash does not match.
    HashMismatch,
    /// Structure is canonical but semantically malformed.
    InvalidContract,
    /// Instruction encoding is malformed.
    InvalidInstruction,
    /// `type_table` index is out of bounds or of the wrong kind.
    InvalidTypeIndex,
    /// Unknown opcode byte.
    InvalidOpcode,
    /// String bytes are not valid UTF-8.
    InvalidUtf8,
    /// Source span has `start > end`.
    InvalidSpan,
    /// Unknown semantic domain tag.
    InvalidDomain,
    /// Unknown harmony status tag.
    InvalidStatus,
    /// I/O or external helper error message.
    Io(String),
}

impl fmt::Display for ScError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidMagic => f.write_str("invalid LBM02SC magic"),
            Self::UnsupportedFormat => f.write_str("unsupported binary format"),
            Self::InvalidVersion => f.write_str("invalid format or ABI version"),
            Self::SectionOrder => f.write_str("sections are not in canonical ascending order"),
            Self::DuplicateSection => f.write_str("duplicate section code"),
            Self::UnknownSection => f.write_str("unknown section code"),
            Self::MissingSection(code) => write!(f, "missing required section {code}"),
            Self::TrailingBytes => f.write_str("trailing bytes after canonical item"),
            Self::UnexpectedEof => f.write_str("unexpected end of input"),
            Self::LengthOverflow => f.write_str("length arithmetic overflow"),
            Self::DepthExceeded => f.write_str("recursive depth exceeds MAX_DEPTH"),
            Self::LimitExceeded => f.write_str("declared size exceeds format limit"),
            Self::InvalidTag => f.write_str("invalid canonical tag"),
            Self::InvalidBool => f.write_str("invalid boolean byte"),
            Self::TypeMismatch => f.write_str("value does not match declared type"),
            Self::HashMismatch => f.write_str("evidence binding hash mismatch"),
            Self::InvalidContract => f.write_str("invalid semantic contract encoding"),
            Self::InvalidInstruction => f.write_str("invalid instruction encoding"),
            Self::InvalidTypeIndex => f.write_str("invalid type table index"),
            Self::InvalidOpcode => f.write_str("invalid opcode"),
            Self::InvalidUtf8 => f.write_str("invalid UTF-8 string"),
            Self::InvalidSpan => f.write_str("invalid source span"),
            Self::InvalidDomain => f.write_str("invalid semantic domain tag"),
            Self::InvalidStatus => f.write_str("invalid harmony status tag"),
            Self::Io(msg) => write!(f, "I/O error: {msg}"),
        }
    }
}

impl std::error::Error for ScError {}
