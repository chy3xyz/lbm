//! `lbm-core`: shared primitives for every LBM crate.
//!
//! This crate deliberately has no dependency on any other LBM crate. It owns the
//! identifiers, the effect bitset, the 256-bit hash type, the specification
//! version and the structured diagnostic vocabulary used by the verifier.

#![forbid(unsafe_code)]
#![deny(missing_docs)]

use std::fmt;
use std::ops::{BitAnd, BitOr, BitOrAssign};
use std::str::FromStr;

use serde::{Serialize, Serializer};

/// Specification version implemented by this workspace.
/// Major specification version (0 for LBM 0.1).
pub const SPEC_VERSION_MAJOR: u16 = 0;
/// Minor specification version (1 for LBM 0.1).
pub const SPEC_VERSION_MINOR: u16 = 1;
/// Patch specification version (informative, not part of format checks).
pub const SPEC_VERSION_PATCH: u16 = 0;
/// ABI revision of the binary surface (header layout + section identifiers).
pub const ABI_VERSION: u16 = 1;
/// Domain separation string used when hashing a canonical module.
pub const MODULE_HASH_DOMAIN: &[u8] = b"LBM-MODULE-V0.1";
/// Domain separation string used when hashing a single section.
pub const SECTION_HASH_DOMAIN: &[u8] = b"LBM-SECTION-V0.1";
/// Domain separation string used to derive the schema hash.
pub const SCHEMA_HASH_DOMAIN: &[u8] = b"LBM-SCHEMA-V0.1";
/// Version string reported by the reference verifier.
pub const VERIFIER_VERSION: &str = "lbm-verifier/0.1.0";

// ---------------------------------------------------------------------------
// Version
// ---------------------------------------------------------------------------

/// Specification / module format version (`major.minor.patch`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct ModuleVersion {
    /// Major version; must match [`SPEC_VERSION_MAJOR`].
    pub major: u16,
    /// Minor version; must match [`SPEC_VERSION_MINOR`].
    pub minor: u16,
    /// Patch version; informative only.
    pub patch: u16,
}

impl ModuleVersion {
    /// The current specification version ([`SPEC_VERSION_MAJOR`].minor.patch).
    pub const CURRENT: Self = Self {
        major: SPEC_VERSION_MAJOR,
        minor: SPEC_VERSION_MINOR,
        patch: SPEC_VERSION_PATCH,
    };

    /// Construct an explicit version triple.
    pub const fn new(major: u16, minor: u16, patch: u16) -> Self {
        Self {
            major,
            minor,
            patch,
        }
    }

    /// Major/minor must match the specification exactly; patch is informative.
    pub fn is_supported(&self) -> bool {
        self.major == SPEC_VERSION_MAJOR && self.minor == SPEC_VERSION_MINOR
    }
}

impl Default for ModuleVersion {
    fn default() -> Self {
        Self::CURRENT
    }
}

impl fmt::Display for ModuleVersion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}.{}.{}", self.major, self.minor, self.patch)
    }
}

// ---------------------------------------------------------------------------
// Identifiers
// ---------------------------------------------------------------------------

macro_rules! numeric_id {
    ($(#[$meta:meta])* $name:ident, $inner:ty) => {
        $(#[$meta])*
        #[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, PartialOrd, Ord)]
        pub struct $name(pub $inner);

        impl $name {
            /// Wrap a raw numeric value.
            pub const fn new(value: $inner) -> Self {
                Self(value)
            }

            /// Return the wrapped numeric value.
            pub const fn raw(self) -> $inner {
                self.0
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(f, "{}", self.0)
            }
        }
    };
}

numeric_id!(
    /// Logical index of a function inside a module's function table.
    FunctionId,
    u32
);
numeric_id!(
    /// Index of a basic block inside a function.
    BlockId,
    u32
);
numeric_id!(
    /// SSA value number. Unique across the whole function.
    ValueId,
    u32
);
numeric_id!(
    /// Index of a type inside a module's type table.
    TypeId,
    u32
);
numeric_id!(
    /// Stable registered opcode number.
    OpcodeId,
    u16
);
numeric_id!(
    /// Trap identifier carried by a `TRAP` terminator.
    TrapCode,
    u32
);

/// Well-known trap codes emitted by the reference interpreter.
pub mod trap {
    use super::TrapCode;

    /// Arithmetic overflow in `ADD`/`SUB`/`MUL`.
    pub const OVERFLOW: TrapCode = TrapCode(1);
    /// Division by zero in `DIV`.
    pub const DIVISION_BY_ZERO: TrapCode = TrapCode(2);
    /// Out-of-bounds access.
    pub const OUT_OF_BOUNDS: TrapCode = TrapCode(3);
    /// A back edge to a block declared with `LOOP.BOUND` was taken more times
    /// than its declared iteration bound allows.
    pub const LOOP_BOUND: TrapCode = TrapCode(4);
    /// Explicit `TRAP` terminator.
    pub const EXPLICIT: TrapCode = TrapCode(0xFF);
}

// ---------------------------------------------------------------------------
// Hash256
// ---------------------------------------------------------------------------

/// 256-bit digest (SHA-256 output) stored as 32 raw bytes.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Hash256(pub [u8; 32]);

impl Hash256 {
    /// All-zero hash.
    pub const ZERO: Self = Self([0u8; 32]);

    /// Wrap 32 raw bytes.
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// Borrow the 32 raw bytes.
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// Copy the raw bytes into a new vector.
    pub fn to_vec(&self) -> Vec<u8> {
        self.0.to_vec()
    }

    /// Lower-case hex encoding (64 characters).
    pub fn to_hex(&self) -> String {
        hex::encode(self.0)
    }

    /// Decode a 64-character hex string, or `None` if invalid.
    pub fn from_hex(text: &str) -> Option<Self> {
        let decoded = hex::decode(text).ok()?;
        if decoded.len() != 32 {
            return None;
        }
        let mut out = [0u8; 32];
        out.copy_from_slice(&decoded);
        Some(Self(out))
    }
}

impl Default for Hash256 {
    fn default() -> Self {
        Self::ZERO
    }
}

impl fmt::Debug for Hash256 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Hash256({})", self.to_hex())
    }
}

impl fmt::Display for Hash256 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_hex())
    }
}

impl FromStr for Hash256 {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::from_hex(s).ok_or_else(|| format!("invalid Hash256 hex: {s}"))
    }
}

impl Serialize for Hash256 {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.to_hex())
    }
}

// ---------------------------------------------------------------------------
// EffectSet
// ---------------------------------------------------------------------------

/// Bitset of declared side effects.
///
/// `PURE` is the *empty* set, i.e. an alias for "no effect". It is intentionally
/// not a bit: `PURE | FS_WRITE` would be a semantic contradiction, so the way to
/// express "pure" is simply to have no bits set.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct EffectSet(u64);

impl EffectSet {
    /// The empty effect set (pure computation).
    pub const PURE: Self = Self(0);
    /// Alias for [`EffectSet::PURE`].
    pub const NONE: Self = Self(0);
    /// Read access to the filesystem.
    pub const FS_READ: Self = Self(1 << 0);
    /// Write access to the filesystem.
    pub const FS_WRITE: Self = Self(1 << 1);
    /// Ability to open network connections.
    pub const NET_CONNECT: Self = Self(1 << 2);
    /// Ability to send data over the network.
    pub const NET_SEND: Self = Self(1 << 3);
    /// Read access to a clock.
    pub const CLOCK_READ: Self = Self(1 << 4);
    /// Read access to randomness.
    pub const RANDOM_READ: Self = Self(1 << 5);
    /// Ability to spawn processes.
    pub const PROCESS_SPAWN: Self = Self(1 << 6);
    /// Ability to produce cryptographic signatures.
    pub const CRYPTO_SIGN: Self = Self(1 << 7);
    /// Ability to mutate persistent state.
    pub const STATE_MUTATE: Self = Self(1 << 8);

    /// Union of every defined effect bit.
    pub const ALL: Self = Self((1 << 9) - 1);

    /// Raw bit pattern of the set.
    pub const fn bits(self) -> u64 {
        self.0
    }

    /// Returns `None` when unknown bits are set. Callers must reject such input
    /// instead of silently masking the bits away.
    pub const fn from_bits(bits: u64) -> Option<Self> {
        if bits & !Self::ALL.0 != 0 {
            None
        } else {
            Some(Self(bits))
        }
    }

    /// True when no effect bits are set.
    pub const fn is_pure(self) -> bool {
        self.0 == 0
    }

    /// True when every bit of `other` is set in `self`.
    pub const fn contains(self, other: Self) -> bool {
        (self.0 & other.0) == other.0
    }

    /// Set union of two effect sets.
    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    /// Add all bits of `other` to this set.
    pub fn insert(&mut self, other: Self) {
        self.0 |= other.0;
    }

    /// Names of the set bits, or `["PURE"]` when empty.
    pub fn names(self) -> Vec<&'static str> {
        let table: [(Self, &'static str); 9] = [
            (Self::FS_READ, "FS_READ"),
            (Self::FS_WRITE, "FS_WRITE"),
            (Self::NET_CONNECT, "NET_CONNECT"),
            (Self::NET_SEND, "NET_SEND"),
            (Self::CLOCK_READ, "CLOCK_READ"),
            (Self::RANDOM_READ, "RANDOM_READ"),
            (Self::PROCESS_SPAWN, "PROCESS_SPAWN"),
            (Self::CRYPTO_SIGN, "CRYPTO_SIGN"),
            (Self::STATE_MUTATE, "STATE_MUTATE"),
        ];
        if self.is_pure() {
            return vec!["PURE"];
        }
        table
            .iter()
            .filter(|(effect, _)| self.contains(*effect))
            .map(|(_, name)| *name)
            .collect()
    }
}

impl BitOr for EffectSet {
    type Output = Self;

    fn bitor(self, rhs: Self) -> Self::Output {
        Self(self.0 | rhs.0)
    }
}

impl BitOrAssign for EffectSet {
    fn bitor_assign(&mut self, rhs: Self) {
        self.0 |= rhs.0;
    }
}

impl BitAnd for EffectSet {
    type Output = Self;

    fn bitand(self, rhs: Self) -> Self::Output {
        Self(self.0 & rhs.0)
    }
}

impl fmt::Display for EffectSet {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{{{}}}", self.names().join(", "))
    }
}

// ---------------------------------------------------------------------------
// Diagnostics
// ---------------------------------------------------------------------------

/// Stable diagnostic codes produced by the parser, canonicalizer and verifier.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum DiagCode {
    // Binary / framing
    /// Input ended before a required field could be read.
    TruncatedInput,
    /// File magic is not `LBM0`.
    BadMagic,
    /// Module specification version is not supported.
    UnsupportedVersion,
    /// Module ABI version is not supported.
    UnsupportedAbi,
    /// Header schema hash does not match the 0.1 schema.
    SchemaHashMismatch,
    /// A reserved field is not zero.
    NonZeroReserved,
    /// Section table is malformed or inconsistent.
    InvalidSectionTable,
    /// Section type is not defined in 0.1.
    UnknownSection,
    /// A section type appears more than once.
    DuplicateSection,
    /// A required section is absent.
    MissingRequiredSection,
    /// A section extends beyond the module bytes.
    SectionOutOfBounds,
    /// Two section extents overlap.
    SectionOverlap,
    /// Stored section hash does not match the body.
    SectionHashMismatch,
    /// A TLV record is malformed.
    MalformedTlv,
    /// A TLV tag is not known to 0.1.
    UnknownTlvTag,
    /// A TLV field appears more than once.
    DuplicateTlvField,
    /// An integer or offset calculation overflowed.
    IntegerOverflow,
    /// Module exceeds the configured size limit.
    ModuleTooLarge,
    /// A parser or execution resource limit was exceeded.
    ResourceLimitExceeded,
    /// Header or section flags contain unsupported bits.
    InvalidHeaderFlag,
    // Semantic / typing
    /// Opcode id is not registered.
    UnknownOpcode,
    /// A terminator opcode appears in the instruction list.
    TerminatorAsInstruction,
    /// An instruction that defines a value has no result id.
    MissingResult,
    /// An instruction that defines no value has a result id.
    UnexpectedResult,
    /// Operand count does not match the opcode signature.
    OperandCountMismatch,
    /// Operand type does not match the opcode signature.
    OperandTypeMismatch,
    /// Immediate payload does not match the opcode's immediate kind.
    InvalidImmediate,
    /// A type id does not point at an existing type.
    InvalidTypeReference,
    /// A type definition is malformed or cyclic.
    InvalidTypeDefinition,
    /// A semantic tag, unit or invariant annotation is empty, oversized or
    /// contains characters outside the allowed set for that field.
    InvalidSemanticAnnotation,
    /// The same semantic tag is attached to types with different structural
    /// shapes.
    SemanticTagConflict,
    /// Returned value types do not match the function signature.
    ReturnTypeMismatch,
    /// The function's entry block does not exist.
    EntryBlockMissing,
    /// A function has no blocks.
    EmptyFunction,
    /// Branch arguments do not match the target block's arguments.
    BlockArgumentMismatch,
    /// An SSA value is defined more than once.
    DuplicateValueDefinition,
    /// A value is used before its defining instruction.
    UseBeforeDefinition,
    /// A referenced value id is never defined.
    UndefinedValue,
    /// A referenced block id does not exist.
    UndefinedBlock,
    /// A block id appears more than once in a function.
    DuplicateBlock,
    /// A function id appears more than once in the module.
    DuplicateFunction,
    /// A block is not reachable from the function entry.
    UnreachableBlock,
    /// A back edge targets a block without a `LOOP.BOUND` marker.
    UnboundedLoop,
    /// A `LOOP.BOUND` immediate is invalid or misplaced.
    InvalidLoopBound,
    /// A `CALL` target or signature is invalid.
    InvalidCall,
    /// The internal call graph contains a cycle.
    RecursiveCall,
    /// A block has no terminator.
    MissingTerminator,
    // Effects / capability / resources
    /// An instruction or function uses an effect not declared by the module.
    UndeclaredEffect,
    /// A declared effect is not allowed by the host policy.
    EffectNotAllowed,
    /// An effect bitset contains undefined bits.
    UnknownEffectBits,
    /// A `CAP.CALL` references a capability not declared in the table.
    CapabilityNotDeclared,
    /// A declared capability is not allowed by the host policy.
    CapabilityNotAllowed,
    /// Declared capability quotas exceed the policy or call limit.
    CapabilityQuotaExceeded,
    /// A capability reference or declaration is malformed.
    InvalidCapabilityReference,
    /// Two capability grants are identical.
    DuplicateCapability,
    /// Declared resource budgets are invalid or inconsistent.
    ResourceBudgetInvalid,
    /// The static fuel upper bound exceeds the limit.
    StaticFuelExceeded,
    // Integrity
    /// Provided module hash does not match the module bytes.
    ModuleHashMismatch,
    /// A signature envelope is invalid for the module.
    SignatureInvalid,
}

impl DiagCode {
    /// Every diagnostic code, in declaration order. Used by the diagnostic
    /// reference coverage test.
    pub const ALL: &'static [DiagCode] = &[
        Self::TruncatedInput,
        Self::BadMagic,
        Self::UnsupportedVersion,
        Self::UnsupportedAbi,
        Self::SchemaHashMismatch,
        Self::NonZeroReserved,
        Self::InvalidSectionTable,
        Self::UnknownSection,
        Self::DuplicateSection,
        Self::MissingRequiredSection,
        Self::SectionOutOfBounds,
        Self::SectionOverlap,
        Self::SectionHashMismatch,
        Self::MalformedTlv,
        Self::UnknownTlvTag,
        Self::DuplicateTlvField,
        Self::IntegerOverflow,
        Self::ModuleTooLarge,
        Self::ResourceLimitExceeded,
        Self::InvalidHeaderFlag,
        Self::UnknownOpcode,
        Self::TerminatorAsInstruction,
        Self::MissingResult,
        Self::UnexpectedResult,
        Self::OperandCountMismatch,
        Self::OperandTypeMismatch,
        Self::InvalidImmediate,
        Self::InvalidTypeReference,
        Self::InvalidTypeDefinition,
        Self::InvalidSemanticAnnotation,
        Self::SemanticTagConflict,
        Self::ReturnTypeMismatch,
        Self::EntryBlockMissing,
        Self::EmptyFunction,
        Self::BlockArgumentMismatch,
        Self::DuplicateValueDefinition,
        Self::UseBeforeDefinition,
        Self::UndefinedValue,
        Self::UndefinedBlock,
        Self::DuplicateBlock,
        Self::DuplicateFunction,
        Self::UnreachableBlock,
        Self::UnboundedLoop,
        Self::InvalidLoopBound,
        Self::InvalidCall,
        Self::RecursiveCall,
        Self::MissingTerminator,
        Self::UndeclaredEffect,
        Self::EffectNotAllowed,
        Self::UnknownEffectBits,
        Self::CapabilityNotDeclared,
        Self::CapabilityNotAllowed,
        Self::CapabilityQuotaExceeded,
        Self::InvalidCapabilityReference,
        Self::DuplicateCapability,
        Self::ResourceBudgetInvalid,
        Self::StaticFuelExceeded,
        Self::ModuleHashMismatch,
        Self::SignatureInvalid,
    ];

    /// Stable upper-snake-case name of the code.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::TruncatedInput => "TRUNCATED_INPUT",
            Self::BadMagic => "BAD_MAGIC",
            Self::UnsupportedVersion => "UNSUPPORTED_VERSION",
            Self::UnsupportedAbi => "UNSUPPORTED_ABI",
            Self::SchemaHashMismatch => "SCHEMA_HASH_MISMATCH",
            Self::NonZeroReserved => "NON_ZERO_RESERVED",
            Self::InvalidSectionTable => "INVALID_SECTION_TABLE",
            Self::UnknownSection => "UNKNOWN_SECTION",
            Self::DuplicateSection => "DUPLICATE_SECTION",
            Self::MissingRequiredSection => "MISSING_REQUIRED_SECTION",
            Self::SectionOutOfBounds => "SECTION_OUT_OF_BOUNDS",
            Self::SectionOverlap => "SECTION_OVERLAP",
            Self::SectionHashMismatch => "SECTION_HASH_MISMATCH",
            Self::MalformedTlv => "MALFORMED_TLV",
            Self::UnknownTlvTag => "UNKNOWN_TLV_TAG",
            Self::DuplicateTlvField => "DUPLICATE_TLV_FIELD",
            Self::IntegerOverflow => "INTEGER_OVERFLOW",
            Self::ModuleTooLarge => "MODULE_TOO_LARGE",
            Self::ResourceLimitExceeded => "RESOURCE_LIMIT_EXCEEDED",
            Self::InvalidHeaderFlag => "INVALID_HEADER_FLAG",
            Self::UnknownOpcode => "UNKNOWN_OPCODE",
            Self::TerminatorAsInstruction => "TERMINATOR_AS_INSTRUCTION",
            Self::MissingResult => "MISSING_RESULT",
            Self::UnexpectedResult => "UNEXPECTED_RESULT",
            Self::OperandCountMismatch => "OPERAND_COUNT_MISMATCH",
            Self::OperandTypeMismatch => "OPERAND_TYPE_MISMATCH",
            Self::InvalidImmediate => "INVALID_IMMEDIATE",
            Self::InvalidTypeReference => "INVALID_TYPE_REFERENCE",
            Self::InvalidTypeDefinition => "INVALID_TYPE_DEFINITION",
            Self::InvalidSemanticAnnotation => "INVALID_SEMANTIC_ANNOTATION",
            Self::SemanticTagConflict => "SEMANTIC_TAG_CONFLICT",
            Self::ReturnTypeMismatch => "RETURN_TYPE_MISMATCH",
            Self::EntryBlockMissing => "ENTRY_BLOCK_MISSING",
            Self::EmptyFunction => "EMPTY_FUNCTION",
            Self::BlockArgumentMismatch => "BLOCK_ARGUMENT_MISMATCH",
            Self::DuplicateValueDefinition => "DUPLICATE_VALUE_DEFINITION",
            Self::UseBeforeDefinition => "USE_BEFORE_DEFINITION",
            Self::UndefinedValue => "UNDEFINED_VALUE",
            Self::UndefinedBlock => "UNDEFINED_BLOCK",
            Self::DuplicateBlock => "DUPLICATE_BLOCK",
            Self::DuplicateFunction => "DUPLICATE_FUNCTION",
            Self::UnreachableBlock => "UNREACHABLE_BLOCK",
            Self::UnboundedLoop => "UNBOUNDED_LOOP",
            Self::InvalidLoopBound => "INVALID_LOOP_BOUND",
            Self::InvalidCall => "INVALID_CALL",
            Self::RecursiveCall => "RECURSIVE_CALL",
            Self::MissingTerminator => "MISSING_TERMINATOR",
            Self::UndeclaredEffect => "UNDECLARED_EFFECT",
            Self::EffectNotAllowed => "EFFECT_NOT_ALLOWED",
            Self::UnknownEffectBits => "UNKNOWN_EFFECT_BITS",
            Self::CapabilityNotDeclared => "CAPABILITY_NOT_DECLARED",
            Self::CapabilityNotAllowed => "CAPABILITY_NOT_ALLOWED",
            Self::CapabilityQuotaExceeded => "CAPABILITY_QUOTA_EXCEEDED",
            Self::InvalidCapabilityReference => "INVALID_CAPABILITY_REFERENCE",
            Self::DuplicateCapability => "DUPLICATE_CAPABILITY",
            Self::ResourceBudgetInvalid => "RESOURCE_BUDGET_INVALID",
            Self::StaticFuelExceeded => "STATIC_FUEL_EXCEEDED",
            Self::ModuleHashMismatch => "MODULE_HASH_MISMATCH",
            Self::SignatureInvalid => "SIGNATURE_INVALID",
        }
    }
}

/// Structured diagnostic that always points back to a concrete IR location when
/// one exists. The verifier never returns a bare `false`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Diagnostic {
    /// Stable diagnostic code.
    pub code: DiagCode,
    /// Function the diagnostic refers to, when known.
    pub function: Option<FunctionId>,
    /// Block the diagnostic refers to, when known.
    pub block: Option<BlockId>,
    /// Instruction index within the block, when known.
    pub instruction: Option<u32>,
    /// Opcode of the offending instruction, when known.
    pub opcode: Option<OpcodeId>,
    /// Human-readable explanation.
    pub message: String,
}

impl Diagnostic {
    /// Create a diagnostic with no IR location attached.
    pub fn new(code: DiagCode, message: impl Into<String>) -> Self {
        Self {
            code,
            function: None,
            block: None,
            instruction: None,
            opcode: None,
            message: message.into(),
        }
    }

    /// Attach a function id.
    pub fn with_function(mut self, function: FunctionId) -> Self {
        self.function = Some(function);
        self
    }

    /// Attach a block id.
    pub fn with_block(mut self, block: BlockId) -> Self {
        self.block = Some(block);
        self
    }

    /// Attach an instruction index and its opcode.
    pub fn with_instruction(mut self, index: u32, opcode: OpcodeId) -> Self {
        self.instruction = Some(index);
        self.opcode = Some(opcode);
        self
    }

    /// Attach an opcode without an instruction index.
    pub fn with_opcode(mut self, opcode: OpcodeId) -> Self {
        self.opcode = Some(opcode);
        self
    }
}

impl fmt::Display for Diagnostic {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "[{}]", self.code.as_str())?;
        if let Some(function) = self.function {
            write!(f, " f={function}")?;
        }
        if let Some(block) = self.block {
            write!(f, " b={block}")?;
        }
        if let Some(index) = self.instruction {
            write!(f, " i={index}")?;
        }
        if let Some(opcode) = self.opcode {
            write!(f, " op=0x{:04X}", opcode.raw())?;
        }
        write!(f, ": {}", self.message)
    }
}
