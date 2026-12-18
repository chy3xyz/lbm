//! `lbm-ir`: BSIR, the Binary Semantic Intermediate Representation.
//!
//! BSIR is SSA + explicit control flow + typed dataflow + an effect system. It
//! is a purpose-built Rust data model; it never borrows MLIR types and never
//! stores its canonical form as JSON. JSON is a debug/SDK surface only.
//!
//! The IR does not know whether an opcode is valid: `lbm-opcode` defines
//! semantics, the verifier checks structure against the registry and the
//! interpreter executes verified instructions. Instructions therefore stay dumb
//! data with no `execute()` method.

#![forbid(unsafe_code)]
#![deny(missing_docs)]

use lbm_core::{
    BlockId, EffectSet, FunctionId, Hash256, ModuleVersion, OpcodeId, TrapCode, TypeId, ValueId,
};
use lbm_types::TypeTable;

// ---------------------------------------------------------------------------
// Module
// ---------------------------------------------------------------------------

/// Logical module identity. `ModuleId` is stable across content revisions, the
/// content identity is the separate `ModuleHash`.
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct ModuleId(pub String);

impl ModuleId {
    /// Construct a module id from a string.
    pub fn new(value: impl Into<String>) -> Self {
        Self(value.into())
    }
}

impl std::fmt::Display for ModuleId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

/// Identity and format metadata of a module.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ModuleHeader {
    /// Specification version of the module format.
    pub version: ModuleVersion,
    /// ABI version of the module.
    pub abi_version: u16,
    /// Logical module identifier (stable across content revisions).
    pub module_id: ModuleId,
    /// Hash of the type/schema the module was encoded against.
    pub schema_hash: Hash256,
}

/// Human/agent intent captured at generation time. It is documentation and
/// provenance, never a source of authority.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct IntentContract {
    /// Identifier of the intent this module was generated from.
    pub intent_id: String,
    /// Natural-language goal text.
    pub goal: String,
    /// Description of accepted inputs.
    pub input_contract: String,
    /// Description of guaranteed outputs.
    pub output_contract: String,
    /// Optional hash of the generation-time policy.
    pub policy_hash: Option<Hash256>,
}

/// Module-level effect declaration.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct EffectTable {
    /// Effects the module declares it may exercise.
    pub declared: EffectSet,
}

/// One capability grant declared in the module capability table.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CapabilityGrant {
    /// Capability kind from the MVP vocabulary.
    pub capability_id: String,
    /// Target resource identifier.
    pub resource_id: String,
    /// Operation requested on the resource.
    pub operation: String,
    /// Scope string (e.g. a path prefix).
    pub scope: String,
    /// Usage quota (0 = unlimited).
    pub quota: u64,
    /// Expiry logical time (0 = never expires).
    pub expiry: u64,
    /// Opaque delegation policy tag.
    pub delegation_policy: u8,
    /// Revocation identifier checked at call time (empty = none).
    pub revocation_id: String,
}

impl CapabilityGrant {
    /// Effect that invoking this capability exercises. Returns `None` for
    /// operations outside the supported vocabulary. The four brokered
    /// operations (ADR-025) are included here because they use the effect bits
    /// already defined in 0.1; they are still unavailable unless a host policy
    /// grants them and a broker implements them.
    pub fn required_effect(&self) -> Option<EffectSet> {
        match self.operation.as_str() {
            "FILE_READ" => Some(EffectSet::FS_READ),
            "FILE_WRITE" => Some(EffectSet::FS_WRITE),
            "NET_CONNECT" => Some(EffectSet::NET_CONNECT),
            "CLOCK_READ" => Some(EffectSet::CLOCK_READ),
            "CRYPTO_SIGN" => Some(EffectSet::CRYPTO_SIGN),
            "HASH_COMPUTE" | "MEMORY_ALLOC" | "OUTPUT_EMIT" => Some(EffectSet::PURE),
            _ => None,
        }
    }
}

/// Module capability table. Indices are referenced by `CAP.CALL` immediates.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CapabilityTable {
    /// Grants in table order.
    pub entries: Vec<CapabilityGrant>,
}

impl CapabilityTable {
    /// Look up a grant by its table index.
    pub fn get(&self, index: u32) -> Option<&CapabilityGrant> {
        self.entries.get(index as usize)
    }
}

/// Declared runtime budgets of a module.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ResourceBudget {
    /// Maximum fuel the module may consume.
    pub fuel_limit: u64,
    /// Maximum memory in bytes the module may allocate.
    pub memory_limit: u64,
    /// Declared wall-clock timeout in milliseconds.
    pub timeout_ms: u64,
    /// Maximum total input size in bytes.
    pub input_limit: u64,
    /// Maximum emitted output size in bytes.
    pub output_limit: u64,
    /// Maximum number of capability calls.
    pub capability_call_limit: u32,
}

impl Default for ResourceBudget {
    fn default() -> Self {
        Self {
            fuel_limit: 1_000_000,
            memory_limit: 1 << 20,
            timeout_ms: 1_000,
            input_limit: 1 << 20,
            output_limit: 1 << 20,
            capability_call_limit: 16,
        }
    }
}

/// A complete BSIR module.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Module {
    /// Header metadata.
    pub header: ModuleHeader,
    /// Intent contract (documentation only).
    pub intent: IntentContract,
    /// Type table.
    pub types: TypeTable,
    /// Functions in declaration order.
    pub functions: Vec<Function>,
    /// Declared effects.
    pub effects: EffectTable,
    /// Capability table.
    pub capabilities: CapabilityTable,
    /// Resource budget.
    pub resources: ResourceBudget,
}

impl Module {
    /// Look up a function by id.
    pub fn function(&self, id: FunctionId) -> Option<&Function> {
        self.functions.iter().find(|function| function.id == id)
    }
}

// ---------------------------------------------------------------------------
// Functions and blocks
// ---------------------------------------------------------------------------

/// Parameter, return and effect signature of a function.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FunctionSignature {
    /// Parameter type ids in order.
    pub params: Vec<TypeId>,
    /// Return type ids in order.
    pub returns: Vec<TypeId>,
    /// Effects the function may exercise.
    pub effects: EffectSet,
}

/// A function is the unit of verification and execution.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Function {
    /// Numeric function id.
    pub id: FunctionId,
    /// Human-readable function name.
    pub name_id: String,
    /// Function signature.
    pub signature: FunctionSignature,
    /// Entry block id.
    pub entry: BlockId,
    /// Basic blocks in declaration order.
    pub blocks: Vec<BasicBlock>,
}

impl Function {
    /// Look up a block by id.
    pub fn block(&self, id: BlockId) -> Option<&BasicBlock> {
        self.blocks.iter().find(|block| block.id == id)
    }
}

/// A basic block: block arguments, straight-line instructions and exactly one
/// terminator.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BasicBlock {
    /// Block id.
    pub id: BlockId,
    /// SSA values bound at block entry.
    pub arguments: Vec<BlockArgument>,
    /// Non-terminator instructions in order.
    pub instructions: Vec<Instruction>,
    /// Terminator ending the block.
    pub terminator: Terminator,
}

/// SSA value bound at block entry. Branches pass concrete values for each
/// argument so that no phi node is required.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BlockArgument {
    /// SSA value id bound at entry.
    pub value: ValueId,
    /// Type of the bound value.
    pub ty: TypeId,
}

/// A single non-terminator instruction.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Instruction {
    /// SSA value defined by this instruction, if any.
    pub result: Option<ValueId>,
    /// Opcode id.
    pub opcode: OpcodeId,
    /// Operand value ids in order.
    pub operands: Vec<ValueId>,
    /// Immediate payload.
    pub immediate: Immediate,
}

/// Immediate payload. Which variant is legal is decided by the opcode registry,
/// not by the IR.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Immediate {
    /// No immediate.
    None,
    /// 64-bit unsigned immediate.
    U64(u64),
    /// Byte-string immediate.
    Bytes(Vec<u8>),
    /// Index into the module capability table.
    CapabilityRef(u32),
}

/// Block terminator. Every block must end with exactly one of these.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Terminator {
    /// Unconditional branch to `target` passing block arguments.
    Branch {
        /// Target block.
        target: BlockId,
        /// Values passed to the target's block arguments.
        args: Vec<ValueId>,
    },
    /// Conditional branch on a boolean value.
    CondBranch {
        /// Boolean condition value.
        condition: ValueId,
        /// Block taken when the condition is true.
        then_block: BlockId,
        /// Values passed to `then_block`.
        then_args: Vec<ValueId>,
        /// Block taken when the condition is false.
        else_block: BlockId,
        /// Values passed to `else_block`.
        else_args: Vec<ValueId>,
    },
    /// Return from the function with values.
    Return {
        /// Returned value ids.
        values: Vec<ValueId>,
    },
    /// Explicit trap with a trap code.
    Trap {
        /// Trap code reported.
        code: TrapCode,
    },
}

impl Terminator {
    /// Block ids referenced by this terminator, in a stable order.
    pub fn targets(&self) -> Vec<BlockId> {
        match self {
            Self::Branch { target, .. } => vec![*target],
            Self::CondBranch {
                then_block,
                else_block,
                ..
            } => vec![*then_block, *else_block],
            Self::Return { .. } | Self::Trap { .. } => Vec::new(),
        }
    }

    /// Every SSA value used by the terminator.
    pub fn used_values(&self) -> Vec<ValueId> {
        match self {
            Self::Branch { args, .. } => args.clone(),
            Self::CondBranch {
                condition,
                then_args,
                else_args,
                ..
            } => {
                let mut values = vec![*condition];
                values.extend(then_args.iter().copied());
                values.extend(else_args.iter().copied());
                values
            }
            Self::Return { values } => values.clone(),
            Self::Trap { .. } => Vec::new(),
        }
    }
}
