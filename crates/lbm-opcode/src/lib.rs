//! `lbm-opcode`: versioned, static opcode registry.
//!
//! The registry is the single source of truth for opcode semantics shared by the
//! verifier, the interpreter and the binary docs. Registry entries are static;
//! nothing (least of all an AI generator) may register opcodes at runtime.
//!
//! Opcode id layout (frozen for 0.1):
//!
//! | Range           | Category   |
//! |-----------------|------------|
//! | 0x0000 – 0x00FF | Constant   |
//! | 0x0100 – 0x01FF | Arithmetic |
//! | 0x0200 – 0x02FF | Comparison |
//! | 0x0300 – 0x03FF | Control    |
//! | 0x0400 – 0x04FF | Memory     |
//! | 0x0500 – 0x05FF | Data       |
//! | 0x0600 – 0x06FF | Crypto     |
//! | 0x0700 – 0x07FF | Capability |
//! | 0x0800 – 0x08FF | Semantic   |
//! | 0xF000 – 0xFFFF | Extension  |

#![forbid(unsafe_code)]
#![deny(missing_docs)]

use std::sync::OnceLock;

use lbm_core::{EffectSet, OpcodeId};
use lbm_types::TypeKind;

/// Registered opcode numbers of LBM 0.1.
pub mod ids {
    use lbm_core::OpcodeId;

    /// Push a 64-bit unsigned constant (`Immediate::U64`).
    pub const CONST_U64: OpcodeId = OpcodeId(0x0001);
    /// Push a byte-string constant (`Immediate::Bytes`).
    pub const CONST_BYTES: OpcodeId = OpcodeId(0x0002);

    /// Add two `u64` values; traps `OVERFLOW` on wraparound.
    pub const ADD_U64: OpcodeId = OpcodeId(0x0101);
    /// Subtract two `u64` values; traps `OVERFLOW` on underflow.
    pub const SUB_U64: OpcodeId = OpcodeId(0x0102);
    /// Multiply two `u64` values; traps `OVERFLOW` on overflow.
    pub const MUL_U64: OpcodeId = OpcodeId(0x0103);
    /// Divide two `u64` values; traps `DIVISION_BY_ZERO` on a zero divisor.
    pub const DIV_U64: OpcodeId = OpcodeId(0x0104);

    /// Compare two `u64` values for equality, yielding `bool`.
    pub const EQ_U64: OpcodeId = OpcodeId(0x0201);
    /// Compare two `u64` values (`a < b`), yielding `bool`.
    pub const LT_U64: OpcodeId = OpcodeId(0x0202);

    /// Unconditional branch to a successor block.
    pub const BRANCH: OpcodeId = OpcodeId(0x0301);
    /// Branch on a `bool` condition to one of two successor blocks.
    pub const COND_BRANCH: OpcodeId = OpcodeId(0x0302);
    /// Return the current function's result values.
    pub const RETURN: OpcodeId = OpcodeId(0x0303);
    /// Trap with an explicit trap code immediate.
    pub const TRAP: OpcodeId = OpcodeId(0x0304);
    /// Loop header marker: `Immediate::U64(max_iterations)`. Verifier requires
    /// it as the first instruction of any block targeted by a back edge.
    pub const LOOP_BOUND: OpcodeId = OpcodeId(0x0305);
    /// Internal call: `Immediate::U64(callee function id)`. Acyclic only.
    pub const CALL: OpcodeId = OpcodeId(0x0306);

    /// Hash a byte string with SHA-256, yielding `hash256`.
    pub const HASH_SHA256: OpcodeId = OpcodeId(0x0601);

    /// Call a capability declared in the module CAP table via the host broker.
    pub const CAP_CALL: OpcodeId = OpcodeId(0x0701);
}

/// Opcode category derived from the high byte of the opcode number.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Category {
    /// Construction of constant values.
    Constant,
    /// Integer arithmetic.
    Arithmetic,
    /// Value comparisons.
    Comparison,
    /// Branches, returns, traps and control markers.
    Control,
    /// Memory operations.
    Memory,
    /// Data manipulation.
    Data,
    /// Hashing and cryptography.
    Crypto,
    /// Capability calls.
    Capability,
    /// Semantic annotations.
    Semantic,
    /// Extension range.
    Extension,
}

impl Category {
    /// Category of an opcode id, from its numeric range.
    pub const fn of(id: OpcodeId) -> Self {
        match id.raw() {
            0x0000..=0x00FF => Self::Constant,
            0x0100..=0x01FF => Self::Arithmetic,
            0x0200..=0x02FF => Self::Comparison,
            0x0300..=0x03FF => Self::Control,
            0x0400..=0x04FF => Self::Memory,
            0x0500..=0x05FF => Self::Data,
            0x0600..=0x06FF => Self::Crypto,
            0x0700..=0x07FF => Self::Capability,
            0x0800..=0x08FF => Self::Semantic,
            _ => Self::Extension,
        }
    }

    /// Lower-case name of the category.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Constant => "constant",
            Self::Arithmetic => "arithmetic",
            Self::Comparison => "comparison",
            Self::Control => "control",
            Self::Memory => "memory",
            Self::Data => "data",
            Self::Crypto => "crypto",
            Self::Capability => "capability",
            Self::Semantic => "semantic",
            Self::Extension => "extension",
        }
    }
}

/// Coarse operand classes used for instruction typing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OperandType {
    /// 64-bit unsigned integer operand.
    U64,
    /// Boolean operand.
    Bool,
    /// Byte-string operand.
    Bytes,
    /// Hash operand.
    Hash256,
    /// Accepted by dynamic operations such as `CAP.CALL`; the verifier still
    /// checks the concrete type against the capability declaration.
    Any,
}

impl OperandType {
    /// True when a value of `kind` is accepted as this operand type.
    pub fn accepts(&self, kind: &TypeKind) -> bool {
        match self {
            Self::U64 => matches!(kind, TypeKind::U64),
            Self::Bool => matches!(kind, TypeKind::Bool),
            Self::Bytes => matches!(kind, TypeKind::Bytes { .. }),
            Self::Hash256 => matches!(kind, TypeKind::Hash256),
            Self::Any => true,
        }
    }

    /// The value kind produced for this operand class. `Any` produces bytes for
    /// `CAP.CALL`, the only dynamic-output opcode in 0.1.
    pub fn result_kind(&self) -> Option<TypeKind> {
        match self {
            Self::U64 => Some(TypeKind::U64),
            Self::Bool => Some(TypeKind::Bool),
            Self::Bytes => Some(TypeKind::Bytes { max_len: None }),
            Self::Hash256 => Some(TypeKind::Hash256),
            Self::Any => Some(TypeKind::Bytes { max_len: None }),
        }
    }
}

/// Kind of immediate carried by an instruction of this opcode.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ImmediateKind {
    /// No immediate.
    None,
    /// `u64` immediate.
    U64,
    /// Byte-string immediate.
    Bytes,
    /// Capability table reference.
    CapabilityRef,
}

/// Operand and result typing of an opcode.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Signature {
    /// Expected operand types in order.
    pub inputs: Vec<OperandType>,
    /// Result type, or `None` for terminators and void opcodes.
    pub output: Option<OperandType>,
    /// Kind of immediate the instruction must carry.
    pub immediate: ImmediateKind,
}

/// Fuel cost of an opcode.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CostModel {
    /// Fixed fuel cost.
    Constant {
        /// Fuel charged per execution.
        fuel: u64,
    },
    /// Cost proportional to a runtime size (e.g. byte length).
    Linear {
        /// Fixed fuel charged per execution.
        base: u64,
        /// Additional fuel per unit.
        per_unit: u64,
    },
}

impl CostModel {
    /// Fuel for a given number of variable units (bytes for linear opcodes).
    /// Returns `None` on arithmetic overflow so callers can reject instead of
    /// wrapping.
    pub fn cost(&self, units: u64) -> Option<u64> {
        match *self {
            Self::Constant { fuel } => Some(fuel),
            Self::Linear { base, per_unit } => per_unit.checked_mul(units)?.checked_add(base),
        }
    }

    /// True for [`CostModel::Linear`].
    pub const fn is_linear(&self) -> bool {
        matches!(self, Self::Linear { .. })
    }
}

/// Static description of one registered opcode.
#[derive(Clone, Debug)]
pub struct OpcodeDefinition {
    /// Numeric opcode id.
    pub id: OpcodeId,
    /// Mnemonic name (e.g. `ADD_U64`).
    pub name: &'static str,
    /// Numeric category.
    pub category: Category,
    /// Operand and result typing.
    pub signature: Signature,
    /// Effects the opcode requires (effective effects derive from the capability for dynamic ones).
    pub effects: EffectSet,
    /// True when the effective effect set is derived from the capability
    /// referenced by the instruction immediate (`CAP.CALL`).
    pub dynamic_effect: bool,
    /// False when the opcode may depend on host or environmental state.
    pub deterministic: bool,
    /// Fuel cost model.
    pub cost: CostModel,
    /// Terminators live in the control category but never appear in
    /// `BasicBlock::instructions`.
    pub is_terminator: bool,
}

struct Registry {
    entries: Vec<OpcodeDefinition>,
}

fn build_registry() -> Vec<OpcodeDefinition> {
    use OperandType::*;
    use ids::*;

    let constant = |fuel, per_unit| CostModel::Linear {
        base: fuel,
        per_unit,
    };

    vec![
        OpcodeDefinition {
            id: CONST_U64,
            name: "CONST.U64",
            category: Category::Constant,
            signature: Signature {
                inputs: vec![],
                output: Some(U64),
                immediate: ImmediateKind::U64,
            },
            effects: EffectSet::PURE,
            dynamic_effect: false,
            deterministic: true,
            cost: CostModel::Constant { fuel: 1 },
            is_terminator: false,
        },
        OpcodeDefinition {
            id: CONST_BYTES,
            name: "CONST.BYTES",
            category: Category::Constant,
            signature: Signature {
                inputs: vec![],
                output: Some(Bytes),
                immediate: ImmediateKind::Bytes,
            },
            effects: EffectSet::PURE,
            dynamic_effect: false,
            deterministic: true,
            cost: constant(1, 1),
            is_terminator: false,
        },
        OpcodeDefinition {
            id: ADD_U64,
            name: "ADD.U64",
            category: Category::Arithmetic,
            signature: Signature {
                inputs: vec![U64, U64],
                output: Some(U64),
                immediate: ImmediateKind::None,
            },
            effects: EffectSet::PURE,
            dynamic_effect: false,
            deterministic: true,
            cost: CostModel::Constant { fuel: 1 },
            is_terminator: false,
        },
        OpcodeDefinition {
            id: SUB_U64,
            name: "SUB.U64",
            category: Category::Arithmetic,
            signature: Signature {
                inputs: vec![U64, U64],
                output: Some(U64),
                immediate: ImmediateKind::None,
            },
            effects: EffectSet::PURE,
            dynamic_effect: false,
            deterministic: true,
            cost: CostModel::Constant { fuel: 1 },
            is_terminator: false,
        },
        OpcodeDefinition {
            id: MUL_U64,
            name: "MUL.U64",
            category: Category::Arithmetic,
            signature: Signature {
                inputs: vec![U64, U64],
                output: Some(U64),
                immediate: ImmediateKind::None,
            },
            effects: EffectSet::PURE,
            dynamic_effect: false,
            deterministic: true,
            cost: CostModel::Constant { fuel: 2 },
            is_terminator: false,
        },
        OpcodeDefinition {
            id: DIV_U64,
            name: "DIV.U64",
            category: Category::Arithmetic,
            signature: Signature {
                inputs: vec![U64, U64],
                output: Some(U64),
                immediate: ImmediateKind::None,
            },
            effects: EffectSet::PURE,
            dynamic_effect: false,
            deterministic: true,
            cost: CostModel::Constant { fuel: 2 },
            is_terminator: false,
        },
        OpcodeDefinition {
            id: EQ_U64,
            name: "EQ.U64",
            category: Category::Comparison,
            signature: Signature {
                inputs: vec![U64, U64],
                output: Some(Bool),
                immediate: ImmediateKind::None,
            },
            effects: EffectSet::PURE,
            dynamic_effect: false,
            deterministic: true,
            cost: CostModel::Constant { fuel: 1 },
            is_terminator: false,
        },
        OpcodeDefinition {
            id: LT_U64,
            name: "LT.U64",
            category: Category::Comparison,
            signature: Signature {
                inputs: vec![U64, U64],
                output: Some(Bool),
                immediate: ImmediateKind::None,
            },
            effects: EffectSet::PURE,
            dynamic_effect: false,
            deterministic: true,
            cost: CostModel::Constant { fuel: 1 },
            is_terminator: false,
        },
        OpcodeDefinition {
            id: BRANCH,
            name: "BRANCH",
            category: Category::Control,
            signature: Signature {
                inputs: vec![],
                output: None,
                immediate: ImmediateKind::None,
            },
            effects: EffectSet::PURE,
            dynamic_effect: false,
            deterministic: true,
            cost: CostModel::Constant { fuel: 1 },
            is_terminator: true,
        },
        OpcodeDefinition {
            id: COND_BRANCH,
            name: "COND_BRANCH",
            category: Category::Control,
            signature: Signature {
                inputs: vec![Bool],
                output: None,
                immediate: ImmediateKind::None,
            },
            effects: EffectSet::PURE,
            dynamic_effect: false,
            deterministic: true,
            cost: CostModel::Constant { fuel: 1 },
            is_terminator: true,
        },
        OpcodeDefinition {
            id: RETURN,
            name: "RETURN",
            category: Category::Control,
            signature: Signature {
                inputs: vec![],
                output: None,
                immediate: ImmediateKind::None,
            },
            effects: EffectSet::PURE,
            dynamic_effect: false,
            deterministic: true,
            cost: CostModel::Constant { fuel: 1 },
            is_terminator: true,
        },
        OpcodeDefinition {
            id: TRAP,
            name: "TRAP",
            category: Category::Control,
            signature: Signature {
                inputs: vec![],
                output: None,
                immediate: ImmediateKind::None,
            },
            effects: EffectSet::PURE,
            dynamic_effect: false,
            deterministic: true,
            cost: CostModel::Constant { fuel: 1 },
            is_terminator: true,
        },
        OpcodeDefinition {
            id: HASH_SHA256,
            name: "HASH.SHA256",
            category: Category::Crypto,
            signature: Signature {
                inputs: vec![Bytes],
                output: Some(Hash256),
                immediate: ImmediateKind::None,
            },
            effects: EffectSet::PURE,
            dynamic_effect: false,
            deterministic: true,
            cost: CostModel::Linear {
                base: 5,
                per_unit: 1,
            },
            is_terminator: false,
        },
        OpcodeDefinition {
            id: LOOP_BOUND,
            name: "LOOP.BOUND",
            category: Category::Control,
            signature: Signature {
                inputs: vec![],
                output: None,
                immediate: ImmediateKind::U64,
            },
            effects: EffectSet::PURE,
            dynamic_effect: false,
            deterministic: true,
            cost: CostModel::Constant { fuel: 1 },
            is_terminator: false,
        },
        OpcodeDefinition {
            id: CALL,
            name: "CALL",
            category: Category::Control,
            // The operand and result types are those of the callee's signature;
            // the verifier checks them against the referenced function instead
            // of this static placeholder.
            signature: Signature {
                inputs: vec![],
                output: Some(Any),
                immediate: ImmediateKind::U64,
            },
            effects: EffectSet::PURE,
            dynamic_effect: false,
            deterministic: true,
            cost: CostModel::Constant { fuel: 1 },
            is_terminator: false,
        },
        OpcodeDefinition {
            id: CAP_CALL,
            name: "CAP.CALL",
            category: Category::Capability,
            signature: Signature {
                inputs: vec![Bytes],
                output: Some(Bytes),
                immediate: ImmediateKind::CapabilityRef,
            },
            effects: EffectSet::PURE,
            dynamic_effect: true,
            deterministic: false,
            cost: CostModel::Constant { fuel: 10 },
            is_terminator: false,
        },
    ]
}

fn registry() -> &'static Registry {
    static REGISTRY: OnceLock<Registry> = OnceLock::new();
    REGISTRY.get_or_init(|| {
        let mut entries = build_registry();
        entries.sort_by_key(|entry| entry.id.raw());
        Registry { entries }
    })
}

/// Every registered opcode, sorted by id.
pub fn all() -> &'static [OpcodeDefinition] {
    &registry().entries
}

/// Look up a registered opcode. Unknown ids yield `None` and must be rejected.
pub fn lookup(id: OpcodeId) -> Option<&'static OpcodeDefinition> {
    let entries = &registry().entries;
    entries
        .binary_search_by_key(&id.raw(), |entry| entry.id.raw())
        .ok()
        .map(|index| &entries[index])
}

/// True when `id` is a registered 0.1 opcode.
pub fn is_registered(id: OpcodeId) -> bool {
    lookup(id).is_some()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn registry_is_sorted_and_unique() {
        let mut previous = None;
        for entry in all() {
            if let Some(prev) = previous {
                assert!(prev < entry.id.raw(), "duplicate or unsorted opcode");
            }
            previous = Some(entry.id.raw());
            assert_eq!(entry.category, Category::of(entry.id));
        }
    }

    #[test]
    fn unknown_opcode_is_rejected() {
        assert!(lookup(OpcodeId(0x00FF)).is_none());
        assert!(lookup(OpcodeId(0xFFFF)).is_none());
        assert!(lookup(ids::ADD_U64).is_some());
    }
}
