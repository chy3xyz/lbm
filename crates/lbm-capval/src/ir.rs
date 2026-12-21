//! Prototype IR for the 0.2 capability-values draft.
//!
//! Functions are straight-line: one list of statements ending in `Return`, and
//! capability values are created, used and consumed in the same body. This
//! restriction is the prototype's stand-in for the control-flow rules a real
//! 0.2 would need (no capability across a phi or loop back-edge).

use lbm_core::EffectSet;
use lbm_ir::CapabilityGrant;

/// Identifier of an SSA value inside a function.
///
/// Parameters occupy ids `0..params.len()`; statements define the remaining
/// ids. The verifier rejects duplicate definitions and uses before definition.
pub type ValueId = u32;

/// Prototype value type.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Type {
    /// The unit value.
    Unit,
    /// Boolean.
    Bool,
    /// 64-bit unsigned integer.
    U64,
    /// Opaque byte string.
    Bytes,
    /// A capability value carrying a static upper bound on accessible effects.
    Cap(EffectSet),
}

impl Type {
    /// True when this is a capability type.
    pub fn is_cap(self) -> bool {
        matches!(self, Self::Cap(_))
    }

    /// Human-readable type name (`unit`, `bool`, `u64`, `bytes`, `cap`).
    pub fn name(self) -> &'static str {
        match self {
            Self::Unit => "unit",
            Self::Bool => "bool",
            Self::U64 => "u64",
            Self::Bytes => "bytes",
            Self::Cap(_) => "cap",
        }
    }

    /// The static effect bound of a capability type, or `None` for plain data.
    pub fn cap_bound(self) -> Option<EffectSet> {
        match self {
            Self::Cap(bound) => Some(bound),
            _ => None,
        }
    }
}

/// Constant literal materialised by [`Stmt::Const`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Constant {
    /// Unit literal.
    Unit,
    /// Boolean literal.
    Bool(bool),
    /// 64-bit unsigned literal.
    U64(u64),
    /// Byte-string literal.
    Bytes(Vec<u8>),
}

impl Constant {
    /// The value's prototype type.
    pub fn ty(&self) -> Type {
        match self {
            Self::Unit => Type::Unit,
            Self::Bool(_) => Type::Bool,
            Self::U64(_) => Type::U64,
            Self::Bytes(_) => Type::Bytes,
        }
    }
}

/// One statement of a straight-line prototype body.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Stmt {
    /// Define `dst` as a constant.
    Const {
        /// Newly defined value.
        dst: ValueId,
        /// Literal payload.
        value: Constant,
    },
    /// Reference a module capability grant as a capability value.
    CapRef {
        /// Newly defined capability value.
        dst: ValueId,
        /// Index into [`PrototypeModule::grants`].
        grant: u32,
    },
    /// Derive a narrower-capability value from a live parent capability.
    ///
    /// Consumes (moves) `parent`. When `parent` was produced by `CapRef` (or
    /// by a derivation anchored in one) the verifier checks the full
    /// attenuation lattice; otherwise the runtime checks the concrete grants.
    CapDerive {
        /// Newly defined capability value.
        dst: ValueId,
        /// Parent capability value, moved by this statement.
        parent: ValueId,
        /// Index of the narrower grant in [`PrototypeModule::grants`].
        grant: u32,
    },
    /// Invoke a capability through the host (borrows `cap`, does not move it).
    CapCall {
        /// Newly defined byte-string result.
        dst: ValueId,
        /// Capability value, borrowed for the call.
        cap: ValueId,
        /// Argument bytes, read without moving.
        arg: ValueId,
    },
    /// Call a later function (no recursion); capability arguments move.
    Call {
        /// Newly defined result values, one per callee return.
        dsts: Vec<ValueId>,
        /// Index of the callee; must be greater than the caller's index.
        function: u32,
        /// Argument values; capability arguments are moved to the callee.
        args: Vec<ValueId>,
    },
    /// Explicitly discard a capability value (moves it).
    Drop {
        /// Capability value to discard.
        value: ValueId,
    },
    /// Return from the function (must be the final statement).
    Return {
        /// Returned values, matching the function's return types.
        values: Vec<ValueId>,
    },
}

/// Function signature and straight-line body.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Function {
    /// Function name; the entry function must be named `run`.
    pub name: String,
    /// Parameter types; parameters bind value ids `0..params.len()`.
    pub params: Vec<Type>,
    /// Return types.
    pub returns: Vec<Type>,
    /// Static upper bound on effects the function may exercise.
    pub effects: EffectSet,
    /// Straight-line statements ending in `Return`.
    pub body: Vec<Stmt>,
}

/// A prototype (0.2 draft) module.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PrototypeModule {
    /// Module capability table; every grant is statically visible to the
    /// verifier and covered by the host policy.
    pub grants: Vec<CapabilityGrant>,
    /// Module-level effect bound; every function effect must fit inside it.
    pub declared_effects: EffectSet,
    /// Functions; index 0 is the entry point and must be `run(u64) -> bytes`.
    pub functions: Vec<Function>,
}
