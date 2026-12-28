//! Prototype IR for the 0.2 capability-values draft.
//!
//! Function bodies are structured blocks: straight-line statements plus
//! `if`/`else` (whose branches may end in an early `Return`) and bounded
//! `loop` blocks. Capability ownership across a join is affine: a value moved
//! on either branch is consumed after the join, and a value defined inside a
//! branch or loop body does not escape that block. A loop with no carried
//! values is capability-invariant: values live on loop entry may only be
//! borrowed inside the body, never moved. A loop may instead declare
//! `(init, binding, result)` carried bindings: `capability` state is moved
//! into the loop, rebound at the top of every iteration, handed on to the
//! next iteration (or the loop result) by `Stmt::Continue`, so a loop can
//! thread affine capability values through iterations without phi nodes.
//! Other entry capabilities stay frozen and borrow-only.
//!
//! An `if` may also declare result bindings: each continuing branch ends in
//! `Stmt::Yield` and the results are bound after the join to the join of the
//! branch types (capability results join to the union of their effect
//! bounds). A loop body may exit early with `Stmt::Break`: in a carried loop
//! the break values become the loop's `result` bindings, and in an invariant
//! loop `break` takes no values.
//!
//! Modules declare an import table of `(pinned module hash, exported function
//! name)` pairs and an export list over their own functions. An imported call
//! targets the resolved signature of the pinned export, so a component can
//! hand capability values to functions in other modules while every call edge
//! stays pinned by content hash.

use lbm_core::{EffectSet, Hash256};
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
    /// Call an exported function of another module through the import table.
    ///
    /// The resolved import signature is supplied by the linker; capability
    /// arguments move exactly like internal calls.
    ImportCall {
        /// Newly defined result values, one per callee return.
        dsts: Vec<ValueId>,
        /// Index into [`PrototypeModule::imports`].
        import: u32,
        /// Argument values; capability arguments are moved to the callee.
        args: Vec<ValueId>,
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
    /// Return from the function (must be the final statement of a block).
    ///
    /// Allowed inside a loop body or an `if` branch nested in a loop, where
    /// it exits the function immediately without binding loop results. A
    /// capability frozen on entry to an enclosing loop cannot be returned
    /// (`CAP_MOVED_IN_LOOP`).
    Return {
        /// Returned values, matching the function's return types.
        values: Vec<ValueId>,
    },
    /// Conditional block: execute exactly one of two nested blocks.
    ///
    /// `cond` must be a visible `bool`. Values defined inside a branch are
    /// local to it. At the join a capability that was live on entry is live
    /// afterwards only if neither branch moved it; a capability moved on one
    /// branch is consumed at the join (the other branch implicitly discards
    /// it, as affine values may be discarded). A branch that executes
    /// `Return` terminates the function on that path and is excluded from
    /// the join; if both branches return, the code after the `If` is
    /// unreachable.
    ///
    /// When `results` is non-empty, every continuing branch must end with a
    /// top-level `Stmt::Yield` of the same arity; a branch that ends in
    /// `Return` diverges and contributes no result. Each result id is a
    /// fresh value defined after the `If` with the join of the yielded types:
    /// plain types must match across continuing branches, while capability
    /// results join to the union of their effect bounds (the least upper
    /// bound). Yielding a capability moves it out of the branch.
    If {
        /// Condition value; must have type `bool`.
        cond: ValueId,
        /// Fresh result bindings defined after the join; empty for a plain
        /// conditional.
        results: Vec<ValueId>,
        /// Statements executed when the condition is true.
        then_body: Vec<Stmt>,
        /// Statements executed when the condition is false.
        else_body: Vec<Stmt>,
    },
    /// Bounded loop: execute `body` exactly `count` times (`count` may be
    /// zero).
    ///
    /// With no [`Carry`] entries the loop is capability-invariant:
    /// capabilities live on loop entry are frozen for the body: they may be
    /// borrowed by `cap.call` but not moved, and `Continue` is not allowed.
    ///
    /// With carried bindings each capability `init` value is moved into the
    /// loop; at the start of every iteration the current carried state is
    /// bound to `Carry::binding`. The body must end with exactly one
    /// [`Stmt::Continue`] as its final top-level statement. After `count`
    /// iterations the last continued values (or the initial values when
    /// `count` is zero) are bound to `Carry::result`; a top-level
    /// [`Stmt::Break`] (or a branch ending in one) exits the loop early and
    /// binds the break values to `Carry::result` instead. Capabilities live on
    /// loop entry that are not carried stay frozen and borrow-only. Values
    /// defined inside the body are local to each iteration. `Return` is
    /// allowed inside the body and exits the enclosing function immediately,
    /// provided it does not move a frozen loop-entry capability.
    Loop {
        /// Static iteration count; must not exceed `MAX_LOOP_ITERATIONS`.
        count: u32,
        /// Loop-carried bindings, in order; empty for an invariant loop.
        carries: Vec<Carry>,
        /// Statements executed each iteration; the final top-level statement
        /// must be `Continue` or `Break` when `carries` is non-empty.
        body: Vec<Stmt>,
    },
    /// Hand the next iteration's carried values on, or on the last iteration
    /// the loop's result values. Must be the final top-level statement of the
    /// body of a `Loop` that declares [`Carry`] bindings; capability values
    /// passed here are moved out of the current iteration.
    Continue {
        /// One value per carried binding, in the loop's carry order.
        values: Vec<ValueId>,
    },
    /// Exit the innermost enclosing `Loop` early.
    ///
    /// Allowed only inside a loop body and must terminate its block: as the
    /// final top-level statement of the loop body or of an `if` branch inside
    /// it. In a carried loop `values` supplies the loop's [`Carry::result`]
    /// bindings (same arity and carried types as `Continue`); in an invariant
    /// loop `values` must be empty. Capability values passed here are moved
    /// out of the current iteration; a capability that was live on loop entry
    /// and is not carried cannot be passed (`CAP_MOVED_IN_LOOP`).
    Break {
        /// One value per carried binding in a carried loop; empty in an
        /// invariant loop.
        values: Vec<ValueId>,
    },
    /// Finish one branch of an `If` that declares [`Stmt::If::results`].
    /// Must be the final top-level statement of such a branch; capability
    /// values passed here are moved out of the branch.
    Yield {
        /// One value per declared result binding, in result order.
        values: Vec<ValueId>,
    },
}

/// One loop-carried binding of a [`Stmt::Loop`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Carry {
    /// Value defined before the loop providing the initial carried state.
    /// A capability initialiser is moved into the loop.
    pub init: ValueId,
    /// Fresh value id bound at the top of every iteration to the current
    /// carried state. For capability types the iteration owns this handle.
    pub binding: ValueId,
    /// Fresh value id receiving the final carried state after the loop.
    pub result: ValueId,
}

/// Function signature and structured body.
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
    /// Structured statements; every path must end in `Return`.
    pub body: Vec<Stmt>,
}

/// A module import pinned to a target module hash and exported function name.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Import {
    /// Prototype hash (`proto_hash`) of the target module.
    pub module: Hash256,
    /// Name of an exported function of the target module.
    pub function: String,
}

/// Resolved signature of one import, supplied to the verifier by the linker.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ImportSig {
    /// Exported function name.
    pub name: String,
    /// Parameter types of the exported function.
    pub params: Vec<Type>,
    /// Return types of the exported function.
    pub returns: Vec<Type>,
    /// Effects declared by the exported function.
    pub effects: EffectSet,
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
    /// Imports pinned by target module hash and exported function name;
    /// resolved by the component linker before verification.
    pub imports: Vec<Import>,
    /// Indices of functions callable from other modules. Only exported
    /// functions can satisfy an import; the entry `run` is importable too.
    pub exports: Vec<u32>,
}
