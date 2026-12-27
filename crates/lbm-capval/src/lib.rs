//! Non-normative 0.2 draft prototype: typed, affine capability values.
//!
//! This crate is an executable design sketch for one question of the 0.2
//! language revision: can capability grants become first-class values that are
//! passed across functions and module boundaries without weakening the static
//! story of 0.1?
//!
//! It deliberately does not touch the 0.1 pipeline. It defines a small
//! prototype IR ([`ir`]), a verifier ([`verify`]) for affine capability values
//! with effect-bounded types and statically checked derivation, a component
//! linker ([`link`]) that resolves hash-pinned imports and verifies every
//! module of a component, a reference interpreter ([`eval`]) with root-pooled
//! quotas and fail-closed lifecycle checks, a prototype wire encoding
//! ([`codec`]) under its own magics, and deterministic module and component
//! campaigns ([`campaign`], [`component_campaign`]) with committed reports.
//!
//! Everything here is a draft. The prototype format, diagnostics and rules are
//! not a specification and carry no compatibility promise; ADR-030 records the
//! question, the findings and the promotion criteria. The 0.1 module format,
//! verifier, runtime, pinned hashes and golden vectors are unchanged.

#![forbid(unsafe_code)]
#![deny(missing_docs)]

pub mod campaign;
pub mod codec;
pub mod codes;
pub mod component_campaign;
pub mod eval;
pub mod fuzz;
pub mod ir;
pub mod link;
pub mod verify;

/// Prototype draft version string.
pub const DRAFT_VERSION: &str = "0.2.0-draft";

/// Delegation-policy bit meaning `DELEGATION_ALLOWED`, matching ADR-029.
///
/// In the 0.2 draft this bit gates `cap.derive` from a capability value: a
/// capability whose grant lacks the bit cannot be used to derive a narrower
/// one. Every other bit is rejected as unsupported.
pub const DELEGATION_ALLOWED: u8 = 0x01;

/// Largest number of module capability grants accepted by the prototype.
pub const MAX_GRANTS: usize = 64;

/// Largest number of imports declared by one prototype module.
pub const MAX_IMPORTS: usize = 64;

/// Largest number of modules linked into one prototype component.
pub const MAX_COMPONENT_MODULES: usize = 16;

/// Largest number of functions in a prototype module.
pub const MAX_FUNCTIONS: usize = 64;

/// Largest number of statements in one block (function body or nested block).
pub const MAX_STMTS: usize = 256;

/// Largest nesting depth of `if`/`loop` blocks.
pub const MAX_BLOCK_DEPTH: usize = 8;

/// Largest iteration count of a single `loop` statement.
pub const MAX_LOOP_ITERATIONS: u32 = 1024;

/// Largest number of statements the interpreter executes in one run.
pub const MAX_STEPS: u64 = 100_000;

/// Largest number of values defined in one function.
pub const MAX_VALUES: usize = 256;

/// Largest UTF-8 string (names, grants fields) in the prototype encoding.
pub const MAX_STRING: usize = 1024;

/// Largest constant byte string in the prototype encoding.
pub const MAX_BYTES: usize = 4096;
