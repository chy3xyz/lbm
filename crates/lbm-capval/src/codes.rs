//! Stable string codes and the machine-readable diagnostic catalog used by
//! the prototype verifier, interpreter, linker and codec.
//!
//! These codes are internal to the prototype campaign and draft; they are not
//! `lbm-core` `DiagCode` values and carry no 0.1 compatibility promise.
//!
//! Every diagnostic is declared once in [`DIAGNOSTICS`]: the constant, the
//! pipeline layers that may report it and a one-line condition summary come
//! from the same table. [`catalog`] turns that table into the committed
//! `lbm-capval-diagnostics/1` export so independent implementations can map
//! codes to stages without scraping the specification. `OK` is a report success
//! marker, not a diagnostic, so it is deliberately absent from the catalog.

use serde::{Deserialize, Serialize};

/// Layer of the prototype pipeline that can report a diagnostic code.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Stage {
    /// Module verifier (`stage=verify`).
    Verify,
    /// Component linker (`stage=link`).
    Link,
    /// Reference interpreter (`stage=run`).
    Run,
    /// Prototype wire decoder.
    Codec,
}

impl Stage {
    /// Stable lowercase name used in reports and in the exported catalog.
    pub const fn as_str(self) -> &'static str {
        match self {
            Stage::Verify => "verify",
            Stage::Link => "link",
            Stage::Run => "run",
            Stage::Codec => "codec",
        }
    }
}

/// One diagnostic code with the layers that may report it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DiagnosticSpec {
    /// Stable string code.
    pub code: &'static str,
    /// Pipeline layers that may report this code, in pipeline order.
    pub stages: &'static [Stage],
    /// One-line description of the diagnosed condition.
    pub summary: &'static str,
}

impl DiagnosticSpec {
    /// Look up a code in [`DIAGNOSTICS`].
    pub fn find(code: &str) -> Option<&'static DiagnosticSpec> {
        DIAGNOSTICS.iter().find(|spec| spec.code == code)
    }

    /// Whether this code may be reported by `stage`.
    pub fn reported_by(&self, stage: Stage) -> bool {
        self.stages.contains(&stage)
    }
}

/// Report code for a case that completed successfully. Not a diagnostic, so
/// it is not part of [`DIAGNOSTICS`] or the exported catalog.
pub const OK: &str = "OK";

macro_rules! diagnostic_codes {
    ($( $name:ident : [$($stage:ident),+] $summary:literal, )*) => {
        $(
            #[doc = $summary]
            pub const $name: &str = stringify!($name);
        )*

        /// Every diagnostic code in declaration order, with the layers that
        /// may report it and a one-line condition summary.
        pub const DIAGNOSTICS: &[DiagnosticSpec] = &[
            $(
                DiagnosticSpec {
                    code: stringify!($name),
                    stages: &[$(Stage::$stage),+],
                    summary: $summary,
                },
            )*
        ];
    };
}

diagnostic_codes! {
    CAP_USE_AFTER_MOVE: [Verify, Run] "Diagnosed when a capability value is used after it was moved.",
    CAP_ESCAPES_MODULE: [Verify] "Diagnosed when the entry function exposes a capability in params or returns.",
    CAP_DERIVE_REQUIRES_DELEGATION: [Verify, Run] "Diagnosed when a parent grant lacks the `DELEGATION_ALLOWED` bit.",
    CAP_DERIVE_WIDENS: [Verify, Run] "Diagnosed when a derived grant is not covered by its parent (or widens the delegation-policy bits).",
    CAP_EFFECT_BOUND: [Verify] "Diagnosed when an effect bound is not within the expected capability bound or function effect signature.",
    CAP_UNSUPPORTED_POLICY: [Verify] "Diagnosed when a grant's `delegation_policy` has bits outside the defined lattice.",
    CAPABILITY_NOT_ALLOWED: [Verify] "Diagnosed when a module grant is not covered by any host policy grant.",
    INVALID_CAPABILITY_REFERENCE: [Verify] "Diagnosed when a capability index is not in the module grant table.",
    INVALID_ENTRY: [Verify] "Diagnosed when the entry function is not `run(u64) -> bytes`.",
    INVALID_MODULE: [Verify] "Diagnosed when a module has no functions.",
    LIMIT_EXCEEDED: [Verify, Link, Run, Codec] "Diagnosed when a module, component, runtime state or prototype encoding exceeds a size limit.",
    MODULE_EFFECT_NOT_ALLOWED: [Verify] "Diagnosed when module-declared effects exceed the host policy bound.",
    FUNCTION_EFFECT_NOT_DECLARED: [Verify] "Diagnosed when a function's effect signature exceeds the module bound.",
    UNSUPPORTED_OPERATION: [Verify] "Diagnosed when a grant names an operation outside the supported vocabulary.",
    USE_BEFORE_DEF: [Verify] "Diagnosed when a value is read before being defined.",
    DUPLICATE_VALUE: [Verify] "Diagnosed when a value id is defined twice in one function.",
    NOT_A_CAPABILITY: [Verify] "Diagnosed when an operation needs a capability but got a non-capability.",
    CAP_CALL_ON_NON_CAPABILITY: [Verify] "Diagnosed when `cap.call` receives a non-capability handle.",
    CAP_CALL_ARG_TYPE: [Verify] "Diagnosed when `cap.call` receives a non-bytes argument.",
    CAP_EFFECT_MISSING: [Verify] "Diagnosed when a capability call's effect bound exceeds the function's declared effects.",
    CALL_NOT_FORWARD: [Verify] "Diagnosed when a call does not target a later function index (self-call, recursion, or a call back to an earlier function or the entry).",
    FUNCTION_NOT_FOUND: [Verify] "Diagnosed when a call targets an index that has no function.",
    CALL_ARITY: [Verify] "Diagnosed when a call's argument count differs from the callee's parameters.",
    CALL_RETURN_ARITY: [Verify] "Diagnosed when a call defines a different number of results than the callee returns.",
    CALL_EFFECT_NOT_DECLARED: [Verify] "Diagnosed when a callee's effects exceed the caller's declared effects.",
    TYPE_MISMATCH: [Verify] "Diagnosed when an argument or return type does not match.",
    RETURN_ARITY: [Verify] "Diagnosed when a return value count differs from the signature.",
    RETURN_TYPE_MISMATCH: [Verify] "Diagnosed when a returned value's type does not match the signature.",
    MISSING_RETURN: [Verify] "Diagnosed when a function body has no `Return` terminator.",
    STATEMENT_AFTER_RETURN: [Verify] "Diagnosed when statements follow a `Return`.",
    CONDITION_TYPE: [Verify] "Diagnosed when an `if` condition is not a bool value.",
    VALUE_OUT_OF_SCOPE: [Verify] "Diagnosed when a value defined inside a branch or loop body is used after that block ends.",
    CAP_MOVED_IN_LOOP: [Verify] "Diagnosed when a capability that was live on loop entry is moved inside the loop body; loop-invariant capabilities may only be borrowed there.",
    RETURN_IN_LOOP: [Verify, Run] "Diagnosed when a `Return` appears inside a loop body; a loop must complete its static iteration count.",
    CONTINUE_REQUIRED: [Verify, Run] "Diagnosed when a `loop` declares carried bindings but its body does not end in `continue`.",
    CONTINUE_MISPLACED: [Verify, Run] "Diagnosed when `continue` appears anywhere other than as the final top-level statement of a loop body that declares carried bindings.",
    CONTINUE_ARITY: [Verify, Run] "Diagnosed when `continue` passes a different number of values than the loop declares carried bindings.",
    YIELD_REQUIRED: [Verify, Run] "Diagnosed when a branch of an `if` that declares result bindings does not end in `yield` and does not diverge through `Return`.",
    YIELD_MISPLACED: [Verify, Run] "Diagnosed when `yield` appears anywhere other than as the final top-level statement of a branch of an `if` that declares result bindings.",
    YIELD_ARITY: [Verify, Run] "Diagnosed when `yield` passes a different number of values than the `if` declares result bindings.",
    BREAK_MISPLACED: [Verify, Run] "Diagnosed when `break` appears outside a loop body.",
    BREAK_ARITY: [Verify, Run] "Diagnosed when `break` passes a different number of values than the loop declares carried bindings (invariant loops expect none).",
    STATEMENT_AFTER_BREAK: [Verify] "Diagnosed when statements follow a `break` in the same block.",
    DUPLICATE_FUNCTION: [Verify] "Diagnosed when two functions of one module share the same name.",
    INVALID_EXPORT: [Verify] "Diagnosed when an export list entry is out of range or appears twice.",
    INVALID_IMPORT_REFERENCE: [Verify] "Diagnosed when `call.import` references an index outside the import table.",
    IMPORT_NOT_RESOLVED: [Verify, Link, Run] "Diagnosed when a declared import has no resolved signature (the module was verified without a linker interface).",
    IMPORT_MODULE_MISSING: [Link] "Link error: an import's pinned module hash is not present in the component.",
    IMPORT_FUNCTION_MISSING: [Link] "Link error: the pinned module does not define the imported function name.",
    IMPORT_NOT_EXPORTED: [Link] "Link error: the pinned module defines the function but does not export it.",
    IMPORT_CYCLE: [Link] "Link error: the module import graph contains a cycle.",
    HASH_COLLISION: [Link] "Link error: two different modules claim the same prototype hash.",
    CAPABILITY_EXPIRED: [Run] "Runtime status: a timed grant reached expiry or the host has no clock.",
    CAPABILITY_REVOKED: [Run] "Runtime status: the grant's revocation id was reported revoked.",
    CAPABILITY_DENIED: [Run] "Runtime status: quota exhausted or the host refused the invocation.",
    HOST_ERROR: [Run] "Runtime status: the capability host returned an error.",
    CALL_DEPTH: [Run] "Runtime status: the interpreter reached its defensive call-depth bound.",
    INVALID_RUNTIME_STATE: [Run] "Runtime status: interpreter state violated a verified invariant.",
    STEP_LIMIT: [Run] "Runtime status: the interpreter exhausted its step budget (`MAX_STEPS`).",
    BAD_MAGIC: [Codec] "Codec error: the first eight bytes are not the prototype magic.",
    UNSUPPORTED_VERSION: [Codec] "Codec error: the encoded draft version differs from this prototype.",
    TRUNCATED: [Codec] "Codec error: input ended before a field could be read.",
    TRAILING_BYTES: [Codec] "Codec error: bytes remain after the module was decoded.",
    MALFORMED_UTF8: [Codec] "Codec error: a string is not valid UTF-8.",
    UNKNOWN_TAG: [Codec] "Codec error: an unknown type, constant or statement tag was read.",
    UNKNOWN_EFFECT_BITS: [Codec] "Codec error: an effect word has bits outside the defined effect set.",
    MALFORMED: [Codec] "Codec error: a structurally invalid field (for example a non-boolean bool).",
}

/// Schema identifier of the exported diagnostic catalog.
pub const CATALOG_SCHEMA: &str = "lbm-capval-diagnostics/1";

/// Exported form of one diagnostic catalog entry.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CatalogCode {
    /// Stable string code.
    pub code: String,
    /// Lowercase names of the pipeline layers that may report the code, in
    /// pipeline order.
    pub stages: Vec<String>,
    /// One-line description of the diagnosed condition.
    pub summary: String,
}

/// Exported, machine-readable diagnostic catalog (`lbm-capval-diagnostics/1`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Catalog {
    /// Report schema identifier.
    pub schema: String,
    /// Non-normative status marker.
    pub status: String,
    /// Draft version the catalog belongs to.
    pub draft: String,
    /// Number of catalogued diagnostic codes.
    pub code_count: usize,
    /// Catalogued diagnostic codes in declaration order.
    pub codes: Vec<CatalogCode>,
}

/// Build the machine-readable diagnostic catalog from [`DIAGNOSTICS`].
pub fn catalog() -> Catalog {
    let codes: Vec<CatalogCode> = DIAGNOSTICS
        .iter()
        .map(|spec| CatalogCode {
            code: spec.code.to_string(),
            stages: spec
                .stages
                .iter()
                .map(|stage| stage.as_str().to_string())
                .collect(),
            summary: spec.summary.to_string(),
        })
        .collect();
    Catalog {
        schema: CATALOG_SCHEMA.to_string(),
        status: crate::campaign::REPORT_STATUS.to_string(),
        draft: crate::DRAFT_VERSION.to_string(),
        code_count: codes.len(),
        codes,
    }
}
