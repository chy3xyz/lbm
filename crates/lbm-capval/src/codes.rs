//! Stable string codes used by the prototype verifier, interpreter and codec.
//!
//! These codes are internal to the prototype campaign and draft; they are not
//! `lbm-core` `DiagCode` values and carry no 0.1 compatibility promise.

/// Diagnosed when a capability value is used after it was moved.
pub const CAP_USE_AFTER_MOVE: &str = "CAP_USE_AFTER_MOVE";
/// Diagnosed when the entry function exposes a capability in params or returns.
pub const CAP_ESCAPES_MODULE: &str = "CAP_ESCAPES_MODULE";
/// Diagnosed when a parent grant lacks the `DELEGATION_ALLOWED` bit.
pub const CAP_DERIVE_REQUIRES_DELEGATION: &str = "CAP_DERIVE_REQUIRES_DELEGATION";
/// Diagnosed when a derived grant is not covered by its parent (or widens the
/// delegation-policy bits).
pub const CAP_DERIVE_WIDENS: &str = "CAP_DERIVE_WIDENS";
/// Diagnosed when an effect bound is not within the expected capability bound
/// or function effect signature.
pub const CAP_EFFECT_BOUND: &str = "CAP_EFFECT_BOUND";
/// Diagnosed when a grant's `delegation_policy` has bits outside the defined
/// lattice.
pub const CAP_UNSUPPORTED_POLICY: &str = "CAP_UNSUPPORTED_POLICY";
/// Diagnosed when a module grant is not covered by any host policy grant.
pub const CAPABILITY_NOT_ALLOWED: &str = "CAPABILITY_NOT_ALLOWED";
/// Diagnosed when a capability index is not in the module grant table.
pub const INVALID_CAPABILITY_REFERENCE: &str = "INVALID_CAPABILITY_REFERENCE";
/// Diagnosed when the entry function is not `run(u64) -> bytes`.
pub const INVALID_ENTRY: &str = "INVALID_ENTRY";
/// Diagnosed when a module has no functions.
pub const INVALID_MODULE: &str = "INVALID_MODULE";
/// Diagnosed when a module exceeds a prototype size limit.
pub const LIMIT_EXCEEDED: &str = "LIMIT_EXCEEDED";
/// Diagnosed when module-declared effects exceed the host policy bound.
pub const MODULE_EFFECT_NOT_ALLOWED: &str = "MODULE_EFFECT_NOT_ALLOWED";
/// Diagnosed when a function's effect signature exceeds the module bound.
pub const FUNCTION_EFFECT_NOT_DECLARED: &str = "FUNCTION_EFFECT_NOT_DECLARED";
/// Diagnosed when a grant names an operation outside the supported vocabulary.
pub const UNSUPPORTED_OPERATION: &str = "UNSUPPORTED_OPERATION";
/// Diagnosed when a value is read before being defined.
pub const USE_BEFORE_DEF: &str = "USE_BEFORE_DEF";
/// Diagnosed when a value id is defined twice in one function.
pub const DUPLICATE_VALUE: &str = "DUPLICATE_VALUE";
/// Diagnosed when an operation needs a capability but got a non-capability.
pub const NOT_A_CAPABILITY: &str = "NOT_A_CAPABILITY";
/// Diagnosed when `cap.call` receives a non-capability handle.
pub const CAP_CALL_ON_NON_CAPABILITY: &str = "CAP_CALL_ON_NON_CAPABILITY";
/// Diagnosed when `cap.call` receives a non-bytes argument.
pub const CAP_CALL_ARG_TYPE: &str = "CAP_CALL_ARG_TYPE";
/// Diagnosed when a capability call's effect bound exceeds the function's
/// declared effects.
pub const CAP_EFFECT_MISSING: &str = "CAP_EFFECT_MISSING";
/// Diagnosed when a call does not target a later function index (self-call,
/// recursion, or a call back to an earlier function or the entry).
pub const CALL_NOT_FORWARD: &str = "CALL_NOT_FORWARD";
/// Diagnosed when a call targets an index that has no function.
pub const FUNCTION_NOT_FOUND: &str = "FUNCTION_NOT_FOUND";
/// Diagnosed when a call's argument count differs from the callee's parameters.
pub const CALL_ARITY: &str = "CALL_ARITY";
/// Diagnosed when a call defines a different number of results than the callee
/// returns.
pub const CALL_RETURN_ARITY: &str = "CALL_RETURN_ARITY";
/// Diagnosed when a callee's effects exceed the caller's declared effects.
pub const CALL_EFFECT_NOT_DECLARED: &str = "CALL_EFFECT_NOT_DECLARED";
/// Diagnosed when an argument or return type does not match.
pub const TYPE_MISMATCH: &str = "TYPE_MISMATCH";
/// Diagnosed when a return value count differs from the signature.
pub const RETURN_ARITY: &str = "RETURN_ARITY";
/// Diagnosed when a returned value's type does not match the signature.
pub const RETURN_TYPE_MISMATCH: &str = "RETURN_TYPE_MISMATCH";
/// Diagnosed when a function body has no `Return` terminator.
pub const MISSING_RETURN: &str = "MISSING_RETURN";
/// Diagnosed when statements follow a `Return`.
pub const STATEMENT_AFTER_RETURN: &str = "STATEMENT_AFTER_RETURN";
/// Diagnosed when an `if` condition is not a bool value.
pub const CONDITION_TYPE: &str = "CONDITION_TYPE";
/// Diagnosed when a value defined inside a branch or loop body is used after
/// that block ends.
pub const VALUE_OUT_OF_SCOPE: &str = "VALUE_OUT_OF_SCOPE";
/// Diagnosed when a capability that was live on loop entry is moved inside
/// the loop body; loop-invariant capabilities may only be borrowed there.
pub const CAP_MOVED_IN_LOOP: &str = "CAP_MOVED_IN_LOOP";
/// Diagnosed when a `Return` appears inside a loop body; a loop must complete
/// its static iteration count.
pub const RETURN_IN_LOOP: &str = "RETURN_IN_LOOP";
/// Diagnosed when a `loop` declares carried bindings but its body does not
/// end in `continue`.
pub const CONTINUE_REQUIRED: &str = "CONTINUE_REQUIRED";
/// Diagnosed when `continue` appears anywhere other than as the final
/// top-level statement of a loop body that declares carried bindings.
pub const CONTINUE_MISPLACED: &str = "CONTINUE_MISPLACED";
/// Diagnosed when `continue` passes a different number of values than the
/// loop declares carried bindings.
pub const CONTINUE_ARITY: &str = "CONTINUE_ARITY";
/// Diagnosed when a branch of an `if` that declares result bindings does not
/// end in `yield` and does not diverge through `Return`.
pub const YIELD_REQUIRED: &str = "YIELD_REQUIRED";
/// Diagnosed when `yield` appears anywhere other than as the final top-level
/// statement of a branch of an `if` that declares result bindings.
pub const YIELD_MISPLACED: &str = "YIELD_MISPLACED";
/// Diagnosed when `yield` passes a different number of values than the `if`
/// declares result bindings.
pub const YIELD_ARITY: &str = "YIELD_ARITY";
/// Diagnosed when `break` appears outside a loop body.
pub const BREAK_MISPLACED: &str = "BREAK_MISPLACED";
/// Diagnosed when `break` passes a different number of values than the loop
/// declares carried bindings (invariant loops expect none).
pub const BREAK_ARITY: &str = "BREAK_ARITY";
/// Diagnosed when statements follow a `break` in the same block.
pub const STATEMENT_AFTER_BREAK: &str = "STATEMENT_AFTER_BREAK";

/// Diagnosed when two functions of one module share the same name.
pub const DUPLICATE_FUNCTION: &str = "DUPLICATE_FUNCTION";
/// Diagnosed when an export list entry is out of range or appears twice.
pub const INVALID_EXPORT: &str = "INVALID_EXPORT";
/// Diagnosed when `call.import` references an index outside the import table.
pub const INVALID_IMPORT_REFERENCE: &str = "INVALID_IMPORT_REFERENCE";
/// Diagnosed when a declared import has no resolved signature (the module was
/// verified without a linker interface).
pub const IMPORT_NOT_RESOLVED: &str = "IMPORT_NOT_RESOLVED";
/// Link error: an import's pinned module hash is not present in the component.
pub const IMPORT_MODULE_MISSING: &str = "IMPORT_MODULE_MISSING";
/// Link error: the pinned module does not define the imported function name.
pub const IMPORT_FUNCTION_MISSING: &str = "IMPORT_FUNCTION_MISSING";
/// Link error: the pinned module defines the function but does not export it.
pub const IMPORT_NOT_EXPORTED: &str = "IMPORT_NOT_EXPORTED";
/// Link error: the module import graph contains a cycle.
pub const IMPORT_CYCLE: &str = "IMPORT_CYCLE";
/// Link error: two different modules claim the same prototype hash.
pub const HASH_COLLISION: &str = "HASH_COLLISION";

/// Runtime status: a timed grant reached expiry or the host has no clock.
pub const CAPABILITY_EXPIRED: &str = "CAPABILITY_EXPIRED";
/// Runtime status: the grant's revocation id was reported revoked.
pub const CAPABILITY_REVOKED: &str = "CAPABILITY_REVOKED";
/// Runtime status: quota exhausted or the host refused the invocation.
pub const CAPABILITY_DENIED: &str = "CAPABILITY_DENIED";
/// Runtime status: the capability host returned an error.
pub const HOST_ERROR: &str = "HOST_ERROR";
/// Runtime status: the interpreter reached its defensive call-depth bound.
pub const CALL_DEPTH: &str = "CALL_DEPTH";
/// Runtime status: interpreter state violated a verified invariant.
pub const INVALID_RUNTIME_STATE: &str = "INVALID_RUNTIME_STATE";
/// Runtime status: the interpreter exhausted its step budget (`MAX_STEPS`).
pub const STEP_LIMIT: &str = "STEP_LIMIT";
/// Report code for a case that completed successfully.
pub const OK: &str = "OK";

/// Codec error: the first eight bytes are not the prototype magic.
pub const BAD_MAGIC: &str = "BAD_MAGIC";
/// Codec error: the encoded draft version differs from this prototype.
pub const UNSUPPORTED_VERSION: &str = "UNSUPPORTED_VERSION";
/// Codec error: input ended before a field could be read.
pub const TRUNCATED: &str = "TRUNCATED";
/// Codec error: bytes remain after the module was decoded.
pub const TRAILING_BYTES: &str = "TRAILING_BYTES";
/// Codec error: a string is not valid UTF-8.
pub const MALFORMED_UTF8: &str = "MALFORMED_UTF8";
/// Codec error: an unknown type, constant or statement tag was read.
pub const UNKNOWN_TAG: &str = "UNKNOWN_TAG";
/// Codec error: an effect word has bits outside the defined effect set.
pub const UNKNOWN_EFFECT_BITS: &str = "UNKNOWN_EFFECT_BITS";
/// Codec error: a structurally invalid field (for example a non-boolean bool).
pub const MALFORMED: &str = "MALFORMED";
