# Diagnostics 0.1 — Stable Diagnostic Code Reference

Status: implemented by `lbm-core` (`DiagCode`), `lbm-parser`, `lbm-canonical`,
`lbm-verifier`, `lbm-runtime`, `lbm-registry` and `lbm-evidence`. Coverage is
tested in `tests/suite/tests/observability.rs`: every `DiagCode::ALL` entry
must appear in this document.

A diagnostic is structured, never a bare boolean: `Diagnostic { code,
function, block, instruction, opcode, message }` points back to the concrete
IR location when one exists. Codes are a stable part of the 0.1 API; a code
is never reused for a different condition. `lbm verify --json` exposes them
as `data.report.diagnostics[].code` (ADR-017).

## 1. Binary / framing

Produced by the parser, canonicalizer and decoders while turning untrusted
bytes into a module.

| Code | Meaning |
|------|---------|
| TRUNCATED_INPUT | Input ended before the header, section table, section body or TLV field was complete. |
| BAD_MAGIC | Header magic bytes are not the LBM magic. |
| UNSUPPORTED_VERSION | Module format version is not supported (0.1 expects 0.1.0). |
| UNSUPPORTED_ABI | Header ABI version is not supported. |
| SCHEMA_HASH_MISMATCH | Header schema hash differs from the runtime schema hash. |
| NON_ZERO_RESERVED | A reserved header or section field is non-zero. |
| INVALID_SECTION_TABLE | Section count, entry, offset or bounds in the header are malformed or out of range. |
| UNKNOWN_SECTION | Section type code is not a 0.1 section. |
| DUPLICATE_SECTION | The same section type appears more than once. |
| MISSING_REQUIRED_SECTION | A required 0.1 section is absent. |
| SECTION_OUT_OF_BOUNDS | A section offset/length extends beyond the input. |
| SECTION_OVERLAP | Two sections overlap. |
| SECTION_HASH_MISMATCH | A section body does not match its declared per-section hash. |
| MALFORMED_TLV | A TLV length or value is malformed or exceeds its section. |
| UNKNOWN_TLV_TAG | Unknown TLV tag; 0.1 rejects unknown tags including non-critical ones. |
| DUPLICATE_TLV_FIELD | The same TLV tag occurs more than once in a section. |
| INTEGER_OVERFLOW | Offset, length or count arithmetic overflows while decoding or encoding. |
| MODULE_TOO_LARGE | Input exceeds the configured maximum module size. |
| RESOURCE_LIMIT_EXCEEDED | A decoded/estimated resource (section count, payload, memory or fuel bound) exceeds the limit. |
| INVALID_HEADER_FLAG | Header, section or capability flag bits are unknown for 0.1. |

## 2. Semantic / typing

Produced by the verifier's syntax, type and control-flow check families.

| Code | Meaning |
|------|---------|
| UNKNOWN_OPCODE | Opcode id is not in the 0.1 registry. |
| TERMINATOR_AS_INSTRUCTION | A terminator opcode appears in an instruction position. |
| MISSING_RESULT | The opcode requires a result value id but the instruction has none. |
| UNEXPECTED_RESULT | The opcode produces no result (e.g. `LOOP.BOUND`) but a result is present. |
| OPERAND_COUNT_MISMATCH | Operand count differs from the opcode signature. |
| OPERAND_TYPE_MISMATCH | An operand type is incompatible with the opcode signature. |
| INVALID_IMMEDIATE | Immediate kind or value is invalid for the opcode. |
| INVALID_TYPE_REFERENCE | A value, block argument, parameter or return references a missing type. |
| INVALID_TYPE_DEFINITION | A type definition is malformed or nests aggregates beyond limits. |
| INVALID_SEMANTIC_ANNOTATION | A `semantic_tag`, `unit` or invariant annotation is empty, oversized or contains characters outside the shape allowed for that field (`TYPE-0.1` §1.1). |
| SEMANTIC_TAG_CONFLICT | One `semantic_tag` is attached to types with different structural `TypeKind`s. |
| RETURN_TYPE_MISMATCH | `RETURN` values do not match the function signature returns. |
| ENTRY_BLOCK_MISSING | `function.entry` names a block that does not exist. |
| EMPTY_FUNCTION | A function declares no blocks. |
| BLOCK_ARGUMENT_MISMATCH | Branch arguments do not match the target block's argument count/types. |
| DUPLICATE_VALUE_DEFINITION | The same `ValueId` is defined more than once in a function. |
| USE_BEFORE_DEFINITION | A value is used where its definition does not dominate the use. |
| UNDEFINED_VALUE | An operand references a value that is never defined. |
| UNDEFINED_BLOCK | A terminator targets a block that does not exist. |
| DUPLICATE_BLOCK | A function contains the same `BlockId` more than once. |
| DUPLICATE_FUNCTION | A module contains the same `FunctionId` more than once. |
| UNREACHABLE_BLOCK | A block is unreachable from the entry block. |
| UNBOUNDED_LOOP | Control flow has a cycle that does not pass through a legal `LOOP.BOUND` header. |
| INVALID_LOOP_BOUND | `LOOP.BOUND` is misplaced, repeated, non-leading or has a zero/malformed immediate. |
| INVALID_CALL | `CALL` target is missing, not single-return, or its operand/result shape does not match the callee. |
| RECURSIVE_CALL | The call graph contains a cycle (recursion is not allowed in 0.1.1). |
| MISSING_TERMINATOR | A basic block has no terminator. |

## 3. Effects / capability / resources

Produced by the verifier's effect, capability and resource check families.

| Code | Meaning |
|------|---------|
| UNDECLARED_EFFECT | An instruction's or callee's actual effect is not covered by the declared effects. |
| EFFECT_NOT_ALLOWED | A declared or actual effect is not permitted by the `VerifyPolicy`. |
| UNKNOWN_EFFECT_BITS | Effect bit outside the known 0.1 effect set. |
| CAPABILITY_NOT_DECLARED | `CAP.CALL` references a capability index that is not in the capability table. |
| CAPABILITY_NOT_ALLOWED | A declared capability grant is not covered by the policy's allowed grants (operation, resource, scope, delegation, expiry or revocation). |
| CAPABILITY_QUOTA_EXCEEDED | A function's capability-call count exceeds `resources.capability_call_limit`. |
| INVALID_CAPABILITY_REFERENCE | `CAP.CALL` immediate or capability reference is invalid or missing. |
| DUPLICATE_CAPABILITY | The capability table contains duplicate capability identifiers. |
| RESOURCE_BUDGET_INVALID | A module budget field is invalid (fuel, memory, timeout and output limits must be non-zero). |
| STATIC_FUEL_EXCEEDED | The static fuel bound (including loop multipliers and callee bounds) exceeds the module budget or policy `max_fuel`. |

## 4. Integrity

Produced by the runtime, registry, SCP and evidence layers.

| Code | Meaning |
|------|---------|
| MODULE_HASH_MISMATCH | Recomputed module hash differs from the expected hash (runtime integrity, registry object or capsule entry). |
| SIGNATURE_INVALID | An Ed25519 signature envelope, capsule signature or `SignedEvidence` signature failed verification. |

## 5. Runtime statuses (not diagnostics)

Runtime termination reasons are separate from static diagnostics and are
reported as `ExecutionStatus::label()`: `RETURNED`, `TRAPPED(code)` (`1`
overflow, `2` division by zero, `3` explicit trap, `4` loop bound),
`FUEL_EXHAUSTED`, `MEMORY_EXHAUSTED`, `TIMEOUT`, `CAPABILITY_DENIED`,
`CAPABILITY_EXPIRED`, `CAPABILITY_REVOKED`, `OUTPUT_LIMIT_EXCEEDED`.
