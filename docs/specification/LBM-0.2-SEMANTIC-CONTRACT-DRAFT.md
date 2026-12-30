# LBM 0.2 Semantic Contract — draft specification (NOT ADOPTED)

**Document ID:** LBM-0.2-SEMANTIC-CONTRACT-DRAFT  
**Version:** 0.2.0-draft  
**Status:** Draft proposal · **not adopted** · no implementation, no compatibility promise  
**Related:** `docs/decisions/ADR-034-0.2-semantic-contract-proposal.md`,
`docs/architecture/KNOT-LBM-ARCH-003.md` (§5, §6, §8, §9, §14),
`docs/specification/KNOTLANG-0.1.md` (§5.1),
`docs/specification/CAP-VALUES-0.2-DRAFT.md` (independent prototype)  
**Date:** 2026-12-31

> This document specifies the proposed Stage A of the LBM 0.2 Semantic
> Contract. It is **not** a normative specification and does **not** change
> LBM 0.1 (`LBM0`, ABI 1), its verifier, runtime, opcode table, canonical
> hashes, pinned fixtures or golden vectors. Section 10 lists the open
> questions that must be resolved before an acceptance vote.

---

## 1. Format identification and section layout

| Field | Value |
|---|---|
| Magic | `LBM02SC` (8 bytes, distinct from `LBM0`) |
| Format version | `0.2.0` |
| ABI version | `2` |
| Section framing | `[code: u32 LE][length: u64 LE][payload: length bytes]` |
| Canonical order | strictly ascending section code; no duplicates; no trailing bytes |

Proposed section codes (illustrative; acceptance may renumber before freeze):

| Code | Name | Purpose |
|---|---|---|
| `1` | `HEADER` | format/abi version, `module_name`, `source_hash`, `entry_function` |
| `2` | `TYPE_TABLE` | canonical structural type descriptors (§2) |
| `3` | `CONSTANT_POOL` | scalar and structured constants in canonical value encoding (§3) |
| `4` | `FUNCTIONS` | signatures, local type slots, SSA basic blocks |
| `5` | `SEMANTIC_CONTRACT` | KSIR-bound three-source registry, Harmony evidence and authority chain (§5) |
| `6` | `BUDGET` | `fuel`, `memory`, `timeout`, `input`, `output`, `capcalls` |
| `7` | `EFFECTS` | declared effect bits and capability grant table |
| `8` | `EVIDENCE_BINDING` | `ksir_hash`, `semantic_contract_hash`, `module_hash` |

The 0.1 parser, verifier and runtime reject `LBM02SC` with an explicit
unsupported-format error. A 0.2 verifier rejects `LBM0` binaries; format
conversion is by source recompilation, not binary rewrite (ADR-034 D1/D8).

## 2. Executable type universe (Stage A)

### 2.1 Inherited scalars

`unit`, `bool`, `u64`, `bytes`, `hash256` retain their exact 0.1 semantics,
canonicalization and hash rules.

### 2.2 Added structured types

| KnotLang syntax | Descriptor | Verifier shape rule |
|---|---|---|
| `type S { property a: u64; property b: bytes; }` | `Struct(name, [field: type]...)` | fixed field count, named fields unique, recursive depth ≤ 32 |
| `type E { VariantA(u64); VariantB; }` | `Enum(name, [variant: Option<type>]...)` | variant index `< variants.len()`, payload type exact |
| `(T, U)` | `Tuple([T, U])` | fixed arity ≥ 2; `(T)` is grouping; `(T,)` is one-element tuple |
| `[T; N]` | `Array(T, N)` | `N ≤ 4096`, `N * sizeof(T) ≤ memory budget` |
| `Option<T>` | `Enum("Option", [None, Some(T)])` | enum sugar, no special authority |
| `Result<T, E>` | `Enum("Result", [Ok(T), Err(E)])` | enum sugar, no automatic trap or error escalation |

A type name may refer to a declared `type` item. Recursive types through
value fields are rejected (they require `Reference`, which stays deferred in
Stage A). All sizes are statically computable from the `TYPE_TABLE` and the
declared memory budget.

### 2.3 Stage B (explicitly deferred)

`i8`, `i16`, `i32`, `i64`, `u8`, `u16`, `u32`, `f32`, `f64`, executable
`string`, `Reference`, `Vector`, `Function`, `Capability` (value-level) and
`cap<E>` capability values are **not** part of Stage A. Floating-point
admission requires a separate determinism decision (canonical NaN,
round-to-nearest-even, no FMA, no host libm). `cap<E>` stays in the
independent `lbm-capval` prototype (ADR-034 D5).

## 3. Canonical value encoding and hash

Values are encoded as an alignment-free tagged tree:

* `unit`: tag `0x00`, no payload.
* `bool`: tag `0x01`, one byte `0x00` / `0x01` (any other byte is rejected).
* `u64`: tag `0x02`, 8 bytes little-endian.
* `bytes`: tag `0x03`, `u64 LE` byte length + raw bytes.
* `hash256`: tag `0x04`, 32 raw bytes.
* `struct`: tag `0x05`, `u32 LE` type index + concatenation of field values
  in declaration order.
* `enum`: tag `0x06`, `u32 LE` type index + `u32 LE` variant index + payload
  value (omitted for unit variants).
* `tuple`: tag `0x07`, `u32 LE` element count + element values.
* `array`: tag `0x08`, `u32 LE` element type index + `u64 LE` length +
  element values.

No padding bytes, no allocator pointers, no host endianness dependence. The
canonical value hash is `SHA-256("LBM02SC-VALUE-V0.1" || tagged_bytes)`.
`module_hash` is `SHA-256("LBM02SC-MODULE-V0.1" || canonical_section_bytes)`;
`semantic_contract_hash` is `SHA-256("LBM02SC-CONTRACT-V0.1" ||
canonical_contract_bytes)`; all encode/decode paths must fail closed on
trailing bytes, length overflow, unknown tag or depth > 32.

## 4. Proposed opcode additions (not implemented)

All proposed instructions are deterministic, budget-metered and verified
against the static type table before execution. No implicit casts are
permitted; mismatched tags or types fail verification, not execution.

| Proposed opcode | Operands | Stack effect | Failure mode |
|---|---|---|---|
| `STRUCT_PACK` | `type_index: u32` | `[field...] -> [struct]` | type/shape mismatch, budget |
| `STRUCT_GET` | `type_index: u32, field_index: u32` | `[struct] -> [field]` | invalid index, budget |
| `ENUM_MAKE` | `type_index: u32, variant_index: u32` | `[payload?] -> [enum]` | unknown variant, payload type |
| `ENUM_CASE` | `type_index: u32` | `[enum] -> [enum, u64(case)]` | invalid enum |
| `ENUM_PAYLOAD` | `type_index: u32, variant_index: u32` | `[enum] -> [payload]` | case mismatch, unit payload |
| `ARRAY_NEW` | `elem_type: u32, len: u64` | `[elem...] -> [array]` | arity/length mismatch, budget |
| `ARRAY_GET` | `elem_type: u32` | `[array, u64(index)] -> [elem]` | out-of-bounds trap |
| `ARRAY_SET` | `elem_type: u32` | `[array, u64(index), elem] -> [array]` | out-of-bounds trap; affine value semantics |

`Option` / `Result` operations lower to `ENUM_*` instructions. Branch joins
carry statically identical types; there is no type-width subtyping and no
union of unrelated structured types. All new trap codes must be added to the
0.2 diagnostic catalog with stable numbers and documented recovery semantics.

## 5. Semantic Contract section

The `SEMANTIC_CONTRACT` section carries the KSIR-derived semantic contract:

```
semantic_contract {
  ksir_hash:               Hash256,
  semantic_type_registry:  [ SemanticType { domain, type_id, type_index } ],
  harmony_relations:       [ HarmonyRelation { kind, endpoints, evidence } ],
  harmony_constraints:     [ HarmonyConstraint { expression, status, span } ],
  provenance:              [ Provenance { node_id, origin, span } ],
  authority:               [ Authority { node_id, declared, authorized_by } ],
}
```

Rules:

1. `domain` is exactly `Material`, `Symbol` or `Meaning`; `type_index` must
   reference a `TYPE_TABLE` entry compatible with the KSIR semantic type.
2. H1–H7 statuses are carried verbatim from Harmony Sema. `Invalid` blocks
   compilation; `Undetermined` blocks executable emission; only `Valid`
   permits an executable module.
3. `authority` and `authorized_by` are explicit declarations. Natural-language
   `intent`, `mapping` and `condition` strings are descriptive evidence only
   and can never introduce a capability or an `authority: Verified` claim
   (ARCH-003 §7.3, §9.3).
4. `ksir_hash` and `semantic_contract_hash` are pinned in `EVIDENCE_BINDING`.
   Changing any semantic node, relation or constraint changes both hashes.
5. Every KSIR node without an executable counterpart must be represented in
   lowering metadata as explicit non-executing metadata (ARCH-003 §8.5).

## 6. Verification rules (V1–V9)

* **V1** Magic/version/ABI match `LBM02SC` / `0.2.0` / `2`; section codes
  strictly ascending, no duplicates, no unknown codes, no trailing bytes.
* **V2** Every `TYPE_TABLE` descriptor is well formed, acyclic, depth ≤ 32
  and fits the declared memory budget.
* **V3** Every instruction's operand and result types match the static type
  table; no implicit conversion; branch join types identical.
* **V4** Structured constants decode canonically and re-encode byte-identically.
* **V5** `SEMANTIC_CONTRACT` decodes canonically, `ksir_hash` and
  `semantic_contract_hash` match `EVIDENCE_BINDING`, and all declared
  `type_index` values exist.
* **V6** Harmony H1–H7 evidence is present; no `Invalid` or `Undetermined`
  status in an executable module; no compiler-asserted `authority: Verified`.
* **V7** Declared effects and capability grants cover every `CAP.CALL` and
  every required effect bit; deny-by-default policy preserved.
* **V8** Budgets are within configured ceilings; recursion and unbounded
  loops remain rejected; deterministic fuel-only mode is default.
* **V9** `module_hash` recomputes from the canonical sections and matches the
  declared binding.

## 7. Execution and evidence

The verifier-issued `VerifiedModule` token is the only path to the
interpreter (ADR-013, ARCH-003 §9.4). Execution evidence preserves the 0.1
fields (`module_hash`, `policy_hash`, `verifier_version`, `status`,
`outputs_digest`, `emitted_count`, `fuel_consumed`, `memory_peak`,
`outputs_count`, `timestamp`) and adds `abi_version: 2` and
`semantic_contract_hash`. `evidence_digest` is computed over the canonical
JSON of the full evidence object. Deterministic fuel-only mode is the default
(ADR-010); wall-clock deadlines remain opt-in and host-call budgets are still
handed to the host per ADR-010.

## 8. Lowering from KSIR

Lowering follows the same one-way pipeline as ARCH-003 §2.2:

`KnotLang → AST → KSIR → Harmony Sema → BSIR(LBM02SC) → Canonical Module →
Independent 0.2 Verifier → Interpreter → Evidence`

* `MaterialNode` / `SymbolNode` / `MeaningNode` value-level types lower to
  `STRUCT_PACK` / `STRUCT_GET` / `ENUM_*` with their `SemanticType` recorded
  in the contract registry; a semantic type never silently collapses to its
  underlying storage type.
* `HarmonyRelation` / `HarmonyConstraint` lower to contract evidence, not to
  executable instructions.
* `authority` / `provenance` lower to contract declarations plus the existing
  grant table; no new capability is inferred from text.
* Any unmappable node is reported as a lowering error or explicit
  non-executing metadata, never dropped.

## 9. Compatibility, migration and security invariants

* `lbm-compat` classifies `LBM02SC` sections/TLVs and negotiates
  compatibility; it never mutates 0.1 files.
* 0.1 pinned fixtures, golden vectors (`tests/vectors/vectors.json`,
  `tests/vectors/knotlang.json`), `crates/` TCB and all frozen hashes are
  unchanged.
* 0.2 golden vectors live in a separate file with a separate digest;
  differential tests must compare against an independent Rust oracle over
  structured values, traps and canonical hashes.
* Invariants: semantic contract verified before execution, authorization
  explicit, verification before execution, evidence before trust; no
  `unsafe`, no implicit coercion, no host-dependent arithmetic.

## 10. Open questions (must be resolved before acceptance)

1. Should `STRUCT_GET` / `ENUM_PAYLOAD` consume a capability-like affine
   value, or may structured values be duplicated freely? (Free duplication
   keeps Stage A simple; affine values would overlap with ADR-030/033.)
2. What is the exact trap code taxonomy for out-of-bounds array access,
   depth overflow and budget exhaustion, and how does it map to `DiagCode`?
3. Should `EVIDENCE_BINDING` sign the semantic contract with an Ed25519 key
   (ADR-012 trust store) or rely solely on `module_hash` pinning?
4. Are `Reference` and `Vector` needed for Stage A three-source properties,
   or can they remain deferred until a real program demands them?
5. What is the minimum 72-hour fuzz campaign and external-review scope for
   the new `LBM02SC` verifier and structured-value interpreter?
6. How should KSIR versioning (ARCH-003 §14.2) record the addition of
   structured value nodes without invalidating existing 0.1 KSIR hashes?
