# LBM 0.2 Semantic Contract — Stage A specification v0.2.2

**Document ID:** LBM-0.2-SEMANTIC-CONTRACT-DRAFT  
**Version:** 0.2.2 (Stage A accepted; ADR-038 append-only bitwise/bytes primitives and trap revision; binary format remains `0.2.0`)  
**Status:** Stage A **accepted** by ADR-034 on 2026-12-31 · normatively specifies
the additive `LBM02SC` / ABI 2 format; production promotion is still blocked  
**Related:** `docs/decisions/ADR-034-0.2-semantic-contract-proposal.md`,
`docs/decisions/ADR-037-arithmetic-overflow-trap.md`,
`docs/decisions/ADR-038-stage-a-bitwise-and-bytes-primitives.md`,
`docs/architecture/KNOT-LBM-ARCH-003.md` (§5, §6, §8, §9, §14),
`docs/specification/KNOTLANG-0.1.md` (§5.1),
`docs/specification/CAP-VALUES-0.2-DRAFT.md` (independent prototype)  
**Date:** 2027-01-02

> This document specifies **Stage A** of the LBM 0.2 Semantic Contract, as
> accepted by ADR-034, ADR-037 and ADR-038 and implemented in
> `sc/lbm-sc-{core,verifier,runtime,cli}` and `knotlang/knot-sc-lower`. It is
> **additive** and **append-only**, and does **not** change LBM 0.1 (`LBM0`,
> ABI 1), its verifier, runtime, opcode table, canonical hashes, pinned
> fixtures or golden vectors. Section 10 records the resolved design
> questions; Section 11 summarizes the Stage A acceptance evidence and the
> remaining production gates.

---

## 1. Format identification and section layout

| Field | Value |
|---|---|
| Magic | `LBM02SC\0` (8 bytes: ASCII `LBM02SC` + NUL, distinct from 4-byte `LBM0`) |
| Format version | `0.2.0` (`[len: u8][utf8]` immediately after magic) |
| ABI version | `2` (`u16 LE` after format version) |
| Section framing | `[code: u32 LE][length: u64 LE][payload: length bytes]` |
| Canonical order | strictly ascending section code; no duplicates; no trailing bytes |

Accepted section codes:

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
`module_hash` is `SHA-256("LBM02SC-MODULE-V0.1" || canonical_section_bytes)`
where `canonical_section_bytes` concatenates content sections `1..=7` in
ascending order (excluding the self-referential `EVIDENCE_BINDING` section 8);
`semantic_contract_hash` is `SHA-256("LBM02SC-CONTRACT-V0.1" ||
canonical_contract_bytes)`; all encode/decode paths must fail closed on
trailing bytes, length overflow, unknown tag or depth > 32.

## 4. Stage A opcode additions

All instructions are deterministic, budget-metered and verified against the
static type table before execution (V3). No implicit casts are permitted;
mismatched tags or types fail verification, not execution. Instructions use a
stack-typed SSA-free basic-block form: `Jump { target }` and
`BranchIf { target }` address block indices, and every block declares its
exact `input_types` so join stacks must be identical. For `BranchIf`, the
false-path fallthrough is the immediately following block (`block_index + 1`);
code generators must lay out nested branches so this contract holds on every
reachable branch block, and V3 propagates local-slot states along both the
target and the fallthrough edge.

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
| `STORE_LOCAL` | `index: u32` | `[value] -> []` | slot limit `MAX_LOCAL_SLOTS = 256`, budget |
| `LOAD_LOCAL` | `index: u32` | `[] -> [value]` | uninitialized on any path, budget |

### 4.1 Append-only bitwise and `bytes` opcodes 35..43 (ADR-038)

All nine instructions below have no operands, are pure, deterministic and
consume **1 fuel** each. Dynamic `bytes` results are metered by their canonical
encoded length (`1 + 8 + len` bytes) through the existing `memory_used` /
`memory_peak` accounting and budget checks. Existing opcode `1..=34` and the
`ScOp` variant order are unchanged; unknown opcode bytes (including `0` and
`>= 44`) remain rejected with `InvalidOpcode` (fail-closed).

| Opcode | `ScOp` | V3 stack signature | Semantics / failure mode |
|---|---|---|---|
| `35` | `BitAndU64` | `(u64, u64) -> u64` | bitwise AND (`a & b`) |
| `36` | `BitOrU64` | `(u64, u64) -> u64` | bitwise OR (`a \| b`) |
| `37` | `BitXorU64` | `(u64, u64) -> u64` | bitwise XOR (`a ^ b`) |
| `38` | `ShlU64` | `(u64, u64) -> u64` | logical left shift (`a << b`); `b >= 64` ⇒ `SC-T008` |
| `39` | `ShrU64` | `(u64, u64) -> u64` | logical (unsigned) right shift (`a >> b`); `b >= 64` ⇒ `SC-T008` |
| `40` | `BytesLen` | `(bytes) -> u64` | byte length of the `bytes` value |
| `41` | `BytesGet` | `(bytes, u64) -> u64` | read byte `i` as `0..=255`; `i >= len` ⇒ `SC-T001` |
| `42` | `BytesSlice` | `(bytes, u64, u64) -> bytes` | half-open `[lo, hi)`; `lo > hi` or `hi > len` ⇒ `SC-T001` |
| `43` | `BytesConcat` | `(bytes, bytes) -> bytes` | ordered concatenation; result length `> MAX_BYTES_LEN` ⇒ `SC-T009` |

Stack signatures are written bottom-to-top, so for `ShlU64` / `BytesGet` the
shift amount / byte index is on top of the stack, and for `BytesSlice` `hi` is
on top of `lo`. V3 requires exact types with no implicit conversion; positive
and negative type-rule cases are covered by the verifier unit tests.

Shift overflow uses an explicit `SC-T008` trap rather than WASM-style
modulo-64 masking, so illegal shifts can never be silently reinterpreted.
`MAX_BYTES_LEN = 64 * 1024` (aligned with `MAX_CONSTANT_BYTES`) bounds the
length of any dynamically constructed `bytes` value; exceeding it traps with
`SC-T009`. Constant-pool and `parse_typed_inputs` limits remain unchanged.
`BytesGet` / `BytesSlice` out-of-bounds accesses reuse `SC-T001`.

The opcode 35..43 extension is strictly append-only: `LBM02SC` section layout,
`module_hash`, `semantic_contract_hash`, `evidence_digest` computation and all
canonical bytes for opcode `1..=34` are bit-for-bit unchanged; both 0.1
(`ca646fdb…`) and 0.2 (`3abb2343…`) golden vectors have zero drift.

Local slots are append-only opcode 33 (`LOAD_LOCAL`) and 34 (`STORE_LOCAL`),
so existing `LBM02SC` binaries keep byte-identical encodings and module hashes.
At function entry, parameters are moved from the entry stack into local slots
`0..params.len()` by reverse-order `STORE_LOCAL`; each subsequent `let` binding
is materialised into the next free slot by `STORE_LOCAL` rather than expanded
as a substituting expression at every use, so nested calls and long binding
chains stay linear in generated size. `LOAD_LOCAL` pushes a copy with
free-copy semantics, allowing any parameter or preceding `let` binding to be
read at any stack depth without stack permutation. V3 computes a monotone
CFG fixpoint of local slot types and rejects any `LOAD_LOCAL` whose slot is not
initialized with the same type on every reaching path.

KnotLang helper functions containing `if`/`return` are lowered by contiguous
CFG splicing rather than expression substitution: callee parameters are written
into freshly allocated local slots from the caller's slot namespace, the caller
jumps to the callee entry block, every callee `Return` jumps to a single join
block, and every spliced block declares the caller's incoming operand stack as
`input_types` with the call's result appended at the join. Contiguous placement
preserves the V3 `BranchIf` fallthrough contract; direct and mutual recursion
are rejected with `K301` because the ABI has no `CALL` instruction.

`Option` / `Result` operations lower to `ENUM_*` instructions. Branch joins
carry statically identical types; there is no type-width subtyping and no
union of unrelated structured types. Structured values are freely duplicable
(§10 Q1); `ARRAY_SET` returns a new array value (functional update, no
in-place mutation). Stable Stage A trap codes: `SC-T001` out-of-bounds,
`SC-T002` depth overflow, `SC-T003` budget exhaustion, `SC-T004` type/shape
mismatch, `SC-T005` invalid enum case, `SC-T006` division by zero,
`SC-T007` `u64` arithmetic overflow (`ADD_U64`, `SUB_U64`, `MUL_U64` are checked
and never wrap silently; ADR-037), `SC-T008` shift amount `>= 64` (`ShlU64`,
`ShrU64`) and `SC-T009` dynamic `bytes` length `> MAX_BYTES_LEN`
(`BytesConcat`; ADR-038). `SC-T007`–`SC-T009` are append-only `ScTrap`
discriminants and diagnostic-code extensions that leave `LBM02SC` encoding,
section layout, `module_hash`, `semantic_contract_hash` and `evidence_digest`
computation unchanged. Traps halt execution with `TRAPPED(SC-Txxx)` evidence
and no partial outputs, and report the faulting instruction's optional source
span via `trap_span` (diagnostic only, not part of `evidence_digest`).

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
  table; no implicit conversion; branch join types identical; local slots are
  initialized with the same type on all reaching paths (checked by a monotone
  CFG fixpoint over every reachable basic block). For opcode `35..43` the exact
  rules are `(u64, u64) -> u64` for `BitAndU64`/`BitOrU64`/`BitXorU64`/
  `ShlU64`/`ShrU64`, `(bytes) -> u64` for `BytesLen`, `(bytes, u64) -> u64` for
  `BytesGet`, `(bytes, u64, u64) -> bytes` for `BytesSlice` and
  `(bytes, bytes) -> bytes` for `BytesConcat`.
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
`semantic_contract_hash`. `outputs_digest` is the single canonical
`lbm_sc_core::digest_outputs` definition (`SHA256("LBM02SC-OUTPUTS-V0.1" ||
u32(count) || [u32(len) || canonical_value(output)]...)`), shared by the
runtime, CLI and golden-vector replay. `evidence_digest` is computed over the
canonical JSON of the full evidence object. Every instruction consumes at least
1 fuel; structured instructions charge size-based extra fuel, while the
append-only bitwise/`bytes` instructions (opcode `35..43`) charge exactly
1 fuel and meter dynamically produced `bytes` into `memory_used` /
`memory_peak` by their canonical encoded length. A trap yields
`TRAPPED(SC-Tnnn)` with empty outputs and an optional `trap_span` identifying
the faulting instruction; `trap_span` is diagnostic only and never enters
`evidence_digest`. Deterministic fuel-only mode is the default
(ADR-010); wall-clock deadlines remain opt-in and host-call budgets are still
handed to the host per ADR-010.

External entry inputs are decoded by
`lbm_sc_core::parse_typed_inputs(json, module)` against `module.functions[0].params`
before execution, with no implicit conversion and the same `MAX_DEPTH`,
`MAX_VALUE_BYTES`, `MAX_ARRAY_LEN` and `MAX_INPUT_NODES` ceilings as the binary
decoder. Canonical JSON shapes are `null` (`unit`), JSON booleans, unsigned
JSON integers (`u64`), `"0x"`-prefixed even-length hex (`bytes`), `"0x"` + 64
hex digits (`hash256`), JSON objects with exactly the declared field names
(`struct`), `{"case":"Variant"}` plus optional `"payload"` (`enum`), and JSON
arrays of exact arity / declared length (`tuple` / `array`). Array element
`TYPE_TABLE` alias indices are resolved from the module's array opcodes (or
smallest matching alias) so the decoded values satisfy interpreter type-index
checks. The `"0x"` prefix is mandatory for every `bytes` / `hash256` string
(bare hex and `"0X"` are rejected), canonical encoding is checked with
allocation-free `value_encoded_len`, and `parse_typed_inputs`, `entry_signature`
and `input_template` share the same `functions[0]` entry resolver so all three
fail closed on entry metadata drift. Both `knot run --target lbm02-sc` and
`lbm-sc-cli run` accept either this JSON array or the legacy comma-separated
`u64` input list.

A canonical module is self-describing: `lbm_sc_core::entry_signature(module)`
returns the entry function name, index and canonical type expressions for every
parameter and the return value (`unit`, `bool`, `u64`, `bytes`, `hash256`,
named `TYPE_TABLE` struct/enum descriptors, `(T1, T2)` tuples and `[T; N]`
fixed arrays), failing closed on malformed descriptors or an out-of-range entry
index. `lbm_sc_core::input_template(module)` / `input_template_json(module)`
derive a deterministic canonical JSON input array matching that signature:
scalar defaults (`null`, `false`, `0`, `"0x"`, 32 zero bytes), all declared
struct fields, the first enum variant, and exact tuple/array arity. A template
is emitted only when any required array element `TYPE_TABLE` alias exists, so
`parse_typed_inputs(input_template_json(module)?, module)` always succeeds.
Both `knot inspect --json` (0.2 source and binary) and `lbm-sc-cli inspect`
expose `entry_signature` and `input_template` with identical values, allowing a
host to discover the typed input contract without reading the source.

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

## 10. Resolved design questions (ADR-034 acceptance)

1. **Duplication vs. affine values (Q1): free duplication.** `STRUCT_GET` /
   `ENUM_PAYLOAD` / `ARRAY_GET` do not consume their operand; `ARRAY_SET`
   returns a new array value. Affine ownership and `cap<E>` capability values
   remain in the independent `lbm-capval` prototype (ADR-034 D5), avoiding
   overlap with ADR-030/033.
2. **Trap code taxonomy (Q2): `SC-T001`–`SC-T009`.** Out-of-bounds, depth
   overflow, budget exhaustion, type/shape mismatch, invalid enum case,
   division by zero, `u64` arithmetic overflow (ADR-037), shift overflow and
   dynamic `bytes` length overflow (ADR-038) are stable runtime trap codes
   distinct from 0.1 `DiagCode` values; they appear in execution evidence as
   `TRAPPED(SC-Txxx)` and never fabricate outputs. Static type/shape mismatches
   are rejected by V3/V4 before execution. `SC-T007`–`SC-T009` are append-only:
   `SC-T001`–`SC-T006` retain their numeric values and triggering conditions.
3. **Contract signing (Q3): deterministic hash pinning for Stage A.**
   `EVIDENCE_BINDING` pins `ksir_hash`, `semantic_contract_hash` and
   `module_hash`; Ed25519 signing via the ADR-012 trust store is deferred to a
   later proposal so Stage A does not introduce key management into the TCB.
4. **`Reference` / `Vector` (Q4): deferred.** Stage A three-source properties
   use `struct`, `enum`, tuple, fixed array and `Option`/`Result`; dynamic
   `Vector` and `Reference` require a separate ownership/borrow decision.
5. **Fuzz / review scope (Q5): production gate unchanged.** Stage A adds
   `lbm_sc_decode`, `lbm_sc_verify` and `lbm_sc_run` cargo-fuzz targets with
   committed seeds and 0.2 golden vectors. External security review (ADR-020) and a
   72-hour fuzz campaign (ADR-023) covering the new verifier and
   structured-value interpreter remain required before production promotion.
6. **KSIR versioning (Q6): append-only discriminants.** The ten Stage A
   `KsirExpr` variants use discriminants `10..19` with compile-time uniqueness
   assertions; `KSIR_STAGE_A_VERSION = 2` records the extension while
   `KSIR_VERSION`, the 0.1 hash domain and all 0.1 canonical bytes remain
   frozen and unchanged.

## 11. Stage A acceptance evidence and remaining gates

* Crates: `sc/lbm-sc-core`, `sc/lbm-sc-verifier`, `sc/lbm-sc-runtime`,
  `sc/lbm-sc-cli`, `knotlang/knot-sc-lower` — all `#![forbid(unsafe_code)]`
  and `#![deny(missing_docs)]`.
* Compiler/CLI: `knot --target lbm02-sc` (`opt-in`; default remains `LBM0` /
  ABI 1); `lbm-sc-cli verify|inspect|run` enforces cross-ABI rejection.
* Vectors/fuzz: `tests/vectors/knotlang-0.2.json` (schema
  `knot-vectors-0.2/1`) with independent verifier + interpreter replay;
  `lbm_sc_decode`, `lbm_sc_verify` and `lbm_sc_run` cargo-fuzz targets;
  `lbm-compat` section/magic classification without mutating 0.1 files.
* Production status: **`pilot ready` / `production blocked`** unchanged. 0.1
  remains the sole production ABI until external security review, 72-hour
  fuzz campaign and release-gate promotion complete.
* ADR-038 append-only extension (v0.2.2): opcode `35..43`, `SC-T008` /
  `SC-T009`, `MAX_BYTES_LEN = 65536`, V3 rules and trap/span semantics above.
  No section, hash-domain or canonical-byte changes for opcode `1..=34`;
  golden vectors `ca646fdb…` (0.1) and `3abb2343…` (0.2) stay zero-drift.
