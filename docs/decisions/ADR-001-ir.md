# ADR-001: Own semantic IR (BSIR) rather than MLIR / LLVM IR

* Status: accepted
* Date: 2026-12-17
* Scope: `lbm-ir`, `lbm-types`, `lbm-opcode`, `lbm-core`

## Context

The 0.1 specification requires a semantic representation that is small,
explicit, verifiable and independent from any byte format: an AI can generate it
(IR mode) or emit binary directly (binary mode), and both must converge on the
same canonical IR and the same verifier. The representation has to express
types, SSA values, control flow, effects and capability references, and must be
fully deterministic.

## Decision

Define **BSIR** in-tree as the only semantic IR:

* Module → functions → basic blocks; SSA values come from block arguments
  (no phi nodes) and instruction results.
* Explicit terminators: `BRANCH`, `COND_BRANCH`, `RETURN`, `TRAP`.
* Types live in a module-level `TypeTable` (`TypeKind` + `TypeDefinition`), not
  as free-form strings; every field that matters for safety is structured
  (`semantic_tag`, `unit`, `invariants` are the only descriptive strings).
* Effects are a `u64` bitset (`EffectSet`) with `PURE` being the empty set.
* Instructions reference an opcode id from a static, versioned registry
  (`lbm-opcode`), which also owns signature, effects, determinism and cost
  model.
* `lbm-ir` has **no dependency** on any binary crate.

## Consequences

* The same `Module` value is the input of the canonicalizer and the output of
  the parser/canonicalizer, so dual-mode generation cannot diverge in semantics.
* The opcode registry is the single source of truth for both verification and
  execution; adding an opcode forces defining its type signature, effect and
  cost in one place.
* MLIR-style passes, dialects and regions are not available; optimisations must
  be written on BSIR directly (none exist in 0.1 beyond canonical layout).
* Structured type definitions reject "everything is a string" schemas at the
  type level.

## Alternatives considered

* **MLIR / LLVM IR as internal form** — heavy dependency, non-deterministic
  printing details, and the verifier would inherit semantics we do not control.
  The spec only borrows the *ideas* (SSA, blocks, explicit CFG).
* **WASM as IR** — stack machine, poor fit for typed data-flow and explicit
  capability/effect annotations; WAsm remains a candidate *backend* later.
* **JSON / AST trees** — rejected: JSON is allowed only for debugging, tests and
  SDK interaction, never as internal representation.

## Implementation notes / deviations

* 0.1.0 rejected every cycle in the CFG (`UNBOUNDED_LOOP`); block arguments
  were already in place so bounded loops were added without changing BSIR
  (0.1.1 extension: `LOOP.BOUND` first in a header block, see ADR-005)
  structure.
* Opcode ids are grouped by category (constants `0x00xx`, arithmetic `0x01xx`,
  comparison `0x02xx`, control `0x03xx`, hash `0x06xx`, capability `0x07xx`) and
  the registry is a sorted static table with binary-search lookup.
