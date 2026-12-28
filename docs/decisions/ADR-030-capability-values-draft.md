# ADR-030: Capability values for 0.2 — draft prototype (not accepted)

Status: proposed (exploratory prototype only)
Snapshot: 2026-12-24
Related: ADR-022 (P2 deferral), ADR-029 (host-side delegation chains),
ADR-033 (0.2 semantic baseline, which refines the decisions recorded here),
`docs/specification/CAP-VALUES-0.2-DRAFT.md`

## Context

LBM 0.1 capability grants are module-level static data referenced only by
`CAP.CALL` immediates (`Immediate::CapabilityRef`). A module cannot pass,
return or derive a capability value; `delegation_policy` is opaque data that
only the additive host-side protocol in ADR-029 interprets. A 0.2 language
revision could make capabilities first-class values across functions
(`cap<E>` types, affine ownership, static derivation) and across modules (a
component/linking model).

Before scheduling a format revision, the open question was whether
capability values can be added without losing the static guarantees that make
0.1 attractive. This ADR records an executable answer: `lbm-capval`, a
non-normative prototype crate (prototype IR, verifier, component linker,
interpreter, prototype encoding including structured control flow with branch
result bindings, loop-carried bindings and early loop exit, hash-pinned
component linking, 100-case module campaign and 21-case component campaign). It
does not change the 0.1 module format, verifier, runtime, pinned hashes,
golden vectors or compat tooling.

## Decision

1. Prototype, do not adopt. `crates/lbm-capval` is a design sketch under its
   own magics (`LBM02PRT` for modules, `LBM02LNK` for components), draft
   version `0.2.0-draft` and ABI 6. Nothing in it is accepted by the 0.1
   parser; its diagnostics and hashes are prototype-local and carry no
   compatibility promise.
2. The prototype explores **in-module and cross-module capability values**:
   typed `cap<E>` values, affine ownership across structured control flow,
   compile-time derivation where the parent grant is statically known, and
   fail-closed runtime checks where it is not; plus a component model where
   imports pin `(proto_hash, exported function)`, the linker verifies every
   reachable module and capability handles carry their defining module across
   the boundary. Runtime-created/forwarded delegation tokens in the module
   and package-level dependency resolution remain out of scope.
3. Promote only with demand evidence, a full 0.2 spec, regenerated fixtures
   and vectors, and the same security gates required today (external review
   ADR-020, 72-hour fuzz ADR-023, release gate). This ADR is not a commitment
   to ship 0.2.

## What the prototype contains

* `ir`: prototype module with grant table, import table (pinned module hash
  plus exported function name), export list, effect-bounded function
  signatures and structured bodies (`if`/`else` with optional result bindings
  returned by a trailing `yield`, bounded `loop`, loop-carried bindings
  `(init, binding, result)` handed between iterations with a trailing
  `continue`, and early loop exit with `break` (which supplies the carried
  result bindings in a carried loop); parameters occupy ids `0..params.len()`;
  internal calls only target later function indices, so there is no
  recursion).
* `verify`: policy coverage of every grant, unknown delegation-policy bits,
  entry boundary (`CAP_ESCAPES_MODULE`), affine ownership (`CAP_USE_AFTER_MOVE`,
  `NOT_A_CAPABILITY`), `cap<E>` bound compatibility at arguments, returns and
  `CAP.CALL`, function/caller effect containment, call arity/type rules,
  static derivation checks (`CAP_DERIVE_REQUIRES_DELEGATION`,
  `CAP_DERIVE_WIDENS`, `CAP_EFFECT_BOUND`), import/export checks
  (`DUPLICATE_FUNCTION`, `INVALID_EXPORT`, `INVALID_IMPORT_REFERENCE`,
  `IMPORT_NOT_RESOLVED`) with imported calls checked against resolved
  signatures from `verify_with_imports`, and control-flow ownership: lexical
  block scopes (`VALUE_OUT_OF_SCOPE`), affine branch joins, divergent `Return`
  branches, capability-invariant loops (`CAP_MOVED_IN_LOOP`), early `Return`
  from loops guarded against frozen-entry capability escape
  (`CAP_MOVED_IN_LOOP`), carried-loop bindings with a final top-level
  `continue` (`CONTINUE_REQUIRED`, `CONTINUE_MISPLACED`, `CONTINUE_ARITY`,
  carried capability ownership and effect-bound checks), early loop exit with
  `break` (`BREAK_MISPLACED`, `BREAK_ARITY`, `STATEMENT_AFTER_BREAK`; break
  values match carried slots and move capabilities out), branch result
  bindings with `yield` (`YIELD_REQUIRED`, `YIELD_MISPLACED`, `YIELD_ARITY`),
  branch type joins (plain types must match, capability bounds join to their
  union; yielded capabilities move out of the branch and may not be frozen
  loop-entry capabilities), bool conditions (`CONDITION_TYPE`) and
  depth/iteration/carry/result limits.
* `link`: resolves hash-pinned imports transitively from the root, rejects
  missing modules (`IMPORT_MODULE_MISSING`), missing functions
  (`IMPORT_FUNCTION_MISSING`), non-exported functions (`IMPORT_NOT_EXPORTED`),
  hash collisions (`HASH_COLLISION`) and cycles defensively (`IMPORT_CYCLE`),
  verifies every reachable module with its resolved import signatures, and
  returns the component in canonical link order (root first, depth-first in
  import order). Unreachable supplied modules are ignored.
* `eval`: borrow-on-call, move-on-pass/import/derive/return/drop; handles
  remember their defining module and lineage-root `(module, grant)`, so leaf
  grant lifecycle and root pools stay anchored in the module that defined
  the grant across `call.import`; derivation re-checks concrete parent/child
  grants at run time; expiry/revocation re-checked before every host call
  through `now`/`is_revoked` (no clock fails closed); recursive block
  execution with a global 100000-step budget (`STEP_LIMIT`); an `if` with
  result bindings executes the selected branch and binds its trailing `yield`
  values to the result ids; carried loops bind the current state each
  iteration, take the next state from the final `continue`, drop capabilities
  that are not continued, and bind the result (the initial values when the
  count is zero) after the loop; a `break` caught by a loop exits it early and
  supplies the loop results (in a carried loop) or ends an invariant loop;
  single-module `execute` refuses modules with imports
  (`IMPORT_NOT_RESOLVED`).
* `codec`: deterministic prototype encodings (16-byte headers, LE fields,
  length-prefixed UTF-8, type/statement tags, limits, trailing-byte
  rejection): modules carry import/export tables, statement tag `9`
  (`call.import`), if result lists in tag `7`, loop carry triples in tag `8`,
  statement tag `10` (`continue`), statement tag `11` (`yield`) and statement
  tag `12` (`break`), type tags, blocks and SHA-256 `proto_hash` over those
  bytes; components
  (`LBM02LNK`) list the root hash and length-prefixed canonical module
  sections, and decoding enforces canonical module bytes, resolvable imports
  and canonical link order.
* `campaign` / `component_campaign`: 100 module cases (23 accepted, 11
  runtime-rejected, 66 verify-rejected), 23 pinned accepted module fixtures
  and 14 corrupted module encodings (`tests/capval/report.json`,
  `lbm-capval-report/1`); 21 component cases (4 accepted, 5 runtime-rejected,
  12 rejected: 9 verify and 3 link), 4 pinned accepted component fixtures and
  8 corrupted component encodings (`tests/capval/components.json`,
  `lbm-capval-components/1`); `codes::DIAGNOSTICS` is the single declaration
  table for the 66 diagnostic codes (code, reporting stages, summary) and is
  exported as `tests/capval/diagnostics.json` (`lbm-capval-diagnostics/1`),
  with schemas for all three reports in `tests/schemas/` checked by `lbm-schema`;
  `fuzz` / `capval_codec` provide deterministic and coverage-guided fuzzing of
  the prototype byte boundary (canonical re-encoding, hashes, deterministic
  execution), separate from the 72-hour 0.1 TCB gate.

## Findings

1. **`cap<E>` bounds keep effects sound.** A capability type carries a static
   effect upper bound; arguments and returns are covariant in that bound,
   `CAP.CALL` contributes the bound to the enclosing function's effects, and
   calls require the callee's effects to fit the caller. Passing a
   `FILE_WRITE` capability where `cap<FS_READ>` is expected fails with
   `CAP_EFFECT_BOUND`; calling a `cap<FS_READ>` inside a `PURE` function fails
   with `CAP_EFFECT_MISSING`; a `cap<PURE>` parent cannot derive an `FS_READ`
   child. This rejected the worry that first-class capabilities would force
   effect polymorphism in 0.2.
2. **Affine ownership is enough and cheap.** Borrowing on `CAP.CALL` while
   moving on call arguments, derivation, return and drop matches how
   capabilities are actually used (reuse up to a quota, single owner). The
   the check is a per-body pass; the module campaign exercises accepted,
   runtime-rejected and verifier-rejected shapes, including implicit discard
   of a still-live capability at function end.
3. **Static attenuation is complete only where grant provenance is known.**
   For a value produced by `CapRef` (or a derivation anchored in one) the
   verifier knows the concrete parent grant and applies the full lattice:
   `grant_covers`, delegation-policy subset, and the requirement that the
   parent carries `DELEGATION_ALLOWED` (bit 0, ADR-029 parity). Values
   arriving through a parameter, an imported capability or a call result keep
   only their `cap<E>` bound, so scope/quota/expiry checks cannot run
   statically. The prototype chose fail-closed runtime checks (three
   runtime-rejected derivation cases, plus two cross-module ones). The
   alternative — forbidding derivation from anything but a fresh `CapRef` in
   the same function — would make all attenuation static at the cost of
   helper functions and provider modules being unable to narrow a capability
   they receive. Choosing between these is the central open question for 0.2.
4. **Quota has to be pooled per lineage root.** If each `CapRef` or derived
   value got its own budget, `CapRef` twice (or derive) would multiply
   authority. The prototype charges every call to the root grant's shared pool
   and separately enforces the leaf grant's remaining quota, so an attenuated
   value can spend at most `min(leaf quota, root remaining)` regardless of
   how many values were created. Campaign cases cover shared roots and leaf
   exhaustion; cross-module cases confirm the root pool stays anchored in the
   defining module (a provider-issued capability spends the provider's pool
   when the caller invokes it, and two handles in different modules still
   share the root's pool).
5. **The entry boundary stays closed.** Capability values never appear in
   entry parameters or returns (`CAP_ESCAPES_MODULE`); they exist only
   between internal/exported functions and the host boundary. Only exported
   functions are importable, and the root's entry is still `run(u64) -> bytes`.
6. **Control flow needs explicit, conservative rules.** The prototype
   includes structured `if`/`else`, bounded `loop` blocks and loop-carried
   bindings. The rules that kept the ownership check manageable are: lexical
   block scopes; an affine branch join where a capability moved on either
   continuing branch is consumed after the join (a `Return`-ing branch
   diverges and is excluded); capability-invariant loops, where entry
   capabilities may only be borrowed inside the body (`CAP_MOVED_IN_LOOP`)
   and `Return` may exit the function only if it does not move a frozen
   loop-entry capability (`CAP_MOVED_IN_LOOP`); and carried loops, where each
   carried `init` is moved into the loop, the per-iteration `binding` owns
   the carried capability, a final top-level `continue` hands the next
   iteration its state, and the `result` bindings appear after the loop.
   Carrying a capability is not an escape hatch from the invariant rule:
   entry capabilities that are not carried stay frozen and cannot be passed
   to `continue` (`CAP_MOVED_IN_LOOP`), a moved binding cannot be continued
   (`CAP_USE_AFTER_MOVE`), and every host call through a carried handle still
   charges the lineage-root pool (a two-iteration carried loop with a
   quota-1 root grant fails closed with `CAPABILITY_DENIED`). Branches can
   also produce values explicitly: an `if` declares result bindings, each
   continuing branch ends in `yield`, a returning branch diverges, plain
   result types must match and capability results join to the **union** of
   branch bounds (sound but imprecise: a flow-sensitive join could refine
   further). Yielding a capability moves it out of the branch, so it obeys
   the same frozen-capability rejection inside loops as `continue`. Nested
   carried loops compose: an outer carried capability can be derived per
   iteration and carried through an inner loop; the inner result feeds the
   outer continue and every call remains charged to the original root pool
   (verified by the `loop_nested_carried_capabilities` case). A loop can also
   exit early with `break`: in a carried loop the break values become the
   result bindings (same slot types, covariance and move rules as `continue`)
   and a branch ending in `break` diverges from its `if` join; an invariant
   loop's `break` takes no values. Carry a boolean, continue `true` and break
   when the carried boolean is `true` to get data-dependent early exit under
   the static iteration bound. Nested loop bounds are charged against a
   100000-step interpreter budget (`STEP_LIMIT`). This is sound but
   deliberately restrictive: carries are an explicit fixed tuple rather than
   general SSA phi nodes, branch results join only by union, early loop exit
   is `break` or early function `Return` (no separate `while` construct), and
   carried capability bounds are monotone non-increasing (narrowing allowed,
   widening rejected). ADR-033 decides these semantic choices and defers a
   region/borrow discipline; the prototype implements them.
7. **Hash-pinned imports make the component graph acyclic by construction
   and keep handles self-describing.** An import pins
   `(proto_hash, exported function)`; because the pin is inside the importing
   module's own encoding, a cycle would require a SHA-256 fixed point, so
   mutual recursion across modules is computationally infeasible (the linker
   still rejects cycles defensively). Imported calls are verified against the
   pinned target's resolved signature, every reachable module is verified,
   and callers must declare at least the callee's effects, so the root's
   effect bound covers the whole reachable component. Because each handle
   carries its defining module, passing a handle into a provider, deriving a
   narrower grant there, returning a provider-issued handle, or handing the
   same handle around a diamond all keep attenuation, expiry/revocation and
   root quotas anchored where the grant was defined — no new runtime state or
   trust assumption was needed beyond the handle fields themselves. A round trip
   of the component encoding pins the root hash and canonical module order,
   so a decoded component is byte-for-byte the linked one.
8. **The format delta is additive in shape but breaking in identity.** The
   prototype encoding adds a `cap<E>` type tag, new statements, import/export
   tables and a component container under new magics/version/ABI; a real 0.2
   would be a new format version. Any such change breaks 0.1 module hashes
   and requires regenerating fixtures, golden vectors
   (`tests/vectors/vectors.json`) and compat expectations, plus a migration
   story. That cost is why 0.2 must be demand-driven.

## Alternatives considered

* **Status quo (0.1 opaque grants + ADR-029 host delegation).** Zero format
  risk; already covers inter-principal delegation and module-level least
  privilege. Failure mode: helper functions and separate modules cannot
  express narrower authority than the module as a whole, and capability
  plumbing stays index-based.
* **Static-only restriction (derive only from a fresh `CapRef`).** Simplest
  and fully static; weakens composition because a function or provider module
  cannot narrow a capability received from its caller. Left as a spec option,
  not selected.
* **Allow runtime-created/delegated capabilities inside a module.** Deferred:
  it adds a runtime capability store, derived-grant lifecycle and audit
  surface without new expressiveness beyond narrowing, which the host-side
  protocol and static derivation already provide.
* **Cross-module capability passing / component model.** Now prototyped for
  hash-pinned modules with canonical link order and shared lineage-root pools
  (Section 6 of the draft). Still deferred: package-level dependency
  resolution, interface versioning/ABI negotiation and cross-module
  delegation-token creation.

## Consequences

The repository gains a runnable prototype, committed module and component
reports and a draft specification chapter, without touching the 0.1 trust
boundary. Users who see `lbm-capval` must treat it as a draft experiment.
Promotion requires: a complete 0.2 specification built on the semantic
baseline decided in ADR-033 (concrete memory/bytes interop, ownership transfer
across calls, component/package resolution beyond pinned hashes), demand evidence from real
programs, a new format version with migration, regenerated fixtures/vectors
and the existing security gates. Until then, the production-relevant
capability story remains 0.1 static grants plus host-side delegation
(ADR-029).
