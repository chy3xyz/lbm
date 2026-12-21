# ADR-030: Capability values for 0.2 — draft prototype (not accepted)

Status: proposed (exploratory prototype only)
Snapshot: 2026-12-21
Related: ADR-022 (P2 deferral), ADR-029 (host-side delegation chains),
`docs/specification/CAP-VALUES-0.2-DRAFT.md`

## Context

LBM 0.1 capability grants are module-level static data referenced only by
`CAP.CALL` immediates (`Immediate::CapabilityRef`). A module cannot pass,
return or derive a capability value; `delegation_policy` is opaque data that
only the additive host-side protocol in ADR-029 interprets. A 0.2 language
revision could make capabilities first-class values across functions
(`cap<E>` types, affine ownership, static derivation) and, further out,
across modules (a component/linking model).

Before scheduling a format revision, the open question was whether
capability values can be added without losing the static guarantees that make
0.1 attractive. This ADR records an executable answer: `lbm-capval`, a
non-normative prototype crate (prototype IR, verifier, interpreter,
prototype encoding including structured control flow, 60-case campaign). It
does not change the 0.1 module
format, verifier, runtime, pinned hashes, golden vectors or compat tooling.

## Decision

1. Prototype, do not adopt. `crates/lbm-capval` is a design sketch under its
   own magic (`LBM02PRT`), draft version `0.2.0-draft` and ABI 2. Nothing in
   it is accepted by the 0.1 parser; its diagnostics and hash are
   prototype-local and carry no compatibility promise.
2. The prototype explores only **in-module, static capability values**:
   typed `cap<E>` values, affine ownership across structured control flow,
   compile-time derivation where the parent grant is statically known, and
   fail-closed runtime checks where it is not. Runtime-created/forwarded
   delegation tokens in the module, module linking and cross-module
   capability passing remain out of scope.
3. Promote only with demand evidence, a full 0.2 spec, regenerated fixtures
   and vectors, and the same security gates required today (external review
   ADR-020, 72-hour fuzz ADR-023, release gate). This ADR is not a commitment
   to ship 0.2.

## What the prototype contains

* `ir`: prototype module with grant table, effect-bounded function signatures
  and structured bodies (`if`/`else`, bounded `loop`; parameters occupy ids
  `0..params.len()`; calls only target later function indices, so there is
  no recursion).
* `verify`: policy coverage of every grant, unknown delegation-policy bits,
  entry boundary (`CAP_ESCAPES_MODULE`), affine ownership (`CAP_USE_AFTER_MOVE`,
  `NOT_A_CAPABILITY`), `cap<E>` bound compatibility at arguments, returns and
  `CAP.CALL`, function/caller effect containment, call arity/type rules,
  static derivation checks (`CAP_DERIVE_REQUIRES_DELEGATION`,
  `CAP_DERIVE_WIDENS`, `CAP_EFFECT_BOUND`), and control-flow ownership:
  lexical block scopes (`VALUE_OUT_OF_SCOPE`), affine branch joins,
  divergent `Return` branches, capability-invariant loops
  (`CAP_MOVED_IN_LOOP`), no `Return` in loops (`RETURN_IN_LOOP`), bool
  conditions (`CONDITION_TYPE`) and depth/iteration limits.
* `eval`: borrow-on-call, move-on-pass/derive/return/drop; lineage-root quota
  pools; leaf-grant quota; expiry/revocation re-checked before every host call
  through `now`/`is_revoked` (no clock fails closed); derivation re-checks
  concrete parent/child grants at run time; recursive block execution with a
  global 100000-step budget (`STEP_LIMIT`).
* `codec`: deterministic prototype encoding (16-byte header, LE fields,
  length-prefixed UTF-8, type/statement tags, limits, trailing-byte rejection)
  and SHA-256 `proto_hash` over those bytes; statement tags `7`/`8` encode
  `if` and `loop` blocks, and decoding enforces the nesting-depth, statement
  and loop-count limits.
* `campaign`: 60 module cases (11 accepted, 9 runtime-rejected, 40
  verify-rejected), 11 pinned accepted fixtures, 10 corrupted-encoding checks,
  committed at `tests/capval/report.json`.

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
   straight-line restriction makes the check a per-body pass; 6 accepted and
   32 rejected cases exercise it, including implicit discard of a still-live
   capability at function end.
3. **Static attenuation is complete only where grant provenance is known.**
   For a value produced by `CapRef` (or a derivation anchored in one) the
   verifier knows the concrete parent grant and applies the full lattice:
   `grant_covers`, delegation-policy subset, and the requirement that the
   parent carries `DELEGATION_ALLOWED` (bit 0, ADR-029 parity). Values
   arriving through a parameter or a call result keep only their `cap<E>`
   bound, so scope/quota/expiry checks cannot run statically. The prototype
   chose fail-closed runtime checks (three runtime-rejected derivation
   cases). The alternative — forbidding derivation from anything but a fresh
   `CapRef` in the same function — would make all attenuation static at the
   cost of helper functions being unable to narrow a capability they receive.
   Choosing between these is the central open question for 0.2.
4. **Quota has to be pooled per lineage root.** If each `CapRef` or derived
   value got its own budget, `CapRef` twice (or derive) would multiply
   authority. The prototype charges every call to the root grant's shared pool
   and separately enforces the leaf grant's remaining quota, so an attenuated
   value can spend at most `min(leaf quota, root remaining)` regardless of
   how many values were created. Campaign cases cover shared roots and leaf
   exhaustion.
5. **The entry boundary stays closed.** Capability values never appear in
   entry parameters or returns (`CAP_ESCAPES_MODULE`); they exist only
   between internal functions and the host boundary.
6. **Control flow needs explicit, conservative rules.** The prototype now
   includes structured `if`/`else` and bounded `loop` blocks. The rules that
   kept the ownership check manageable are: lexical block scopes; an affine
   branch join where a capability moved on either continuing branch is
   consumed after the join (a `Return`-ing branch diverges and is excluded);
   and capability-invariant loops, where entry capabilities may only be
   borrowed inside the body (`CAP_MOVED_IN_LOOP`) and `Return` is rejected
   (`RETURN_IN_LOOP`). Nested loop bounds are charged against a 100000-step
   interpreter budget (`STEP_LIMIT`). This is sound but deliberately
   restrictive: there are no phi/result values, no loop-carried capabilities,
   no early exit from loops and no `while` loops. Whether 0.2 should keep
   these restrictions or adopt a region/borrow discipline is still open.
7. **The format delta is additive in shape but breaking in identity.** The
   prototype encoding adds a `cap<E>` type tag and new statements under a new
   magic/version/ABI; a real 0.2 would be a new format version. Any such
   change breaks 0.1 module hashes and requires regenerating fixtures, golden
   vectors (`tests/vectors/vectors.json`) and compat expectations, plus a
   migration story. That cost is why 0.2 must be demand-driven.

## Alternatives considered

* **Status quo (0.1 opaque grants + ADR-029 host delegation).** Zero format
  risk; already covers inter-principal delegation and module-level least
  privilege. Failure mode: helper functions cannot express narrower
  authority than the module as a whole, and capability plumbing stays
  index-based.
* **Static-only restriction (derive only from a fresh `CapRef`).** Simplest
  and fully static; weakens composition because a function cannot narrow a
  capability received from its caller. Left as a spec option, not selected.
* **Allow runtime-created/delegated capabilities inside a module.** Deferred:
  it adds a runtime capability store, derived-grant lifecycle and audit
  surface without new expressiveness beyond narrowing, which the host-side
  protocol and static derivation already provide.
* **Cross-module capability passing / component model.** Separate 0.2
  effort; 0.1 has no module linking or imports. Not attempted here.

## Consequences

The repository gains a runnable prototype, a committed evidence report and a
draft specification chapter, without touching the 0.1 trust boundary. Users
who see `lbm-capval` must treat it as a draft experiment. Promotion requires:
a complete 0.2 specification (richer control flow, memory/bytes interop,
ownership transfer across calls, error semantics), demand evidence from real
programs,
a new format version with migration, regenerated fixtures/vectors and the
existing security gates. Until then, the production-relevant capability story
remains 0.1 static grants plus host-side delegation (ADR-029).
