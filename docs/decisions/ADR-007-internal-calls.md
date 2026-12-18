# ADR-007: Acyclic internal calls via `CALL` (0.1.1 extension)

* Status: accepted
* Date: 2026-12-18
* Scope: `lbm-opcode`, `lbm-verifier`, `lbm-resource`, `lbm-interpreter`,
  `lbm-wasm`, `lbm-core`; later authoring exposure in `lbm-generator` and
  `lbm-cli` (see `docs/guide/authoring-programs.md`)
* Supplements: `docs/specification/{OPCODE,BSIR,VERIFIER,RESOURCE,PROOF,WASM}-0.1.md`

## Context

The 0.1 core lets a module declare several functions but provides no way for
one function to call another: every function is an isolated island, and the
only cross-function mechanism is a host capability call (`CAP.CALL`). Real
programs need reusable helpers (arithmetic, bounded accumulation). At the
same time, any call construct must preserve the project's guarantees:

* the binary layout is frozen, and existing modules and fixture hashes must not
  change;
* an AI-generated module must not be able to obtain unbounded computation via
  recursion or mutual recursion;
* static fuel and constant-payload bounds must stay sound upper bounds for
  the whole call tree, not just for straight-line instructions;
* capabilities and effects must not leak through a callee the caller did not
  declare;
* the interpreter, the WASM backend and the proof engines must agree on
  behavior.

## Decision

Add a **registered, non-terminator control opcode** `CALL = 0x0306`
(Category Control, `ImmediateKind::U64`, `PURE`, `constant 1` cost,
deterministic). The immediate is the callee's `FunctionId`; no new immediate
variant or binary tag is introduced, so encoded instructions and fixtures
without `CALL` are unchanged.

Rules:

1. **Single-result, callee-typed.** The target must be an existing function of
   the same module with exactly one return value; otherwise
   `DiagCode::InvalidCall` (`INVALID_CALL`). The instruction's operands are
   the callee parameters (count mismatch → `OPERAND_COUNT_MISMATCH`, kind
   mismatch → `OPERAND_TYPE_MISMATCH`), and a result is mandatory and takes
   the callee's return kind. The registry keeps a placeholder signature
   (no static operands, `Any` output) which the verifier replaces with the
   callee's concrete signature.
2. **Acyclic call graph.** A cycle in the call graph (direct or mutual
   recursion) is rejected with `DiagCode::RecursiveCall` (`RECURSIVE_CALL`) at
   the edge that closes it. Diamonds (the same callee invoked from several
   callers or twice in one caller) are legal. The interpreter additionally
   caps nesting at 1024 frames as a defensive bound.
3. **Effects propagate.** `CALL` itself is `PURE`; the verifier requires
   `callee.signature.effects ⊆ caller.signature.effects`
   (`UNDECLARED_EFFECT`). Since each function's declared effects are already
   required to be a subset of the module's declared effects and the policy,
   privileges cannot escalate through a call.
4. **Interprocedural resource bounds.** Each `CALL` contributes its own
   constant fuel (1) plus the callee's complete static bound (memoised, with
   the callee's own loop multipliers), and the caller's sum is multiplied by
   its own `loop_iteration_multiplier`. Missing callees, cycles or overflow
   yield no bound (`STATIC_FUEL_EXCEEDED`). Constant payload accounting sums
   the direct constants of the caller and every reachable callee, scaled by
   the caller's loop multiplier. The single-function
   `estimate_function_fuel(function, limit)` returns `None` when the function
   contains a `CALL`; callers must use `estimate_function_fuel_in_module`.
5. **Shared runtime budgets.** The interpreter executes a call in a fresh
   frame: fresh SSA environment, fresh loop-visit counters, same shared fuel,
   memory, wall-clock timeout, emitted-output bytes and capability quotas.
   The `CALL` instruction is metered at its constant cost; the callee's
   instructions are metered normally. Any non-`Returned` callee status (trap,
   fuel/memory exhaustion, timeout, capability denial, output limit) ends the
   entire execution unchanged.
6. **WASM translation.** Every function transitively reachable through `CALL`
   is compiled to its own WASM function (type section de-duplicated; only the
   requested entry function is exported as `run`). `CALL` loads operand locals
   and emits a WASM `call` to the callee's function index. Reachable callees
   must stay in the same pure numeric fragment; otherwise emission fails with
   the existing `WasmError` variants.
7. **Proof engines.** Bounded enumeration runs the real interpreter and
   therefore handles calls (including callee traps) unchanged. Interval
   analysis does not model calls and returns `Unknown`, so `prove` falls back
   to bounded enumeration; SMT-LIB2 export rejects `CALL` with
   `ProofError::Unsupported` rather than emitting an unsound script.

## Consequences

* Existing modules and the five pinned fixtures keep byte-identical encodings
  and hashes: `CALL` is opt-in and requires no layout change.
* Recursion in any form remains unrepresentable in a verified module; program
  loops stay explicit bounded-loop headers.
* The verifier gains its first interprocedural checks (types, effects,
  acyclicity, fuel, payloads) while staying independent of generator, runtime
  and proof crates.
* The interpreter never trusts an unverified module for frame validity, but
  the depth cap prevents a hostile hand-built `VerifiedModule` from exhausting
  the host stack.
* `CALL` is exposed by the `ProgramPlan` JSON lowering as
  `{"op":"call","result":R,"function":F,"args":[..]}`; plans with calls can be
  lowered through the SDK or built with `lbm plan build`, then verified, run
  (with `--function` and typed `--input`), proved and translated to WASM from
  the CLI. The built-in `ExampleGenerator` does not emit calls; the shipped
  `examples/plans/sum_with_helper.plan.json` combines a loop with a call.

## Alternatives considered

* **New `Immediate::FunctionRef(u32)` or a new TLV field.** Rejected: requires
  binary/codec changes and would invalidate the frozen layout for no gain; a
  `u64` immediate already carries a `u32` function id and is checked to fit.
* **Bounded recursion (depth counter like `LOOP.BOUND`).** Rejected for this
  extension: it complicates the static fuel bound (depth × per-call cost ×
  loops), effects and WASM call-graph reasoning. Acyclic calls cover helper
  factoring; recursion can be added later as its own extension.
* **Inlining callees in the verifier / interval engine.** Rejected as a first
  step: it duplicates semantics and bloats diagnostics; the engines instead
  defer or reject explicitly, and the interpreter remains the reference.
* **Allow multiple return values from `CALL`.** Rejected: the instruction
  model has a single SSA result; multi-return callees stay callable only via
  future extensions (tuple types or multiple single-result helpers).
