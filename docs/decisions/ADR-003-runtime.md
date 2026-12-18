# ADR-003: Rust reference interpreter with an explicit runtime and broker

* Status: accepted
* Date: 2026-12-17
* Scope: `lbm-runtime`, `lbm-interpreter`, `lbm-memory`, `lbm-capability`

## Context

Verification is static; execution still has to be safe when *resource* limits
are exceeded or a capability is invoked. The spec requires that modules never
hold authority, that all limits come from host policy or the module's declared
budget (whichever is tighter), and that every run leaves evidence. The runtime
is also the place where the "runtime does not trust modules" rule becomes code.

## Decision

1. **Reference execution is a tree-walking interpreter in Rust** over the
   canonical BSIR. No bytecode compilation, no JIT, no unsafe (`forbid(unsafe_code)`).
2. **Two crates, one direction**: `lbm-runtime` owns the lifecycle (policy
   binding, integrity re-hash, evidence), `lbm-interpreter` owns step semantics
   and never depends on `lbm-runtime`.
3. **Function selection**: verification covers every function of a module;
   `Runtime::run` / `run_with_inputs` execute the first function, and
   `Runtime::run_function` executes a chosen function id. All entry points share
   the report / policy-binding / integrity guards.
4. **Only a `VerifiedModule` is executable.** Its constructor is private to
   `lbm-verifier`. The runtime additionally checks `report.accepted()`, binds a
   `policy_hash`, and recomputes `module_hash` from the canonical bytes before
   each run.
5. **Effective limits = `min(caller config, module.resources)`** for fuel,
   memory and timeout; `input_limit` and `output_limit` come from
   `module.resources` and are enforced by the interpreter (`InputLimitExceeded`
   before execution; `OutputLimitExceeded` before the `OUTPUT_EMIT` host call,
   so an over-limit emission never reaches the host).
6. **Fuel is charged before semantics** using the opcode registry `CostModel`:
   constant ops cost a constant, `HASH_SHA256` and `CONST.BYTES` are linear in
   their operand/immediate length, `CAP.CALL` has a constant charge, terminators
   cost 1. Exhaustion yields `ExecutionStatus::FuelExhausted`; no execution on
   credit.
7. **Memory is metered** by `MemoryMeter`; exceeding the limit yields
   `MemoryExhausted` (e.g. `HASH_SHA256` result allocation or `CONST.BYTES`).
8. **Arithmetic is checked**: overflow traps (`OVERFLOW`), division by zero
   traps (`DIVISION_BY_ZERO`); there is no wrapping or UB path.
9. **Capabilities are mediated**: `CAP.CALL` resolves a grant index in the
   module's CAP section, checks quota, then calls `CapabilityHost::invoke`.
   The interpreter never touches the filesystem itself. `DenyAllHost` is the
   default; `LocalHost` implements the four MVP operations with root
   containment (absolute paths, `..` and canonicalized symlink escapes refused).
10. **One run → one `ExecutionEvidence`** (module hash, policy hash, verifier
   version, status, fuel consumed, peak memory, outputs digest/count, emitted
   count, timestamp).
11. **0.1.0 had no loops**; the 0.1.1 extension allows cycles only through
    headers declaring `LOOP.BOUND`, whose visit counter traps with
    `LOOP_BOUND` (4) — so execution still terminates or hits a budget; no VM
    scheduling, no preemption, no shared-state concurrency.

## Consequences

* Semantics are simple enough to audit line-by-line; the interpreter is small.
* Performance is not a goal in 0.1; faster backends (Zig/WASM/native) can be
  added behind the same `VerifiedModule` + limits + host contract.
* Because the interpreter trusts the verifier's conclusions, any verifier bug is
  a soundness bug; the verifier test suite and mutation smoke tests are part of
  the TCB.

## Alternatives considered

* **Compile to WASM and run in a WASM engine** — strong sandboxing but hides
  fuel/memory accounting and capability mediation inside the engine; deferred.
* **Bytecode VM** — extra layer with no 0.1 benefit since inputs are tiny.
* **Giving the interpreter a file API directly** — would violate "AI has no
  authority" and duplicate the broker.
