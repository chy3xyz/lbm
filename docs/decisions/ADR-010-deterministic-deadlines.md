# ADR-010: Deterministic fuel-only deadlines and host-call budgets

* Status: accepted
* Date: 2026-12-18
* Scope: `lbm-capability`, `lbm-interpreter`, `lbm-proof`, `lbm-cli`, `lbm-sdk`
* Related: `docs/specification/RESOURCE-0.1.md`, `docs/architecture/execution-model.md`,
  `docs/specification/EFFECT-0.1.md`, `docs/ROADMAP-production.md` (P0-2)

## Context

The interpreter checked `Instant::now().elapsed() > timeout_limit` before every
instruction and before every block, with `timeout_limit = min(config.timeout_ms,
module.timeout_ms)` and a default `timeout_ms` of 1 000. Two production problems
followed:

1. **The outcome was not deterministic.** The same module and inputs could
   return `Returned` on a fast machine and `Timeout` on a loaded one. Fuel is
   already a deterministic, statically bounded budget; the wall-clock check
   added a non-deterministic failure mode to every default run.
2. **A blocking host call could not be bounded.** `CapabilityHost::invoke` ran
   inside the interpreter loop with no notion of the remaining deadline, so a
   host that blocked outlived both the fuel budget and the timeout; the timeout
   was only noticed after the call returned, and its result was still accepted.

## Decision

1. **Fuel-only is the default mode.** `ExecutionConfig::timeout_ms == 0` now
   means *no wall-clock deadline*, and `ExecutionConfig::default()` sets
   `timeout_ms: 0`. In this mode no clock is read during execution; the outcome
   depends only on the module, inputs, host behaviour (logical clock,
   revocation oracle, capability results) and the deterministic fuel/memory
   budgets. The module's declared `resources.timeout_ms` (still required
   non-zero by the verifier) is only the ceiling for the wall-clock guard.
2. **The wall-clock guard is opt-in.** With `timeout_ms > 0` the effective
   limit is `min(config.timeout_ms, module.resources.timeout_ms)`, checked as
   before at block entry and before each instruction. This mode is a host
   safety net, not a deterministic execution mode.
3. **Host calls receive the remaining budget.** `lbm-capability` adds
   `HostCallBudget { remaining_ms }` and
   `CapabilityHost::invoke_within(request, Option<HostCallBudget>)`, whose
   default delegates to `invoke`. The interpreter calls `invoke_within` with
   `None` in fuel-only mode and with `Some(remaining_ms)` when a wall-clock
   guard is active (remaining time is capped by the module ceiling through the
   effective limit). A host that can block overrides `invoke_within`, bounds
   its own operation, and returns `CapabilityError` with code
   `CAPABILITY_TIMEOUT` when it stops at the budget; the interpreter maps that
   code to `ExecutionStatus::Timeout`.
4. **The deadline is enforced on return.** Immediately after `invoke_within`
   returns, the interpreter checks the deadline again. If it elapsed while the
   host ran, the result is discarded, no emitted output is recorded and the run
   ends with `ExecutionStatus::Timeout` — a late `Ok` or `Err` can never become
   an observable program value or emission. Capability quota for the attempt
   stays charged (the call was made).
5. **Limits are stated, not hidden.** The trait is synchronous: the interpreter
   cannot preempt a host that blocks forever. Hosts that may block must honour
   the budget (or run out-of-process behind their own isolation). The
   reference `LocalHost` performs bounded local file operations and keeps the
   default delegation. The bounded proof engine sets `timeout_ms: 0` because
   each enumerated case is finite and needs no clock. The CLI keeps
   `--timeout-ms N` with `0` meaning fuel-only (the default).

## Consequences

* Default runs are deterministic and independent of machine speed; a run that
  must stop early stops on fuel, which is statically bounded and reported as
  `FuelExhausted`.
* Callers that want a wall-clock ceiling ask for it explicitly and accept that
  `Timeout` is timing-dependent by definition.
* A host that keeps blocking still hangs the calling thread — an explicit
  documented host obligation, not a guarantee of the interpreter. A
  non-cooperative host's side effects that happened before the deadline
  overran are not undone; the interpreter only guarantees the program cannot
  observe the late result.
* No binary format, fixture or verifier change; module `timeout_ms` encoding is
  unchanged.
