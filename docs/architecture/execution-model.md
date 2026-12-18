# Execution Model (0.1)

`lbm-runtime` drives execution; `lbm-interpreter` executes a `VerifiedModule`
under budgets; `lbm-capability` mediates every external action.

## 1. Lifecycle

```text
CanonicalModule ──verify(policy)──► VerifiedModule ──Runtime::bind_policy──► Runtime
                                                                               │
        run() / run_with_inputs(inputs) / run_function(id, inputs)             │
             1. report.accepted()?                                        no → UnacceptedModule
             2. policy hash matches binding?                              no → PolicyMismatch
             3. recompute module hash from bytes equals token             no → IntegrityFailure
             4. check input size ≤ module input_limit                     no → InputLimitExceeded
             5. interpret under min(caller, module) limits (first function, or the id given)
             6. return RuntimeOutcome { result, evidence }
```

The runtime never derives a policy from a module; the policy is supplied by the
host and only its hash is bound.

## 2. Deterministic semantics

* Control flow: `BRANCH`, `COND_BRANCH`, `RETURN`, `TRAP`; every block may take
  block arguments (SSA without phi nodes).
* Arithmetic: `ADD/SUB/MUL/DIV_U64` are **checked**. Overflow traps with
  `OVERFLOW`; division by zero traps with `DIVISION_BY_ZERO`. There is no
  wrap-around, no undefined behaviour on overflow.
* Comparisons: `EQ_U64`, `LT_U64` produce `Bool`.
* Hash: `HASH_SHA256` accepts `Bytes` and yields a `Hash256` (32 bytes).
* `CAP.CALL` is the only effectful instruction; its effect is dynamic and is
  charged based on the referenced grant's operation.
* `OUTPUT_EMIT` appends to the output log inside the interpreter; bytes emitted
  are bounded by `ResourceBudget.output_limit`, checked *before* the host call.
* Modules may contain several functions; verification covers all of them, `run`
  executes the first, and `Runtime::run_function` executes a chosen function id.
* Cycles exist only through headers that begin with a verified `LOOP.BOUND`
  (0.1.1 extension). Every entry into such a header increments its visit
  counter; exceeding the declared bound ends execution with
  `Trapped(TrapCode(4))` (`LOOP_BOUND`). Acyclic modules behave exactly as in
  0.1.0, and every run either returns, traps, or exhausts a budget.
* `CALL` (0.1.1 extension, ADR-007) enters a callee in a fresh frame with a
  fresh SSA environment and fresh loop counters. Fuel, memory, the opt-in
  wall-clock guard, emitted-output bytes and capability quotas are shared by
  the whole call tree; any non-`Returned` callee status ends the entire
  execution unchanged.
  The verified call graph is acyclic.

## 3. Budgets

Fuel, memory and the optional wall-clock guard are **the tighter of** the
module's declared `ResourceBudget` (GRAPH `0x0002`) and the caller's
configuration. `input_limit` and `output_limit` come from the module budget and
are enforced by the interpreter (the caller configuration has no separate
fields for them). The verifier already rejects a module whose static resource
estimate exceeds the policy limits (`max_fuel`, `max_memory`), and requires
`fuel_limit`, `memory_limit`, `timeout_ms` and `output_limit` to be non-zero.

**Fuel is the deterministic deadline (ADR-010).** `ExecutionConfig::timeout_ms
== 0` (the default) disables the wall-clock guard: no clock is read and the
outcome depends only on module, inputs, host behaviour and the deterministic
budgets. `timeout_ms > 0` opts into a wall-clock safety guard capped by the
module's `timeout_ms`; its outcome is timing-dependent by design and is not a
deterministic mode.

| Budget | Where checked | On exhaustion |
|--------|---------------|---------------|
| Fuel | per instruction, from the opcode registry `CostModel` | `ExecutionStatus::FuelExhausted` |
| Memory | every allocation through `MemoryMeter` | `MemoryExhausted` |
| Timeout (ms, opt-in) | block entry, before each instruction and after `invoke_within` returns (only when `config.timeout_ms > 0`; no wall-clock reads visible to the program) | `Timeout` |
| Input size | before any instruction; sum of value sizes (Bytes = len, U64 = 8, Bool = 1, Hash256 = 32, Unit = 0) vs `input_limit` | `InputLimitExceeded` error, nothing executes |
| Output bytes | before each `OUTPUT_EMIT` host call | `OutputLimitExceeded` status; the host is never invoked |
| Capability lifecycle | before each `CAP.CALL` from `host.now()` / `host.is_revoked()` (`grant_state`) | `CapabilityExpired` / `CapabilityRevoked`; the host is never invoked and no quota is charged |
| Capability calls per function | static check in verifier (`capability_call_limit`) | rejected before execution |

Fuel cost model (units):
* constant and pure arithmetic ops = constant cost (`1`, `MUL/DIV = 2`);
* `HASH_SHA256` = `linear{ base 5, per_unit 1 }`, units = length of the bytes operand;
* `CONST.BYTES` = `linear{ base 1, per_unit 1 }`, units = immediate length;
* `CAP.CALL` = constant `10` (plus whatever the host enforces);
* terminators = `1`.

Fuel is deducted **before** the opcode runs. An exhausted budget stops execution
with `FuelExhausted` rather than executing on credit.

## 4. Traps vs. failures

| Outcome | Meaning |
|---------|---------|
| `Returned(values)` | normal completion; `RETURN` types match signature |
| `Trapped(code)` | program-level trap: `OVERFLOW`, `DIVISION_BY_ZERO`, `EXPLICIT`, `OUT_OF_BOUNDS` |
| `FuelExhausted` / `MemoryExhausted` / `Timeout` | resource stop |
| `CapabilityDenied` | capability quota exhausted or host refused the call |
| `CapabilityExpired` / `CapabilityRevoked` | grant deadline reached (or host has no clock) / revocation id reported by the host; checked before quota and before the host is called |
| `OutputLimitExceeded` | an `OUTPUT_EMIT` would push total emitted bytes past `output_limit`; checked before the host is called, so the emission is never observable outside the interpreter |
| `RuntimeError` (Rust) | protocol / caller violation: unaccepted token, policy mismatch, integrity failure, missing function/block, input arity mismatch, input size over `input_limit`, uninitialised value |

The interpreter never panics on hostile-but-verified input; all failure modes
are values. The verified invariants (types, SSA, CFG, effects, capabilities)
are the interpreter's premise: it does not re-run the verifier, and it never
has to, because it only accepts a `VerifiedModule`.

## 5. Evidence

Each run produces `ExecutionEvidence`:

```
module_hash, policy_hash, verifier_version, status,
fuel_consumed, memory_peak, outputs_digest, outputs_count,
emitted_count, timestamp
```

`outputs_digest` is SHA-256 over the canonical encoding of the returned
`Value`s. Evidence records *what happened* under the bounds; it is not a
certificate that the program is permitted for any other policy or any other
module hash.

## 6. Capability invocation path

```text
instruction CAP.CALL(grant_ref, argument)
  └─ interpreter: resolve grant in module CAP section
       ├─ fuel check + charge (cost model)
       ├─ lifecycle check: grant_state(grant, host.now(), host.is_revoked)
       │     ├─ Expired → ExecutionStatus::CapabilityExpired (host not invoked)
       │     └─ Revoked → ExecutionStatus::CapabilityRevoked (host not invoked)
       ├─ quota check (grant.quota, 0 = unlimited)
       └─ CapabilityHost::invoke_within(request, budget)
            budget = None (fuel-only) | Some(remaining_ms) (guard active)
             ├─ host returns after the deadline → Timeout (result discarded, no emission)
             ├─ Err(CAPABILITY_TIMEOUT) → Timeout
             ├─ Ok(value)  → value flows into SSA result
             └─ Err(e)     → ExecutionStatus::CapabilityDenied
```

The program can only name a grant id that passed the verifier; it cannot name a
path, URL, or syscall directly. `DenyAllHost` exists for pure executions.
`LocalHost` roots all file access at a base directory and rejects absolute
paths, `..` components and symlinked escapes by canonicalization.

## 7. Determinism guarantees

For a fixed canonical module, inputs, policy and host behavior, repeated runs
produce identical `ExecutionResult` (outputs, fuel consumed, status) in the
default fuel-only mode, which reads no wall clock. If the caller enables the
wall-clock guard (`timeout_ms > 0`), `Timeout` becomes the one
timing-dependent outcome; that mode is an explicit safety net. Capability
expiry and revocation are part of "host behavior": the interpreter only sees
what `host.now()` and `host.is_revoked()` report and never reads a clock for
lifecycle checks.
