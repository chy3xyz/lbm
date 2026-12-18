# LBM 0.1 — Resource Budget, Static Estimation and Metering

Status: implemented (`lbm-ir::ResourceBudget`, `lbm-resource`, `lbm-verifier`,
`lbm-memory`, `lbm-opcode`, `lbm-interpreter`, `lbm-runtime`).

Resource limits are enforced twice: a static upper-bound check at verification,
and authoritative metering in the interpreter. The interpreter limit is always
the tighter of the caller configuration and the module's declared budget for
fuel, memory and the optional wall-clock guard; `input_limit` and `output_limit`
come from the module budget and are enforced by the interpreter. **Fuel is the
deterministic deadline**: the wall-clock guard is off by default (ADR-010).

## 1. ResourceBudget fields

Encoded in the GRAPH section TLV tag `0x0002` (44 bytes, six little-endian
u64/u32 fields; see BINARY-0.1.md).

| Field | Type | Default | Meaning |
|-------|------|---------|---------|
| `fuel_limit` | u64 | 1 000 000 | maximum fuel for one execution |
| `memory_limit` | u64 | 1 MiB | maximum allocated bytes (peak) |
| `timeout_ms` | u64 | 1 000 | ceiling for the opt-in wall-clock guard; unused in fuel-only mode (see §4) |
| `input_limit` | u64 | 1 MiB | maximum total input size; also part of the static unknown-length bound |
| `output_limit` | u64 | 1 MiB | maximum total bytes emitted via `OUTPUT_EMIT` |
| `capability_call_limit` | u32 | 16 | maximum number of `CAP.CALL` instructions in a function |

Hard requirements checked by the verifier (`resources` family):

* `fuel_limit`, `memory_limit`, `timeout_ms`, `output_limit` are non-zero
  (`RESOURCE_BUDGET_INVALID`).
* `fuel_limit ≤ policy.max_fuel` and `memory_limit ≤ policy.max_memory`
  (`RESOURCE_LIMIT_EXCEEDED`).

## 2. Fuel cost model

Fuel is integer units defined per opcode in the registry (`CostModel`):

| Form | Cost |
|------|------|
| `Constant { fuel }` | `fuel` |
| `Linear { base, per_unit }` | `base + per_unit × units`, checked arithmetic |

Units at runtime:

* `CONST.BYTES`: length of its immediate byte string;
* any other linear opcode: byte length of its first operand **if** that operand
  is a `Bytes` value, otherwise `0`.

Current registry costs:

| Opcode(s) | Cost | Units |
|-----------|------|-------|
| `CONST.U64`, `ADD/SUB/EQ/LT` | constant 1 | — |
| `MUL`, `DIV` | constant 2 | — |
| `CONST.BYTES` | linear `1 + 1×units` | immediate length |
| `HASH.SHA256` | linear `5 + 1×units` | length of the `Bytes` operand |
| `CAP.CALL` | constant 10 | — |
| `BRANCH`, `COND_BRANCH`, `RETURN`, `TRAP` | constant 1 | — |

Fuel is charged **before** an instruction executes. If the charge does not fit,
execution stops with `FuelExhausted` (no execution on credit) and
`fuel_consumed` equals the limit.

## 3. Static fuel estimation (`lbm-resource`)

For an acyclic (sub)graph the worst-case fuel is the sum over its instructions
of the largest cost each instruction can incur. With the 0.1.1 bounded-loop
extension the per-block sum is multiplied by the checked product of all
`LOOP.BOUND` immediates in the function (`loop_iteration_multiplier`, ADR-005),
which conservatively assumes every loop runs its full declared bound. If the
product or the final bound overflows, no static bound exists (`None` ⇒
`STATIC_FUEL_EXCEEDED`). The static constant-payload byte bound
(`static_constant_bytes`) is scaled by the same factor.

Each instruction contributes the largest cost it can incur:

* constant-cost opcode → its constant;
* linear opcode → `base + per_unit × units`, where `units` is:
  * the immediate length for `CONST.BYTES`;
  * the constant length when the first operand is the result of a
    `CONST.BYTES` instruction;
  * `unknown_limit` otherwise.

`unknown_limit` must bound every byte length a value can reach at runtime.
Callers pass `max(input_limit, memory_limit)`:

* inputs are capped at `input_limit` by the interpreter before execution;
* every allocated byte (constants, hash results, capability returns) is metered
  against `memory_limit`.

Any overflow or unregistered opcode yields `None`, reported by the verifier as
`STATIC_FUEL_EXCEEDED`.

Checks:

* per-function static estimate ≤ `module.resources.fuel_limit`;
* per-function static estimate ≤ `policy.max_fuel`;
* total `CONST.BYTES` payload per function ≤ `module.resources.memory_limit`.

### Calls (0.1.1, ADR-007)

`estimate_function_fuel_in_module(module, function, unknown_limit)` is the
interprocedural bound used by the verifier:

* a `CALL` instruction contributes its own constant cost (1) **plus** the
  callee's complete estimate, resolved transitively with memoisation;
* the sum is then multiplied by the caller's `loop_iteration_multiplier`;
  since the callee bound already includes the callee's loop multiplier, a call
  inside a bounded loop is covered by the product of both factors;
* a missing callee, a recursive cycle or any overflow yields `None` ⇒
  `STATIC_FUEL_EXCEEDED`.

The single-function `estimate_function_fuel(function, unknown_limit)` remains
available for functions without `CALL` and returns `None` when a call is
present (it cannot price callees without module context).

`static_constant_bytes_in_module(module, function)` sums the direct
`CONST.BYTES` payloads of the function and of every reachable callee, then
scales by the caller's loop multiplier; it saturates (a call cycle yields
`u64::MAX`). `static_constant_bytes(function)` covers direct constants only.

`estimate_module_fuel(module)` is the sum of per-function interprocedural
estimates (the HumanView `fuel_upper_bound`, or absent on overflow).

This bound is what lets the interpreter's runtime meter be a second line of
defence rather than the only one: a function accepted statically cannot burn
more fuel than either ceiling on any execution.

## 4. Runtime metering

Effective limits at execution (`lbm-interpreter::execute`):

```text
fuel_limit   = min(config.fuel_limit,   module.fuel_limit)
memory_limit = min(config.memory_limit, module.memory_limit)
timeout_ms   = if config.timeout_ms == 0 { disabled (fuel-only) }
               else { min(config.timeout_ms, module.timeout_ms) }
input_limit  = module.input_limit   (checked on total input value size)
output_limit = module.output_limit  (checked per OUTPUT_EMIT)
```

### Deterministic mode vs. wall-clock guard (ADR-010)

* `config.timeout_ms == 0` (the default, and `ExecutionConfig::default()`):
  **no wall-clock deadline**. No clock is read; the outcome is a pure function
  of module, inputs, host behaviour and the fuel/memory budgets. The module's
  `timeout_ms` is not a trigger in this mode — fuel exhaustion is the
  deterministic deadline.
* `config.timeout_ms > 0`: an explicit host-level safety guard with effective
  limit `min(config.timeout_ms, module.timeout_ms)`, checked at block entry,
  before each instruction and after a capability call returns. A run that hits
  it ends with `ExecutionStatus::Timeout`; the outcome of this mode is
  timing-dependent by definition.

| Meter | Charged when | On exhaustion |
|-------|--------------|---------------|
| fuel | before each instruction, per `CostModel` | `ExecutionStatus::FuelExhausted` |
| memory | `CONST.BYTES` (immediate len), `HASH.SHA256` (32), capability return bytes | `ExecutionStatus::MemoryExhausted` |
| timeout (opt-in) | block entry, before each instruction, and on return from `invoke_within` (monotonic clock, never visible to the program) | `ExecutionStatus::Timeout` |
| input | once, before the first instruction: sum of value sizes | `RuntimeError::InputLimitExceeded` |
| output | before each `OUTPUT_EMIT` host call | `ExecutionStatus::OutputLimitExceeded` |
| capability calls | per function, by the verifier | module rejected before execution |
| capability quota | per grant, tracked by the interpreter at each `CAP.CALL` | `ExecutionStatus::CapabilityDenied` |

Input value sizes used for `input_limit`: `Bytes` = length, `U64` = 8, `Bool` =
1, `Hash256` = 32, `Unit` = 0 (sum by `saturating_add`).

Memory meter (`lbm-memory::MemoryMeter`): tracks `limit`, current `used`, `peak`
and allocation count. An allocation that would push `used` past `limit` fails
with `MemoryError::LimitExceeded` and leaves the meter unchanged; the interpreter turns
that into `MemoryExhausted`.

### Host-call budgets

When the wall-clock guard is active, `CAP.CALL` passes
`Some(HostCallBudget { remaining_ms })` to
`CapabilityHost::invoke_within(request, budget)`; in fuel-only mode it passes
`None`. Remaining time is bounded by the effective limit above. A host that may
block overrides `invoke_within`, stops at the budget and returns an error with
code `CAPABILITY_TIMEOUT`, which the interpreter maps to
`ExecutionStatus::Timeout`. When `invoke_within` returns after the deadline has
already elapsed, the interpreter discards the result (no value, no emission)
and stops with `Timeout`.

## 5. What budgets do not cover

* No CPU-time slicing between concurrent executions; the opt-in timeout is wall
  clock for a single run.
* The interpreter cannot preempt a host that ignores its `HostCallBudget` and
  blocks forever (the host trait is synchronous). Hosts that may block must
  honour the budget or run out-of-process; a late result is discarded, but
  host-side side effects already performed are not undone.
* The static estimate does not model branch feasibility; it charges every
  instruction in every block (an upper bound, never an optimisation).
* `capability_call_limit` counts syntactic `CAP.CALL` instructions per
  function; `grant.quota` counts actual invocations per run.
* Host-side costs of a capability (disk I/O time) are outside the module's fuel
  model; the opt-in wall-clock guard bounds the run, and the host receives the
  remaining budget for its own enforcement.
* Input and output accounting counts bytes only; their host-side storage is the
  host's responsibility.
