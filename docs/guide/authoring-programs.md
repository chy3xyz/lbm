# Authoring LBM programs

This guide is the user-facing path from "I have an idea for a small program"
to a verified, runnable `.lbm` module using only the `lbm` command line tool.
It covers the declarative `ProgramPlan` JSON format (including bounded loops
and acyclic internal calls), the CLI workflow, and the usual verifier
feedback.

The plan document is **data, not authority**. Lowering a plan to BSIR is
mechanical and never verifies anything; only the independent verifier turns a
generated module into an executable `VerifiedModule`, under the receiver's
own `VerifyPolicy`.

## Quick start

Three example plans ship in `examples/plans/`:

| Plan | Demonstrates |
|------|--------------|
| `arithmetic.plan.json` | straight-line SSA: `(1024 + 1024) * 1024` |
| `sum_with_helper.plan.json` | bounded loop (`LOOP.BOUND`) + internal `CALL` |
| `file_digest.plan.json` | capability request (`FILE_READ`) and effect declaration |

```sh
# build -> verify -> run an authored program
cargo run -p lbm-cli -- plan build examples/plans/arithmetic.plan.json -o /tmp/arithmetic-plan.lbm
cargo run -p lbm-cli -- verify /tmp/arithmetic-plan.lbm
cargo run -p lbm-cli -- run /tmp/arithmetic-plan.lbm
# status      : RETURNED
# output[0]   : u64(2097152)

# bounded loop with an internal call
cargo run -p lbm-cli -- plan build examples/plans/sum_with_helper.plan.json -o /tmp/sum.lbm
cargo run -p lbm-cli -- run /tmp/sum.lbm --input u64:4
# status      : RETURNED
# output[0]   : u64(10)

# a helper function is directly addressable and callable
cargo run -p lbm-cli -- run /tmp/sum.lbm --function 1 --input u64:40 --input u64:2
# output[0]   : u64(42)

# the declared loop bound is enforced at run time
cargo run -p lbm-cli -- run /tmp/sum.lbm --input u64:8
# status      : TRAPPED(4)   (LOOP_BOUND)
```

`lbm plan build <plan.json>` writes a canonical module. Without `-o` it
writes `<plan>.lbm` next to the plan file (for `sum.plan.json` that is
`sum.plan.lbm`). It does not verify the module; run `lbm verify` (or `lbm
run`, which verifies under the same policy before executing).

`--mode binary` generates the module through the direct-binary path instead
of the IR path. The direct path emits a deliberately non-canonical container
with reversed sections; `plan build` parses and canonicalizes it before
writing, so both modes produce byte-identical `.lbm` files and the same
`module_hash`.

```sh
cargo run -p lbm-cli -- plan build examples/plans/arithmetic.plan.json -o /tmp/a-binary.lbm --mode binary
# mode          : direct-binary (parsed + canonicalized)
```

## The plan document

A plan is one JSON object. Unrecognized fields are ignored, malformed shapes
and unknown op/type/effect names are rejected when the plan is parsed, and
missing optional fields take the defaults below.

```json
{
  "module_id": "lbm.example.plan-arithmetic.0.1",
  "declared_effects": ["PURE"],
  "capabilities": [],
  "functions": [
    {
      "id": 0,
      "name": "main",
      "params": [],
      "returns": ["u64"],
      "effects": [],
      "blocks": [
        {
          "id": 0,
          "args": [],
          "ops": [
            {"op": "const_u64", "result": 1, "value": 1024},
            {"op": "add_u64", "result": 2, "lhs": 1, "rhs": 1},
            {"op": "mul_u64", "result": 3, "lhs": 2, "rhs": 1}
          ],
          "terminator": {"kind": "return", "values": [3]}
        }
      ]
    }
  ]
}
```

### Top level

| Field | Default | Meaning |
|-------|---------|---------|
| `module_id` | `""` | module identifier (when empty, `lbm plan build` uses `lbm.plan.authored`) |
| `declared_effects` | `[]` | module-level declared effects; when empty, the union of all function declarations |
| `capabilities` | `[]` | capability grants the module *requests* (still need host policy to run) |
| `functions` | required | one or more functions; the first block of each function is its entry |
| `resources` | defaults | module resource budget |

Type names (`PlanType`): `"u64"`, `"bool"`, `"bytes"`, `"hash256"`. The
lowered module always has a fixed four-entry type table (`u64` = 0, `bool` =
1, `bytes` = 2, `hash256` = 3).

### Functions, blocks and SSA values

`PlanFunction`:

| Field | Default | Meaning |
|-------|---------|---------|
| `id` | `0` | `FunctionId`; the target of `call` ops and `--function N` |
| `name` | `"f<index>"` | diagnostic/human-view name (not semantically significant) |
| `params` | `[]` | parameter types in order |
| `returns` | `[]` | return types in order; `call` requires a callee with exactly one |
| `effects` | `[]` | effects the function declares; must be a subset of `declared_effects` and of every caller's effects |
| `blocks` | required | basic blocks; the **first** block in the array is the entry |

`PlanBlock`:

| Field | Default | Meaning |
|-------|---------|---------|
| `id` | required | `BlockId` targeted by terminators |
| `args` | `[]` | block arguments: `{"value": <u32>, "ty": "<type>"}` |
| `ops` | `[]` | straight-line instructions executed in order |
| `terminator` | required | block terminator (`kind` tag) |

Value numbering is explicit SSA: every block argument and every instruction
`result` defines a value id, and operands refer to those ids. Entry block
arguments correspond to the function's `params` in order; branch arguments
become the target block's `args` in order. The generator does not check ids
or types; the verifier reports `UNDEFINED_VALUE`, `DUPLICATE_VALUE_DEFINITION`,
`OPERAND_COUNT_MISMATCH`, `OPERAND_TYPE_MISMATCH`, etc. Using distinct value
ids throughout a function (or module) avoids collisions.

### Operations (`ops`)

Each op is a JSON object with an `op` tag. `result` defines a new SSA value
(except `loop_bound`, which has no result).

| `op` | Fields | Notes |
|------|--------|-------|
| `const_u64` | `result`, `value` (u64) | |
| `const_bytes` | `result`, `bytes` (UTF-8 string) | JSON text only; non-UTF-8 payloads are not expressible in a plan |
| `add_u64`, `sub_u64`, `mul_u64`, `div_u64` | `result`, `lhs`, `rhs` | checked arithmetic; overflow and division by zero trap |
| `eq_u64`, `lt_u64` | `result`, `lhs`, `rhs` | produce `bool` |
| `hash_sha256` | `result`, `input` | `bytes` -> `hash256` |
| `cap_call` | `result`, `argument`, `capability` (index into `capabilities`) | host capability call; requires matching declared effect and a host grant |
| `call` | `result`, `function`, `args` (default `[]`) | acyclic internal call (0.1.1 `CALL`, ADR-007) |
| `loop_bound` | `max_iterations` (u64) | must be the **first** instruction of a loop-header block |

#### Bounded loops

A loop header is a block that can be reached by a back edge. It must start
with exactly one `loop_bound` instruction and declare a non-zero iteration
bound:

```json
{
  "id": 1,
  "args": [{"value": 10, "ty": "u64"}, {"value": 11, "ty": "u64"}],
  "ops": [
    {"op": "loop_bound", "max_iterations": 8},
    {"op": "const_u64", "result": 15, "value": 0},
    {"op": "eq_u64", "result": 14, "lhs": 10, "rhs": 15}
  ],
  "terminator": {
    "kind": "cond_branch",
    "condition": 14,
    "then_block": 2, "then_args": [11],
    "else_block": 3, "else_args": [10, 11]
  }
}
```

* The bound counts **entries into the header block**, including the entry
  that evaluates the exit condition. A loop that runs `n` iterations and is
  then entered once more to test the exit condition needs a bound of at least
  `n + 1`. In `sum_with_helper.plan.json`, `sum_to(7)` needs 8 entries and
  succeeds; `sum_to(8)` needs 9 and traps with `LOOP_BOUND` (trap code 4).
* Non-header blocks may not be branch targets of back edges
  (`UNBOUNDED_LOOP`/`INVALID_LOOP_BOUND` in the verifier).
* The static fuel bound multiplies the enclosing loop bodies by the product of
  their declared bounds, and the interpreter meters the same bound at run
  time.

#### Internal calls

```json
{"op": "call", "result": 19, "function": 1, "args": [18, 17]}
```

* `function` is the callee's `FunctionId`; it must exist, take exactly
  `args.len()` operands matching its parameter types, and return exactly one
  value, which becomes `result`.
* Calls must be acyclic (`INVALID_CALL` for a missing/incompatible callee,
  `RECURSIVE_CALL` for direct or mutual recursion). A function may call the
  same callee several times and several callers may share one callee.
* Every caller must declare at least the callee's declared effects
  (`UNDECLARED_EFFECT`), so capabilities cannot escalate through a call.
* Static fuel includes the callee's complete bound at each call site;
  constant-bytes accounting includes reachable callees. Calls are metered
  against the same shared budget as the caller (`fuel`, `memory`, timeout,
  output, capability quota), and a trap or denial in a callee ends the whole
  execution.

### Terminators

| `kind` | Fields | Meaning |
|--------|--------|---------|
| `return` | `values` (default `[]`) | return values, matching the function's `returns` types |
| `branch` | `target`, `args` (default `[]`) | unconditional edge |
| `cond_branch` | `condition`, `then_block`, `then_args`, `else_block`, `else_args` | branch on a `bool` value |
| `trap` | `code` (default `255`, i.e. `0xFF` explicit trap) | unconditionally trap with a user-visible code |

### Capabilities and effects

`PlanCapability`:

| Field | Default | Meaning |
|-------|---------|---------|
| `capability_id` | required | logical id |
| `resource_id` | required | resource the operation applies to (e.g. `example.txt`) |
| `operation` | required | available operations: `FILE_READ`, `HASH_COMPUTE`, `MEMORY_ALLOC`, `OUTPUT_EMIT` |
| `scope` | `"*"` | scope string |
| `quota` | `1` | uses allowed (`0` = unlimited) |
| `expiry` | `0` | `0` = never expires |
| `delegation_policy` | `0` | |
| `revocation_id` | `""` | host grants with a non-empty revocation id must match this |

Effect names accepted in `declared_effects`, `functions[].effects` and
`--allow-effects`: `PURE`, `NONE`, `FS_READ`, `FS_WRITE`, `NET_CONNECT`,
`NET_SEND`, `CLOCK_READ`, `RANDOM_READ`, `PROCESS_SPAWN`, `CRYPTO_SIGN`,
`STATE_MUTATE`. Declaring an effect is only a claim; the instruction's actual
effect must be contained in the function's and module's declarations and
allowed by the receiver's policy. `PURE`/`NONE` are synonyms for the empty
effect set.

### Resource budget

```json
"resources": {
  "fuel_limit": 10000,
  "memory_limit": 4096,
  "timeout_ms": 1000,
  "input_limit": 64,
  "output_limit": 64,
  "capability_call_limit": 0
}
```

Defaults: `fuel_limit` 100000, `memory_limit` 65536, `timeout_ms` 1000,
`input_limit` 4096, `output_limit` 4096, `capability_call_limit` 4. At
verification the static estimate must fit the module budget; at run time the
effective fuel/memory budget is `min(caller config, module budget)`.

`timeout_ms` is a ceiling for the **opt-in** wall-clock guard, not a
deterministic budget: the interpreter runs fuel-only by default (no clock is
read). `lbm run --timeout-ms N` with `N > 0` enables the guard, capped by the
module's `timeout_ms`; while it is active each capability call receives the
remaining budget via `HostCallBudget`. Zero (the default) means no wall-clock
deadline.

## Generation policy and receiver policy

`lbm plan build` treats the operator as the authoring authority: declared
effects are allowed and the generation policy ceilings default to the plan's
own `resources.fuel_limit` / `resources.memory_limit`. Lower them with
`--max-fuel N` / `--max-memory N` to reject plans whose declared budget is
larger than a contract you want to enforce; the `--goal` text is copied into
the module's intent contract.

Verification is separate and the CLI **defaults to deny-all**:
`allowed_effects = PURE`, no capability grants, default fuel/memory limits.
For modules that need more, add policy flags to `verify`, `run`, `prove`,
`wasm`, `inspect`, or the registry commands:

```sh
# build a plan that reads example.txt through FILE_READ
cargo run -p lbm-cli -- plan build examples/plans/file_digest.plan.json -o /tmp/digest.lbm

# denied under the default policy (EFFECT_NOT_ALLOWED / CAPABILITY_NOT_ALLOWED)
cargo run -p lbm-cli -- verify /tmp/digest.lbm

# accepted once the host allows the effect and covers the capability
cargo run -p lbm-cli -- verify /tmp/digest.lbm \
  --allow-effects FS_READ --allow-capability FILE_READ:rev-example

# run it from a directory containing example.txt
cargo run -p lbm-cli -- run /tmp/digest.lbm \
  --allow-effects FS_READ --allow-capability FILE_READ:rev-example
```

`--allow-effects` accepts a comma-separated list and may be repeated;
`--allow-capability OPERATION[:REVOCATION_ID[:QUOTA]]` adds a wildcard host
grant (empty revocation id covers any; quota `0` is unlimited). The
`--example-policy <name>` shortcut still selects the built-in policies for
the five examples.

Execution budgets: `--fuel N` and `--memory N` are deterministic ceilings.
`--timeout-ms N` is off by default (`0`, fuel-only); a positive value enables
the wall-clock safety guard described above.

## Running modules: inputs and function selection

```text
lbm run <module.lbm> [--function N] [--input <type:value>]...
        [--now N] [--revoke <revocation-id>]... [policy options]
        [--fuel N] [--memory N] [--timeout-ms N]
```

`--input` is repeatable and binds entry arguments in parameter order:

| Form | Value |
|------|-------|
| `u64:42` | `u64(42)` |
| `bool:true` / `bool:false` | `bool(true)` / `bool(false)` |
| `bytes:hello` | UTF-8 bytes of `hello` |
| `bytes:hex:00ff` | raw bytes decoded from hex |
| `hash256:<64 hex>` | 32-byte hash |

`--function N` runs function id `N` instead of the first function. Without
`--input`, the entry takes no arguments. Wrong arity is a runtime failure
(exit 1); malformed `--input` or missing option values are usage errors
(exit 2). Exit codes: `0` success/returned, `1` rejected, refuted, trapped or
runtime failure, `2` usage error.

### Capability lifecycle (`--now`, `--revoke`)

Grants with a non-zero `expiry` are deadlines against the host's logical
clock, and non-empty `revocation_id`s are checked against the host's
revocation oracle. The CLI wires both through `LocalHost`:

```sh
# examples/plans/timed_digest.plan.json declares "expiry": 100 and
# "revocation_id": "rev-example"; run from a directory containing example.txt
lbm plan build examples/plans/timed_digest.plan.json -o /tmp/timed.lbm
lbm run /tmp/timed.lbm --allow-effects FS_READ --allow-capability FILE_READ:rev-example --now 99
# -> status      : RETURNED
lbm run /tmp/timed.lbm --allow-effects FS_READ --allow-capability FILE_READ:rev-example --now 100
# -> status      : CAPABILITY_EXPIRED    (exit 1, host never invoked)
lbm run /tmp/timed.lbm --allow-effects FS_READ --allow-capability FILE_READ:rev-example
# -> status      : CAPABILITY_EXPIRED    (no clock: timed grants fail closed)
lbm run /tmp/timed.lbm --allow-effects FS_READ --allow-capability FILE_READ:rev-example \
  --now 99 --revoke rev-example
# -> status      : CAPABILITY_REVOKED    (exit 1, host never invoked)
```

* `expiry == 0` means "never expires" and is unaffected by `--now`.
* `--now 0` is a real clock value (epoch); passing `--now` at all supplies a
  clock. Without `--now` the host reports no clock, so only timed grants are
  refused.
* `--revoke` is repeatable and only matches grants with the same non-empty
  `revocation_id`; an empty id is a usage error (exit 2).
* Malformed `--now`, missing option values and empty `--revoke` values are
  usage errors (exit 2). Lifecycle statuses stop execution before quota is
  charged or the host is reached; fuel spent so far remains consumed.
* `verify`, `prove` and `wasm` are static and take no lifecycle flags; static
  coverage (`grant_covers`) still decides whether a grant can exist at all.

`lbm run` also prints `fuel_used`, `memory_peak`, outputs, emitted count and
the execution evidence JSON. Other tools work on authored modules unchanged:

```sh
cargo run -p lbm-cli -- prove /tmp/arithmetic-plan.lbm --function 0 --property returns:2097152
cargo run -p lbm-cli -- wasm /tmp/sum.lbm --function 0 -o /tmp/sum.wasm
cargo run -p lbm-cli -- inspect /tmp/digest.lbm --allow-effects FS_READ --allow-capability FILE_READ:rev-example
cargo run -p lbm-cli -- capsule build /tmp/bundle.scp sum=/tmp/sum.lbm
```

## Common verifier diagnostics

A plan lowers even when it is semantically wrong; `lbm verify` reports the
problem with a stable diagnostic code. Frequent ones:

| Code | Typical cause |
|------|---------------|
| `UNDEFINED_VALUE` / `UNDEFINED_BLOCK` | operand or branch target refers to a missing id |
| `DUPLICATE_VALUE_DEFINITION` / `DUPLICATE_BLOCK` | two definitions share an id |
| `OPERAND_COUNT_MISMATCH` / `OPERAND_TYPE_MISMATCH` | wrong arity or type at an instruction/terminator/call |
| `RETURN_TYPE_MISMATCH` | `return` values do not match `returns` |
| `INVALID_LOOP_BOUND` / `UNBOUNDED_LOOP` | `loop_bound` not first in its header, zero bound, or a back edge without a bounded header |
| `INVALID_CALL` / `RECURSIVE_CALL` | missing or incompatible callee, or a call cycle |
| `UNDECLARED_EFFECT` / `EFFECT_NOT_ALLOWED` | function/caller does not declare an effect, or the policy does not allow it |
| `CAPABILITY_NOT_DECLARED` / `CAPABILITY_NOT_ALLOWED` | `cap_call` refers to a missing capability or none is covered by a host grant |
| `STATIC_FUEL_EXCEEDED` | static fuel bound exceeds the module or policy limit |
| `RESOURCE_BUDGET_INVALID` | zero/underflowing or inconsistent budget fields |

## Limitations

* JSON plans carry only the four `PlanType` types and UTF-8 `const_bytes`;
  loops must use explicit `loop_bound`, calls must be acyclic, and there is no
  way to express recursion, unbounded loops, network/process/crypto
  capabilities, or non-UTF-8 byte constants.
* Capability expiry and revocation are enforced at call time from the host's
  clock and revocation oracle (ADR-008); there is no central revocation
  service, and a timed grant fails closed unless the host supplies a clock.
* `lbm plan build` always outputs a canonical module; the non-canonical
  direct-binary container is an internal generator artifact that is
  immediately parsed and canonicalized.
* Authoring is a CLI/SDK convenience over the same lowering the SDK exposes
  (`ProgramPlan::from_json`, `lower_plan`, `ModelGenerator`); a real
  LLM-backed `IntentModel` implementation is still out of scope (deterministic
  `RuleModel` / `PlanModel` stand-ins exist).
