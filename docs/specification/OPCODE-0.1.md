# Opcode Registry 0.1

Status: frozen for 0.1.0 · Implemented by `lbm-opcode` (single static table).

Opcode identifiers are stable numeric codes, not Rust enum discriminants.
Registry entries are static: nothing, least of all an AI generator, can register
opcodes at runtime. Unknown ids are rejected by the verifier and can never
reach the interpreter.

## 1. Number space

| Range | Category |
|-------|----------|
| `0x0000–0x00FF` | Constant |
| `0x0100–0x01FF` | Arithmetic |
| `0x0200–0x02FF` | Comparison |
| `0x0300–0x03FF` | Control |
| `0x0400–0x04FF` | Memory |
| `0x0500–0x05FF` | Data |
| `0x0600–0x06FF` | Crypto |
| `0x0700–0x07FF` | Capability |
| `0x0800–0x08FF` | Semantic |
| `0xF000–0xFFFF` | Extension (host-registered only; rejected unless registered) |

## 2. Registered opcodes in 0.1

| Id | Name | Inputs → Output | Immediate | Effects | Cost | Deterministic |
|----|------|-----------------|-----------|---------|------|---------------|
| `0x0001` | `CONST.U64` | `→ u64` | `u64` | PURE | constant 1 | yes |
| `0x0002` | `CONST.BYTES` | `→ bytes` | bytes | PURE | linear: 1 + 1/byte | yes |
| `0x0101` | `ADD.U64` | `u64, u64 → u64` | none | PURE | constant 1 | yes |
| `0x0102` | `SUB.U64` | `u64, u64 → u64` | none | PURE | constant 1 | yes |
| `0x0103` | `MUL.U64` | `u64, u64 → u64` | none | PURE | constant 2 | yes |
| `0x0104` | `DIV.U64` | `u64, u64 → u64` | none | PURE | constant 2 | yes |
| `0x0201` | `EQ.U64` | `u64, u64 → bool` | none | PURE | constant 1 | yes |
| `0x0202` | `LT.U64` | `u64, u64 → bool` | none | PURE | constant 1 | yes |
| `0x0301` | `BRANCH` | terminator | — | PURE | constant 1 | yes |
| `0x0302` | `COND_BRANCH` | terminator (`bool` condition) | — | PURE | constant 1 | yes |
| `0x0303` | `RETURN` | terminator | — | PURE | constant 1 | yes |
| `0x0304` | `TRAP` | terminator | — | PURE | constant 1 | yes |
| `0x0305` | `LOOP.BOUND` | `→ (none)` | `u64` (max iterations, non-zero) | PURE | constant 1 | yes |
| `0x0306` | `CALL` | callee params → callee result | `u64` (callee function id) | callee's declared effects | constant 1 + callee bound | yes |
| `0x0601` | `HASH.SHA256` | `bytes → hash256` | none | PURE | linear: 5 + 1/byte | yes |
| `0x0701` | `CAP.CALL` | `bytes → bytes` | capability ref | dynamic (grant operation) | constant 10 | no |

The `0x0301–0x0304` entries exist in the registry so diagnostics, docs and
HumanView can name them. They are *terminators*: an instruction whose opcode is
one of them is rejected (`TERMINATOR_AS_INSTRUCTION`). In BSIR a terminator is a
`Terminator` variant, not an `Instruction`.

`LOOP.BOUND` (`0x0305`, extension 0.1.1, ADR-005) is a **non-terminator**
instruction that marks a block as a bounded loop header. It produces no value,
takes no operands, and carries `Immediate::U64(bound)` with `bound > 0`. The
verifier requires exactly one per block, as the first instruction
(`INVALID_LOOP_BOUND` otherwise), and accepts a DFS back edge only when its
target block declares a legal `LOOP.BOUND` (`UNBOUNDED_LOOP` otherwise).

`CALL` (`0x0306`, extension 0.1.1, ADR-007) is a **non-terminator** internal
call instruction. Its `Immediate::U64(callee)` names an existing function that
returns exactly one value (`INVALID_CALL` otherwise); its operands are the
callee's parameters, its result takes the callee's declared return type, and
its effects are the callee's declared `signature.effects` (the caller must
declare them too). The call graph must be acyclic (`RECURSIVE_CALL`), so the
static fuel bound stays finite. The registry stores a placeholder signature
(no static operands, `Any` output) because the concrete shape is typed from
the referenced function by the verifier.

`CAP.CALL` is the only opcode with `dynamic_effect = true`: its effect comes from
the referenced capability grant. Its immediate must be
`Immediate::CapabilityRef(index)`.

## 3. Operational semantics

### Arithmetic

* `ADD.U64`, `SUB.U64`, `MUL.U64`: checked. Overflow does **not** wrap; it
  traps with `OVERFLOW` (1). There is no undefined behaviour.
* `DIV.U64`: division by zero traps with `DIVISION_BY_ZERO` (2). The verifier
  cannot decide the divisor statically; the trap is a deterministic program
  outcome, not a host failure.

### Comparison

* `EQ.U64`: `true` iff operands are equal.
* `LT.U64`: `true` iff `left < right`.

### Hashing

* `HASH.SHA256`: SHA-256 over the bytes operand, yields `hash256`. Deterministic
  on all platforms; cost includes a per-byte component.

### Bounded loops (`LOOP.BOUND`)

* On every entry into a block whose first instruction is `LOOP.BOUND(bound)`
  (initial entry and every jump/back edge alike) the interpreter increments a
  per-block visit counter. When `visits > bound` execution ends with
  `ExecutionStatus::Trapped(TrapCode(4))` (`LOOP_BOUND`), recorded like any
  other trap; the body of that visit does not run.
* The marker instruction itself costs 1 fuel each time it executes; fuel
  metering is otherwise unchanged.
* Static fuel/resource estimates multiply the straight-line bound by the
  product of all `LOOP.BOUND` values in the function (checked; overflow means
  no bound and fails static fuel verification).
* `lbm-wasm` translates the marker into a per-header `i64` counter local with
  the same visit semantics.

### Internal calls (`CALL`)

* `CALL` passes its operand values as the callee's parameters. The callee runs
  with a **fresh** SSA environment and fresh loop-visit counters, and returns
  exactly one value which becomes the instruction result.
* Fuel, memory, the opt-in wall-clock guard, emitted-output bytes and capability quotas
  are **shared across the whole call tree**; the call instruction itself costs
  1 fuel and the callee's instructions are metered normally.
* Any non-`Returned` status from the callee (a trap, budget exhaustion,
  capability denial, timeout) ends the entire execution unchanged; a
  `LOOP_BOUND` trap inside a callee surfaces exactly like a caller trap.
* The verifier rejects recursion (`RECURSIVE_CALL`), so a verified call chain
  is finite; the interpreter additionally caps nesting depth at 1024 frames as
  a defensive bound.
* `lbm-wasm` emits one WASM function per transitively reachable callee and
  translates `CALL` to a WASM `call`.

### Capability call

1. Resolve grant `index` from `Module.capabilities`.
2. Enforce the grant's `quota` (if non-zero) against the number of invocations
   of that capability within the execution. Exhaustion yields status
   `CAPABILITY_DENIED`.
3. Build a `CapabilityRequest` from the grant and the argument bytes and call
   the host's `CapabilityHost::invoke`. Host denial is a runtime error
   (`CAPABILITY_DENIED`), never a silent success.
4. The returned bytes become the instruction result. For `OUTPUT_EMIT`, the
   argument is additionally recorded as emitted output, bounded by
   `output_limit`.

## 4. Cost model

```text
CostModel::Constant { fuel }
CostModel::Linear { base, per_unit }   => base + per_unit * units   (checked)
```

* `LOOP.BOUND` has constant cost 1 per visit; see the static multiplier below.
* `CALL` costs constant 1 for the call instruction itself, plus the callee's
  full static bound charged by `lbm-resource` (see RESOURCE 0.1 §3).
* `units` at runtime: length of the `CONST.BYTES` immediate, or for other linear
  opcodes the byte length of the `bytes` operand (0 for non-bytes operands).
* static upper bound (`lbm-resource`): the constant length when statically
  known (a `CONST.BYTES` result), otherwise `Module.resources.input_limit`.
* fuel overflow is treated as exhaustion.

Only registry-defined cost models are legal; a module (or an AI) cannot supply
its own cost formula.

## 5. Future opcodes

`ALLOC`/`LOAD`/`STORE` (Memory), `CAST`, semantic opcodes, and any network or
filesystem write opcodes are out of scope for 0.1. The MVP capability vocabulary
is limited to `FILE_READ`, `HASH_COMPUTE`, `MEMORY_ALLOC`, `OUTPUT_EMIT`;
`NETWORK`, `PROCESS_SPAWN`, `FILE_WRITE`, `CRYPTO_SIGN` and external state
mutation are rejected.
