# WASM Backend 0.1 — Diagnostic Numeric Target

Status: implemented by `lbm-wasm` (tests in `tests/suite/tests/wasm.rs`);
**diagnostic only** per ADR-013.

`lbm-wasm` translates one function of an already-verified module into a
standalone WebAssembly 1.0 binary (hand-written encoder, no external WASM
toolchain). It is a differential-testing backend, **not** a verifier and
**not a production execution engine**: it accepts only `VerifiedModule`,
never emits a trust token, has no fuel/memory metering, no capability access
and no byte/hash support. The reference interpreter driven through
`lbm-runtime` is the only production execution engine; `lbm run` never calls
this backend. See ADR-013.

## 1. Supported fragment

Rejected before code generation:

* module or function effects other than `PURE` → `WasmError::UnsupportedEffect`;
* parameters, block arguments or the return value whose type is not `u64` or
  `bool` → `UnsupportedType`;
* return arity other than one → `UnsupportedReturn(n)`;
* missing function / block → `MissingFunction` / `MissingBlock`.

Rejected while scanning instructions (`UnsupportedOpcode`):

* any opcode other than `CONST.U64`, `ADD/SUB/MUL/DIV_U64`, `EQ/LT_U64`,
  `CALL`, `LOOP.BOUND`, with terminators `BRANCH`, `COND_BRANCH`, `RETURN`,
  `TRAP`. In particular `CONST.BYTES`, `HASH.SHA256` and `CAP.CALL` are
  rejected, so capabilities can never reach WASM.
* a `CALL` whose target is not a reachable pure numeric function returning
  exactly one value (`UnsupportedEffect`, `UnsupportedType`,
  `UnsupportedReturn`, `MissingFunction`).

Every function transitively reachable through `CALL` is compiled into its own
WASM function (the verified call graph is acyclic). The type section holds one
entry per distinct `(params) -> result` signature; the function section lists
each function's type index; callee functions are not exported.

## 2. Exports

* `run`: the requested entry function (`i64` for `u64`, `i32` for `bool`; unsigned
  interpretation is the caller's responsibility — JavaScript must use
  `BigInt.asUintN(64, result)`).
* `trap`: mutable `i32` global. Before executing `unreachable`, the generated
  code stores the LBM `TrapCode` there, so a host can recover the LBM trap
  reason: `OVERFLOW = 1`, `DIVISION_BY_ZERO = 2`, `LOOP_BOUND = 4`, plus any
  explicit `TRAP` code.

## 3. Semantics

| LBM | WASM |
|-----|------|
| `ADD.U64` | `i64.add`; overflow iff wrapped result `<` left operand → trap `OVERFLOW` |
| `SUB.U64` | `i64.sub`; underflow iff left `<` right → trap `OVERFLOW` |
| `MUL.U64` | `i64.mul`; for right ≠ 0, overflow iff `result /u right != left` → trap `OVERFLOW` |
| `DIV.U64` | divisor 0 → trap `DIVISION_BY_ZERO`; else `i64.div_u` |
| `EQ.U64` | `i64.eq` → i32 |
| `LT.U64` | `i64.lt_u` → i32 |
| `LOOP.BOUND(bound)` first in a block | per-header `i64` counter incremented at state entry; `counter > bound` → trap `LOOP_BOUND` |
| `CALL(callee)` | load operands as locals, WASM `call` of the callee's function index, store the single `i64`/`i32` result; traps propagate as WASM traps (including the `trap` global value) |
| `BRANCH` / `COND_BRANCH` | parallel copy of block arguments, then dispatch |
| `RETURN` | `return` of the single value |
| `TRAP(code)` | store `code` into `trap`, `unreachable` |

## 4. Control-flow encoding

SSA values become WASM locals (parameters first, then defined values, then a
dispatch `pc` and one counter per bounded loop header). The whole CFG becomes
a `br_table` state machine inside a single `loop`/`block` nest:

* block arguments are copied in parallel by pushing all sources before popping
  them into the target locals in reverse order;
* each state ends by setting `pc` and branching back to the dispatch loop;
* an out-of-range `pc` branches to the outer exit and executes `unreachable`.

Every state whose block starts with `LOOP.BOUND` increments its counter on
entry, matching the interpreter's visit count (the header is entered
`n + 1` times for an `n`-iteration loop).

## 5. Guarantees and tests

* Emission is deterministic: the same verified module yields byte-identical
  WASM.
* Structural tests check the section order (`type, function, global, export,
  code`), and when Node.js is available the bytes are validated with
  `WebAssembly.validate` and executed under `WebAssembly.Instance`; results
  and trap codes are compared against `lbm-interpreter` for arithmetic,
  branches, division, add/sub/mul boundaries, bounded loops, internal calls
  (including a `LOOP_BOUND` trap raised inside a callee) and explicit trap
  codes.
* Without Node.js the differential test is skipped; the structural test and
  Rust-side pure-Rust section checks still run.
