# Capability values — 0.2 draft (non-normative prototype)

Status: **draft / non-normative**. This document describes the prototype in
`crates/lbm-capval` and the rules it exercises. It is not a specification, is
not accepted, and does not change LBM 0.1 modules, the 0.1 verifier, the 0.1
runtime or any pinned hash. ADR-030 records the motivation, findings and
promotion criteria.

Prototype identifiers: draft `0.2.0-draft`, prototype magic `LBM02PRT`,
prototype ABI `2`.

## 1. Scope of the prototype

In scope: in-module capability values that can be passed across functions,
returned, dropped, borrowed for host calls, statically derived into narrower
capabilities, and carried through structured `if`/`else` and bounded `loop`
blocks under the ownership rules of Section 3.1.

Out of scope: branch/loop result values (phi joins), loop-carried capability
state, `while`/data-dependent loops, `return` inside loop bodies, runtime-
created delegation tokens, cross-module capability passing (0.1 has no
linking model), memory or serialization interop for capability values, and
any change to 0.1.

## 2. Program model

A prototype module has:

* a capability grant table (`grants: Vec<CapabilityGrant>`, same fields as
  0.1 grants), every entry statically visible to the verifier;
* a module effect bound `declared_effects`;
* functions `f(params) -> returns effects E`, each with a structured body of
  statements; every path must end in `Return`.

Function index 0 is the entry and must be `run(u64) -> bytes`; it must not
mention capability types in its parameters or returns. A statement may call
only a function with a **greater** index than its own (no recursion, no
forward reference to earlier functions). Parameters occupy value ids
`0..params.len()`; later statements define fresh ids, and value ids are
unique across the whole function including nested blocks.

Statements:

| Statement | Meaning |
|-----------|---------|
| `const dst, literal` | unit / bool / u64 / bytes literal |
| `cap.ref dst, grant#` | own a capability value referring to a module grant |
| `cap.derive dst, parent, grant#` | consume `parent`, produce a derived capability value |
| `cap.call dst, cap, arg` | borrow `cap`, invoke the host with `arg: bytes`, produce `bytes` |
| `call dsts..., fn#, args...` | call a later function; capability arguments move |
| `drop value` | consume a capability value |
| `return values...` | return from the function; terminal |
| `if cond { then } else { else }` | run one branch; `cond` must be `bool` |
| `loop count { body }` | run `body` exactly `count` times (`0..=1024`) |

## 3. Types and ownership

Types: `unit`, `bool`, `u64`, `bytes`, and `cap<E>` where `E` is an effect
bitset (the static upper bound on effects the capability may exercise).

* **Affine use.** A capability value is created once. `cap.call` *borrows*
  it (it stays usable). Passing it as a call argument, `cap.derive`, `drop`
  and `return` *move* it; a moved value cannot be read, borrowed, moved or
  returned again (`CAP_USE_AFTER_MOVE`). A still-live capability may be
  implicitly discarded at `Return`.
* **Covariance.** `cap<A>` flows into a position declared `cap<D>` when
  `D` contains `A`. Plain types must match exactly. A capability never
  implicitly converts to `bytes`/`u64` and cannot be stored in byte strings,
  hashed or serialized; the prototype has no memory/bytes interop for it.
* **Effects.** `cap.call` on a value of type `cap<E>` contributes `E` to the
  enclosing function's effects, which must lie within the function's declared
  signature; callee effects must fit the caller's signature; function effects
  must fit the module bound; the module bound must fit the host policy.
* **Boundary.** Capability values cannot appear in the entry signature
  (`CAP_ESCAPES_MODULE`).

## 3.1 Control flow and ownership

Bodies are structured blocks; there is no phi or goto.

* **Lexical scope.** A value defined inside an `if` branch or a `loop` body
  is local to that block and is not visible after it (`VALUE_OUT_OF_SCOPE`).
* **Branch join.** Each branch of `if` is checked from the incoming path
  state. A branch that ends in `Return` diverges and is excluded from the
  join; if both branches return, the code after the `if` is unreachable and
  the function counts as returned. Otherwise, a capability that was live on
  entry is moved after the join if it was moved on **either** continuing
  branch (the other branch implicitly discards it, as affine capabilities
  may be discarded); it stays live only if neither branch moved it.
* **Loop invariance.** Every capability visible on entry to a `loop` is
  *frozen* for the body: `cap.call` may borrow it (each call is charged to
  its lineage-root pool as usual), but passing it to a call, deriving from
  it or dropping it is rejected with `CAP_MOVED_IN_LOOP`. Capabilities
  created inside the body are ordinary affine values local to each
  iteration; they may be moved within that iteration. Nested loops apply
  the same rule (values created in an outer loop body are frozen for an
  inner loop).
* **No early loop exit.** `Return` inside a loop body is rejected with
  `RETURN_IN_LOOP`; a loop always completes its static iteration count. A
  `Return` inside an `if` that is itself inside a loop is therefore also
  rejected.
* **Condition.** `if` requires a visible `bool` value (`CONDITION_TYPE`).
* **Limits.** Blocks nest up to 8 deep, each block holds at most 256
  statements and a `loop` count is at most 1024 (`LIMIT_EXCEEDED`). The
  interpreter charges one step per executed statement against a 100000-step
  run budget and fails closed with `STEP_LIMIT` when it is exhausted, so
  nested loops cannot run without bound.

These rules keep every `cap.call` statically known to be on a live handle.
They also prevent a loop from multiplying authority: borrowing an entry
capability repeatedly is bounded by its lineage-root pool, and re-creating
handles with `cap.ref` inside the body is pooled at the root exactly like
separate `cap.ref` statements.

## 4. Derivation

`cap.derive` consumes a parent value and produces a value bound by the child
grant. Rules, in order:

1. The parent type must be `cap<E_p>` and the child grant's required effect
   `E_c` must satisfy `E_p ⊇ E_c` (`CAP_EFFECT_BOUND` otherwise). A
   capability typed `cap<PURE>` therefore cannot derive an `FS_READ` grant.
2. If the parent's concrete grant is **known statically** (the parent was
   produced by `cap.ref`, or by a derivation that was itself anchored in one),
   the verifier also requires:
   * the parent grant has `delegation_policy` bit 0 set (`DELEGATION_ALLOWED`,
     `CAP_DERIVE_REQUIRES_DELEGATION`);
   * the child's `delegation_policy` is a subset of the parent's and the
     parent grant covers the child under `grant_covers` — capability id,
     resource, operation, scope, quota, expiry and revocation id
     (`CAP_DERIVE_WIDENS`).
   A derivation of a statically known parent is itself statically known.
3. If the parent arrives through a parameter or a call result, only the bound
   check in step 1 can run at verification time. The runtime re-checks the
   concrete parent grant against the child grant with the same lattice and
   delegation-bit rule, failing closed with `CAP_DERIVE_REQUIRES_DELEGATION`
   or `CAP_DERIVE_WIDENS` at run time.

Derivation does not exercise the capability; only `cap.call` does.

## 5. Runtime semantics

* A capability value is an unforgeable handle to `{leaf grant, remaining leaf
  quota, lineage-root grant}`. Handles are never exposed as data.
* Every `cap.ref` of a module grant creates a handle with the grant's quota
  and roots its lineage at that grant.
* A derived handle keeps the parent's root and starts with the child grant's
  own quota. Every call is charged to the **root's shared pool** (quota of
  the root grant, pooled across all handles rooted there) and to the handle's
  leaf remaining quota; the call is refused with `CAPABILITY_DENIED` when
  either is exhausted. Thus `cap.ref` twice or deriving cannot multiply the
  authority of a grant.
* Before every host invocation the interpreter classifies the leaf grant with
  the 0.1 `grant_state` rules: a timed grant is `CAPABILITY_EXPIRED` when
  `now >= expiry` or when the host supplies no clock; a non-empty
  `revocation_id` reported by the host is `CAPABILITY_REVOKED`. Charges are
  taken only after these checks.
* `OUTPUT_EMIT` invocations append their argument to the run's emitted bytes
  (same convention as 0.1); hosts return opaque bytes for the call result.

## 6. Diagnostics

Verifier (`stage=verify`):

| Code | Condition |
|------|-----------|
| `INVALID_MODULE` | no functions |
| `INVALID_ENTRY` | entry is not `run(u64) -> bytes` |
| `CAP_ESCAPES_MODULE` | entry parameter or return is a capability |
| `LIMIT_EXCEEDED` | prototype count/length bound exceeded |
| `MODULE_EFFECT_NOT_ALLOWED` | module effects exceed policy |
| `FUNCTION_EFFECT_NOT_DECLARED` | function effects exceed module bound |
| `UNSUPPORTED_OPERATION` | grant operation outside the supported vocabulary |
| `CAPABILITY_NOT_ALLOWED` | grant not covered by any host policy grant |
| `CAP_UNSUPPORTED_POLICY` | grant sets delegation-policy bits other than bit 0 |
| `INVALID_CAPABILITY_REFERENCE` | grant index absent from the table |
| `NOT_A_CAPABILITY` | drop/derive expects a capability value |
| `CAP_USE_AFTER_MOVE` | moved capability used again |
| `DUPLICATE_VALUE` | value id defined twice in one function |
| `USE_BEFORE_DEF` | value id used before definition |
| `CAP_DERIVE_REQUIRES_DELEGATION` | known parent grant lacks bit 0 |
| `CAP_DERIVE_WIDENS` | child not covered by known parent or policy bits widen |
| `CAP_EFFECT_BOUND` | capability bound incompatible at derive/call/return |
| `CAP_CALL_ON_NON_CAPABILITY` | `cap.call` handle is not a capability |
| `CAP_CALL_ARG_TYPE` | `cap.call` argument is not `bytes` |
| `CAP_EFFECT_MISSING` | `cap.call` bound exceeds function effects |
| `FUNCTION_NOT_FOUND` | call target index absent |
| `CALL_NOT_FORWARD` | call does not target a later function (recursion/back-call) |
| `CALL_ARITY` | argument count differs from callee parameters |
| `CALL_RETURN_ARITY` | bound result count differs from callee returns |
| `CALL_EFFECT_NOT_DECLARED` | callee effects exceed caller effects |
| `TYPE_MISMATCH` | argument type mismatch |
| `RETURN_ARITY` | returned value count differs from signature |
| `RETURN_TYPE_MISMATCH` | returned plain type differs from signature |
| `MISSING_RETURN` | some path reaches the end of the body without `Return` |
| `STATEMENT_AFTER_RETURN` | statements follow `Return` on a path |
| `CONDITION_TYPE` | `if` condition is not a `bool` |
| `VALUE_OUT_OF_SCOPE` | value defined in an inner block used after that block |
| `CAP_MOVED_IN_LOOP` | capability live on loop entry moved inside the body |
| `RETURN_IN_LOOP` | `Return` appears inside a loop body |

Runtime (`stage=run`, outcome `runtime-reject`): `CAPABILITY_EXPIRED`,
`CAPABILITY_REVOKED`, `CAPABILITY_DENIED`, `CAP_DERIVE_REQUIRES_DELEGATION`,
`CAP_DERIVE_WIDENS`, `STEP_LIMIT`, plus defensive `HOST_ERROR`, `CALL_DEPTH`,
`INVALID_RUNTIME_STATE`.

## 7. Prototype encoding

Little-endian, no padding, no alternative spellings; trailing bytes are
rejected. This encoding is **not** an LBM 0.1 module and has no relationship
to 0.1 `module_hash`.

Header (16 bytes): magic `LBM02PRT` (8), major `u16` = 0, minor `u16` = 2,
patch `u16` = 0, abi `u16` = 2.

Body, in order:

1. `declared_effects: u64`
2. `grant_count: u32`, then per grant: `capability_id`, `resource_id`,
   `operation`, `scope` (each `u32` length + UTF-8), `quota: u64`,
   `expiry: u64`, `delegation_policy: u8`, `revocation_id`
3. `function_count: u32`, then per function: `name`, `effects: u64`,
   `param_count: u32` + types, `return_count: u32` + types,
   `stmt_count: u32` + statements

Type tags: `0` unit, `1` bool, `2` u64, `3` bytes, `4` cap + `effects: u64`.
Effect words with bits outside the defined set fail decoding.

Statement tags: `0` const (`dst: u32`, literal tag: `0` unit, `1` bool + `0|1`,
`2` u64, `3` bytes as `u32` len + bytes); `1` cap.ref (`dst`, `grant`);
`2` cap.derive (`dst`, `parent`, `grant`); `3` cap.call (`dst`, `cap`, `arg`);
`4` call (`dst_count` + ids, `function`, `arg_count` + ids); `5` drop (`value`);
`6` return (`count` + ids); `7` if (`cond`, then block, else block); `8` loop
(`count`, body block). A block is `stmt_count: u32` followed by that many
statements; blocks nest up to the depth limit, enforced by the decoder.

Limits: 64 grants, 64 functions, 256 values per list/function, 256 statements
per block, 8 nested block levels, loop count at most 1024, 1024-byte strings,
4096-byte literals. Decoder codes: `BAD_MAGIC`, `UNSUPPORTED_VERSION`,
`TRUNCATED`, `TRAILING_BYTES`, `UNKNOWN_TAG`, `UNKNOWN_EFFECT_BITS`,
`LIMIT_EXCEEDED`, `MALFORMED_UTF8`, `MALFORMED`. `proto_hash` is SHA-256 over
the encoded bytes (prototype-local).

## 8. Open questions for a real 0.2

* **Control flow beyond the restricted prototype.** The prototype ships
  explicit rules for `if`/`else` joins and capability-invariant bounded
  loops (Section 3.1). Still open: branch/loop result values (phi joins),
  loop-carried capability state, early `Return` or `break` from loops,
  `while`/data-dependent loops, and whether loop invariance should be
  replaced by a region or borrow discipline.
* **Derivation from parameters.** Keep runtime-checked narrowing, or restrict
  `derive` to statically known references for an all-static story. The
  prototype implements runtime checking so the trade-off can be measured.
* **Delegation bit semantics.** Whether `DELEGATION_ALLOWED` should gate
  in-module derivation at all or only cross-principal tokens.
* **Memory and data interop.** Guaranteeing capabilities are never
  serializable, comparable or storable in byte memory once a memory model
  exists.
* **Quota inheritance.** Root-pool plus leaf quota works in the prototype;
  a 0.2 needs to define interaction with module-level `capability_call_limit`
  and host policies.
* **Error semantics.** Runtime derivation widening currently traps; a 0.2
  could require provable non-widening or offer checked failure values.
* **Cross-module.** A component/link model, symbol pinning, per-module quotas
  and cross-module capability passing are separate 0.2 work (see ADR-030).
* **Migration and codec.** Real 0.2 requires TLV/section integration, format
  version negotiation, fixture/vector regeneration and a compatibility plan.

## 9. Reproduce

```sh
cargo run -q -p lbm-capval -- --root . campaign --check   # drift gate on committed report
cargo run -q -p lbm-capval -- --root . campaign --json    # full 60-case report
cargo run -q -p lbm-capval -- --root . demo               # flagship accepted module
```
