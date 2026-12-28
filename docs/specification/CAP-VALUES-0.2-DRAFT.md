# Capability values — 0.2 draft (non-normative prototype)

Status: **draft / non-normative**. This document describes the prototype in
`crates/lbm-capval` and the rules it exercises. It is not a specification, is
not accepted, and does not change LBM 0.1 modules, the 0.1 verifier, the 0.1
runtime or any pinned hash. ADR-030 records the motivation, findings and
promotion criteria.

Prototype identifiers: draft `0.2.0-draft`, module magic `LBM02PRT`, component
magic `LBM02LNK`, prototype ABI `6`.

## 1. Scope of the prototype

In scope: in-module capability values that can be passed across functions,
returned, dropped, borrowed for host calls, statically derived into narrower
capabilities, and carried through structured `if`/`else` and bounded `loop`
blocks under the ownership rules of Section 3.1; **branch result bindings**,
where an `if` declares fresh result values, each continuing branch ends in
`yield`, and plain result types must match while capability results join to the
union of their effect bounds; **loop-carried values**, where a bounded `loop`
declares `(init, binding, result)` bindings and each iteration hands the next
iteration's state on with a trailing `continue` and may exit early with
`break`, so capability state can be threaded through iterations without phi
nodes; plus **cross-module components**,
where a module imports exported functions of modules pinned by content hash,
passes capability values across the boundary, derives from a capability it
received, and returns capabilities it issued, all under one linked verification
and one root-pooled quota ledger.

Out of scope: loop result values that are not declared as carried bindings,
`while` loops (bounded loops with `break` cover data-dependent early exit),
early `return` inside loop bodies,
runtime-created delegation tokens, package/version resolution beyond pinned
prototype hashes, dynamic loading or ABI negotiation, memory or serialization
interop for capability values, and any change to 0.1.

## 2. Program model

A prototype module has:

* a capability grant table (`grants: Vec<CapabilityGrant>`, same fields as
  0.1 grants), every entry statically visible to the verifier;
* an import table (`imports`): each import pins a target module's
  `proto_hash` and the name of one exported function of that module;
* an export list (`exports`): indices of the module's functions that may be
  imported by other modules;
* a module effect bound `declared_effects`;
* functions `f(params) -> returns effects E`, each with a structured body of
  statements; every path must end in `Return`.

Function names are unique inside a module (`DUPLICATE_FUNCTION`); export
entries must be in range and unique (`INVALID_EXPORT`). Function index 0 is
the entry and must be `run(u64) -> bytes`; it must not mention capability types
in its parameters or returns. A statement may call only a function with a
**greater** index than its own (no recursion, no forward reference to earlier
functions). Parameters occupy value ids `0..params.len()`; later statements
define fresh ids, and value ids are unique across the whole function including
nested blocks.

Statements:

| Statement | Meaning |
|-----------|---------|
| `const dst, literal` | unit / bool / u64 / bytes literal |
| `cap.ref dst, grant#` | own a capability value referring to a module grant |
| `cap.derive dst, parent, grant#` | consume `parent`, produce a derived capability value |
| `cap.call dst, cap, arg` | borrow `cap`, invoke the host with `arg: bytes`, produce `bytes` |
| `call dsts..., fn#, args...` | call a later function; capability arguments move |
| `call.import dsts..., import#, args...` | call an exported function of another module through an import; capability arguments move |
| `drop value` | consume a capability value |
| `return values...` | return from the function; terminal |
| `if cond { then } else { else }` | run one branch; `cond` must be `bool` |
| `if cond -> results... { then; yield values... } else { else; yield values... }` | run one branch and bind its yielded values to the fresh `results` after the join; a branch ending in `return` diverges instead of yielding |
| `loop count { body }` | capability-invariant loop: run `body` exactly `count` times (`0..=1024`) |
| `loop count carrying (init => binding -> result, ...) { body; continue values... }` | carried loop: move `init` values into the loop, rebind them to `binding` each iteration, and bind the final continued (or break) values to `result` |
| `continue values...` | hand the next iteration's carried values on (or the loop result on the last iteration); only as the final top-level statement of a carried loop body |
| `break values...` | exit the innermost loop early; in a carried loop the values become the loop `result` bindings (same slots as `continue`), in an invariant loop no values are passed; must terminate its block |
| `yield values...` | hand a branch's result values to the enclosing `if`; only as the final top-level statement of a branch of an `if` that declares result bindings |

## 3. Types and ownership

Types: `unit`, `bool`, `u64`, `bytes`, and `cap<E>` where `E` is an effect
bitset (the static upper bound on effects the capability may exercise).

* **Affine use.** A capability value is created once. `cap.call` *borrows*
  it (it stays usable). Passing it as a call argument (internal or imported),
  `cap.derive`, `drop` and `return` *move* it; a moved value cannot be read,
  borrowed, moved or returned again (`CAP_USE_AFTER_MOVE`). A still-live
  capability may be implicitly discarded at `Return`.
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

### 3.1 Control flow and ownership

Bodies are structured blocks; there is no general phi node or goto. Values
join at structured branch result bindings (`yield`), loop-carried bindings
(`continue`) and early loop exits (`break`).

* **Lexical scope.** A value defined inside an `if` branch or a `loop` body
  is local to that block and is not visible after it (`VALUE_OUT_OF_SCOPE`).
* **Branch join.** Each branch of `if` is checked from the incoming path
  state. A branch that ends in `Return` diverges and is excluded from the
  join; if both branches return, the code after the `if` is unreachable and
  the function counts as returned. Otherwise, a capability that was live on
  entry is moved after the join if it was moved on **either** continuing
  branch (the other branch implicitly discards it, as affine capabilities
  may be discarded); it stays live only if neither branch moved it.
* **Branch result values.** An `if` may declare fresh result bindings
  (`results`). Every continuing branch must end with exactly one top-level
  `yield` (`YIELD_REQUIRED`; a `yield` anywhere else, or in an `if` without
  declared results, is `YIELD_MISPLACED`), and its value count must match the
  declared bindings (`YIELD_ARITY`). A branch that ends in `Return` diverges
  and contributes no result; the other continuing branch supplies the result
  types. Across two continuing branches plain types must match exactly
  (`TYPE_MISMATCH`), while capability results join to the **union** of their
  effect bounds (`cap<A>` and `cap<B>` join to `cap<A ∪ B>`), the least upper
  bound sound for later calls. Yielding a capability moves it out of the
  branch: the value cannot be used again in that branch
  (`CAP_USE_AFTER_MOVE`), the same frozen-capability rule as `continue`
  applies inside loops (`CAP_MOVED_IN_LOOP`), and a capability live on entry
  to the `if` that is moved on either continuing branch (including by being
  yielded) is consumed at the join. If both branches return, the code after
  the `if` is unreachable and the result bindings are not defined.
* **Loop invariance.** Every capability visible on entry to a `loop` is
  *frozen* for the body: `cap.call` may borrow it (each call is charged to
  its lineage-root pool as usual), but passing it to a call, importing it as
  an argument, deriving from it or dropping it is rejected with
  `CAP_MOVED_IN_LOOP`. Capabilities created inside the body are ordinary
  affine values local to each iteration; they may be moved within that
  iteration. Nested loops apply the same rule (values created in an outer
  loop body are frozen for an inner loop), except for capabilities a loop
  explicitly carries.
* **Loop-carried values.** A `loop` may declare carried bindings
  `(init, binding, result)`; when it does, its body must end with exactly one
  top-level `continue` or `break` (`CONTINUE_REQUIRED`; a `continue` anywhere
  else, or in a loop without carried bindings, is `CONTINUE_MISPLACED`). A
  capability `init` is moved into the loop, so it is consumed on the outer
  path and cannot be borrowed or moved by the body. At the top of every
  iteration the current carried values are bound to the `binding` ids, which
  are fresh values owned by that iteration; the final `continue` in the body
  determines the next iteration's values (its values must match the carried
  types in order, with capability covariance, or `CONTINUE_ARITY` /
  `TYPE_MISMATCH` / `CAP_EFFECT_BOUND`). A carried capability slot's declared
  bound is the **cross-iteration upper bound**: `continue` or `break` may
  supply a narrower bound (`E' ⊆ E`), never a wider one, so carried bounds are
  monotone non-increasing (ADR-033 D4). Passing a capability to `continue`
  moves it out of the iteration; a frozen entry capability cannot be passed
  (`CAP_MOVED_IN_LOOP`) and a value already moved cannot be passed
  (`CAP_USE_AFTER_MOVE`). After `count` iterations the last continued values,
  or the initial values when `count` is zero, are bound to `result` and are
  visible after the loop; a carried capability that is not continued is
  dropped with its iteration. Carried data values are copied, not consumed.
  Carrying a capability created inside an enclosing loop body is allowed; the
  enclosing loop's own rules still apply to everything else. A loop that
  declares no carried bindings keeps the invariant rule above.
* **Early loop exit with `break`.** A `break` exits the innermost enclosing
  loop early and must terminate its block: it is allowed as the final
  top-level statement of a loop body or of an `if` branch inside it. A
  `break` outside any loop is `BREAK_MISPLACED`, and a statement following a
  `break` in the same block is `STATEMENT_AFTER_BREAK`. In a carried loop
  `break` passes exactly as many values as the carried bindings
  (`BREAK_ARITY`) and each must fit the carried type under the same rules as
  `continue` (`TYPE_MISMATCH`, `CAP_EFFECT_BOUND`); passing a capability moves
  it out of the iteration and obeys the frozen-entry rule
  (`CAP_MOVED_IN_LOOP`, `CAP_USE_AFTER_MOVE`). The break values become the
  loop's `result` bindings in that iteration; a carried loop with zero count
  still yields the initial values. In an invariant loop `break` takes no
  values and simply ends the loop. Because booleans can be carried, a loop
  that continues `true` and breaks when the carried boolean becomes `true`
  expresses data-dependent early exit while the static count remains the
  bound. A branch ending in `break` diverges like a branch ending in `Return`:
  it is excluded from the `if` join and supplies no yielded result.
* **Early `Return` from loops.** `Return` is allowed as a terminator inside a
  loop body or an `if` nested in a loop (ADR-033 D2). It exits the enclosing
  function immediately with the same arity, covariance and capability-move
  rules as a top-level `Return`, without executing further iterations or
  binding the loop's result values. A capability frozen on entry to any
  enclosing loop cannot be moved out by `Return` (`CAP_MOVED_IN_LOOP`); a
  capability created in the body or obtained through a carried binding is an
  ordinary affine value and may be returned. A `break` still exits only the
  innermost loop.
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
   produced by `cap.ref`, or by a derivation that was itself anchored in one,
   in the module that executes the `cap.derive`), the verifier also requires:
   * the parent grant has `delegation_policy` bit 0 set (`DELEGATION_ALLOWED`,
     `CAP_DERIVE_REQUIRES_DELEGATION`);
   * the child's `delegation_policy` is a subset of the parent's and the
     parent grant covers the child under `grant_covers` — capability id,
     resource, operation, scope, quota, expiry and revocation id
     (`CAP_DERIVE_WIDENS`).
   A derivation of a statically known parent is itself statically known.
3. If the parent arrives through a parameter (including a capability received
   across a module boundary) or a call result, only the bound check in step 1
   can run at verification time. The runtime re-checks the concrete parent
   grant against the child grant with the same lattice and delegation-bit
   rule, failing closed with `CAP_DERIVE_REQUIRES_DELEGATION` or
   `CAP_DERIVE_WIDENS` at run time.

Derivation does not exercise the capability; only `cap.call` does.

## 5. Runtime semantics

* A capability value is an unforgeable handle to `{defining module, leaf
  grant, remaining leaf quota, lineage-root module and grant}`. Handles are
  never exposed as data.
* Every `cap.ref` of a module grant creates a handle rooted at that grant.
  The leaf grant is always read from the **defining module's** grant table,
  even when the handle is borrowed or passed in another module.
* A derived handle keeps the parent's root and starts with the child grant's
  own quota. Every call is charged to the **root's shared pool** (quota of
  the root grant, pooled across all handles rooted there, regardless of which
  module executes the call) and to the handle's leaf remaining quota; the
  call is refused with `CAPABILITY_DENIED` when either is exhausted. Thus
  `cap.ref` twice, deriving, or handing a capability to another module cannot
  multiply the authority of a grant.
* Before every host invocation the interpreter classifies the leaf grant with
  the 0.1 `grant_state` rules: a timed grant is `CAPABILITY_EXPIRED` when
  `now >= expiry` or when the host supplies no clock; a non-empty
  `revocation_id` reported by the host is `CAPABILITY_REVOKED`. Charges are
  taken only after these checks.
* `OUTPUT_EMIT` invocations append their argument to the run's emitted bytes
  (same convention as 0.1); hosts return opaque bytes for the call result.
* A module that declares imports cannot be executed alone: the single-module
  entry fails closed with `IMPORT_NOT_RESOLVED`. Linked components are
  executed from entry function 0 of the root module; the call depth
  (`MAX_CALL_DEPTH = 8`) and step budget (`MAX_STEPS`) are shared by the whole
  run.

## 6. Cross-module components

A component is a root module plus the transitive closure of modules its
imports pin, in canonical link order: root first, then depth-first in import
table order.

* **Pins.** An import names `(proto_hash, exported function)`, where
  `proto_hash` is SHA-256 over the canonical module encoding. The linker
  resolves the import only against the module whose hash equals the pin, and
  only if that module lists the function in its export list. Missing module,
  missing function and non-exported function fail closed with
  `IMPORT_MODULE_MISSING`, `IMPORT_FUNCTION_MISSING` and `IMPORT_NOT_EXPORTED`.
  Supplying a modified module changes its hash and therefore cannot satisfy a
  pin.
* **Acyclic by construction.** A cycle would require a module encoding to
  contain the SHA-256 hash of a module that contains its own hash, i.e. a hash
  fixed point. The linker still detects cycles defensively and rejects them
  with `IMPORT_CYCLE`; two different encodings claiming one hash are rejected
  with `HASH_COLLISION`.
* **Transitive verification.** The linker verifies **every reachable module**
  with its import signatures resolved from the pinned targets (the target's
  declared parameter types, return types and effects). A dependency that
  fails verification fails the link, attributed to the dependency's hash.
  Modules supplied to the linker but not reachable from the root are ignored.
* **Effects across boundaries.** An imported call is checked like an internal
  call against the resolved signature: argument count and types, `cap<E>`
  bounds, affine moves on capability arguments, result arity, and
  `callee effects ⊆ caller effects` (`CALL_EFFECT_NOT_DECLARED`). Combined
  with the per-module checks, the root's declared effects bound every module
  reachable from it.
* **Capability values across modules.** Handles keep their defining module
  (Section 5). A caller may pass a handle to an imported function: the
  provider may borrow it, derive a narrower grant using its own grant table
  (runtime-checked against the caller's concrete grant), or return it to the
  caller. A provider may also create a handle from its own grants and return
  it; the caller then borrows it through `cap.call` while its leaf grant and
  root pool remain in the provider. In every direction, attenuation, expiry,
  revocation and quotas stay anchored where the grant was defined.
* **Import interface limits.** `MAX_IMPORTS = 64` per module,
  `MAX_COMPONENT_MODULES = 16` per component, and imports nest no deeper than
  the call-depth limit at run time.
* **Link diagnostics.** Structural failures (`IMPORT_MODULE_MISSING`,
  `IMPORT_FUNCTION_MISSING`, `IMPORT_NOT_EXPORTED`, `IMPORT_CYCLE`,
  `HASH_COLLISION`) are reported before module verification diagnostics; all
  module verifier diagnostics are reported with the offending module's hash.

## 7. Diagnostics

The same catalog is exported machine-readably as `lbm-capval-diagnostics/1`
in `tests/capval/diagnostics.json` (generated by `lbm-capval campaign --out`,
drift-checked by `--check`). Each entry carries the code, the pipeline layers
that may report it (`verify`, `link`, `run`, `codec`, in that order) and the
one-line condition; the specification text and the export are checked against
each other. `OK` is a report success marker and is not a diagnostic.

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
| `DUPLICATE_FUNCTION` | two functions in one module share a name |
| `INVALID_EXPORT` | export index out of range or exported twice |
| `INVALID_IMPORT_REFERENCE` | `call.import` index absent from the import table |
| `IMPORT_NOT_RESOLVED` | declared import has no resolved target signature |
| `NOT_A_CAPABILITY` | drop/derive expects a capability value |
| `CAP_USE_AFTER_MOVE` | moved capability used again |
| `DUPLICATE_VALUE` | value id defined twice in one function |
| `USE_BEFORE_DEF` | value id used before definition |
| `CAP_DERIVE_REQUIRES_DELEGATION` | known parent grant lacks bit 0 |
| `CAP_DERIVE_WIDENS` | child not covered by known parent or policy bits widen |
| `CAP_EFFECT_BOUND` | capability bound incompatible at derive/call/import/return |
| `CAP_CALL_ON_NON_CAPABILITY` | `cap.call` handle is not a capability |
| `CAP_CALL_ARG_TYPE` | `cap.call` argument is not `bytes` |
| `CAP_EFFECT_MISSING` | `cap.call` bound exceeds function effects |
| `FUNCTION_NOT_FOUND` | call target index absent |
| `CALL_NOT_FORWARD` | internal call does not target a later function (recursion/back-call) |
| `CALL_ARITY` | argument count differs from callee parameters |
| `CALL_RETURN_ARITY` | bound result count differs from callee returns |
| `CALL_EFFECT_NOT_DECLARED` | callee (or imported) effects exceed caller effects |
| `TYPE_MISMATCH` | argument type mismatch |
| `RETURN_ARITY` | returned value count differs from signature |
| `RETURN_TYPE_MISMATCH` | returned plain type differs from signature |
| `MISSING_RETURN` | some path reaches the end of the body without `Return` |
| `STATEMENT_AFTER_RETURN` | statements follow `Return` on a path |
| `CONDITION_TYPE` | `if` condition is not a `bool` |
| `VALUE_OUT_OF_SCOPE` | value defined in an inner block used after that block |
| `CAP_MOVED_IN_LOOP` | capability live on loop entry moved inside the body, passed to `continue`/`break`, yielded by an `if` result or returned by an early `Return` |
| `CONTINUE_REQUIRED` | a loop declares carried bindings but its body does not end in a top-level `continue` or `break` |
| `CONTINUE_MISPLACED` | `continue` appears outside the final top-level slot of a carried loop body |
| `CONTINUE_ARITY` | `continue` passes a different number of values than the loop declares carried bindings |
| `YIELD_REQUIRED` | an `if` declares result bindings but a continuing branch does not end in `yield` |
| `YIELD_MISPLACED` | `yield` appears outside the final top-level slot of a branch of an `if` with result bindings |
| `YIELD_ARITY` | `yield` passes a different number of values than the `if` declares result bindings |
| `BREAK_MISPLACED` | `break` appears outside a loop body |
| `BREAK_ARITY` | `break` passes a different number of values than the loop declares carried bindings (invariant loops expect none) |
| `STATEMENT_AFTER_BREAK` | a statement follows a `break` in the same block |

Linker (`stage=link`, reported before verifier diagnostics):

| Code | Condition |
|------|-----------|
| `IMPORT_MODULE_MISSING` | pinned module hash not supplied (or root absent) |
| `IMPORT_FUNCTION_MISSING` | pinned module does not define the imported name |
| `IMPORT_NOT_EXPORTED` | pinned module defines the name but does not export it |
| `IMPORT_CYCLE` | import graph contains a cycle (defensive; infeasible by hash pinning) |
| `HASH_COLLISION` | two different modules encode to the same prototype hash |

Runtime (`stage=run`, outcome `runtime-reject`): `CAPABILITY_EXPIRED`,
`CAPABILITY_REVOKED`, `CAPABILITY_DENIED`, `CAP_DERIVE_REQUIRES_DELEGATION`,
`CAP_DERIVE_WIDENS`, `STEP_LIMIT`, `IMPORT_NOT_RESOLVED`, plus defensive
`HOST_ERROR`, `CALL_DEPTH`, `INVALID_RUNTIME_STATE`.

## 8. Prototype encoding

Little-endian, no padding, no alternative spellings; trailing bytes are
rejected. This encoding is **not** an LBM 0.1 module and has no relationship
to 0.1 `module_hash`.

Module header (16 bytes): magic `LBM02PRT` (8), major `u16` = 0, minor `u16` =
2, patch `u16` = 0, abi `u16` = 6.

Module body, in order:

1. `declared_effects: u64`
2. `grant_count: u32`, then per grant: `capability_id`, `resource_id`,
   `operation`, `scope` (each `u32` length + UTF-8), `quota: u64`,
   `expiry: u64`, `delegation_policy: u8`, `revocation_id`
3. `import_count: u32`, then per import: `module_hash: [u8; 32]`,
   `function` (length-prefixed UTF-8)
4. `export_count: u32`, then per export: function index `u32`
5. `function_count: u32`, then per function: `name`, `effects: u64`,
   `param_count: u32` + types, `return_count: u32` + types,
   `stmt_count: u32` + statements

Type tags: `0` unit, `1` bool, `2` u64, `3` bytes, `4` cap + `effects: u64`.
Effect words with bits outside the defined set fail decoding.

Statement tags: `0` const (`dst: u32`, literal tag: `0` unit, `1` bool + `0|1`,
`2` u64, `3` bytes as `u32` len + bytes); `1` cap.ref (`dst`, `grant`);
`2` cap.derive (`dst`, `parent`, `grant`); `3` cap.call (`dst`, `cap`, `arg`);
`4` call (`dst_count` + ids, `function`, `arg_count` + ids); `5` drop
(`value`); `6` return (`count` + ids); `7` if (`cond`, `result_count` + ids,
then block, else block); `8` loop (`count`, `carry_count` + per carry `(init,
binding, result)` each `u32`, body block); `9` call.import (`dst_count` + ids,
`import`, `arg_count` + ids); `10` continue (`count` + ids); `11` yield
(`count` + ids); `12` break (`count` + ids). A block is `stmt_count: u32`
followed by that many statements; blocks nest up to the depth limit, enforced
by the decoder.

Component container: 16-byte header with magic `LBM02LNK` and the same
version/ABI fields, then `root_hash: [u8; 32]`, `module_count: u32`, and per
module `module_len: u32` + that many canonical module bytes. Modules must be
listed in canonical link order (root first, depth-first in import order),
every module section must re-encode to the exact bytes read, every import must
resolve inside the listed modules, and the root hash must name the first
module; otherwise decoding fails with `MALFORMED`. Trailing bytes are
rejected. The component hash is SHA-256 over the encoded component
(prototype-local).

Limits: 64 grants, 64 imports, 64 functions/exports, 16 modules per component,
256 values per list/function, 256 statements per block, 8 nested block levels,
loop count at most 1024, at most 256 carried bindings per loop, 1024-byte
strings, 4096-byte literals. Decoder codes:
`BAD_MAGIC`, `UNSUPPORTED_VERSION`, `TRUNCATED`, `TRAILING_BYTES`,
`UNKNOWN_TAG`, `UNKNOWN_EFFECT_BITS`, `LIMIT_EXCEEDED`, `MALFORMED_UTF8`,
`MALFORMED`. `proto_hash` is SHA-256 over the encoded module bytes
(prototype-local).

## 9. Campaign evidence

The committed reports are produced by `lbm-capval campaign` and checked for
drift by `--check`:

* **Module campaign** (`tests/capval/report.json`, schema
  `lbm-capval-report/1`): 100 cases (23 accepted, 11 runtime-rejected, 66
  verify-rejected), 23 pinned accepted fixtures and 14 corrupted module
  encodings (including import-count, loop-count, carry-count, if-result-count,
  break-count and nested-flow limits).
* **Component campaign** (`tests/capval/components.json`, schema
  `lbm-capval-components/1`): 21 cases (4 accepted, 5 runtime-rejected, 12
  rejected: 9 module-verification and 3 link-stage), 4 pinned accepted
  components and 8 corrupted component encodings (magic, version,
  truncation, trailing bytes, unknown root hash, empty component, module-count
  limit, nested module magic).
* **Diagnostic catalog** (`tests/capval/diagnostics.json`, schema
  `lbm-capval-diagnostics/1`): all 66 diagnostic codes with their reporting
  layers (`verify`, `link`, `run`, `codec`) and one-line conditions, derived
  from the single declaration table in `lbm-capval::codes`. Every code in the
  two campaign reports is cataloged for the stage that produced it, every
  cataloged code appears in this specification, and section 7 cites no
  uncataloged code.

All three artifacts are regenerated by the same command and checked together,
so the 100-case report, the 21-case component campaign and the catalog cannot
drift independently from each other or from the specification. Their shapes
are also validated by `lbm-schema` against JSON Schemas in `tests/schemas/`
(`docs/guide/JSON-SCHEMA.md`); the prototype stays outside the 0.1 golden
vector corpus.
* **Prototype fuzzing.** `lbm-capval fuzz` runs a deterministic xorshift64*
  campaign over mutated canonical module and component encodings, asserting
  panic freedom, exact canonical re-encoding, hash agreement and deterministic
  execution; cataloged runtime rejections are allowed, defensive
  `INVALID_RUNTIME_STATE` is not. The `capval_codec` cargo-fuzz target shares
  the same `check_input` invariants with 20 generated seeds
  (`fuzz/corpus/capval_codec/`), and `scripts/fuzz-targets.sh` runs it in the
  smoke suite. This is a non-normative prototype check, not part of the 72-hour
  0.1 TCB release gate (ADR-023).

## 10. Semantic decisions for a real 0.2 (ADR-033)

ADR-033 decides the semantic questions that were previously open here. The
prototype implements these decisions so that a future normative 0.2 starts
from a stated baseline rather than from incidental prototype behaviour.

| ID | Question | Decision | Prototype status |
|----|----------|----------|------------------|
| D1 | General phi joins or region/borrow discipline? | **Reject both.** Keep structured blocks with explicit `if` result bindings and fixed `(init, binding, result)` carry tuples (Section 3.1). | Implemented |
| D2 | Early `Return` from loops? | **Accept.** Allowed as a block terminator; a capability frozen on entry to any enclosing loop cannot be returned (`CAP_MOVED_IN_LOOP`). | Implemented in this batch (`loop_early_return`, `loop_early_return_in_branch`, `loop_return_moves_frozen_capability`) |
| D3 | Separate `while` statement? | **Reject.** A carried `bool` plus `break` expresses data-dependent exit without duplicating loop verification or termination arguments. | Covered by `loop_carried_break` |
| D4 | Carried capability effect bound varying across iterations? | **Monotone non-increasing only.** A carry slot's bound is the cross-iteration upper bound: narrowing is allowed, widening is `CAP_EFFECT_BOUND`. | Implemented in this batch (`carried_capability_narrows`, `carried_capability_widens`) |
| D5 | Refine branch capability joins below the union? | **Reject.** Keep union (least upper bound) for sound, path-insensitive effect checks. | Implemented (`if_result_capability_union`) |
| D6 | `derive` from parameters; `DELEGATION_ALLOWED` scope? | **Keep fail-closed runtime fallback** for unknown parent provenance; `DELEGATION_ALLOWED` (bit 0) gates both in-module and cross-module derivation uniformly. | Implemented (runtime derivation cases and component derivation cases) |
| D7 | Capability serialisability/comparability in a memory model? | **Forbidden invariant.** No capability-to-bytes conversion, byte-memory storage, comparison or capability branch condition; `Constant`, `CONDITION_TYPE`, `CAP_CALL_ARG_TYPE` and `CAP_ESCAPES_MODULE` enforce it today. | Structurally enforced; memory model deferred |
| D8 | Quota inheritance vs `capability_call_limit`? | **Lineage-root shared pool + leaf quota**, with module `capability_call_limit` as an additional upper bound (`min`), never a per-hop double charge. | Root/leaf pools implemented; module cap deferred with memory/format revision |
| D9 | Derivation widening: trap or checked failure value? | **Trap.** Reject checked `result<cap<E>, error>` in 0.2 to keep capability joins free of error propagation. | Implemented (`CAP_DERIVE_WIDENS`, `CAP_DERIVE_REQUIRES_DELEGATION`) |
| D10 | Cross-module beyond pinned hashes? | **Exact `(proto_hash, export name)` pins with exact signature matching**; a new hash expresses a new interface, no implicit bound variance or ABI negotiation. | Implemented (21-case component campaign) |
| D11 | Migration and codec? | **New magic, explicit version/ABI, TLV/section integration, regenerated vectors; no online 0.1 → 0.2 conversion or dual-version 0.1 parser.** | Prototype magics/ABI and non-normative artifacts demonstrate the boundary |

**Still open (non-semantic, separate ADRs):** package-level symbol resolution,
optional/feature-gated imports, a principal identity for cross-principal
delegation, concrete memory/byte-array semantics (D7 constrains it but does
not define it), TLV forward compatibility in a future minor version, and
demand evidence plus the full normative 0.2 specification and migration plan.

## 11. Reproduce

```sh
cargo run -q -p lbm-capval -- --root . campaign --check   # drift gate on the three committed artifacts
cargo run -q -p lbm-capval -- --root . campaign --json    # full 100-case report + 21-case component report + catalog
cargo run -q -p lbm-capval -- --root . demo               # flagship accepted module and component
cargo run -q -p lbm-capval -- fuzz --iterations 20000      # deterministic prototype byte-boundary fuzz
cargo run -q -p lbm-schema -- --root .                     # JSON Schema shape gate
```
