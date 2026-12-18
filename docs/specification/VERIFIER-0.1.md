# Verifier 0.1

Status: frozen for 0.1.0 · Implemented by `lbm-verifier` (checks in
`crates/lbm-verifier/src/checks.rs`).

The verifier is the trust boundary. It takes a `CanonicalModule` plus a
`VerifyPolicy` and re-derives every fact from scratch. It never trusts evidence
shipped in the module, and it never returns a bare boolean: on rejection the
caller receives a `VerificationReport` with structured diagnostics that point at
function / block / instruction / opcode.

## 1. API

```rust
pub fn verify(
    module: &CanonicalModule,
    policy: &VerifyPolicy,
) -> Result<VerifiedModule, VerificationError>;
```

`VerifiedModule` has private fields and a `pub(crate)` constructor: it cannot be
forged outside `lbm-verifier`. It binds the module, the report and the policy
hash. `VerifyPolicy::hash()` is a stable hash over the policy content.

## 2. Policy

```rust
pub struct VerifyPolicy {
    pub allowed_effects: EffectSet,
    pub allowed_capabilities: Vec<CapabilityGrant>,
    pub max_fuel: u64,
    pub max_memory: u64,
}
```

Default policy: no effects, no capabilities, `max_fuel = 1_000_000`,
`max_memory = 1 MiB` — deny by default.

## 3. Check families

Each family is a separate pass; all six always run so a rejected module gets a
complete diagnostic list. The report exposes one boolean per family.

### 3.1 Syntax (`syntax`)

* stored module hash equals `ModuleHash(bytes)`;
* version supported (0.1.x), ABI version matches, schema hash matches;
* required sections present (`INTENT, TYPE, GRAPH, EFFECT, CAP`);
* the module contains at least one function.

### 3.2 Types (`types`)

* type table has no dangling references;
* signature type ids exist;
* block arguments and results have derivable kinds;
* operands: count and operand class match the registry;
* immediate shape matches the registry's `ImmediateKind`;
* result presence matches the opcode's output presence;
* `CALL` is typed from its target instead of the registry placeholder: the
  immediate must name an existing function returning exactly one value
  (`INVALID_CALL` for an undefined target, an id that does not fit `u32`, or
  a callee with a different return arity); operand count and kinds must match
  the callee's parameters; a result is mandatory and takes the callee's return
  kind;
* entry block arguments match signature parameters exactly;
* branch arguments match target block arguments (count and kind);
* `COND_BRANCH` condition is `bool`; `RETURN` arity/kinds match the signature.

### 3.3 Control flow and SSA (`control_flow_ssa`)

* block ids unique, entry block exists;
* every SSA value is defined at most once;
* branch targets exist;
* `LOOP.BOUND` declarations: in every block at most one `LOOP.BOUND`, and if
  present it must be the first instruction with a non-zero `u64` immediate
  (`INVALID_LOOP_BOUND`);
* back edge found during DFS ⇒ legal only when the target block starts with a
  valid `LOOP.BOUND`; otherwise `UNBOUNDED_LOOP`;
* every block is reachable from entry (`UNREACHABLE_BLOCK`);
* dominance: operands must be defined earlier in the same block, or in a block
  that dominates the use; block arguments are available in their own block;
  terminator uses are checked at the end-of-block position;
* duplicate function ids are rejected;
* the `CALL` graph is acyclic: a call edge that closes a cycle is rejected
  with `RECURSIVE_CALL`.

### 3.4 Effects (`effects`)

* `module.effects.declared ⊆ policy.allowed_effects`;
* for every instruction, `instruction_effect ⊆ function.signature.effects`;
* for every instruction, `instruction_effect ⊆ policy.allowed_effects`;
* `function.signature.effects ⊆ module.effects.declared`;
* for every `CALL`, `callee.signature.effects ⊆ caller.signature.effects`
  (`UNDECLARED_EFFECT`); transitively, the caller inherits every effect any
  reachable callee declares.

`CAP.CALL` effects are resolved through the referenced capability grant.
Zero declared effects means `PURE`.

### 3.5 Capabilities (`capabilities`)

* capability ids unique;
* every declared operation is in the 0.1 vocabulary
  (`FILE_READ`, `HASH_COMPUTE`, `MEMORY_ALLOC`, `OUTPUT_EMIT`) and has an effect
  classification;
* every declared grant is covered by some parent grant in
  `policy.allowed_capabilities` (`grant_covers`);
* every `CAP.CALL` immediate references an existing grant;
* number of `CAP.CALL` instructions per function ≤
  `module.resources.capability_call_limit`.

### 3.6 Resources (`resources`)

* `fuel_limit`, `memory_limit`, `timeout_ms`, `output_limit` are non-zero;
* module `fuel_limit ≤ policy.max_fuel`, `memory_limit ≤ policy.max_memory`;
* static fuel upper bound per function
  (`lbm-resource::estimate_function_fuel_in_module`) does not exceed either
  the module budget or the policy ceiling. The interprocedural estimate sums
  local instruction costs and, for every `CALL`, the call overhead plus the
  callee's complete bound (with the callee's own loops and calls), then
  multiplies by the checked product of all `LOOP.BOUND` values in the caller
  (saturating/overflow ⇒ `STATIC_FUEL_EXCEEDED`). Linear opcodes are charged
  at `max(input_limit, memory_limit)` unless their input length is statically
  known (both caps bound any runtime byte length); overflow or unknown opcodes
  yield `STATIC_FUEL_EXCEEDED`;
* total constant payload bytes per function
  (`static_constant_bytes_in_module`) ≤ `memory_limit`, including payloads of
  transitive callees and multiplied by the caller's loop-bound product.

## 4. What 0.1 deliberately does not do

* No semantic termination proof for loops — every cycle must declare an
  explicit `LOOP.BOUND`; the verifier checks the declaration and the
  runtime enforces it by trapping. A loop may still exit early, trap, or run
  up to its declared bound.
* No refinement/invariant proving: semantic tags and invariants are metadata.
* Inter-procedural analysis is limited to **acyclic** internal calls (0.1.1):
  the verifier checks call targets, types, effect containment, call-graph
  acyclicity and interprocedural fuel/payload bounds. It does not inline or
  summarise callees semantically; `CALL` remains a separate function.
* No proof-carrying code: certificates are recorded as evidence by other crates
  and never influence `verify`. `lbm-proof` produces descriptive, separately
  re-checked records for verified modules; `verify` never consumes them.
* Information-flow taint tracking is a 0.2 topic.

## 5. Guarantees relied on by the runtime

A `VerifiedModule` passed to the runtime satisfies:

1. every instruction opcode is registered, non-terminator, with matching
   operand count/kinds, immediate shape and result presence; every `CALL`
   names an existing single-return function whose parameter kinds and return
   kind match the instruction, and the call graph is acyclic;
2. every SSA use has a dominating definition;
3. every block is reachable from the entry, and every cycle is closed only by
   back edges to headers declaring a legal `LOOP.BOUND`;
4. all branch/return arguments type-check;
5. declared effects cover actual effects and fit the policy;
6. capability references resolve and are covered by the policy;
7. the static fuel bound and memory bounds hold for the declared budget.

The runtime re-checks the module hash before execution and refuses a
`VerifiedModule` whose policy hash does not match its own binding.
