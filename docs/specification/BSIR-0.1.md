# BSIR 0.1 — Binary Semantic Intermediate Representation

Status: frozen for 0.1.0 · Implemented by `lbm-ir`, `lbm-types`, `lbm-opcode`.

BSIR is **SSA + explicit control flow + typed dataflow + effect system**. It is
a Rust data model (`lbm_ir::Module`), not JSON and not a DAG-only graph. JSON is
a debug/SDK surface only (e.g. `HumanView::to_json`).

## 1. Structure

```text
Module
 ├── ModuleHeader { version, abi_version, module_id, schema_hash }
 ├── IntentContract { intent_id, goal, input_contract, output_contract, policy_hash? }
 ├── TypeTable      (TypeId is the index into this table)
 ├── Function[]     (FunctionId)
 │    ├── FunctionSignature { params: TypeId[], returns: TypeId[], effects: EffectSet }
 │    ├── entry: BlockId
 │    └── BasicBlock[] (BlockId)
 │         ├── BlockArgument[] { value: ValueId, ty: TypeId }
 │         ├── Instruction[]   { result?: ValueId, opcode, operands: ValueId[], immediate }
 │         └── Terminator
 ├── EffectTable { declared: EffectSet }
 ├── CapabilityTable { entries: CapabilityGrant[] }
 └── ResourceBudget { fuel_limit, memory_limit, timeout_ms, input_limit, output_limit, capability_call_limit }
```

`ModuleId` (logical identity) and `ModuleHash` (content identity) are distinct:
the same logical module may have many content hashes across revisions.

## 2. Instructions are data

`Instruction` has no `execute()` method and does not validate its opcode.
Responsibilities are split:

| Concern | Owner |
|---------|-------|
| Instruction shape | `lbm-ir::Instruction` |
| Opcode legality, signature, cost, effects | `lbm-opcode` registry |
| Structural/type/flow checks | `lbm-verifier` |
| Execution | `lbm-interpreter` (only on `VerifiedModule`) |

## 3. SSA rules

* Each `ValueId` is defined exactly once per function: either as a block
  argument or as the result of one instruction.
* A use must be dominated by its definition. Operands of instruction `i` in a
  block may use block arguments of that block and results of instructions with
  index `< i`; later blocks may use a value only if the defining block dominates
  them.
* Values are never mutated. Data crosses blocks through block arguments passed
  on the branch edge (no phi nodes).

## 4. Basic blocks and terminators

Every block ends in exactly one terminator:

| Terminator | Semantics | Payload |
|-----------|-----------|---------|
| `Branch { target, args }` | unconditional jump, binds target block arguments | target id + arg values |
| `CondBranch { condition, then_block, then_args, else_block, else_args }` | `condition` must be `bool`; one edge is taken | condition value + both target edges |
| `Return { values }` | returns from the function; arity and types must match `returns` | return values |
| `Trap { code }` | terminates execution with a trap code | `TrapCode(u32)` |

Known trap codes emitted by the reference interpreter: `1 OVERFLOW`,
`2 DIVISION_BY_ZERO`, `3 OUT_OF_BOUNDS` (reserved), `4 LOOP_BOUND`,
`0xFF EXPLICIT`.

**Loops (0.1.1 extension, ADR-005).** A DFS back edge is legal only when its
target block declares a bounded loop header: the block's **first** instruction
is `LOOP.BOUND` (`0x0305`) with a non-zero `u64` immediate, and the block
contains no second `LOOP.BOUND`. The marker produces no SSA value and is not
a terminator. Any back edge to a block without such a declaration is rejected
with `UNBOUNDED_LOOP`; a misplaced, duplicated, zero or un-immediate'd marker
is rejected with `INVALID_LOOP_BOUND`. A header may be entered from multiple
edges; every entry counts against the same declared bound. Forward edges need
no declaration, so acyclic modules are unchanged.

**Internal calls (0.1.1 extension, ADR-007).** `CALL` (`0x0306`) is a
non-terminator instruction carrying `Immediate::U64(callee)`. The callee must
be a function of the same module that returns exactly one value
(`INVALID_CALL` otherwise); the instruction's operands are the callee's
parameters (count and kinds, `OPERAND_COUNT_MISMATCH` /
`OPERAND_TYPE_MISMATCH`) and its result has the callee's return kind. The call
graph over `CALL` edges must be acyclic (`RECURSIVE_CALL` at the edge that
closes a cycle). `CALL` has `PURE` instruction effect; the verifier requires
the caller's `signature.effects` to contain the callee's declared
`signature.effects`.

**Entry.** `Function.entry` names a block in the function. The entry block's
arguments are the function parameters: arity and `TypeId` must match
`signature.params` exactly.

## 5. Immediates

```text
Immediate::None
Immediate::U64(u64)
Immediate::Bytes(Vec<u8>)
Immediate::CapabilityRef(u32)   // index into Module.capabilities.entries
```

Which variant is legal is determined by the opcode registry; `CAP.CALL`
immediates are further checked by the capability pass.

## 6. Effects

`EffectSet` is a `u64` bitset:

| Bit | Name |
|----:|------|
| 0 | `FS_READ` |
| 1 | `FS_WRITE` |
| 2 | `NET_CONNECT` |
| 3 | `NET_SEND` |
| 4 | `CLOCK_READ` |
| 5 | `RANDOM_READ` |
| 6 | `PROCESS_SPAWN` |
| 7 | `CRYPTO_SIGN` |
| 8 | `STATE_MUTATE` |

`PURE` is the **empty** set (no bits), not a bit. `PURE | FS_WRITE` is therefore
not expressible.

Actual effects of a function are derived from the instructions:

* non-dynamic opcodes contribute `OpcodeDefinition::effects`;
* `CAP.CALL` contributes the effect of the referenced grant's operation
  (`FILE_READ → FS_READ`; `HASH_COMPUTE`, `MEMORY_ALLOC`, `OUTPUT_EMIT → PURE`);
* an unresolvable capability reference contributes nothing here but is rejected
  by the capability pass.

Verifier constraints:

```text
actual(f) ⊆ declared(f) ⊆ declared(module) ⊆ allowed_effects(policy)
```

## 7. Capabilities

```text
CapabilityGrant {
  capability_id, resource_id, operation, scope,
  quota: u64,          // 0 = unlimited
  expiry: u64,         // 0 = never expires; otherwise unix seconds
  delegation_policy: u8,
  revocation_id
}
```

Module grants are *requests*. They are only acceptable when the host policy
contains a parent grant that covers them (`lbm_capability::grant_covers`):

* `capability_id` equal, or parent `"*"`;
* `resource_id` equal, or parent `"*"`;
* `operation` equal;
* scope: parent `"*"`/empty covers everything, otherwise child scope equals the
  parent scope or lives under `parent/` hierarchy;
* quota: parent `0` (unlimited) or child non-zero and `child.quota ≤ parent.quota`;
* expiry: parent `0` (never) or child non-zero and `child.expiry ≤ parent.expiry`;
* revocation: parent `revocation_id` is empty or equal to the child's.

Delegation can only restrict. `ChildCapability <= ParentCapability`.

## 8. Resource budget

`ResourceBudget` is part of GRAPH and therefore part of the canonical module:

| Field | Meaning |
|-------|---------|
| `fuel_limit` | maximum fuel for one execution of the module |
| `memory_limit` | maximum bytes allocated by one execution |
| `timeout_ms` | ceiling for the opt-in wall-clock guard (host monotonic clock); unused in default fuel-only mode (ADR-010) |
| `input_limit` | maximum total input size (value sizes: Bytes = len, U64 = 8, Bool = 1, Hash256 = 32, Unit = 0), enforced by the interpreter before execution; also the static unit count for linear opcodes of unknown length |
| `output_limit` | maximum total bytes emitted through `OUTPUT_EMIT`; checked before the host call (exceeding it yields `OutputLimitExceeded`) |
| `capability_call_limit` | maximum `CAP.CALL` instructions per function |

The runtime enforces `min(module budget, caller config)`; a module can never
negotiate a larger budget for itself.
