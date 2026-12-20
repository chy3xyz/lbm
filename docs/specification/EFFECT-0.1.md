# LBM 0.1 — Effect System and Capability Model

Status: implemented (`lbm-core`, `lbm-effects`, `lbm-capability`, `lbm-verifier`).

Effects describe what an instruction can *do*; capabilities describe what the
host *allows* a module to do. Both are checked statically, and the capability is
enforced again at runtime through a host interface.

## 1. Effect bits

`EffectSet` is a `u64` bitset. `PURE` is the empty set (no bits), not a
dedicated flag.

| Bit | Name | Meaning |
|-----|------|---------|
| 0 | `FS_READ` | read filesystem data |
| 1 | `FS_WRITE` | write filesystem data |
| 2 | `NET_CONNECT` | open a network connection |
| 3 | `NET_SEND` | send data over a network |
| 4 | `CLOCK_READ` | read a clock |
| 5 | `RANDOM_READ` | read randomness |
| 6 | `PROCESS_SPAWN` | start another process |
| 7 | `CRYPTO_SIGN` | produce a signature with a key |
| 8 | `STATE_MUTATE` | mutate external state |

* `EffectSet::ALL = (1 << 9) - 1`.
* `from_bits` rejects any bit outside the nine defined bits
  (`UNKNOWN_EFFECT_BITS` in decoding).
* `names()` renders `PURE` for the empty set, otherwise the contained names.
* `contains(a, b)` is `a & b == b` (subset test).

### Which bits can actually be exercised in 0.1

Only four capability operations are available, and each maps to one effect or
to `PURE`:

| Operation | Effect |
|-----------|--------|
| `FILE_READ` | `FS_READ` |
| `HASH_COMPUTE` | `PURE` |
| `MEMORY_ALLOC` | `PURE` |
| `OUTPUT_EMIT` | `PURE` |

`FS_WRITE`, `NET_CONNECT`, `NET_SEND`, `CLOCK_READ`, `RANDOM_READ`,
`PROCESS_SPAWN`, `CRYPTO_SIGN` and `STATE_MUTATE` have **no** opcode and **no**
capability operation in 0.1. They can appear in declarations (a module may
over-declare; the host may allow them in a policy), but no instruction exercises
them. No registered opcode reads the clock or randomness, so execution stays
deterministic.

## 2. Declared vs. actual effects

| Concept | Where it lives | Meaning |
|---------|----------------|---------|
| declared module effect set | `EffectTable.declared` | what the module claims it may do |
| declared function effects | `FunctionSignature.effects` | what the function claims |
| declared policy effects | `VerifyPolicy.allowed_effects` | host ceiling (default `PURE`) |
| actual instruction effect | `lbm_effects::instruction_effect` | effect of one instruction now |
| actual function effects | `lbm_effects::function_actual_effects` | union over its instructions |

Calculation rules (`lbm-effects`):

* Non-dynamic opcode: its registry `effects` (all 0.1 opcodes except
  `CAP.CALL` are `PURE`).
* `CAP.CALL`: **dynamic**. Look up `Immediate::CapabilityRef(index)` in the
  module's CAP table and take the referenced grant's operation effect
  (`required_effect()`). Unknown index/operation contributes `PURE` here; the
  capability checker reports those separately.

The verifier's effect family requires all three directions:

```text
per-instruction actual ⊆ function.signature.effects
function.signature.effects ⊆ module.effects.declared
module.effects.declared ⊆ policy.allowed_effects
```

A function may declare *more* than it actually uses; a module may declare more
than its functions; that is safe over-approximation. Under-declaration is
rejected (`UNDECLARED_EFFECT`, `EFFECT_NOT_ALLOWED`).

## 3. Capability grants

A grant (`CapabilityGrant`) is a *request*, stored in the module's CAP section:

| Field | Meaning |
|-------|---------|
| `capability_id` | identity of the capability (`"*"` only in host grants) |
| `resource_id` | resource the operation applies to (file path, console name, …) |
| `operation` | one of the four MVP operations |
| `scope` | logical confinement domain |
| `quota` | maximum invocations; `0` means unlimited |
| `expiry` | expiry against the host's logical clock; `0` means never |
| `delegation_policy` | opaque delegation tag (u8) |
| `revocation_id` | revocation handle; must be inherited from the covering grant |

### Checks (`capability_checks`)

1. Capability ids are unique in the module (`DUPLICATE_CAPABILITY`).
2. Every declared operation is in the supported vocabulary and has an effect
   mapping (`CAPABILITY_NOT_ALLOWED` otherwise). The supported vocabulary is
   `MVP_OPERATIONS` (the four 0.1 core operations) plus the opt-in
   `BROKER_OPERATIONS` (`FILE_WRITE`, `NET_CONNECT`, `CLOCK_READ`,
   `CRYPTO_SIGN`, ADR-025); the new operations use the effect bits already
   defined in 0.1 and are unavailable unless a host policy grants them and a
   broker implements them. `NETWORK`, `PROCESS_SPAWN`, `NET_SEND`,
   `RANDOM_READ`, `EXTERNAL_STATE_MUTATION` and any other operation are not
   representable and cannot be declared.
3. Each module grant is covered by at least one grant in
   `policy.allowed_capabilities` (`CAPABILITY_NOT_ALLOWED`).
4. Every `CAP.CALL` instruction carries a `CapabilityRef` that points to an
   existing grant (`INVALID_CAPABILITY_REFERENCE`).
5. The number of `CAP.CALL` instructions in a function does not exceed
   `module.resources.capability_call_limit` (`CAPABILITY_QUOTA_EXCEEDED`).

### Coverage and delegation (`grant_covers`)

A parent grant covers a child grant only if **all** of the following hold. The
relation is monotone narrowing — a child can never widen what the parent
allows:

| Dimension | Coverage rule |
|-----------|---------------|
| capability id | `parent == "*"` or equal |
| resource | `parent == "*"` or equal |
| operation | exact equality |
| scope | `parent == "*"` or parent scope empty or equal; otherwise `child.scope` must start with `parent.scope + "/"` |
| quota | `parent == 0` (unlimited) or (`child != 0` and `child ≤ parent`) |
| expiry | `parent == 0` (never) or (`child != 0` and `child ≤ parent`) |
| revocation | if `parent.revocation_id` is non-empty, child must carry the same id |

Consequences: a child cannot turn a limited quota into unlimited, cannot
extend expiry, cannot step outside the parent's scope prefix, and cannot drop
the parent's revocation id.

## 4. Runtime mediation

The interpreter never performs an external action itself. `CAP.CALL`:

1. resolves the referenced grant,
2. classifies it with the host lifecycle hooks —
   `grant_state(grant, host.now(), host.is_revoked)`:
   * `Expired`: `expiry != 0` and either the host has no clock (`now()` is
     `None`) or `now >= expiry` — timed grants fail closed without a clock;
   * `Revoked`: `revocation_id` is non-empty and `is_revoked(id)` is true;
   * otherwise `Active`.
   `Expired` ends the call with `ExecutionStatus::CapabilityExpired` and
   `Revoked` with `ExecutionStatus::CapabilityRevoked`. Both stop before quota
   is charged and before the host is invoked. Expiry is reported before
   revocation when both apply.
3. checks the per-grant invocation quota (`grant.quota`; `0` = unlimited) and
   charges one unit,
4. builds a `CapabilityRequest { capability_id, resource_id, operation, scope,
   argument }`,
5. calls `CapabilityHost::invoke_within(request, budget)`, where `budget` is
   `Some(HostCallBudget { remaining_ms })` when the optional wall-clock guard is
   enabled (`ExecutionConfig::timeout_ms > 0`; `remaining_ms` is capped by the
   effective limit `min(caller, module)`), and `None` in the default
   deterministic fuel-only mode (ADR-010). The default `invoke_within`
   delegates to `CapabilityHost::invoke`.

On return from `invoke_within`:

* if a wall-clock deadline is active and has elapsed, the result is discarded
  (no value, no recorded emission) and the run ends with
  `ExecutionStatus::Timeout`;
* `Err` with code `CAPABILITY_TIMEOUT` (a budget-aware host stopped its own
  blocking work at the budget) yields `ExecutionStatus::Timeout`;
* `Ok(bytes)` becomes the SSA result; any other `Err` yields
  `ExecutionStatus::CapabilityDenied`.

The program only ever holds a capability *index*, never a path, socket or key
handle. A host that blocks forever cannot be preempted by the synchronous
interpreter; hosts that may block must bound the operation with the supplied
budget and return `CAPABILITY_TIMEOUT`, or run out-of-process.

### Hosts

| Host | Behaviour |
|------|-----------|
| `DenyAllHost` | refuses every call (`CAPABILITY_DENIED`); default for pure code |
| `LocalHost` | reference host implementing the four MVP operations under a root directory |

Lifecycle hooks: `CapabilityHost::now()` returns the host's logical clock
(`None` by default) and `CapabilityHost::is_revoked(id)` is the host's
revocation oracle (`false` by default). `LocalHost::with_clock(now)` and
`LocalHost::with_revoked(id)` configure them for reference hosts; the CLI
exposes the same controls as `lbm run --now N --revoke <id>`.

Deadline hook: `CapabilityHost::invoke_within(request, budget)` defaults to
`invoke(request)`. Override it when an operation can block, honour
`HostCallBudget { remaining_ms }` and return a `CapabilityError` with code
`CAPABILITY_TIMEOUT` when the budget is exhausted. `LocalHost` keeps the
default delegation (its file operations are local and bounded).

`LocalHost` rules:

* `FILE_READ`: resource must be a relative path with only normal components
  (absolute paths and `..` are rejected before touching the filesystem); the
  canonicalized path must stay under the canonicalized root, so symlinks that
  escape are refused. Read size is capped by the host's `max_read_bytes`.
* `HASH_COMPUTE`: SHA-256 of `request.argument`.
* `MEMORY_ALLOC`: returns `argument.len()` zero bytes, bounded by `max_read_bytes`.
* `OUTPUT_EMIT`: records the argument in the host's output log, bounded by
  `max_output_bytes`; returns empty bytes.
* Any operation outside the supported vocabulary is refused (`CAPABILITY_UNSUPPORTED`).
* `lbm-capability-broker` (ADR-025) additionally implements `FILE_WRITE`,
  `NET_CONNECT`, `CLOCK_READ` and `CRYPTO_SIGN` under allowlists, byte quotas,
  host-call budgets and an append-only audit log. Its grants still require
  verifier acceptance; see `docs/operations/CAPABILITY-BROKER.md`.

`OUTPUT_EMIT` is also bounded by `module.resources.output_limit`, checked by the
interpreter **before** the host is invoked (`OutputLimitExceeded`).

## 5. Error codes

| Code | Source |
|------|--------|
| `UNKNOWN_EFFECT_BITS` | decoding an effect set with an undefined bit |
| `UNDECLARED_EFFECT` | actual instruction effect not allowed by its function/module declarations |
| `EFFECT_NOT_ALLOWED` | declared effects outside the policy's `allowed_effects` |
| `CAPABILITY_NOT_ALLOWED` | operation outside the vocabulary, or grant not covered by any host grant |
| `INVALID_CAPABILITY_REFERENCE` | `CAP.CALL` references a grant index that does not exist |
| `CAPABILITY_QUOTA_EXCEEDED` | `CAP.CALL` count per function exceeds `capability_call_limit` |
| `DUPLICATE_CAPABILITY` | two grants with the same capability id |
| `CAPABILITY_DENIED` | host refused a call or grant quota exhausted (runtime status) |
| `TIMEOUT` | opt-in wall-clock guard elapsed before/after an instruction or while a host call ran; also mapped from host error code `CAPABILITY_TIMEOUT` (runtime status) |
| `CAPABILITY_EXPIRED` | timed grant reached its `expiry`, or the host supplies no clock (fail closed; runtime status) |
| `CAPABILITY_REVOKED` | non-empty `revocation_id` reported by the host oracle (runtime status) |
| `CAPABILITY_QUOTA`, `CAPABILITY_RESOURCE`, `CAPABILITY_SCOPE`, `CAPABILITY_HOST`, `CAPABILITY_UNSUPPORTED` | `LocalHost` refusal reasons (runtime host error codes) |

## 6. Deliberate limitations of 0.1

* No network, process, file-write, signing or state-mutation operations.
* No inter-procedural capability flow: grants are referenced by immediates in
  the same module; there is no way to pass a capability value to another
  function.
* `delegation_policy` is preserved as data and covered by field equality of the
  enclosing grant. 0.1 assigns no runtime delegation semantics to it; an
  additive host-side protocol (`lbm-delegation`, ADR-029) interprets bit 0 as
  `DELEGATION_ALLOWED` for signed, attenuating tokens that live outside
  modules and leaves this format, the verifier and the runtime unchanged.
* Revocation is an identifier convention inherited on coverage, not a central
  revocation service: the interpreter asks the host's `is_revoked` oracle
  before every `CAP.CALL` (ADR-008). Expiry is enforced the same way against
  the host's logical clock (`now()`); a host without a clock refuses timed
  grants (fail closed). Both checks happen at call time, after static coverage
  and before quota is charged or the host is invoked.
* Wall-clock deadlines are an opt-in host guard, not a deterministic budget:
  the default configuration is fuel-only. A blocking host call is bounded by
  the `HostCallBudget` passed to `invoke_within` only if the host honours it;
  the interpreter discards a result that arrives after the deadline but cannot
  preempt a host that never returns (ADR-010).
