# Proof 0.1 — Descriptive Formal Analysis

Status: implemented by `lbm-proof` (tests in `crates/lbm-proof/tests/proof.rs` and
`crates/lbm-proof/tests/certificates.rs`).

`lbm-proof` is a **descriptive** analysis layer for already-verified modules.
It is not part of `verify`, it consumes only `VerifiedModule`, and producing a
proof never grants authority, changes a `VerifyPolicy`, or substitutes for the
receiver's own verification. A proof is evidence about behaviour under an
explicitly stated method and scope.

## 1. Properties

```rust
pub enum Property {
    NoTrap,
    NoOverflow,
    NoDivisionByZero,
    ReturnsConstant(Vec<u64>),
}
```

* `NoTrap` — the function returns for every input in scope (never traps).
* `NoOverflow` — no `ADD/SUB/MUL_U64` overflow trap occurs on any executed path.
* `NoDivisionByZero` — no `DIV_U64` executes with divisor zero.
* `ReturnsConstant(values)` — every return returns exactly these `u64` values.

## 2. Target scope

`validate_target` rejects functions that are not closed numeric code:

* the module and the function must declare `PURE` effects;
* a block may not contain an opcode with a dynamic effect (`CAP.CALL`);
* functions beyond the numeric fragment (`u64`/`bool` values and constants,
  `ADD/SUB/MUL/DIV_U64`, `EQ/LT_U64`, branches, returns, traps, `LOOP.BOUND`)
  are reported as `ProofError::Unsupported` by the engine that encounters them.

An acyclic CFG is required by the interval engine and by SMT export; a cyclic
function yields `ProofError::Unsupported`.

`CALL` handling is interprocedural for acyclic call graphs (ADR-016):

* interval analysis binds the callee's entry parameters to the caller's
  abstract arguments at the call site, analyzes the callee under a recursion
  stack guard and returns the hull of its return values; callees with loops
  remain inconclusive, so `prove` falls through to bounded enumeration;
* bounded enumeration runs the real interpreter, which executes calls with
  shared budgets, so it remains a complete decision procedure for the domain
  (including traps raised inside callees);
* SMT-LIB2 export inlines the acyclic callee (`ite`-merged returns, callee
  events conjoined with the caller's reach) and rejects only recursive calls
  or callees outside the numeric fragment.

## 3. Engines

### 3.1 Interval abstract interpretation (`prove_static`)

`prove_static` propagates `Interval { lo, hi }` over `u64` values (and
`Option<bool>` for `bool`) through the dominator/topological order of blocks.
A block parameter is bound to the abstract arguments of incoming edges; for an
acyclic `CALL` the callee entry is bound to the caller's argument abstractions
and the call result is the hull of the callee's returns. Overflow, underflow
and "divisor may be zero" widen to `Abs::Top`, which makes the property
inconclusive (`ProofResult::Unknown`) rather than unsound. When every return is
a singleton interval, `ReturnsConstant` is proved. A proof records
`ProofMethod::StaticInterval { blocks }` — the number of blocks the analysis
covered.

### 3.1a Re-checkable interval certificates (`prove_static_certified`, `check_interval_certificate`)

`prove_static_certified` additionally returns an `IntervalCertificate` for a
call-free function proved by the interval engine:

```rust
pub struct IntervalCertificate {
    pub module_hash: String,
    pub function: u32,
    pub property: Property,
    pub blocks: Vec<IntervalBlockState>, // { block, entry, after } per block in topological order
    pub digest: String,
}
```

`digest = SHA-256("LBM-INTERVAL-CERT-V0.1|" + JSON(module_hash, function,
property.name(), blocks))` (exposed by `interval_certificate_digest`).
`check_interval_certificate(module, function, property, &certificate)` checks
the module hash, function id, property and digest, then re-checks every block
locally **without running the fixpoint**: the recorded entry must
over-approximate the initial environment (entry block) or the join of all
predecessor transfers, applying each instruction to the recorded entry must
reproduce the recorded `after` exactly, every pending edge must be discharged,
and the recorded states must establish the property. Any violation is
`ProofError::InvalidCertificate`.

### 3.2 Bounded enumeration (`check_bounded`)

Runs the **real interpreter** on every input in a `BoundedDomain { max_u64 }`
over `u64`/`bool` parameters, with a hard cap `MAX_CASES = 1_000_000`
(`ProofError::DomainTooLarge` above it). This is a complete decision procedure
for the domain: a violation returns `ProofResult::Refuted(Counterexample {
inputs, status, outputs }, record)`. It executes the interpreter, so bounded
loops behave exactly as at runtime (including `LOOP_BOUND` traps).

Domains of at least 256 cases are enumerated in parallel across up to 16
worker threads over contiguous and dynamically claimed chunks; the reported
counterexample is always the violating case with the **smallest case index**,
so output is deterministic. Evaluation uses `timeout_ms = 0` (fuel-only), so a
case never depends on wall-clock time.

### 3.3 SMT-LIB2 export (`smtlib2`)

Produces a `QF_BV` script with one 64-bit symbolic constant per parameter, an
`ite`-merged symbolic state per edge, and a `violation` predicate covering
overflow (unsigned add/sub/mul overflow checks), division by zero, traps and
any `ReturnsConstant` mismatch. An acyclic internal `CALL` is inlined:
callee parameters bind to the caller's argument terms, callee events carry the
caller's reach condition, and the result is the `ite` merge of the callee's
returns. The script contains `(assert violation)` and `(check-sat)`: `unsat`
means the property holds for all inputs, `sat` gives an input. Unsupported
constructs (cycles, non-numeric opcodes, dynamic effects) are rejected with
`ProofError::Unsupported`.

### 3.4 External solver invocation (`solve_with_solver`)

```rust
pub struct SolverConfig { pub command: String, pub args: Vec<String>, pub timeout: Option<Duration> }
pub enum SolverOutcome { Proved, Refuted(Counterexample), Unknown(String) }
```

`solve_with_solver(module, function, property, &config)` renders `smtlib2`,
appends `(get-value (p0 ...))`, spawns the configured external process
(`z3 -in` by default) with the script on stdin and enforces `timeout` by
killing the child. `unsat` → `Proved`; `unknown` → `Unknown(reason)`; `sat`
→ the model's parameter values are decoded (`#x`, `#b` or decimal) and
**validated on the reference interpreter** — only a model that actually
produces a violating run is returned as `Refuted(Counterexample)`, otherwise
the call fails with `ProofError::Solver`. Missing binaries, non-zero
answers, malformed models and timeouts are `ProofError::Solver`. The solver
is an external, untrusted evidence source: `sat` is re-established by
execution, `unsat` is accepted as solver evidence and never changes
`VerifyPolicy`.

## 4. Records

```rust
pub struct ProofRecord {
    pub module_hash: String,
    pub function: u32,
    pub property: Property,
    pub method: ProofMethod,   // StaticInterval { blocks } | BoundedEnumeration { domain, cases }
    pub verdict: Verdict,      // Proved | Refuted
    pub digest: String,
}
```

`digest = SHA-256("LBM-PROOF-V0.1|{module_hash}|f{function}|{property}|{method}|{verdict}")`.
`ProofRecord::verify(module, function, property, &record)` accepts only
`Verdict::Proved` records and **re-runs the recorded engine** to confirm the
verdict rather than trusting the digest alone; a record from another module,
function or property is rejected.

## 5. Trust boundary

* A proof record proves only what its property says, under the recorded method
  and scope. `BoundedEnumeration` proves the property for the bounded domain
  only, not for all `u64` inputs.
* `ProofRecord::verify` is an independent re-check tool; the verifier
  (`lbm-verifier`) never consumes proof records and a module cannot ship a
  proof to get accepted.
* No SMT solver is bundled; `smtlib2` emits a script and `solve_with_solver`
  runs an external process configured by the caller (e.g. Z3, cvc5). A solver
  is an untrusted evidence source: a `sat` model is always re-executed on the
  reference interpreter before being reported, and `unsat` never changes a
  `VerifyPolicy`.
* An `IntervalCertificate` is checkable with `check_interval_certificate`
  without rerunning the fixpoint; like a proof record it is evidence, not
  authority. The verifier never consumes certificates.
