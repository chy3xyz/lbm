# ADR-016: Proof engine depth — solver invocation, interprocedural interval, certificates, parallel BMC

Status: accepted (P1-2)

## Context

P1-2 named four gaps in `lbm-proof`: SMT-LIB2 scripts were exported but never
solved or model-checked; interval analysis treated internal `CALL` as
`Unknown` and SMT export rejected calls; proofs had no independently
re-checkable certificate short of re-running the engine; bounded enumeration
was single-threaded.

## Decision

1. **External solver invocation** (`solve_with_solver`, `SolverConfig {
   command, args, timeout }`, `SolverOutcome { Proved, Refuted(Counterexample),
   Unknown(String) }`). The engine renders `smtlib2`, appends
   `(get-value (p0 ...))`, spawns the configured process with the script on
   stdin and enforces the wall-clock timeout by killing the child.
   * `unsat` → `Proved` (evidence from the solver; not re-executed).
   * `sat` → the model's parameter values are decoded (`#x`/`#b`/decimal),
     executed on the **reference interpreter** and accepted as
     `Refuted(Counterexample)` only when the run actually violates the
     property. A solver answer is never trusted blindly.
   * `unknown` → `Unknown(reason)`; garbage answers, missing binaries and
     timeouts are `ProofError::Solver`.
2. **Interprocedural interval analysis.** For an acyclic `CALL`, the callee is
   analyzed with its entry parameters bound to the caller's abstract
   arguments at the call site (recursion stack guards cycles); its return
   values are hulled and returned to the caller. Events inside the callee
   (`may_overflow`, `may_div_zero`, `may_trap`) aggregate into the caller's
   analysis. Callees with loops remain inconclusive for the interval engine
   and fall through to bounded enumeration.
3. **Re-checkable interval certificates.** `prove_static_certified` returns
   an `IntervalCertificate { module_hash, function, property, blocks: [
   IntervalBlockState { block, entry, after } ], digest }`, digest =
   `SHA-256("LBM-INTERVAL-CERT-V0.1|" + JSON(module_hash, function,
   property.name(), blocks))`. `check_interval_certificate` re-checks a
   certificate locally **without running the fixpoint**: each block's entry
   must over-approximate the initial environment or the join of predecessor
   transfers, applying each instruction to the recorded entry must reproduce
   the recorded `after` exactly, pending edges must be discharged, and the
   recorded states must establish the property. Certificates cover
   call-free functions only; a function with `CALL` yields no certificate.
4. **Parallel bounded enumeration.** Domains of at least 256 cases are split
   across up to 16 worker threads over contiguous index ranges with an atomic
   chunk counter. The reported counterexample is always the violating case
   with the **smallest index**, so results are deterministic regardless of
   scheduling. Evaluation uses `timeout_ms = 0` (fuel-only) so each case is
   independent of wall-clock time.
5. **SMT inlining of calls.** `smtlib2` encodes an acyclic `CALL` by inlining
   the callee: callee parameters bind to the caller's argument terms, callee
   events carry the caller's reach condition, and the call result is the
   `ite` merge of the callee's returns. Recursive calls remain
   `ProofError::Unsupported`.
6. `interval_certificate_digest` is public so tools can reseal audited
   certificates; re-checking then validates the contents, not only the hash.

## Alternatives considered

* **Trust `sat` models blindly.** Rejected: a solver bug or a garbled model
  would fabricate counterexamples; re-execution is cheap and makes `sat`
  answers concrete.
* **Run the solver inside the library as a dependency.** Rejected: the
  workspace forbids new third-party dependencies and bundling a solver would
  enlarge the TCB; the solver is an external process whose answer is evidence.
* **Keep certificates as full re-runs.** Rejected: the point of a certificate
  is a cheap local check that does not rerun the abstract interpreter.
* **Parallelise by striding and return the first found.** Rejected: which
  counterexample appears would depend on thread timing; chunked contiguous
  ranges plus a minimum-index reduction keep results deterministic.
