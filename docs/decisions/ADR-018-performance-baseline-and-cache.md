# ADR-018: Performance baseline, regression gate and verified-module cache

Status: accepted (P1-4)

## Context

P1-4 named the absence of benchmarks or budgets, no CI regression threshold,
no verified-module cache, and an interpreter that cloned operand values (and
byte buffers) on every instruction.

The workspace forbids new third-party dependencies, so Criterion-style
statistical benchmarking is not available.

## Decision

1. **Dependency-free benchmark harness (`crates/lbm-bench`, `lbm-bench`
   binary).** Twelve paths are measured in release mode: parse,
   canonicalize, verify (arithmetic, branch), execute, runtime run, interval
   proof, bounded proof, capsule decode+accept, capsule encode, registry
   register and registry instantiate. Each benchmark is warmed up and then
   run in doubling batches until `--min-ms` (default 40 ms) elapses; the
   reported value is `elapsed_ns / iterations`. It also emits a single JSON
   document with `--json`.
2. **Committed baseline and threshold.** `bench/baseline.json`
   (`schema: lbm-bench/1`) records the reference numbers and is regenerated
   with `./scripts/bench.sh --update`. `./scripts/bench.sh <factor>` (and
   `lbm-bench --baseline ... --max-regression <factor>`) fails when any metric
   exceeds `baseline * factor`; a missing baseline or metric also fails. The
   default local factor is 2.0; CI runs `./scripts/bench.sh 10.0` because
   shared runners differ in hardware from the reference host, so the CI gate
   is a smoke-level order-of-magnitude regression guard while local runs
   catch smaller drift. Timing is advisory evidence, never a correctness or
   security gate.
3. **Verified-module cache (`VerificationCache` in `lbm-verifier`).**
   Bounded in-memory FIFO cache (default 64 entries) keyed by
   `(module_hash, policy_hash)`. `verify(&module, &policy)` returns
   `(VerifiedModule, cache_hit)`. Rejections are never cached; a hit returns
   the token verified for exactly that module and policy, so it cannot widen
   authority. `hits`/`misses`/`len`/`capacity`/`clear` expose observability.
4. **Allocation reduction in the interpreter.** Operands are now borrowed
   from the SSA environment (`operand_value` returns `&Value`) instead of
   cloning a `Value` per operand: arithmetic reads `u64` by reference,
   `HASH.SHA256` borrows the byte slice, and `CAP.CALL` clones its argument at
   most once per destination (request and emitted record) instead of once per
   operand lookup. `CALL` still clones arguments because each frame owns its
   SSA slots. The benchmark baseline now guards these paths against
   regression.

## Consequences

* No new dependencies: timing uses `std::time::Instant` and the baseline file
  uses the existing `serde_json`.
* Baselines are host-specific; the committed numbers come from the reference
  development host (macOS arm64) and CI deliberately uses a wide factor.
  Reproducible comparisons should run on the same host with `./scripts/bench.sh`.
* The cache is opt-in (`VerificationCache::verify`); existing `verify`
  remains stateless.
