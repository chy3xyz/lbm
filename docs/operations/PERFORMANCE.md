# Performance Baseline Runbook

Status: implemented (ADR-018). Tool: `crates/lbm-bench` (`lbm-bench`), wrapper
`scripts/bench.sh`, baseline `bench/baseline.json`.

## Running

```sh
# quick local compare against the committed baseline (factor 2.0)
./scripts/bench.sh

# stricter/looser local factor, or JSON output
./scripts/bench.sh 1.5 --json

# regenerate the baseline on the current host (commit the result)
./scripts/bench.sh --update
```

CI runs `./scripts/bench.sh 10.0` on `ubuntu-latest`; the wide factor
accounts for hardware differences from the reference host, while local runs
detect smaller regressions. The command exits `1` on a missing metric, a
missing/invalid baseline or any metric above `baseline * factor`.

## Measured paths

`parse_arithmetic`, `canonicalize_arithmetic`, `verify_arithmetic`,
`verify_branch`, `execute_branch`, `runtime_run_branch`,
`prove_interval_arithmetic`, `prove_bounded_branch`,
`capsule_accept_arithmetic`, `capsule_encode`, `registry_register`,
`registry_instantiate`.

## Interpreting numbers

* Values are `elapsed_ns / iterations` over a warming batch, measured with
  `Instant` until `--min-ms` (default 40 ms). They are wall-clock and noisy at
  the sub-microsecond level (for example `execute_branch`, ~0.2 µs).
* Do not compare across architectures or CI runners; regenerate a baseline
  for a new reference host and record that in the PR.
* A regression in a parse/verify/capsule/registry path usually points at
  allocation or hashing changes; an execute regression usually points at
  value handling in `lbm-interpreter`.

## Verified-module cache

Use `VerificationCache` (in `lbm-verifier`, re-exported by `lbm-sdk`) when
re-verifying the same canonical module under the same policy repeatedly:

```rust
let mut cache = VerificationCache::with_default_capacity();
let (verified, hit) = cache.verify(&module, &policy)?;
```

The key is `(module_hash, policy_hash)`; rejections are not cached, and a hit
is the same verified token the verifier issued for that pair. The cache is
bounded (FIFO, default 64) and purely an optimization — clearing it only
causes re-verification.

## Cross-language workload comparison (`lbm-compare/1`)

Tool: `bench/harness` (`lbm-compare`), wrapper `scripts/bench-compare.sh`,
shared workload sources in `bench/compare/`, committed local measurement in
`bench/compare-report.json` / `bench/compare-report.md`.

```sh
./scripts/bench-compare.sh                       # all available languages
./scripts/bench-compare.sh --skip-competitors    # KnotLang 0.1 / 0.2 only (CI gate)
COMPARE_OUT=target ./scripts/bench-compare.sh --skip-competitors
```

Every implementation computes the same pure transition
`step(x) = y + 1 if y % 7 == 0 else y, where y = (x * 48271 + 1) % 1000003`
from seed `12345`; both the single-step output (`903711`) and a chained
workload output are checked against a Rust oracle before timings are accepted.

Two tiers avoid conflating start-up with execution:

* **Cold single (µs)**: median of 15 cold command invocations from process
  launch to parsed output. All languages are treated identically, including
  KnotLang compilation, independent verification and evidence generation.
* **Kernel (ns/step)**: for competitors, the two-point slope
  `(t_big - t_small) / (n_big - n_small)` removes process start-up; for
  KnotLang 0.1 / 0.2, a hot loop over independently verified modules counts
  every call's deterministic execution evidence.

Observed on `macos/aarch64` (rustc 1.100.1, clang 21, Python 3.13.12,
Node 22.23.4, Bun 1.4.5, LuaJIT; see `bench/compare-report.md`):

| KnotLang 0.1 (LBM ABI 1) | 2630.0 | 628 | 157.0 |
| KnotLang 0.2 Stage A (LBM02SC ABI 2) | 2217.4 | 1211 | 302.8 |
| Rust (rustc -O) | 2476.7 | 4 | 1.0 |
| C (clang -O2) | 1454.7 | 4 | 1.0 |
| LuaJIT | 2614.2 | 9 | 2.2 |
| Node.js (V8) | 24396.7 | 26 | 6.5 |
| Bun (JavaScriptCore/V8) | 6238.0 | 7 | 1.8 |
| Python 3 | 29656.3 | 54 | 13.5 |

Interpretation:

* Cold start of KnotLang (`~2.2–3.1 ms`) is in the same range as native C /
  Rust and roughly **9–13× faster** than Python / Node.js on this host,
  because the release CLI is a single statically linked binary without a
  VM start-up.
* Hot `kernel_ns` is **not** instruction-level equivalence: every KnotLang
  call executes a verified, fuel/memory-metered module and emits a
  deterministic evidence record, while competitor numbers measure an
  unverified in-process function. The 157× / 303× ratio is the current
  price of that trust boundary plus an interpreter, and is the target for
  future lowering/execution optimizations.
* Stage A is ~1.8× slower than frozen 0.1 on this scalar workload because
  it additionally checks structured value types, binds the semantic contract
  hash and reports metered memory; on structured values it removes the
  encode/decode boundary that a host would otherwise pay.
* `scripts/check.sh` runs `--skip-competitors` so CI verifies output
  agreement and tool health without depending on external language runtimes.
  Regenerate `bench/compare-report.*` on a reference host before quoting
  cross-host numbers.

### Evidence-path optimizations (2026-12-31)

* `lbm_sc_core::digest_outputs` now streams the canonical payload directly
  into SHA-256 instead of assembling an intermediate `Vec<u8>`; the digest is
  byte-identical (`sc_digest_outputs` 284 → 124 ns/op locally).
* `lbm_sc_runtime::evidence::canonical_evidence_json` formats numbers and
  hashes directly into its single output buffer, removing per-field `String`
  and `hex::encode` allocations while producing the exact same canonical JSON
  and `evidence_digest`.
