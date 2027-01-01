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

| Implementation | Cold single (µs) | Kernel (ns/step) | × fastest |
|---|---:|---:|---:|
| KnotLang 0.1 (LBM ABI 1) | 2001.1 | 652 | 163.0 |
| KnotLang 0.2 Stage A (LBM02SC ABI 2) | 2918.5 | 449 | 112.2 |
| Rust (rustc -O) | 1627.0 | 4 | 1.0 |
| C (clang -O2) | 1468.8 | 4 | 1.0 |
| LuaJIT | 3243.1 | 7 | 1.8 |
| Node.js (V8) | 27382.0 | 32 | 8.0 |
| Bun (JavaScriptCore/V8) | 7965.0 | 8 | 2.0 |
| Python 3 | 34097.3 | 64 | 16.0 |

Interpretation:

* Cold start of KnotLang (`~2.0–2.9 ms`) is in the same range as native C /
  Rust and roughly **9–14× faster** than Python / Node.js on this host,
  because the release CLI is a single statically linked binary without a
  VM start-up.
* Hot `kernel_ns` is **not** instruction-level equivalence: every KnotLang
  call executes a verified, fuel/memory-metered module and emits a
  deterministic evidence record, while competitor numbers measure an
  unverified in-process function. The 163× / 112× ratio is the current
  price of that trust boundary plus an interpreter.
* Stage A is now **~1.45× faster than frozen 0.1** on this scalar workload
  (449 vs 652 ns/step) after zero-allocation canonical value metering:
  `value_encoded_len` and `canonical_eq_values` share the `ValueSink` path
  with `encode_value`, and `digest_outputs` streams directly into SHA-256.
  Fuel, memory accounting, traps, hashes and evidence digests are unchanged.
* Byte-level verification and decoding avoid repeated canonical encoding:
  `encode_module_with_binding` / `decode_module_with_binding` compute the
  canonical section bytes and `EvidenceBinding` in a single pass, and
  `lbm_sc_verifier::verify` reuses that binding for V1/V5/V9. Local
  `sc_decode_module` improved 34763 → 18320 ns/op and `sc_verify_binary`
  82950 → 37282 ns/op, with byte-identical hashes and diagnostics.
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
* `bench/sc-baseline.json` was refreshed from five median samples to lock in
  the optimization gains (`sc_run_verified` 3459 → 1278 ns/op,
  `sc_verify_binary` 132353 → 58057 ns/op, `sc_decode_module` 50533 →
  31512 ns/op, `sc_digest_outputs` 284 → 224 ns/op, `sc_encode_module`
  24308 → 20024 ns/op, `sc_knotlang_compile` 538167 → 407206 ns/op). Every
  metric is tighter than the previous baseline; the local 2.0 and CI 10.0
  regression factors are unchanged.
