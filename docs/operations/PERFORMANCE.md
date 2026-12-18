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
