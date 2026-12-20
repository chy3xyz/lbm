# Fuzzing 0.1 — Deterministic Untrusted-Input Campaign

Status: implemented by `lbm-fuzz` (library, `lbm-fuzz` binary, tests in
`crates/lbm-fuzz/tests/campaign.rs`) and the cargo-fuzz targets in `fuzz/`;
wired into `scripts/check.sh`, `scripts/fuzz-targets.sh` and the `fuzz` /
`fuzz-targets` jobs of `.github/workflows/ci.yml`.

## 1. Scope

Every boundary that consumes untrusted bytes:

1. `parse_module` → `from_parsed` → `verify` → `Runtime::run`;
2. `Capsule::decode` → `encode` → `accept` (SCP container);
3. `Registry::decode` → `encode` (registry image).

## 2. Determinism

The generator is a dependency-free xorshift64* PRNG seeded by
`splitmix64(iteration + 1) ^ base_seed`. Every input depends only on
`(base_seed, iteration)`:

* `FuzzConfig { base_seed, iterations }` (defaults: `0x4C424D5F46555A5A`
  ("LBM_FUZZ") and `10_000`);
* `input_for(base_seed, iteration)` reproduces any input;
* `FuzzFailure { base_seed, iteration, stage, message, input }` is returned on
  the first violation, and the CLI saves `input` under `fuzz-artifacts/` and
  prints the exact command to reproduce.

## 3. Generator

Seed corpus (`seed_corpus()`): the five canonical built-in examples, two SCP
capsules (with a capability request and an evidence reference), the empty
capsule, and the populated + empty registry images.

Per iteration (`generate`):

* random bytes (small or ~1–3 KiB);
* random tails behind `LBM`, `LBMSCP01`, `LBMREG01` prefixes;
* mutation of a corpus seed with 0–8 rounds of: bit flip, byte overwrite,
  truncate, extend, zero/overwrite/duplicate/delete range, byte swap, burst
  XOR, 2-byte field saturation (TLV tags/lengths/counts), byte insertion.
  Zero-round rounds are included on purpose so valid seeds reach the verifier
  and runtime every campaign. Inputs are capped at `MAX_INPUT_BYTES = 16 KiB`.

## 4. Invariants

For every input, and for each input that parses/canonicalizes/decodes:

* no panic anywhere (each input runs inside `catch_unwind`; a panic is a
  `FuzzFailure` with stage `panic`);
* canonicalization is idempotent and hash-stable: canonical bytes re-parse,
  re-canonicalize to identical bytes and identical `ModuleHash`,
  `semantic_eq` agrees;
* `encode_module(canonical.module())` reproduces the canonical bytes;
* `decode_module` agrees with `parse_module` + `from_parsed`;
* verification report is self-consistent (`accepted() ==
  diagnostics.is_empty()`), an accepted token's `module_hash()` matches, and
  every verified module is run through `Runtime::run` with `DenyAllHost`
  (structured errors allowed, panics not);
* a decoded capsule/registry re-encodes and decodes back to equal values;
  `accept` under the default policy is total.

`FuzzStats` counts `iterations`, `parsed`, `canonicalized`, `verified`,
`executed`, `capsule_decoded`, `registry_decoded`; the test suite asserts the
deep stages stay non-zero for its fixed seed.

## 5. Running

```sh
cargo test -p lbm-fuzz
cargo run -p lbm-fuzz -- --seed 0x4c424d5f46555a5a --iterations 100000
# environment fallbacks: LBM_FUZZ_SEED, LBM_FUZZ_ITERATIONS
```

`scripts/check.sh` runs a 20k-input campaign; CI runs a dedicated 100k-input
fuzz job in addition to the full gate. A failing campaign exits non-zero, writes
the offending input to `fuzz-artifacts/`, and prints the reproduction command.

## 6. Coverage-guided targets (`fuzz/`, cargo-fuzz)

`fuzz/` is a separate cargo-fuzz crate (excluded from the workspace, depends
only on `libfuzzer-sys` and the local `lbm-fuzz`) with five targets:

| Target | Entry point in `lbm-fuzz` | Boundary |
|--------|---------------------------|----------|
| `parser` | `fuzz_parser` | parse → canonicalize → idempotence, encode, decode agreement |
| `verifier` | `fuzz_verifier` | parser checks + verifier report consistency |
| `runtime` | `fuzz_runtime` | verifier checks + execution of every accepted module (`DenyAllHost`, default fuel-only config) |
| `capsule` | `fuzz_capsule` | SCP capsule decode → encode → decode round-trip, total `accept` |
| `registry` | `fuzz_registry` | registry image decode → encode → decode round-trip |

The invariant bodies live in the dependency-free `lbm-fuzz` library and panic
on violation (a libFuzzer crash); the files under `fuzz/fuzz_targets/` are
three-line wrappers. `fuzz_all` runs every boundary in one pass.

### Committed corpora

`fuzz/corpus/<target>/seed-NN.bin` are the committed seed corpora:
`lbm-fuzz --write-corpus fuzz/corpus` regenerates them deterministically from
`corpus_seeds()` (five canonical examples feed `parser`/`verifier`/`runtime`;
two capsules plus the empty capsule feed `capsule`; the populated and empty
registry images feed `registry`). Two regression tests in
`crates/lbm-fuzz/tests/campaign.rs` replay every committed file through its
target entry point and assert the committed set equals the generated set, so
the corpora cannot silently drift.

### Running

```sh
cargo install cargo-fuzz --locked          # once, needs a nightly toolchain
./scripts/fuzz-targets.sh 20               # 20 s per target, scratch corpus
cargo +nightly fuzz run parser fuzz/corpus/parser -- -max_total_time=60
```

`scripts/fuzz-targets.sh` copies `fuzz/corpus/<target>/seed-*.bin` into a
scratch directory (`target/fuzz-corpus/<target>`) before starting libFuzzer,
so newly discovered inputs never modify the committed corpus. CI runs all
five targets for 20 s each in the `fuzz-targets` job.

## 7. Limits

The deterministic campaign is coverage-guided-less mutation fuzzing with a
fixed generator; it provides reproducible regression coverage and
panic-freedom evidence for the handled inputs, not a proof of absence of bugs.
The cargo-fuzz targets add coverage guidance but still do not prove absence
of bugs; the production exit criterion is a clean 72-hour campaign.

## 8. 72-hour campaign gate tooling

`scripts/fuzz-campaign.sh` automates the ADR-023 gate without running it during
a normal build. It seeds a fresh scratch corpus per target from the committed
`fuzz/corpus/<target>/seed-*.bin`, accepts optional real-world seeds through
`LBM_FUZZ_EXTRA_CORPUS`, pins the toolchain/commit in `toolchain.txt`, keeps
libFuzzer logs and crash artifacts under `--out`, and calls
`scripts/fuzz_report.py` to emit `report.json` (`lbm-fuzz-campaign/1`) and
`report.md`. The report marks `gate.pass` true only for all five targets with
at least 72 hours each, zero crashes and zero artifacts.

```sh
./scripts/fuzz-campaign.sh --dry-run
./scripts/fuzz-campaign.sh --seconds 60 --targets parser --out target/fuzz-campaign/smoke
./scripts/fuzz-campaign.sh --parallel --out target/fuzz-campaign/72h-run
```

The scripts are evidence tooling, not evidence of a completed campaign. A clean
run still needs a dated ADR-023 addendum; see
[FUZZ-CAMPAIGN.md](../security/FUZZ-CAMPAIGN.md).
