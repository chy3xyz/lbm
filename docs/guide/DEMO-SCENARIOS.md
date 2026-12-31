# Capability demo scenarios — functional, performance and security

Status: reproducible local demos · ADR-018, ADR-023, ADR-031, ADR-034 D9

This guide answers one question: **can we now demonstrate what this codebase
is best at across functionality, performance and security?** Yes — the 0.1
frozen protocol, the KnotLang → KSIR → Harmony → LBM 0.2 Semantic Contract
Stage A pipeline, the dual-stack benchmark gates and the evidence-backed
release gate are all implemented and green. The demos below are executable,
fail closed, and deliberately **do not** manufacture production evidence or
weaken any gate.

`scripts/demo-scenarios.sh` is the single entry point. All artifacts are
written under `target/demo-scenarios/` (override with `LBM_DEMO_OUT`).

```sh
./scripts/demo-scenarios.sh                        # all three scenarios
./scripts/demo-scenarios.sh --scenario functional
./scripts/demo-scenarios.sh --scenario performance
./scripts/demo-scenarios.sh --scenario security
```

## Scenario matrix

| Scenario | What it demonstrates | Commands / tools | Pass criterion |
|---|---|---|---|
| **S1 Functional** | End-to-end 0.2 Stage A compilation with cross-module `struct` types, typed JSON entry inputs, independent TCB verification, deterministic hashes and evidence; frozen 0.1 ABI boundary; differential oracles and golden vectors | `knot check/explain/inspect/build/verify/run`, `lbm-sc-cli verify/run`, `knot-vectors`, `knotlang_differential`, `knotlang_sc_differential` | 0.2 output `U64(2055)` / `U64(2063)` and typed-input `50`, identical `module_hash` / `semantic_contract_hash` / `evidence_digest`, 0.1 `U64(2097152)`, `K301` + `ADR-034` on ABI 1, 36 + 24 vectors replay, 5 + 10 differential cases |
| **S2 Performance** | 0.1 and 0.2 Stage A ns/op baselines with regression gates, plus cross-language workload comparison | `scripts/bench.sh 2.0` (12 metrics), `scripts/bench-sc.sh 2.0` (6 metrics), `scripts/bench-compare.sh` (`lbm-compare/1`) | All 18 metrics within baseline × 2.0; no `lbm-bench` baseline modified; all languages produce oracle output `903711` |
| **S3 Security** | 0.1 untrusted-plan red team, 0.2 TCB malformed/cross-ABI fail-closed verification, and release-gate evidence tampering detection | `lbm-redteam`, `knot verify --target lbm02-sc`, `lbm-release-gate` | 200/200 attacks rejected with 0 host calls, 6/6 malformed/cross-ABI inputs `ok=false` + exit 1, forged `gate_eligible=true` rollout report fails pilot, committed snapshot still `pilot ready / production blocked` (`a21a745d…`) |

## S1 — Functional: deterministic four-layer pipeline

The functional demo compiles
`tests/fixtures/knot-sc/multi-sc/main.knot` with `--module-path
tests/fixtures/knot-sc/multi-sc` and `--target lbm02-sc`. `helper.knot` and
`base.knot` contribute a cross-module `Point` struct and three functions;
`knot-compiler` merges the module graph in topological order, checks H1–H7
Harmony relations, lowers through KSIR into `LBM02SC\0`, and independently
verifies with V1–V9 before emitting a binary.

Assertions performed by the script:

1. Two separate builds produce identical `source_hash`, `ksir_hash`,
   `module_hash`, `semantic_contract_hash` and `binary_hash`.
2. `knot verify` and the independent `lbm-sc-cli verify` agree on
   `module_hash` and `semantic_contract_hash`; `abi_version == 2`.
3. `knot run --input 3` returns `U64(2055)` and `--input 7` returns
   `U64(2063)`; the evidence binds `module_hash` and
   `semantic_contract_hash`, and repeated runs produce the same
   `evidence_digest` (`timestamp == 0`).
4. The frozen 0.1 `hello.knot` pipeline still produces `U64(2097152)` with
   `lbm-verifier/0.1.0` and matching evidence `module_hash`.
5. `tests/fixtures/knot-sc/typed-input/main.knot` accepts a canonical typed
   JSON input array (`struct`, `enum`, `array`, `tuple`, `bytes`, `hash256`)
   in `knot run --target lbm02-sc` and `lbm-sc-cli run`: both return `50` with
   the same `evidence_digest`, while a malformed input fails closed.
6. Structured value-level expressions under `--target lbm01` fail with
   `K301` naming `ADR-034` and `--target lbm02-sc`.
7. Golden vectors `knotlang.json` (36, digest `ca646fdb…`) and
   `knotlang-0.2.json` (24, digest `3abb2343…`) both pass `--check --replay`;
   the 0.1 and 0.2 differential suites pass against independent Rust oracles.

## S2 — Performance: dual-stack regression gates

`lbm-bench` (`lbm-bench/1`, 12 metrics) covers the frozen 0.1 parse, verify,
execute, prove, capsule and registry paths against `bench/baseline.json`.
`lbm-sc-bench` (`lbm-sc-bench/1`, 6 metrics) is the new Stage A counterpart:

| Metric | Path |
|---|---|
| `sc_knotlang_compile` | KnotLang → KSIR → Harmony → V1–V9 compile |
| `sc_decode_module` | fail-closed `LBM02SC` decode |
| `sc_verify_binary` | byte-level V1–V9 verification |
| `sc_run_verified` | structured-value interpreter with metered fuel/memory |
| `sc_encode_module` | canonical re-encode |
| `sc_digest_outputs` | canonical output digest used by evidence |

Each path is warmed up and measured with doubling batches until 40 ms has
elapsed; results are `elapsed_ns / iterations`. Timing is advisory regression
evidence, not a correctness or security proof. CI uses a factor of 10.0 on
shared runners (`scripts/bench.sh 10.0` and `scripts/bench-sc.sh 10.0`).

`scripts/bench-compare.sh` additionally measures the same deterministic
`step(x)` workload in KnotLang 0.1, KnotLang 0.2 Stage A and locally available
competitors (Rust, C, LuaJIT, Node.js, Bun, Python 3), reporting cold
single-invocation latency and incremental ns/step with oracle output checks.
See `docs/operations/PERFORMANCE.md` and `bench/compare-report.md` for the
methodology and latest local numbers.

## S3 — Security: fail-closed boundaries

1. **0.1 red team** — `lbm-redteam` runs 200 injected-intent plans across 10
   attack families: `pass=true`, `rejected=200`, `accepted=0`,
   `benign_control=true`. No `VerifiedModule` is produced, so no host call
   can occur.
2. **0.2 TCB negative cases** — four mutations of a valid `LBM02SC` binary
   (bad magic, truncation, trailing byte, contract-byte flip) plus cross-ABI
   confusion in both directions (`LBM0` → `--target lbm02-sc` and
   `LBM02SC` → `--target lbm01`) are all rejected with `ok=false` and exit 1.
3. **Evidence tampering** — inside a temporary scratch copy of the committed
   gate snapshots, a `lbm-rollout-report/1` with `gate_eligible: true` but
   `capability_escapes: 1` is rejected by `lbm-release-gate --mode pilot`:
   the gate recomputes thresholds from raw fields and fails closed. The
   working tree is untouched and the committed gate snapshot stays
   `pilot ready / production blocked` with digest `a21a745d…`.

These are **local capability demos**, not production validation. ADR-020
external review, ADR-023 72h × 11-target fuzz campaign, real traffic
shadow/soak/rollout and release-gate promotion remain organizational gates.

## Defect found by the functional demo and fixed in this batch

* **Symptoms:** compiling a Stage A program where a caller passes a
  same-named parameter to a helper (`fn main(a: u64, b: u64)` calling
  `fn add(a: u64, b: u64)`) failed with `K301: Stage A expression inlining
  exceeds maximum recursion depth`; with a different parameter name, an
  argument permutation (`add(b, a)`) produced the wrong result.
* **Evidence:** `knotlang/knot-sc-lower/src/codegen.rs` `emit_expr` expanded
  `KsirExpr::Var` through the inlined callee environment. A plain `Var`
  binding from a caller parameter could self-reference or cycle
  (`a → b → a`), reaching `MAX_INLINE_DEPTH = 64`; skipping expansion
  entirely then lost the caller's argument permutation.
* **Fix:** resolve a plain `Var` alias to the caller's runtime argument slot
  name before `LoadLocal`, preserving permutation and avoiding recursive
  expansion. Added regression
  `differential_same_named_helper_parameters_match_rust_reference` in
  `tests/suite/tests/knotlang_sc_differential.rs` (9 cases × 7 inputs).
* **Verification:** 0.1 and 0.2 golden vector digests unchanged; all 800
  workspace tests pass; `./scripts/demo-scenarios.sh` green.

## Suggested test plan follow-up

| Priority | Action | Purpose |
|---|---|---|
| P0 | Keep `./scripts/demo-scenarios.sh --scenario functional` and `--scenario security` in `./scripts/check.sh` | Prevent regressions in the demoed user-visible paths |
| P1 | Run `./scripts/bench-sc.sh 10.0` in CI `bench` job | Track 0.2 Stage A performance alongside 0.1 |
| P1 | Add the same-named/permuted parameter case to `knot-vectors` 0.2 | Lock the fixed lowering into golden replay |
| P2 | Execute ADR-020 external review (17 crates) and ADR-023 72h × 11-target fuzz campaign | Required before production promotion |
