# LBM production readiness roadmap

Status: living plan · Snapshot: 2026-12-24

This document turns the "MVP → production" gap analysis into an ordered,
verifiable work plan. The MVP is a single-process reference implementation with
a complete trust-boundary story for the 0.1 language, the 0.1.1 extensions and
the post-0.1 side rails (proof, SCP, registry, WASM, fuzz). Production requires
deployable, operable and auditable behaviour around that core.

Priorities:

* **P0** — blockers for handling real permissions or real data.
* **P1** — required before a team pilot or external trial.
* **P2** — platform scale, ecosystem and long-term evolution.

Effort figures are rough engineer-days (one engineer familiar with the code).

## Current snapshot

| Area | State at snapshot |
|------|-------------------|
| Acceptance criteria | 26 rows in `LBM-0.1.md` §6: 23 MVP rows plus lifecycle (24, ADR-008), registry durability (25, ADR-009) and deterministic deadlines (26, ADR-010); security gate recorded in ADR-011 |
| Tests | 973 passing, 0 failed (`cargo test --workspace`), green on stable and on MSRV Rust 1.85.0 |
| Quality gate | `./scripts/check.sh`: fmt, `clippy -D warnings`, workspace tests, 20k deterministic fuzz inputs, functional + security demo scenarios; CI also runs rustdoc (`docs`) and 0.1 + 0.2 benchmark regression (`bench`) jobs |
| Pinned fixtures | 5 fixtures unchanged; pinned hashes in README |
| Dependencies | `sha2` 0.10 (+ 0.11.0 pinned in `Cargo.lock` for the `ed25519-dalek` 3 chain), `serde`/`serde_json`, `thiserror`, `hex`, `ed25519-dalek` 3.0.0 (`curve25519-dalek` 5.1.0); no `unsafe` anywhere; `cargo audit` and `cargo deny check` clean |
| CI | `check` matrix Linux/macOS/Windows × {stable, 1.85.0}; `docs` (`RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps`); `bench` (`scripts/bench.sh 10.0`, `scripts/bench-sc.sh 10.0`); `fuzz` (100k campaign); `fuzz-targets` (cargo-fuzz, 5 targets); `security` (cargo-audit, cargo-deny, SBOM); tag-driven `release` workflow (keyless Sigstore signatures + provenance attestations, SBOM attached) |
| Governance | `docs/SEMVER.md`, `CHANGELOG.md`, `#![deny(missing_docs)]` on every library crate, `tests/suite/tests/governance.rs` (ADR-019); signed policy bundles + operations runbooks (ADR-021); Stage 0 gate tooling (`docs/security/SECURITY-REVIEW-CHECKLIST.md`, `docs/security/FUZZ-CAMPAIGN.md`, `scripts/fuzz-campaign.sh`) prepared but neither gate run; `lbm-release-gate` aggregates all Stage 0–3 evidence into one `lbm-release-gate/1` pilot/production go/no-go decision (`docs/security/RELEASE-GATE.md`), pilot currently `ready`, production `blocked`; `lbm-flywheel` closes the local Stage 4 loop (rejected plans → fuzz seeds + `docs/TRANSPARENCY.md`); `lbm-install-check` exercises exit criterion 6 offline on one platform (stage → unpack → smoke-test the release binary, `docs/guide/INSTALL-VERIFICATION.md`), multi-platform half runs in the release workflow; `lbm-delegation` delivers the P2-4 host-side delegation protocol (ADR-029, `docs/guide/DELEGATION.md`); `lbm-shadow`, `lbm-soak` and `lbm-live-trust` supply the Stage 1/2/3 production evidence artifacts whose gate checks promote only at threshold (ADR-031), with `scripts/soak.sh`, `scripts/live-release-trust.sh`, a ready-to-send external-review package and a pilot rollout playbook; the ADR-032 hardening batch makes both Stage 0 waivers evidence-promotable, validates type annotations, hardens broker path handling and adds Windows soak RSS |

## P0 — required before handling real permissions or data

| ID | Work item | Gap today | Definition of done | Effort | Status |
|----|-----------|-----------|--------------------|--------|--------|
| P0-1 | Runtime capability lifecycle | `expiry`, `revocation_id` were data only; nothing checked them at call time | Host hooks (`now`, `is_revoked`) + `grant_state`; interpreter refuses expired/revoked grants before `CapabilityHost::invoke`; CLI `run --now/--revoke`; tests + ADR | 1–2 | **Done** (ADR-008) |
| P0-2 | Deterministic deadlines and host-call isolation | Timeout is wall-clock `elapsed()` polled per instruction; a blocking `CapabilityHost::invoke` cannot be interrupted | Document deterministic fuel-only mode; move deadlines to host-provided monotonic budgets or run host calls with cancellation/timeout; deterministic tests for deadline behaviour | 3–5 | **Done** (ADR-010): fuel-only is the default (`timeout_ms == 0` = no wall-clock deadline, default config 0); wall-clock guard is opt-in and capped by the module budget; `invoke_within(request, Option<HostCallBudget>)` hands the host remaining ms; `CAPABILITY_TIMEOUT` error code maps to `Timeout`; deadline re-checked after return (late result/emission discarded); 5 deadline tests + CLI fuel-only check; blocking-host obligation documented |
| P0-3 | Decide the production execution engine | WASM backend is a numeric differential-testing backend (no capabilities/bytes, tested under Node only) | Either integrate a Rust WASM engine with fuel/memory metering for untrusted numeric code, or state explicitly in README/spec that the interpreter is the only production engine and WASM is diagnostic | 3–8 | **Done** (ADR-013): decision recorded — `lbm-runtime` driven interpreter is the only production execution engine; `lbm-wasm` is diagnostic-only (no metering, no capabilities/bytes, no trust token, never called by `run`), stated in crate docs, `WASM-0.1.md`, README and system-architecture; a metered engine requires a new ADR |
| P0-4 | Crash-safe registry persistence and concurrency | `lbm-registry` writes `registry.lbmreg` and objects with plain `fs::write`; no temp-file rename, fsync, locking, recovery, or migration | Atomic temp+rename writes, fsync, advisory lock rejecting concurrent writers, integrity re-check on load, recovery test simulating a partial write, on-disk format version + migration hook | 3–5 | **Done** (ADR-009): atomic temp→fsync→rename→dir fsync; `RegistryLock` (`create_new` `registry.lock`), CLI holds it across load→save; load re-checks every object (`CorruptObject`); stale `.tmp` swept; version gate + `migrate_image` hook; 7 durability tests + CLI lock/corruption test |
| P0-5 | Trust store and signed evidence | SCP accepts a single `trusted_signer`; no key rotation/revocation, no capsule freshness/replay window; execution evidence is unsigned | Multi-key trust store with key ids and rotation; capsule timestamp/nonce policy; host-signed execution evidence; documented key-management procedure | 3–5 | **Done** (ADR-012): `TrustStore`/`TrustedKey` (rotation overlap, validity windows failing closed without a clock, revocation, `UnknownSigner`/`SignerRevoked`/`SignatureOutsideValidity`), capsule wire v2 with `issued_at` + 16-byte `nonce` (v1 still decodes), `FreshnessPolicy` + `ReplayWindow`/`accept_with_replay`, `SignedEvidence` (Ed25519 over the evidence digest, encode/decode/verify), CLI `run --evidence-key/--evidence-signer` + `evidence_digest`; `docs/operations/KEY-MANAGEMENT.md`; 5 tests in `trust.rs` + CLI test |
| P0-6 | Security engineering gate | No coverage-guided fuzzing, no `cargo-audit`/`cargo-deny`, no SBOM, no `SECURITY.md`, CI only on Linux/stable (MSRV 1.85 untested) | `cargo-fuzz` targets for parser/verifier/runtime/capsule/registry with committed corpora; audit/deny/SBOM job; `SECURITY.md`; CI matrix Linux/macOS/Windows × stable + 1.85; signed release artifacts | 4–6 | **Done** (ADR-011): 5 cargo-fuzz targets in `fuzz/` + committed corpora + `scripts/fuzz-targets.sh` (locally built, ~150k–200k execs each clean); `deny.toml` + `cargo audit`/`cargo deny check` clean (RUSTSEC-2026-0620 fixed by `ed25519-dalek` 3.0.0 / `curve25519-dalek` 5.1.0, `sha2` 0.11.0 pinned for MSRV); deterministic CycloneDX SBOM `scripts/sbom.py`; `SECURITY.md`; CI matrix tested locally on 1.85; tag release workflow with keyless Sigstore signing + provenance attestations (`docs/RELEASE.md`) |
| P0-7 | External review | No independent security review of the parser, verifier, interpreter or capability host | Third-party review scoped to the TCB crates; findings triaged and fixed with regression tests | depends on team | **Waived** (ADR-020): no review has been performed; written risk acceptance limits use to a controlled pilot with compensating controls and reopens before any public production release. Exit criterion 2 remains unmet |

## P1 — required before a team pilot or external trial

| ID | Work item | Gap today | Definition of done | Effort | Status |
|----|-----------|-----------|--------------------|--------|--------|
| P1-1 | Real model generation loop | Only `RuleModel`/`PlanModel` deterministic stand-ins; no provider adapter, no validate-and-repair retry, no cost/time caps, no adversarial plan corpus | Provider-agnostic plan-generation trait impl (HTTP adapter behind a feature or separate crate); failures fed back into bounded repair attempts; plan validation corpus including malformed/adversarial plans | 5–8 | **Done** (ADR-015): `RepairingIntentModel` trait + bounded `generate_with_repair` (default 3 attempts) feeding typed `Rejection { attempt, stage, messages }` (parse → lower → generation policy → canonicalize → verify) back to the provider; `IntentModelAdapter` over existing models; `JsonLinesModel` sidecar bridge (one compact-JSON plan per line, no network dependency); `GeneratedProgram` on success, `RepairExhausted` with history on exhaustion; 5 tests including an adversarial plan corpus |
| P1-2 | Proof engine depth | SMT-LIB2 is exported, not solved or checked; interval analysis treats `CALL` as `Unknown` and SMT export rejects it; 4 properties; bounded enumeration is single-threaded and capped at 1,000,000 | External solver invocation with timeout and model validation; interprocedural interval analysis; optional proof certificates re-checkable without re-running the engine; parallel enumeration | 8–12 | **Done** (ADR-016): `solve_with_solver` external solver process with wall-clock timeout, `unsat`→Proved, `sat` models decoded and re-executed on the reference interpreter before `Refuted`, `unknown`→Unknown; interprocedural interval (callee entry bound to caller argument abstractions, hulled returns, recursion stack); `IntervalCertificate` + `prove_static_certified` + `check_interval_certificate` local re-check without the fixpoint; parallel deterministic bounded enumeration (up to 16 workers, smallest-index counterexample); SMT `CALL` inlining; 4 certificate/solver tests + 5 existing proof tests |
| P1-3 | Machine-readable output and observability | Only `inspect --json`; `verify`/`run`/`prove` print text; library has no event/metrics hooks | `--json` for all commands (stable schema), library-level event callback or tracing feature, diagnostic-code reference covering every `DiagCode` | 3–5 | **Done** (ADR-017): every CLI command accepts `--json` and prints one `lbm-cli/1` envelope `{schema,command,ok,data,error}` (errors keep the envelope and exit codes; `run --json` includes outputs/evidence/events; schema documented in `docs/guide/observability.md`); `ExecutionEvent` + object-safe `EventSink` trait with `execute_with_events` and `Runtime::run_with_events`/`run_with_inputs_and_events`/`run_function_with_events` (no-op sink for existing paths, `Vec<ExecutionEvent>` recording sink); `DiagCode::ALL` + `docs/specification/DIAGNOSTICS-0.1.md` covering all 57 codes with a coverage test; 1 CLI JSON test + 3 observability tests |
| P1-4 | Performance baseline | No benchmarks or budgets; interpreter allocates per operand list and clones values | Criterion benchmarks for parse/verify/execute/prove/capsule/registry; CI regression threshold; verified-module cache; allocation reduction where benchmarks justify it | 5–8 | **Done** (ADR-018): dependency-free `lbm-bench` harness (12 metrics, `--json`, `--baseline`, `--max-regression`, ns/op over doubling batches); committed `bench/baseline.json` (`lbm-bench/1`) + `scripts/bench.sh` (default factor 2.0, `--update`); CI `bench` job (factor 10.0 for shared runners); `VerificationCache` keyed by `(module_hash, policy_hash)` (bounded FIFO, rejections never cached); interpreter borrows operands from the SSA environment instead of cloning per operand; `docs/operations/PERFORMANCE.md`; 2 performance tests. Extended with `lbm-sc-bench` (`lbm-sc-bench/1`, 6 Stage A metrics), `lbm-compare` (`lbm-compare/1`, oracle-checked cross-language cold-latency and ns/step comparison across KnotLang 0.1/0.2, Rust, C, LuaJIT, Node.js, Bun and Python 3; `scripts/bench-compare.sh`, `bench/compare-report.md`), and streaming `digest_outputs` / allocation-free `canonical_evidence_json` (byte-identical hashes and evidence digests); zero-allocation canonical value metering (`value_encoded_len`, `canonical_eq_values`, `ValueSink` shared with `encode_value`) cuts `sc_run_verified` 2308 → 790 ns/op and the Stage A hot kernel 1374 → 449 ns/step; single-pass `encode_module_with_binding` / `decode_module_with_binding` with verifier binding reuse cuts `sc_decode_module` 34763 → 18320 ns/op and `sc_verify_binary` 82950 → 37282 ns/op |
| P1-5 | API and documentation governance | No semver policy, changelog, `missing_docs` gate, rustdoc publishing; "0.1.1 extension" label vs module format 0.1.0 can confuse | Documented semver policy for public crates, changelog discipline, `#![deny(missing_docs)]` on stable crates, docs build job, explicit spec-version vs format-version note | 3–5 | **Done** (ADR-019): `docs/SEMVER.md` (crate semver rules, public API definition, changelog discipline, four version axes and auxiliary schemas); explicit note that "0.1.1 extensions" are a specification revision while modules stay format 0.1.0 / ABI 1 (`lbm --version` prints CLI, format and ABI; `version --json` exposes `cli_version`/`format_version`/`abi_version`); `CHANGELOG.md` (Keep a Changelog); `#![deny(missing_docs)]` on every library crate with all public items documented; CI `docs` job (`RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps`); `tests/suite/tests/governance.rs` asserts the gates and documents |
| P1-6 | Host policy operations | Policies are plain Rust values; no policy signing, distribution or pinning workflow beyond `policy_hash` | Signed policy bundles, documented pinning/rotation procedure, CLI surface to inspect policy hashes; runbook for policy incidents | 3–5 | **Done** (ADR-021): `SignedPolicy` in `lbm-scp` (magic `LBMPOL01` v1, canonical grant ordering, Ed25519 over `LBM-POLICY-SIGNATURE-V0.1 || policy_hash`, rejects stale embedded hash with `PolicyHashMismatch`, trust-store verification sharing rotation/validity/revocation rules); CLI `policy hash|sign|inspect|verify` and `--policy-bundle` with mandatory `--policy-key`/`--policy-hash` + optional `--policy-signer`; `docs/operations/POLICY.md` (distribution, pinning, rotation, incident runbooks) and key-management update; 5 suite tests (`policy.rs`) + CLI test |

## P2 — platform scale, ecosystem and evolution

| ID | Work item | Notes | Effort | Status |
|----|-----------|-------|--------|--------|
| P2-1 | Registry as a service | HTTP/gRPC API, authentication/authorization, multi-tenancy, replication/HA, retention and GC, quotas | 15–25 | **Product-usable single node** (ADR-024): `lbm-registry-server` with bearer-token auth, three roles, tenant-isolated registries, per-tenant quotas, verification-history retention, append-only JSONL audit, health endpoint and fail-closed integrity checks; HTTP/1.1 over `std`, no new dependencies. Replication/HA, TLS and gRPC remain out of scope. |
| P2-2 | Brokered capability expansion | Controlled `FILE_WRITE`, `NET_CONNECT`, `CLOCK_READ`, `CRYPTO_SIGN` hosts with sandboxing, per-resource limits and audit logs on each platform | 10–20 | **Product-usable opt-in hosts** (ADR-025): `lbm-capability-broker` with sandboxed create-only file writes, `host:port` network allowlist with timeouts and byte caps, logical/system clock, Ed25519 signing, quota limits and JSONL audit of accepted and denied calls; host policy grants still required, module format unchanged. |
| P2-3 | Embedding and bindings | Python/JS/Go bindings, WASM component, installers (Homebrew formula, container image), HumanView web rendering | 10–15 | **Deferred** (ADR-022) |
| P2-4 | Capability delegation chains | `delegation_policy` is opaque data; no delegation tokens or chain verification across modules/capsules | 8–12 | **Product-usable host-side protocol** (ADR-029): `lbm-delegation` issues signed, attenuating tokens (Ed25519, root anchored in `TrustStore`, delegatee key pinned per hop, depth ≤ 8, time windows, revocation list, `DELEGATION_ALLOWED` = bit 0 of `delegation_policy`) and verifies chains for host-side module binding (`docs/guide/DELEGATION.md`); 22-case campaign, 6 suite tests, CLI. Module format/verifier/runtime unchanged; in-runtime capability flow stays out of scope |
| P2-5 | Interop and standardisation | Conformance suite + golden vectors for third-party implementations, stable specification beyond Architecture Draft | 10–15 | **Deferred** (ADR-022); golden vectors delivered (ADR-028): `lbm-vectors` generates, drift-checks and replays `tests/vectors/vectors.json` (parse/plan/verify/execute) for third-party conformance (`docs/guide/GOLDEN-VECTORS.md`), complemented by JSON Schema shape contracts
in `tests/schemas/` validated by `lbm-schema` (`docs/guide/JSON-SCHEMA.md`) —
external standardisation still outside repository control |
| P2-6 | Forward compatibility and migration | Unknown TLV tags are rejected in 0.1; future minor versions need optional-tag skipping, module feature negotiation, migration tooling | 5–8 | **Deferred** (ADR-022); analysis tooling added (ADR-027): `lbm-compat` classifies unknown sections/TLVs, negotiates compatibility and checks migration feasibility (`docs/guide/COMPAT.md`) — still requires a format revision to close |
| P2-7 | MCP agent interface | Model Context Protocol server so AI agents can call build/verify/run/prove without shelling out to text CLI | 2–4 | **Done** (ADR-026): `lbm-mcp` stdio JSON-RPC server exposing four tools as a thin CLI adapter returning verbatim `lbm-cli/1` envelopes; `LBM_BIN` pinning, host-controlled policy, no new dependencies, no authority change; 15 protocol and round-trip tests |

### Capability demo scenarios

`scripts/demo-scenarios.sh` (`--scenario functional|performance|security|all`,
`docs/guide/DEMO-SCENARIOS.md`) packages three reproducible capability demos:
0.2 Stage A multi-file compilation/verification/execution with deterministic
hashes/evidence and the frozen 0.1 boundary; dual-stack 0.1 + 0.2 performance
regression gates (`lbm-bench` 12 metrics, `lbm-sc-bench` 6 metrics,
`bench/sc-baseline.json`); and fail-closed security boundaries (0.1 red team,
0.2 malformed/cross-ABI rejection, forged rollout-evidence rejection). These
are local capability demos and do not substitute for ADR-020 external review,
ADR-023 72h fuzz campaign or real production rollout evidence.

### Production validation evidence tooling (ADR-031)

The machinery for all four open production-gate items is delivered without
changing any 0.1 format: `lbm-shadow` verifies `ProgramPlan` JSONL in shadow
mode without executing (`lbm-shadow-report/1`), `lbm-soak` runs a sustained
verify/execute/registry workload with RSS/latency/registry/drift sampling
(`lbm-soak-report/1`), `lbm-rollout` aggregates sanitized
shadow→canary→GA-10→GA-50→GA-100 summaries and kill-switch drills
(`lbm-rollout-report/1`, `docs/guide/ROLLOUT.md`), and `lbm-live-trust` captures
`cosign verify-blob` plus `gh attestation verify` for a real tagged release
(`lbm-live-release-trust/1`). `lbm-release-gate` promotes `stage1-real-traffic`,
`stage2-soak`, `stage3-rollout` and `stage3-live-release-trust` only when the
optional evidence exists, is well formed and meets recomputed thresholds;
malformed evidence fails closed. The committed shadow fixture (synthetic, 34
unique plans) and 8-second soak smoke report stay below threshold
(`gate_eligible: false`), and no rollout, live release-trust, fuzz-campaign or
security-review report is committed. The external-review package
(`docs/security/EXTERNAL-REVIEW-PACKAGE.md`) and pilot rollout playbook
(`docs/operations/PILOT-ROLLOUT.md`) are ready for human/organizational
execution; ADR-020 and ADR-023 remain waivers until real evidence exists.

### 0.1.1 trust-hardening batch (ADR-032)

Closes the code-level gaps found in the post-ADR-031 review without changing
any 0.1 format: `stage0-72h-fuzz` and `stage0-external-review` are now
evidence-backed optional checks (absent report keeps the ADR-020/ADR-023
`Waived` status; `tests/fuzz-campaign/report.json` and
`tests/security-review/report.json` promote them only from recomputed,
complete fields; malformed reports fail closed even in pilot); the verifier
enforces type-annotation shape and semantic-tag consistency
(`INVALID_SEMANTIC_ANNOTATION`, `SEMANTIC_TAG_CONFLICT`, `TYPE-0.1` §1.1);
`lbm-capability-broker` opens or creates first and verifies the handle against
the canonical path under the root (Unix `(dev, ino)`) with handle-capped
reads; `lbm-soak` samples RSS on Windows via PowerShell `WorkingSet64`; the
local gate mirrors the MSRV 1.85.0 clippy job. The committed gate snapshot is
unchanged (`pilot ready`, `production blocked`); no Stage 0/3 evidence report
is committed by this batch.

### 0.2 capability values — exploratory prototype (non-normative)

`lbm-capval` prototypes in-module and cross-module capability values (ADR-030,
proposed and not accepted): typed `cap<E>` values, affine ownership, structured
`if`/`else` with optional branch result bindings (`yield`, plain types join
exactly and capability bounds join to their union), capability-invariant
bounded loops, loop-carried bindings with a trailing `continue`, early
loop exit with `break` and early `Return` from loops (explicit
`(init, binding, result)` tuples with monotone non-increasing carried
capability bounds, nested carries allowed, not general phi joins), static
derivation with fail-closed runtime fallback, root-pooled
quotas, hash-pinned components (imports pin `(proto_hash, exported function)`,
the linker verifies every reachable module and capability handles keep their
defining module and root pool across boundaries) and prototype encodings
(`docs/specification/CAP-VALUES-0.2-DRAFT.md`, ADR-033; 100-case module
campaign, 21-case component campaign with committed reports, and the exported
`lbm-capval-diagnostics/1` catalog of 66 codes with reporting stages, plus
`lbm-capval fuzz` and the `capval_codec` cargo-fuzz target; the shared
`lbm-schema` validator checks five committed exports against JSON Schemas in
`tests/schemas/`). The 0.1 module format,
verifier, runtime and pinned hashes are unchanged; ADR-033 decides the §10
semantic baseline (structured carries rather than general phi or a separate
`while`, early `Return` guarded by loop-entry frozen-capability checks,
union-only branch joins, monotone carried bounds, fail-closed runtime
derivation and exact hash-pinned signatures). General phi joins, a
region/borrow discipline, in-runtime dynamic delegation, package resolution
beyond hash pins and P2-3 bindings remain out of scope.

### 0.2 Semantic Contract Stage A (ADR-034 accepted)

`docs/decisions/ADR-034-0.2-semantic-contract-proposal.md` and
`docs/specification/LBM-0.2-SEMANTIC-CONTRACT-DRAFT.md` specify the accepted
additive `LBM02SC\0` / ABI 2 Stage A revision that unblocks the ARCH-003
§5.1–§5.3 value-level structured types and §8.5 semantic fidelity previously
marked DEFERRED (`K301`) under the frozen 0.1 ABI. Stage A covers `struct`,
`enum`, tuple, fixed array, `Option<T>` and `Result<T, E>` with canonical tagged
encoding, stable `SC-T001`–`SC-T007` traps and a KSIR-hash-pinned three-source
`SEMANTIC_CONTRACT` section; Stage B (additional integer widths, deterministic
floats, executable `string`) and first-class `cap<E>` capability values stay
separate (`capval` remains independent per ADR-030/033). Implemented in
`sc/lbm-sc-{core,verifier,runtime,cli}` and `knotlang/knot-sc-lower` with
`knot --target lbm02-sc`, `tests/vectors/knotlang-0.2.json` and 0.2
cargo-fuzz targets, 0.2 differential oracle tests, append-only local-slot
opcodes (`LOAD_LOCAL`/`STORE_LOCAL`, `MAX_LOCAL_SLOTS = 256`) and one canonical
`outputs_digest` definition, canonical typed JSON entry-input decoding
(`lbm_sc_core::parse_typed_inputs`) in both `knot run --target lbm02-sc` and
`lbm-sc-cli run`, self-described `entry_signature` / `input_template` in both
`knot inspect --json` and `lbm-sc-cli inspect` (so a host can discover the typed
entry contract and receive a runnable canonical input template), Stage A
structural `==`/`!=`, and a repaired V3 local-slot
CFG fixpoint that propagates entry-initialized slots across branch/join blocks.
Canonical typed JSON inputs now enforce the mandatory `"0x"` prefix on
`bytes`/`hash256`, share one `functions[0]` entry resolver with
`entry_signature`/`input_template`, and validate canonical encoding via
allocation-free `value_encoded_len`; `bench/sc-baseline.json` was refreshed
from median samples so both regression gates lock in the TCB optimizations.
`lbm-release-gate`, `scripts/fuzz-campaign.sh` and
`scripts/fuzz_report.py` now enforce all eleven required fuzz targets (including
`lbm_sc_run` for the structured-value interpreter) and all 17 TCB review crates
per ADR-034 D9, without weakening the frozen 0.1 set.
Production promotion still requires external review (ADR-020), a 72-hour fuzz
campaign (ADR-023) and release-gate promotion.
No 0.1 binary, verifier, runtime, pinned hash or golden vector changes.

### KnotLang syntax ergonomics (P0–P3)

`cap("cap-id", expr)` and `cap(OPERATION, expr)` resolve against the merged
capability table in `knot-sema`, removing declaration-order coupling (including
across modules) while keeping numeric `cap(index, expr)` compatible; unknown or
ambiguous names fail closed with `K201`. Explicit `struct`/`enum` declarations
normalize to `TypeDecl`, `<...>` type arguments are parsed generically with
`Option`/`Result` as the only executable built-ins (other applications report
`K301`), `BinOp::Gt` is preserved in the AST and flipped to `<` in sema so KSIR
stays byte-stable, `else if` desugars to nested `Stmt::If`, and `///` / `//!`
document comments are skipped. A formal EBNF grammar is recorded in
`docs/guide/KNOTLANG.md`, the 99-case test table in `docs/guide/TEST-CASES.md`,
and 14 parser/end-to-end regression tests. ADR-035 evaluates bounded loops and
mutable local state as `proposed / NOT ADOPTED`, preserving the deterministic
rule-kernel + host-driven frame-loop split (`06-snake-kernel`). Both
golden-vector digests and all frozen 0.1 canonical hashes remain unchanged.

### Module visibility and `match` sugar (P0-1 / P0-3)

ADR-036 (`accepted (compiler-only, backward-compatible)`) introduces positional
`pub` / `private` soft keywords on top-level `fn`, `type`, `struct` and `enum`
declarations plus a deterministic `owner_module` export table built by
`merge_ast` in topological `Loader::order`. The table is link-time metadata
only: it never enters KSIR, BSIR or `LBM02SC`, and does not alter
`source_hash`. Cross-module `private` references fail closed with `K201` and
exact `file:line:column`; default compatibility keeps unannotated cross-module
references working, while optional `--require-pub` enforces explicit `pub` for
library governance. In parallel, `match` statement sugar normalizes during
Harmony Sema to a unique temporary `let` plus `if case_of(tmp) == index` chains
with `payload_of` bindings and static exhaustiveness checks (`K201`/`K301`),
without extending KSIR, BSIR or `ScOp`. Both golden-vector digests, the frozen
0.1 protocol and the pilot snapshot are unchanged.

### DSL expressivity tooling (P0-2 / P0-4 / P1-3 / P1-4)

`RunResult.trap_span` carries the faulting instruction's `ScSpan` as a
diagnostic-only field (never part of `ExecutionEvidence`); `knot run --json`
renders `trap_location` (`file`, `line`, `column`, `byte_range`) from the source
map when running `.knot` source, falling back to `byte_range` for binary-only
runs without fabricating a path. Source spans are part of canonical `LBM02SC`
encoding, so `trap_location` stays consistent with `module_hash` and
`evidence_digest`. `knot-harmony::coverage` computes deterministic, fail-closed
coverage of KSIR `cap` calls by `Valid` Harmony evidence, exposed as
`harmony_coverage` in `knot check --json`; uncovered calls, out-of-bounds
indices and `Undetermined` Harmony status fail closed. `scripts/gen-host-stub.py`
generates Python/Rust host skeletons and evidence verifiers from
`entry_signature`/`input_template` (`docs/guide/HOST-STUBS.md`), integrated as
example `host-stubs` in `scripts/examples.sh` with a 10-check `--self-test`.
CLI help text now reflects both `LBM 0.1` and `LBM 0.2 Semantic Contract Stage A`
targets. Production promotion remains unchanged (`pilot ready / production
blocked`).

### Deterministic formatter, standard library catalog and CFG local-slot isolation

`knot fmt <file>` (`knotlang/knot-fmt`, `--check` / `--write`) applies a
whitespace-only, idempotent, token- and comment-preserving normalization of
indentation, trailing whitespace, blank lines and line endings, failing closed
on lexical diagnostics. Because `LBM02SC` canonical encoding binds source spans
and `source_hash`, formatting is explicit (never implicit in the verification
chain) and preserves observable execution outputs while intentionally changing
source-derived hashes. `stdlib/knotlang/` curates six pure, `pub`-annotated
modules (`math`, `logic`, `option`, `result`, `array`, `bytes`) validated under
`--require-pub` in both 0.1 (scalar modules) and 0.2 Stage A (all six), with
example E9 and an independent Python oracle. In parallel, Stage A CFG-inlined
branch helpers now reserve each callee's local-slot range in the caller so
V3's function-wide static local typing never aliases differently typed calls;
a differential regression locks the fix. `scripts/knot-lsp.py --stdio` rounds
out editor support with a stdlib-only LSP 3.17 bridge for diagnostics,
formatting, completion and hover, all delegated to the `knot` CLI.
The bridge now also derives document symbols, go-to-definition (current
document and `import`ed `pub` declarations), signature help, symbol-aware
completion (`Enum::` variants included) and semantic hover from the open
document and its imports without bypassing the compiler or verifier.
Unsaved editor buffers of imported modules are now staged into a
highest-priority temporary `--module-path` overlay so `knot check`, completion,
definition and hover share one in-memory snapshot, and changing or closing an
import re-publishes diagnostics for dependent open documents.
Both golden-vector digests, the frozen 0.1 protocol and the pilot snapshot are
unchanged.

### Frontend expressiveness wave (P0-1 / P0-2 / P0-3)

`match` now accepts scalar literals (`u64`, `bool`, `bytes`), `u64` ranges
(`lo..=hi` / `lo..hi`), optional `if` guards that may reference pattern payload
bindings, and braced multi-statement arms, all normalized to the existing
`let __match_tmp_N` + `if` chain with static exhaustiveness, duplicate and
overlap checks. Block expressions `{ stmt* [expr] }` hoist their statements in
order with nested `let` scoping, and `let (a, b) = expr;` /
`let Point { x, y } = expr;` destructure via existing `TupleGet` / `StructGet`
projections. `stdlib/knotlang/` expanded to six modules and 31 `pub fn`
(additions in `option`, `result`, `array` plus a Stage A `bytes` module),
exercised by E9's dual entrypoints and 12 typed-JSON oracle cases including
`bytes`/`hash256` inputs. All changes are frontend/catalog-only: no KSIR,
`ScOp`, verifier, runtime or golden-vector change. ADR-035's trap range was
synchronized to `SC-T001`–`SC-T007` after ADR-037.

### Checked Stage A arithmetic (ADR-037)

ADR-037 replaces silent `wrapping_*` semantics for `ADD_U64` / `SUB_U64` /
`MUL_U64` with `checked_*` arithmetic and an append-only stable trap
`SC-T007 ArithmeticOverflow`, aligning `u64` arithmetic with `SC-T006`
divide-by-zero fail-closed behavior. The trap halts execution with
`TRAPPED(SC-T007)` evidence and no partial outputs, while `trap_span` /
`trap_location` identify the faulting instruction without altering
`evidence_digest`. `LBM02SC` encoding, section layout, `module_hash`,
`semantic_contract_hash`, `SC-T001`–`SC-T006` and the frozen 0.1 protocol are
unchanged; both golden-vector digests and the pilot snapshot remain identical.

### Stage A bitwise and `bytes` primitives (ADR-038)

ADR-038 adds append-only Stage A bitwise operators (`&`, `|`, `^`, `<<`, `>>`)
and four `bytes` primitives (`bytes_len`, `bytes_get`, `bytes_slice`,
`bytes_concat`) mapped to opcode `35..43`, KSIR expression tags `20`/`21` and
stable traps `SC-T008 ShiftOverflow` (shift `>= 64`) and `SC-T009
BytesLimitExceeded` (dynamic `bytes` result `> MAX_BYTES_LEN = 65536`).
`bytes_get` / `bytes_slice` out-of-bounds reuses `SC-T001`. Under the frozen
0.1 target the new syntax reports `K301 DEFERRED` pointing to ADR-038 and
`--target lbm02-sc`. The 0.2 specification is now v0.2.2 (binary format still
`0.2.0`); 0.1 / 0.2 golden vectors, the pilot snapshot and the
`pilot ready / production blocked` verdict remain unchanged.

### Frontend generic function monomorphization (ADR-039)

ADR-039 introduces user-defined generic functions (`fn identity<T>(x: T) -> T`)
with explicit (`identity<u64>(7)`) or inferred type arguments, up to 8 type
parameters and deterministic compiler-only monomorphization into concrete
`name<T1, T2>` KSIR functions. Limits are 64 instances and 16 depth levels;
duplicate, unbound, recursive or non-executable instantiations fail closed with
`K301` naming `ADR-039`, while user-defined generic `struct`/`enum` stays
`K301 DEFERRED`. The same wave fixes an existing Stage A expression-inlining
variable capture defect by alpha-renaming callee bindings (`rename_bound_vars`).
No `ScType`, `ScOp`, verifier, runtime, binary format or golden-vector change;
both ABI 1 and ABI 2 targets compile generic programs deterministically.

### ADR-039 ecosystem closure: generic stdlib, LSP awareness and E11

The standard library now exposes 10 generic `pub fn` APIs across
`option`/`result`/`array` (41 total, with all 31 original `u64` signatures kept
as thin wrappers), validated by cross-module `--require-pub` monomorphization and
`E11` (`examples/knotlang/09-generics/`). `scripts/knot-lsp.py` parses `<T, U>`
declarations, includes type parameters in symbol/hover/signatureHelp/completion,
and skips explicit type arguments when computing `activeParameter`. The same
wave fixes an existing `emit_cfg_call` local-slot aliasing defect for nested
control-flow calls (`TC-CM-11`): arguments are evaluated before reserving fresh
parameter slots so V3 never sees conflicting static local types. No ABI, opcode,
verifier, runtime or golden-vector change.

## Milestones

* **M1 — Pilot ready**: P0-1 (done), P0-4, P0-2, P0-6 (Linux/macOS CI, fuzz targets, audit), P1-1, P1-3.
* **M2 — Production ready**: all P0 items closed, including P0-5, P0-3 decision, P0-7 external review; plus P1-2, P1-4, P1-5, P1-6.
* **M3 — Platform**: P2-1 single-node registry service, P2-2 brokered
  capabilities and P2-4 host-side delegation chains delivered
  (ADR-024/025/029), plus P2-7 MCP interface (ADR-026), P2-5 golden vectors
  (ADR-028) and P2-6 analysis tooling (ADR-027); remaining work is language
  bindings (P2-3), external standardisation (P2-5) and a format revision
  (P2-6).

## Production-ready exit criteria

A release is "production ready" only when all of the following hold and are
recorded in the repository:

1. Every P0 and P1 item is closed or explicitly waived with a written risk
   acceptance in `docs/decisions/`.
2. External security review of the TCB crates is complete and findings are
   resolved.
3. Fuzz campaign with coverage guidance runs for at least 72 hours clean;
   `cargo audit`/`cargo deny` are clean; SBOM is published with the release.

## Production status at snapshot (2026-12-24)

| Criterion | Status |
|-----------|--------|
| 1. Every P0/P1 item closed or explicitly waived in `docs/decisions/` | **Met**: P0-1…P0-6 and P1-1…P1-6 are done (ADR-008…019, 021); P0-7 is waived (ADR-020). |
| 2. External security review complete, findings resolved | **Not met**: no third-party review has been performed; waived for controlled pilot use only by ADR-020. |
| 3. 72-hour coverage-guided fuzz campaign clean; audit/deny clean; SBOM with release | **Partly met**: `cargo audit` and `cargo deny check` are clean, SBOM generation is deterministic and validated in CI and wired into the tag release workflow (no tagged release executed in this snapshot); the 72-hour campaign has not been run and is waived for pilot by ADR-023, remaining a required public-release gate. |

The workspace is therefore **pilot-ready under written waivers, not
unconditionally production-ready**. Exit criterion 2 and the 72-hour duration
of criterion 3 remain outstanding until the external review and long-running
campaign are completed and recorded. The ADR-031 evidence tooling and
review/pilot documents are in place, but no real traffic, 7×24 soak, rollout
record or live release-trust report exists in the repository, so the production
verdict remains `blocked`.
4. Crash/concurrency tests demonstrate no registry corruption; expiry and
   revocation are covered end to end in tests and documented in `EFFECT-0.1.md`.
5. CI is green on Linux, macOS and Windows, on stable Rust and the declared
   MSRV, with benchmarks within the recorded baseline.
6. Installation from the published artifact (not only `cargo run`) works on
   all supported platforms; the CLI reports its version and the module format
   it implements. **Offline single-platform half:** `lbm-install-check` stages,
   unpacks and smoke-tests the release binary (`tests/install-check/report.json`,
   `docs/guide/INSTALL-VERIFICATION.md`); the multi-platform half runs in the
   release workflow. The full criterion is met only after a tagged release is
   published with those checks green.
