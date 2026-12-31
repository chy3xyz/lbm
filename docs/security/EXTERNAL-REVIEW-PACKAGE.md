# External security review package (ADR-020)

Status: **preparation package only — no independent review has been
commissioned, performed or received.** [ADR-020](../decisions/ADR-020-external-review-waiver.md)
records a written risk acceptance limited to controlled pilot use, so the
repository is pilot-ready under a waiver and the production exit criterion 2
("external security review complete and findings resolved") remains unmet. This
document assembles what a sponsor and an independent third-party reviewer need
to commission, execute and close the review. It is not a review report, it is
not a substitute for one, and it does not close ADR-020.

| Reader | Start at |
|--------|----------|
| Sponsor / owner commissioning the review | [§1](#1-status-and-purpose), [§2](#2-exit-criteria), [§7](#7-finding-handling), [§8](#8-engagement-checklist) |
| Independent reviewer | [§3](#3-scope), [§4](#4-system-model-and-trust-boundaries), [§5](#5-artifacts-and-environment-to-provide), [§6](#6-review-method), [§7](#7-finding-handling) |
| Release owner | [§2](#2-exit-criteria), [§8](#8-engagement-checklist), [§9](#9-explicit-limitations) |

The per-area questions, evidence requests and pass conditions live in
[SECURITY-REVIEW-CHECKLIST.md](SECURITY-REVIEW-CHECKLIST.md). That checklist
is the authoritative scope and exit-criteria document; this package adds the
engagement logistics, the evidence inventory as it stands today, and the
finding workflow.

## 1. Status and purpose

Facts as of this snapshot:

* No independent security review has been commissioned, performed or
  received. No review report exists in this tree.
* ADR-020 is an **accepted waiver (P0-7) — risk accepted for pilot use only**.
  It covers controlled pilot deployments: trusted operators, bounded data,
  least-privilege capability grants. It does not authorise a public production
  release or the processing of regulated, untrusted third-party code or
  sensitive data at scale.
* The release gate records `stage0-external-review` as `waived`: pilot mode
  accepts it, production mode blocks on it
  ([RELEASE-GATE.md](RELEASE-GATE.md)).
* The review has to be done by a party that is not an author of the code and
  can publish findings without relying on the project's own claims.

Purpose of this package: let a sponsor dispatch a complete, truthful package
on day one and let a reviewer start without a discovery phase.

What closing the gate requires — and what does not close it:

| Closes `stage0-external-review` | Does **not** close it |
|--------------------------------|-----------------------|
| A delivered (signed, attributable) report from an independent reviewer | A self-assessment, an internal review, or an AI agent's statement |
| A findings register with triage, fixes, regression tests and retest | Automated scanning, fuzzing or the committed test suite alone |
| A dated addendum to ADR-020 linking the report and fixes | This package, `SECURITY-REVIEW-CHECKLIST.md` or the checklist being "ready" |
| The gate's non-local check being updated to record the closed waiver | A `pilot` gate verdict (`ready` is not a production claim) |

## 2. Exit criteria

Adapted from [SECURITY-REVIEW-CHECKLIST.md](SECURITY-REVIEW-CHECKLIST.md) §5.
The review closes ADR-020 only when all of the following are true and
recorded.

| # | Criterion | Evidence | Where it is recorded |
|---|-----------|----------|----------------------|
| 1 | No Critical or High finding remains unmitigated | findings register with status `fixed` or `mitigated`; retest note from the reviewer | register committed or immutably linked from the ADR-020 addendum |
| 2 | Every Medium/Low finding has a fix, a documented mitigation, or an explicit accepted-risk decision with owner and date | register rows with owner + date for accepted risks | same |
| 3 | Each fix has a regression test that fails on the old commit and passes on the new one | fix commit, test name, reproducer command | register + addendum |
| 4 | Signed report, findings register, reproducers and fix evidence are committed or linked from a dated ADR-020 addendum by an immutable reference (release asset, permalink, tag) | report with reviewer identity, review dates, commit hash, toolchain | `docs/decisions/ADR-020-external-review-waiver.md` addendum |
| 5 | Controlled disclosure dry-run is recorded (checklist §6) | timestamps against the 3 / 10 business-day targets and thread summary | attached to the addendum |
| 6 | `./scripts/check.sh`, the 72-hour campaign runbook and all CI gates still pass on the final commit | local output + CI run link | addendum |
| 7 | Release gate updated: `stage0-external-review` no longer `waived` | `cargo run -p lbm-release-gate -- --root . --mode production --json` | `lbm-release-gate` code change + [RELEASE-GATE.md](RELEASE-GATE.md) (integrator) |

Notes:

* Closing `stage0-external-review` does **not** make the production gate
  `ready`. `stage0-72h-fuzz` (ADR-023 waiver), `stage1-real-traffic`,
  `stage2-soak`, `stage3-rollout` and `stage3-live-release-trust` are separate
  checks and are all currently waived or open. `cargo run -p lbm-release-gate
  -- --root . --mode production` stays `blocked` until every one of them is
  closed with dated evidence.
* A fix is not "done" until its regression test fails on the old commit and
  passes on the new one (checklist §4).
* The gate commits `stage0-external-review` as a `waived` non-local check
  (ADR-020), not as a reader of review evidence; recording the closure needs
  both the dated addendum and a change to `lbm-release-gate`, not only this
  package. The other non-local checks behave the same way: `stage0-72h-fuzz`
  is committed as `waived`, `stage3-rollout` as `open`
  ([RELEASE-GATE.md](RELEASE-GATE.md)).
* Do not claim the review is complete, or market LBM as independently
  reviewed, until the addendum exists. Keep the graded claims in
  [performance-productivity.md](../guide/performance-productivity.md).

## 3. Scope

### 3.1 In scope — trusted computing base and security-relevant crates

Paths are workspace crates under `crates/`. "Attack surface" names what the
reviewer is asked to break; the corresponding questions and pass conditions
are in [SECURITY-REVIEW-CHECKLIST.md](SECURITY-REVIEW-CHECKLIST.md) §2.

| Crate(s) | Path | Role | Attack surface / what to attack |
|----------|------|------|---------------------------------|
| `lbm-parser` | `crates/lbm-parser` | Untrusted bytes → `ParsedModule`: framing, bounds, overlap, per-section hashes, required sections, TLV decode limits | Truncated/oversized lengths, overlapping or duplicate sections, unknown tags, hash mismatch; panic, unbounded allocation or loop on hostile bytes |
| `lbm-binary`, `lbm-canonical`, `lbm-encoder`, `lbm-hash` | `crates/lbm-binary`, `crates/lbm-canonical`, `crates/lbm-encoder`, `crates/lbm-hash` | Typed TLV codec, normalization, deterministic layout, `CanonicalModule`, domain-separated SHA-256 (`LBM-MODULE-V0.1`, section/schema domains) | Canonicalization-equivalence tricks; non-canonical encodings accepted; `encode_module(canonical.module())` not byte-identical; module-hash instability |
| `lbm-verifier`, `lbm-effects`, `lbm-resource` (with `lbm-ir`, `lbm-types`, `lbm-opcode`, `lbm-core` invariants) | `crates/lbm-verifier`, `crates/lbm-effects`, `crates/lbm-resource` | Six check families (syntax, types, control flow/dominance/loop bounds, effects, capabilities, resources) → `VerificationReport` + policy-bound `VerifiedModule`; bounded `VerificationCache` keyed by `(module_hash, policy_hash)`, rejections never cached | Verifier bypass: effect or capability outside policy, undeclared effect, dominance/CFG/loop violation, stale `module_hash`; fabricated `VerifiedModule`; `accepted()` vs `diagnostics.is_empty()` mismatch; panic on untrusted input |
| `lbm-interpreter`, `lbm-runtime`, `lbm-memory` | `crates/lbm-interpreter`, `crates/lbm-runtime`, `crates/lbm-memory` | Deterministic fuel-only default; opt-in wall-clock guard (`timeout_ms > 0`); checked arithmetic; bounded-loop counters; acyclic `CALL` frames sharing one budget; runtime policy binding + integrity re-hash + evidence generation; `MemoryMeter` | Fuel/memory/output budget bypass or undercount; panic on a verified module; result or emission observed after an expired deadline; `PolicyMismatch` / re-hash bypass |
| `lbm-capability` | `crates/lbm-capability` | Operations, grants, `grant_covers`, `grant_state` (`GrantState`), `CapabilityHost` lifecycle hooks (`now`, `is_revoked`), `invoke_within` / `HostCallBudget` / `CAPABILITY_TIMEOUT_CODE`, `DenyAllHost`, `LocalHost` | Reaching `CapabilityHost::invoke` without a covering grant; expiry/revocation checked after quota or after the call; `LocalHost` path traversal, symlink or non-UTF-8 escape; host call exceeding its budget |
| `lbm-capability-broker` | `crates/lbm-capability-broker` | Opt-in `FILE_WRITE`, `NET_CONNECT`, `CLOCK_READ`, `CRYPTO_SIGN`; `BrokerHost` / `BrokerPolicy`; allowlists, byte quotas, timeouts, JSONL audit; `lbm-broker` operator CLI | Path traversal, symlink escape or TOCTOU against `allow_write`; `NET_CONNECT` leaving `network_allowlist`, SSRF inside the allowlist, timeouts vs DNS blocking before connect, response byte caps; `CRYPTO_SIGN` seed handling and audit non-disclosure; denied calls missing from audit |
| `lbm-scp` | `crates/lbm-scp` | SCP capsule v1/v2 (`issued_at`, 16-byte nonce), `FreshnessPolicy`, `ReplayWindow` / `accept_with_replay`, `TrustStore` / `TrustedKey` (rotation overlap, validity windows failing closed without a clock, revocation), `SignedPolicy`, receiver `accept` and `compose` | Signature domain-separation confusion across capsule/policy/evidence; revoked, expired or unknown key accepted; replay under `FreshnessPolicy`; stale embedded policy hash accepted (`PolicyHashMismatch`); requests or evidence treated as authority |
| `lbm-evidence` | `crates/lbm-evidence` | Verification certificate, execution evidence digest (`LBM-EVIDENCE-V0.1`), external Ed25519 envelope (`LBM-SIGNATURE-V0.1 \|\| module_hash`), host-signed `SignedEvidence` (`LBM-EVIDENCE-SIGNATURE-V0.1 \|\| evidence_digest`) | Digest confusion; field modification that still verifies; wrong key accepted; evidence treated as authority instead of description |
| `lbm-registry`, `lbm-registry-service` | `crates/lbm-registry`, `crates/lbm-registry-service` | Content-addressed store, pinned `(module_id, version)`, audit records, revocation retention, crash-safe atomic persistence, `RegistryLock`, object byte re-validation on load, format-version gate, re-verification on `instantiate`; HTTP facade with bearer tokens stored as `token_sha256`, roles `read`/`write`/`admin`, tenant isolation, quotas, retention, append-only `audit.jsonl` | Tenant path traversal or cross-tenant read/write; token replay with a different role; lock bypass, partial write or `GC` race corrupting an object or index; corrupted/missing object served or silently skipped; audit gaps; recovery after a crashed writer |
| `lbm-delegation` | `crates/lbm-delegation` | Additive host-side signed, monotonically attenuating tokens (`MAX_CHAIN_DEPTH = 8`), `TrustStore`-anchored roots (`verify_detached`), per-hop delegatee key pinning, `DELEGATION_ALLOWED` bit, `verify_chain`, `check_module_grant` | Grant widening between hops; delegation-policy-bit escalation; delegator/key link mismatch; window mismatch; revocation bypass; depth or root-trust bypass; module binding escape when the host skips `check_module_grant` |
| `lbm-mcp`, `lbm-cli` | `crates/lbm-mcp`, `crates/lbm-cli` | MCP stdio JSON-RPC server over four tools (`lbm_build`, `lbm_verify`, `lbm_run`, `lbm_prove`), a thin CLI adapter with argv-only spawn and `LBM_BIN` pinning; CLI `lbm-cli/1` envelopes, `--policy-bundle` authentication (`--policy-key` / `--policy-hash` / `--policy-signer`), evidence signing flags | Argument injection into a shell or arbitrary binary; unpinned `LBM_BIN`; policy-taking command accepted without `--policy-key` or `--policy-hash`; envelope drift on errors; MCP adapter adding authority or bypassing verifier policy |

Adjacent, in scope only where it touches host processes: **`lbm-proof`**
(`crates/lbm-proof`). Proofs are descriptive and never change a verification
verdict, but the engine runs external solver processes on untrusted module
input and validates `sat` models on the interpreter before reporting
`Refuted` (checklist area 8).

### 3.2 Explicitly out of scope

* **OS / container / microVM sandbox and host hardening.** LBM is the
  verification and authorization layer that runs inside the sandbox, not a
  replacement for it. Host-process confinement, egress firewalling and
  filesystem limits (beyond the `LocalHost` / `BrokerHost` root rules) are the
  deployment's responsibility.
* **Hosted infrastructure and deployment operations**: reverse-proxy/TLS
  termination for the registry service, KMS/HSM operation and key custody,
  CI/CD platform, GitHub release infrastructure, network segmentation,
  monitoring.
* **Third-party crates** (the pinned `sha2`, `serde`/`serde_json`,
  `thiserror`, `hex`, `ed25519-dalek` stack in `Cargo.lock` / `deny.toml`).
  They are tracked through `cargo audit`, `cargo deny check` and the SBOM, not
  manual review. A dependency advisory with no reachable LBM impact is not a
  finding ([SECURITY.md](../../SECURITY.md)).
* **`lbm-wasm`** (`crates/lbm-wasm`): diagnostic-only numeric backend, never
  called by the runtime or `lbm run` (ADR-013). It is not an authority path. A
  reviewer may sample it as a sanity check, but it is outside the TCB review
  scope.
* **`lbm-capval` and `docs/specification/CAP-VALUES-0.2-DRAFT.md`**: a
  non-normative 0.2 draft prototype (ADR-030, proposed). It is outside the
  0.1 TCB review scope unless separately scoped and commissioned.
* **LBM 0.2 Semantic Contract Stage B and `cap<E>` capability values**: still
  deferred / independent (ADR-034 D2/D5). The accepted Stage A TCB
  (`lbm-sc-core`, `lbm-sc-verifier`, `lbm-sc-runtime`, `knot-sc-lower`,
  `knot-compiler`) and its six cargo-fuzz targets are **in** the release-gate
  review and 72-hour campaign scope per ADR-034 D9, but are disjoint from the
  frozen 0.1 TCB via the `LBM02SC\0` magic; see
  `docs/specification/LBM-0.2-SEMANTIC-CONTRACT-DRAFT.md`.
* **`lbm-humanview`**: rendering / traceability only, not an authority path.
* **Already excluded by `SECURITY.md`**: the host is trusted (a malicious
  `CapabilityHost` can do anything); the interpreter cannot preempt a blocking
  host call (ADR-010); resource exhaustion confined to declared budgets and
  bounded denial-of-service; side channels, timing, fault injection and
  micro-architectural attacks; generator/model output (untrusted input, judged
  by the verifier); documentation typos and theoretical issues without a
  concrete failure scenario.

## 4. System model and trust boundaries

### 4.1 Authority path (the TCB)

```text
agent / model (untrusted)
  │  candidate ProgramPlan JSON (untrusted data, never authority)
  ▼
lower_plan / lbm plan build                    lbm-generator, lbm-ir
  │  Module (BSIR)
  ▼
canonicalize + encode                          lbm-canonical, lbm-encoder, lbm-hash, lbm-binary
  │  canonical bytes + ModuleHash
  ▼
parse untrusted bytes                          lbm-parser → ParsedModule
  ▼
verify against the receiver's VerifyPolicy    lbm-verifier + lbm-effects, lbm-resource
  │  VerificationReport + VerifiedModule (the only executable value; bound to one policy_hash)
  ▼
runtime policy binding + integrity re-hash     lbm-runtime
  ▼
host policy grants + capability authority      lbm-capability, lbm-capability-broker, host impl
  ▼
metered execution                              lbm-interpreter, lbm-memory
  │  fuel / memory / output / optional deadline
  ▼
signed evidence + audit                        lbm-evidence SignedEvidence, broker/registry JSONL audit
```

Rules that must hold at the boundaries (the reviewer's job is to find a path
that breaks any of them):

* `VerifiedModule` is constructed only by `lbm-verifier` (private fields,
  `pub(crate)` constructor) and bound to one `policy_hash`; the runtime checks
  acceptance, policy hash and module hash before every execution.
* A module's declared effects and capability grants are **claims**, checked
  against the host `VerifyPolicy`. A grant becomes usable only through a
  covering policy grant and a host implementation. The default policy is
  deny-all (`PURE`, no grants).
* Capability lifecycle (`grant_state`) is enforced at call time, before quota
  is charged or the host is invoked: a timed grant facing a host without a
  clock fails closed as expired, and a non-empty revocation id reported by
  the host yields `CAPABILITY_REVOKED`.
* `FILE_WRITE`, `NET_CONNECT`, `CLOCK_READ` and `CRYPTO_SIGN` exist only as
  opt-in broker operations under explicit host grants; `NETWORK`,
  `PROCESS_SPAWN`, `NET_SEND`, `RANDOM_READ` and `EXTERNAL_STATE_MUTATION`
  are unrepresentable even though their effect bits exist.
* Signatures prove origin/integrity only. Evidence, registry records, SCP
  requests and proof records never substitute for verification and never
  grant authority.

Full statements: [trust-model.md](../architecture/trust-model.md),
[execution-model.md](../architecture/execution-model.md),
[system-architecture.md](../architecture/system-architecture.md),
[VERIFIER-0.1.md](../specification/VERIFIER-0.1.md),
[EFFECT-0.1.md](../specification/EFFECT-0.1.md),
[RESOURCE-0.1.md](../specification/RESOURCE-0.1.md),
[BINARY-0.1.md](../specification/BINARY-0.1.md).

### 4.2 Peripheral boundaries

| Boundary | Flow | Trust rule | Reference |
|----------|------|------------|-----------|
| SCP capsules | Sender builds capsule → receiver `accept` | Receiver re-parses and re-verifies every module under its own policy; the trust root is the receiver's `TrustStore`, never capsule content; `FreshnessPolicy` + `ReplayWindow` bound age, skew and replay | [SCP-0.1.md](../specification/SCP-0.1.md), ADR-012, [KEY-MANAGEMENT.md](../operations/KEY-MANAGEMENT.md) |
| Trust-store rotation | Old and new keys under one `signer_id` overlap | Bounded key requires `now` or fails closed; `revoke(signer_id)` revokes every key under that id; one signer id per role | [KEY-MANAGEMENT.md](../operations/KEY-MANAGEMENT.md) §2, §6 |
| Signed policy distribution | Policy signer → `SignedPolicy` bundle → receiver pin | Signature proves distribution origin only; receiver pins key and/or `policy_hash`; embedded hash is recomputed on decode (`PolicyHashMismatch`); the receiver's verifier stays authoritative | [POLICY.md](../operations/POLICY.md), ADR-021 |
| Registry service | Tenant bearer token → `lbm-registry-server` → `lbm-registry` | Token stored as SHA-256; roles `read`/`write`/`admin`; tenant ids restricted and mapped under `data_dir/tenants/<id>/`; every request re-verified; revoked modules retained for audit but not served; single node, plain HTTP behind a reverse proxy | [REGISTRY-SERVICE.md](../operations/REGISTRY-SERVICE.md), ADR-024 |
| Delegation | Root token in `TrustStore` → child tokens | Each hop attenuated (`grant_covers`), child signed by the key pinned in its parent, delegation-policy bits only narrow, revocation list, depth ≤ 8; host must call `check_module_grant` for strict binding | [DELEGATION.md](../guide/DELEGATION.md), ADR-029 |
| MCP / CLI entry | Agent → MCP stdio server → pinned `lbm` binary | Thin CLI adapter, argv-only spawn, four tools, `LBM_BIN` pinned, same policy/budgets/clock/revocation as a terminal run, no new authority; unknown tools return `isError: true` | [MCP-SERVER.md](../operations/MCP-SERVER.md), ADR-026, [observability.md](../guide/observability.md) |

### 4.3 Threats to attack

Each row names the crates to attack, the control that must hold, and the
committed artifact that currently exercises it. None of the artifacts is an
independent review; they are synthetic, deterministic and local (§5.4).

| # | Threat | Where to attack | Control that must hold | Existing evidence (not a substitute) |
|---|--------|-----------------|------------------------|--------------------------------------|
| 1 | Prompt-injection plan escapes the verifier | `lbm-generator` plan lowering → `lbm-verifier`; `lbm-mcp` tools; `lbm-cli` | Deny-all `VerifyPolicy`; effects and capabilities checked against policy; no executable value without an accepted report | [RED-TEAM-CORPUS.md](RED-TEAM-CORPUS.md): `tests/redteam/report.json` (200 synthetic cases, 10 families, 200 rejected, 0 accepted, benign control accepted; 128-case baseline); `tests/flywheel/report.json`; synthetic only |
| 2 | Parser or verifier memory safety / panic on untrusted bytes | `lbm-parser`, `lbm-binary`, `lbm-canonical`, `lbm-verifier` | `#![forbid(unsafe_code)]`; bounds, overlap and TLV limits; structured errors; no panic | `lbm-fuzz` deterministic campaign (20k in `./scripts/check.sh`, 100k in CI); five cargo-fuzz targets with `fuzz/corpus/` seeds; one real decode panic already found and fixed (ADR-020 §Decision 3) |
| 3 | Canonicalization-equivalence tricks | `lbm-canonical`, `lbm-encoder`, `lbm-hash`, `lbm-parser` | One canonical byte form per module; `encode_module(canonical.module())` byte-identical; hash stability; non-canonical input rejected | `FUZZ-0.1.md` §4 invariants; `lbm-fuzz`; [differential-oracle.md](../guide/differential-oracle.md); golden vectors `tests/vectors/vectors.json` |
| 4 | Fuel, memory or deadline bypass | `lbm-interpreter`, `lbm-runtime`, `lbm-memory`, `lbm-resource` | Static bounds plus runtime metering `min(caller config, module budget)`; checked arithmetic; `LOOP.BOUND` visit counter; host-call budgets; post-call deadline discard | [CHAOS-CAMPAIGN.md](CHAOS-CAMPAIGN.md): `tests/chaos/report.json` (13 faults, 13 fail-closed, 0 escapes); ADR-005, ADR-007, ADR-010 |
| 5 | Broker path traversal, symlink, TOCTOU, SSRF, timeouts | `lbm-capability-broker` (`BrokerHost`, `lbm-broker`), `LocalHost` in `lbm-capability` | Paths relative to `root`; absolute paths, `..` and escaping symlinks refused; `allow_write` exact or `prefix/*`; `FILE_WRITE` create-only + fsync; `NET_CONNECT` exact `host:port` or `host:*` allowlist, connect/read timeouts capped by the host-call budget, response byte caps; accepted and denied calls audited | [CAPABILITY-BROKER.md](../operations/CAPABILITY-BROKER.md); `tests/suite/tests/p2_broker.rs`; `lbm-capability` unit tests. Known limits: DNS resolution may block before the connect timeout applies (prefer IP literals); the broker is linked into the host process, not a remote service |
| 6 | Expired, revoked or delegated authority reused | `lbm-capability` `grant_state`; `lbm-scp` `TrustStore`; `lbm-delegation` `verify_chain` | Lifecycle checked before quota and before the host call; timed grant fails closed without a clock; `RevocationList` / `is_revoked` / `TrustStore::revoke(signer_id)`; delegation attenuation, key pinning, windows and `check_module_grant` | Chaos expiry/revocation/timeout cases; `tests/delegation/report.json` (22 cases: 4 accepted, 18 rejected); [DELEGATION.md](../guide/DELEGATION.md); [KEY-MANAGEMENT.md](../operations/KEY-MANAGEMENT.md) |
| 7 | SCP replay or rotation confusion | `lbm-scp` capsule v1/v2, `FreshnessPolicy`, `ReplayWindow`, `TrustStore`, `SignedPolicy` | Time window plus nonce replay window (`accept_with_replay`); rotation overlap; bounded keys fail closed without `now`; `PolicyHashMismatch`; revocation | `tests/suite/tests/trust.rs`, `policy.rs`; [POLICY.md](../operations/POLICY.md). Limits: `ReplayWindow` retention does not survive a restart unless the embedder persists it; no CA, CRL/OCSP or timestamping |
| 8 | Registry path traversal, corruption, concurrent writers | `lbm-registry`, `lbm-registry-service` | Tenant ids `[A-Za-z0-9_-]` under `data_dir/tenants/<id>/`; atomic temp→fsync→rename plus directory fsync; advisory writer lock; stale `.tmp` recovery; object bytes re-validated on load (`CorruptObject`); re-verification on instantiate; append-only audit; corrupt or missing object → HTTP 500 | `tests/suite/tests/registry.rs`, `registry_durability.rs`, `p2_service.rs`; chaos cases; ADR-009, ADR-024. Limits: single node, plain HTTP behind a reverse proxy, an orphaned lock needs an operator, no per-token rate limit beyond quotas |
| 9 | Evidence forgery or digest confusion | `lbm-evidence`, signature domains in `lbm-scp` / `lbm-delegation` | Domain-separated signatures (`LBM-SIGNATURE-V0.1`, `LBM-POLICY-SIGNATURE-V0.1`, `LBM-EVIDENCE-SIGNATURE-V0.1`, `LBM-DELEGATION-SIGNATURE-V0.1`); verification recomputes the digest and returns false on any field change, wrong key or malformed digest; evidence never grants authority | `tests/suite/tests/trust.rs`; `lbm-slo` evidence completeness and tamper rejection (200 executions, `tests/slo/report.json`); [KEY-MANAGEMENT.md](../operations/KEY-MANAGEMENT.md) §4 |
| 10 | MCP authority escalation | `lbm-mcp`, `lbm-cli` | Thin CLI adapter; four tools only; argv-only spawn, no shell; `LBM_BIN` pinning; same verification policy as a terminal run; unknown tool `isError: true`; no third-party dependencies | `crates/lbm-mcp/tests/protocol.rs`; [MCP-SERVER.md](../operations/MCP-SERVER.md). Operator responsibility: pin `LBM_BIN` and choose which policy fields the tool arguments may touch |

## 5. Artifacts and environment to provide

### 5.1 Repository pin and access

| Item | Value to record |
|------|-----------------|
| Commit / tag under review | `<commit sha>` / `<tag or none>` |
| Working tree | `git rev-parse HEAD` output; `git status --short` clean |
| Toolchain | `rustc --version`, `cargo --version` (and `cargo +nightly fuzz --version` if the reviewer runs cargo-fuzz) |
| Platform(s) | `<reviewer host>` |
| CI run on the pinned commit | `<CI run URL>` (matrix: Linux/macOS/Windows × stable and 1.85.0, plus `docs`, `bench`, `fuzz`, `fuzz-targets`, `security`) |
| Access | read access to the repository at the pin; optionally a sandboxed checkout with the Rust toolchain; no production secrets or customer data (none is needed — the review is of code, not an environment) |

Caveat to state to the reviewer: no tagged release has been executed end to
end in this snapshot. The release workflow's commands are locally validated
only ([RELEASE.md](../RELEASE.md) "Known gaps before the first public
release").

### 5.2 Local build, test and audit commands

| Command | What it covers | Expected |
|---------|----------------|----------|
| `./scripts/check.sh` | `cargo fmt --all -- --check`; `cargo clippy --workspace --all-targets -- -D warnings`; `cargo test --workspace`; `cargo run -q -p lbm-fuzz -- --iterations 20000` | exit 0 |
| `RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps` | rustdoc; `#![deny(missing_docs)]` in library crates | exit 0 |
| `./scripts/bench.sh` | `lbm-bench` against `bench/baseline.json` (default regression factor) | exit 0 |
| `cargo run -p lbm-fuzz -- --seed 0x4c424d5f46555a5a --iterations 100000` | CI-size deterministic campaign | exit 0 |
| `./scripts/fuzz-targets.sh <seconds-per-target>` | Five cargo-fuzz targets over a scratch copy of `fuzz/corpus/`; needs nightly and `cargo install cargo-fuzz --locked` | exit 0; `fuzz/artifacts` empty |
| `./scripts/fuzz-campaign.sh --dry-run` | Prints the resolved 72-hour campaign plan without running it | exit 0 (the campaign itself has **not** been run; see [FUZZ-CAMPAIGN.md](FUZZ-CAMPAIGN.md)) |
| `cargo audit` | RustSec advisories against `Cargo.lock` | exit 0, no ignored advisories |
| `cargo deny check` | Licenses, bans, sources, wildcards per `deny.toml` | exit 0 |
| `python3 scripts/sbom.py --check` | Deterministic CycloneDX 1.5 SBOM | exit 0 |
| `cargo run -q -p lbm-shadow -- run --corpus tests/shadow/corpus.jsonl --out tests/shadow` | Regenerates the committed `lbm-shadow-report/1` fixture through the shadow gateway (verifies, never executes) | exit 0; produces the synthetic fixture (`gate_eligible: false`) |
| `cargo run -q -p lbm-shadow -- check --report tests/shadow/report.json` | Reloads and re-validates every shadow-report invariant and the `gate_eligible` rule | exit 0 (exit 1 = tampered, drifted or malformed) |
| `cargo run -p lbm-release-gate -- --root . --mode pilot` | Evidence consistency: committed snapshot is `ready` (6 pass, 2 waived, 4 open) | exit 0 expected today |
| `cargo run -p lbm-release-gate -- --root . --mode production --json` | Same evidence, all checks required | exit 1 (`blocked`) expected today |

The reviewer is encouraged to write their own harness rather than trust these
commands; they exist so the baseline is reproducible. The three evidence
crates for real traffic, soak and live release trust are described in
[ADR-031](../decisions/ADR-031-production-evidence-tooling.md).

### 5.3 Fuzz targets, seed corpora and campaign runbook

| Target | Entry point (library) | Committed seed corpus | Boundary |
|--------|-----------------------|----------------------|----------|
| `parser` | `lbm_fuzz::fuzz_parser` | `fuzz/corpus/parser/` (plus flywheel seeds `seed-flywheel-fw-*.bin`) | module bytes |
| `verifier` | `lbm_fuzz::fuzz_verifier` | `fuzz/corpus/verifier/` | parse → canonicalize → verify |
| `runtime` | `lbm_fuzz::fuzz_runtime` | `fuzz/corpus/runtime/` | verified-module execution and metering |
| `capsule` | `lbm_fuzz::fuzz_capsule` | `fuzz/corpus/capsule/` | SCP capsule bytes |
| `registry` | `lbm_fuzz::fuzz_registry` | `fuzz/corpus/registry/` | registry images |

Targets live in `fuzz/fuzz_targets/`; invariants are in
[FUZZ-0.1.md](../specification/FUZZ-0.1.md) §4. The 72-hour campaign runbook
(flags, output layout, triage, closure addendum) is
[FUZZ-CAMPAIGN.md](FUZZ-CAMPAIGN.md).

Honest state: the 72-hour coverage-guided campaign has **not** been run
(ADR-023 waiver). The extent of fuzzing actually performed is the
deterministic 20k/100k campaigns and the 20-second-per-target CI smoke run.
A reviewer may run `./scripts/fuzz-campaign.sh` for any duration they choose;
a crash found is a finding with its artifact (FUZZ-CAMPAIGN.md §6).

### 5.4 Committed campaign evidence inventory

All of these are local artifacts over synthetic or generated inputs (the
shadow report's latency fields are wall-clock measurements and vary between
runs; every other field is deterministic for the same input). Numbers are as
committed; regenerate before relying on them.

| Artifact | Schema | What it records | Regenerate |
|----------|--------|-----------------|------------|
| `tests/redteam/report.json`, `tests/redteam/baseline.jsonl` | `lbm-redteam-corpus/1` | 200 injected-intent cases (10 families): 200 rejected, 0 accepted, benign control accepted; 128-case reproducible baseline | `cargo run -p lbm-redteam -- --cases 200 --seed 0x52454454 --out target/redteam --corpus-limit 128` |
| `tests/differential/baseline.jsonl` | 256 cases (`id`, `plan`) | Generated baseline corpus; the three-engine oracle (interpreter / `lbm-wasm` / native) runs at evaluation time | `cargo run -p lbm-differential -- --cases 10000 --seed 0x4c424d31 --out target/differential` |
| `tests/chaos/report.json` | `lbm-chaos-campaign/1` | 13 faults: 13 fail-closed, 0 escapes | `cargo run -p lbm-chaos -- --out target/chaos` |
| `tests/release-proof/report.json` | `lbm-release-proof/1` | 14 cases: clean baseline accepted, 13 tampered releases rejected (offline checksum chain, SBOM structure, bundle-to-artifact digest binding) | `cargo run -p lbm-release-proof -- --campaign --out target/release-proof` |
| `tests/slo/report.json` | `lbm-slo-report/1` | 2,000 modules: verification P99 against a 1 ms target; 200 signed-evidence executions with completeness and tamper rejection; proof turnaround; aggregated capability escapes | `cargo run -p lbm-slo -- --out target/slo` |
| `tests/vectors/vectors.json` | `lbm-vectors/1` | 26 golden vectors (execute 8, parse 5, plan 5, verify 8) | `cargo run -p lbm-vectors -- --root . --check --replay` |
| `tests/delegation/report.json` | `lbm-delegation-report/1` | 22 cases: 4 accepted, 18 rejected | `cargo run -q -p lbm-delegation -- --root . campaign --out tests/delegation` |
| `tests/flywheel/report.json` | `lbm-flywheel-report/1` | 20 seeds across 10 families derived from 128 source cases | `cargo run -p lbm-flywheel -- --root . --check --replay` |
| `tests/capval/report.json`, `tests/capval/components.json`, `tests/capval/diagnostics.json` | `lbm-capval-report/1`, `lbm-capval-diagnostics/1` | 100-case module campaign, 21-case component campaign and the 66-code diagnostic catalog with reporting stages | `cargo run -p lbm-capval -- --root . campaign --check` |
| `tests/install-check/report.json` | `lbm-install-check/1` | A locally built release binary staged, unpacked and smoke-tested on one platform | `cargo run -p lbm-install-check -- --root . --out tests/install-check` |
| `tests/release-gate/report.json` | `lbm-release-gate/1` | Pilot verdict `ready`; 6 pass, 2 waived, 4 open | `cargo run -p lbm-release-gate -- --root . --mode pilot --out tests/release-gate` |
| `tests/shadow/report.json`, `tests/shadow/corpus.jsonl` | `lbm-shadow-report/1` | **Synthetic fixture, not gate evidence:** 40 records → 34 unique plans (16 accepted, 18 rejected, 0 malformed plans, 0 malformed records, 6 duplicates), `provenance: synthetic`, `captured_unique_plans: 0`, `sanitized: false`, `gate_eligible: false` | `cargo run -q -p lbm-shadow -- run --corpus tests/shadow/corpus.jsonl --out tests/shadow` |
| `docs/TRANSPARENCY.md` | generated snapshot | Aggregate of the reports above plus waivers and open work | `cargo run -p lbm-flywheel -- --root . --transparency` |

| `tests/schemas/*.schema.json`, `tests/schemas/examples/lbm-cli-1.json` | `lbm-schema-report/1` | Draft 2020-12 subset schemas for `lbm-vectors/1`, `lbm-cli/1` and the three `lbm-capval` exports; `lbm-schema --root .` checks manifest uniqueness and document shape | `cargo run -q -p lbm-schema -- --root .` |

`tests/capval/*`, `tests/schemas/lbm-capval-*`, `lbm-capval fuzz` and
`capval_codec` are the non-normative 0.2 draft prototype and are listed for
completeness only; they are out of the 0.1 review scope and the 72-hour TCB
gate unless separately scoped. By contrast, the accepted 0.2 Semantic Contract
Stage A TCB (`lbm-sc-*`, `knot-sc-lower`, `knot-compiler`) and its six
cargo-fuzz targets are part of the release-gate evidence scope per ADR-034 D9;
`tests/vectors/knotlang-0.2.json` and `fuzz-targets.sh` provide their local
smoke evidence.

`tests/shadow/report.json` is the path `stage1-real-traffic` reads, but the
committed file exercises the pipeline only: `lbm-shadow` never executes a plan
(`executions` and `host_calls` are always 0) and `sanitized` is an operator
declaration the tool cannot verify. The check passes only when the report
carries `sanitized: true`, `captured_unique_plans >= 10000`, zero malformed
records/plans, executions and host calls, and `gate_eligible: true`
([SHADOW-GATEWAY.md](../guide/SHADOW-GATEWAY.md)).

### 5.5 Evidence that does not exist yet

Do not tell the reviewer otherwise, and do not present any item below as
performed:

| Item | Gate check | State | Tooling / playbook (no evidence yet) |
|------|------------|-------|--------------------------------------|
| Independent review | `stage0-external-review` | waived (ADR-020), not performed | this package, [SECURITY-REVIEW-CHECKLIST.md](SECURITY-REVIEW-CHECKLIST.md) |
| 72-hour coverage-guided fuzz campaign | `stage0-72h-fuzz` | waived (ADR-023), not run | [FUZZ-CAMPAIGN.md](FUZZ-CAMPAIGN.md), `scripts/fuzz-campaign.sh` |
| Sanitized real-traffic corpus | `stage1-real-traffic` | open; no captured corpus. The committed `tests/shadow/report.json` is a 40-record synthetic fixture (`captured_unique_plans: 0`, `sanitized: false`, `gate_eligible: false`) and keeps the check `Open` | `lbm-shadow`, [SHADOW-GATEWAY.md](../guide/SHADOW-GATEWAY.md) (format, invariants, sanitization checklist) |
| 7×24 soak | `stage2-soak` | open; not run, no `tests/soak/report.json` | `lbm-soak`, [SOAK.md](../guide/SOAK.md) |
| Shadow / canary / GA rollout | `stage3-rollout` | open; not started; no `tests/rollout/report.json` | `lbm-rollout`, [ROLLOUT.md](../guide/ROLLOUT.md), [PILOT-ROLLOUT.md](../operations/PILOT-ROLLOUT.md) |
| Live release-trust verification | `stage3-live-release-trust` | open; not run, no `tests/live-release-trust/report.json` | `lbm-live-trust`, [LIVE-RELEASE-TRUST.md](../guide/LIVE-RELEASE-TRUST.md) |

## 6. Review method

Suggested mix; the reviewer may substitute their own method as long as every
checklist row gets a verdict and every finding is reproducible.

| Method | What it means here | Deliverable |
|--------|--------------------|-------------|
| Document and design review | Compare specs ([BINARY-0.1.md](../specification/BINARY-0.1.md), [VERIFIER-0.1.md](../specification/VERIFIER-0.1.md), [EFFECT-0.1.md](../specification/EFFECT-0.1.md), [RESOURCE-0.1.md](../specification/RESOURCE-0.1.md), [EVIDENCE-0.1.md](../specification/EVIDENCE-0.1.md), [SCP-0.1.md](../specification/SCP-0.1.md), [REGISTRY-0.1.md](../specification/REGISTRY-0.1.md), [PROOF-0.1.md](../specification/PROOF-0.1.md), [FUZZ-0.1.md](../specification/FUZZ-0.1.md)), the ADRs and the architecture docs against the code | Findings where an invariant stated in a spec, ADR or doc is not enforced by code or test |
| Targeted manual review | Walk checklist rows 1–10 ([SECURITY-REVIEW-CHECKLIST.md](SECURITY-REVIEW-CHECKLIST.md) §2): each area's questions, evidence to request and pass condition | One written verdict per row: pass / findings / not reviewed |
| Adversarial testing | Hand-crafted malformed modules, capsules, policies, registry images and delegation tokens; planner-based bypass attempts; broker path, symlink and network probes; CLI/MCP argument injection attempts | Reproducer per attempt with observed vs expected |
| Differential / fuzzing | Run the five TCB cargo-fuzz targets plus the `capval_codec` prototype target (`./scripts/fuzz-targets.sh <seconds>`), `./scripts/fuzz-campaign.sh` for a reviewer-chosen duration, `lbm-differential`, `lbm-fuzz`, `lbm-capval fuzz` | Any crash or divergence is a finding with its artifact; record duration and toolchain |
| Reproduction harness | Every finding must reproduce from the record alone on the pinned commit and recorded toolchain; every fix is verified by a test that fails on the old commit and passes on the new one | Reproducer command in each finding record; retest note per fix |

The authoritative per-area questions, evidence requests, severity rubric,
finding template and exit criteria are in
[SECURITY-REVIEW-CHECKLIST.md](SECURITY-REVIEW-CHECKLIST.md) §2–§5. The one
disclosure-specific check (controlled dry-run through the GitHub Security
Advisory private channel) is §6 of that checklist.

### Access and timebox template (proposal — confirm in the engagement)

| Option | Duration | Reviewers | Coverage | Deliverables |
|--------|----------|-----------|----------|--------------|
| Express | 3–5 business days | 2 (`<lead reviewer>`, `<second reviewer>`) | Checklist rows 1–5 and 7 (parser, binary/canonical, verifier, interpreter/runtime, capability + broker, SCP/evidence, MCP/CLI entry points) plus automated runs of §5.2 | Signed short report + findings register |
| Standard | 2–3 weeks | 2 | All rows 1–10, including registry/service, delegation, MCP/CLI, proof side rail, build and disclosure; fix retest included | Signed report + findings register + retest note |

Placeholders to fill at booking: `<reviewer firm>`, `<lead reviewer>`,
`<second reviewer>`, `<start date>`, `<report due date>`, `<retest window>`,
`<budget>`.

## 7. Finding handling

### 7.1 Severity definitions

Identical to [SECURITY-REVIEW-CHECKLIST.md](SECURITY-REVIEW-CHECKLIST.md) §3
(that table is authoritative; repeated here so the register can be read on
its own).

| Severity | Definition |
|----------|------------|
| Critical | Remote/adjacent break of the trust boundary: verifier bypass, capability escape, signature/policy forgery, or cross-tenant access with no mitigation |
| High | Practical path to unauthorised execution, quota/lifecycle bypass, or crash/hang reachable from untrusted bytes with meaningful impact |
| Medium | Invariant weakness requiring unusual but reachable conditions, incomplete audit, or misleading diagnostic that can hide a failure |
| Low | Hardening gap, documentation/spec mismatch with a concrete failure scenario, or minor deterministic behaviour deviation |

Theoretical issues without a failure scenario and dependency advisories with
no reachable impact are informational, not findings.

### 7.2 Required fields per finding

| Field | Content |
|-------|---------|
| ID | `F-001`, `F-002`, … (one sequence per engagement) |
| Severity | Critical / High / Medium / Low (or informational) |
| Title | Short, specific |
| Component | Crate, file, function |
| Commit and toolchain | Pinned commit under review; toolchain versions |
| Invariant violated | Spec section, ADR, or documented property |
| Preconditions | State, policy, host config or the sequence needed to reach it |
| Reproducer | Exact CLI, Rust snippet, or fuzz artifact path — enough to reproduce from the record alone |
| Observed vs expected | What happened and what the invariant requires |
| Impact and affected versions | Consequence and which release/commit range is affected |
| Recommendation | Suggested fix class or mitigation |
| Owner | Person accountable for the fix (`<owner>`) |
| Fix commit | Commit sha (or `—` while open) |
| Regression test | Test name; must fail on the old commit and pass on the new one |
| Retest | Reviewer, date, outcome |
| Status | `open` / `fixed` / `mitigated` / `accepted risk (owner, date)` |

### 7.3 Remediation workflow

1. **Intake.** Log every finding in the register at first report; acknowledge
   within the `SECURITY.md` targets when the report arrives through the
   private channel (acknowledgement within 3 business days, initial
   assessment within 10 business days). Engagement-internal cadence:
   `<TBD>`.
2. **Triage.** Confirm or dispute severity with the reviewer; assign the
   owner; decide fix, mitigation or accepted risk. Critical/High may not be
   left unmitigated (exit criterion 1); an accepted risk needs an owner and a
   date and blocks review closure if it is Critical/High.
3. **Fix with a regression test.** The test must fail on the old commit and
   pass on the new one; the reproducer command goes in the test comment.
4. **Retest.** The reviewer (not the fix author) retests on the fixed commit
   and records the outcome. A contributor-authored fix alone is not closure.
5. **Record.** Update the finding row; the register and fix commits are
   either committed or immutably linked from the ADR-020 addendum.
6. **Restart affected gates.** Any security finding or incident re-opens P0-7
   immediately (ADR-020 §4). A fix that changes the TCB boundary
   (parser/capsule/verifier/runtime/registry) is a revisit trigger for ADR-023:
   re-run `./scripts/check.sh`, re-run the affected fuzz targets, and note
   that closing the 72-hour gate in future requires a fresh clean campaign
   (FUZZ-CAMPAIGN.md §6). Re-run `cargo run -p lbm-release-gate -- --root .
   --mode pilot` before any further pilot step.
7. **Disclosure.** Follow `SECURITY.md`: coordinated disclosure, public
   advisory and credit only after a fixed release is available and agreed
   with the reporter; no exploit details in a public issue before a fix.
   Embargo / publish date `<TBD>`.

### 7.4 Feeding findings back into the corpus and flywheel

* **Fuzz seeds.** A minimized reproducer from a finding is added to the
  matching regression test and, after the fix, to the committed fuzz corpus
  (`fuzz/corpus/<target>/`); `lbm-fuzz` tests replay committed seeds and
  detect drift. Run `./scripts/fuzz-targets.sh <seconds>` on the new seed
  before committing.
* **Red-team families.** A rejected real attack pattern can be added as a
  family or case with a documented reason ([RED-TEAM-CORPUS.md](RED-TEAM-CORPUS.md)
  "Triage"); refresh `tests/redteam/` and note it in `CHANGELOG.md`.
* **Flywheel.** Rejected plans become deduplicated, replayable seeds and a
  regenerated transparency snapshot (`cargo run -p lbm-flywheel -- --root .
  --write`, [FLYWHEEL.md](FLYWHEEL.md)). Today the source is the synthetic
  red-team baseline; sanitized real rejections from a pilot
  ([PILOT-ROLLOUT.md](../operations/PILOT-ROLLOUT.md) §7) are the intended
  production source and do not exist yet.
* **Transparency.** Regenerate `docs/TRANSPARENCY.md` (`cargo run -p
  lbm-flywheel -- --root . --transparency`) and record the fix under
  `CHANGELOG.md` when it ships.

## 8. Engagement checklist

Placeholders in angle brackets are filled by the sponsor.

| # | Step | Owner | Done when | Placeholder |
|---|------|-------|-----------|-------------|
| 0 | Sponsor named; budget approved | `<sponsor name/role>` | written approval exists | `<budget>` / payment vehicle `<TBD>` |
| 1 | Reviewer selected | sponsor | not an author of the code; identity verifiable; free to publish | `<reviewer firm>`, `<lead reviewer>`, `<second reviewer>` |
| 2 | Independence confirmed in writing | reviewer + sponsor | signed confirmation that the reviewer is not an author and need not rely on project claims | `<date>` |
| 3 | NDA, contracting, access | sponsor | NDA signed (if required); repo read access at the pin; environment arranged; no production secrets provided | `<NDA status>`, `<access scope>` |
| 4 | Repo pin recorded | pilot lead | commit sha, clean tree, toolchain versions, CI run link recorded | `<commit sha>`, `<CI run URL>` |
| 5 | Package dispatched | sponsor | this file, `SECURITY-REVIEW-CHECKLIST.md`, §5 artifact list, and kickoff invite sent | `<dispatch date>` |
| 6 | Kickoff call | sponsor + reviewer | agenda below covered; method and timebox agreed; contact channel fixed | `<date/time>` |
| 7 | Report and register received | sponsor | signed report (identity, dates, commit, toolchain) and findings register logged | `<report link>`; register location `<TBD>` |
| 8 | Remediation | fix owners | fixes with regression tests; reviewer retest; severities resolved | `<tracking board / TBD>` |
| 9 | Publication / immutable reference | sponsor | report published or stored at an immutable URL/tag | `<URL or tag>` |
| 10 | ADR-020 addendum | security owner | dated addendum records reviewer identity, dates, commit, toolchain, report reference, findings summary, fix commits/tests, residual accepted risks (owner, date) and the disclosure dry-run record | `<addendum date>` |
| 11 | Gate refresh | integrator | `stage0-external-review` updated in `lbm-release-gate`; `RELEASE-GATE.md`, `ROADMAP-production.md`, `README.md`, `CHANGELOG.md`, `TRANSPARENCY.md` status updated; `cargo run -p lbm-release-gate -- --root . --mode production` run and recorded | `<date>` |

Steps 10–11 are the only ones that close the gate; a delivered report (step
7) without a dated addendum and gate update leaves `stage0-external-review`
`waived`.

### Kickoff call agenda (60–90 minutes)

1. Scope and explicit out-of-scope (§3), and what the project does not claim
   (§1, §9).
2. Authority path and peripheral boundaries (§4.1–§4.2); threats to attack
   (§4.3).
3. Evidence inventory as it stands, including what does not exist (§5.4–§5.5).
4. Checklist walk-through, per-area sampling plan
   ([SECURITY-REVIEW-CHECKLIST.md](SECURITY-REVIEW-CHECKLIST.md)).
5. Tooling access: `./scripts/check.sh`, fuzz targets, campaign scripts, how
   to run the gate.
6. Finding format, severity rubric, retest and disclosure process
   (`SECURITY.md`, §7).
7. Timeline, report contents, acceptance of deliverables, contact channel
   `<TBD>`, out-of-band handling of an urgent finding `<contact>`.

### Reviewer invitation template (copy-paste)

```text
Subject: Independent security review of the LBM 0.1 trusted computing base (ADR-020)

Hello <reviewer contact>,

We are seeking an independent third-party security review of the trusted
computing base of LBM (Latent Binary Module), a Rust workspace that verifies,
authorizes and meters AI-agent-generated programs before host capabilities
are invoked.

Status, stated plainly: no independent review has been performed yet. The
project is pilot-only under a written waiver (ADR-020), and this review is the
requirement that closes it. Nothing in our repository should be read as a
review result.

Repository: <repo URL> @ <commit sha> (tag: <tag or none>)
Scope: parser, binary/canonical encoding and hashing, verifier,
effects/resource analysis, interpreter/runtime/memory, capability host and
capability broker, evidence, SCP capsule and trust store, registry and
registry service, delegation chains, MCP/CLI entry points.
Out of scope: OS/container sandbox, hosted infrastructure, third-party crates
(tracked by cargo audit/deny and SBOM), the diagnostic lbm-wasm backend, the
non-normative 0.2 draft prototype, and HumanView.
Package in the repository: docs/security/EXTERNAL-REVIEW-PACKAGE.md and
docs/security/SECURITY-REVIEW-CHECKLIST.md.
Requested format: signed report (reviewer identity, dates, commit, toolchain)
and a findings register using the template in the package, with a reproducer
per finding and a retest note per fix.
Effort: <express 3-5 business days / standard 2-3 weeks>, <1 or 2> reviewers.
Budget: <TBD>.
Independence: you must not be an author of the code and must be able to
publish findings without relying on our claims.

To proceed, please send <independence confirmation and NDA>, then we will call
<date/time> to walk through scope, evidence and method.

Regards,
<sponsor name>, <role>, <contact>
```

### Finding template (copy-paste)

Aligned with [SECURITY-REVIEW-CHECKLIST.md](SECURITY-REVIEW-CHECKLIST.md) §4,
with the engagement fields from §7.2 added.

```markdown
### F-001 — <short title>

- Severity: Critical | High | Medium | Low
- Component / file / function:
- Commit and toolchain:
- Invariant violated (spec section):
- Preconditions:
- Reproducer: exact CLI, Rust snippet or fuzz artifact path
- Observed vs expected:
- Impact and affected versions:
- Recommendation:
- Owner: <owner>
- Fix commit and regression test:
- Retest: <reviewer, date, outcome>
- Status: open | fixed | mitigated | accepted risk (with owner and date)
```

## 9. Explicit limitations

* **This package is preparation, not evidence of review.** Its existence, the
  checklist, the test suite, the fuzz campaigns, the red-team corpus, the
  differential oracle, the chaos campaign, the release proof, the SLO
  baseline, the golden vectors, the delegation/capval campaigns and the
  release gate do not substitute for an independent review. None of them is
  a review result.
* **A review covers code and design at one pinned commit.** It does not
  cover organizational or operational mistakes: over-broad capability grants
  (wildcard `allow_write`, open `network_allowlist`, seeds passed on a
  production command line), a leaked private key, misconfigured host policy
  or receiver pin, missing OS-level confinement or egress filtering, unsafe
  handling of captured plans, or deploying without the sandbox. The pilot
  playbook ([PILOT-ROLLOUT.md](../operations/PILOT-ROLLOUT.md)) and the
  operations runbooks are compensating operational controls; they are not
  reviewed artifacts.
* **The ADR-020 waiver remains in force** until a dated addendum and the gate
  update land. Closing the review would not by itself make the project
  production-ready: ADR-023 (72-hour fuzz), the sanitized real-traffic corpus,
  the 7×24 soak, rollout records and live release-trust verification are
  separate checks, currently waived or open ([RELEASE-GATE.md](RELEASE-GATE.md)).
* **Signatures, proofs and evidence in the repository are not review
  findings or certifications.** They prove only what the specifications say
  they prove.
* **Any security finding or incident re-opens P0-7 immediately** (ADR-020
  §Decision 4), whether it arrives during or before the review.
* **A clean review is not a guarantee of safety.** It reduces known risk; it
  cannot prove the absence of defects.

See also: [SECURITY-REVIEW-CHECKLIST.md](SECURITY-REVIEW-CHECKLIST.md),
[RELEASE-GATE.md](RELEASE-GATE.md),
[FUZZ-CAMPAIGN.md](FUZZ-CAMPAIGN.md),
[PILOT-ROLLOUT.md](../operations/PILOT-ROLLOUT.md),
[production-validation.md](../guide/production-validation.md),
[ADR-020](../decisions/ADR-020-external-review-waiver.md),
[ADR-023](../decisions/ADR-023-fuzz-campaign-gate-waiver.md), and
[SECURITY.md](../../SECURITY.md).
