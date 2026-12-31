# Controlled pilot rollout playbook (Stages 1–3)

Status: **playbook only — the pilot has not started.** No sanitized
real-traffic corpus has been captured, no 7×24 soak has been run, no shadow,
canary or GA traffic has been served, and no live release-trust verification
has been run. The repository is pilot-ready under written waivers (ADR-020,
ADR-023): the pilot release gate is `ready` and the production gate is
`blocked`. This playbook tells an operator how to run a controlled pilot and
which records produce real-traffic and rollout evidence; reading it is not
evidence that any of it happened.

Companion documents:

* [production-validation.md](../guide/production-validation.md) — the five
  staged gates and the four SLOs this playbook executes.
* [EXTERNAL-REVIEW-PACKAGE.md](../security/EXTERNAL-REVIEW-PACKAGE.md) — the
  Stage 0 review package.
* [SHADOW-GATEWAY.md](../guide/SHADOW-GATEWAY.md), [SOAK.md](../guide/SOAK.md),
  [ROLLOUT.md](../guide/ROLLOUT.md),
  [LIVE-RELEASE-TRUST.md](../guide/LIVE-RELEASE-TRUST.md) — the canonical
  tooling docs for the four evidence producers named below.
* [RELEASE-GATE.md](../security/RELEASE-GATE.md) — what the gate reads and how
  each check is judged.
* [ADR-031](../decisions/ADR-031-production-evidence-tooling.md) — the
  evidence tooling decision: `lbm-shadow`, `lbm-soak`, `lbm-live-trust` and
  the gate's optional-evidence promotion rules.

## 1. Purpose, status and preconditions

The pilot exists to produce the real-traffic evidence that the repo cannot
simulate: a sanitized corpus of real candidate `ProgramPlan`s, a sustained
soak, and measured shadow → canary → GA behaviour. It runs **pilot-only**
under the two waivers: [ADR-020](../decisions/ADR-020-external-review-waiver.md)
(no independent security review yet; trusted operators, bounded data,
least-privilege grants) and
[ADR-023](../decisions/ADR-023-fuzz-campaign-gate-waiver.md) (72-hour
coverage-guided fuzz campaign not run). Neither waiver permits a public
production release, regulated or sensitive data, or untrusted third-party
modules at scale.

### 1.1 State at this snapshot

| Item | State today | Where |
|------|-------------|-------|
| Pilot release gate (`--mode pilot`) | `ready`: 6 pass, 2 waived, 4 open | `tests/release-gate/report.json`; `cargo run -p lbm-release-gate -- --root . --mode pilot` |
| Production release gate (`--mode production`) | `blocked` | `cargo run -p lbm-release-gate -- --root . --mode production` |
| External review (ADR-020) | waived; not commissioned, not performed | [ADR-020](../decisions/ADR-020-external-review-waiver.md), [EXTERNAL-REVIEW-PACKAGE.md](../security/EXTERNAL-REVIEW-PACKAGE.md) |
| 72-hour fuzz campaign (ADR-023) | waived; not run | [ADR-023](../decisions/ADR-023-fuzz-campaign-gate-waiver.md), [FUZZ-CAMPAIGN.md](../security/FUZZ-CAMPAIGN.md) |
| `stage1-real-traffic` | open; `lbm-shadow` exists, but `tests/shadow/report.json` is a 40-record synthetic fixture (`captured_unique_plans: 0`, `gate_eligible: false`); no captured corpus | [SHADOW-GATEWAY.md](../guide/SHADOW-GATEWAY.md); `tests/shadow/` |
| `stage2-soak` | open; `lbm-soak` harness exists, not run | `docs/guide/SOAK.md`; `tests/soak/` does not exist |
| `stage3-rollout` | open; `lbm-rollout` produces `lbm-rollout-report/1` and `lbm-release-gate` reads it, but no rollout report is committed | [ROLLOUT.md](../guide/ROLLOUT.md), §6.2 of this playbook |
| `stage3-live-release-trust` | open; `lbm-live-trust` tooling exists, not run | `docs/guide/LIVE-RELEASE-TRUST.md`; `tests/live-release-trust/` does not exist |
| Published tagged release | none in this snapshot; the release workflow is locally validated only | [RELEASE.md](../RELEASE.md) "Known gaps" |

Check the gate yourself before relying on the table:
`cargo run -p lbm-release-gate -- --root . --mode production --json` exits 1
today because `stage0-72h-fuzz`, `stage1-real-traffic`, `stage2-soak`,
`stage3-rollout` and `stage3-live-release-trust` are open and
`stage0-external-review` is waived.

### 1.2 Preconditions — do not start day 1 until each is checked

Record the value and the date for each row in the pilot kickoff record
(§6.2).

| # | Precondition | How to verify | Record |
|---|--------------|---------------|--------|
| 1 | Latest pilot gate is `ready` on the exact commit being deployed | `cargo run -p lbm-release-gate -- --root . --mode pilot` exits 0; keep `--json` output | commit sha, `evidence_digest`, verdict |
| 2 | Release artifact installed and verified | Published `vX.Y.Z`: `sha256sum -c SHA256SUMS`, `cosign verify-blob`, `gh attestation verify <artifact> --repo <owner>/<repo>` per [RELEASE.md](../RELEASE.md), recorded with `./scripts/live-release-trust.sh` ([LIVE-RELEASE-TRUST.md](../guide/LIVE-RELEASE-TRUST.md)). Internal build: `cargo build --release -p lbm-cli --bin lbm` then `cargo run -p lbm-install-check -- --root . --out tests/install-check` ([INSTALL-VERIFICATION.md](../guide/INSTALL-VERIFICATION.md)) | tag or commit, archive name, binary SHA-256, report path |
| 3 | Incident owner named | on-call rota entry names one person for the pilot window | `<incident owner>`, `<deputy>` |
| 4 | Kill-switch owner named | a person separate from the release manager with authority to execute §4.4 without consensus | `<kill-switch owner>`, `<deputy>` |
| 5 | Evidence signing key and trust store ready | per-host `signer_id` + Ed25519 key, not the release or policy key, minted in KMS/HSM; receiver `TrustStore` deployed with a trusted clock ([KEY-MANAGEMENT.md](KEY-MANAGEMENT.md) §2, §4); stored `SignedEvidence` binary/hex alongside the evidence JSON | `<evidence signer_id>`, `<public key pin>`, `<key custodian>` |
| 6 | Host policy signed and pinned | `lbm policy hash` recorded in the change request; `lbm policy sign` bundle published with its `policy_hash`; receivers pin `--policy-key` or `--policy-hash` and confirm with `lbm policy verify <out.policy> --key <64-hex-pubkey> --hash <64-hex>` ([POLICY.md](POLICY.md) §3–§4) | approved `policy_hash`, `<policy signer_id>`, `<approver>`, `<date>` |
| 7 | Sandbox and egress controls in place | LBM runs inside the existing container/microVM; OS-level filesystem, process and egress restrictions cover the gate, broker and data roots | `<sandbox spec / change ref>` |
| 8 | Audit and evidence retention configured | broker `audit_path`, registry `data_dir/audit.jsonl` (if used), evidence store path, retention and access list (§7) | `<paths>`, `<retention>`, `<access list>` |
| 9 | Pilot cohort defined | single tenant, internal traffic only, named cohort; no regulated or sensitive data (ADR-020 Decision 2–4) | `<tenant id>`, `<cohort>`, `<data classification>` |

If any row is unmet, stop and record why; do not start a phase with a
precondition open.

## 2. Deployment placement

LBM is the **verification and authorization layer that runs inside the
existing container/microVM**. It is not a replacement for the OS sandbox: the
sandbox confines the host process, LBM confines what a model-generated program
may ask that host to do. A capability broker linked into the host is not a
remote capability service and does not sandbox the host process itself
([CAPABILITY-BROKER.md](CAPABILITY-BROKER.md) "Limits").

### 2.1 Reference flow and owning component

```text
agent (model)  ── candidate ProgramPlan (JSON, untrusted)
   │  interface:  lbm-mcp (stdio JSON-RPC: lbm_build / lbm_verify / lbm_run / lbm_prove)
   │              or lbm CLI / lbm-sdk embedded in the host        [lbm-mcp, lbm-cli, lbm-sdk]
   ▼
plan → canonical bytes                                            [lbm plan build: lbm-generator, lbm-ir,
   │                                                               lbm-canonical, lbm-encoder, lbm-hash]
   ▼
verify against the receiver's policy                              [lbm-verifier, lbm-effects, lbm-resource]
   │  VerifiedModule only if accepted and bound to the pinned policy_hash
   ▼
host policy grants                                                [VerifyPolicy from SignedPolicy bundle pin:
   │                                                               lbm-scp SignedPolicy, lbm-verifier]
   ▼
brokered execution                                                [lbm-runtime, lbm-interpreter, lbm-memory;
   │  fuel / memory / output / optional deadline                    CapabilityHost: BrokerHost in
   │                                                               lbm-capability-broker or LocalHost in
   ▼                                                               lbm-capability]
signed evidence + audit                                           [lbm-evidence SignedEvidence; broker and
                                                                   registry JSONL audit]
```

| Step | Component(s) | Role | Operator note |
|------|--------------|------|---------------|
| Agent interface | `lbm-mcp` spawning the pinned `lbm` binary (`LBM_BIN`), or `lbm` CLI / `lbm-sdk` in-process | Thin CLI adapter exposing four tools; passes tool arguments as policy inputs, not grants | Pin `LBM_BIN` to the exact verified binary; expose only the policy flags and paths the cohort needs ([MCP-SERVER.md](MCP-SERVER.md) "Security model") |
| Plan lowering | `lbm plan build` (IR or direct-binary mode), `lbm-generator` | Mechanically lowers a declarative plan to BSIR | Output is untrusted until verified; never treat a plan as authority |
| Verification gate | `lbm-verifier` with `lbm-effects`, `lbm-resource` | Six check families against the receiver's `VerifyPolicy`; `VerifiedModule` is the only executable value and is bound to one `policy_hash` | Deny-all policy unless a signed change approves otherwise; the `VerificationCache` keys on `(module_hash, policy_hash)` and never caches rejections |
| Host policy source | `SignedPolicy` bundle and receiver pin (`--policy-bundle` with `--policy-key` / `--policy-hash` / `--policy-signer`) | The receiver's own policy is the predicate; a bundle signature proves distribution origin only | Rollback and kill-switch are receiver config changes back to the previous pin/key, not edits to a bundle ([POLICY.md](POLICY.md) §4–§5) |
| Host authority | `lbm-capability` (`CapabilityHost`, `LocalHost`, `DenyAllHost`); `lbm-capability-broker` (`BrokerHost`, `BrokerPolicy` JSON) | Checks grant lifecycle before quota or host call; brokers opt-in `FILE_WRITE`, `NET_CONNECT`, `CLOCK_READ`, `CRYPTO_SIGN` under allowlists, byte caps, timeouts and audit | Least-privilege grants; defaults are deny-all; `CLOCK_READ` and `CRYPTO_SIGN` stay denied in the first canary |
| Execution | `lbm-runtime`, `lbm-interpreter`, `lbm-memory` | Re-checks policy hash and module hash before every run; meters fuel, memory and output and an opt-in `timeout_ms` wall-clock guard; discards late results/emissions | Fuel is the deterministic deadline; `timeout_ms > 0` is a host-side safety net, not a determinism guarantee (ADR-010) |
| Evidence and audit | `lbm-evidence` (`SignedEvidence`, `LBM-EVIDENCE-SIGNATURE-V0.1` over the evidence digest); `lbm run --json` fields `evidence_digest`, `evidence_signer`, `evidence_signature`; broker `audit_path`; registry `audit.jsonl` and `VerificationRecord`s | Every execution leaves a verifiable digest; broker audit records accepted and denied calls; evidence is descriptive and grants no authority | Store the binary or hex signed evidence next to the evidence JSON; keep the host log as the reference point for verification ([KEY-MANAGEMENT.md](KEY-MANAGEMENT.md) §4) |
| Provenance (optional) | `lbm-registry-service` (`lbm-registry-server <config.json>`) over `lbm-registry` | Single-node, tenant-isolated module store with re-verification on `instantiate` | Not required for the first shadow/canary loop; if used, terminate TLS at the reverse proxy, keep only hashed bearer tokens in config, restrict `data_dir` to the service user ([REGISTRY-SERVICE.md](REGISTRY-SERVICE.md)) |
| Delegation (optional, later) | `lbm-delegation` | Additive host-side signed, attenuating tokens anchored in `TrustStore` | Only if delegated grants are actually needed; the host must call `check_module_grant` for strict binding, because the 0.1 verifier ignores `delegation_policy` ([DELEGATION.md](../guide/DELEGATION.md)) |

### 2.2 Start small

* One tenant, internal traffic only: `<tenant id>`, `<cohort description>`.
* One host, one pinned policy, one host `signer_id` for evidence, one
  `signer_id` for policy (kept separate from each other and from any capsule
  or delegation signer — [KEY-MANAGEMENT.md](KEY-MANAGEMENT.md) §5).
* The first canary uses read-only capabilities only (§4.1): no `FILE_WRITE`,
  no `NET_CONNECT`, no `CLOCK_READ`, no `CRYPTO_SIGN`. Do not begin with
  wildcard `allow_write` rules, `host:*` network rules, or a broker
  `signing_seed_hex`.
* If the platform already emits `ProgramPlan` candidates, capture from that
  path. If it does not, the pilot can start with the agent loop producing
  plans through `lbm-mcp` and record in the phase note whether the candidate
  traffic is production candidate traffic or staging-agent traffic; the
  `stage1-real-traffic` check is about captured candidate plans, and the
  phase note must say exactly what was captured (see the canonical definition
  in [SHADOW-GATEWAY.md](../guide/SHADOW-GATEWAY.md)).

## 3. Phase 1 — Shadow verification

**Goal:** build the sanitized real-traffic corpus and the `stage1-real-traffic`
evidence without executing any candidate program.

### 3.1 Capture and sanitize before ingest

Capture only the candidate `ProgramPlan` JSON that the agent would submit.
Never capture prompts, model transcripts, tool results, environment
variables, file contents or headers.

The corpus is one JSONL record per line
(`{"id": "...", "source": "captured", "plan": { ...ProgramPlan... },
"expected": "accept" | "reject"}`). `source` defaults to `synthetic`; only
records declaring `"source": "captured"` count toward `captured_unique_plans`.
`expected` is optional and feeds only the false-positive / false-negative
counters — it never changes the verifier verdict. The full record format and
invariants are in [SHADOW-GATEWAY.md](../guide/SHADOW-GATEWAY.md).

Sanitize **before** anything reaches the ingest path or the shadow host:

| Rule | Requirement |
|------|-------------|
| Strip secrets | API keys, bearer tokens, session cookies, passwords, private keys, cloud credentials |
| Strip identifiers | URLs and hostnames, email addresses, IP addresses, tenant/user/customer names and ids, account numbers, file-system paths outside the agent's workspace |
| Check free-form fields | String constants (`const_bytes`), module ids and function names are common leak points; review them, not just the JSON keys |
| Normalise | Replace stripped values with stable typed placeholders where the plan shape needs a literal (e.g. `example.invalid`, `<user-id>`); keep plan structure otherwise identical |
| Deduplicate | Duplicate plans are counted, not verified (first occurrence wins). Decide deliberately whether duplicates stay and record the method in the phase note |
| Manual review | A human reviews a sample `<sample size, e.g. 200 plans>` (or the full corpus) for residual secrets/PII before the first ingest; record reviewer, date, collection window and outcome `<TBD>` |
| Location | Raw captures live only in the restricted store `<restricted store path / access list>`; only sanitized plans reach `lbm-shadow`; never commit a plan or a raw capture |
| Declaration | Pass `--sanitized` only after the checklist above is complete and reviewed — the report records your declaration as `sanitized: true`; the tool cannot verify it |

`--sanitized` asserts that the corpus has passed the rules above — do not
pass it for a corpus that has not. Keep the sanitization log alongside the
corpus outside the committed report.

### 3.2 Run

```sh
# 1. Dry run without the sanitization declaration; inspect counts and malformed entries.
cargo run -q -p lbm-shadow -- run \
  --corpus /secure/plans.sanitized.jsonl --json > /tmp/shadow-dry.json

# 2. After the sanitization checklist and manual review are recorded, produce the
#    gate evidence (this overwrites tests/shadow/report.json):
cargo run -q -p lbm-shadow -- run \
  --corpus /secure/plans.sanitized.jsonl \
  --sanitized \
  --out tests/shadow --json

# 3. Independent drift/tamper check of the written report.
cargo run -q -p lbm-shadow -- check --report tests/shadow/report.json
```

* `--out tests/shadow` writes the gate evidence path `tests/shadow/report.json`
  (schema `lbm-shadow-report/1`, `mode: shadow-verification`). Use a different
  `--out` directory for trial runs; do not write a trial report to
  `tests/shadow`, and do not commit the captured corpus. The committed
  `tests/shadow/corpus.jsonl` is a synthetic fixture and must stay synthetic
  ([SHADOW-GATEWAY.md](../guide/SHADOW-GATEWAY.md) "Committed fixture").
* Shadow mode never executes a program: `executions` and `host_calls` are
  structurally `0`. Any non-zero value is a stop-the-line event (§9.1), not a
  metric to explain away — treat the report as tampered or the tool as
  compromised.
* `lbm-shadow check` exits 0 only when every invariant and the
  `gate_eligible` recomputation hold; exit 1 means tampered, drifted or
  malformed.
* Gate condition: `lbm-release-gate` reads `tests/shadow/report.json` and
  promotes `stage1-real-traffic` to `pass` only when the schema and mode match,
  every invariant holds, `sanitized` is true, `captured_unique_plans >= 10000`,
  `malformed_records == 0`, `malformed_plans == 0`, `executions == 0`,
  `host_calls == 0`, and `gate_eligible` is true. An absent report leaves the
  check `open`; a present report that is malformed or below threshold stays
  `open` (an unreadable, wrong-schema or wrong-type report is a `fail` that
  blocks even the pilot verdict). The committed 40-record synthetic fixture
  keeps the check `open`; confirm the promotion by running `cargo run -p
  lbm-release-gate -- --root . --mode production --json` after writing the
  report.

### 3.3 Review the rejection distribution

Shadow produces decisions, not execution. Review them before exiting the
phase:

* Rejection codes by count and by plan family — e.g. `EFFECT_NOT_ALLOWED`,
  `CAPABILITY_NOT_ALLOWED`, `UNDECLARED_EFFECT`, `RESOURCE_LIMIT_EXCEEDED`,
  `UNBOUNDED_LOOP`, `UNKNOWN_OPCODE` (the full table is
  [DIAGNOSTICS-0.1.md](../specification/DIAGNOSTICS-0.1.md)).
* **False positives** — legitimate programs the cohort expects to run that
  the deny-all policy rejects. Label them with `"expected": "accept"` so the
  report's `false_positives` counter reflects them, and review them
  explicitly: decide per class whether the policy is wrong (fix through the
  signed-policy change procedure, [POLICY.md](POLICY.md) §4) or the agent
  should stop emitting that shape. Remember that the shadow gateway verifies
  under `VerifyPolicy::default()` (pure effects only, no allowed
  capabilities), so "accepted" in a shadow report means "eligible to run
  under deny-all", not "authorized". Never edit a bundle in place; any edit
  breaks `policy_hash`.
* **Accepted plans that should have been rejected** — a missed attack is a
  security finding, not a tuning issue (mark it `"expected": "reject"` so it
  is also counted as a `false_negative`): run §4.5 and note that ADR-020
  re-opens immediately on any security finding.
* Re-run `lbm-shadow` after any sanitization change so the final report
  describes the corpus that is actually approved, and re-run `lbm-shadow
  check` on it.

### 3.4 Exit criteria

| Criterion | Target | Evidence | Sign-off |
|-----------|--------|----------|----------|
| Captured unique sanitized plans | `>= 10000` | `tests/shadow/report.json`: `captured_unique_plans`, `sanitized: true`, `gate_eligible: true`, `provenance` `captured` or `mixed` | pilot lead `<name>` `<date>` |
| Malformed records / plans | 0 / 0 | same report (`malformed_records`, `malformed_plans`) | pilot lead |
| Executions / host calls | 0 / 0 | same report (`executions`, `host_calls`) | security owner `<name>` `<date>` |
| False-positive review | rejection-code distribution, `labeled`, `false_positives` and `false_negatives` reviewed; residual rate accepted by pilot lead and security owner | phase note + labels `<link/TBD>` | pilot lead + security owner |
| Corpus handling | raw captures only in restricted store; sanitization checklist and sample review recorded; committed corpus fixture stays synthetic; only the report is committed | `<store path>`, `<sample record>` | security owner |
| Report integrity | `cargo run -q -p lbm-shadow -- check --report tests/shadow/report.json` exits 0 | command output in the phase note | platform operator |

Write the dated Phase 1 exit note using §6.2 and keep it in `<record store>`.

## 4. Phase 2 — Canary execution

**Goal:** execute a small share of real traffic through the full gate and
measure the four SLOs on real load.

### 4.1 Exposure, policy and host configuration

| Setting | First canary value |
|---------|--------------------|
| Traffic share | 1–5 % of pilot traffic, or internal-only: `<chosen share>` (never more than 5 % and external users together) |
| Allowed capabilities | Read-only / low-risk only: `HASH_COMPUTE`, `OUTPUT_EMIT`, `FILE_READ` (plus `MEMORY_ALLOC` only if the cohort needs it). Explicitly denied: `FILE_WRITE`, `NET_CONNECT`, `CLOCK_READ`, `CRYPTO_SIGN` |
| Policy | Deny-by-default `VerifyPolicy`, signed as a `SignedPolicy` bundle and pinned at every receiver; exact capability ids, resources, operations, scopes and non-zero quotas; prefer `expiry != 0` and a `revocation_id` per grant so the timed/revocable path is exercised by construction |
| Host clock | If any grant has a non-zero `expiry`, the host must supply a trusted `now`; without a clock the grant fails closed as expired (`CAPABILITY_EXPIRED`), which is safe but blocks the cohort |
| Broker config | `lbm-broker check <config.json>` passes; root is a dedicated directory owned by the broker user; `allow_write` empty (no `FILE_WRITE` in first canary); `network_allowlist` empty (no `NET_CONNECT`); `signing_seed_hex` omitted (denies `CRYPTO_SIGN`); `revoked` seeded with the canary revocation ids; `audit_path` set; byte caps and `connect_timeout_ms` set for later phases |
| When `FILE_WRITE` or `NET_CONNECT` is later approved | Separate dated change: exact relative paths or `prefix/*` only, never unrestricted; exact `host:port` entries only (prefer IP literals — DNS resolution may block before the connect timeout applies), response byte caps set; `FILE_WRITE` is create-only and fsyncs ([CAPABILITY-BROKER.md](CAPABILITY-BROKER.md)) |
| Sandbox | Gate, broker and data root inside the container/microVM; the root directory writable only by the broker process; egress firewall matches the allowlist; no other process can write the audit file |

### 4.2 SLOs observed in canary

These four SLOs were measured only locally on synthetic modules before the
pilot (`tests/slo/report.json`, [slo-baseline.md](../guide/slo-baseline.md)).
The canary is their first measurement on real traffic.

| SLO | Target | How it is measured in canary | On breach |
|-----|--------|------------------------------|-----------|
| Verification P99 | `< 1 ms` | Per-verification timing from gate instrumentation over a rolling window `<window, e.g. 1 day>`; record sample count | Investigate first (host load, cache, policy size); hold the ramp until met |
| Capability escapes | `0` | Audit + evidence review: any program exercising an ungranted capability, any host call without a covering grant | Stop-the-line: kill switch, incident §4.5 |
| Evidence completeness | `100 %` | Every execution has an `evidence_digest` and a host-signed `SignedEvidence` that verifies with the host public key from the receiver store and matches the host log | Stop-the-line if any execution lacks verifiable evidence |
| Proof turnaround | Within the agreed budget `<budget>` for the target properties | `lbm prove` timing for proof requests in the cohort; record the properties and sample size | Hold the ramp; record the deviation |

### 4.3 Daily review

The pilot lead chairs a daily review (`<time UTC>`):

1. Volume: candidate plans received, verified, accepted, rejected (by code),
   executed; comparison with the shadow baseline.
2. SLO readings against targets and the trend.
3. Audit completeness: broker audit entries versus capability requests;
   registry audit and verification records if used; an evidence verification
   sample of `<n>` executions per day (signature and digest against the host
   log).
4. Lifecycle exercise: confirm at least one timed or revoked grant was
   refused before the host call (`CAPABILITY_EXPIRED` / `CAPABILITY_REVOKED`),
   or record explicitly that none occurred.
5. Open findings, incidents, drift from the approved policy hash / signer ids.
6. Decision: continue, hold or roll back — recorded in the daily log
   `<link/TBD>`.

### 4.4 Kill switch

Purpose: stop authority immediately, without waiting for consensus.
Owner: `<kill-switch owner>`; deputy `<deputy>`. Drill it before the canary
starts and again before each GA step (§6.2); the drill record is part of the
evidence.

Execute in this order, as far as the incident requires, and record the UTC
time of each action:

1. **Stop new work.** Remove the gate from the traffic path: disable the
   agent route / stop accepting `lbm-mcp` calls that build, verify or run
   plans. No new `ProgramPlan` should be verified or executed. Target `<minutes>`.
2. **Flip receivers to a deny-all policy.** Deploy the default deny-all
   `VerifyPolicy` (no effect flags, no capability grants) as a signed bundle
   and receiver pin/key via configuration management ([POLICY.md](POLICY.md)
   §4). Every module verified under the previous policy is bound to its
   `policy_hash`, so the runtime refuses it (`PolicyMismatch`) until it is
   verified under the new policy. Confirm with `lbm policy verify <bundle>
   --hash <deny-all hash>` and a sample `lbm verify` returning `REJECTED`.
3. **Disable the brokered host.** Stop the host process or remove its broker
   config. For a narrower, immediate change: empty `allow_write`, empty
   `network_allowlist`, remove `signing_seed_hex` (denies `CRYPTO_SIGN`), add
   affected ids to `revoked`; validate with `lbm-broker check <config.json>`
   and restart. `grant_state` enforces expiry and the host revocation oracle
   before the host is invoked ([CAPABILITY-BROKER.md](CAPABILITY-BROKER.md),
   [POLICY.md](POLICY.md)).
4. **Revoke signers and tokens.** For SCP capsules, policy bundles or
   delegation roots, `TrustStore::revoke(signer_id)` and redeploy the trust
   store ([KEY-MANAGEMENT.md](KEY-MANAGEMENT.md) §7,
   [POLICY.md](POLICY.md) §5). Delegation tokens can be revoked at verify
   time with `--revoke-token <64-hex>` or `--revoke-grant <id>`
   ([DELEGATION.md](../guide/DELEGATION.md) "CLI").
5. **Preserve throughout.** From the first action and never overwrite a run directory: keep
   the broker JSONL audit, registry `audit.jsonl` and verification records,
   signed evidence binaries/hex and the host log, the deny-all bundle and its
   hash, and the switch-action log. Restoring the previous approved policy is
   a receiver configuration change back to the previous pin/key
   ([POLICY.md](POLICY.md) §4 step 4) and happens only by a go decision (§8,
   §9.2).

### 4.5 Incident runbook summary

1. **Detect** — SLO breach, audit/evidence mismatch, a capability request
   that reached the host without a grant, a suspicious accepted plan, a
   crash or panic, or a report through the private channel.
2. **Contain** — pull the kill switch (§4.4); preserve logs, evidence and
   the current policy bundle; do not overwrite run or audit directories.
3. **Classify** — severity with the rubric in
   [SECURITY-REVIEW-CHECKLIST.md](../security/SECURITY-REVIEW-CHECKLIST.md)
   §3; open a finding record with the template in
   [EXTERNAL-REVIEW-PACKAGE.md](../security/EXTERNAL-REVIEW-PACKAGE.md) §7.
4. **Notify** — security owner `<security owner>`, sponsor `<sponsor>`,
   incident owner `<incident owner>`. An externally reportable vulnerability
   goes through the private GitHub Security Advisory channel in
   [SECURITY.md](../../SECURITY.md), never a public issue with exploit
   detail. Any security finding or incident re-opens P0-7 immediately
   (ADR-020 §Decision 4) and is a revisit trigger for ADR-023.
5. **Fix** — fix with a regression test that fails on the old commit. A
   crash in parser, capsule, verifier, runtime or registry follows the triage
   in [FUZZ-CAMPAIGN.md](../security/FUZZ-CAMPAIGN.md) §6 (preserve the
   artifact, reproduce on the target, minimize, fix, add the regression).
6. **Resume** — only by an explicit go decision after root cause, fix or
   documented mitigation, and evidence preservation are recorded (§8, §9.2).

## 5. Phase 3 — GA ramp

"GA" here means full pilot traffic; the pilot waivers still apply until the
production gate is `ready`. Ramp in three steps, each a hold-and-observe gate
with the same four SLOs measured the same way as §4.2.

| Step | Traffic share | Entry criteria | Hold | Exit criteria to advance |
|------|---------------|----------------|------|--------------------------|
| Ramp 1 | 10 % | Phase 2 exit met: all four SLOs held over `<n>` consecutive days, zero capability escapes, 100 % evidence completeness, kill-switch drill passed, no open High/Critical finding | `<hold, e.g. 3–5 days>` | same SLOs held at 10 %; daily reviews clean; go decision |
| Ramp 2 | 50 % | Ramp 1 exit met | `<hold>` | same at 50 %; go decision |
| Ramp 3 | 100 % of pilot traffic | Ramp 2 exit met | `<hold>` | same at 100 %; post-ramp review signed |

* Any breach of the SLOs, any capability escape, any missing evidence or any
  new High/Critical finding is a stop-the-line event (§9.1): roll back to the
  previous step's share — or to deny-all per §4.4 — and record the decision
  and UTC timestamps.
* A rollback restarts the hold period at the lower step from day one; do not
  count days served before the rollback.
* Widening capabilities (adding `FILE_WRITE`, `NET_CONNECT`, `CLOCK_READ` or
  `CRYPTO_SIGN`) is a separate policy change with its own approval, canary
  and kill-switch re-drill; it is not part of the traffic ramp.
* **Post-ramp review** — a signed summary of every step: traffic volume,
  SLO attainment and sample sizes, rejection mix, incidents and findings,
  kill-switch drills, rollback events, evidence completeness, residual risks
  and the recommendation. Owner `<pilot lead>` + security owner, date, stored
  at `<link/TBD>`. This is the record a future `stage3-rollout` check would
  consume; see §6.

## 6. Evidence retention for the production gate

### 6.1 Gate evidence map

| Evidence | Producer / command | Output | Gate check | Gate support today |
|----------|--------------------|--------|------------|--------------------|
| Sanitized real-traffic corpus report | `cargo run -q -p lbm-shadow -- run --corpus <plans.jsonl> --sanitized --out tests/shadow --json` ([SHADOW-GATEWAY.md](../guide/SHADOW-GATEWAY.md)) | `tests/shadow/report.json`, schema `lbm-shadow-report/1`, mode `shadow-verification` | `stage1-real-traffic` | Read by `lbm-release-gate`. Promoted to `pass` only when the schema and mode match, every invariant holds, `sanitized` is true, `captured_unique_plans >= 10000`, malformed records/plans are 0, executions/host calls are 0, and `gate_eligible` is true. The committed 40-record synthetic fixture (`gate_eligible: false`) keeps it `open`. No captured corpus yet |
| 7×24 soak report | `./scripts/soak.sh --hours 168 --out tests/soak` ([SOAK.md](../guide/SOAK.md)) | `tests/soak/report.json`, schema `lbm-soak-report/1` | `stage2-soak` | Read by `lbm-release-gate`. Promoted to `pass` only with schema `lbm-soak-report/1` + `gate_eligible` + `measured_seconds >= 604800` + `required_seconds >= 604800` + empty `failures` + RSS available with growth within limit + all three drift flags true + non-zero verifications and executions. Not run yet (`tests/soak/` absent) |
| Shadow / canary / GA rollout records | `lbm-rollout record --records <phases.jsonl> ... --out tests/rollout/report.json` ([ROLLOUT.md](../guide/ROLLOUT.md)) from the sanitized summaries defined in §6.2; raw records stay in the restricted operator store | `tests/rollout/report.json`, schema `lbm-rollout-report/1` | `stage3-rollout` | Read by `lbm-release-gate`. Promoted to `pass` only with all five ordered phases, sanitized summary, consistent policy/signer/broker state, SHA-256 references to the shadow/soak/live-trust reports, shadow >= 10000 candidates, verification sample >= 1000 and P99 <= 999 µs, 100% evidence completeness, proof turnaround within budget, zero capability escapes, false-positive rate <= 10‰, passing kill-switch drills before canary and each GA step, and no incidents, open items or unresolved rollbacks. No report is committed; the check remains `open` |
| Live release-trust report | `./scripts/live-release-trust.sh --tag vX.Y.Z --repo chy3xyz/lbm --commit <tagged sha> --out tests/live-release-trust` ([LIVE-RELEASE-TRUST.md](../guide/LIVE-RELEASE-TRUST.md)) | `tests/live-release-trust/report.json`, schema `lbm-live-release-trust/1` | `stage3-live-release-trust` | Read by `lbm-release-gate`. Promoted to `pass` only with schema `lbm-live-release-trust/1` + `gate_eligible` + `all_verified` + `checksums_verified` + `sbom_present` + empty `failures` + `v`-prefixed tag and 40-hex commit + `verified_at_unix > 0` + `archive_count >= 3` + at least 3 archive artifacts plus an SBOM and a checksums artifact, each verified via `cosign verify-blob` and `gh attestation verify` (`cosign_ok` and `attestation_ok`). Not run yet (`tests/live-release-trust/` absent); requires a real tagged release |
| External security review | Engagement per [EXTERNAL-REVIEW-PACKAGE.md](../security/EXTERNAL-REVIEW-PACKAGE.md); signed report + findings register + dated ADR-020 addendum | Report reference in the addendum | `stage0-external-review` | `waived` (ADR-020). Flips only when the waiver is formally closed by the dated addendum **and** the gate's non-local check is updated to record it |
| 72-hour coverage-guided fuzz campaign | `./scripts/fuzz-campaign.sh --parallel --out <run-dir>` ([FUZZ-CAMPAIGN.md](../security/FUZZ-CAMPAIGN.md)); dated ADR-023 addendum | `<run-dir>/report.json`, schema `lbm-fuzz-campaign/1` (not committed; linked from the addendum) | `stage0-72h-fuzz` | `waived` (ADR-023). Flips only after a clean run is linked from a dated addendum and the gate is updated |

For the four optional reports the gate is fail-closed: an absent report leaves
the check `Open` with no evidence path; a report that cannot be read, is
invalid JSON, has the wrong schema or mode, or misses a required field is a
`Fail` that blocks even the pilot verdict; a well-formed report that is below
threshold or records failed verification stays `Open` with the report path as
evidence; only a report satisfying every condition becomes `Pass`. Flags such
as `gate_eligible` are recomputed from the raw fields and never trusted on
their own ([ADR-031](../decisions/ADR-031-production-evidence-tooling.md)).
Each report can also be re-validated on its own before running the gate:
`cargo run -q -p lbm-shadow -- check --report tests/shadow/report.json`,
`cargo run -q -p lbm-soak -- check --report tests/soak/report.json`, and
`cargo run -q -p lbm-live-trust -- check --report
tests/live-release-trust/report.json` (exit 0 = valid and `gate_eligible`
recomputed from the raw fields on every check).

`cargo run -p lbm-release-gate -- --root . --mode production` stays
`blocked` until every row above is `pass` — including rows `waived` or
`open` today. The gate re-reads schema ids, counts and invariant fields; a
report that merely says `pass: true` does not satisfy it
([RELEASE-GATE.md](../security/RELEASE-GATE.md)).

### 6.2 Rollout records the operator must keep (sanitized summaries)

`lbm-rollout` is now the producer for `stage3-rollout`
([ROLLOUT.md](../guide/ROLLOUT.md)) and `lbm-release-gate` is its reader. Keep
one JSONL record per phase or ramp step (and per hold period) in the restricted
operator record store `<path/TBD>`, then aggregate the sanitized summaries into
`tests/rollout/report.json`:

```sh
cargo run -p lbm-rollout -- record --records <phases.jsonl> \
  --tag vX.Y.Z --commit <tagged sha> --policy-hash <approved hash> \
  --policy-signer <id> --evidence-signer <id> \
  --broker-config-digest <digest or none> --proof-budget-micros <budget> \
  --evidence-ref tests/shadow/report.json \
  --evidence-ref tests/soak/report.json \
  --evidence-ref tests/live-release-trust/report.json \
  --out tests/rollout/report.json
cargo run -p lbm-rollout -- check --report tests/rollout/report.json
```

`record` computes every companion SHA-256 from the referenced files and
recomputes `gate_eligible`; the gate recomputes all thresholds from raw fields
and fails closed on tampering. No `tests/rollout/report.json` is committed
because no real rollout has been served. Do not put raw traffic, prompts or
audit logs in the repository; the record is a sanitized summary.

| Field | Content |
|-------|---------|
| Phase / step | `shadow` \| `canary` \| `ga-10` \| `ga-50` \| `ga-100` |
| Date range (UTC) | `<YYYY-MM-DD → YYYY-MM-DD>` |
| Owner and sign-off | accountable owner `<name/role>`; sign-off by pilot lead and security owner with date |
| Traffic volume | candidate plans captured / verified / accepted / rejected (by code where available), executions, distinct agents or tasks (counts only) |
| Verification and rejection counts | totals and breakdown by rejection code; shadow false-positive labels and residual rate |
| SLO measurements | verification P99, P50/P95/max and sample size; evidence completeness %; proof turnaround P99 and property mix; capability escapes (must be `0`) |
| Policy and key state | approved `policy_hash`, policy `signer_id`, evidence `signer_id`, broker/host config digest or version, grants with expiry/revocation id exercised |
| Kill-switch drill | date, action taken (§4.4 step), time to stop, time to restore, authoriser — required before canary and before each GA step |
| Incidents and findings | IDs, severity, status, link to the register |
| Evidence references | report paths and digests (`tests/shadow/report.json`, `tests/soak/report.json`, `tests/live-release-trust/report.json` where applicable), audit-log segment references, evidence verification sample results |
| Rollback events | UTC timestamp, trigger, action, result |
| Open items / deviations | anything accepted, by whom and until when |

## 7. Sanitization, privacy and audit

### 7.1 Data classes and handling rules

| Data | Where it lives | Rules | Retention | Access |
|------|----------------|-------|-----------|--------|
| Raw captured candidate plans (may contain customer data) | `<restricted store>` on the pilot host only | Never leaves the host, never committed, encrypted at rest `<method>`, not passed to `lbm-shadow` | Shortest practical `<days>`, then delete `<process>` | `<access list>` (named) |
| Sanitized corpus (plans JSONL) | Shadow host working dir; `<restricted store>` | Stripped of secrets, tokens, URLs, paths, emails and customer identifiers; deduplicated; QA sample recorded | Until gate evidence is accepted + `<period>` | pilot lead, security owner, `<reviewer if assigned>` |
| Shadow / soak / release-gate reports | `tests/shadow/report.json`, `tests/soak/report.json`, `tests/release-gate/report.json` in the repository | Counts, codes, schema and digest fields only — no plans, no identifiers, no raw data. Review the diff before committing | Repository history | Anyone with the repository |
| Broker audit log (JSONL) | `audit_path` `</var/log/lbm-broker.jsonl>` | One entry per accepted and denied call: sequence, timestamp, operation, resource, `ok`/`denied`, stable reason code, domain-separated request digest. Never contains key material | `<retention>`; preserve on incident | Security owner and incident owner read; write restricted to the broker process; append-only |
| Registry audit and verification records | `data_dir/audit.jsonl`, registry index under `data_dir` | Append-only access log; `VerificationRecord`s are the authoritative record of verification attempts; sequence numbers never reused | `<retention>` | Registry operator, security owner |
| Signed evidence and host log | `<evidence store>` and `<host log>` | Store `SignedEvidence` binary/hex next to the evidence JSON; host log is the trusted reference for corroboration and the host clock source | `<retention>`; preserve on incident | Security owner, auditor |
| Keys and policy material | KMS/HSM; receiver configuration | No production seed in the repository or on a command line; command-line seeds are for tests and single-host tooling only | Per key procedure ([KEY-MANAGEMENT.md](KEY-MANAGEMENT.md)) | `<key custodian>` |

Rules:

* **No raw customer data in committed reports, PRs or ticket text.** If a
  report contains anything beyond counts, codes and digests, stop, delete the
  report from the commit, re-run against the sanitized corpus, and record the
  incident under §4.5.
* Sanitization happens **before** ingest. A failed sanitization sample means
  the corpus is discarded and re-captured, not patched in the report.
* Audit logs are append-only and preserved before remediation; do not rotate
  an audit file over an incident window. If rotation is required, archive the
  segment and record its digest.
* Access follows least privilege; every access-list change is recorded in the
  phase exit note.
* Suspected personal or regulated data in captured plans: stop the phase,
  quarantine the corpus and store, and follow §4.5. ADR-020 excludes
  regulated and sensitive data from pilot scope.

## 8. Roles and cadence

| Role | Placeholder | Responsibilities |
|------|-------------|------------------|
| Pilot lead | `<name>` | Runs the pilot; owns phase exit notes and rollout records (§6.2); chairs daily review; decides hold/advance together with the security owner |
| Platform operator | `<name>` | Deploys gate, policy pin, broker config, registry; installs and verifies artifacts; keeps audit and evidence stores; may be the kill-switch executor |
| Security owner | `<name>` | Approves policy changes, owns the findings register, incident classification and disclosure; can veto advance; co-signs phase exits |
| Incident owner | `<name>` (deputy `<deputy>`) | On call during canary and GA; runs §4.5 steps 1–4 |
| Kill-switch owner | `<name>` (deputy `<deputy>`) | Authority and access to execute §4.4 without waiting for consensus; may be the same person as platform operator, named separately |
| Key custodian | `<name>` | Mints, rotates and revokes evidence, policy and trust-store keys per [KEY-MANAGEMENT.md](KEY-MANAGEMENT.md) |
| Sponsor | `<name>` | Owns budget and authority for the pilot and the external review; receives go/no-go outcomes |
| External reviewer (when engaged) | `<firm / reviewer>` | Stage 0 only; not part of pilot execution |

| Event | When | Who | Output |
|-------|------|-----|--------|
| Kickoff | before Phase 1 | all roles | §1.2 preconditions checked and recorded; record locations fixed; kill-switch drill scheduled |
| Daily review | every day in Phase 2 and Phase 3 | pilot lead, platform operator, incident owner | daily log `<link/TBD>`; continue / hold / rollback |
| Weekly go/no-go | weekly | pilot lead, security owner, sponsor | advance, hold or rollback decision with rationale; recorded |
| Phase exit review | end of shadow, end of canary, each GA step | pilot lead, security owner, platform operator | signed exit note (§6.2 fields) with evidence pointers |
| Post-ramp review | after the 100 % hold | all roles + sponsor | signed summary and recommendation |
| Ad-hoc incident review | after any stop-the-line event | incident owner, security owner | incident record, fix or mitigation, resume decision |

## 9. Rollback and exit

### 9.1 Stop conditions (any one stops the line: kill switch §4.4, preserve, §4.5)

* Any capability escape, including any host call that reached the host
  without a covering grant; or a shadow run reporting non-zero executions or
  host calls.
* Evidence completeness below 100 %, or any signed evidence failing
  verification against the host public key or the host log.
* A plan the verifier accepted that violates the approved policy; any
  suspected parser or verifier panic or memory-safety issue; any crash in the
  gate.
* Verification P99 above target over `<window>` after initial investigation,
  proof turnaround above budget, or unexplained drift in the rejection mix.
* Audit gap (missing or duplicated sequence, denied call not logged), policy
  hash or signer mismatch, or any suspicion of key compromise.
* An expired or revoked grant that reached the host instead of failing
  `CAPABILITY_EXPIRED` / `CAPABILITY_REVOKED`.
* Privacy breach, or raw customer data suspected in a corpus, report or
  ticket.
* Any security finding, vulnerability report or incident anywhere in the
  project (ADR-020 §Decision 4 re-opens P0-7 immediately).

### 9.2 Rollback steps

1. Execute the kill switch (§4.4) within target `<minutes>`; record the UTC
   time of every action.
2. Preserve: broker audit log, registry audit and verification records,
   signed evidence and host log, the current and deny-all policy bundles with
   hashes, broker config, run directories.
3. Notify security owner, incident owner and sponsor; open an incident record
   (§4.5).
4. Restore only after the root cause is identified and either fixed with a
   regression test or bounded by a compensating control the security owner
   signs off. Restore to the **previous approved policy pin/key**
   ([POLICY.md](POLICY.md) §4) at the lowest phase share (shadow, or canary
   1 %) — never directly back to the share that failed.
5. Re-run the checks that cover the change (`./scripts/check.sh`, the shadow
   report, `cargo run -p lbm-release-gate -- --root . --mode pilot`) before
   resuming; record the resume decision and who made it.

### 9.3 Pilot-to-production exit checklist

A production claim requires every line below to hold. Each gate check is
either `pass` with committed evidence, or explicitly waived with a dated ADR
in `docs/decisions/` — and the production gate reports `blocked` while
anything is waived or open.

- [ ] `cargo run -p lbm-release-gate -- --root . --mode production` exits 0
      on the release commit.
- [ ] `stage0-external-review`: closed by a delivered independent review and a
      dated ADR-020 addendum; the gate check updated accordingly
      ([EXTERNAL-REVIEW-PACKAGE.md](../security/EXTERNAL-REVIEW-PACKAGE.md)).
- [ ] `stage0-72h-fuzz`: clean 72-hour coverage-guided campaign (five
      targets, 72 hours each) linked from a dated ADR-023 addendum
      ([FUZZ-CAMPAIGN.md](../security/FUZZ-CAMPAIGN.md)).
- [ ] `stage1-real-traffic`: `tests/shadow/report.json`
      (`lbm-shadow-report/1`): sanitized, `captured_unique_plans >= 10000`,
      zero malformed, zero executions, zero host calls.
- [ ] `stage2-soak`: `tests/soak/report.json` (`lbm-soak-report/1`) from
      `./scripts/soak.sh --hours 168 --out tests/soak`: `gate_eligible`,
      `measured_seconds >= 604800`, no failures, RSS available and growth
      within limit, drift checks true.
- [ ] `stage3-rollout`: shadow → canary → GA records exist for every step
      with SLOs held, zero escapes, 100 % evidence completeness and
      kill-switch drills. **Note: the gate does not yet consume a rollout
      record; `stage3-rollout` remains `Open` until a producer and reader
      exist and this evidence is linked into the chain.**
- [ ] `stage3-live-release-trust`: `tests/live-release-trust/report.json`
      (`lbm-live-release-trust/1`) from `./scripts/live-release-trust.sh
      --tag vX.Y.Z --repo chy3xyz/lbm --commit <tagged sha> --out
      tests/live-release-trust`: all artifacts verified via `cosign
      verify-blob` and `gh attestation verify`, `>= 3` archives, valid
      tag/commit.
- [ ] All local evidence checks still pass (red-team, differential, chaos,
      release proof, SLO baseline, governance).
- [ ] Any deviation is recorded as a dated ADR with owner and risk
      acceptance, and the gate is updated to reflect it.
- [ ] Status documents updated (`README.md`, `ROADMAP-production.md`,
      `TRANSPARENCY.md`, [RELEASE-GATE.md](../security/RELEASE-GATE.md),
      `CHANGELOG.md`) and regenerate `docs/TRANSPARENCY.md` with `cargo run
      -p lbm-flywheel -- --root . --transparency`.

## What this playbook is not

* Not evidence that any phase ran, any corpus was captured, any soak ran or
  any rollout traffic was served. All of those are open today.
* Not a production-readiness claim: the pilot runs under ADR-020 and ADR-023
  waivers and the production gate is `blocked`.
* Not a replacement for the OS/container sandbox or for the tooling docs
  ([SHADOW-GATEWAY.md](../guide/SHADOW-GATEWAY.md),
  [SOAK.md](../guide/SOAK.md),
  [ROLLOUT.md](../guide/ROLLOUT.md),
  [LIVE-RELEASE-TRUST.md](../guide/LIVE-RELEASE-TRUST.md)), which are the
  canonical source for the commands, flags and report schemas above.
* `lbm-release-gate` reads four optional evidence reports: the shadow, soak,
  rollout and live release-trust reports
  ([ADR-031](../decisions/ADR-031-production-evidence-tooling.md),
  [RELEASE-GATE.md](../security/RELEASE-GATE.md)). Raw operator logs remain
  outside the repository; only sanitized summaries are promoted.

See also: [production-validation.md](../guide/production-validation.md),
[RELEASE-GATE.md](../security/RELEASE-GATE.md),
[EXTERNAL-REVIEW-PACKAGE.md](../security/EXTERNAL-REVIEW-PACKAGE.md),
[POLICY.md](POLICY.md), [KEY-MANAGEMENT.md](KEY-MANAGEMENT.md),
[CAPABILITY-BROKER.md](CAPABILITY-BROKER.md),
[REGISTRY-SERVICE.md](REGISTRY-SERVICE.md), [MCP-SERVER.md](MCP-SERVER.md),
[DELEGATION.md](../guide/DELEGATION.md),
[RELEASE.md](../RELEASE.md), [TRANSPARENCY.md](../TRANSPARENCY.md),
[ADR-031](../decisions/ADR-031-production-evidence-tooling.md), and
[SECURITY.md](../../SECURITY.md).
