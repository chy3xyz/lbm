# Production validation and the killer scenario

This document answers two questions:

1. **How do we validate LBM at production scale?** — a staged, gated path.
2. **What is the killer scenario?** — where LBM's capabilities are not a
   nice-to-have but the only thing that closes the gap.

Both are grounded in LBM's actual capabilities (verifier, capability broker,
signed evidence, proof, MCP) and in the 2026 industry consensus on agent
security. Keep the pilot-readiness caveats (ADR-020, ADR-023) until the gates
below are actually passed.

## 1. The killer scenario: the "commit-zone" gateway for AI agents

### Why this scenario, and not another

In 2026 the security industry converged on a principle that maps almost
one-to-one onto LBM's design:

* **Black Hat USA 2026 (CoreBreak)** — a well-formed model-generated tool call
  is not proof that authorization happened. Tool execution needs evidence tied
  to a trusted source of authority. LBM: a program cannot grant itself
  capabilities; the host grants them and the verifier checks them before any
  host call.
* **Ant Group, 2026-11 ("trusted intelligence")** — separate an exploration
  zone from a commit zone; put an independent deterministic verification gate
  before commit; require explicit authorization for irreversible actions. LBM:
  `VerifiedModule` is the only executable value, the six verifier families are
  external to the model, and capability grants carry scope/quota/expiry/
  revocation.
* **NVIDIA AI Red Team / 2026 CAC mass-test notice** — treat model output as
  untrusted input; enforce controls outside the model, at the boundary;
  default-deny with least privilege and audit. LBM: deny-all policy, host-side
  `CapabilityBroker`, append-only audit, signed `Evidence`.

The killer scenario is therefore: **LBM as the semantic verification layer
that AI-agent platforms are missing above their OS sandbox.** Not a replacement
for containers or microVMs — a complement that understands the program.

### The product shape

```
agent (exploration zone)  →  candidate ProgramPlan (JSON, untrusted)
                          →  lbm plan build / verify / prove   [independent gate]
                          →  host policy grants capabilities    [explicit authority]
                          →  lbm run under fuel/memory budget   [controlled execution]
                          →  signed Evidence + audit           [accountability]
```

Concrete entry points already in the repo:

* `lbm-mcp` exposes `lbm_build`/`lbm_verify`/`lbm_run`/`lbm_prove` to agents over
  stdio (ADR-026) — the agent calls the gate through a standard protocol.
* `lbm-broker` provides sandboxed `FILE_WRITE`/`NET_CONNECT`/`CLOCK_READ`/
  `CRYPTO_SIGN` with allowlists, quotas and audit (ADR-025) — the host-side
  authority point, not program-granted.
* `lbm-registry-server` provides authenticated, tenant-isolated module storage
  with quotas and audit (ADR-024) — the commit zone's provenance store.

### Why it is a killer app, not a feature

* **The pain is acute and current.** Indirect prompt injection is the primary
  threat to coding agents (NVIDIA); sandboxes without semantic checks still let
  a model "legitimately" request a dangerous tool call.
* **LBM's unique capability is necessary.** No amount of prompt engineering
  gives you an external verifier, host-held authority and signed evidence.
* **There is a buyer.** Agent platforms, enterprise AI gateways, and regulated
  industries that need auditable execution.
* **It creates a data flywheel.** Every rejected plan is a real attack sample
  that improves the verifier and fuzz corpus.

### The boundary to state honestly

LBM is a **protocol-level** gate, not an OS sandbox. The capability broker is a
library linked into the host process. It must run inside the container/microVM
that NVIDIA and peers require; it does not replace it. Never market LBM as
"the sandbox" — market it as "the verification and authorization layer inside
the sandbox".

## 2. The five-stage production validation path

Each stage has an exit gate. Do not proceed until the gate is met, and record
the evidence in `docs/decisions/` or a transparency report.

### Stage 0 — Close the written waivers (hard prerequisite)

* **External security review (ADR-020).** Engage a third party with compiler /
  AI-security experience. Scope: verifier bypass, interpreter memory safety,
  capability-broker escapes, trust-store rotation/revocation, SCP freshness.
  Exit: no high/critical findings unmitigated; report published.
* **72-hour coverage-guided fuzz campaign (ADR-023).** Run all five cargo-fuzz
  targets (`parser`, `verifier`, `runtime`, `capsule`, `registry`) for 72h each
  with real-world seeds. Exit: zero crashes, zero sanitizer findings, artifacts
  triaged.
* **Vulnerability disclosure proven.** `SECURITY.md` process tested with a
  controlled report.

The Stage 0 work is scripted and checkable:
[security review checklist](../security/SECURITY-REVIEW-CHECKLIST.md) defines
the reviewer's scope, evidence and exit criteria, and the
[72-hour campaign runbook](../security/FUZZ-CAMPAIGN.md) drives
`scripts/fuzz-campaign.sh` to produce retained artifacts and a
`lbm-fuzz-campaign/1` report. These are preparation tools, not proof: both
waivers stay open until dated addendums to ADR-020 and ADR-023 link the real
evidence.

The review engagement package is prepared at
[EXTERNAL-REVIEW-PACKAGE.md](../security/EXTERNAL-REVIEW-PACKAGE.md): TCB
scope, trust boundaries, threat map, artifact and command list, finding
handling, invitation and finding templates and a timebox. It is ready to send,
but no reviewer has been engaged and no review has been performed; ADR-020
therefore remains a waiver.

### Stage 1 — Real corpus + differential oracle

Hand-written fixtures are too small to validate production behavior.

* Sample **10k+ real `ProgramPlan` candidates** from actual agent traffic
  (sanitized), plus adversarial ones from prompt-injection red-teaming.
* Build a differential oracle: reference interpreter vs `lbm-wasm` numeric
  backend vs an independent native implementation of the same pure `u64`/`bool`
  functions. Any divergence is a bug.
* Assert invariants: canonical encoding uniqueness, module-hash stability,
  deterministic verdicts for the same `(module, policy)` pair.

Exit: zero semantic divergences; all invariants hold; corpus committed as fuzz
seeds and regression baseline.

**Status — oracle implemented, real-traffic half still open.** The
`lbm-differential` crate and `tests/differential/baseline.jsonl` implement the
three-engine oracle and the three invariants over a deterministic **synthetic**
corpus. A 10,000-case run (`--seed 0x4c424d31`) recorded 10,000 interpreter and
10,000 WASM comparisons, 1,429 adversarial cases, and zero divergences or
invariant failures. Run it with:

```sh
cargo run -p lbm-differential -- --cases 10000 --seed 0x4c424d31 \
  --out target/differential
```

The runbook and boundaries are in [differential-oracle.md](differential-oracle.md).

The prompt-injection half is now represented by a deterministic red-team
corpus: ten families of injected intents (secret exfiltration, network beacon,
persistence write, signing oracle, clock side channel, unknown operation,
undeclared effect, fuel bomb, memory bomb, self-granted authority), 200
generated cases, all rejected by the deny-all gateway with the expected
diagnostics and zero host calls. A pure control plan is accepted, proving the
gate is not vacuous. Evidence and triage:
[RED-TEAM-CORPUS.md](../security/RED-TEAM-CORPUS.md).

This does **not** close Stage 1: the 10k+ candidates are generated, not sampled
from actual sanitized agent traffic, and the red-team plans are synthetic
models of injection intents rather than captured attacks. Real-traffic sampling
remains required before claiming production validation.

The production traffic instrument is `lbm-shadow`
([SHADOW-GATEWAY.md](SHADOW-GATEWAY.md)): it feeds JSONL `ProgramPlan` records
through the same deny-all parse → lower → canonicalize → verify path without
executing anything (`executions` and `host_calls` are structurally zero) and
emits `lbm-shadow-report/1`. The committed `tests/shadow/corpus.jsonl` and
`report.json` are a deterministic synthetic fixture (40 records, 34 unique
plans, 16 accepted, 18 rejected, `gate_eligible: false`) and do **not** close
Stage 1. `lbm-release-gate` promotes `stage1-real-traffic` to `Pass` only when
`tests/shadow/report.json` is schema-valid with `sanitized: true`,
`captured_unique_plans >= 10000`, zero malformed records/plans, zero
executions/host calls and `gate_eligible: true`; sanitization is an
operator-run step and `sanitized` is a recorded declaration, not a proof.

### Stage 2 — Soak and chaos

* **7×24 soak** on the reference host: watch RSS, CPU, latency distribution,
  registry growth, cache hit rate; check for state drift.
* **Fault injection**: truncated TLVs, corrupted capsule/registry images,
  host-call timeouts and blocking hosts, missing clock, concurrent registry
  writes, lock contention, partial writes and crash recovery.
* Verify fail-closed behavior on every injected fault — especially that an
  expired/revoked capability is rejected *before* the host is called.

Exit: no memory drift, no silent fallback on corruption, all fail-closed paths
hold under injection.

**Status — fault injection scripted, soak still open.** The `lbm-chaos` crate
drives 13 faults through one reproducible campaign: truncated/corrupted module
and capsule images, truncated/corrupted registry indexes, stale partial writes,
writer-lock contention, expired/revoked/timed grants that never reach the host,
and blocking/cooperative hosts under a 5 ms wall-clock guard. The committed
`lbm-chaos-campaign/1` report records 13/13 fail-closed, zero escapes; runbook
and boundaries: [CHAOS-CAMPAIGN.md](../security/CHAOS-CAMPAIGN.md).

This does **not** close Stage 2: the 7×24 soak, OS-level faults (process kill,
disk full, network partition) and real-clock load behavior are still required.

The soak instrument is `lbm-soak` ([SOAK.md](SOAK.md), `scripts/soak.sh`): a
continuous verify/execute/registry workload with RSS, latency, cache, registry
and drift sampling that emits `lbm-soak-report/1`. The committed
`tests/soak/report.json` is an 8-second smoke run (`gate_eligible: false`) and
is **not** gate evidence. `lbm-release-gate` promotes `stage2-soak` to `Pass`
only when `tests/soak/report.json` is schema-valid with `gate_eligible: true`,
`measured_seconds >= 604800`, empty `failures`, RSS available with growth
within the limit, all drift flags true and non-zero verifications/executions.
A real 7×24 run (`./scripts/soak.sh --release --hours 168 --out tests/soak`)
is still required.

### Stage 3 — Graded production rollout

* **Shadow mode**: verify real traffic but do not execute. Measure verifier
  rejection rate, false-positive rate (legitimate programs rejected), and
  latency. Tune policy so false positives approach zero.
* **Canary**: small percentage of real execution, starting with read-only /
  low-risk capabilities (`HASH_COMPUTE`, `OUTPUT_EMIT`, `FILE_READ`). Expand
  only after SLOs hold.
* **GA**: gradual ramp with a kill switch.

SLOs to define and enforce:

* verification P99 < 1 ms (current micro-benchmarks make this realistic);
* **zero capability-escape incidents** (any program exercising an ungranted
  capability is a stop-the-line event);
* evidence completeness 100% (every execution leaves a verifiable digest);
* proof-check turnaround within the agreed budget for the target properties.

**Status — release integrity scripted, rollout still open.** The
`lbm-release-proof` crate verifies the offline half of release trust: checksum
chain, SBOM structure and Sigstore bundle-to-artifact digest binding. Its
campaign accepts a clean release and rejects 13 tampered variants; the evidence
and runbook are in [RELEASE-PROOF.md](../security/RELEASE-PROOF.md). This is
**offline structural verification** — it does not replace `cosign verify-blob`
or build-provenance checks.

The four SLOs above now have a reproducible local baseline from
[`lbm-slo`](slo-baseline.md): verification P99 over 2,000 generated modules,
signed-evidence completeness and tamper rejection over 200 real executions,
proof turnaround P99, and capability escapes aggregated from the chaos and
red-team campaigns. This is **not shadow-mode traffic** and **does not close
Stage 3**: shadow mode, canary, GA kill switch and real-traffic SLO enforcement
still require production load.

Two production instruments now support this stage. `lbm-shadow` supplies the
shadow-mode verification metrics without executing candidates once fed a
sanitized captured corpus. `lbm-live-trust`
([LIVE-RELEASE-TRUST.md](LIVE-RELEASE-TRUST.md),
`scripts/live-release-trust.sh`) verifies `SHA256SUMS`, runs `cosign
verify-blob` with the release workflow identity regexp and GitHub OIDC issuer,
and runs `gh attestation verify` for every signed artifact of a real tagged
release, emitting `lbm-live-release-trust/1`; no report is committed because no
tagged release has been verified with `cosign`, so
`stage3-live-release-trust` remains Open and promotes only at `gate_eligible`
with `all_verified`, `checksums_verified`, `sbom_present`, at least three
archive artifacts plus SBOM and checksums artifacts, every artifact verified,
empty failures and a valid tag/commit/timestamp. The rollout itself (shadow →
canary → GA, kill switch, SLO attainment) remains open with no committed rollout
report; its record producer is `lbm-rollout`
([ROLLOUT.md](ROLLOUT.md), `lbm-rollout-report/1`) and `lbm-release-gate`
recomputes every threshold from the raw fields. The operating procedure is
[PILOT-ROLLOUT.md](../operations/PILOT-ROLLOUT.md).

### Stage 4 — Data flywheel

* Feed sanitized rejection samples back into the fuzz corpus and verifier tests.
* Distill common properties into a reusable, re-checkable certificate library.
* Publish a transparency report (fuzz hours, review findings, incident counts,
  SLO attainment) — this is the marketing asset that production validation
  earns.

**Status — local loop scripted, real-traffic loop still open.** The
[`lbm-flywheel`](../security/FLYWHEEL.md) crate lowers each committed red-team
rejection through the same gateway path, deduplicates by canonical bytes and
commits two distinct seeds per attack family under
`fuzz/corpus/{parser,verifier}/seed-flywheel-*.bin`. Every seed is replayed
through both fuzz boundaries, and the committed `tests/flywheel/report.json`
records provenance and digests. The generated
[transparency report](../TRANSPARENCY.md) aggregates all campaign reports,
waivers and open work into one snapshot. This closes the **local** feedback
loop: the seeds are synthetic and the report is an evidence snapshot, not live
production traffic or a production claim. Real sanitized rejections are still
required before claiming a production data flywheel.

### One decision over all the evidence: `lbm-release-gate`

Each stage above leaves its own committed report. Reading one in isolation can
look like the project is done while other gates are still open. The
[`lbm-release-gate`](../security/RELEASE-GATE.md) crate re-reads all of those
artifacts and emits a single `lbm-release-gate/1` go/no-go decision:

```sh
cargo run -p lbm-release-gate -- --root . --mode pilot       # waivers accepted
cargo run -p lbm-release-gate -- --root . --mode production  # all checks required
```

`pilot` is `ready` when every local evidence check passes; the two written
waivers (ADR-020, ADR-023) and four open items are reported explicitly.
`production` is `blocked` until every one of them is closed with dated evidence.
The gate fails closed on missing or tampered reports, so it is the check to run
before tagging a release or reporting readiness. It is an evidence-consistency
decision, not a campaign runner and not a safety guarantee.

Four optional evidence artifacts now back open checks:
`tests/shadow/report.json` (`stage1-real-traffic`),
`tests/soak/report.json` (`stage2-soak`),
`tests/rollout/report.json` (`stage3-rollout`, produced by `lbm-rollout`) and
`tests/live-release-trust/report.json` (`stage3-live-release-trust`). Missing
evidence stays `Open`, malformed or schema-mismatched evidence is `Fail`,
below-threshold or failed-verification evidence stays `Open`, and only
recomputed thresholds promote to `Pass`; no rollout report is committed, so
`stage3-rollout` remains `Open`. Today's committed shadow and soak reports are
synthetic/short smoke evidence below threshold, so `pilot` is `ready` and
`production` stays `blocked`. See
[RELEASE-GATE.md](../security/RELEASE-GATE.md#optional-evidence-promotion).

## 3. What this unlocks for marketing

Once the gates are passed, the claims that were previously "needs a qualifier"
become publishable:

* "Independently security-reviewed" — after Stage 0.
* "72h fuzz-clean on five attack surfaces" — after Stage 0.
* "Running in production with measurable SLOs" — after Stage 3.
* "Every execution leaves signed, verifiable evidence" — already true today.

Until then, keep using the graded claims in
[performance-productivity.md](performance-productivity.md).

## 4. Concretely, the shortest path to a killer-app demo

If you want a single showcase that combines everything, build the **agent
commit-zone** reference integration:

1. Wire an agent to `lbm-mcp` so it emits `ProgramPlan` JSON instead of shell
   commands for the tasks it needs to perform.
2. Put `lbm-verify` + `lbm-prove` in front of execution as the independent gate.
3. Route all capability calls through `lbm-broker` with allowlists and audit.
4. Store accepted modules in `lbm-registry-server` and attach signed evidence.
5. Demonstrate: an injected instruction in a repo file tries to make the agent
   exfiltrate data — the gate rejects the plan before any host call, and the
   rejection is recorded.

That demo is the killer scenario in miniature: it shows exactly the property
no prompt-only defense can provide, and it is reproducible with the tools
already in this repository. A working, one-command version is in
[commit-zone-demo.md](commit-zone-demo.md).

See also: [performance-productivity.md](performance-productivity.md),
[MCP-SERVER.md](../operations/MCP-SERVER.md),
[CAPABILITY-BROKER.md](../operations/CAPABILITY-BROKER.md),
[ADR-020](../decisions/ADR-020-external-review-waiver.md),
[ADR-023](../decisions/ADR-023-fuzz-campaign-gate-waiver.md).
