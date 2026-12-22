# Release gate: one go/no-go decision over all evidence

The production validation work is spread across several committed reports:
the prompt-injection red-team corpus, the differential oracle baseline, the
fail-closed chaos campaign, the offline release proof and the local SLO
baseline. Each has its own exit criteria and its own `pass` field. Reading any
one of them in isolation can make the project look "done" when important work
is still open.

`lbm-release-gate` turns those separate artifacts into a single,
machine-readable decision. It is the go/no-go check to run before tagging a
release or reporting pilot readiness. It does not replace the individual
campaigns — it re-reads their committed artifacts and states, in one place,
what passed, what is explicitly waived and what is still open.

## Running it

```sh
# Pilot decision (waivers accepted): exits 0 when ready
cargo run -p lbm-release-gate -- --root . --mode pilot

# Production decision (all checks required): exits 0 only when every check passes
cargo run -p lbm-release-gate -- --root . --mode production

# Machine-readable report
cargo run -p lbm-release-gate -- --root . --mode pilot --json

# Refresh the committed evidence snapshot
cargo run -p lbm-release-gate -- --root . --mode pilot --out tests/release-gate
```

`--json` prints one `lbm-release-gate/1` envelope with the verdict, per-status
counts, every check (with its evidence path and detail) and a SHA-256 digest
over the evidence. The process exit code follows the verdict: `ready` is 0,
`blocked` is 1. Missing or malformed evidence is a hard error, so a stale or
partial checkout cannot produce a green decision.

## What the gate checks

Local evidence checks must **all** pass for either mode. Each is re-read from
the committed artifact, not recomputed, so the decision is reproducible from a
checkout:

| Check | Evidence | Exit criteria |
|-------|----------|---------------|
| `stage1-redteam` | `tests/redteam/report.json` | schema `lbm-redteam-corpus/1`, 200+ cases all rejected, zero accepted, benign control accepted |
| `stage1-differential` | `tests/differential/baseline.jsonl` | 256+ valid cases with `id` and `plan`; divergence verdicts come from `lbm-differential` at run time |
| `stage2-chaos` | `tests/chaos/report.json` | 13+ faults, all fail-closed, zero escapes |
| `stage3-release-proof` | `tests/release-proof/report.json` | clean baseline accepted, 13+ tampered variants rejected |
| `stage3-slo` | `tests/slo/report.json` | every enforced SLO passes |
| `governance-evidence` | `tests/suite/tests/governance.rs` | all six campaign-record tests present |

Non-local items are recorded but do not claim local proof. Three of them
promote from optional committed evidence as described in the next section:

| Check | Status | Reference |
|-------|--------|-----------|
| `stage0-external-review` | waived | [ADR-020](../decisions/ADR-020-external-review-waiver.md) |
| `stage0-72h-fuzz` | waived | [ADR-023](../decisions/ADR-023-fuzz-campaign-gate-waiver.md) |
| `stage1-real-traffic` | open (promotes from `tests/shadow/report.json`) | [production-validation.md §Stage 1](../guide/production-validation.md#stage-1) |
| `stage2-soak` | open (promotes from `tests/soak/report.json`) | [production-validation.md §Stage 2](../guide/production-validation.md#stage-2) |
| `stage3-rollout` | open (no record producer yet) | [production-validation.md §Stage 3](../guide/production-validation.md#stage-3) |
| `stage3-live-release-trust` | open (promotes from `tests/live-release-trust/report.json`) | [RELEASE.md](../RELEASE.md) |

## Optional evidence promotion

Three checks read an optional committed artifact and promote from `Open` to
`Pass` only when it is present, well formed and meets every threshold. Each
rule recomputes the condition from raw fields, so editing a report to claim
`gate_eligible: true` or `all_verified: true` without the underlying counts
cannot pass.

| Check | Artifact | Schema | Promotes to `Pass` only when |
|-------|----------|--------|------------------------------|
| `stage1-real-traffic` | `tests/shadow/report.json` | `lbm-shadow-report/1` | mode `shadow-verification`, `sanitized`, `captured_unique_plans >= 10000`, zero malformed records/plans, zero executions/host calls, `gate_eligible` |
| `stage2-soak` | `tests/soak/report.json` | `lbm-soak-report/1` | `gate_eligible`, `measured_seconds >= 604800`, `required_seconds >= 604800`, empty `failures`, `rss_available`, RSS growth within the limit, all three drift flags true, non-zero verifications/executions |
| `stage3-live-release-trust` | `tests/live-release-trust/report.json` | `lbm-live-release-trust/1` | `gate_eligible`, `all_verified`, `checksums_verified`, `sbom_present`, empty `failures`, tag starting `v`, 40-hex commit, `verified_at_unix > 0`, `archive_count >= 3` matching at least three archive artifacts plus SBOM and checksums artifacts, every artifact `cosign_ok` and `attestation_ok` |

Status semantics for these files:

* **absent** — check is `Open`, evidence `-`, original rationale retained;
* **unparseable JSON, wrong schema, missing/wrong-typed required field or invalid enum** — check is `Fail` (tamper detection that blocks even `pilot`);
* **well formed but below threshold or failed verification** — check is `Open` with the artifact path and actual values in `detail`;
* **all conditions met** — check is `Pass`.

The committed evidence today is a synthetic 34-unique-plan shadow report and an
8-second soak smoke report, both `gate_eligible: false`; no live
release-trust report exists. All three checks therefore remain `Open`.
`stage3-rollout` still has no evidence producer or reader and remains `Open`;
[PILOT-ROLLOUT.md](../operations/PILOT-ROLLOUT.md) defines the records an
operator should retain until that contract is added. Producers and runbooks:
[SHADOW-GATEWAY.md](../guide/SHADOW-GATEWAY.md), [SOAK.md](../guide/SOAK.md),
[LIVE-RELEASE-TRUST.md](../guide/LIVE-RELEASE-TRUST.md) and
[ADR-031](../decisions/ADR-031-production-evidence-tooling.md).

## Decision rules

* **Pilot** — `ready` iff every local evidence check passes. Waivers
  (ADR-020, ADR-023) are accepted for controlled pilot use and open items are
  reported, not hidden. The committed snapshot in
  `tests/release-gate/report.json` is a pilot decision.
* **Production** — `ready` iff *every* check passes. Because the two waivers
  and four open items stand, the current production verdict is `blocked`. It
  becomes `ready` only when each is closed with dated evidence: a published
  third-party review, a clean 72-hour campaign addendum, a sanitized real-traffic
  corpus, a 7×24 soak report, a shadow/canary/GA record and live
  `cosign verify-blob` / `gh attestation verify` output.

A `pilot` verdict is not a production claim and a `production` verdict would
not be a guarantee of safety — it is a consistent, auditable statement of the
evidence present at evaluation time.

## What this does not do

* It does not **run** any campaign; it reads committed reports. Always regenerate
  each campaign with its own tool when its inputs change, then rerun the gate.
* It does not verify Sigstore certificate chains, transparency-log entries or
  OIDC identity. That stays with `cosign` and `gh attestation verify`.
* It does not accept a report that merely says `pass: true` — schema identifiers,
  counts and invariant fields are all checked, and tampering with a committed
  report flips the verdict to `blocked` (covered by
  `tests/suite/tests/release_gate.rs`).

See also [production-validation.md](../guide/production-validation.md),
[RELEASE-PROOF.md](RELEASE-PROOF.md),
[CHAOS-CAMPAIGN.md](CHAOS-CAMPAIGN.md) and
[RED-TEAM-CORPUS.md](RED-TEAM-CORPUS.md).
