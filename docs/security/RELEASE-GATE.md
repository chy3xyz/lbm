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

Non-local items are recorded but do not claim local proof. Six of them
promote from optional committed evidence as described in the next section:

| Check | Status | Reference |
|-------|--------|-----------|
| `stage0-external-review` | waived (promotes from `tests/security-review/report.json`) | [ADR-020](../decisions/ADR-020-external-review-waiver.md) |
| `stage0-72h-fuzz` | waived (promotes from `tests/fuzz-campaign/report.json`) | [ADR-023](../decisions/ADR-023-fuzz-campaign-gate-waiver.md) |
| `stage1-real-traffic` | open (promotes from `tests/shadow/report.json`) | [production-validation.md §Stage 1](../guide/production-validation.md#stage-1) |
| `stage2-soak` | open (promotes from `tests/soak/report.json`) | [production-validation.md §Stage 2](../guide/production-validation.md#stage-2) |
| `stage3-rollout` | open (promotes from `tests/rollout/report.json`) | [ROLLOUT.md](../guide/ROLLOUT.md) |
| `stage3-live-release-trust` | open (promotes from `tests/live-release-trust/report.json`) | [RELEASE.md](../RELEASE.md) |

## Optional evidence promotion

Six checks read an optional committed artifact and promote to `Pass` only
when it is present, well formed and meets every threshold. Each rule
recomputes the condition from raw fields, so editing a report to claim
`gate_eligible: true`, `gate.pass: true`, `all_verified: true` or
`all_findings_resolved: true` without the underlying counts cannot pass. For
the two waived Stage 0 checks an absent report keeps the ADR waiver (`Waived`,
evidence `-`); for the other four an absent report leaves the check `Open`.

| Check | Artifact | Schema | Promotes to `Pass` only when |
|-------|----------|--------|------------------------------|
| `stage0-external-review` | `tests/security-review/report.json` | `lbm-security-review/1` | see [Security review report](#security-review-report) |
| `stage0-72h-fuzz` | `tests/fuzz-campaign/report.json` | `lbm-fuzz-campaign/1` | see [Fuzz campaign report](#fuzz-campaign-report) |
| `stage1-real-traffic` | `tests/shadow/report.json` | `lbm-shadow-report/1` | mode `shadow-verification`, `sanitized`, `captured_unique_plans >= 10000`, zero malformed records/plans, zero executions/host calls, `gate_eligible` |
| `stage2-soak` | `tests/soak/report.json` | `lbm-soak-report/1` | `gate_eligible`, `measured_seconds >= 604800`, `required_seconds >= 604800`, empty `failures`, `rss_available`, RSS growth within the limit, all three drift flags true, non-zero verifications/executions |
| `stage3-rollout` | `tests/rollout/report.json` | `lbm-rollout-report/1` | see [Rollout report](#rollout-report) |
| `stage3-live-release-trust` | `tests/live-release-trust/report.json` | `lbm-live-release-trust/1` | `gate_eligible`, `all_verified`, `checksums_verified`, `sbom_present`, empty `failures`, tag starting `v`, 40-hex commit, `verified_at_unix > 0`, `archive_count >= 3` matching at least three archive artifacts plus SBOM and checksums artifacts, every artifact `cosign_ok` and `attestation_ok` |

### Rollout report

`tests/rollout/report.json` is the `lbm-rollout-report/1` file written by
`lbm-rollout record` from sanitized per-phase summaries defined in
[ROLLOUT.md](../guide/ROLLOUT.md). The gate ignores the report's own
`gate_eligible` flag unless it matches the recomputed result and checks:

* `sanitized: true`, `failures: []`, mode `rollout-evidence`, valid tag/commit,
  positive `recorded_at_unix` and `proof_turnaround_budget_micros`, consistent
  policy hash, signer ids and broker config digest across all phases;
* all five ordered phases (`shadow`, `canary`, `ga-10`, `ga-50`, `ga-100`) with
  valid non-overlapping UTC date ranges, consistent traffic and rejection-code
  counts, ordered verification percentiles and no policy/signer/broker drift;
* SHA-256 references to `tests/shadow/report.json`, `tests/soak/report.json`
  and `tests/live-release-trust/report.json`;
* per phase: `verification_sample_size >= 1000`, `verification_p99_micros <=
  999` (< 1 ms), `evidence_completeness_percent == 100`,
  `proof_turnaround_p99_micros <= proof_turnaround_budget_micros`,
  `capability_escapes == 0`, `shadow_false_positive_rate_permille <= 10`,
  no incidents, no open items and no unresolved rollback event;
* `shadow` phase `candidates_captured >= 10000`; every phase has captured
  traffic; a passing kill-switch drill (`time_to_stop_seconds <= 300`) before
  `canary` and before every GA step.

No rollout report is committed because no real rollout has been performed.

### Fuzz campaign report

`tests/fuzz-campaign/report.json` is the `lbm-fuzz-campaign/1` file written by
`scripts/fuzz_report.py` at the end of a `scripts/fuzz-campaign.sh` run
([FUZZ-CAMPAIGN.md](FUZZ-CAMPAIGN.md)). The gate ignores the report's own
`gate.pass` flag and recomputes from the per-target records:

* `targets` is non-empty and covers all eleven required targets: the five frozen
  0.1 TCB targets (`parser`, `verifier`, `runtime`, `capsule`, `registry`) plus
  the six KnotLang / LBM 0.2 Stage A targets required by ADR-034 D9
  (`knot_parse`, `knot_ksir_decode`, `knot_compile_pipeline`, `lbm_sc_decode`,
  `lbm_sc_verify`, `lbm_sc_run`);
* every target record has `status == "pass"`, `exit_code == 0`, `clean == true`,
  `artifact_count == 0`, `stats.number_of_crashes == 0`,
  `requested_seconds >= 259200` and `actual_seconds + 60 >= 259200` (the 60 s
  duration tolerance used by `fuzz_report.py`);
* `git_commit` is 40 lowercase hex characters and `toolchain.rustc` is
  non-blank.

The 72-hour campaign remains an ADR-023 gate item: a passing report promotes
the check in the computed decision, while the dated ADR addendum and retained
run directory are still the human record. No campaign report is committed at
this snapshot.

### Security review report

`tests/security-review/report.json` is the machine-readable summary of an
independent review of the TCB scope named in
[ADR-020](../decisions/ADR-020-external-review-waiver.md) and ADR-034 D9 (the
accepted LBM 0.2 Semantic Contract Stage A TCB). Schema
`lbm-security-review/1`:

```json
{
  "schema": "lbm-security-review/1",
  "reviewer": "Audit firm or independent reviewer",
  "independent": true,
  "commit": "<40 lowercase hex characters>",
  "completed_at": "YYYY-MM-DD",
  "scope": ["lbm-parser", "lbm-binary", "lbm-canonical", "lbm-verifier",
            "lbm-ir", "lbm-types", "lbm-interpreter", "lbm-runtime",
            "lbm-capability", "lbm-scp", "lbm-evidence", "lbm-registry",
            "lbm-sc-core", "lbm-sc-verifier", "lbm-sc-runtime",
            "knot-sc-lower", "knot-compiler"],
  "report_sha256": "<64 lowercase hex characters>",
  "findings_total": 0,
  "findings_fixed": 0,
  "findings_open": 0,
  "all_findings_resolved": true
}
```

The gate checks `reviewer` non-blank, `independent == true`, a 40-hex
`commit`, an ISO `YYYY-MM-DD` `completed_at`, a 64-hex `report_sha256`, all 17
scope crates present, `findings_open == 0`, `all_findings_resolved == true`
and `findings_fixed + findings_open == findings_total`. It can only check that
the record is complete and internally consistent: `independent` is the
reviewer's declaration, the gate does not verify who ran the review or that
the hashed report exists. The signed report, the dated ADR-020 addendum and
the regression tests for each finding remain the human record. No review
report is committed at this snapshot.

Status semantics for these files:

* **absent** — `Open` with evidence `-` and the original rationale for the
  four optional evidence checks; `Waived` with evidence `-` and the ADR
  reference for `stage0-external-review` (ADR-020) and `stage0-72h-fuzz`
  (ADR-023);
* **unparseable JSON, wrong schema, missing/wrong-typed required field** —
  check is `Fail` for every optional artifact (tamper detection that blocks
  even `pilot`);
* **well formed but below threshold or failed verification** — check is
  `Open` with the artifact path and actual values in `detail`;
* **all conditions met** — check is `Pass`.

The committed evidence today is a synthetic 34-unique-plan shadow report and an
8-second soak smoke report, both `gate_eligible: false`; no live
release-trust, fuzz-campaign or security-review report exists. Those checks
therefore remain `Open` / `Waived` as recorded in the snapshot.
`stage3-rollout` has a producer (`lbm-rollout`) and a gate reader, but no
rollout report is committed, so it remains `Open` with evidence `-`;
[PILOT-ROLLOUT.md](../operations/PILOT-ROLLOUT.md) defines the records an
operator must capture. Producers and runbooks:
[SHADOW-GATEWAY.md](../guide/SHADOW-GATEWAY.md), [SOAK.md](../guide/SOAK.md),
[ROLLOUT.md](../guide/ROLLOUT.md),
[LIVE-RELEASE-TRUST.md](../guide/LIVE-RELEASE-TRUST.md),
[FUZZ-CAMPAIGN.md](FUZZ-CAMPAIGN.md) and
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
