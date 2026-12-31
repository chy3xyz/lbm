# Graded rollout evidence (`lbm-rollout-report/1`)

Status: **tooling delivered; no real rollout has been performed.** No
`tests/rollout/report.json` is committed, so `stage3-rollout` remains `Open`
with evidence `-` in `tests/release-gate/report.json`.

`lbm-rollout` is the evidence producer and reader for the
`stage3-rollout` check of [RELEASE-GATE.md](../security/RELEASE-GATE.md). It
turns the sanitized per-phase summaries defined in
[PILOT-ROLLOUT.md](../operations/PILOT-ROLLOUT.md) §6.2 into one
`lbm-rollout-report/1` artifact and recomputes every condition from the raw
fields. `lbm-release-gate` applies the same rules independently; a `gate_eligible`
flag is never trusted on its own.

## Scope and boundaries

* The input is **sanitized counts and summaries only**: no raw candidate plans,
  prompts, transcripts, identifiers, paths, audit logs or key material.
* The tool never contacts a network, never signs a release, never executes a
  program and never fabricates a kill-switch drill or SLO measurement.
* An eligible report is evidence that the operator recorded a complete,
  internally consistent ramp meeting the thresholds; it is not proof that the
  underlying records are truthful. Raw logs and signed evidence remain in the
  restricted operator store ([PILOT-ROLLOUT.md](../operations/PILOT-ROLLOUT.md)
  §7).
* Companion evidence SHA-256 digests are **computed from the files on disk** by
  `record`, not supplied by hand.

## Phase records (JSONL)

One JSON object per line, in chronological order, following the five-phase
ramp `shadow`, `canary`, `ga-10`, `ga-50`, `ga-100`. Every field is required:

| Field | Content |
|-------|---------|
| `phase` | `shadow` \| `canary` \| `ga-10` \| `ga-50` \| `ga-100` |
| `date_start_utc`, `date_end_utc` | `YYYY-MM-DD` UTC range; ranges must not overlap or go backwards |
| `owner`, `pilot_lead_signoff`, `security_owner_signoff` | non-empty safe text (name/role and date) |
| `policy_hash`, `policy_signer_id`, `evidence_signer_id`, `broker_config_digest` | must match the approved report-level values (no drift) |
| `traffic` | `candidates_captured`, `candidates_verified`, `candidates_accepted`, `candidates_rejected`, `executions`, `distinct_agents_or_tasks` |
| `verification` | `rejections_by_code` (stable code → count), `shadow_false_positive_labels`, `shadow_false_positive_rate_permille` |
| `slo` | `verification_p50_micros`, `verification_p95_micros`, `verification_p99_micros`, `verification_max_micros`, `verification_sample_size`, `evidence_completeness_percent`, `proof_turnaround_p99_micros`, `proof_property_mix`, `capability_escapes` |
| `kill_switch_drill` | `null` for `shadow`, otherwise `date_utc`, `action`, `time_to_stop_seconds`, `time_to_restore_seconds`, `authoriser`, `passed` |
| `rollback_events` | array of `{timestamp_utc, trigger, action, resolved}` |
| `incidents` | array of `{id, severity, status, link}` |
| `open_items` | array of `{description, accepted_by, until_utc}` |

Structural invariants (violations are hard errors, not below-threshold reports):

* `candidates_verified <= candidates_captured`, `candidates_verified ==
  candidates_accepted + candidates_rejected`, `executions <=
  candidates_accepted`, `distinct_agents_or_tasks > 0`.
* `sum(rejections_by_code) == candidates_rejected`.
* `p50 <= p95 <= p99 <= max`, `evidence_completeness_percent <= 100`,
  `shadow_false_positive_rate_permille <= 1000`.
* Dates are valid UTC calendar dates; rollback timestamps are
  `YYYY-MM-DDTHH:MM:SSZ`; phase ranges are ordered and non-overlapping.
* No policy, signer or broker config drift across phases.

## `record` and `check`

```sh
cargo run -p lbm-rollout -- record \
  --records <sanitized-phases.jsonl> \
  --tag v0.1.1 \
  --commit <40-hex-commit> \
  --policy-hash <64-hex-policy-hash> \
  --policy-signer <policy-signer-id> \
  --evidence-signer <evidence-signer-id> \
  --broker-config-digest <64-hex-or-none> \
  --proof-budget-micros 10000 \
  --evidence-ref tests/shadow/report.json \
  --evidence-ref tests/soak/report.json \
  --evidence-ref tests/live-release-trust/report.json \
  --out tests/rollout/report.json --json

cargo run -p lbm-rollout -- check --report tests/rollout/report.json --json
cargo run -p lbm-release-gate -- --root . --mode pilot
```

`check` exits 0 when the report is structurally valid and free of tampering,
and prints `gate_eligible` plus the list of unmet thresholds in
`lbm-rollout-check/1`. `record` exits 0 after writing a well-formed report
even when `gate_eligible` is `false`; inspect the flag before committing.

## Promotion thresholds (`stage3-rollout`)

`stage3-rollout` promotes to `Pass` only when all of the following hold and
`gate_eligible` matches the recomputed result:

| Condition | Threshold |
|-----------|-----------|
| Phases | all five in exact order: `shadow`, `canary`, `ga-10`, `ga-50`, `ga-100` |
| Sanitization and failures | `sanitized: true`, `failures: []` |
| Companion evidence | SHA-256 references to `tests/shadow/report.json`, `tests/soak/report.json`, `tests/live-release-trust/report.json` |
| Shadow traffic | `candidates_captured >= 10000`; every phase has captured traffic |
| Verification | `verification_sample_size >= 1000` and `verification_p99_micros <= 999` (< 1 ms) per phase |
| Evidence completeness | `evidence_completeness_percent == 100` per phase |
| Proof turnaround | `proof_turnaround_p99_micros <= proof_turnaround_budget_micros` per phase |
| Capability escapes | `capability_escapes == 0` per phase |
| Shadow false positives | `shadow_false_positive_rate_permille <= 10` (<= 1%) per phase |
| Kill-switch drill | passed, `time_to_stop_seconds <= 300`, before `canary` and every GA step |
| Incidents, rollbacks, deviations | no incidents, no open items, no unresolved rollback event |

A well-formed report below threshold leaves the check `Open` with the report
path as evidence. A malformed report, wrong schema/mode, policy drift,
inconsistent counts or a forged `gate_eligible` flag is `Fail` in every gate
mode, including `pilot`.
