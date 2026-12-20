# LBM transparency report

Evidence snapshot generated from committed reports by `lbm-flywheel`. It is not a live measurement and not a production claim. Values shown as `n/a` mean the corresponding report was not present.

## Evidence at a glance

| Signal | Value | Source |
|---|---|---|
| Release gate | mode=pilot, verdict=ready (pass=6, waived=2, open=4) | `tests/release-gate/report.json` |
| Prompt-injection corpus | 200 cases, 200 rejected, benign control accepted=true | `tests/redteam/report.json` |
| Fault injection | 13 cases, 13 fail-closed, 0 escapes | `tests/chaos/report.json` |
| Release integrity | 13 tamper variants rejected | `tests/release-proof/report.json` |
| Local SLOs | 5/5 attained; verification P99 = 126583 ns | `tests/slo/report.json` |
| Flywheel seeds | 20 seeds from 128 cases across 10 families | `tests/flywheel/report.json` |

## Written waivers and open work

- External security review: **waived for pilot** by [ADR-020](decisions/ADR-020-external-review-waiver.md); no third-party review has been performed.
- 72-hour coverage-guided fuzz campaign: **waived for pilot** by [ADR-023](decisions/ADR-023-fuzz-campaign-gate-waiver.md); the gate is scripted but the required duration has not been run.
- Sanitized real agent traffic, 7×24 soak, shadow/canary/GA rollout and live `cosign`/attestation verification remain open. See [production-validation.md](guide/production-validation.md).
- Capability-escape incidents recorded by the committed chaos and red-team campaigns: **0**. This is a synthetic-campaign count, not an incident tally from production.

## Data flywheel

Rejected plans are lowered and canonicalized through the same path as the gateway, deduplicated by canonical bytes, and committed as fuzz seeds under `fuzz/corpus/{parser,verifier}/seed-flywheel-*.bin`. Each seed is replayed through both fuzz boundaries before the report is published. Run `lbm-flywheel --check --replay` to verify the committed set. Runbook: [FLYWHEEL.md](security/FLYWHEEL.md).
This closes the *local* feedback loop only. Captured production rejections are still required before claiming a real data flywheel.
