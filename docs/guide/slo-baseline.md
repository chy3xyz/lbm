# Stage 3 local SLO baseline

`docs/guide/production-validation.md` defines four Stage 3 SLOs. This crate
measures a deterministic local baseline for all four and emits one
`lbm-slo-report/1` report.

> Boundary first: this is **not shadow-mode traffic**. It runs on generated
> modules in one process, on one host, in one build profile. Timing is advisory
> and profile-dependent; passing this baseline **does not close Stage 3**, does
> not establish real-traffic false-positive rates, and does not close ADR-020
> (external review) or ADR-023 (72-hour fuzz).

## Run it

```sh
cargo run -p lbm-slo -- --out target/slo
# or, for release-profile timings:
cargo run --release -p lbm-slo -- --json
```

The command exits nonzero if any SLO fails. A typical debug-profile summary:

```text
slo baseline: pass=true profile=debug modules=2000 verify_p99_ns=~120000 proof_p99_ns=~25000
  verification_p99             PASS      120000 / target      1000000 ns
  evidence_completeness        PASS          100 / target          100 percent
  evidence_tamper_rejection    PASS          100 / target          100 percent
  proof_turnaround_p99         PASS       25000 / target    100000000 ns
  capability_escapes           PASS            0 / target            0 count
```

The committed snapshot is `tests/slo/report.json`. Because timings depend on
host and load, the CI tests assert verdicts, targets and sample counts, not
byte-for-byte equality with the snapshot. The three tests share one
`run_campaign()` result: running several campaigns concurrently in one test
binary starves the timed samples on small CI runners and produces false P99
regressions even though a single run is far below target.

## What is measured

| SLO | Target | How the baseline measures it |
| --- | --- | --- |
| Verification P99 | < 1 ms | 2,000 generated modules (5 example intents × 400 policy variants) are generated and canonicalized outside the timed region, then `verify()` is timed per module; P50/P95/P99/max are recorded |
| Evidence completeness | 100% | 200 arithmetic executions through the real runtime; each outcome is signed with a deterministic Ed25519 key, then `SignedEvidence::verify` and digest equality are checked |
| Evidence tamper rejection | 100% | each signed evidence record is re-checked after flipping one fuel byte; verification must fail |
| Proof turnaround P99 | < 100 ms local budget | 200 static interval proofs (`ReturnsConstant` on the arithmetic example) timed individually; the 100 ms budget is a local guard, not a real-traffic SLO |
| Capability escapes | 0 | aggregates `lbm-chaos` escapes and `lbm-redteam` accepted attacks; both must be zero |

The evidence check deliberately uses the real runtime and the real signing
path, not a stub: a signed record that does not verify, or a tampered record
that still verifies, fails the baseline.

## Interpreting the numbers

* The 1 ms verification target is the Stage 3 SLO from the roadmap. Local
  debug measurements are expected to be far below it; a release run is lower
  still. A P99 near the target on a small generated corpus is a warning, not a
  release decision.
* The 100 ms proof budget is a local regression guard for the baseline, not a
  commitment about production workloads. Real proof turnaround depends on property
  complexity and domain size.
* Percentiles are computed by rank over the sorted samples; the report includes
  `samples` so a future run cannot silently reduce the corpus.

## Triage

1. If verification P99 regresses, compare `profile` and host load first, then
   use `lbm-bench` (`docs/operations/PERFORMANCE.md`) to isolate the specific
   path. Do not "fix" the SLO by shrinking the corpus.
2. If evidence completeness or tamper rejection drops below 100%, treat it as
   a security finding: stop and inspect `lbm-evidence` before any rollout.
3. If capability escapes is nonzero, rerun `lbm-chaos` and `lbm-redteam`
   directly and follow their triage sections.
4. Refresh `tests/slo/report.json` only after understanding the change, and
   record the reason in `CHANGELOG.md`.

## What remains open

* Shadow mode on real traffic: verifier rejection rate, false-positive rate and
  latency distribution under production load.
* Canary and GA with a kill switch, and the four SLOs enforced on real traffic.
* The 7×24 soak, the 72-hour fuzz campaign, and the external security review.

See also [production-validation.md](production-validation.md) §2,
[RELEASE-PROOF.md](../security/RELEASE-PROOF.md), and
[PERFORMANCE.md](../operations/PERFORMANCE.md).
