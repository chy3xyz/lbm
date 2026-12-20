# ADR-023: 72-hour coverage-guided fuzz campaign gate — status and pilot waiver

Status: accepted waiver (production-ready exit criterion 3) — risk accepted for
pilot use only

## Context

The production-ready exit criteria require a coverage-guided fuzz campaign of
at least 72 hours running clean, with `cargo audit`/`cargo deny` clean and the
SBOM published with the release. The repository's automated fuzzing at this
snapshot consists of:

* `lbm-fuzz`: a deterministic, structured campaign over parser, verifier,
  runtime, capsule and registry boundaries using committed seeds; 20,000
  iterations run by `./scripts/check.sh` and locally, 100,000 iterations in the
  CI `fuzz` job. It is reproducible by seed but not coverage-guided.
* `fuzz/`: five cargo-fuzz (libFuzzer) targets (`parser`, `verifier`,
  `runtime`, `capsule`, `registry`) with committed seed corpora, run by the CI
  `fuzz-targets` job for 20 seconds per target and available locally through
  `./scripts/fuzz-targets.sh <seconds-per-target>`. A real panic (truncated v2
  capsule header integer underflow in `lbm-scp`) was found by this work,
  fixed, and covered by a regression test.

No 72-hour continuous coverage-guided campaign has been run in this
environment: it requires a long-lived runner or scheduled workflow and a
nightly toolchain. Recording it as complete would be false.

## Decision

1. The 72-hour campaign gate is **not completed**; it is waived for pilot use
   under this risk acceptance, on the basis of the bounded pilot scope already
   defined in ADR-020 (trusted operators, least-privilege grants, no untrusted
   third-party modules at scale).
2. Before a public production release, the 72-hour campaign is a required
   release gate: run the coverage-guided targets continuously for at least 72
   hours on a pinned nightly toolchain, with a fresh/evolving corpus, and
   record the toolchain version, duration, targets, execution counts, corpus
   state and zero findings in the release notes (or an addendum to this ADR).
   Any crash re-opens the gate until fixed with a regression test.
3. `cargo audit`, `cargo deny check` and SBOM validation remain mandatory in CI
   (`security` job) and are not waived. The release workflow uploads the
   generated CycloneDX SBOM alongside signed artifacts and provenance
   attestations (`docs/RELEASE.md`); the `security` job also uploads
   `sbom.cdx.json` as a build artifact.
4. Revisit triggers: the public production release, any fuzz finding, any TCB
   change affecting parser/capsule/verifier/runtime/registry boundaries, or a
   security incident.

## Stage 0 tooling (not evidence of closure)

`scripts/fuzz-campaign.sh`, `scripts/fuzz_report.py` and the runbook
`docs/security/FUZZ-CAMPAIGN.md` now make the campaign reproducible: fresh
scratch corpora, all five targets, 72h-per-target configuration, retained
artifacts/logs, pinned toolchain and a `lbm-fuzz-campaign/1` report with an
explicit gate predicate. This tooling does **not** run the campaign and does
not close the waiver. The gate is closed only by a dated addendum that links a
clean run directory and report, as specified in the runbook. The smoke and CI
durations named above remain the actual extent of fuzzing performed at this
snapshot.

## Consequences

* The roadmap and README state that exit criterion 3's 72-hour duration is
  waived for pilot and deferred to the release gate, while audit/deny/SBOM
  remain clean and enforced.
* Investigators should read the per-target smoke duration in CI (20 s) and the
  deterministic campaign sizes (20k/100k) as the extent of fuzzing actually
  performed, not as a substitute for the 72-hour campaign.

## Alternatives

* *Claim the deterministic 100k campaign satisfies the gate.* Rejected: it is
  not coverage-guided and does not run for 72 hours.
* *Run 72 hours locally during this session.* Not feasible and not verifiable
  once the session ends; the gate needs reproducible CI/scheduled execution.
* *Drop the gate entirely.* Rejected: it remains a release requirement; only
  the pilot is granted a conditional waiver.
