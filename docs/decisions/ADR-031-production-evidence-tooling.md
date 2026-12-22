# ADR-031: Production-validation evidence tooling for real traffic, soak and live release trust

Status: accepted — additive evidence tooling; does not change the 0.1 module format,
verifier, runtime or any pinned hash

## Context

The 0.1 language, trust chain, registry/broker services and package governance
are implemented and `lbm-release-gate --mode pilot` is `ready`. The production
decision remains `blocked` because six written items stand:

* two waivers — ADR-020 (external security review) and ADR-023 (72-hour fuzz
  campaign);
* four open items — real sanitized traffic (Stage 1), 7×24 soak (Stage 2),
  shadow/canary/GA rollout (Stage 3) and live `cosign` / attestation
  verification of a real release (Stage 3).

The repository already contains *local* evidence for the stages (red-team
corpus, differential oracle, chaos campaign, offline release proof and local
SLO baseline). What was missing is a way to turn **real** inputs and sustained
operation into artifacts the gate can verify and to make the promotion rules
explicit, so that the gate cannot be made green by writing a report that says
`pass: true`.

At the same time, two blockers are organizational rather than engineering:
an external reviewer must be engaged for ADR-020, and a pilot host must be
operated to produce real traffic and rollout records. Both need ready-to-send
materials and a concrete operating playbook so that the work starts the moment
a reviewer or pilot host is available.

## Decision

Add three small, dependency-free evidence crates, one optional-evidence reader
in the release gate, and two operating documents. Nothing in the 0.1 binary
format, parser, canonicalizer, verifier, interpreter, trust store, registry,
broker or pinned fixtures changes.

### 1. `lbm-shadow` — shadow verification gateway (Stage 1 / Stage 3)

Consumes JSON Lines records carrying untrusted `ProgramPlan` candidates plus an
operator-declared provenance (`captured` or `synthetic`) and an optional
`expected` label. Each unique plan goes through the same deny-all gateway path
as the red-team corpus (plan parse → lower → canonicalize → verify) and is
**never executed**: the crate does not depend on the runtime or interpreter, so
`executions` and `host_calls` are structurally zero. The report
`lbm-shadow-report/1` records counts (`records_total`, `malformed_records`,
`duplicate_plans`, `unique_plans`, `captured_unique_plans`,
`synthetic_unique_plans`, `accepted`, `rejected`, `malformed_plans`), label
errors (`labeled`, `false_positives`, `false_negatives`), rejection-code
histogram, verification latency percentiles and a computed `gate_eligible`
flag (`captured_unique_plans >= 10_000`, `sanitized`, zero malformed / malformed
plans, zero executions/host calls, count invariant).

`sanitized` is an operator declaration recorded verbatim; the tool cannot
prove that a corpus was sanitized. The guide describes the sanitization
runbook and states that the committed synthetic fixture never closes Stage 1.

### 2. `lbm-soak` — sustained soak harness (Stage 2)

Drives a continuous real workload (verify, execute, periodic registry writes
and reload, deterministic drift checks) for a requested duration, sampling
process RSS (Linux `/proc/self/statm`, macOS `ps`, unavailable elsewhere),
verification/execution latency, cache hits/misses, registry objects/bytes and
three drift invariants (module hash, verdict and evidence digest stability).
The report `lbm-soak-report/1` carries raw fields plus a computed
`gate_eligible` flag that requires `measured_seconds >= 604800`, zero failures,
RSS available and growth within the 32 MiB default limit, all drift checks true
and non-zero verifications/executions. A short smoke run is committed only to
demonstrate the harness; it stays `gate_eligible: false`.

### 3. `lbm-live-trust` — live release trust capture (Stage 3)

Given a downloaded GitHub Release asset directory, a tag, a commit and a
repository slug, enumerates archives (`lbm-*.tar.gz` / `.zip`), `sbom.cdx.json`
and `SHA256SUMS`, verifies the checksum manifest, requires a `.bundle` for every
signed file, runs `cosign verify-blob` with the release workflow identity
regexp and GitHub OIDC issuer, and runs `gh attestation verify` for each signed
file, then writes `lbm-live-release-trust/1` with per-artifact hashes, exit
codes, tool versions, timestamp and failures. It does not implement Sigstore
cryptography: it captures the official tools' verdicts so the gate can require
that verification actually ran. `scripts/live-release-trust.sh` downloads the
release assets and invokes the crate; it is not run in this repository because
no tagged release has been cut and `cosign` is not installed permanently.

### 4. Gate promotion rules (fail-closed)

`lbm-release-gate` now reads three optional evidence files:

| Check | Evidence | Promotes to `Pass` only when |
|-------|----------|------------------------------|
| `stage1-real-traffic` | `tests/shadow/report.json` | schema `lbm-shadow-report/1`, mode `shadow-verification`, `sanitized`, `captured_unique_plans >= 10_000`, zero malformed plans/records, zero executions/host calls, `gate_eligible` |
| `stage2-soak` | `tests/soak/report.json` | schema `lbm-soak-report/1`, `gate_eligible`, `measured_seconds >= 604800`, `required_seconds >= 604800`, empty `failures`, RSS available with growth within limit, all drift flags true, non-zero verifications/executions |
| `stage3-live-release-trust` | `tests/live-release-trust/report.json` | schema `lbm-live-release-trust/1`, `gate_eligible`, `all_verified`, `checksums_verified`, `sbom_present`, empty `failures`, tag starts with `v`, 40-hex commit, `verified_at_unix > 0`, `archive_count >= 3`, >= 3 archive artifacts plus sbom and checksums artifacts, every artifact `cosign_ok` and `attestation_ok` |

Every field is recomputed from raw values; forged boolean flags cannot pass.
An absent optional artifact leaves the check `Open`; malformed JSON, a wrong
schema or missing/wrong-typed required fields is `Fail` (tamper detection that
blocks even the pilot verdict); well-formed evidence below threshold or failed
verification stays `Open`. `stage3-rollout` remains `Open` because no real
rollout record producer exists yet; the pilot playbook defines the records an
operator must keep and the gate reader is left for a follow-up change.

### 5. Operating documents

* `docs/security/EXTERNAL-REVIEW-PACKAGE.md` — ready-to-send scope, TCB
  inventory, threat map, artifact list, reviewer checklist, finding template,
  engagement checklist and the explicit statement that no review has happened.
* `docs/operations/PILOT-ROLLOUT.md` — shadow → canary → GA playbook with
  sanitization rules, SLO thresholds, kill switch, evidence retention, roles
  and pilot-to-production exit checklist.

## Consequences

* Local `cargo test` stays the same shape: new crates carry their own unit and
  integration tests; governance assertions record the new crates, reports,
  guides and gate rules. `./scripts/check.sh` continues to pass.
* The 0.1 format, verifier, runtime, registry/broker wire formats, golden
  vectors and pinned hashes are byte-for-byte unchanged.
* `lbm-release-gate --mode pilot` stays `ready`; `--mode production` stays
  `blocked` with the same two waivers and four open items until real evidence
  exists. Committing a short smoke soak report or a synthetic shadow report
  does not promote any check.
* Honesty boundary: the repository now has the machinery and the operating
  package, but the following are still not established and cannot be produced
  by code alone:
  * ADR-020 external review (needs an independent reviewer);
  * ADR-023 72-hour coverage-guided fuzz campaign (needs a 72-hour run on a
    dedicated host; tooling and runbook already exist);
  * real sanitized agent traffic for `tests/shadow/report.json` (needs a
    pilot host producing real `ProgramPlan`s and an operator sanitization
    pass);
  * the 7×24 soak (needs a dedicated host running `scripts/soak.sh --hours 168`
    and the report copied into `tests/soak/report.json`);
  * shadow/canary/GA rollout records for `stage3-rollout` (needs real
    deployment and a follow-up gate reader);
  * live release-trust evidence (needs a real tag push, CI release workflow
    run and `cosign verify-blob` / `gh attestation verify` execution).

## Alternatives considered

* **Mark the open checks as waived.** Rejected: the pilot waiver is already
  explicit in ADR-020/023; waiving real traffic, soak and live release trust
  would turn the production verdict into a self-declaration with no evidence.
* **Trust a `pass` boolean in hand-written reports.** Rejected: every
  promotion rule recomputes thresholds from raw fields and fails closed on
  malformed or schema-mismatched artifacts, so hand-editing a report to
  `gate_eligible: true` while leaving raw values short of the threshold stays
  `Open`.
* **Put the soak inside the existing chaos campaign.** Rejected: chaos is a
  short fail-closed fault campaign; sustained soak is a different time scale
  and needs RSS/latency/registry drift measurement and a duration threshold.
* **Implement Sigstore verification in Rust.** Rejected: no new dependencies
  policy; capturing official `cosign` / `gh` exit codes with full artifact
  hashes keeps the cryptographic verification with the maintained tools while
  making the gate require that it ran.

## Promotion requirements

This ADR does not promote any check by itself. Flipping the production verdict
requires dated evidence artifacts produced by the tools above on real inputs
and real hosts, recorded in the repository:
`ADR-020` addendum, ADR-023 campaign addendum, `tests/shadow/report.json` from
a sanitized captured corpus, `tests/soak/report.json` from a completed 7×24
run, `tests/live-release-trust/report.json` from a tagged release, and a
rollout record plus gate reader for `stage3-rollout`.
