# ADR-020: External security review waiver (P0-7)

Status: accepted waiver (P0-7) — risk accepted for pilot use only

## Context

`docs/ROADMAP-production.md` P0-7 requires an independent third-party security
review of the trusted computing base (TCB) — parser, canonicalizer/binary
codec, verifier, interpreter, runtime and capability host — with findings
triaged and fixed with regression tests. The roadmap's production-ready exit
criterion 2 states that external review is complete and findings are resolved.

No independent security review has been commissioned, performed or received.
An AI agent working in this repository cannot commission or impersonate a
third-party reviewer, and no review report exists in this tree. Pretending the
item is "done" would misrepresent the security posture, so it is closed by this
explicit written risk acceptance instead.

## Decision

1. P0-7 is **waived, not completed**, for team-internal pilot use and external
   trials that are explicitly labelled as pre-review. The project makes no
   claim that an independent security review occurred, and exit criterion 2
   remains **unmet** as a factual statement.
2. The risk accepted is that unknown memory-safety, logic or policy-enforcement
   defects may exist in the TCB crates and could be found by an adversary.
   This acceptance covers pilot deployments only (trusted operators, bounded
   data, least-privilege capability grants). It does not authorise a public
   production release or the processing of regulated, untrusted third-party
   code or sensitive data at scale.
3. Compensating controls in place at this snapshot (all verifiable in the
   repository):
   * `#![forbid(unsafe_code)]` on every crate and `#![deny(missing_docs)]` on
     library crates; no third-party dependencies added beyond the pinned
     `sha2`, `serde`/`serde_json`, `thiserror`, `hex`, `ed25519-dalek` stack.
   * Deny-by-default `VerifyPolicy`; `VerifiedModule` tokens cannot be
     fabricated outside `lbm-verifier`; the runtime re-checks policy binding
     and module hash before execution; evidence is never authoritative.
   * Static verifier checks types, CFG/dominance/loop bounds, effects,
     capabilities and resources; metered interpreter with deterministic fuel
     and opt-in wall-clock guard; host-call budgets and post-call deadline
     checks; capability expiry/revocation enforced before the host is invoked.
   * Deterministic fuzz campaigns (`lbm-fuzz`, 20k per gate, 100k in CI) and
     coverage-guided cargo-fuzz targets with committed corpora for parser,
     verifier, runtime, capsule and registry; one real decode panic
     (truncated v2 capsule header) was found and fixed with a regression test.
   * `cargo audit` and `cargo deny check` clean with no advisory ignores;
     deterministic CycloneDX SBOM with CI validation; CI matrix on
     Linux/macOS/Windows × stable and MSRV 1.85.0, plus docs, bench, fuzz,
     fuzz-targets and security jobs.
   * Written threat model (`docs/architecture/trust-model.md`), KEY-MANAGEMENT
     and POLICY operations runbooks, and an incident-reporting channel in
     `SECURITY.md`.
4. Conditions attached to this waiver:
   * Pilot operators must review granted capabilities and keep host grants
     least-privilege; `FILE_WRITE`, `NET_*`, `PROCESS_SPAWN` and similar
     effects stay denied unless an operator explicitly grants them through a
     host implementation.
   * Any security finding or incident re-opens P0-7 immediately.
5. Revisit triggers (any one invalidates the waiver): before any public
   production release; before handling regulated or sensitive data; before
   accepting untrusted third-party modules at scale; after any security
   incident or credible vulnerability report; at the next roadmap review.

## Stage 0 review checklist (not evidence of closure)

`docs/security/SECURITY-REVIEW-CHECKLIST.md` turns the scope below into review
areas, evidence requests, a severity rubric, a finding template, exit criteria
and a controlled disclosure dry-run. It is a preparation artifact for an
independent reviewer, not a review report. No third party has performed the
review at this snapshot; P0-7 remains waived and exit criterion 2 remains
unmet until a signed report and the resulting fixes are recorded in a dated
addendum to this ADR.

## Scope of the review that is still required

When commissioned, the review should cover at least `lbm-parser`,
`lbm-binary`, `lbm-canonical`, `lbm-verifier`, `lbm-ir`/`lbm-types` invariants,
`lbm-interpreter`, `lbm-runtime`, `lbm-capability`, `lbm-scp` trust checks,
`lbm-evidence` signature checks and the registry persistence path, with build
reproducibility and dependency provenance in scope. Findings must be triaged
and fixed with regression tests, recorded as a dated addendum to this ADR. A
signed review report alone does not change the code; the fixes do.

## Consequences

* The roadmap lists P0-7 as waived (ADR-020) rather than done, and the README
  "Open" section points here.
* The project may proceed with a controlled pilot under the stated conditions
  while the review remains outstanding.
* Anyone relying on this repository for a production decision must know that
  exit criterion 2 has not been satisfied.

## Alternatives

* *Mark P0-7 done without a review.* Rejected: factually false and hides a
  material residual risk.
* *Rely only on automated scanning/fuzzing.* Rejected as a substitute: they
  are compensating controls, not an independent design and implementation
  review.
* *Block all pilot work until review completes.* Rejected: the pilot scope is
  bounded and benefits from real operational feedback while the review is
  arranged; the waiver is explicitly limited to that scope.
