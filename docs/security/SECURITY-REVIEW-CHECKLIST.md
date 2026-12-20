# Stage 0 external security review checklist (ADR-020)

Status: **review not performed**. This is the scope, evidence and exit-criteria
checklist for an independent third party. It is not a review report and does
not close ADR-020. The project remains pilot-ready under the written waiver
until a signed report and any fixes are committed.

## 1. Independence and deliverables

The reviewer must not be an author of the code under review and must be able to
publish findings without relying on the project's own claims. A signed report
alone does not change the security posture; the fixes and regression tests do.

Required deliverables:

* signed report with reviewer identity, review dates, commit hash and toolchain;
* a findings register using the template in §4, including severity and status;
* proof of each fix (commit, regression test, reproducer command);
* a dated addendum to `docs/decisions/ADR-020-external-review-waiver.md`;
* a controlled test of the `SECURITY.md` disclosure channel (§6).

## 2. Review areas

Each row asks for a concrete attempt to break the stated property, not a
documentation confirmation. "Evidence to request" means code paths, tests,
commands or artifacts the reviewer should inspect or run.

| # | Area | Questions to answer | Evidence to request | Pass condition |
|---|------|--------------------|---------------------|----------------|
| 1 | Parser, binary codec, canonicalizer (`lbm-parser`, `lbm-binary`, `lbm-canonical`, `lbm-hash`, `lbm-encoder`) | Can truncated length/TLV fields cause panic, unbounded allocation or infinite loop? Do unknown tags, count overflow, duplicate sections or non-canonical encodings slip through? Is `encode_module(canonical.module())` byte-identical? | `FUZZ-0.1.md` §4 invariants; `fuzz/corpus/parser/`; `lbm-fuzz` campaign command; `BINARY-0.1.md` canonical rules | All untrusted bytes fail closed with structured errors; canonicalization idempotent and hash-stable; no panic or unbounded work |
| 2 | Verifier (`lbm-verifier`, `lbm-resource`, `lbm-effects`) | Can a module be accepted with an effect/capability outside policy, a dominance/CFG violation, an unbounded loop, or a stale `module_hash`? Is `verification report accepted() == diagnostics.is_empty()` always true? Can a token be fabricated outside the crate? | Six check families in `VERIFIER-0.1.md`; `crates/lbm-verifier/src/checks.rs`; `VerifiedModule` constructor visibility; policy tests | No acceptance invariant can be violated; token construction is private; diagnostics self-consistent; deny-by-default preserved |
| 3 | Interpreter and runtime (`lbm-interpreter`, `lbm-runtime`, `lbm-memory`, `lbm-ir`, `lbm-types`) | Can fuel/memory/output budgets be bypassed or undercounted? Can a panic occur on a verified module? Is a result emitted after an expired deadline? Do WASM numeric results diverge from the interpreter? | `EXECUTION-0.1`/`RESOURCE-0.1`; `docs/architecture/execution-model.md`; deadline tests in `ADR-010`; `lbm-wasm` differential tests | Verified modules terminate within budgets; no panic; late results discarded; diagnostics match spec |
| 4 | Capability host and broker (`lbm-capability`, `lbm-capability-broker`, `lbm-effects`) | Can a program reach `CapabilityHost::invoke` without a covering grant? Are expiry/revocation checked **before** the host call? Can path traversal, symlink or non-UTF-8 paths escape `LocalHost` roots? Can `NET_CONNECT` leave the allowlist or exceed byte caps? Is every accepted and denied call audited? | `ADR-008`, `ADR-025`; `docs/operations/CAPABILITY-BROKER.md`; `EFFECT-0.1.md`; broker audit JSONL | Deny-by-default holds; no escape or quota bypass; audit complete; module format unchanged |
| 5 | SCP, trust store, signed policy and evidence (`lbm-scp`, `lbm-evidence`) | Can signature domain separation be confused across module/capsule/policy/evidence? Can a revoked, expired or unknown key be accepted? Is replay prevented under `FreshnessPolicy`? Can a stale policy hash be embedded and accepted? Does evidence ever grant authority? | `SCP-0.1.md`, `EVIDENCE-0.1.md`, `ADR-012`, `ADR-021`; `docs/operations/KEY-MANAGEMENT.md`, `POLICY.md`; `lbm policy verify` tests | No signature confusion or replay; validity/revocation fail closed; `PolicyHashMismatch` enforced; evidence stays descriptive |
| 6 | Registry and service (`lbm-registry`, `lbm-registry-service`) | Can a tenant read/write another tenant's modules? Can a hashed token be replayed with a different role? Can a lock bypass, partial write or `GC` race corrupt an object or its content address? Is the audit JSONL append-only and complete? | `ADR-009`, `ADR-024`; `docs/operations/REGISTRY-SERVICE.md`; `REGISTRY-0.1.md`; durability and concurrency tests | Tenant isolation and roles hold; load re-checks every object; no corruption on recovery; audit complete |
| 7 | MCP and CLI entry points (`lbm-mcp`, `lbm-cli`) | Can tool arguments inject a shell command or spawn an arbitrary binary? Is `LBM_BIN` pinning enforced? Does every command keep the `lbm-cli/1` envelope on error? Does the MCP adapter add authority or bypass verifier policy? | `ADR-026`; `docs/operations/MCP-SERVER.md`; protocol tests; `observability.md` | argv-only spawning, no shell; pinned binary; envelopes stable on errors; no new authority |
| 8 | Proof and WASM side rails (`lbm-proof`, `lbm-wasm`) | Can an external solver result be trusted without interpreter validation? Can an SMT model be accepted without a check? Can `lbm-wasm` reach a production `run` path or host capability? | `ADR-016`, `ADR-013`; `PROOF-0.1.md`, `WASM-0.1.md`; solver timeout/model tests | Solver `sat` models re-executed before `Refuted`; WASM remains diagnostic-only and capability-free |
| 9 | Build and supply chain (`Cargo.lock`, CI, SBOM) | Is `unsafe` truly absent in every crate? Are dependencies pinned and advisories clean? Is the CycloneDX SBOM deterministic and attached to releases? Does the MSRV 1.85 matrix pass? | `#![forbid(unsafe_code)]` governance test; `cargo audit`, `cargo deny check`, `scripts/sbom.py --check`; CI matrix; `docs/RELEASE.md` | No unsafe, no advisory ignores, reproducible SBOM, green matrix |
| 10 | Disclosure and incident handling (`SECURITY.md`) | Can a reporter reach a private channel? Are acknowledgement, severity and fix targets stated? Does a controlled report exercise the whole path without leaking exploit detail publicly? | `SECURITY.md` §§Reporting/Scope; controlled dry-run log (§6) | Private thread works; targets met; dry-run recorded; no public exploit details |

## 3. Severity rubric

| Severity | Definition |
|----------|------------|
| Critical | Remote/adjacent break of the trust boundary: verifier bypass, capability escape, signature/policy forgery, or cross-tenant access with no mitigation |
| High | Practical path to unauthorised execution, quota/lifecycle bypass, or crash/hang reachable from untrusted bytes with meaningful impact |
| Medium | Invariant weakness requiring unusual but reachable conditions, incomplete audit, or misleading diagnostic that can hide a failure |
| Low | Hardening gap, documentation/spec mismatch with a concrete failure scenario, or minor deterministic behaviour deviation |

Theoretical issues without a failure scenario and dependency advisories with no
reachable impact are informational, not findings.

## 4. Finding record template

```markdown
### F-001 — <short title>

- Severity: Critical | High | Medium | Low
- Component / file / function:
- Commit and toolchain:
- Invariant violated (spec section):
- Reproducer: exact CLI, Rust snippet or fuzz artifact path
- Observed vs expected:
- Impact and affected versions:
- Fix commit and regression test:
- Status: open | fixed | mitigated | accepted risk (with owner and date)
```

Every finding must be reproducible from the record alone. A fix is not "done"
until a regression test fails on the old commit and passes on the new one.

## 5. Exit criteria

The review closes ADR-020 only when all of the following are true:

1. No high or critical finding remains unmitigated.
2. Every medium/low finding has a fix, a documented mitigation, or an explicit
   accepted-risk decision with owner and date.
3. Each fix has a regression test and a dated addendum to ADR-020.
4. The signed report and findings register are committed or linked from the
   addendum with an immutable reference.
5. The controlled disclosure dry-run (§6) is recorded.
6. `./scripts/check.sh`, the 72-hour campaign runbook and all CI gates still
   pass on the final commit.

Nothing in this document changes the claim boundary: until then, do not market
LBM as independently reviewed or unconditionally production-ready. Keep the
graded claims in `docs/guide/performance-productivity.md`.

## 6. Controlled disclosure dry-run

1. Prepare a harmless synthetic report (for example, a deliberately crafted
   truncated capsule with no real exploit value).
2. Submit it through the private channel named in `SECURITY.md` — the GitHub
   Security Advisory form — not a public issue.
3. Record timestamps for acknowledgement and initial assessment against the
   targets (3 and 10 business days).
4. Close the private thread with a summary of what would be published and
   confirm no exploit details appear in a public issue.
5. Attach the timing record and thread summary to the review addendum.

## 7. What this checklist is not

It is not a substitute for the independent review, not a certification, and not
evidence that the 72-hour fuzz campaign in `FUZZ-CAMPAIGN.md` has run. Fuzzing
and this checklist are the two Stage 0 prerequisites; both must be closed
before the production claims in `docs/guide/production-validation.md` are
publishable.
