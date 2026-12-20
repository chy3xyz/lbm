# Security policy

## Supported versions

| Version | Status | Security fixes |
|---------|--------|----------------|
| 0.1.x (module format 0.1.0, ABI 1) | current | yes |
| anything older or unreleased snapshots | unsupported | no |

Only the latest 0.1.x release receives security fixes. A fix ships as a patch
release, an advisory in the GitHub Security tab and a regression test in the
repository.

## Reporting a vulnerability

**Please do not open a public issue for a security problem.**

Report it privately through GitHub:
`Security` tab of the repository → **Report a vulnerability** (GitHub Security
Advisory). This creates a private thread visible only to you and the
maintainers. Include:

* the affected component (crate, CLI command, file format),
* version / commit hash and platform,
* a minimal reproducer (module bytes, capsule/registry image, plan JSON,
  command line or Rust snippet),
* what invariant you believe is violated and the impact you expect,
* any suggested fix or mitigation.

If GitHub private reporting is unavailable to you, open a minimal public issue
that only asks the maintainers for a private contact channel and contains no
exploit details.

### What to expect

| Step | Target |
|------|--------|
| Acknowledgement | within 3 business days |
| Initial assessment (severity, affected versions, plan) | within 10 business days |
| Fix or documented mitigation | critical/high: as soon as practical, coordinated with you; medium/low: next scheduled patch |
| Public advisory and credit | after a fixed release is available, agreed with the reporter |

We follow coordinated disclosure and will credit reporters in the advisory
unless they prefer to stay anonymous. There is no bug-bounty programme; we do
not make payment promises.

## Scope

In scope — the trusted computing base and untrusted-input boundaries of this
repository:

* binary parser, canonicalizer, encoder and hash checks (`lbm-parser`,
  `lbm-canonical`, `lbm-encoder`, `lbm-binary`, `lbm-hash`),
* verifier and static checks — types, CFG, effects, capabilities, call graph,
  resources, loops (`lbm-verifier`, `lbm-resource`, `lbm-effects`),
* interpreter, runtime, memory and capability mediation — fuel/memory/output
  metering, lifecycle checks, `LocalHost` path confinement, deterministic
  deadlines (`lbm-interpreter`, `lbm-runtime`, `lbm-memory`, `lbm-capability`),
* registry persistence, locking, object integrity and audit log
  (`lbm-registry`),
* capsule/SCP envelope parsing, signing and receive policy (`lbm-scp`),
* proof checking and bounded enumeration (`lbm-proof`),
* WASM backend for the supported numeric subset (`lbm-wasm`),
* the CLI and SDK entry points.

Especially interesting findings:

* module or capsule bytes that **panic**, hang without consuming fuel, or make
  the verifier accept a module that violates a stated invariant (for example
  an effect or capability not covered by policy),
* a way for a verified module to reach `CapabilityHost::invoke` without a
  covering grant, to bypass quota/expiry/revocation, or to observe a result
  that arrived after an enabled deadline,
* escape from `LocalHost`'s root (path traversal, symlink, non-UTF-8 path),
* registry corruption on load, lock bypass or an object served that differs
  from its content address,
* signature confusion or replay of another module's signature in SCP.

Out of scope — by design or outside this repository:

* **the host is trusted**: `CapabilityHost` implementations outside the
  reference `LocalHost`, the host's clock, revocation oracle and capability
  decisions are part of the TCB; a malicious host can do anything,
* **a blocking host call**: the interpreter cannot preempt a `CapabilityHost`
  that ignores its `HostCallBudget`; see ADR-010,
* resource exhaustion confined to declared budgets (fuel, memory, output,
  quota, loop bounds, module/capsule/registry size limits) and ordinary
  denial-of-service through huge but bounded inputs,
* side channels, timing, fault injection and micro-architectural attacks,
* generator/model output: an AI-generated module is untrusted input and is
  judged by the verifier, not by its source,
* third-party dependency vulnerabilities without a reachable LBM impact
  (report them upstream; we still welcome a heads-up),
* documentation typos, missing features and theoretical issues without a
  concrete failure scenario.

## Security posture and verification

| Control | Where |
|---------|-------|
| No `unsafe` anywhere (`#![forbid(unsafe_code)]`) | every crate and binary |
| Deterministic untrusted-input campaign | `cargo test -p lbm-fuzz`, `lbm-fuzz` binary, `fuzz` CI job |
| Coverage-guided fuzzing (`cargo-fuzz`) | `fuzz/` targets `parser`, `verifier`, `runtime`, `capsule`, `registry`; committed seed corpora in `fuzz/corpus/`; `scripts/fuzz-targets.sh` |
| Dependency advisories | `cargo audit`, RustSec advisory database, CI `security` job |
| License / source / duplicate policy | `deny.toml`, `cargo deny check`, CI `security` job |
| SBOM (CycloneDX 1.5) | `python3 scripts/sbom.py --check`; attached to every release |
| Stage 0 external review scope | `docs/security/SECURITY-REVIEW-CHECKLIST.md` (ADR-020; review not yet performed) |
| Stage 0 72-hour campaign runbook | `docs/security/FUZZ-CAMPAIGN.md`, `scripts/fuzz-campaign.sh` (ADR-023; campaign not yet run) |
| CI matrix | Linux, macOS, Windows × stable and MSRV 1.85 |
| Signed release artifacts | `.github/workflows/release.yml`: SHA-256 sums, Sigstore keyless signatures and build provenance attestations |
| Threat model and guarantees | `docs/architecture/trust-model.md`, `docs/architecture/execution-model.md` |

Verifying a release artifact:

```sh
sha256sum -c SHA256SUMS
cosign verify-blob --bundle <artifact>.bundle --certificate-identity-regexp 'https://github.com/<owner>/<repo>/.github/workflows/release.yml@.*' --certificate-oidc-issuer https://token.actions.githubusercontent.com <artifact>
```

## Hardening recommendations for embedders

* Run the interpreter under the default deterministic fuel-only configuration;
  treat `timeout_ms > 0` as an additional host-side safety net, not a
  determinism guarantee (ADR-010).
* Verify every module under a policy you own; never reuse a `VerifyPolicy`
  across trust domains and never treat a registry record as verification.
* Bound `LocalHost` roots to a dedicated directory; grant wide wildcard
  capabilities only in test policies.
* Override `CapabilityHost::invoke_within` for any operation that can block and
  return `CAPABILITY_TIMEOUT` when its budget is exhausted.
* Keep the registry directory writable only by the registry process; the lock
  is advisory, and object integrity is checked on load (`ADR-009`).
* Pin release artifacts by hash/signature and track `Cargo.lock`; run
  `cargo audit` against your deployment's lockfile.
