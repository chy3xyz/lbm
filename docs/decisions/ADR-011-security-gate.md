# ADR-011: Security engineering gate — coverage-guided fuzzing, dependency policy, SBOM, CI matrix and signed releases

* Status: accepted
* Date: 2026-12-18
* Scope: repository-wide (`fuzz/`, `.github/workflows/`, `deny.toml`,
  `scripts/`, `SECURITY.md`, `Cargo.toml`/`Cargo.lock`)
* Related: `docs/ROADMAP-production.md` (P0-6), `docs/specification/FUZZ-0.1.md`,
  `docs/RELEASE.md`, `SECURITY.md`

## Context

The deterministic `lbm-fuzz` campaign covered the untrusted-byte boundaries
but had no coverage guidance and no standard fuzz targets or committed
corpora. Dependency advisories, licenses and sources were unchecked
(`cargo audit` / `cargo deny` absent); there was no SBOM and no `SECURITY.md`.
CI tested only `ubuntu-latest` on stable Rust, leaving the declared MSRV 1.85
and macOS/Windows untested, and there was no release pipeline producing signed
artifacts. A first audit run also surfaced a real advisory:
RUSTSEC-2026-0620 in `curve25519-dalek 4.1.3` (pulled transitively by
`ed25519-dalek 2.2.0`).

## Decision

1. **Coverage-guided fuzz targets live in `fuzz/`** (a separate, workspace-
   excluded cargo-fuzz crate with five targets: `parser`, `verifier`,
   `runtime`, `capsule`, `registry`). Targets are thin wrappers around public
   entry points in `lbm-fuzz` (`fuzz_parser`, `fuzz_verifier`, `fuzz_runtime`,
   `fuzz_capsule`, `fuzz_registry`), so the invariant bodies are ordinary
   dependency-free Rust tested by `cargo test -p lbm-fuzz`. The fuzz crate
   depends only on `libfuzzer-sys` plus the local `lbm-fuzz`; no runtime crate
   gains a dependency.
2. **Committed seed corpora, generated and drift-checked.** `lbm-fuzz
   --write-corpus fuzz/corpus` writes the deterministic seeds
   (`seed-*.bin`) for every target from `corpus_seeds()`; tests assert each
   committed file replays cleanly through its target entry point and that the
   committed set equals the generated set. `scripts/fuzz-targets.sh` copies the
   seeds to a scratch directory before running libFuzzer so newly discovered
   inputs never dirty the committed corpus.
3. **CI matrix**: `check` runs the full `scripts/check.sh` gate on
   Linux, macOS and Windows × `stable` and `1.85.0` (MSRV), `fail-fast: false`.
   A `fuzz-targets` job builds with nightly cargo-fuzz and smoke-runs every
   target for 20 s via the script.
4. **Security job**: `rustsec/audit-check` (cargo-audit), `cargo deny check`
   with `deny.toml` and `scripts/sbom.py --check`, uploading the CycloneDX
   SBOM as an artifact.
   * `deny.toml`: yanked crates denied; license allow-list `MIT`, `Apache-2.0`,
     `BSD-3-Clause`, `Unicode-3.0`, `Unlicense` (the whole closure is
     permissive); wildcard requirements denied (workspace path dependencies now
     carry explicit `version = "0.1.0"` so they are publishable and not
     wildcards); only crates.io is an allowed source; duplicate versions warn.
5. **Advisory response — upgrade, don't suppress.** `ed25519-dalek` is upgraded
   to `3.0.0`, which pulls `curve25519-dalek 5.1.0` containing the fix for
   RUSTSEC-2026-0620. `ed25519-dalek 3.0.0` requires `sha2 ^0.11`; releases
   `0.11.1+` declare Rust 1.88, above the workspace MSRV 1.85, so `Cargo.lock`
   pins `sha2 0.11.0` (MSRV 1.85, non-yanked) for that chain while workspace
   crates stay on `sha2 0.10`. `cargo audit` and `cargo deny check` are clean
   with no ignored advisory. Revisit the pin when the MSRV is raised.
6. **SBOM**: a dependency-free `scripts/sbom.py` reads
   `cargo metadata --format-version 1 --locked` and emits deterministic
   CycloneDX 1.5 JSON (root component `lbm-workspace`, every workspace and
   third-party crate with purl, license expression and SHA-256 from the
   lockfile, full resolved dependency graph). `--check` validates unique
   refs, resolvable edges and license coverage.
7. **`SECURITY.md`**: supported versions, private reporting via GitHub
   Security Advisories, response targets, in-scope TCB and untrusted-input
   boundaries, explicit out-of-scope items (trusted host, blocking host calls,
   bounded resource exhaustion, side channels), verification controls and
   embedder hardening guidance.
8. **Signed releases** (`.github/workflows/release.yml`, runbook
   `docs/RELEASE.md`): on a `v*` tag, tests + release build on Linux, macOS
   and Windows; packaging with `LICENSE`, `README.md`, `SECURITY.md`;
   `sbom.cdx.json`; `SHA256SUMS`; **keyless** Sigstore signatures
   (`cosign sign-blob --bundle`) for every archive, the SBOM and the checksum
   file; GitHub build provenance attestations
   (`actions/attest-build-provenance`); and a GitHub Release containing all
   assets and `.bundle` files. No long-lived signing keys are stored.

## Consequences

* Locally verified: `cargo audit` clean; `cargo deny check` all four checks ok;
  192 workspace tests pass on stable and on Rust 1.85.0 (fmt + clippy
  `-D warnings` on both); all five cargo-fuzz targets build with nightly and
  each ran ~150k–200k coverage-guided executions in 4–5 s against a scratch
  copy of the committed corpus with no findings; `scripts/sbom.py` output is
  deterministic and passes `--check`.
* The CI matrix, the `security`/`fuzz-targets` jobs and the release workflow
  execute on GitHub only; they are declaratively validated (YAML parses,
  commands mirror the locally verified ones) but were not run from this
  workspace (no repository remote / OIDC). The 72-hour fuzz campaign remains
  a release-exit criterion in `ROADMAP-production.md`, not a one-off task.
* `sha2 0.11.0` is pinned in `Cargo.lock`; a `cargo update` would select
  0.11.3 and break the MSRV job until the pin is revisited deliberately.
* Adopting the `fuzz/` crate means `libfuzzer-sys` (fuzzing tooling) is
  resolved from crates.io only when building cargo-fuzz targets; the shipped
  library/binary dependency closure is unchanged apart from the
  `ed25519-dalek` 3 upgrade.
