# ADR-019: API and documentation governance

Status: accepted (P1-5)

## Context

P1-5 identified missing governance for the public surface: no semver policy,
no changelog discipline, no `missing_docs` gate, no rustdoc build job, and an
ambiguous "0.1.1 extension" label that sat next to crate and module format
versions both named 0.1.0. The workspace is an engineering reference whose
crates are not published to crates.io yet, but embedders and intra-workspace
consumers already depend on its API, CLI JSON schema, wire formats and proof
records.

## Decision

1. **Versioning policy in `docs/SEMVER.md`.** Four axes are defined
   separately: crate (package) version (semver), specification revision
   (0.1 base + 0.1.1 extensions), module format/wire version (`0.1.0`, ABI 1)
   and auxiliary schema ids (`lbm-cli/1`, `lbm-bench/1`, domain strings, capsule
   v2, registry v1, CycloneDX SBOM). Public API is enumerated; diagnostic text,
   private modules, examples and benchmark numbers are explicitly not public
   API. Semver rules for 0.x are stated: breaking changes bump minor, additive
   changes bump minor in 0.x (patch only for compatible fixes), all crates move
   in lockstep at `0.1.0`.
2. **Spec revision vs module format made explicit.** "0.1.1 extension" means
   the specification revision that added `LOOP.BOUND` and `CALL`; modules using
   them remain format 0.1.0 / ABI 1 and keep the same section layout and
   schema hash. `lbm --version` prints the crate version, module format and ABI;
   `lbm version --json` exposes `cli_version`, `format_version`, `abi_version`.
   No command reports the spec revision as a format version. `docs/SEMVER.md`
   carries the full note and README links to it.
3. **Changelog discipline.** `CHANGELOG.md` (Keep a Changelog) is required for
   observable changes: entries live under `Unreleased` until a release renames
   the section to `[X.Y.Z] - date`. `Format` entries must state old/new
   versions and legacy decode or migration behaviour. `CONTRIBUTING.md` and
   `docs/RELEASE.md` point at the policy.
4. **Documentation gate.** Every workspace library crate carries
   `#![deny(missing_docs)]` (alongside `#![forbid(unsafe_code)]`); all public
   items were documented, including public struct fields and enum variant
   fields. CI gets a `docs` job running
   `RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps` so broken or
   redundant intra-doc links fail the build. A governance test in
   `tests/suite/tests/governance.rs` asserts the lint attributes on every
   crate and the presence of the policy/changelog documents, so a new crate
   cannot silently opt out.
5. **Rustdoc publishing.** Crates are not published today; when publishing is
   added it uses trusted publishing (OIDC) and docs.rs with `all-features` and
   the MSRV, per `docs/SEMVER.md` and `docs/RELEASE.md`.

## Consequences

* Any new public item requires a doc comment; `cargo check`/`cargo doc` fail
  otherwise. This is a small ongoing authoring cost for a largely documented
  codebase.
* The CI `docs` job and the governance test add seconds to CI, no new
  dependencies.
* "0.1.1" remains a specification-revision label in prose and ADR titles; the
  policy explains why it is not a crate or format version, so the ambiguity is
  resolved without renaming historical ADRs or specification sections.
* Changing the module format still requires a new ADR and fixture update; the
  semver policy does not relax that rule.

## Alternatives

* *Rename all "0.1.1" references to "spec revision 2".* Rejected: touches many
  historical documents and ADRs with little value once the policy states the
  distinction explicitly.
* *Version each crate independently.* Rejected for now: lockstep keeps the
  workspace and CLI version single-sourced; independent versions add release
  bookkeeping with no consumer benefit while crates are unpublished.
* *`cargo-semver-checks` in CI.* Not adopted: it needs extra tooling and a
  published baseline; the governance test plus changelog discipline cover the
  current 0.x stage.
