# Versioning policy (semver, spec version and module format)

Status: adopted 2026-12-18 (P1-5, ADR-019)

LBM uses several version numbers that move independently. This document states
what each one means, which changes require which bump, and what users may rely
on.

## The four version axes

| Axis | Where it appears | Current value | What a change means |
|------|------------------|---------------|---------------------|
| **Crate (package) version** | `Cargo.toml` (`workspace.package.version`), `lbm --version` (`lbm X.Y.Z`), `lbm version --json` → `cli_version` | `0.1.0` | Public Rust API, CLI surface and docs of the workspace crates. Follows Semantic Versioning (see rules below). |
| **Specification revision** | Document names (`LBM-0.1.md`), ADR labels ("0.1.1 extension") | `0.1.1` | Language-level semantics: the base 0.1 rules plus the bounded-loop (`LOOP.BOUND`, ADR-005) and acyclic internal-call (`CALL`, ADR-007) extensions. The label `0.1.1` is a *specification revision*; it is **not** a crate version and **not** a module format version. |
| **Module format / wire version** | 64-byte module header (`ModuleVersion { major, minor, patch }`), `lbm --version` (`module format 0.1.0`), `lbm version --json` → `format_version` | `0.1.0` | Layout of the canonical binary (sections, section table, TLVs), opcode registry ids and header fields. Bumping major or minor makes existing modules unreadable by the new verifier and vice versa; it requires a new ADR and new pinned fixtures. |
| **ABI revision** | Header `abi_version` field, `lbm --version` (`ABI 1`), `lbm version --json` → `abi_version` | `1` | Binary-level call/entry conventions (currently header layout and section identifiers). Checked exactly; any mismatch is `UNSUPPORTED_ABI`. |

### "0.1.1 extension" vs module format 0.1.0

The README and specification call bounded loops and acyclic internal calls
**0.1.1 extensions**. That label describes the *specification revision*:

* A module that uses `LOOP.BOUND` (`0x0305`) or `CALL` (`0x0306`) is still a
  **module format 0.1.0** module (header version `0.1.0`, ABI `1`, same
  section layout and schema hash). Nothing in the header changes.
* No crate version is `0.1.1`, and the `lbm version` command never reports the
  specification revision as the CLI or format version.
* A 0.1-core verifier that does not know the two extension opcodes rejects
  such a module with `UNKNOWN_OPCODE`, because opcode ids are part of the
  format contract. Deployments must therefore pair extension-using modules
  with a verifier/interpreter that implements the 0.1.1 revision; the module
  bytes themselves remain format 0.1.0.

### Auxiliary schema identifiers

These are versioned separately and documented where they are defined:

| Identifier | Current | Meaning |
|------------|---------|---------|
| Module hash domain | `LBM-MODULE-V0.1` | Domain-separated module hash (`lbm-hash`). Changing the domain changes every module hash. |
| Verifier version string | `lbm-verifier/0.1.0` | Recorded in verification reports and evidence; informational, not a compatibility gate. |
| Policy hash domain | `LBM-POLICY-V0.1` | Binds a `VerifiedModule` to its `VerifyPolicy`. |
| Signature / evidence domains | `LBM-SIGNATURE-V0.1`, `LBM-EVIDENCE-V0.1`, `LBM-EVIDENCE-SIGNATURE-V0.1` | Domain separation for module and evidence signatures. |
| Capsule wire version | `2` (`1` still decodes) | `lbm-scp` capsule header; v2 adds `issued_at` and nonce. |
| Registry image version | `1` | `lbm-registry` on-disk image; `migrate_image` is the migration hook. |
| CLI JSON envelope schema | `lbm-cli/1` | `schema` field of every `lbm ... --json` output. |
| Benchmark baseline schema | `lbm-bench/1` | `schema` field of `bench/baseline.json`. |
| SBOM | CycloneDX 1.5 | `scripts/sbom.py`. |

## Semantic Versioning rules for workspace crates

The workspace crates are not published to crates.io today (see
`docs/RELEASE.md`), but they are versioned and reviewed as if they were: the
same rules apply to intra-workspace consumers and to external embedders
pinning path/git dependencies.

**Public API surface** — covered by semver:

* every `pub` item reachable from a crate's `lib.rs` (types, traits, functions,
  constants, methods, public struct fields, enum variants and their fields),
  including trait implementations for public types;
* the `lbm` CLI: command names, flags, input/output formats, exit codes and
  the `lbm-cli/1` JSON envelope (additive JSON fields are minor, removals or
  renames are breaking);
* on-disk and wire formats: module binary (format version + ABI), capsule
  wire format, registry image, signature/evidence encodings, proof records
  and interval certificates (`digest` computation is part of the contract);
* the specification semantics of the language versions a crate implements.

**Not public API** — may change in a patch release:

* private modules and `pub(crate)` items, internal helper functions, module
  layout behind the re-exports (moving a type between modules while the
  crate root re-export stays is not breaking);
* diagnostic message text (diagnostic *codes* and `DiagCode::ALL` are stable;
  human-readable wording is not);
* benchmark numbers in `bench/baseline.json`, example plans/examples, test
  helpers, performance characteristics that do not change correctness;
* documentation wording.

**Which bump for which change:**

* **Major** (`X.0.0`): breaking change to a stable (>= 1.0) public API, wire
  format or semantics.
* **Minor** (`0.Y.0` while major is 0; `X.Y.0` after 1.0):
  * breaking changes to public API, CLI surface, JSON envelope shape, wire
    format or language semantics (in 0.x this is the normal vehicle for
    breaking changes);
  * new additive public API, new CLI commands/JSON fields, new specification
    revision that keeps the module format readable (e.g. the 0.1.1 extensions
    kept format 0.1.0 and shipped as an additive spec revision);
  * any change to `diag_code`/`DiagCode` names, opcode registry entries or
    hash domains.
* **Patch** (`X.Y.Z`): backwards-compatible bug fixes, new tests, docs,
  dependency advisory upgrades that do not change public API, performance
  work with identical observable behaviour.

All workspace crates currently share one lockstep version
(`workspace.package.version`); a change that touches any crate bumps the
workspace version for all crates and is noted in `CHANGELOG.md`. A module
format bump and a crate release are separate events: a crate release can
happen without changing the module format, but a module format change always
requires at least a new workspace minor version plus an ADR.

### Deprecation

Deprecations are announced one minor release before removal: mark the item
`#[deprecated(note = "...")]`, list it under `Deprecated` in the changelog, and
name the replacement. Items are not removed before the next minor release
(0.x) or major release (>= 1.0).

## Changelog discipline

`CHANGELOG.md` follows Keep a Changelog and is part of every change:

* Every pull request that changes observable behaviour adds an entry under
  `## [Unreleased]` in one of `Added`, `Changed`, `Deprecated`, `Removed`,
  `Fixed`, `Security`, or `Format` (wire/on-disk format changes).
* Entries name the affected crate or CLI surface and state the user-visible
  effect; reference the ADR when a decision was recorded.
* At release time `Unreleased` is renamed to `## [X.Y.Z] - YYYY-MM-DD` and a
  fresh empty `Unreleased` section is opened (see `docs/RELEASE.md`).
* Format changes must state old and new version numbers and whether legacy
  decoding is retained (e.g. capsule v2 while v1 still decodes; registry
  migration hook).

## Documentation gates

* **`#![deny(missing_docs)]`** is set on every workspace library crate
  (`lbm-core` through `lbm-sdk`, including diagnostic/test crates `lbm-fuzz`
  and `lbm-bench`'s library targets as applicable). New public items must be
  documented or the build fails. `#![forbid(unsafe_code)]` remains on every
  crate, library and binary.
* **Rustdoc build** must succeed with warnings denied:
  `RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps`. CI runs this
  in the `docs` job; run it locally before signing off a public-API change.
  Broken intra-doc links and redundant explicit links are warnings, hence
  errors under the gate.
* **Governance test**: `tests/suite/tests/governance.rs` checks that every
  workspace crate keeps `#![forbid(unsafe_code)]`, every library crate keeps
  `#![deny(missing_docs)]`, and that `CHANGELOG.md`, this policy and the ADR
  set are present.
* **Rustdoc publishing**: crates are not published to crates.io and no docs
  are hosted yet (`docs/RELEASE.md`). If publishing is added, use trusted
  publishing (OIDC), publish docs to docs.rs with `all-features = true` and
  the workspace MSRV, and treat rustdoc output as part of the release
  artifact set.

## Where to document what

| Change | Document |
|--------|----------|
| Language semantics, formats, opcode ids, diagnostics | `docs/specification/` (source of truth) |
| Architecture and trust boundaries | `docs/architecture/` |
| Decision that deviates from or interprets a spec | ADR in `docs/decisions/` |
| Operational procedures (keys, performance, policy) | `docs/operations/` |
| User-facing how-to | `docs/guide/` |
| Release process | `docs/RELEASE.md` |
| API compatibility promises | this file |

Do not claim guarantees that are not covered by a test or a recorded waivers
in `docs/decisions/`.
