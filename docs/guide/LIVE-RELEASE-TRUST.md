# Live release trust evidence

Part of production exit criterion 6 (`docs/ROADMAP-production.md`).
`lbm-release-proof` verifies the **offline structural** release chain:
`SHA256SUMS` syntax and recomputation, CycloneDX SBOM structure, and
bundle-to-artifact digest binding (see
[RELEASE-PROOF.md](../security/RELEASE-PROOF.md)). It cannot verify the
Sigstore certificate chain, transparency-log entry, OIDC identity or GitHub
build-provenance attestation.

`lbm-live-trust` captures exactly that remaining evidence by running the
official tools against the assets of a **real tagged GitHub Release**:

1. `gh release download <tag> --repo <owner/name> --dir <workdir> --clobber`
   fetches the published release assets;
2. `lbm-live-trust record` hashes every signed file and its `.bundle`, parses
   and checks `SHA256SUMS`, and for every signed file runs
   `cosign verify-blob --bundle ... --certificate-identity-regexp
   https://github.com/<repo>/.github/workflows/release.yml@.*
   --certificate-oidc-issuer https://token.actions.githubusercontent.com <file>`
   and `gh attestation verify <file> --repo <repo>`;
3. the outcome is written as one `lbm-live-release-trust/1` JSON report.

The crate does not implement Sigstore or attestation cryptography. It is
evidence capture around the `cosign` and `gh` binaries; the verification
happens inside those tools.

## Status boundary

Read this before relying on the gate item.

* **No report is committed yet.** `tests/live-release-trust/report.json` does
  not exist because generating it requires a real published tag, `cosign` and
  an authenticated `gh`, none of which are available in an offline checkout.
  The release gate item `stage3-live-release-trust`
  (`docs/security/RELEASE-GATE.md`) therefore stays **Open**.
* **Tests prove the capture logic, not a release.** The suite exercises the
  recorder against a synthetic release directory and fake `cosign` / `gh`
  executables that log their argv and simulate failures. It proves the
  argument shapes, failure accounting and report invariants are right; it is
  not evidence that any release is trusted.
* **Offline checks are not replaced.** `lbm-release-proof` and the committed
  `tests/release-proof/report.json` remain the offline structural gate.
* **The report is a capture, not independent proof.** See
  [Limitations](#limitations).

## What is verified

A release directory downloaded from a tagged release is expected to contain
(see `docs/RELEASE.md` and `.github/workflows/release.yml`):

| Asset | Signed with `cosign sign-blob --bundle` | Attested |
| --- | --- | --- |
| `lbm-<tag>-<target>.tar.gz`, `lbm-<tag>-<target>.zip` (archives) | yes | yes |
| `sbom.cdx.json` | yes | yes |
| `SHA256SUMS` | yes | yes |
| `<signed-file>.bundle` next to each signed file | n/a | n/a |

Every archive, `sbom.cdx.json` and `SHA256SUMS` is a *signed file* and has a
record in `artifacts`. For each one the recorder evaluates:

| Check | Rule | Report field |
| --- | --- | --- |
| Presence and digest | signed file exists and is readable; SHA-256 recorded | `sha256` |
| Bundle digest | `<name>.bundle` exists and is readable; SHA-256 recorded | `bundle`, `bundle_sha256` |
| Sigstore blob signature | `cosign verify-blob` exits 0 with the release workflow identity regexp and the GitHub OIDC issuer | `cosign_ok`, `cosign_exit` |
| Build provenance | `gh attestation verify <file> --repo <repo>` exits 0 | `attestation_ok`, `attestation_exit` |
| Checksum manifest | `SHA256SUMS` parses cleanly, is non-empty, lists every archive and `sbom.cdx.json`, and each listed digest matches the recomputed SHA-256 | `checksums_verified` |
| SBOM present | `sbom.cdx.json` exists as a readable file | `sbom_present` |
| Archive count | number of archive files found | `archive_count` |

Details:

* `SHA256SUMS` lines are `<64 hex>  <name>` (text mode) or `<64 hex> *<name>`
  (binary mode); blank lines are skipped and `\r` is tolerated. Malformed
  lines, duplicate names, names containing `/` or `\` and names `.` / `..`
  are rejected. Extra entries beyond the signed files are tolerated.
* `sbom_present` is `true` when `sbom.cdx.json` exists as a readable file —
  existence, not SBOM schema validity (that stays with `lbm-release-proof`).
* Every signed file needs a `.bundle`. A missing bundle records a failure and
  skips only `cosign verify-blob` for that file (`cosign_ok=false`,
  `cosign_exit=-1`); `gh attestation verify` is still attempted because it
  does not consume the bundle.
* A missing signed file skips both tools for that file (`cosign_exit=-1`,
  `attestation_exit=-1`). Missing `sbom.cdx.json` and missing `SHA256SUMS`
  still get a placeholder artifact record so the gap is visible.
* Tool results are collected for every signed file even after a failure, so
  one report shows all broken links. Exit code `-1` means "not run or could
  not be spawned"; `0..=255` is the tool's exit status.
* Tool versions come from the first line of `cosign version` and `gh --version`
  stdout. A failed probe stores `"unavailable"` and never fails the gate.
* `failures` holds short messages: tool name, file name, exit code, and an
  optional first-line stderr excerpt, each truncated to 200 characters on a
  character boundary. Full tool output is never stored.
* Artifacts are ordered deterministically: archives sorted by file name,
  then `sbom.cdx.json`, then `SHA256SUMS`.

### Verification flags

* `all_verified` = `archive_count >= 1` **and** `checksums_verified` **and**
  `sbom_present` **and** `failures` is empty **and** every artifact record has
  `cosign_ok` and `attestation_ok`.
* `gate_eligible` = valid `tag` (starts with `v` plus at least one
  non-whitespace character) **and** valid `commit` (40 lowercase hex) **and**
  valid `repo` (`OWNER/NAME`, exactly one `/`, non-empty halves) **and**
  `verified_at_unix > 0` **and** `archive_count >= 3` **and**
  `all_verified` **and** every artifact has `cosign_ok` and `attestation_ok`
  **and** the artifact records include at least three `archive` records, one
  `sbom` record and one `checksums` record.

Three archives match the three CI targets (Linux, macOS, Windows) built by
`.github/workflows/release.yml`. A release with only two archives can be
`all_verified=true` but is not `gate_eligible`.

## Prerequisites

* A published GitHub Release produced by `.github/workflows/release.yml` from
  a signed tag `vX.Y.Z` (see [RELEASE.md](../RELEASE.md)).
* The tagged commit SHA, 40 lowercase hex characters
  (`git rev-parse vX.Y.Z^{commit}`).
* [`cosign`](https://docs.sigstore.dev/cosign/installation/) on `PATH` (or
  `--cosign PATH`). `sigstore/cosign-installer` in the release workflow
  installs the same tool for signing; any recent v2 release can verify.
* GitHub CLI `gh` on `PATH` (or `--gh PATH`), authenticated with access to the
  repository: `gh auth login`, or `GH_TOKEN` in the environment. The token is
  read by `gh` itself; this repository never stores tokens.
* Network access to GitHub, the Sigstore transparency log and OIDC endpoints
  (both tools contact them during verification).
* A clean checkout with the Rust toolchain (MSRV 1.85.0) so the script can
  `cargo run -p lbm-live-trust`.

## Runbook

Run from the repository root. All steps below are operator actions; none of
them runs in CI or in `scripts/check.sh`.

### 1. Cut and publish the tag

Follow [RELEASE.md](../RELEASE.md): make sure `main` is green, bump versions
and `CHANGELOG.md` if needed, then sign and push the tag, for example
`v0.1.1`. Wait for the `release` workflow to finish and confirm the GitHub
Release lists the archives (Linux tar.gz, macOS tar.gz, Windows zip),
`sbom.cdx.json`, `SHA256SUMS` and one `.bundle` per signed file.

### 2. Dry run

```sh
./scripts/live-release-trust.sh --dry-run --tag v0.1.1 --repo chy3xyz/lbm
```

This prints the `gh release download` command, the `lbm-live-trust record`
command and the target report path. It performs no network request and runs no
tool (not even `git` or `gh`), so it is safe before the tag exists.

### 3. Capture the evidence

```sh
TAG=v0.1.1
REPO=chy3xyz/lbm
COMMIT="$(git rev-parse "${TAG}^{commit}")"

./scripts/live-release-trust.sh \
  --tag "$TAG" \
  --repo "$REPO" \
  --commit "$COMMIT" \
  --out tests/live-release-trust
```

What the script does:

1. checks that `cosign` and `gh` are resolvable (or uses `--cosign` /
   `--gh`), and resolves `--commit` with `git rev-parse HEAD` when omitted —
   **pass `--commit` explicitly** with the tagged commit, because `HEAD` may
   have moved past the tag;
2. creates a fresh work directory
   (default `target/live-release-trust-work/<tag>`), clearing any previous
   contents, and runs
   `gh release download "$TAG" --repo "$REPO" --dir "$WORKDIR" --clobber`;
   the downloaded assets and `.bundle` files are **kept** in the work
   directory after the run for audit (re-running clears and re-downloads
   them, so archive the work directory if it must be preserved);
3. runs `cargo run -q -p lbm-live-trust -- record --tag ... --commit ...
   --repo ... --dir "$WORKDIR" --out "$OUT/report.json" ...`;
4. prints the report path and propagates the non-zero exit status of
   `record` when verification failed. The report is written either way.

Use `--workdir DIR` to download somewhere else and `--out DIR` to choose where
`report.json` is written. Do not point `--workdir` at a directory whose
contents matter: it is cleared before download.

### 4. Validate and commit the report

```sh
cargo run -q -p lbm-live-trust -- check --report tests/live-release-trust/report.json
```

`check` exits 0 only when the JSON matches the `lbm-live-release-trust/1`
schema, every structural invariant holds, and `all_verified` / `gate_eligible`
equal the values recomputed from the report fields. Then commit the report
(and, if valuable, the downloaded work directory) as evidence, and update the
gate status in the same change. Do not commit a report with exit status 1 or
`gate_eligible=false` as closing evidence.

### Direct CLI use

The script is a thin wrapper; the binary can be driven directly:

```sh
cargo run -q -p lbm-live-trust -- record \
  --tag v0.1.1 \
  --commit "$(git rev-parse 'v0.1.1^{commit}')" \
  --repo chy3xyz/lbm \
  --dir target/live-release-trust-work/v0.1.1 \
  --out target/live-release-trust/report.json \
  [--cosign PATH] [--gh PATH] [--json]

cargo run -q -p lbm-live-trust -- check --report path/to/report.json [--json]
```

`record --json` prints the full report to stdout in addition to writing
`--out`; `check --json` prints
`{"schema":"lbm-live-release-trust-check/1","valid":bool,"problems":[..]}`.

## Report schema `lbm-live-release-trust/1`

Top-level object (unknown fields are rejected; all fields are required):

| Field | Type | Meaning |
| --- | --- | --- |
| `schema` | string | Always `"lbm-live-release-trust/1"` |
| `tag` | string | Release tag; starts with `v` |
| `commit` | string | Tagged commit, 40 lowercase hex characters |
| `repo` | string | `OWNER/NAME` of the release repository |
| `verified_at_unix` | u64 | Unix seconds when verification was captured (`> 0` for gate eligibility) |
| `tool_versions` | object | `{"cosign": string, "gh": string}`; first line of each version output, or `"unavailable"` |
| `artifacts` | array | One record per signed file: archives sorted by name, then `sbom.cdx.json`, then `SHA256SUMS` |
| `archive_count` | usize | Number of archive files (`lbm-*.tar.gz` / `lbm-*.zip`) found in the release directory |
| `checksums_verified` | bool | `SHA256SUMS` parses cleanly and covers every archive and the SBOM with matching digests |
| `sbom_present` | bool | `sbom.cdx.json` exists as a readable file |
| `all_verified` | bool | Every check passed; recomputed by `check` |
| `failures` | array of strings | Short failure messages (tool name, file name, exit code, optional stderr excerpt; <= 200 chars each) |
| `gate_eligible` | bool | Satisfies every release-gate rule below; recomputed by `check` |

Artifact record:

| Field | Type | Meaning |
| --- | --- | --- |
| `name` | string | File name inside the release directory |
| `kind` | string | `"archive"`, `"sbom"` or `"checksums"` |
| `sha256` | string | Lowercase hex SHA-256 of the file, or `""` when missing/unreadable |
| `bundle` | string | Expected bundle name, `<name>.bundle` |
| `bundle_sha256` | string | Lowercase hex SHA-256 of the bundle, or `""` when missing/unreadable |
| `cosign_ok` | bool | `cosign verify-blob` exited 0; always equals `cosign_exit == 0` |
| `cosign_exit` | i32 | `cosign verify-blob` exit code; `-1` when not run or not spawnable |
| `attestation_ok` | bool | `gh attestation verify` exited 0; always equals `attestation_exit == 0` |
| `attestation_exit` | i32 | `gh attestation verify` exit code; `-1` when not run or not spawnable |

Structural invariants enforced by `check` (in addition to recomputing
`all_verified` and `gate_eligible`):

* `schema` is exactly `lbm-live-release-trust/1`; `tag`, `commit` and `repo`
  are valid; `tool_versions.cosign` and `tool_versions.gh` are non-empty.
* Exactly one `sbom` record named `sbom.cdx.json` and one `checksums` record
  named `SHA256SUMS`; archive records match `lbm-*.tar.gz` / `lbm-*.zip` and
  come first in strictly ascending name order; artifact names are unique.
* `bundle` is `<name>.bundle`; `sha256` and `bundle_sha256` are empty or 64
  lowercase hex characters; an artifact with an empty `sha256` has both exit
  codes `-1`; `cosign_ok` requires a non-empty `bundle_sha256`.
* `archive_count` equals the number of archive records.
* `sbom_present` equals "the `sbom` record has a digest".
* `checksums_verified=true` requires a `checksums` digest, `sbom_present=true`
  and `archive_count >= 1`.
* `all_verified` equals the recomputed value; `gate_eligible` equals the
  recomputed value.

`check` validates structure and flag consistency; it does not re-run `cosign`
or `gh`.

## Exit codes

`lbm-live-trust`:

| Command | Exit 0 | Exit 1 |
| --- | --- | --- |
| `record` | Report written and `all_verified=true` (includes the two-archive case, which is `gate_eligible=false`) | Report written but `all_verified=false`; or invalid `--tag` / `--commit` / `--repo` / `--dir` / usage (no report written); or the report could not be written |
| `check` | Report parses, matches the schema and all invariants hold (regardless of `all_verified` / `gate_eligible`) | Report unreadable, invalid JSON, schema mismatch, invariant violation, or recomputed flag mismatch |
| `--help` | Always | n/a |

`scripts/live-release-trust.sh`: exits 0 when `record` exits 0; propagates the
non-zero exit status of `record` on verification failure; exits 1 on argument
errors or missing `gh` / `cosign`. `--dry-run` always exits 0 unless arguments
are invalid.

## Gate integration rules

`lbm-release-gate` reports `stage3-live-release-trust` (see
[RELEASE-GATE.md](../security/RELEASE-GATE.md)) and reads the committed report
at `tests/live-release-trust/report.json`. The gate accepts the item only when
**all** of the following hold (equivalent to the `lbm-live-trust check`
invariants for a report produced by `record`):

1. the report parses as `lbm-live-release-trust/1` with no unknown or missing
   fields (`lbm-live-trust check --report tests/live-release-trust/report.json`
   exits 0);
2. `gate_eligible == true` and `all_verified == true`;
3. `checksums_verified == true`, `sbom_present == true`, `failures` is empty;
4. `archive_count >= 3`, and the artifact records contain at least three
   `archive` records, one `sbom` record and one `checksums` record;
5. every artifact record has `cosign_ok == true` and `attestation_ok == true`
   (with `cosign_exit == 0` and `attestation_exit == 0`);
6. `tag` starts with `v`, `commit` is 40 lowercase hex characters, `repo` is
   `OWNER/NAME`, and `verified_at_unix > 0`;
7. the stored `gate_eligible` and `all_verified` values equal the values
   recomputed from the other fields.

The gate re-parses the JSON itself and re-checks the raw fields instead of
trusting `gate_eligible` alone, so a report produced by `lbm-live-trust record`
with `gate_eligible=true` satisfies every rule above (`check` additionally
enforces the stricter `repo`, bundle and ordering invariants and rejects
unknown fields). A missing report leaves the item `Open`; a present but
malformed or below-threshold report blocks the gate instead of being ignored.
Until a real report is committed, the `Open` state for
`stage3-live-release-trust` remains accurate: offline integrity proof does not
verify certificate chains or OIDC identity. The committed evidence file, once
it exists, is `tests/live-release-trust/report.json`.

## Retention and audit notes

* **What to keep.** Commit `tests/live-release-trust/report.json` as the
  primary evidence. Keep the work directory
  (`target/live-release-trust-work/<tag>/`) or an archive of it alongside the
  release record if a reviewer needs to re-hash the exact downloaded assets;
  `target/` is git-ignored, so the work directory is never committed by
  default.
* **Reproducibility.** The report is intentionally not byte-reproducible:
  `verified_at_unix`, tool versions and exit codes depend on when and where
  it was captured. `check` validates it without re-running tools; re-running
  `record` during a later audit produces a new report rather than altering the
  committed one.
* **No secrets.** The report stores only file names, hashes, exit codes,
  version first lines, the tag, the commit, the repository and short failure
  messages. Command outputs and tokens are not embedded; the script reads no
  token itself and only `gh` consumes `GH_TOKEN` / its credential store.
* **One report per tag.** Capture against the published assets of the tag you
  intend to close; the tool cannot prove which directory it was pointed at
  beyond the hashes it recorded, so note the source (release URL, download
  date, operator) in the change that commits the report.
* **Failed captures.** A report with `all_verified=false` or
  `gate_eligible=false` should not be committed as closing evidence. Keep it
  in `target/` or attach it to an incident/issue; re-run after fixing the
  cause (for example a missing `.bundle` in the published release).
* **Never run automatically.** The capture is not part of CI, the release
  workflow or `scripts/check.sh`; it needs network access, `cosign` and an
  authenticated `gh`.

## Tests

`cargo test -p lbm-live-trust` covers:

* pure validation of tags, commits, repository names and archive names, and
  `SHA256SUMS` parsing/evaluation (cross-platform);
* report schema field names, unknown/missing field rejection, and `check`
  behavior on valid and tampered reports (cross-platform);
* CLI `--help`, argument errors and exit codes (cross-platform);
* `record` with missing tool binaries: the report is still written, the
  failure is recorded and the exit code is 1 (cross-platform);
* Unix-only (`#[cfg(unix)]`) recordings against a synthetic three-archive
  release and fake `cosign` / `gh` shell scripts: happy path with exact argv
  assertions, corrupt `SHA256SUMS`, one `cosign` failure, one `gh` attestation
  failure, missing `.bundle`, missing SBOM / `SHA256SUMS`, a two-archive
  release (`all_verified=true`, `gate_eligible=false`), unavailable tool
  versions, and invalid input rejection before any tool runs.

On Windows the pure-logic and missing-binary tests still run; the
fake-shell-script tests are compiled out.

## Limitations

* **Only as trustworthy as the host and toolchain.** The report records what
  `cosign` and `gh` on the operator's machine reported. A compromised host, a
  tampered `cosign` or `gh` binary, or a malicious `PATH` can produce a report
  full of `true` values. There is no hardware root of trust and no remote
  attestation of the capturing machine.
* **A capture, not independent proof.** `gate_eligible=true` means the
  capture passed the recorded checks on the recorded inputs at
  `verified_at_unix`. It is not a proof that the release is vulnerability-free,
  that the SBOM content is correct, or that the binaries behave as claimed.
* **Trust decisions are delegated.** `cosign verify-blob` verifies the
  Sigstore certificate chain, transparency-log inclusion and the OIDC identity
  regexp; `gh attestation verify` verifies the provenance attestation against
  the repository. This crate does not implement or independently re-check
  either cryptography; it trusts the tools' exit codes.
* **Exit codes only.** A tool that exits 0 for the wrong reason (for example
  a wrapper script) is indistinguishable from the real tool. The recorded
  version strings are informational and not pinned to a known-good release.
* **Release directory scope.** Only files matching `lbm-*.tar.gz`,
  `lbm-*.zip`, `sbom.cdx.json`, `SHA256SUMS` and their `.bundle` files are
  verified. Extra assets, signature files or checksum manifest entries beyond
  the signed files are ignored. `sbom_present` checks existence only; SBOM
  structure stays with `lbm-release-proof`.
* **No Windows-native script.** `scripts/live-release-trust.sh` is a bash
  script; on Windows run `lbm-live-trust record` directly (the crate builds
  and its cross-platform tests pass on Windows, provided `cosign.exe` and
  `gh.exe` are available).
* **Not a substitute for the offline chain or manual steps.** Keep
  `lbm-release-proof` and `docs/RELEASE.md` in the release process; this
  evidence complements them.
