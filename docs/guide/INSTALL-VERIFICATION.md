# Offline install verification (production exit criterion 6)

Production exit criterion 6 in `docs/ROADMAP-production.md` requires that
installation from a **published artifact** — not `cargo run` — works on all
supported platforms, and that the CLI reports its version and module format.
This is the one exit criterion that cannot be fully closed without running a
tagged release on Linux, macOS and Windows. `lbm-install-check` closes the
**offline, single-platform** part of it so the artifact path is exercised and
regression-tested before a release is tagged.

## What it verifies

Given a release binary built with `cargo build --release -p lbm-cli --bin lbm`,
the checker:

1. **stages** the binary with `LICENSE`, `README.md` and `SECURITY.md` into a
   directory with the same contents as the CI `.tar.gz` / `.zip`;
2. **unpacks** it into a fresh install directory and runs the binary from
   there (never the in-tree binary);
3. runs `version --json`, `plan build`, `verify --json` and `run --json` against
   the unpacked binary, asserting each returns a valid `lbm-cli/1` envelope;
4. checks that `format_version` equals the crate's `SPEC_VERSION` and
   `abi_version` equals `ABI_VERSION`, so a binary built from mismatched
   sources is rejected;
5. records the staged binary's SHA-256 and writes one `lbm-install-check/1`
   report to `tests/install-check/report.json`.

Running `build → verify → run` with a real example plan proves the unpacked
binary is functional, not just that it starts.

## Running it

```sh
# Build the release binary first (the checker never builds it for you)
cargo build --release -p lbm-cli --bin lbm

# Stage, unpack and smoke-test; write the committed snapshot
cargo run -p lbm-install-check -- --root . --out tests/install-check

# Machine-readable report
cargo run -p lbm-install-check -- --root . --json
```

On Windows the default binary is `target/release/lbm.exe`; override with
`--binary`. Two suite tests assert the committed report is evidence-honest and
that the version envelope shape is stable; CI runs the checker against a
freshly built release binary on every supported platform.

## Honest boundaries

This is **offline verification of a locally built release binary on one
platform**. It does not:

* download or verify a *published* GitHub Release artifact;
* cover all three CI targets in a single run (each platform runs its own check);
* verify Sigstore certificate chains, transparency-log entries or OIDC identity
  — `cosign verify-blob` and `gh attestation verify` remain required;
* prove the full `cargo install` / Homebrew / container paths from deferred
  P2-3 (those installers do not exist yet).

CI closes the multi-platform half by running the checker on Linux, macOS and
Windows in the release workflow. The full criterion is met only when a tagged
release has been published and those CI checks are green. See
[RELEASE.md](../RELEASE.md) for the publication and verification steps and
[ROADMAP-production.md](../ROADMAP-production.md) for the exit criteria.
