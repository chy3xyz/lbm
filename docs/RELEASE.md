# Release runbook

Releases are cut from a tag `vX.Y.Z` and produced by
`.github/workflows/release.yml`. No long-lived signing key exists: artifacts
are signed keyless with Sigstore (OIDC from GitHub Actions) and attested with
GitHub build provenance.

## What the pipeline does

1. **build** (matrix: `ubuntu-latest` → `x86_64-unknown-linux-gnu`,
   `macos-latest` → `aarch64-apple-darwin`, `windows-latest` →
   `x86_64-pc-windows-msvc`): `cargo test --workspace --locked`, then
   `cargo build --release --locked -p lbm-cli --bin lbm`, a `--version` smoke
   check, and upload of the binary.
2. **publish** (ubuntu):
   * packages each binary as `lbm-<tag>-<target>.tar.gz` (zip on Windows)
     together with `LICENSE`, `README.md` and `SECURITY.md`;
   * generates `sbom.cdx.json` (`python3 scripts/sbom.py --check`);
   * writes `SHA256SUMS` over the archives and the SBOM;
   * signs every archive, `sbom.cdx.json` and `SHA256SUMS` with
     `cosign sign-blob --yes --bundle <file>.bundle <file>`;
   * creates build provenance attestations for the archives, SBOM and
     checksums (`actions/attest-build-provenance`);
   * publishes a GitHub Release with `--generate-notes` and all assets
     (including `.bundle` files).

## Cutting a release

1. Ensure `main` is green: all six CI `check` matrix jobs, `docs`, `bench`,
   `fuzz`, `fuzz-targets` and `security` (audit, deny, SBOM).
2. Update versions if needed (`Cargo.toml` workspace version, following
   `docs/SEMVER.md`), move `CHANGELOG.md` `Unreleased` entries under the new
   `## [X.Y.Z] - YYYY-MM-DD` heading and open a fresh `Unreleased` section, and
   run the local gate:
   ```sh
   ./scripts/check.sh
   RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps
   cargo audit
   cargo deny check
   python3 scripts/sbom.py --check > /dev/null
   ```
3. Tag and push:
   ```sh
   git tag -s v0.1.1 -m "LBM 0.1.1"
   git push origin v0.1.1
   ```
4. Watch the `release` workflow; confirm the GitHub Release lists all archives,
   `SHA256SUMS`, `sbom.cdx.json` and one `.bundle` per signed file.

## Verifying a downloaded artifact

The offline, automatable part of this chain (checksum syntax and recomputation,
SBOM structure, and bundle-to-artifact digest binding) is covered by
[RELEASE-PROOF.md](security/RELEASE-PROOF.md). It includes a tamper campaign
that rejects a modified checksum, SBOM or bundle. The steps below remain
required because they verify the Sigstore certificate chain, transparency log,
OIDC identity and build provenance, which offline checks cannot establish.

```sh
# 1. checksums
sha256sum -c SHA256SUMS

# 2. keyless signature (replace <owner>/<repo> and the file)
cosign verify-blob \
  --bundle lbm-v0.1.1-x86_64-unknown-linux-gnu.tar.gz.bundle \
  --certificate-identity-regexp 'https://github.com/<owner>/<repo>/.github/workflows/release.yml@.*' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  lbm-v0.1.1-x86_64-unknown-linux-gnu.tar.gz

# 3. build provenance attestation (GitHub CLI)
gh attestation verify lbm-v0.1.1-x86_64-unknown-linux-gnu.tar.gz --repo <owner>/<repo>

# 4. inspect the SBOM
python3 -m json.tool sbom.cdx.json | head
```

### Capturing live release-trust evidence

`scripts/live-release-trust.sh` automates steps 2 and 3 for every signed asset
of a published release and writes a machine-readable
`lbm-live-release-trust/1` report for the release gate:

```sh
./scripts/live-release-trust.sh \
  --tag vX.Y.Z \
  --commit "$(git rev-parse vX.Y.Z^{commit})" \
  --repo <owner>/<repo> \
  --out tests/live-release-trust
```

It requires `cosign` and an authenticated `gh`; `--dry-run` prints the
commands without touching the network. The script downloads the release assets
with `gh release download`, then `lbm-live-trust record` checks `SHA256SUMS`,
runs `cosign verify-blob` (workflow identity regexp + GitHub OIDC issuer) and
`gh attestation verify` for every archive, `sbom.cdx.json` and `SHA256SUMS`,
and exits non-zero unless every artifact verifies. The report is evidence
capture of the official tools' verdicts, not an independent cryptographic
implementation; see [LIVE-RELEASE-TRUST.md](guide/LIVE-RELEASE-TRUST.md).

## Rollback and advisory handling

* A broken or vulnerable release is **not** silently replaced: publish a new
  patch tag, mark the old GitHub Release as pre-release/edited with a warning,
  and open a GitHub Security Advisory when the issue is security-relevant.
* Yanking a crate version or rotating anything is not applicable today: no
  crate is published to crates.io and no signing key is stored in the
  repository. If crates.io publishing is added later, use trusted publishing
  (OIDC) rather than a long-lived token.
* Dependency advisory response procedure is in `SECURITY.md` and ADR-011:
  upgrade when a fixed release exists; otherwise record a reasoned risk
  acceptance in `deny.toml` with an expiry review. The current tree has no
  advisory ignore.

## Known gaps before the first public release

* The CI matrix, `fuzz-targets` job and this release workflow have only been
  validated locally for the commands they invoke; the first tag run is their
  first end-to-end GitHub run.
* `ROADMAP-production.md` exit criteria still require a clean 72-hour
  coverage-guided fuzz campaign and the external review (P0-7).
* No tagged release has been verified with `cosign`/`gh` in this snapshot;
  `tests/live-release-trust/report.json` does not exist and `lbm-live-trust`
  has only been exercised against fake tools in tests.
