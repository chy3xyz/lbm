# Release integrity proof

`docs/RELEASE.md` documents a keyless Sigstore release: archives, a CycloneDX
SBOM and `SHA256SUMS`, each signed into a `.bundle`, plus build-provenance
attestations. The verification section there is a list of manual commands and
had no automated, testable integrity chain. `lbm-release-proof` adds that
chain as one reproducible campaign.

> Boundary first: this is **offline structural verification**, not trust. It
> checks the checksum chain, SBOM structure and bundle-to-artifact digest
> binding. It does **not** verify the Sigstore certificate chain, the
> transparency-log entry or the OIDC identity, and it does **not close**
> ADR-020 (external review) or ADR-023 (72-hour fuzz). Before trusting a real
> release you must still run `cosign verify-blob` and `gh attestation verify`
> as described in `docs/RELEASE.md`.

## Run it

```sh
cargo run -p lbm-release-proof -- --campaign --out target/release-proof
```

Expected summary:

```text
release-proof campaign: pass=true cases=14 baseline_accepted=true rejected=13
```

The clean baseline is accepted; all 13 tampered releases are rejected with a
specific diagnostic. Exit status is nonzero if any case misbehaves. The
committed evidence is `tests/release-proof/report.json`; the three CI tests in
`tests/suite/tests/release_proof.rs` re-run the campaign, check that the
committed report is byte-for-byte reproducible, and verify an empty directory
is rejected.

## What is verified

| Link | Check | Failure codes |
| --- | --- | --- |
| File presence | Every expected signed file exists | `missing_file` |
| `SHA256SUMS` syntax | 64 hex digits, safe relative names, no duplicates or extra entries | `checksum_format`, `checksum_path_traversal`, `checksum_duplicate`, `checksum_extra`, `checksum_missing_entry` |
| Checksum chain | Every listed file's SHA-256 is recomputed | `checksum_mismatch` |
| SBOM structure | CycloneDX 1.5, unique `bom-ref`s, all dependency refs resolvable | `sbom_invalid_json`, `sbom_schema`, `sbom_duplicate_ref`, `sbom_dangling_ref`, `sbom_component_field` |
| Bundle presence | Every signed file has a `.bundle` | `bundle_missing` |
| Bundle binding | Sigstore media type, `messageSignature` digest decoded from base64 and matched to the artifact bytes | `bundle_invalid_json`, `bundle_schema`, `bundle_media_type`, `bundle_digest_mismatch` |

The verifier runs all checks even after a failure, so one report shows every
broken link. Paths in `SHA256SUMS` are rejected if they contain `/`, `\`, or
are `..`, which prevents a crafted manifest from reading outside the release
directory.

## Tamper campaign

| Case | Mutation | Required diagnostic |
| --- | --- | --- |
| `baseline-clean` | none | accepted |
| `archive-byte-flip` | flip one byte in an archive | `checksum_mismatch` |
| `checksum-hex-flip` | alter one checksum hex digit | `checksum_mismatch` |
| `checksum-missing-entry` | remove a checksum line | `checksum_missing_entry` |
| `checksum-path-traversal` | point an entry at `../outside.json` | `checksum_path_traversal` |
| `checksum-duplicate-entry` | duplicate a line | `checksum_duplicate` |
| `checksum-malformed-line` | write a malformed line | `checksum_format` |
| `sbom-format-tamper` | change specVersion, then re-sign | `sbom_schema` |
| `sbom-dangling-ref` | reference an unknown component, then re-sign | `sbom_dangling_ref` |
| `bundle-missing` | delete one bundle | `bundle_missing` |
| `bundle-digest-tamper` | change a bundle digest only | `bundle_digest_mismatch` |
| `bundle-invalid-json` | replace a bundle with garbage | `bundle_invalid_json` |
| `bundle-schema-tamper` | remove `messageSignature` | `bundle_schema` |
| `signed-file-missing` | delete an archive entirely | `missing_file` |

The SBOM cases re-sign the release after mutation so that only the SBOM
structure fails — otherwise the checksum mismatch would mask the real
finding. Some checksum cases additionally report `bundle_digest_mismatch`,
because mutating `SHA256SUMS` also breaks its own bundle binding; that is
defense in depth, not a false positive.

## Verify a real release directory

```sh
lbm-release-proof --verify /path/to/release \
  --tag v0.1.1 \
  --archive lbm-v0.1.1-x86_64-unknown-linux-gnu.tar.gz \
  --archive lbm-v0.1.1-x86_64-pc-windows-msvc.zip
```

The directory must contain the archives, `sbom.cdx.json`, `SHA256SUMS` and a
`.bundle` for each of those files, exactly as produced by
`.github/workflows/release.yml`. Add `--out DIR` to write `verification.json`.
A zero exit status means the offline integrity chain is intact — **not** that
the release is cryptographically trusted.

## Triage

1. A clean baseline that is rejected means the verifier or the fixture
   generator is wrong. Reproduce with the command above and inspect
   `verification.json`.
2. A tamper case that is accepted is a security finding: the corresponding
   link is not fail-closed. Do not update the committed report until the
   verifier is fixed.
3. Refresh `tests/release-proof/report.json` only after understanding the
   change, and record the reason in `CHANGELOG.md`.

## What remains open

* `cosign verify-blob` against the real Sigstore transparency log and the
  expected OIDC identity; `gh attestation verify` for build provenance.
* The first end-to-end tag-driven release run — the workflow is still only
  locally validated for the commands it invokes.
* Stage 3 shadow/canary SLOs (false-positive rate, evidence completeness under
  real load), the 72-hour fuzz campaign, and the external security review.

See also [RELEASE.md](../RELEASE.md) and
[production-validation.md](../guide/production-validation.md) §2.
