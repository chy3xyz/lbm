# Host policy operations: signing, distribution, pinning and incidents

Status: implemented (P1-6, ADR-021). Code: `crates/lbm-scp/src/lib.rs`
(`SignedPolicy`, `TrustStore::verify_signed_policy`), `crates/lbm-cli/src/main.rs`
(`lbm policy ...`, `--policy-bundle`). Tests: `tests/suite/tests/policy.rs`,
`crates/lbm-cli/tests/cli.rs`. Key lifecycle: `docs/operations/KEY-MANAGEMENT.md`.

## 1. What a policy is

A host policy (`lbm_verifier::VerifyPolicy`) is the verifier's decision
predicate: allowed effect bits, allowed capability grants, and ceilings on the
module's declared fuel and memory. Its identity is the canonical hash
`VerifyPolicy::hash() = SHA-256` over the `LBM-POLICY-V0.1` material
(`docs/specification/EVIDENCE-0.1.md` §1). Every `VerificationReport`,
`VerifiedModule`, registry record and execution evidence is bound to that
`policy_hash`.

Nothing in a module, capsule or signed policy bundle changes the receiver's
policy. A signature on a bundle proves **who distributed these bytes** and that
the embedded hash still matches the policy contents; the receiver's own
verifier is still the only source of a `VerifiedModule`.

## 2. Signed policy bundles (`SignedPolicy`)

A bundle carries one policy plus a detached Ed25519 signature:

* Magic `LBMPOL01`, wire version `1`, algorithm `1` (Ed25519), reserved `0`.
* Fields: `allowed_effects` (u64 bitset), `max_fuel`, `max_memory`,
  `policy_hash[32]`, capability grants sorted by all grant fields in
  declaration order (`capability_id`, `resource_id`, `operation`, `scope`,
  `quota`, `expiry`, `delegation_policy`, `revocation_id`), `signer_id`, and a
  64-byte signature. Each string is at most 256 bytes (no NUL); at most 1024
  grants.
* Signature payload: `"LBM-POLICY-SIGNATURE-V0.1" || policy_hash[32]`.
* `decode` fails closed on bad magic, unknown version/algorithm, non-zero
  reserved bits, unknown effect bits, non-canonical grant order, trailing
  bytes, and — critically — when the embedded `policy_hash` differs from the
  hash recomputed from the decoded policy (`ScpError::PolicyHashMismatch`).
  `encode` refuses to emit a bundle whose embedded hash is stale.
* `SignedPolicy::verify(&VerifyingKey) -> bool`,
  `verify_key_bytes(&[u8; 32]) -> bool` and
  `verify_in_store(&TrustStore, now) -> Result<(), ScpError>` (rotation
  overlap, validity windows failing closed without a clock, revocation — the
  same rules as capsule signatures).

Grant order is normalised by the encoder, so the same policy always encodes to
the same bundle bytes (Ed25519 signing is deterministic). Strings in grants are
additional capability data for the host; the verifier still matches them against
the module's CAP table under the receiver's policy.

## 3. CLI surface

| Command | Purpose |
|---------|---------|
| `lbm policy hash [policy options] [--json]` | Print `policy_hash`, effect bits/names, ceilings and grants for a policy built from flags. |
| `lbm policy sign <out.policy> [policy options] --key <64-hex-seed> [--signer <id>] [--json]` | Build and sign a bundle. Default signer id `local.example`. JSON output includes `verifying_key` (64 hex) for distribution. |
| `lbm policy inspect <out.policy> [--json]` | Decode a bundle, print its hash, signer, algorithm, signature and policy. Decode checks the embedded hash but does not verify the signature (no key is supplied). |
| `lbm policy verify <out.policy> [--key <64-hex-pubkey>] [--hash <64-hex>] [--signer <id>] [--json]` | Verify the signature under a key and/or pin the policy hash; optionally require the signer id. At least one of `--key`/`--hash` is mandatory. Exit 1 on any failed check. |
| any policy-taking command (`verify`, `run`, `prove`, `wasm`, `inspect`, `registry add\|instantiate`) with `--policy-bundle <file> [--policy-key <64-hex>] [--policy-hash <64-hex>] [--policy-signer <id>]` | Load the policy from a bundle instead of individual policy flags. At least one of `--policy-key`/`--policy-hash` is required; combining a bundle with individual policy flags is a usage error (exit 2). |

Passing a seed on the command line is for tests and single-operator tooling.
Production signers sign in process through a KMS/HSM-backed signer; the repo
never stores a production seed. Example seeds in tests/docs are public.

## 4. Distribution and pinning procedure

Two receiver postures, both fail closed:

1. **Signer-authenticated distribution.** The receiver configures the policy
   signer's public key (`--policy-key`, or a `TrustStore` through
   `SignedPolicy::verify_in_store`). Bundles are fetched from any channel; a
   bundle from another key or with a modified policy is rejected.
2. **Hash pinning.** The receiver stores the expected `policy_hash` in its
   deployment configuration (`--policy-hash`). The bundle may travel over an
   untrusted channel; any policy other than the pinned one is rejected.
   Pinning alone does not authenticate the sender, so rotate the pin through
   configuration management, not by accepting a bundle's own hash.

Recommended rollout:

1. Author the policy in version control as CLI flags (or a builder in Rust);
   run `lbm policy hash` and record the hash in the change request.
2. Sign the bundle with the policy signer key under its `signer_id`; publish
   the bundle and its `policy_hash` together. Never fetch the public key from
   the same channel as the bundle.
3. Receivers add the key or pin the hash, deploy, then run `lbm policy verify`
   and compare the reported hash with the approved change.
4. Roll out to a canary receiver first; confirm execution evidence reports the
   new `policy_hash`, then to the fleet. Old bundles can remain published: a
   receiver only accepts the policy hash it trusts, so rollback is a receiver
   config change back to the previous pin/key, not a re-issue.
5. Keep at most one policy signer key active per role; rotate per
   `docs/operations/KEY-MANAGEMENT.md` §5–6.

## 5. Incident runbook (policy incidents)

**Suspected compromised policy signer key**

1. Receivers: remove or revoke the key (`TrustStore::revoke(signer_id)`), or
   swap the pinned hash; redeploy configuration. Bundles signed with the
   revoked key fail with `SignerRevoked`/`UnknownSigner`, pinned bundles with
   the old hash fail pin verification.
2. Signers: stop using the id; mint a new key and publish its public key to
   receivers out of band; re-sign the intended policies under the new key.
3. Audit anything verified or executed under a policy distributed after the
   suspected compromise: compare registry records and execution evidence
   `policy_hash` values against the approved change log. Capsule signatures
   never proved policy correctness; re-verify affected modules under the
   approved policy.

**Mistaken policy distribution (too permissive or too strict)**

1. Stop distribution and identify every receiver holding the bundle (config
   management, `lbm policy inspect` on deployed files, registry records).
2. Restore the intended policy: re-deploy the previous approved bundle or
   sign the corrected policy under the same signer workflow. Do not edit a
   bundle in place — any edit breaks `policy_hash` and fails decode with
   `PolicyHashMismatch`.
3. Re-verify modules that were accepted under the mistaken policy: a
   `VerifiedModule` is bound to its policy hash, so the runtime rejects it
   under the corrected policy until verified again. Rotate any capabilities
   that were over-granted and revoke grants via the host revocation oracle.

**Unexplained policy hash drift**

1. Run `lbm policy inspect` on the deployed bundle and compare `policy_hash`
   with the registry/evidence records and the approved change log.
2. Check grant ordering/duplicate grants in the policy source: hash material
   sorts grant lines, so semantically identical grant sets have the same hash,
   but any field change (including `quota`, `expiry`, `revocation_id`) changes
   it.
3. If the hash does not match any approved policy, treat it as an incident:
   reject the bundle, pin the approved hash, and preserve the artifact for
   review.

## 6. What signatures do not provide

No certificate authority, PKI chain, transparency log or timestamping; no
automatic key distribution; no policy conflict resolution between multiple
policies; and no bypass of the verifier or capability host. A signed policy is
only a deterministic, attributable encoding of the receiver's own choice.
