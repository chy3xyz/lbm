# Key management procedure

Applies to Ed25519 keys used for SCP capsule signatures, `SignatureEnvelope`
module signatures, host-signed execution evidence and signed policy bundles
(`SignedPolicy`, P1-6 / ADR-021).
Root of trust is always the receiver's local configuration; nothing a sender
puts in a capsule or envelope changes it.

## 1. Key identity

* A key id is the `signer_id` string (e.g. `release-signer@example.org`,
  `host-01.example`). Ids are opaque UTF-8, at most 256 bytes, no NUL.
* The public key is the 32-byte Ed25519 verifying key. Distribution is out of
  band (configuration management, KMS, signed config); never accept a public
  key from the same channel as the capsule.
* Private keys are 32-byte seeds. The reference `signing_key_from_seed` helper
  exists for tests and reproducible examples. Production keys must live in a
  KMS/HSM or an equivalent signer service; the repo never stores a production
  seed. Example seeds in tests/docs (`[7u8; 32]`, `"07" * 32`) are public and
  must never be trusted.

## 2. Receiver trust store (`lbm_scp::TrustStore`)

Each entry is `TrustedKey { signer_id, key, not_before, not_after, revoked }`.
Use one signer id per role, not per key, so rotation is transparent:

| Phase | Store contents | Receiver policy |
|-------|----------------|-----------------|
| Normal | active key for `signer_id`, untimed | `ReceivePolicy { trust_store, .. }` |
| Rotation start | old key untimed or `not_after = T_end`; new key `not_before = T_start` | store + `now = Some(unix_now)` |
| Rotation end | drop the old key | store + `now` (if any key is timed) |
| Compromise | `trust_store.revoke(signer_id)` (marks all keys of the id) or drop the key | store |

Rules:

* `not_before == 0 && not_after == 0` means untimed. Any time-bounded key
  requires `ReceivePolicy::now`; without a clock the receiver fails closed with
  `SignatureOutsideValidity`.
* `revoke(signer_id)` revokes every key under that id. Per-key revocation
  means removing that entry. Revoked keys never authenticate a capsule even
  with a valid signature.
* When `trust_store` is non-empty a signature is mandatory
  (`SignatureRequired`) and `trusted_signer` is ignored. Keep `trusted_signer`
  only for single-key deployments and tests.
* Bind the receiver clock to a trusted time source; do not take it from the
  capsule. A skewed receiver clock shows up as `StaleCapsule` (too old / too
  far in the future) or `SignatureOutsideValidity`.

## 3. Capsule freshness (`FreshnessPolicy`, `ReplayWindow`)

Suggested baseline: `max_age = 300` s, `max_future = 30` s,
`require_nonce = true`, `now = unix_now`. Use the stateful entry point when
replay matters:

```rust
let mut replay = ReplayWindow::new();
let accepted = capsule.accept_with_replay(&policy, Some(&signature), &mut replay)?;
```

`ReplayWindow` retains a nonce for `max_age + max_future` seconds; a
restart clears it, so durability of the nonce cache (if the window survives
restarts) is the embedder's responsibility. `accept` alone enforces the time
window but does not detect replay.

## 4. Host-signed execution evidence

* Give each execution host its own `signer_id` and key; never reuse the
  release signing key.
* Sign with `SignedEvidence::sign(key, signer_id, &evidence)`; store the
  binary (`encode()`) or its hex alongside the evidence JSON.
* Verify with the host's public key from the receiver's own store:
  `signed.verify(&verifying_key, &evidence)` checks the signature over
  `"LBM-EVIDENCE-SIGNATURE-V0.1" || evidence_digest` and that the digest still
  matches every evidence field. It returns `false` for any field change, a
  different key, or a malformed digest string.
* CLI: `lbm run <module> ... --evidence-key <64-hex-seed>
  [--evidence-signer host-01.example]` prints `evidence_digest`,
  `evidence_signer` and `evidence_signature` (128 hex). Passing a seed on the
  command line is for testing and single-host tooling; production hosts sign
  in process through a KMS-backed signer.

## 5. Policy bundle keys (`lbm_scp::SignedPolicy`)

* Give policy signing its own `signer_id` and key, separate from capsule and
  evidence signers, so a compromised distribution key has a bounded blast
  radius. Procedure and CLI: `docs/operations/POLICY.md`.
* A bundle signs `"LBM-POLICY-SIGNATURE-V0.1" || policy_hash`; decode also
  recomputes `policy_hash` from the policy fields and rejects a stale embedded
  hash (`PolicyHashMismatch`).
* Verify in process with `SignedPolicy::verify(&VerifyingKey)` or, for
  rotation/revocation, `signed.verify_in_store(&TrustStore, now)`. The trust
  store rules are identical to capsule signatures: several active keys per
  `signer_id` overlap, time-bounded keys fail closed without `now`, and
  `revoke(signer_id)` rejects every key of that id.
* CLI: `lbm policy sign <out.policy> --key <seed> [--signer <id>]`,
  `lbm policy inspect <out.policy>`, `lbm policy verify <out.policy> --key
  <pubkey> | --hash <policy_hash>`, `lbm policy hash [policy options]`.
  Policy-taking commands accept `--policy-bundle <file>` together with
  `--policy-key` or `--policy-hash`; at least one authenticator is mandatory.
* Rotation uses the same checklist below; receivers either update the trusted
  key/pin or continue to verify the old bundle until its pin is replaced.
  A signature proves distribution origin only — never module safety.

## 6. Rotation checklist

1. Generate the new key in the KMS; publish the public key to receivers with
   `not_before = T_start`; keep the old key with `not_after = T_end > T_start`.
2. Receivers deploy the store update and start supplying `now`.
3. Signers switch to the new key after `T_start`; monitors confirm capsules
   verify under both keys in the overlap.
4. After `T_end` and a grace period (at least `max_age`), drop the old key.
5. Record the retired key id and date in the operational log.

## 7. Incident runbook (suspected key compromise)

1. Receivers: `TrustStore::revoke(signer_id)` (or remove the key) and redeploy
   the store; reject affected capsules with `SignerRevoked`.
2. Signers: stop signing with the id; issue a new key under a new or the same
   signer id once receivers are updated.
3. Re-validate anything accepted under the compromised key by corroborating
   against a trusted point: re-accept capsules with a clean store, re-verify
   modules (the capsule signature never proved safety), and re-run signed
   evidence against the host's log.
4. Rotate policy bundles and trust-store configs that reference the key.

## 8. What LBM does not provide

No certificate authority, no PKI validation chain, no CRL/OCSP distribution,
no hardware attestation and no external timestamping. Those are deployment
concerns layered on top of the local trust store.
