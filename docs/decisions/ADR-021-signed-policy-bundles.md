# ADR-021: Signed policy bundles and policy operations (P1-6)

Status: accepted (P1-6)

## Context

`VerifyPolicy` values were plain Rust structs with a canonical `policy_hash`;
there was no way to distribute a policy with attributable integrity, no
documented pinning/rotation workflow, and no CLI surface to compute or inspect
policy hashes beyond the hash embedded in verification output. Operators
needed an offline-verifiable artifact plus an incident runbook before teams
could manage policies across hosts.

## Decision

1. **`SignedPolicy` in `lbm-scp`.** A policy bundle carries `VerifyPolicy`,
   its `policy_hash`, an Ed25519 signature, signer id and algorithm. The
   signature covers `"LBM-POLICY-SIGNATURE-V0.1" || policy_hash[32]`. The
   binary wire format (magic `LBMPOL01`, version 1, reserved bits, fixed fields,
   canonically sorted capability grants with bounded string lengths, signer id,
   signature) is deterministic: the same policy and key produce the same bytes.
   `decode` fails closed on structural errors, non-canonical grant order,
   unknown effect bits, trailing bytes, and on `PolicyHashMismatch` when the
   embedded hash differs from the decoded policy; `encode` refuses a stale
   hash. `TrustStore` verification is shared with capsule signatures so
   rotation overlap, validity windows (fail closed without a clock) and
   revocation apply unchanged.
2. **Trust boundary unchanged.** A valid bundle signature proves distribution
   origin and policy integrity; it never proves module safety and never bypasses
   the receiver's verifier, capability host or trust store. Receivers still
   authenticate the bundle via a trusted key (`--policy-key`,
   `SignedPolicy::verify_in_store`) or pin the expected policy hash
   (`--policy-hash`); at least one is mandatory.
3. **CLI.** `lbm policy hash|sign|inspect|verify` exposes hash computation,
   deterministic bundle creation (`--key <64-hex-seed>` + optional
   `--signer`), inspection, and verification with `--key`, `--hash` and
   `--signer`. Policy-taking commands (`verify`, `run`, `prove`, `wasm`,
   `inspect`, `registry add|instantiate`) accept `--policy-bundle <file>` with
   `--policy-key`/`--policy-hash`/`--policy-signer`; mixing a bundle with
   individual policy flags is a usage error. All commands keep the
   `lbm-cli/1` JSON envelope.
4. **Operations documentation.** `docs/operations/POLICY.md` documents the
   model, wire format, CLI, distribution/pinning procedure, rotation and
   incident runbooks; `docs/operations/KEY-MANAGEMENT.md` gains a policy-key
   section; `docs/guide/observability.md` lists the new JSON data fields.
5. **Dependency direction.** `lbm-scp` already depended on `lbm-verifier`; it
   now also depends on the workspace-internal `lbm-ir` crate to construct
   decoded `CapabilityGrant`s. No third-party dependency was added.

## Consequences

* Policy identities remain `VerifyPolicy::hash()`; existing reports, registry
  records and execution evidence bindings are unchanged. The bundle is an
  additive distribution artifact (no module format, capsule or schema change).
* `ScpError` gains a `PolicyHashMismatch` variant; exhaustive matches outside
  the workspace must handle it (0.x additive change, documented in
  `CHANGELOG.md`).
* Writing a bundle requires a signing seed (CLI) or `SigningKey` (library);
  production keys remain KMS/HSM-managed per `docs/operations/KEY-MANAGEMENT.md`.
* Test surface grows by 5 suite tests (`tests/suite/tests/policy.rs`) and one
  CLI test covering sign/inspect/verify/pin/bundle loading, tamper rejection
  and usage errors.

## Alternatives

* *Sign the full wire bytes instead of `policy_hash`.* Rejected: hashing the
  canonical policy material is already the identity used everywhere else, and
  binds the signature to the semantic policy rather than an encoding detail.
* *Accept an unauthenticated `--policy-bundle` as convenience packaging.*
  Rejected: it invites operators to treat distribution as trust. Requiring a
  key or hash pin keeps the trust boundary explicit.
* *Put policy bundles in `lbm-evidence`.* Rejected: the trust store and
  Ed25519 signature envelope machinery live in `lbm-scp`, and reusing
  `TrustStore` avoids duplicating rotation/revocation logic.
