# SCP 0.1 — Semantic Capsule Protocol

Status: implemented by `lbm-scp` (tests in `tests/suite/tests/scp.rs` and
`tests/suite/tests/trust.rs`). Wire version 2 (ADR-012); version 1 capsules
still decode.

SCP is the exchange container for modules between agents and runtimes. A
**capsule** is a deterministic byte container carrying:

* named canonical LBM modules (each with declared `module_id`, version and
  `ModuleHash`),
* capability **requests** — what the sender would like to be allowed, never a
  grant,
* opaque **evidence references** — what the sender claims to have, never
  accepted as proof.

## 1. Wire format

All integers are little-endian. Canonical order is enforced on decode.

```text
Header (60 bytes in version 2)
  0..8   magic "LBMSCP01"
  8..10  version u16 = 2
  10..12 flags u16 = 0
  12..16 module_count u32
  16..20 request_count u32
  20..24 evidence_count u32
  24..28 reserved u32 = 0
  28..36 body_len u64
  36..44 issued_at u64   (0 = not stated)
  44..60 nonce [16]      (all zero = not stated)

Version 1 capsules use the same header without bytes 36..60 (36-byte
header). They decode with no issue time and no nonce; encoding always emits
version 2, so re-encoding upgrades deterministically.

ModuleEntry   sorted by (module_id, version, module_hash), strictly ascending
  name_len u16 | module_id_len u16 | major u16 | minor u16 | patch u16 |
  reserved u16 = 0 | module_hash [32] | module_len u32 |
  name utf8 | module_id utf8 | canonical module bytes

CapabilityRequestEntry   sorted by (operation, resource_id, scope, capability_id)
  capability_id_len u16 | resource_id_len u16 | operation_len u16 |
  scope_len u16 | justification_len u32 |
  capability_id utf8 | resource_id utf8 | operation utf8 | scope utf8 |
  justification utf8

EvidenceRefEntry   sorted by (kind, digest), strictly ascending
  kind u16 | signer_len u16 | reserved u32 = 0 | digest [32] |
  payload_len u32 | signer utf8 | payload bytes
```

`EvidenceKind`: `1 VerificationCertificate`, `2 ExecutionAttestation`,
`3 FormalProof`, `4 TestAttestation`.

`capsule_id = SHA-256("LBM-SCP-CAPSULE-V0.1" || canonical capsule bytes)`. The
id is not stored inside the capsule (no self-reference), exactly like
`ModuleHash`.

Limits: `MAX_MODULES = MAX_REQUESTS = MAX_EVIDENCE = 64`, `MAX_NAME_LEN = 256`,
`MAX_FIELD_LEN = 4096`, `MAX_MODULE_BYTES = 8 MiB`, `MAX_CAPSULE_BYTES = 16 MiB`.

## 2. Signatures

Detached Ed25519 signature envelope, separate from capsule bytes:

```text
"SCPS" | algorithm u16 (=1 Ed25519) | signer_len u16 | capsule_id [32] |
signature [64] | signer_id utf8
```

Signature content: `"LBM-SCP-SIGNATURE-V0.1" || capsule_id`. A signature proves
origin and integrity of the exact capsule bytes; it is **not** a safety
verdict.

### Trust store (ADR-012)

`TrustStore` holds `TrustedKey { signer_id, key, not_before, not_after, revoked }`
entries. Several keys may share a signer id (rotation overlap); `not_before`
and `not_after` are Unix seconds and both `0` means untimed; a timed key
requires `ReceivePolicy::now` and fails closed (`SignatureOutsideValidity`)
without it. `TrustStore::verify` classifies failures as `UnknownSigner`,
`SignerRevoked`, `SignatureOutsideValidity` or `InvalidSignature`. Revocation
is receiver-local (`TrustStore::revoke`).

### Freshness (ADR-012)

`FreshnessPolicy { now, max_age, max_future, require_nonce }` is receiver
policy: the capsule must state `issued_at` with
`issued_at + max_age >= now` and `issued_at <= now + max_future`; a required
nonce must be non-zero. Violations are `StaleCapsule`. Replay is checked only
by `Capsule::accept_with_replay(policy, signature, &mut ReplayWindow)`, which
records the nonce and returns `ReplayDetected` for a second acceptance within
`max_age + max_future` seconds. Freshness only rejects the envelope earlier;
it never changes module verification.

## 3. Receiver acceptance

`Capsule::decode` validates structure, strict canonical ordering, limits and
per-module content hashes only; it never executes or verifies modules.

`Capsule::accept(&ReceivePolicy, Option<&CapsuleSignature>)`:

1. Re-encodes canonically and derives the capsule id.
2. Applies `freshness`, when configured, and the replay window when
   `accept_with_replay` is used (`StaleCapsule`, `ReplayDetected`).
3. Applies the signature mechanism:
   * `trust_store` non-empty (takes precedence over `trusted_signer`) →
     signature required (`SignatureRequired`) and verified by
     `TrustStore::verify` (`UnknownSigner`, `SignerRevoked`,
     `SignatureOutsideValidity`, `InvalidSignature`);
   * otherwise `trusted_signer` configured → same single-key behaviour as
     before (`SignatureRequired` / `InvalidSignature`);
   * neither configured and signature present → only consistency of the bound
     capsule id is checked, `signature_checked()` stays `false`.
4. For each module: re-parses the bytes with the receiver's parser,
   re-canonicalizes them, requires the wire bytes to already be canonical,
   checks declared metadata (`module_id`, version, `ModuleHash`) against the
   bytes (`InvalidMetadata` / `InvalidModule`), and runs the receiver's
   verifier under `policy.verify`. Any rejection returns
   `VerificationFailed { name, diagnostics }`.
5. Checks the union of declared effects is allowed by the receiver's policy.
6. Rejects capability requests naming operations outside `MVP_OPERATIONS`
   (`InvalidRequest`); valid requests stay requests on the accepted capsule.

Result: `AcceptedCapsule` exposes `capsule_id()`, `signature_checked()`,
`verified` modules, `capability_requests()`, `evidence_refs()`,
`aggregate_effects()`. Evidence references never influence the verdict.

## 4. Composition

`AcceptedCapsule::compose(names, policy, signature)` builds a **new** capsule
from a non-empty subset of accepted modules and calls `accept` from scratch:
it gets a new `capsule_id`, all modules and aggregate constraints are
re-verified under the supplied policy, and any signature over the old capsule
does not transfer (`InvalidSignature`). Empty names → `EmptyComposition`;
unknown names → `UnknownModule`.

## 5. Error vocabulary

`ScpError`: `Malformed`, `UnsupportedVersion`, `LimitExceeded`, `NonCanonical`,
`DuplicateName`, `InvalidMetadata`, `ModuleHashMismatch`, `InvalidModule`,
`VerificationFailed`, `InvalidRequest`, `SignatureRequired`,
`InvalidSignature`, `UnknownModule`, `EmptyComposition`, `UnknownSigner`,
`SignerRevoked`, `SignatureOutsideValidity`, `StaleCapsule`, `ReplayDetected`.
