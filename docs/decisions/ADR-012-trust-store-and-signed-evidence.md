# ADR-012: Trust store, capsule freshness and host-signed execution evidence

Status: accepted (P0-5)

## Context

P0-5 named three gaps in the trust layer around the TCB:

* SCP accepted one `trusted_signer` key with no key id rotation, validity
  window or revocation path, so rotating a signer key meant a flag day and a
  leaked key could not be withdrawn.
* A capsule carried no issue time or nonce, so a receiver could not express
  "accept only capsules issued in the last N seconds, once".
* `ExecutionEvidence` was an unsigned record: a host handing an evidence JSON
  to an auditor had no cryptographic statement that the host produced it.

These are envelope and policy concerns, not language semantics: module bytes,
`ModuleHash`, the verifier, the interpreter and the pinned fixtures do not
change.

## Decision

### 1. Multi-key `TrustStore` (SCP)

* `TrustedKey { signer_id, key, not_before, not_after, revoked }`. Both
  window bounds `0` = untimed; otherwise Unix seconds. Several keys may share
  a `signer_id` (rotation overlap): a signature verifies if **any** non-revoked,
  time-valid key for that signer id accepts it.
* `TrustStore::verify(signature, capsule_bytes, now: Option<u64>)`:
  * no key for the signer id → `UnknownSigner`;
  * every key revoked → `SignerRevoked`;
  * a time-bounded key with no receiver clock → fail closed
    (`SignatureOutsideValidity`), never "assume valid";
  * no key inside its window → `SignatureOutsideValidity`;
  * eligible keys exist but none verifies the signature → `InvalidSignature`.
* `ReceivePolicy` gains `trust_store: TrustStore`, `now: Option<u64>` and
  `freshness: Option<FreshnessPolicy>`. When `trust_store` is non-empty it is
  the signature mechanism and a signature is required; otherwise the legacy
  single-key `trusted_signer` remains. An empty store trusts nothing extra
  (it falls back; it is not "trust all").
* Revocation is a receiver-side store operation (`TrustStore::revoke`), not a
  wire message, matching the LBM stance that trust decisions are local.

### 2. Capsule v2 header with optional freshness metadata

Header grows from 36 to 60 bytes: `issued_at u64` (0 = not stated) and
`nonce [16]` (all zero = not stated). `CAPSULE_VERSION = 2`. Decode still
accepts version 1 capsules (36-byte header, implicit "no timestamp, no
nonce"); encode always writes version 2, so re-encoding a v1 capsule upgrades
it deterministically.

`FreshnessPolicy { now, max_age, max_future, require_nonce }` is checked
before any module work: a capsule without `issued_at` is `StaleCapsule`; it
must satisfy `issued_at + max_age >= now` and
`issued_at <= now + max_future`; `require_nonce` rejects a zero nonce.

Replay detection is stateful and therefore opt-in at the call site:
`Capsule::accept_with_replay(policy, signature, &mut ReplayWindow)` records the
nonce and rejects a second acceptance with `ReplayDetected`; entries older
than `max_age + max_future` are pruned. `accept` stays stateless. Freshness
never influences module verification; it can only reject the envelope earlier.

### 3. Host-signed execution evidence

`SignedEvidence { evidence_digest, algorithm, signer_id, signature }` is an
Ed25519 signature over `"LBM-EVIDENCE-SIGNATURE-V0.1" || evidence_digest(evidence)`.
`verify(key, evidence)` re-derives the digest from the evidence, so a signature
over a different record or with a tampered field fails. Wire form:

```text
"LBME" (4) | algorithm u16 (=1) | signer_len u16 | digest [32] |
signature [64] | signer_id utf8
```

The CLI surfaces all three: `lbm run --evidence-key <64-hex-seed>
[--evidence-signer <id>]` prints `evidence_digest`, the evidence JSON and the
signature; `lbm run` always prints `evidence_digest`.

Key handling, rotation and revocation procedures are in
`docs/operations/KEY-MANAGEMENT.md`.

## Consequences

* Rotating a signer key is an overlap window: publish the new key with a
  `not_before`, keep the old key valid until `not_after`, then drop it. A
  compromised key is revoked in the receiver's store immediately.
* Capsules signed/encoded by earlier builds still decode; their bytes change
  on re-encode (v2 header). Test vectors and cargo-fuzz corpora were
  regenerated. Third-party SCP implementations must accept version 1 during
  the transition or mint v2.
* Freshness requires a receiver clock; a receiver without one cannot enforce
  it, which is why it is an explicit policy rather than a default.
* Signed evidence proves the signer asserted a record; it does not make the
  record authoritative. Auditors still re-run verification/execution when the
  outcome itself must be trusted.
* Not addressed here: external timestamping (RFC 3161 / transparency logs),
  delegation of trust between receivers, and hardware-backed keys. The
  evidence timestamp is host wall clock and is only as trustworthy as the
  host.

## Alternatives considered

* **Put freshness inside the existing reserved header bytes.** Rejected: no
  room for a nonce, and overloading `reserved` would make old decoders accept
  bytes they cannot interpret.
* **Sign the whole evidence JSON as text.** Rejected: whitespace/key-order
  dependent; the digest over canonical fields is stable and already specified.
* **Have `accept` always take a `&mut ReplayWindow`.** Rejected: breaks the
  stateless receiver API and forces every caller (including fuzz seeds) to
  own state; the opt-in method keeps the default check pure.
* **Store revocation in the capsule** (sender-declared list). Rejected:
  senders cannot revoke receiver trust; revocation must live in the receiver's
  store.
