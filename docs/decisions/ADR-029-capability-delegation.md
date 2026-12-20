# ADR-029: Signed, attenuating capability delegation chains (host-side protocol)

Status: accepted — additive protocol for P2-4; does not change the 0.1 module format

## Context

`delegation_policy` is a `u8` tag in every capability grant. In 0.1 it is
opaque data: the verifier records it in `policy_hash` and `grant_covers`
compares ids, resource, operation, scope, quota, expiry and `revocation_id`
only, while the runtime never reads the tag. The roadmap (P2-4) listed
"delegation tokens and chain verification across modules/capsules" as
deferred, and `EFFECT-0.1` §6 stated that no delegation chain service exists
([ADR-022](ADR-022-p2-deferred.md)).

Agents in a pilot want to hand a narrower capability to a sub-agent or worker
without returning to the human principal for every step. That requires three
things the 0.1 runtime does not have: an artifact, a signature chain and an
attenuation lattice. Changing module execution would alter the frozen 0.1
format and trust boundary, so the protocol is designed to live **outside**
modules.

## Decision

Add `lbm-delegation`, an additive host-side protocol whose artifacts are
separate from modules. Nothing in the binary format, parser, verifier,
interpreter or pinned fixtures changes.

### Token

A delegation token carries one `CapabilityGrant`, an issuer (`delegator`) and
a recipient (`delegatee`) with its Ed25519 public key, a parent token id, a
depth, a time window and a 16-byte nonce. The root token is issued directly by
a principal whose key is in a `TrustStore`; each subsequent token is issued
and signed by the previous token's delegatee using the key pinned in the
parent.

Wire format (version 1, little-endian): magic `LBMDEL01`, version, algorithm
(Ed25519), depth, reserved zero, parent id, delegator key, delegatee key,
`not_before`, `not_after`, nonce, length-prefixed delegator/delegatee and grant
fields, quota, expiry, delegation-policy byte, and a 64-byte signature.

```
token_id  = SHA-256("LBM-DELEGATION-TOKEN-V0.1" || body before signature)
signature = Ed25519("LBM-DELEGATION-SIGNATURE-V0.1" || token_id)
```

The token id is not stored; the signature is detached inside the token bytes
and is not covered by the id. `DelegationToken::decode` validates framing,
limits, UTF-8, grant vocabulary and window shape but never verifies
signatures; `verify_chain` does.

The root signature is verified through a new
`TrustStore::verify_detached` method in `lbm-scp`, reusing the existing
signer lookup, rotation overlap, validity-window and revocation rules, with
the token's embedded `delegator_key` pinned as the expected key. Intermediate
signatures are verified directly against the previous token's
`delegatee_key`, so no key service is needed for hops.

### Attenuation lattice

Every hop must satisfy:

1. `grant_covers(parent, child)` from `lbm-capability` (capability id, resource
   id, operation, scope prefix, quota, expiry, inherited `revocation_id`);
2. **delegation-policy bits only narrow**: bit 0 is defined as
   `DELEGATION_ALLOWED`; a parent without that bit cannot issue a child at all,
   and a child may not set bits its parent lacks; any other bit is rejected as
   `UNSUPPORTED_DELEGATION_POLICY`;
3. the child window must lie inside the parent window; `0` means unbounded on
   that side, so a child cannot widen a bound into `0`;
4. `depth` equals the chain position and is at most `MAX_CHAIN_DEPTH = 8`;
5. `parent` is the previous token's id (all-zero for the root) and
   `delegator` / `delegator_key` equal the previous `delegatee` /
   `delegatee_key`;
6. the operation is in the supported capability vocabulary (the four MVP
   operations plus the four opt-in brokered operations).

### Verification

`verify_chain(chain, trust, now, revocations)` checks, hop by hop:
structure, depth, token/grant revocation, token window (fails closed with
`CLOCK_REQUIRED` when bounded and `now` is `None`), grant expiry against
`now`, parent and signer links, delegation permission, attenuation, window
narrowing and signatures. Hosts can also revoke any token id (which
invalidates every chain through it) or any grant `revocation_id`.

The result is a `VerifiedChain` exposing the leaf's **effective grant**, the
chain id, root token id, root signer and subject. The effective grant can be
placed in a `VerifyPolicy::allowed_capabilities` for module verification or
execution, and `check_module_grant` checks a module's declared grant against
the leaf using the same lattice **including** the delegation-policy bits. This
last check is stricter than the verifier's own `grant_covers`, which ignores
the tag.

### CLI and evidence

The binary `lbm-delegation` provides:

* `campaign [--out DIR] [--json]` — deterministic 22-case campaign over fixed
  keys, written to `tests/delegation/report.json` (`lbm-delegation-report/1`):
  4 accepted (single hop, two-hop and three-hop attenuated chains, module
  binding) and 18 rejected (depth, scope/quota widening, missing delegation
  bit, wrong signing key, unsupported policy bits, parent-link and signature
  tampering, token/grant revocation, expired/not-yet-valid/clockless windows,
  unknown and revoked root keys, empty chain, module scope escape, module
  delegation claim);
* `issue --request FILE --out FILE` — issues a root token, or a child token
  when the request names `parent_token`;
* `verify --chain A,B,... --trust FILE [--now N] [--revoke-token HEX]
  [--revoke-grant ID]` — verifies an encoded chain, prints a decision and
  exits non-zero on rejection;
* `inspect FILE` — decodes one token without claiming signature validity.

## Consequences

* P2-4 moves from Deferred to **product-usable host-side protocol (ADR-029)**.
  The 0.1 format, verifier and runtime are untouched; cross-module delegation
  inside the runtime remains out of scope because 0.1 has no capability
  values.
* `delegation_policy` gains its first concrete meaning (bit 0) without
  changing how 0.1 parses or verifies it. A module declaring tag `1` under a
  leaf without the bit is rejected by `check_module_grant`, not by the
  verifier.
* Revocation stays explicit (CLI list or host runtime oracle); there is no
  network revocation service.
* Windows are Unix seconds and need a host clock; unbounded tokens remain
  usable without one. Grant `expiry` remains logical time enforced by the
  runtime at call time.

## Alternatives

* *Add delegation sections or opcodes to the module format.* Rejected: changes
  pinned hashes, the frozen 0.1 layout and the verifier TCB; would require a
  new format version and security review.
* *Reuse SCP capsules as delegation carriers.* Rejected: capsules bundle
  modules, requests and evidence for exchange; they carry no attenuation
  lattice or issuer-to-issuer key pinning, so overloading them would blur the
  non-authority rule for capsule requests.
* *Trust every intermediate key through the trust store.* Rejected: forces a
  key registration for every agent hop; pinning the delegatee key in the
  parent token makes chains self-certifying below the root while keeping root
  trust in `TrustStore`.

## References

* [ADR-022](ADR-022-p2-deferred.md) — P2-4 deferral
* [ADR-008](ADR-008-capability-lifecycle.md) — call-time expiry/revocation
* [ADR-012](ADR-012-trust-store-and-signed-evidence.md) — `TrustStore`
* [EFFECT-0.1.md §6](../specification/EFFECT-0.1.md) — `delegation_policy` and deliberate limitations
* [DELEGATION.md](../guide/DELEGATION.md) — runbook
* [ROADMAP-production.md](../ROADMAP-production.md) — P2-4
