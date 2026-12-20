# Capability delegation chains (P2-4)

P2-4 asks for delegation tokens and chain verification where
`delegation_policy` was only opaque data. `lbm-delegation` supplies an
**additive, host-side protocol** ([ADR-029](../decisions/ADR-029-capability-delegation.md)):
signed, monotonically attenuating tokens that live beside modules. The 0.1
module format, verifier, interpreter, CLI trust behavior and pinned fixture
hashes are unchanged.

## What a chain gives you

A principal (root signer in a `TrustStore`) issues a root token granting a
capability to an agent. That agent can issue a child token granting **less** to
another agent, and so on up to `MAX_CHAIN_DEPTH = 8` hops. Each token:

* carries one `CapabilityGrant` (capability id, resource id, operation, scope,
  quota, expiry, delegation-policy byte, revocation id);
* names the delegatee and pins its Ed25519 public key, so the next hop's
  signature is checked against the key named in its parent;
* links to its parent by token id and records its depth;
* carries a Unix-seconds validity window (`0` = unbounded) and a 16-byte nonce;
* is signed with Ed25519 over `"LBM-DELEGATION-SIGNATURE-V0.1" || token_id`,
  where `token_id = SHA-256("LBM-DELEGATION-TOKEN-V0.1" || body)`.

Only the root token is anchored in `TrustStore` (through
`TrustStore::verify_detached`, sharing capsule/policy key rotation, validity
window and revocation rules).

## Attenuation rules (per hop)

1. `grant_covers(parent, child)` — ids, operation exact; scope prefix; quota
   and expiry may only shrink; a non-empty parent `revocation_id` must be
   inherited.
2. **Delegation-policy bits only narrow.** Bit 0 of `delegation_policy` is
   `DELEGATION_ALLOWED` (`0x01`). Without that bit a grant cannot delegate at
   all (`DELEGATION_NOT_ALLOWED`); a child may never set a bit the parent does
   not have; any other bit is `UNSUPPORTED_DELEGATION_POLICY`. This is the
   first concrete host-side meaning assigned to the previously opaque tag.
3. The child time window must lie inside the parent window; a bounded parent
   cannot produce an unbounded child.
4. `depth` equals chain position; `delegator` / `delegator_key` equal the
   previous `delegatee` / `delegatee_key`; the root `parent` is all-zero.
5. The grant operation is in the supported capability vocabulary (four MVP
   operations plus four opt-in brokered operations).

## Verification and host use

`verify_chain(chain, trust, now, revocations)` checks structure, depth,
revocation, windows, grant expiry, links, delegation permission, attenuation
and every signature. Fail-closed behaviours:

* bounded token with `now = None` → `CLOCK_REQUIRED`;
* clock before `not_before` → `NOT_YET_VALID`; after `not_after` → `EXPIRED`;
* after a non-zero grant `expiry` → `GRANT_EXPIRED`;
* token id in `RevocationList` → `TOKEN_REVOKED`; grant `revocation_id` in the
  list → `GRANT_REVOKED`.

On success the `VerifiedChain` exposes `effective_grant()` (the leaf),
`chain_id()`, `root_token_id()`, `root()`, `subject()` and `depth()`.

Host integration in Rust:

```rust
let verified = verify_chain(&tokens, &trust, Some(now), &revocations)?;
// 1. Bind the module's declared grant to the chain (strict lattice, includes
//    the delegation-policy bits):
verified.check_module_grant(module_grant)?;
// 2. Use the leaf grant as the policy grant for verification/execution.
policy.allowed_capabilities = vec![verified.effective_grant().clone()];
```

`check_module_grant` is intentionally stricter than the 0.1 verifier's own
`grant_covers`, which ignores `delegation_policy`: a module claiming tag `1`
under a leaf without the delegation bit is rejected by this check. Hosts that
do not call it keep the historical verifier behaviour.

## CLI

```sh
# Deterministic 22-case campaign (4 accepted, 18 rejected); write snapshot
cargo run -q -p lbm-delegation -- --root . campaign --out tests/delegation

# Fail if the committed snapshot differs from a fresh run (CI gate)
cargo run -q -p lbm-delegation -- --root . campaign --check

# Issue a root token from a JSON request
cargo run -q -p lbm-delegation -- issue --request root.json --out root.deleg --json

# Issue a child token (request names parent_token)
cargo run -q -p lbm-delegation -- issue --request child.json --out child.deleg --json

# Verify a root-to-leaf chain
cargo run -q -p lbm-delegation -- verify \
  --chain root.deleg,child.deleg --trust trust.json --now 500 --json

# Revoke a token id or a grant revocation id while verifying
cargo run -q -p lbm-delegation -- verify --chain root.deleg,child.deleg \
  --trust trust.json --now 500 --revoke-token <64-hex> --revoke-grant rev-emit

# Decode one token (does not verify signatures)
cargo run -q -p lbm-delegation -- inspect child.deleg
```

`issue` request JSON fields: `signing_key_hex`, `delegator` (root only),
`delegatee`, `delegatee_key_hex`, `grant` (same shape as the capability
entries in `lbm-vectors` policy JSON), `not_before`, `not_after`, `nonce_hex`
and optional `parent_token`. `trust.json` is
`{"keys":[{"signer_id","public_key_hex","not_before","not_after","revoked"}]}`.

Single-action output uses `lbm-delegation-action/1`; `verify` exits non-zero
on rejection. The committed campaign report is `tests/delegation/report.json`
(`lbm-delegation-report/1`): 4 accepted cases (root, two-hop, three-hop,
module binding) and 18 rejected cases covering depth, attenuation, policy
bits, signing keys, link/signature tampering, revocation, windows, root trust,
empty chain and module binding escape. Six suite tests assert the report
matches a fresh run and cover codec corruption, trust anchoring and binding.

## Honest boundaries

* **Additive host-side protocol, not a module feature.** Modules cannot hold,
  pass or trade tokens at runtime; 0.1 has no inter-procedural capability
  values. "Cross-module delegation" today means a host verifying a chain and
  using its leaf grant as the policy for any module it chooses to run.
* The 0.1 verifier still ignores `delegation_policy`; strict binding requires
  the host to call `check_module_grant`.
* No network revocation service or clock source: revocation is an explicit
  list/host oracle; time windows need the host's `now`.
* Ed25519 only (matching `lbm-scp`); no threshold, multi-signature or
  time-locked delegation.
* This does not close module-format forward compatibility (P2-6) or supply
  language bindings (P2-3).

See [ADR-029](../decisions/ADR-029-capability-delegation.md),
[EFFECT-0.1.md](../specification/EFFECT-0.1.md) and
[ROADMAP-production.md](../ROADMAP-production.md).
