# ADR-004: Independent multi-family verifier, policy-bound token, non-authoritative evidence

* Status: accepted
* Date: 2026-12-17
* Scope: `lbm-verifier`, `lbm-evidence`, `lbm-effects`, `lbm-resource`

## Context

The core principle says AI cannot prove itself trustworthy. Verification must
therefore be independent from generation, must report *which* checks ran and
*where* each failure is, must accept no proof supplied by the module, and must
bind its verdict to a host policy rather than to a global notion of "valid".
Static checks also cannot cover runtime resource use by themselves.

## Decision

1. **Six independent check families** run on every `verify` call and are all
   recorded in `VerificationReport.checks_performed`:
   syntax, types, CFG/SSA, effects, capabilities, resources.
2. **Structured diagnostics**: `Diagnostic { code, function, block, instruction,
   opcode, message }`; the verifier never returns a bare bool. Every failure
   maps to a `DiagCode` (e.g. `UNKNOWN_OPCODE`, `UNDECLARED_EFFECT`,
   `UNBOUNDED_LOOP`, `CAPABILITY_NOT_ALLOWED`).
3. **Policy is an explicit input**: `VerifyPolicy { allowed_effects,
   allowed_capabilities, max_fuel, max_memory }` (default: PURE, no grants,
   `1_000_000` fuel, 1 MiB). `policy_hash` is a canonical SHA-256 over the
   policy contents.
4. **Report + token**: `verify` returns a `VerificationReport`; on acceptance it
   also yields `VerifiedModule`, constructible only inside `lbm-verifier`,
   carrying the module, the report and `policy_hash`. The runtime rejects a
   token whose report is not accepted or whose policy hash differs from its
   binding.
5. **Effects are checked in three directions**: module declared ⊆ policy;
   each instruction's actual effect ⊆ its function's declared effects and ⊆
   policy; function declared ⊆ module declared. `CAP.CALL`'s effect is resolved
   dynamically from the referenced grant's operation.
6. **Capabilities**: ids unique, operation in `MVP_OPERATIONS`, the host grant
   covers the module grant (`grant_covers`, monotone narrowing), every
   `CAP.CALL` ref exists, and calls per function ≤ `capability_call_limit`.
7. **Resources**: budget fields non-zero, module budget ≤ policy limits, static
   fuel estimate ≤ module budget and ≤ policy `max_fuel`; constant payloads must
   fit `memory_limit`.
8. **Ships-with-proof is not evidence**: EVIDENCE/DATA/VIEW sections are ignored
   by the verifier; a module that embeds a "verification result" is rejected; a
   forged `VerificationCertificate` does not change the verdict because the
   runtime only accepts a `VerifiedModule` produced by the verifier itself.
9. **Evidence objects are descriptive**: `VerificationCertificate` (from a
   report) and `SignatureEnvelope` (Ed25519 over `"LBM-SIGNATURE-V0.1" ||
   module_hash`) prove origin/integrity only, never permission.

## Consequences

* Verdicts are reproducible: same canonical module + same policy ⇒ same report
  and same policy hash.
* A module accepted under one policy is not silently reusable under another.
* Extras (provenance, models, views) can travel with a module without gaining
  any authority.
* The verifier is a TCB component; its API is intentionally total and pure
  (no I/O, no time, no randomness).

## Alternatives considered

* **Formal proof / SMT-based verification in 0.1** — deferred; the check
  families are structured so individual predicates can later be discharged by
  a solver. 0.1 uses explicit dataflow/dominance checks.
* **Single boolean `verify()`** — rejected: no actionable diagnostics and no
  audit trail of performed checks.
* **Trusting a certificate embedded in the module for faster startup** —
  rejected outright; it would let the generator certify itself.
* **Runtime-only checks (no static verifier)** — rejected: effects and
  capability misuse must be refused before any execution starts.
