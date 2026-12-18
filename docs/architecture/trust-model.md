# Trust Model

> Core principle: **AI can create programs, but it cannot decide its own
> permissions and cannot prove itself trustworthy.**

This document states who may assert what, which objects carry authority, and
what the 0.1 implementation deliberately does *not* trust.

## 1. Parties and their powers

| Party | May do | May NOT do |
|-------|--------|------------|
| AI / Generator | emit BSIR, emit binary bytes, propose inputs | choose its own effects/capabilities, issue `VerifiedModule`, approve a policy |
| Module author | bundle intent, types, graph, effect declarations, evidence | have its bundled evidence counted as verification, set its own budget above the host limit |
| Parser | frame sections, check sizes/offsets/hashes | judge semantics; trust section ordering or flags |
| Canonicalizer | normalize layout, recompute hashes | repair malformed input, drop unknown required data |
| Verifier | issue a report and a `VerifiedModule` for **one policy** | execute code, call the generator, accept caller-supplied proof |
| Runtime | bind policy, re-check integrity, meter execution | skip verification, widen a budget, grant unrequested capability |
| CapabilityHost | allow / deny / record a capability invocation | be bypassed by the program; the program only holds a *reference id* |
| Host / Operator | define policy, budgets, grants | be replaced by module content |

## 2. What a module can and cannot carry

* **Can carry:** declared effects (`EFFECT.declared`), requested capabilities
  (`CAP.grant`), a resource budget (`GRAPH 0x0002`), DATA/EVIDENCE/VIEW extras,
  an intent contract.
* **Cannot carry authority:** anything in the module is a *claim*. The verifier
  checks claims against the host `VerifyPolicy`; the interpreter enforces grants
  through `CapabilityHost`. A module that ships its own "verification result" is
  rejected, not believed (`verifier_rejects_module_that_ships_its_own_proof`).

### Capability grants are requests, not permissions

`CAP.grant` describes what the module wants (`operation`, `resource`, `scope`,
`quota`, `expiry`). It becomes usable only when the host policy contains a
covering grant and the runtime supplies a host. The MVP operation set is frozen
to `FILE_READ`, `HASH_COMPUTE`, `MEMORY_ALLOC`, `OUTPUT_EMIT`; any other
operation fails `capability_checks`.

Delegation (`grant_covers`) is monotone narrowing: a child grant must be covered
by its parent in id, resource, operation, scope, quota and expiry. A wildcard
in the parent is allowed; a wildcard invented by the child is not.

Lifecycle is enforced at call time, not at verification time: before charging
quota or calling the host, the interpreter classifies each grant with
`grant_state(grant, host.now(), host.is_revoked)` (ADR-008). A timed grant
facing a host without a clock fails closed as expired; the defaults (no clock,
nothing revoked) mean a host must opt in to honor timed grants at all.

## 3. Object authority (who can construct what)

| Object | Constructor | Meaning |
|--------|-------------|---------|
| `ParsedModule` | `lbm-parser` | untrusted bytes survived framing only |
| `CanonicalModule` | `lbm-canonical` | deterministic bytes + recomputed `ModuleHash` |
| `VerifiedModule` | `lbm-verifier` only (private field, `pub(crate)` ctor) | *this* module passed *this* policy's report |
| `VerificationCertificate` | `lbm-evidence`, derived from a report | portable statement, informational |
| `RuntimeOutcome` | `lbm-runtime` | what happened, with evidence — not a proof of safety |

`VerifiedModule` is bound to one `policy_hash`. The runtime compares the
policy hash it has bound against `verified.policy_hash()`; a mismatch is
`PolicyMismatch`. It also re-hashes the canonical bytes and compares against
`verified.module_hash()` before every run, so a module mutated after
verification cannot be executed through that token.

## 4. Threats addressed in 0.1

| Threat | Mitigation | Test evidence |
|--------|------------|---------------|
| Malformed / hostile binary | strict bounds, overlap/ordering checks, hash per section | `tests/binary.rs` |
| Forgery of verification inside module | verifier ignores EVIDENCE/DATA/VIEW; own-proof module rejected | `interoperability.rs` |
| Policy substitution | policy hash binding at runtime | `runtime.rs::runtime_refuses_module_verified_under_another_policy` |
| Post-verify tampering | re-hash before execution | `interoperability.rs::tampered_binary_is_rejected_before_verification` |
| Privilege escalation via effects/caps | declarations ⊆ function effects ⊆ policy; caps covered by host grants | `verifier.rs` effect & capability families |
| Resource exhaustion | static budget check + deterministic interpreter fuel/memory/output caps; opt-in wall-clock guard with per-call `HostCallBudget` and post-call deadline enforcement | `runtime.rs` exhaustion tests, `deadlines.rs` |
| Unbounded computation | back edges require a verified first-instruction `LOOP.BOUND` on the target header (`UNBOUNDED_LOOP` / `INVALID_LOOP_BOUND` otherwise); runtime counts header entries and traps `LOOP_BOUND` (4); WASM uses the same counter semantics. Recursive call cycles are rejected (`RECURSIVE_CALL`); callers inherit every callee's declared effects and pay the callee's full fuel/payload bound | `verifier.rs` loop tests, `tests/suite/tests/loops.rs`, `tests/suite/tests/calls.rs`, `tests/suite/tests/wasm.rs` |
| Forged proofs / cached acceptance / sender authority | `lbm-proof` records are re-checked by re-running the engine; `lbm-registry` ignores stored records on instantiate and re-verifies under the caller policy; `lbm-scp` re-parses/re-verifies modules and treats signatures, requests and evidence as non-authoritative | `crates/lbm-proof/tests/proof.rs`, `tests/suite/tests/{scp,registry}.rs` |
| Path escape via capability | `LocalHost` canonicalizes and requires prefix under root | `lbm-capability` unit tests: `absolute_and_parent_paths_are_refused_before_touching_the_filesystem`, `symlink_escape_is_refused_after_canonicalization` |
| Signature repurposing | Ed25519 envelope signs `"LBM-SIGNATURE-V0.1" \|\| module_hash`, external to module | `interoperability.rs` |

## 5. What is explicitly out of scope for 0.1

* **No claim that accepted modules are "safe"** — only that they satisfy the
  stated policy checks and metered interpreter semantics.
* **No signature authority**: a valid signature proves origin/integrity of
  bytes, never that the code is permitted (`signature_proves_origin_and_integrity_but_not_safety`).
* **No model trust**: the generator can be an arbitrary AI; correctness of its
  output is established by verification, not by its identity.
* **No side-channel or micro-architectural isolation**; no OS sandboxing claims.
* **No preemption of a blocking host call**: wall-clock deadlines are opt-in and
  cooperative for hosts (`HostCallBudget` / `CAPABILITY_TIMEOUT`); a host that
  ignores its budget blocks the calling thread (ADR-010).
* **No network/process/file-write/crypto-sign/state-mutation operations** in
  0.1 — the effect bits exist, the MVP operations do not.
* **No protection of the host from a malicious `CapabilityHost`** — the host is
  part of the trusted computing base.

## 6. Trusted Computing Base

`lbm-parser`, `lbm-canonical`, `lbm-verifier`, `lbm-runtime`, `lbm-interpreter`,
`lbm-capability` hosts, `lbm-hash` (SHA-256), and the host policy source are the
TCB. The generator, the module bytes, module-supplied evidence and extras are
outside it. Any bug in the TCB invalidates the guarantees above for that run.
