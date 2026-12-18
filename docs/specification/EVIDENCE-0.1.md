# LBM 0.1 — Evidence, Certificates, Signatures and HumanView

Status: implemented (`lbm-evidence`, `lbm-humanview`, `lbm-runtime`,
`lbm-verifier`).

All evidence in 0.1 is **descriptive**: it records what a named verifier,
runtime or signer observed. Nothing in this document grants execution authority,
and the verifier never reads evidence embedded in a module.

## 1. VerificationReport

Produced by `lbm_verifier::verify(&CanonicalModule, &VerifyPolicy)`:

| Field | Meaning |
|-------|---------|
| `module_hash` | `ModuleHash` of the canonical bytes that were checked |
| `policy_hash` | hash of the policy the verdict is bound to |
| `checks_performed` | always `["syntax", "types", "control_flow_ssa", "effects", "capabilities", "resources"]` |
| `syntax_valid`, `type_valid`, `control_flow_valid`, `effect_valid`, `capability_valid`, `resource_valid` | per-family verdicts |
| `diagnostics` | structured `Diagnostic`s (`code`, `function`, `block`, `instruction`, `opcode`, `message`) |

`report.accepted()` is `true` only when all six per-family verdicts are true and
`diagnostics` is empty. A report is reproducible: same canonical module + same
policy ⇒ same report.

`policy_hash = SHA-256` over a canonical textual form of the policy
(`VerifyPolicy::hash`):

```text
LBM-POLICY-V0.1
allowed_effects=<16 lowercase hex digits of the bitset>
max_fuel=<u64>
max_memory=<u64>
cap=<capability_id>|<resource_id>|<operation>|<scope>|<quota>|<expiry>|<delegation_policy>|<revocation_id>
...            (one "cap=" line per grant, sorted as strings)
```

## 2. VerifiedModule

The token issued by the verifier only on acceptance. It carries the
`CanonicalModule`, the `VerificationReport` and `policy_hash`; its constructor is
private to `lbm-verifier` (`pub(crate)`), so no other crate — including the
runtime, generator or an AI-produced module — can fabricate one.

The runtime accepts a token only if:

1. `report.accepted()` is true (else `UnacceptedModule`),
2. the bound policy hash equals `verified.policy_hash()` (else `PolicyMismatch`),
3. `SHA-256("LBM-MODULE-V0.1" || canonical_bytes)` equals the token's
   `module_hash` (else `IntegrityFailure`).

## 3. VerificationCertificate

Portable, serializable summary derived from a report or a verified module:

```text
module_hash, policy_hash, verifier_version, checks_performed,
accepted, diagnostics_count, timestamp (unix seconds)
```

It is informational. A certificate supplied alongside a module never changes
the outcome of `verify`: the runtime does not accept certificates as proof, and
a module that embeds its own "proof" section is rejected rather than believed
(`verifier_rejects_module_that_ships_its_own_proof`).

## 4. ExecutionEvidence

Produced by the runtime for every execution:

| Field | Meaning |
|-------|---------|
| `module_hash` | canonical hash of the executed module |
| `policy_hash` | policy under which it was verified |
| `verifier_version` | e.g. `lbm-verifier/0.1.0` |
| `status` | `RETURNED`, `TRAPPED(<code>)`, `FUEL_EXHAUSTED`, `MEMORY_EXHAUSTED`, `TIMEOUT`, `CAPABILITY_DENIED`, `OUTPUT_LIMIT_EXCEEDED` |
| `fuel_consumed` | fuel charged before stop |
| `memory_peak` | peak allocated bytes |
| `outputs_digest` | SHA-256 over the canonical encoding of returned values |
| `outputs_count` | number of returned values |
| `emitted_count` | number of `OUTPUT_EMIT` recordings accepted by the host |
| `timestamp` | unix seconds at completion |

`outputs_digest` uses the canonical `Value::encode` layout:

| Value | Encoding |
|-------|----------|
| Unit | `0x00` |
| Bool | `0x01`, one byte 0/1 |
| U64 | `0x02`, 8 bytes little-endian |
| Bytes | `0x03`, u32 little-endian length, bytes |
| Hash256 | `0x04`, 32 bytes |

`evidence_digest(evidence)` = SHA-256 of
`"LBM-EVIDENCE-V0.1|module_hash|policy_hash|status|fuel|memory_peak|outputs_digest|outputs_count|emitted_count|timestamp"`.
Because `timestamp` is included, the digest is deterministic for fixed content
but two otherwise identical runs at different times have different evidence
digests; `outputs`, `fuel_consumed` and `status` remain identical
(`deterministic_module_produces_identical_results`).

Evidence records *what happened* under one module hash and one policy. It is not
a certificate that the module is permitted under another policy or that a
different module is safe.

## 5. SignatureEnvelope (external)

`SignatureEnvelope` signs the module's `ModuleHash` with Ed25519. It lives
**outside** the module bytes (a signature over the header cannot be part of what
it signs, and header-held signatures would be recursively self-referential).

| Field | Meaning |
|-------|---------|
| `module_hash` | hash of the signed canonical module |
| `algorithm` | `1` = Ed25519 |
| `signer_id` | UTF-8 identifier of the signer |
| `signature` | 64-byte Ed25519 signature |
| `certificate_reference` | optional opaque reference to a certificate |

Signing payload: `"LBM-SIGNATURE-V0.1" || module_hash[32]`.

Wire encoding (little-endian lengths):

```text
"LBMS" (4) | algorithm u16 | signer_len u16 | cert_len u16 |
signer_id (signer_len) | certificate_reference (cert_len) |
module_hash (32) | signature (64)
```

`verify(key, module)` returns true only when the algorithm is Ed25519, the
envelope's `module_hash` equals `module.module_hash()` and the signature
verifies strictly. A valid signature proves **origin and integrity of the
signed bytes** — never that the module is permitted or safe
(`signature_proves_origin_and_integrity_but_not_safety`).

`signing_key_from_seed([u8; 32])` exists for reproducible tests and examples;
production keys belong in a KMS.

## 6. SignedEvidence (host-signed execution evidence, ADR-012)

`SignedEvidence` binds a named host key to one `ExecutionEvidence` record:

| Field | Meaning |
|-------|---------|
| `evidence_digest` | hex of `evidence_digest(evidence)` |
| `algorithm` | `1` = Ed25519 |
| `signer_id` | UTF-8 identifier of the host key |
| `signature` | 64-byte Ed25519 signature |

Signing payload: `"LBM-EVIDENCE-SIGNATURE-V0.1" || evidence_digest[32]`.

Wire encoding:

```text
"LBME" (4) | algorithm u16 | signer_len u16 | digest [32] |
signature [64] | signer_id (signer_len)
```

`verify(key, evidence)` returns true only when the algorithm is Ed25519, the
digest is 32-byte hex, it equals `evidence_digest(evidence)` recomputed from
the supplied record, and the signature verifies strictly. A signature proves
the host key asserted that record; it does not make the record authoritative.
`lbm run --evidence-key` prints the digest, evidence JSON and signature;
`docs/operations/KEY-MANAGEMENT.md` covers key handling.

## 6. HumanView

Generated from the canonical IR (plus an optional report); never authored by a
model. `generate(&CanonicalModule, Option<&VerificationReport>) -> HumanView`;
`generate_checked` additionally verifies `matches_module(module)`.

| Block | Derived from | Traceability |
|-------|--------------|--------------|
| `module_hash`, `module_id`, `version` | canonical bytes / header | hash pins the exact module |
| `summary` | module function/block/instruction/type/capability counts | counts only |
| `contract` | `IntentContract` + function signatures | intent text and signatures |
| `effect_map` | module declaration, function signature effects, actual effects (`lbm-effects` + registry) | scopes `module`, `f{id}.signature`, `f{id}.actual` |
| `capability_map` | CAP entries + `CAP.CALL` immediates | each line lists `referenced_by` locations `f{fn}/b{block}/i{index}` |
| `functions` | GRAPH: functions → blocks → instructions → terminator | ids `fN`, `bN`, `vN` preserved |
| `resource` | GRAPH resource budget + static fuel estimate | `fuel_limit`, `memory_limit`, `timeout_ms`, `input_limit`, `output_limit`, `capability_call_limit`, `fuel_upper_bound` |
| `verification` | `VerificationReport` (if supplied) | accepted flags, checks performed, diagnostics; `None` when not verified |
| `provenance` | static notes | which IR section each block comes from |

Rendering: `to_json()` (pretty JSON for tooling and tests, never a module wire
format) and `render_text()` (human audit text). `matches_module(module)` is true
only when the view's `module_hash` equals the module's canonical hash; a host
compares before treating a stored view as describing a module. A view built
from a rejected module still reports the diagnostics
(`humanview_of_rejected_module_reports_diagnostics`).

## 7. Sections carried but not trusted

`DATA`, `EVIDENCE` and `VIEW` section types exist in the binary layout. They are
preserved through parsing and canonicalization (`canonicalize_with_extras`,
`extra_sections()`), exposed read-only, and **never** interpreted by the
verifier. Their TLV entries are sorted like all other sections, so including
them never changes semantic checks — only the module hash.
