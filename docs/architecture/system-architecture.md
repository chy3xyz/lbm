# System Architecture

## Layers

| Layer | Crates | Role |
|-------|--------|------|
| 01 Generator | `lbm-generator`, `lbm-sdk` | intent → IR or intent → binary; never grants authority |
| 02 Semantic | `lbm-ir`, `lbm-types`, `lbm-opcode`, `lbm-core` | BSIR, type table, opcode registry, shared ids |
| 03 Binary & Verification | `lbm-binary`, `lbm-parser`, `lbm-encoder`, `lbm-canonical`, `lbm-hash`, `lbm-verifier`, `lbm-effects`, `lbm-resource` | canonical bytes, hashes, independent static checks |
| 04 Execution | `lbm-runtime`, `lbm-interpreter`, `lbm-memory`, `lbm-capability` | lifecycle, metering, broker |
| 05 Evidence & Governance | `lbm-evidence`, `lbm-humanview`, `lbm-cli` | certificates, execution attestations, signatures, audit view |

## Data flow

```text
Intent ──► Generator ──► Module (BSIR) ──► Canonicalizer ──► CanonicalModule
                                                     │
                                              bytes + ModuleHash
                                                     │
                                   Parser ◄──────────┘ (untrusted bytes)
                                                     │
                                          Independent Verifier ◄── VerifyPolicy
                                                     │
                                              VerifiedModule
                                                     │
                        Runtime ──► policy binding + integrity re-check
                           │
                        Interpreter + FuelMeter + MemoryMeter + CapabilityHost
                           │
                   ExecutionResult + ExecutionEvidence
```

## Trust boundary objects

| Object | Definition | Trust state |
|--------|-----------|-------------|
| Raw bytes | external/AI-supplied input | **untrusted** |
| `ParsedModule` | framed sections, hashes checked | structurally parsed, no semantics |
| `CanonicalModule` | normalized IR + canonical bytes + hash | structurally trustworthy, semantics unverified |
| `VerifiedModule` | token issued by `lbm-verifier` for one policy | executable under that policy only |
| `RuntimeOutcome` | result + evidence | observation, not proof |

`VerifiedModule` cannot be constructed outside `lbm-verifier` (private fields,
`pub(crate)` constructor). The runtime refuses a token whose report is not
accepted or whose policy hash differs from its binding.

## Dependency discipline

* `lbm-ir` never depends on the binary crates; the byte layer encrypts/encodes
  IR, not the other way round.
* `lbm-verifier` never depends on `lbm-generator`.
* `lbm-interpreter` never depends on `lbm-runtime`.
* `lbm-opcode` is a static definition table shared by verifier and interpreter;
  it contains no verdicts and no execution state.
* No crate cycles (`cargo check --workspace` enforces the DAG).

## Runtime placement guidance

Rust is the reference implementation, verifier and interpreter. The reference
interpreter driven through `lbm-runtime` is the only production execution
engine (ADR-013). `lbm-wasm` is a diagnostic differential-testing backend
only — no metering, no capabilities; its output is not a production runtime.
Zig is a candidate for a later high-performance runtime or embedded target;
WASM for cross-platform deployment only under a new ADR with metering. None
of those may change semantics defined by the registry and this spec.
