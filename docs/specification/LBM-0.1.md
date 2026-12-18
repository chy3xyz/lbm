# LBM 0.1 — Specification Overview

Status: Architecture Draft implemented as a reference Rust workspace.

LBM (Latent Binary Module) is a program representation and execution protocol for
AI-native computing: humans/agents state intent and constraints, an AI produces
a machine-first semantic module, an **independent verifier** checks it against a
host policy, and only then does a **runtime** execute it under capabilities and
resource metering with recorded evidence.

> Core principle: **AI can create programs, but it cannot decide its own
> permissions and cannot prove itself trustworthy.**

## 1. Subsystems

| Subsystem | Crate(s) | Responsibility |
|-----------|----------|----------------|
| Semantic representation | `lbm-ir`, `lbm-types`, `lbm-opcode` | BSIR: SSA + CFG + types + effects + registry |
| Binary format | `lbm-binary`, `lbm-parser`, `lbm-canonical`, `lbm-encoder`, `lbm-hash` | fixed header, section table, TLV codec, canonical bytes, SHA-256 |
| Verification | `lbm-verifier`, `lbm-effects`, `lbm-resource` | syntax / type / CFG-SSA / effect / capability / resource checks |
| Execution | `lbm-runtime`, `lbm-interpreter`, `lbm-memory`, `lbm-capability` | lifecycle, policy binding, metering, broker-mediated capabilities |
| Evidence & governance | `lbm-evidence`, `lbm-humanview`, `lbm-generator`, `lbm-sdk`, `lbm-cli` | certificates, attestations, Ed25519 envelopes, audit view, generator boundary (incl. model plans), tooling |
| Formal analysis | `lbm-proof` | descriptive proofs: interval analysis, bounded enumeration, SMT-LIB2 export (never replaces verification) |
| Exchange & storage | `lbm-scp`, `lbm-registry` | capsule protocol for module exchange; content-addressed registry with audit records and revocation |
| Alternative backend | `lbm-wasm` | numeric WASM translation of verified pure functions for differential testing |
| Quality | `lbm-fuzz` | deterministic untrusted-input fuzz campaign (parser/verifier/runtime/SCP/registry) |

Supporting crate: `lbm-core` (ids, `EffectSet`, `Hash256`, versions,
`Diagnostic` vocabulary).

## 2. Pipeline

```text
IntentContract
   │
   ├── IR generation ──────► Module (BSIR) ─┐
   │                                        ├─► CanonicalModule ─► bytes + ModuleHash
   └── direct binary gen ─► bytes ─► Parser ┘        │
                                                    ▼
                                       Independent Verifier ◄── VerifyPolicy
                                                    │
                                             VerifiedModule
                                                    │
                                  Runtime (policy binding, integrity re-check)
                                                    │
                         Interpreter + Fuel/Memory/Timeout + CapabilityHost
                                                    │
                                   ExecutionResult + ExecutionEvidence
```

Both generation modes converge on the same canonical IR and the same verifier;
"generate binary directly" never bypasses parsing or semantic checks.

## 3. Frozen engineering decisions

| Area | Decision | Constraint |
|------|----------|-----------|
| Semantic IR | own spec, borrow MLIR ideas only | BSIR independent of MLIR |
| Binary | fixed-width header + section table + TLV | explicit lengths, checked bounds, canonical encoding |
| Runtime | Rust interpreter | reference execution semantics first |
| Generation | IR mode + binary mode | both enter the same verifier |
| Verification | static checks + runtime metering | formal proofs later |

Four rules that the code enforces:

1. **IR does not depend on Binary** — the byte layer depends on `lbm-ir` types,
   never the reverse.
2. **Verifier does not depend on Generator** — `lbm-generator` has no verifier
   dependency; `lbm-verifier` has no generator dependency.
3. **Runtime does not trust Modules** — it re-hashes canonical bytes before every
   execution and only accepts `VerifiedModule`.
4. **AI has no execution authority** — capabilities come from host policy and
   are mediated by `CapabilityHost`.

## 4. Crate dependency DAG (no cycles)

```text
lbm-core
  ├─ lbm-types ── lbm-opcode ─┐
  ├─ lbm-hash ── lbm-binary   │
  └─ lbm-ir ◄─────────────────┘
        │
        ├─ lbm-effects      ├─ lbm-resource     ├─ lbm-capability
        │        │               │                   │
        └────────┴───────────────┴───────────────────┘
                         │
                   lbm-canonical ◄── lbm-parser
                         │
                  lbm-encoder, lbm-verifier
                                   │
                      lbm-interpreter ── lbm-memory
                                   │
     lbm-evidence ◄── lbm-runtime ──┘
lbm-humanview, lbm-generator, lbm-sdk, lbm-cli (leaf crates)
```

`lbm-verifier` and `lbm-interpreter` share `lbm-opcode` (a static definition
table) but never share verification conclusions.

## 5. Deviations from the draft documents (recorded)

These are deliberate, documented engineering choices; see ADRs for rationale.

1. **`ModuleId` is carried in the INTENT section (tag `0x0006`)**, because the
   64-byte header has no room for a variable-length string.
2. **Section entry reserved field is `u32`**, keeping the entry exactly 56 bytes
   with a full 32-byte SHA-256 section hash.
3. **`ResourceBudget` is encoded in the GRAPH section (tag `0x0002`, 44 bytes)**;
   0.1 has no RESOURCE section in the frozen layout.
4. **Unknown TLV tags are rejected in 0.1 even when non-critical**; optional-tag
   skipping is reserved for a future minor version so canonical bytes stay
   reproducible.
5. **Bounded loops (0.1.1 extension, superseding the base "no loops" rule).**
   The 0.1.0 base rejected any back edge (`UNBOUNDED_LOOP`). The normative
   extension adds `LOOP.BOUND = 0x0305`, which must be the first (and only)
   instruction of a loop header block with a non-zero `u64` bound; only back
   edges to such a header are legal and runtime traps with `LOOP_BOUND` (4)
   after the declared number of entries. See ADR-005 and OPCODE/BSIR/VERIFIER/
   RESOURCE 0.1. Modules without `LOOP.BOUND` keep the original behaviour and
   hashes.
6. **`SignatureEnvelope` is external** to the module bytes and not hashed into
   the module.
7. **EVIDENCE/DATA/VIEW sections are preserved but never interpreted** by the
   verifier.
8. **Internal calls (0.1.1 extension, ADR-007).** `CALL = 0x0306` is a
   non-terminator instruction with a `u64` callee id immediate. The call graph
   must be acyclic (`RECURSIVE_CALL`); targets must exist and return exactly
   one value (`INVALID_CALL`); operands/result are typed from the callee;
   callers must declare their callees' effects; fuel and constant-payload
   bounds are computed interprocedurally. No binary layout change: modules
   without `CALL` keep the original behaviour and hashes.

## 6. Acceptance criteria mapping

| # | Criterion (MVP) | Where verified |
|---|-----------------|----------------|
| 1 | valid module generates, parses, verifies, executes | `binary.rs::valid_module_roundtrips_through_parser`, `runtime.rs::arithmetic_executes_to_expected_value` |
| 2 | unknown opcode rejected | `verifier.rs::unknown_opcode_is_rejected` |
| 3 | wrong types rejected | `verifier.rs::operand_type_mismatch_is_rejected`, `return_type_mismatch_is_rejected` |
| 4 | out-of-bounds access rejected / terminated safely | parser bounds tests (`binary.rs`), trap tests (`runtime.rs::integer_overflow_traps`) |
| 5 | unauthorized file access rejected | `verifier.rs::capability_outside_host_policy_is_rejected`, `runtime.rs::capability_host_denial_is_reported` |
| 6 | undeclared effect rejected | `verifier.rs::undeclared_effect_is_rejected`, `effect_outside_policy_is_rejected` |
| 7 | fuel overrun terminates | `runtime.rs::fuel_exhaustion_terminates_execution` |
| 8 | memory overrun terminates | `runtime.rs::memory_exhaustion_terminates_execution` |
| 9 | tampering breaks signature | `interoperability.rs::signature_proves_origin_and_integrity_but_not_safety`, `tampered_binary_is_rejected_before_verification` |
| 10 | wrong offsets/lengths rejected safely | `binary.rs::section_table_bounds_are_enforced`, `overlapping_sections_are_rejected` |
| 11 | deterministic module yields consistent results | `runtime.rs::deterministic_module_produces_identical_results`, pinned vectors in `interoperability.rs` |
| 12 | HumanView traceable to real IR | `interoperability.rs::humanview_is_traceable_to_ir_nodes`, `humanview_maps_capability_usage_to_ir_locations` |
| 13 | independent verifier rejects forged proofs | `interoperability.rs::verifier_rejects_module_that_ships_its_own_proof`, `forged_certificate_cannot_override_the_verifier` |
| 14 | composed modules re-verified as a whole | `verifier.rs::combined_module_must_pass_all_constraints_again` |
| 15 | bounded loops remain bounded | `tests/suite/tests/loops.rs` (execution, trap `LOOP_BOUND`, fuel estimate × bound, `UNBOUNDED_LOOP`/`INVALID_LOOP_BOUND`/order checks) |
| 16 | model-driven generator never verifies; dual modes converge | `tests/suite/tests/model_generator.rs`, `crates/lbm-generator/src/model.rs` |
| 17 | proofs are descriptive and re-checkable | `crates/lbm-proof/tests/proof.rs` |
| 18 | capsule exchange re-verifies under receiver policy | `tests/suite/tests/scp.rs` |
| 19 | registry re-verifies on instantiation; records are audit only | `tests/suite/tests/registry.rs` |
| 20 | WASM backend matches the interpreter on the numeric fragment | `tests/suite/tests/wasm.rs` (Node differential, skipped when Node is absent) |
| 21 | untrusted-input fuzzing is deterministic and clean | `crates/lbm-fuzz/tests/campaign.rs`, CI `fuzz` job |
| 22 | internal calls are typed, acyclic, effect-propagating and metered | `tests/suite/tests/calls.rs`, `tests/suite/tests/wasm.rs::internal_calls_translate_to_separate_wasm_functions` |
| 23 | authored plans (loops + calls) build, verify, run and prove end to end | `crates/lbm-cli/tests/cli.rs` (`plan_build_*`, `run_command_*`, `policy_flags_*`), `tests/suite/tests/model_generator.rs::shipped_example_plans_lower_verify_and_run`, `docs/guide/authoring-programs.md` |
| 24 | expired or revoked capability grants never reach the host; timed grants fail closed without a clock | `tests/suite/tests/runtime.rs::expiry_and_revocation_are_enforced_before_the_host_is_reached`, `crates/lbm-cli/tests/cli.rs::run_enforces_capability_expiry_and_revocation`, `lbm-capability` `grant_state` unit tests, ADR-008 |
| 25 | registry persistence is crash-safe: atomic replacement, writer lock, stale-temp recovery, object integrity on load, format-version gate | `tests/suite/tests/registry_durability.rs` (7 tests), `crates/lbm-cli/tests/cli.rs::registry_commands_fail_closed_on_lock_and_corrupt_objects`, ADR-009 |
| 26 | execution is deterministic fuel-only by default; the wall-clock guard is opt-in and host calls receive the remaining budget | `tests/suite/tests/deadlines.rs` (5 tests), `lbm-capability` `invoke_within` unit test, CLI fuel-only check, ADR-010 |

## 7. Status and next sprints

Delivered in this workspace: Sprint 1 (spec + encoding + parser + canonicalizer
+ hash), Sprint 2/3 verifier, Sprint 4 interpreter/runtime, and the formerly
deferred Sprint 5/6 items:

* bounded loops via `LOOP.BOUND` (0.1.1 extension, ADR-005),
* acyclic internal calls via `CALL` (0.1.1 extension, ADR-007): callee-typed
  results, effect containment, interprocedural resource bounds, call frames in
  the interpreter and separate WASM functions,
* capability lifecycle enforcement at call time (ADR-008): host-supplied
  logical clock and revocation oracle (`now()`, `is_revoked()`), `grant_state`
  classification in `lbm-capability`, `CAPABILITY_EXPIRED` / `CAPABILITY_REVOKED`
  statuses before quota is charged or the host is invoked,
  `LocalHost::with_clock` / `with_revoked` builders and
  `lbm run --now N --revoke <id>`,
* model-driven generator: declarative `ProgramPlan` JSON (including
  `loop_bound` and acyclic `call` ops), `IntentModel` / `ModelGenerator` /
  `RuleModel` / `PlanModel`, dual IR/binary modes, example plans in
  `examples/plans/` and `lbm plan build` for authoring from the CLI
  (`docs/guide/authoring-programs.md`),
* `lbm-proof`: interval analysis, bounded enumeration, SMT-LIB2 export and
  independently re-checkable proof records,
* `lbm-scp`: capsule container, capability requests, evidence references,
  detached Ed25519 signature, receiver-side acceptance and composition,
* `lbm-registry`: content-addressed storage, pinned logical identity,
  verification records, revocation, directory persistence and fresh
  re-verification on instantiation,
* `lbm-wasm`: numeric WASM backend with checked arithmetic/traps and bounded
  loop counters, differentially tested against the interpreter under Node.js,
* registry durability (ADR-009): atomic temp→fsync→rename→dir-fsync writes,
  advisory writer lock (`RegistryLock`, CLI holds it across load→save),
  integrity re-check of every object on load, stale-temp recovery, format
  version gate with `migrate_image` hook,
* deterministic deadlines (ADR-010): fuel-only default (`timeout_ms == 0`),
  opt-in wall-clock guard capped by the module budget, `HostCallBudget` +
  `CapabilityHost::invoke_within`, `CAPABILITY_TIMEOUT` mapping and post-call
  deadline enforcement that discards late results,
* security engineering gate (ADR-011): five cargo-fuzz targets with committed
  corpora, `cargo audit` / `cargo deny check` clean (`deny.toml`), deterministic
  CycloneDX SBOM generator, `SECURITY.md`, CI matrix (Linux/macOS/Windows ×
  stable + 1.85), tag-driven release workflow with keyless Sigstore signatures
  and build provenance attestations,
* `lbm-fuzz`: deterministic campaign over module/capsule/registry bytes plus
  cargo-fuzz entry points, run in `scripts/check.sh` and in dedicated CI jobs.

Still out of scope: a real LLM-backed generator model (the trait boundary is
in place; `RuleModel`/`PlanModel` are deterministic stand-ins), interactive
solver invocation inside `lbm-proof` (SMT is exported, not solved), native
code backends, a networked/multi-writer registry service, capabilities or
byte operations in the WASM backend, and semantic termination proofs beyond
explicit loop bounds.
