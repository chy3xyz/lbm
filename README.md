# LBM 0.1 — Latent Binary Module

[![CI](https://github.com/chy3xyz/lbm/actions/workflows/ci.yml/badge.svg)](https://github.com/chy3xyz/lbm/actions/workflows/ci.yml)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-blue.svg)](LICENSE)
[![Rust 1.85+](https://img.shields.io/badge/rustc-1.85%2B-orange.svg)](https://www.rust-lang.org/)
[![PRs Welcome](https://img.shields.io/badge/PRs-welcome-brightgreen.svg)](CONTRIBUTING.md)
[![Tests](https://img.shields.io/badge/tests-808%20passing-success)](#testing)

![LBM 30-second demo: build, verify, run and prove an arithmetic module](docs/assets/demo.gif)

> *30-second tour — build → verify → run → prove. The transcript is captured
> from the real `lbm` CLI; regenerate it with `python3 scripts/demo_gif.py`.*

> **Run code written by AI — without giving it the keys to your machine.**
> LBM is a verifiable execution protocol: a canonical binary format, an
> independent verifier, and a metered runtime. The host decides every
> permission and budget; the program only makes claims.

If you are building with AI-generated code, agents, or any untrusted program,
the hard question is not "can it run?" — it is **"can I trust what it will do?"**
LBM answers that with verifier-checked modules, host-controlled capabilities,
deterministic resource budgets, and optionally signed evidence — so you can
ship AI-produced programs inside a real trust boundary.

> **Core principle:** AI can create programs, but it cannot decide its own
> permissions and cannot prove itself trustworthy.

### Who is this for?

* **AI / agent builders** — give model-generated programs a safe, verifiable
  execution target instead of running generated code directly.
* **Platform & security engineers** — enforce least-privilege capabilities,
  deterministic budgets, expiry/revocation and auditable evidence at the host.
* **Tooling & language enthusiasts** — study or extend a small, `unsafe`-free
  protocol with a canonical binary format, six verifier check families and a
  from-scratch fuzzing story.

### Highlights

* 🔗 **Delegation chains** — signed, attenuating capability tokens (root
  anchored in the trust store, delegatee key pinned per hop) let a principal
  hand a narrower grant to agents without changing the module format (ADR-029).
* 🧬 **0.2 draft prototype** — `lbm-capval` explores first-class, affine
  capability values (`cap<E>`) passed across functions and hash-pinned module
  boundaries: structured `if`/bounded-loop control flow including loop-carried
  capability bindings, early loop exit with `break`, early `Return` from loops
  and branch result joins with `yield`, a component linker
  (imports/exports, transitive verification, shared lineage-root quotas) and
  static derivation with fail-closed runtime fallback; non-normative, 0.1
  unchanged (ADR-030, ADR-033).   A separate **LBM 0.2 Semantic Contract
  Stage A** (ADR-034 accepted, `docs/specification/LBM-0.2-SEMANTIC-CONTRACT-DRAFT.md`)
  adds the additive `LBM02SC\0` / ABI 2 path for value-level `struct` /
  `enum` / tuple / fixed-array / `Option` / `Result` types and an explicit,
  KSIR-hash-pinned three-source Semantic Contract section (`knot --target
  lbm02-sc`, `lbm-sc-cli`, `knotlang/knot-sc-lower`, `sc/lbm-sc-*`), typed
  JSON entry-input decoding (`lbm_sc_core::parse_typed_inputs`), self-described
  `entry_signature` / `input_template` in `knot inspect --json` and
  `lbm-sc-cli inspect`, and a V3 CFG local-slot fixpoint. Stage B
  (additional integer widths, deterministic floats, executable `string`) and
  first-class `cap<E>` capability values remain deferred; 0.1 remains the sole
  production ABI until external review and 72-hour fuzz promotion complete.
* 🧠 **KnotLang + KSIR (ARCH-003)** — an independent frontend (lexer, parser,
  AST, spans, stable `K001`–`K1001` diagnostics), a typed three-source
  semantic IR (`MaterialNode` / `SymbolNode` / `MeaningNode` /
  `HarmonyRelation` / `HarmonyConstraint`, canonicalized and hashable),
  Harmony Sema H1–H7 with tri-state `Valid / Invalid / Undetermined`, and
  fail-closed KSIR → BSIR lowering onto the unchanged LBM 0.1 ABI. The `knot`
  CLI provides `check`, `build`, `explain`, `inspect`, `verify` and `run` plus
  `--version` (compiler/language/KSIR/LBM versions), rendered diagnostics
  (`error[Kxxx] category at name:line:column`, `help`/`related` and `explain`
  code meanings), and one uniform JSON error envelope (`ok:false` ⇒ exit 1);
  `verify` accepts only `LBM0` binaries. Frontend syntax covers `import "<path>";`,
  `type Name { field: Type; ... }` / `type Name = A | B(Type);`, structured type
  expressions (`(T, U)`, `[T; N]`, `Option<T>`, `Result<T, E>`, `&T`, all 14
  primitives + `hash256`), float literals with exact spans, `material`
  `provenance "<source>" "<description>";` and `meaning` `authority
  Declared|Derived|Authorized;`, `authorized_by "<id>";`,
  `require_runtime_check true|false;`. `Verified` meaning authority is never
  assigned by the compiler, and `Undetermined` is never promoted to `Valid`
  (`docs/specification/KNOTLANG-0.1.md`). Executable expressions cover the full
  frozen 0.1 operator set with genuinely short-circuiting `&&`/`||`, `main` as
  BSIR `FunctionId(0)` regardless of helper order, `hash(bytes)` and `cap(index,
  bytes)`; `knot run` emits structured `ExecutionEvidence` plus its digest, and
  a deterministic differential corpus compares compiled binaries against an
  independent Rust reference (`tests/suite/tests/knotlang_differential.rs`).
* 🔒 **Verify before you run** — only `VerifiedModule` values are executable;
  the runtime re-hashes bytes and re-checks the policy on every execution.
* 🎯 **Capability-based security** — deny-all by default; grants carry scope,
  quota, expiry and revocation, enforced *before* the host is called.
* ⏱️ **Deterministic budgets** — fuel-only by default (no wall clock); opt-in
  wall-clock guard is capped by the module budget.
* 📜 **Auditable by design** — every command speaks `--json` (`lbm-cli/1`),
  execution emits structured events, signatures prove origin only, never
  permission.
* 🤖 **Agent-ready** — an MCP server exposes `build/verify/run/prove` to AI
  agents over stdio (ADR-026).
* 🛡️ **Production evidence pipeline** — `lbm-shadow` verifies untrusted agent
  plans without executing, `lbm-soak` measures 7×24 RSS/latency/registry drift,
  `lbm-rollout` aggregates sanitized shadow→canary→GA summaries and kill-switch
  drills, and `lbm-live-trust` captures `cosign verify-blob` +
  `gh attestation verify` for a tagged release; the release gate promotes a
  check only from valid evidence at threshold, and an external-review package
  plus pilot rollout playbook are ready (ADR-031).
* 🧪 **Batteries included** — 973 tests, twelve cargo-fuzz targets, CI on
  Linux/macOS/Windows × stable/1.85, audit/deny/SBOM gates.
* ⚡ **Cheap to verify** — parse, verify and execute a module in single-digit
  µs; see the [honest performance vs productivity comparison](docs/guide/performance-productivity.md).

> **Honest status:** this is an engineering reference at **pilot readiness**,
> not unconditionally production-ready. An independent security review and the
> 72-hour coverage-guided fuzz campaign have not been run; both are recorded
> as written waivers scoped to a controlled pilot (`ADR-020`, `ADR-023`). See
> [Status](#status) for the exact boundary.

Reference implementation of **LBM 0.1**: a semantic program representation,
a canonical binary format, an independent verifier, and a metered runtime for
AI-generated programs — plus the 0.1.1 bounded-loop and acyclic internal-call
extensions and the post-0.1 exchange, proof, registry, WASM and fuzzing
subsystems.

The repository is a single Rust workspace (63 crates: 47 `lbm-*` and 16
`knot-*`, plus an integration-test suite, and the separate cargo-fuzz crate
under `fuzz/`). Every guarantee below
is backed by code and tests, and every deviation from the draft specification
is recorded in `docs/decisions/`. New here? Start with the
[quick start](#quick-start), then the [use cases](docs/guide/use-cases.md) to
see what you can build.

## Pipeline

```text
KnotLang source ──► AST ──► KSIR ──► Harmony Sema ──► BSIR ─┐
intent / model plan ──► generator ──► BSIR (IR mode) ──────┤
                              └─────► binary (direct) ─────┼─► parser ──► canonicalizer ──► bytes + ModuleHash
                                                            │                                   │
                                          same canonical IR ◄───────────────────────────────────┘
                                                                                                │
                                              Independent Verifier ◄── VerifyPolicy              │
                                                                                                │
                                                                                         VerifiedModule
                                                                                                │
                     Runtime: bind policy, re-hash bytes, enforce min(budgets)                 │
                                                                                                │
   Interpreter + fuel / memory / opt-in wall-clock guard / output + CapabilityHost             │
                                                                                                │
                                        ExecutionResult + ExecutionEvidence ◄──────────────────┘

Side rails, none of which can grant authority:
  lbm-proof     descriptive proofs over VerifiedModule (interprocedural interval + certificates /
                parallel bounded / SMT export + external solver invocation with model validation)
  lbm-scp       capsule exchange: freshness/replay + multi-key trust store + receiver verifier
  lbm-registry  content-addressed store + audit records; instantiate re-verifies
  lbm-wasm      diagnostic-only numeric WASM backend for differential testing (not a production engine)
  lbm-fuzz      deterministic campaign + cargo-fuzz targets over untrusted bytes
  lbm-mcp       MCP stdio server exposing build/verify/run/prove to AI agents
                (thin CLI adapter; grants no authority)
```

Both generation modes always pass through the same parser, canonicalizer and
verifier; "generate binary directly" never skips semantic checks.

## Quick start

```sh
cd lbm
cargo build --workspace
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings

# build a built-in example, inspect it, verify and run it
cargo run -p lbm-cli -- build arithmetic -o /tmp/arithmetic.lbm
cargo run -p lbm-cli -- hash /tmp/arithmetic.lbm
cargo run -p lbm-cli -- inspect /tmp/arithmetic.lbm
cargo run -p lbm-cli -- verify /tmp/arithmetic.lbm
cargo run -p lbm-cli -- run /tmp/arithmetic.lbm

# an example that needs a host capability grant (reads example.txt from cwd)
cargo run -p lbm-cli -- build file-digest -o /tmp/file-digest.lbm
cargo run -p lbm-cli -- verify /tmp/file-digest.lbm --example-policy file-digest
cargo run -p lbm-cli -- run /tmp/file-digest.lbm --example-policy file-digest

# parameterized modules take typed inputs (repeatable, in parameter order)
cargo run -p lbm-cli -- build branch -o /tmp/branch.lbm
cargo run -p lbm-cli -- run /tmp/branch.lbm --input u64:3      # output[0] : u64(6)

# author a program as a declarative JSON plan (see docs/guide/authoring-programs.md)
cargo run -p lbm-cli -- plan build examples/plans/sum_with_helper.plan.json -o /tmp/sum.lbm
cargo run -p lbm-cli -- verify /tmp/sum.lbm
cargo run -p lbm-cli -- run /tmp/sum.lbm --input u64:4         # output[0] : u64(10)
cargo run -p lbm-cli -- run /tmp/sum.lbm --function 1 --input u64:40 --input u64:2
cargo run -p lbm-cli -- wasm /tmp/sum.lbm --function 0 -o /tmp/sum.wasm

# capability lifecycle: a timed grant runs before its deadline, fails after it
# (run from a directory containing example.txt; see docs/guide/authoring-programs.md)
cargo run -p lbm-cli -- plan build examples/plans/timed_digest.plan.json -o /tmp/timed.lbm
cargo run -p lbm-cli -- run /tmp/timed.lbm --allow-effects FS_READ \
  --allow-capability FILE_READ:rev-example --now 99          # RETURNED
# --now 100, no --now, or --revoke rev-example -> CAPABILITY_EXPIRED / CAPABILITY_REVOKED

# deterministic fuzz campaign (prints coverage; saves failing input to fuzz-artifacts/)
cargo run -p lbm-fuzz -- --seed 0x4c424d5f46555a5a --iterations 100000

# full lifecycle tour: model plan -> verify -> proof -> registry -> signed capsule -> WASM
cargo run -p lbm-sdk --example lifecycle

# side-rail tooling through the lbm CLI
cargo run -p lbm-cli -- prove /tmp/arithmetic.lbm --function 0 --property no-overflow --smt
cargo run -p lbm-cli -- wasm /tmp/arithmetic.lbm --function 0 -o /tmp/arithmetic.wasm
cargo run -p lbm-cli -- capsule build /tmp/bundle.scp arithmetic=/tmp/arithmetic.lbm
cargo run -p lbm-cli -- capsule inspect /tmp/bundle.scp
cargo run -p lbm-cli -- registry add /tmp/lbm-registry /tmp/arithmetic.lbm --name arithmetic
cargo run -p lbm-cli -- registry list /tmp/lbm-registry

# P2 operations: authenticated registry service and brokered capability host
cargo run -p lbm-registry-service --bin lbm-registry-server -- examples/config/registry-service.json
cargo run -p lbm-capability-broker --bin lbm-broker -- check examples/config/capability-broker.json
cargo run -p lbm-capability-broker --bin lbm-broker -- audit examples/config/capability-broker.json 20

# MCP server for AI agents (newline-delimited JSON-RPC on stdio)
cargo build -p lbm-cli -p lbm-mcp
LBM_BIN="$PWD/target/debug/lbm" ./target/debug/lbm-mcp

# KnotLang: versions, check, explain diagnostics, inspect, lower, verify and run
cargo run -q -p knot-cli -- --version --json
cargo run -q -p knot-cli -- check tests/fixtures/knot/hello.knot --json
cargo run -q -p knot-cli -- explain tests/fixtures/knot/hello.knot --json
cargo run -q -p knot-cli -- inspect tests/fixtures/knot/hello.knot --json
cargo run -q -p knot-cli -- build tests/fixtures/knot/hello.knot --out /tmp/hello.lbm --json
cargo run -q -p knot-cli -- verify /tmp/hello.lbm --json
cargo run -q -p knot-cli -- run /tmp/hello.lbm --json       # output[0] : u64(2097152)
cargo run -q -p knot-vectors -- --root . --check --replay   # KnotLang golden vectors
cargo run -q -p knot-vectors -- --target lbm02-sc --root . --check --replay  # Stage A vectors

# ADR-034 Stage A: additive LBM02SC / ABI 2 (opt-in, 0.1 unchanged)
cargo run -q -p knot-cli -- check --target lbm02-sc tests/fixtures/knot/hello.knot --json
cargo run -q -p knot-cli -- build --target lbm02-sc tests/fixtures/knot-sc/typed-input/main.knot --out /tmp/typed.lbm02sc --json
cargo run -q -p knot-cli -- run --target lbm02-sc /tmp/typed.lbm02sc --input '[{"x":3,"y":4},{"case":"Circle","payload":7},[10,20],[5,true],"0x0102","0xa12871fee210fb8619291eaea194581cbd2531e4b23759d225f6806923f63222"]' --json
cargo run -q -p lbm-sc-cli -- verify /tmp/demo.lbm02sc
```

See [docs/guide/KNOTLANG.md](docs/guide/KNOTLANG.md) for the full language and
CLI guide (including `--module-path`, `--grant` / `--effect` / `--input` and
the DEFERRED value-level structured-type boundary).

CLI commands: `build <example> [-o out.lbm]`, `plan build <plan.json>
[-o out.lbm] [--mode ir|binary] [--goal text] [--max-fuel N] [--max-memory N]`,
`hash <module.lbm>`, `inspect <module.lbm> [--json] [policy options]`,
`verify <module.lbm> [policy options]`, `run <module.lbm> [--function N]
[--input <type:value>]... [--now N] [--revoke <revocation-id>]... [--fuel N]
[--memory N] [--timeout-ms N] [policy options]`, `prove <module.lbm> --function N --property <P> [--max-u64 N]
[--smt] [--record out.json] [policy options]` (`<P>`: `no-trap`,
`no-overflow`, `no-div`, `returns:<u64,...>`), `wasm <module.lbm> --function N
-o out.wasm [policy options]`, `capsule build <out.scp>
<name>=<module.lbm> ...`, `capsule inspect <capsule.scp>`, `registry add
<dir> <module.lbm> --name <name> [policy options]`, `registry list <dir>`,
`registry instantiate <dir> <module-hash> [policy options]`, `registry revoke
<dir> <module-hash> <reason>`, `policy hash [policy options]`, `policy sign
<out.policy> [policy options] --key <64-hex-seed> [--signer <id>]`, `policy
inspect <out.policy>`, `policy verify <out.policy> [--key <64-hex-pubkey>]
[--hash <64-hex>] [--signer <id>]`, `help` / `--help`, and `version` /
`--version` (prints CLI, module format and ABI versions). Examples:
`arithmetic`, `file-digest`, `branch`, `division`, `emit`.

Plan authoring: `plan build` lowers a declarative `ProgramPlan` JSON file to
a canonical module (default output `<plan>.lbm` next to the plan) in IR mode
or direct-binary mode (`--mode binary`, parsed and canonicalized before
writing, so both modes yield identical canonical bytes). It does not verify;
run `lbm verify` (or `lbm run`, which verifies) separately. Example plans
live in `examples/plans/` and the format is documented in
`docs/guide/authoring-programs.md`.

Typed `--input` values for `run`: `u64:<n>`, `bool:<true|false>`,
`bytes:<text>`, `bytes:hex:<hex>`, `hash256:<64 hex>`. `--function N` selects
a function other than the first. Capability lifecycle: `--now N` supplies the
host's logical clock and repeatable `--revoke <id>` marks a revocation id as
revoked; an expired or revoked grant stops before the host is invoked with
status `CAPABILITY_EXPIRED` / `CAPABILITY_REVOKED`, and a timed grant
(`expiry != 0`) fails closed as expired when no clock is supplied. Execution
budgets: `--fuel` and `--memory` are deterministic ceilings; `--timeout-ms N`
is an **opt-in** wall-clock guard (default `0` = no wall-clock deadline,
deterministic fuel-only mode). When enabled it is capped by the module budget
and each capability call receives the remaining milliseconds as a
`HostCallBudget`; a host that stops at the budget returns `CAPABILITY_TIMEOUT`
(status `TIMEOUT`), and a result or emission arriving after the deadline is
discarded. Exit codes across the CLI: `0` success (accepted/proved/returned),
`1` rejected/refuted/trapped/runtime or data error, `2` usage error (including
malformed `--input`, `--now`/`--revoke` and policy flags).

Policy options (`inspect` / `verify` / `run` / `prove` / `wasm` / `registry
add|instantiate`): `--example-policy <name>`, `--max-fuel N`, `--max-memory N`,
`--allow-effects <name[,name...]>` (repeatable; adds to the allowed effect
set) and `--allow-capability <OPERATION>[:<revocation-id>[:<quota>]]`
(repeatable wildcard host grant, empty revocation id covers any, quota 0 is
unlimited). Alternatively `--policy-bundle <file>` loads a signed policy
bundle and must be authenticated with `--policy-key <64-hex-pubkey>` and/or
`--policy-hash <64-hex>` (optional `--policy-signer <id>`); combining it with
the flags above is a usage error. The default remains deny-all (`PURE`, no
grants). Policy signing, distribution, pinning and incident procedures are in
`docs/operations/POLICY.md`.

Side-rail CLI notes: `prove` exits 0 only for `PROVED` (1 for rejected/refuted/
unknown, 2 for usage errors) and `--smt` prints the SMT-LIB2 script instead of
running the built-in engines; `--max-u64` defaults to 16. `capsule build` packs
already canonical modules (no implicit verification; receiver acceptance is a
library call); `capsule inspect` prints the capsule id and every module/
request/evidence entry. `registry add` and `registry instantiate` persist the
registry even when the verifier rejects the request, so rejected attempts stay
in the audit log (`registry list` always prints both entries and records).
Registry writes take an advisory writer lock for the whole read-modify-write
cycle, replace the index and objects atomically (temp file → fsync → rename),
and `load` re-checks every object file against the index; a held or orphaned
`registry.lock` makes write commands fail closed (exit 1) and a corrupt or
missing object is reported instead of served.

Rust 2024 edition, MSRV 1.85. The only third-party dependencies are `sha2`
(0.10 for workspace crates; 0.11.0 pinned in `Cargo.lock` for the
`ed25519-dalek` 3 chain so MSRV 1.85 holds), `serde`/`serde_json` (JSON
boundary formats), `thiserror`, `hex` and `ed25519-dalek` 3.0.0
(`curve25519-dalek` 5.1.0, fixing RUSTSEC-2026-0620). WASM encoding and
deterministic fuzzing are hand-written; `libfuzzer-sys` is used only by the
separate cargo-fuzz crate under `fuzz/` (excluded from the workspace).
`cargo audit` and `cargo deny check` are clean (no ignored advisories).

## Crates

| Crate | Role |
|-------|------|
| `lbm-core` | ids (`ModuleId`, `FunctionId`, `BlockId`, `ValueId`, `TypeId`, `OpcodeId`, `TrapCode`), `Hash256`, `EffectSet`, `DiagCode`, `Diagnostic`, spec versions |
| `lbm-types` | `TypeKind` / `TypeDefinition` / `TypeTable` (structured types, bounded Bytes/String/Array) |
| `lbm-opcode` | static opcode registry: signatures, effects, determinism, `CostModel`, `LOOP.BOUND` |
| `lbm-ir` | BSIR: `Module`, `Function`, `BasicBlock`, block arguments, instructions, terminators, intent/effect/capability/resource structures |
| `lbm-binary` | header, section entries, TLV codec, framing constants and errors |
| `lbm-parser` | untrusted bytes → `ParsedModule` (bounds, overlap, per-section hashes, required sections, TLV decode limits) |
| `lbm-canonical` | typed TLV codec for all required sections, normalization, deterministic layout, `CanonicalModule`, `encode_section_bodies` |
| `lbm-hash` | domain-separated SHA-256: module, section, schema |
| `lbm-encoder` | `Module` → canonical bytes / `CanonicalModule` |
| `lbm-effects` | actual effects of instructions/functions/modules (dynamic effect of `CAP.CALL`) |
| `lbm-resource` | static fuel bounds (unknown lengths bounded by `max(input_limit, memory_limit)`), loop-bound multiplier, interprocedural call bounds, capability-call counts, constant payload accounting |
| `lbm-verifier` | six check families → `VerificationReport` + policy-bound `VerifiedModule`; bounded `VerificationCache` keyed by `(module_hash, policy_hash)` (rejections never cached) |
| `lbm-memory` | `MemoryMeter` |
| `lbm-capability` | operations, grants, `grant_covers`, `grant_state` (`GrantState`), `CapabilityHost` lifecycle hooks (`now`, `is_revoked`) and budget-aware `invoke_within` (`HostCallBudget`, `CAPABILITY_TIMEOUT_CODE`), `DenyAllHost`, `LocalHost` (`with_clock`, `with_revoked`) |
| `lbm-interpreter` | deterministic fuel-only execution by default, opt-in wall-clock guard with host-call budgets and post-call deadline enforcement, checked arithmetic, hash, capability calls (quota and pre-invoke expiry/revocation checks), outputs, metering, bounded-loop counters, call frames sharing one budget; borrowed operands (no per-operand clone); `ExecutionEvent` + object-safe `EventSink` via `execute_with_events` |
| `lbm-runtime` | policy binding, integrity re-hash, evidence generation; `run_with_events` / `run_with_inputs_and_events` / `run_function_with_events` |
| `lbm-evidence` | verification certificate, execution evidence digest, external Ed25519 signature envelope, host-signed `SignedEvidence` (Ed25519 over the evidence digest) |
| `lbm-generator` | generator boundary (`ModuleGenerator`), `ExampleGenerator`, model-driven `ProgramPlan` lowering, `IntentModel` / `ModelGenerator` / `RuleModel` / `PlanModel`, bounded validate-and-repair loop (`RepairingIntentModel`, `generate_with_repair`, `JsonLinesModel`, `IntentModelAdapter`), dual IR/binary modes |
| `lbm-humanview` | auditable, hash-traceable human view (`text`, `json`) of a module and its verdict |
| `lbm-proof` | descriptive proofs over `VerifiedModule`: interprocedural interval analysis with re-checkable `IntervalCertificate`s, parallel deterministic bounded enumeration via the real interpreter, SMT-LIB2 export with `CALL` inlining, external solver invocation with timeout and interpreter-validated models, re-checkable `ProofRecord` |
| `lbm-scp` | SCP 0.1/0.2 capsules: canonical container, capability requests, evidence references, detached Ed25519 signatures, capsule wire v2 (`issued_at` + 16-byte `nonce`, v1 still decodes), `TrustStore`/`TrustedKey` (rotation overlap, validity windows failing closed without a clock, revocation), `FreshnessPolicy` + `ReplayWindow`/`accept_with_replay`, receiver-side `accept`, fresh `compose`; signed policy bundles (`SignedPolicy`: deterministic encoding, Ed25519 over `LBM-POLICY-SIGNATURE-V0.1 || policy_hash`, hash-mismatch rejection, trust-store verification) |
| `lbm-registry` | Semantic Module Registry: content-addressed modules, pinned `(module_id, version)`, audit records, revocation, crash-safe atomic directory persistence with `RegistryLock` and object integrity checks on load, format-version gate, re-verification on `instantiate` |
| `lbm-registry-service` | `lbm-registry-server`: HTTP/1.1 registry facade with bearer-token auth, read/write/admin roles, tenant isolation, quotas, verification-history retention, JSONL audit and fail-closed integrity checks (ADR-024) |
| `lbm-capability-broker` | Opt-in hosted `FILE_WRITE`, `NET_CONNECT`, `CLOCK_READ` and `CRYPTO_SIGN` with path/network allowlists, byte quotas, host-call budgets and JSONL audit; `lbm-broker` operator CLI (ADR-025) |
| `lbm-wasm` | **diagnostic-only** numeric WASM 1.0 backend for verified pure `u64`/`bool` functions (checked ops, traps, bounded-loop counters, acyclic `CALL` to separate WASM functions); no metering, no capabilities, never called by the runtime or CLI `run` (ADR-013) |
| `lbm-differential` | Stage 1 oracle: deterministic synthetic/adversarial `ProgramPlan` corpus, native/interpreter/WASM three-way cross-check and canonical/hash/verdict invariants (`docs/guide/differential-oracle.md`) |
| `lbm-redteam` | Stage 1 prompt-injection corpus: ten injected-intent plan families, deny-all gateway rejection with expected diagnostics, benign control and committed baseline (`docs/security/RED-TEAM-CORPUS.md`) |
| `lbm-chaos` | Stage 2 fault-injection campaign: 13 fail-closed cases across binary/capsule/registry/capability/deadline boundaries (`docs/security/CHAOS-CAMPAIGN.md`) |
| `lbm-release-proof` | offline release integrity: strict checksum chain, CycloneDX SBOM structure and Sigstore bundle digest binding, with a 13-tamper fail-closed campaign (`docs/security/RELEASE-PROOF.md`) |
| `lbm-slo` | Stage 3 local SLO baseline: verification latency distribution, signed-evidence completeness and tamper rejection, proof turnaround and aggregated capability escapes (`docs/guide/slo-baseline.md`) |
| `lbm-release-gate` | aggregated go/no-go decision over all Stage 0–3 evidence: `pilot` (waivers accepted) vs `production` (all checks required), with tamper detection (`docs/security/RELEASE-GATE.md`) |
| `lbm-flywheel` | Stage 4 data flywheel: rejected red-team plans become deduplicated, replayable fuzz seeds plus a generated transparency report (`docs/security/FLYWHEEL.md`, `docs/TRANSPARENCY.md`) |
| `lbm-install-check` | offline install verification for exit criterion 6: stages/unpacks the release binary and smoke-tests version/build/verify/run (`docs/guide/INSTALL-VERIFICATION.md`) |
| `lbm-compat` | P2-6 forward-compatibility tooling: unknown section/TLV classification, feature negotiation and migration checks without a 0.1 format change (`docs/guide/COMPAT.md`, ADR-027) |
| `lbm-vectors` | P2-5 golden conformance vectors: generates, drift-checks and replays `tests/vectors/vectors.json` (parse/plan/verify/execute) for third-party implementations (`docs/guide/GOLDEN-VECTORS.md`, ADR-028) |
| `lbm-schema` | dependency-free JSON Schema (Draft 2020-12 subset) validator for five committed machine-readable exports (`tests/schemas/`, `docs/guide/JSON-SCHEMA.md`) |
| `lbm-delegation` | P2-4 capability delegation chains: signed, attenuating host-side tokens with `TrustStore`-anchored roots, per-hop delegatee key pinning, `DELEGATION_ALLOWED` policy bit, revocation/window/binding checks, CLI and a 22-case campaign (`docs/guide/DELEGATION.md`, ADR-029) |
| `lbm-capval` | non-normative 0.2 draft prototype: `cap<E>` capability values, affine ownership, `if`/bounded-loop control flow with branch result bindings (`yield`, capability-bound union joins), loop-carried bindings with `continue`, early loop exit with `break` and early `Return` from loops, hash-pinned cross-module components (imports/exports, transitive linking, shared lineage-root pools), static derivation with runtime fallback, prototype encodings (`LBM02PRT` modules, `LBM02LNK` components, ABI 6) 100-case module plus 21-case component campaigns and the exported `lbm-capval-diagnostics/1` catalog (`docs/specification/CAP-VALUES-0.2-DRAFT.md`, ADR-030, ADR-033) |
| `lbm-shadow` | shadow verification gateway: runs untrusted `ProgramPlan` JSONL through the deny-all gateway path without executing (zero host calls), records acceptance/rejection, label errors, rejection-code histogram, latency percentiles and a computed `gate_eligible` flag for a sanitized captured corpus (`tests/shadow/report.json`, `docs/guide/SHADOW-GATEWAY.md`, ADR-031) |
| `lbm-soak` | sustained soak harness: continuous verify/execute/registry workload with RSS, latency, cache and drift sampling; `gate_eligible` only at 604,800 measured seconds with clean drift and RSS growth inside the limit (`scripts/soak.sh`, `docs/guide/SOAK.md`, ADR-031) |
| `lbm-rollout` | graded rollout evidence: aggregates sanitized shadow→canary→GA-10→GA-50→GA-100 phase summaries into `lbm-rollout-report/1` with computed companion SHA-256 digests, recomputes every SLO, kill-switch and tamper invariant, and exposes a `check` command (`docs/guide/ROLLOUT.md`, `docs/operations/PILOT-ROLLOUT.md`, ADR-031) |
| `lbm-live-trust` | live release trust evidence: checksum verification plus `cosign verify-blob` and `gh attestation verify` for every signed artifact of a real tagged release, emitting `lbm-live-release-trust/1` (`scripts/live-release-trust.sh`, `docs/guide/LIVE-RELEASE-TRUST.md`, ADR-031) |
| `lbm-fuzz` | deterministic fuzzing library + `lbm-fuzz` binary for module, capsule and registry byte boundaries, plus the `fuzz_*` entry points and corpus generator used by the cargo-fuzz targets in `fuzz/` |
| `lbm-sdk` | facade re-exports (including SCP, `SignedPolicy`, registry, proof/certificates, verification cache, execution events and WASM types) and convenience helpers |
| `lbm-bench` | dependency-free release-mode timing harness (`lbm-bench` binary): 12 metrics, `--json`, baseline comparison/update, `--min-ms` (see `docs/operations/PERFORMANCE.md`) |
| `lbm-sc-bench` | 0.2 Stage A release-mode timing harness (`lbm-sc-bench` binary): 6 metrics (compile/decode/verify/run/encode/digest), `lbm-sc-bench/1` baseline and regression gate (`scripts/bench-sc.sh`, `bench/sc-baseline.json`) |
| `lbm-compare` | cross-language deterministic workload comparison (`lbm-compare/1`, `bench/harness`): oracle-checked cold single-invocation and ns/step for KnotLang 0.1, 0.2 Stage A, Rust, C, LuaJIT, Node.js, Bun and Python 3 (`scripts/bench-compare.sh`, `bench/compare-report.md`) |
| `lbm-cli` | `lbm` binary: build/hash/inspect/verify/run plus prove/wasm/capsule/registry/policy (`hash`, `sign`, `inspect`, `verify`, `--policy-bundle`); every command accepts `--json` (`lbm-cli/1` envelope) |
| `lbm-mcp` | `lbm-mcp` binary: MCP stdio server exposing `lbm_build`/`lbm_verify`/`lbm_run`/`lbm_prove` to AI agents as a thin CLI adapter; returns verbatim `lbm-cli/1` envelopes, grants no authority (ADR-026) |

KnotLang crates (`knotlang/`, ARCH-003; one-way dependency on `lbm-*`, never the reverse):

| Crate | Role |
|-------|------|
| `knot-source` | `SourceId`, UTF-8 byte `Span` and `SourceFile` with `line_col`/`location` mapping |
| `knot-diagnostics` | stable `K001`–`K1001` diagnostic catalog, `Diagnostic`, `Severity`, `DiagnosticCategory` |
| `knot-ast` | pure syntax `Module` / `Item` / `Stmt` / `Expr` with spans; no semantic judgement |
| `knot-lexer` | span-carrying tokenizer (14 primitives, `hash256`, floats, structural keywords) with `K001` lexical diagnostics |
| `knot-parser` | recoverable recursive-descent parser (`import`, `type`, structured types, `provenance`, `authority`), `K101` syntax diagnostics with exact spans |
| `knot-types` | primitive, composite, function and capability types plus distinct `SemanticType` domains |
| `knot-resolver` | symbol/module resolution, duplicate declarations, relation endpoint checks |
| `knot-material` | `MaterialNode`, typed properties, declared state and provenance (H1) |
| `knot-symbol` | `SymbolNode`, representation kinds and typed properties (H2) |
| `knot-meaning` | `MeaningNode`, intent/scope/priority, authority and evidence policy (H3; compiler never assigns `Verified`) |
| `knot-ksir` | KSIR semantic graph, deterministic canonical bytes, SHA-256 hash and fail-closed decoder |
| `knot-harmony` | H1–H7 three-source verification, tri-state `Valid / Invalid / Undetermined`, evidence records |
| `knot-sema` | AST → KSIR construction, function/expression type checking, Harmony Sema dispatch |
| `knot-lowering` | fail-closed KSIR → BSIR lowering, SSA construction, semantic mapping metadata |
| `knot-compiler` | `compile()` / `compile_file()` pipeline: parse → analyze → lower → encode → verify |
| `knot-cli` | `knot` binary: `--version`, `check`, `build`, `explain`, `inspect`, `verify`, `run`, with `--module-path` for multi-file module graphs, `--target lbm01\|lbm02-sc` for ABI selection and uniform JSON error envelope (`ok:false` ⇒ exit 1) |
| `knot-vectors` | `knot-vectors/1` (`tests/vectors/knotlang.json`) and `knot-vectors-0.2/1` (`tests/vectors/knotlang-0.2.json`) golden conformance vectors with `--write`, `--check`, `--replay` and independent 0.1/0.2 verification and execution |
| `knot-sc-lower` | ADR-034 Stage A lowering: KSIR + Harmony → `LBM02SC` / ABI 2 binary with a hash-pinned three-source Semantic Contract |
| `sc/lbm-sc-core` | `LBM02SC\0` / ABI 2 types, canonical tagged value encoding, section codec and fail-closed decoding |
| `sc/lbm-sc-verifier` | fail-closed V1–V9 verifier issuing the `VerifiedModule` token for 0.2 |
| `sc/lbm-sc-runtime` | deterministic fuel-only interpreter for structured values, `SC-T001`–`SC-T006` traps and `abi_version: 2` execution evidence |
| `sc/lbm-sc-cli` | `lbm-sc-cli verify\|inspect\|run` for `LBM02SC` binaries; rejects `LBM0` |

Dependency rules: `lbm-ir` never depends on the binary crates; the verifier
never depends on the generator; the interpreter never depends on the runtime;
no cycles. The new crates sit above or beside the verifier and add no
dependency to `lbm-verifier`, `lbm-ir` or `lbm-interpreter`.

## Beyond the 0.1.0 core

* **Bounded loops (0.1.1, ADR-005).** `LOOP.BOUND = 0x0305` is a
  non-terminator control instruction that must be the first (and only)
  instruction of a loop-header block with a non-zero `u64` immediate. Back
  edges are legal only to such headers; the interpreter counts header entries
  and traps with `LOOP_BOUND` (4) past the declared bound; static fuel bounds
  are multiplied by the product of all declared bounds. Modules without the
  marker keep the original acyclic behaviour and fixture hashes.
* **Internal calls (0.1.1, ADR-007).** `CALL = 0x0306` is a non-terminator
  instruction whose `u64` immediate names a single-return function of the same
  module. The verifier types operands and result from the callee, rejects
  undefined targets (`INVALID_CALL`) and recursive call cycles
  (`RECURSIVE_CALL`), requires callers to declare callee effects, and charges
  the callee's full static fuel/payload bound. The interpreter runs calls in
  fresh frames sharing one fuel/memory/timeout/output/capability budget; the
  WASM backend emits one WASM function per reachable callee. Modules without
  `CALL` keep their bytes and hashes unchanged.
* **Model-driven generator and repair loop (ADR-015).** An AI-provided
  `ProgramPlan` is a declarative JSON document (data, not authority) lowered
  mechanically to BSIR. Operations cover constants, checked arithmetic and
  comparisons, hashing, `cap_call`, `loop_bound` and acyclic internal `call`
  (0.1.1 `CALL`). `ModelGenerator` supports IR mode and direct-binary mode
  (deliberately reversed sections) which converge on identical canonical bytes
  after receiver-side parsing. `RuleModel` and `PlanModel` are deterministic
  stand-ins. For real models, `generate_with_repair` runs a bounded
  validate-and-repair loop (`DEFAULT_MAX_ATTEMPTS = 3`) over the
  provider-agnostic `RepairingIntentModel` trait: each candidate goes through
  parse → lower → generation policy → canonicalize → verify, every rejection
  (`Rejection { attempt, stage, messages }`) is fed back to the provider, and
  success returns `GeneratedProgram`. `IntentModelAdapter` wraps an existing
  `IntentModel`; `JsonLinesModel` reads one compact-JSON plan per line from a
  sidecar process (no network dependency in the workspace). Example plans in
  `examples/plans/` can be built with `lbm plan build`; the format is
  documented in `docs/guide/authoring-programs.md`.
* **Descriptive proofs (`lbm-proof`, ADR-016).** Properties: `NoTrap`,
  `NoOverflow`, `NoDivisionByZero`, `ReturnsConstant`. Engines: interprocedural
  interval abstract interpretation (acyclic `CALL`s bind callee parameters to
  caller argument abstractions and hull returns; loop-bearing callees defer to
  bounded enumeration), bounded enumeration through the real interpreter
  (`MAX_CASES = 1_000_000`, parallel across up to 16 workers with a
  deterministic smallest-index counterexample), and SMT-LIB2 (`QF_BV`) export
  with `CALL` inlining. `prove_static_certified` emits a re-checkable
  `IntervalCertificate` that `check_interval_certificate` verifies locally
  without running the fixpoint. `solve_with_solver` runs an external solver
  with a wall-clock timeout, re-executes `sat` models on the reference
  interpreter before reporting a counterexample, and maps `unknown` to
  `SolverOutcome::Unknown`. `ProofRecord::verify` re-runs the recorded engine.
  Proofs never change a verification verdict.
* **SCP and trust store (`lbm-scp`, ADR-012).** Capsules carry canonical
  modules, capability requests and opaque evidence references. Capsule wire v2
  adds `issued_at` and a 16-byte `nonce` while v1 still decodes; `accept`
  re-parses and re-verifies every module under the receiver's policy; requests
  are never grants, evidence never affects the verdict, signatures prove
  origin/integrity only, and `compose` produces a new capsule that must be
  accepted from scratch. `TrustStore` supports several keys per signer id
  (rotation overlap), validity windows that fail closed when no receiver clock
  is supplied, and revocation; `FreshnessPolicy` + stateful `ReplayWindow`
  (`accept_with_replay`) enforce capsule age, future skew, optional nonce and
  replay rejection. Execution evidence can be host-signed as `SignedEvidence`
  (Ed25519 over the evidence digest; binary encode/decode/verify). Key rotation
  and incident procedures are in `docs/operations/KEY-MANAGEMENT.md`.
* **Registry (`lbm-registry`).** Content-addressed by `ModuleHash`, with
  pinned logical identity, audit records (self-checking digests), revocation
  retained for audit, deterministic persistence (`registry.lbmreg` +
  `objects/<hash>.lbm`) and fresh verification on `instantiate` under the
  caller's own policy. Persistence is crash-safe (ADR-009): atomic
  temp→fsync→rename replacement with directory fsync, objects written before
  the index, advisory writer lock (`RegistryLock::acquire`,
  `save_to_dir_locked`), stale `.tmp` recovery, byte-for-byte object
  re-validation on load (`CorruptObject`), and a format-version gate with a
  `migrate_image` hook.
* **Deterministic deadlines (ADR-010).** Execution is fuel-only and reads no
  wall clock by default (`ExecutionConfig::timeout_ms == 0`);
  `timeout_ms > 0` opts into a wall-clock guard capped by the module budget.
  Active guards pass or `None` (fuel-only) to
  `CapabilityHost::invoke_within(request, budget)`; a budget-aware host stops
  with `CAPABILITY_TIMEOUT`, the interpreter re-checks the deadline after the
  call and discards a late result/emission as `Timeout`. A host that ignores
  its budget still blocks the calling thread — documented, not hidden.
* **Security gate (ADR-011).** `fuzz/` holds five 0.1 TCB cargo-fuzz targets
  (`parser`, `verifier`, `runtime`, `capsule`, `registry`), six ARCH-003 /
  LBM 0.2 Stage A targets (`knot_parse`, `knot_ksir_decode`,
  `knot_compile_pipeline`, `lbm_sc_decode`, `lbm_sc_verify`, `lbm_sc_run`) and
  the non-normative 0.2 prototype target `capval_codec`, all with committed seed
  corpora under `fuzz/corpus/`; `scripts/fuzz-targets.sh` runs them against a
  scratch copy. `deny.toml` + `cargo audit`/`cargo deny check` gate
  advisories, licenses, wildcards and sources; `scripts/sbom.py` emits a
  deterministic CycloneDX 1.5 SBOM; `SECURITY.md` documents disclosure and
  scope; CI covers Linux/macOS/Windows × stable/1.85; `.github/workflows/
  release.yml` builds tag releases with `SHA256SUMS`, keyless Sigstore
  signatures and build provenance attestations (`docs/RELEASE.md`).
* **WASM backend (`lbm-wasm`, diagnostic-only per ADR-013).** Translates
  verified pure numeric functions into a standalone WASM module exporting
  `run` and a `trap` global; every function reachable through `CALL` becomes
  its own WASM function. Emission rejects effects, unsupported types/returns
  and every opcode outside `CONST.U64`, arithmetic/comparison, `CALL`,
  `LOOP.BOUND`, branches/return/trap. It has no fuel/memory metering, no
  capability channel and is never called by `lbm-runtime` or `lbm run`; it
  exists for differential testing of the numeric fragment and is validated
  under Node.js against the interpreter (skipped if Node is unavailable). The
  reference interpreter driven by `lbm-runtime` is the only production
  execution engine.
* **Deterministic fuzzing (`lbm-fuzz`).** Dependency-free xorshift64* campaign
  over module bytes, capsules and registry images; checks panic-freedom,
  canonicalization idempotence, encoder/decoder agreement, verifier report
  consistency and container round-trips. Failures report seed/iteration/input;
  CI runs a 100k-input job. The same invariant bodies are exposed as
  `fuzz_parser` / `fuzz_verifier` / `fuzz_runtime` / `fuzz_capsule` /
  `fuzz_registry` for the coverage-guided cargo-fuzz targets, whose committed
  seed corpora are generated by `lbm-fuzz --write-corpus fuzz/corpus` and
  replay-tested. The 0.2 prototype has its own deterministic
  `lbm-capval fuzz` campaign (20k inputs in `scripts/check.sh`) sharing the
  `capval_codec` invariants; it is not part of the 72-hour TCB gate.
* **Machine-readable CLI and observability (ADR-017).** Every `lbm` command
  accepts `--json` and prints one envelope
  `{"schema":"lbm-cli/1","command":...,"ok":bool,"data":...,"error":...}`;
  errors keep the envelope and the existing exit codes. `run --json` includes
  typed outputs, evidence digest, evidence record and the execution event
  list. The library exposes `ExecutionEvent` (`FunctionEntered`,
  `FunctionReturned`, `CapabilityRequested`, `TrapRaised`, `Finished`), an
  object-safe `EventSink` (`NoopEventSink`, `Vec<ExecutionEvent>`) and
  `execute_with_events` / `Runtime::run_with_events`; events are descriptive
  and cannot alter execution. `DiagCode::ALL` and
  `docs/specification/DIAGNOSTICS-0.1.md` document every diagnostic code.
  Schema and event details are in `docs/guide/observability.md`.
* **Performance baseline and verified-module cache (ADR-018).** `lbm-bench`
  measures parse, canonicalize, verify, execute, runtime, interval/bounded
  proof, capsule and registry paths in release mode; `bench/baseline.json`
  (`lbm-bench/1`) stores reference ns/op numbers and `./scripts/bench.sh`
  fails on regression beyond a factor (default 2.0 locally, 10.0 in the CI
  `bench` job). `VerificationCache` is an opt-in bounded FIFO cache keyed by
  `(module_hash, policy_hash)`. Interpreter operands are borrowed from the SSA
  environment instead of cloned; procedure in `docs/operations/PERFORMANCE.md`.
* **API and documentation governance (ADR-019).** Every library crate keeps
  `#![deny(missing_docs)]` alongside `#![forbid(unsafe_code)]`, CI runs
  `RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps`, and
  `docs/SEMVER.md` defines the semver policy, changelog discipline and the
  four version axes. In particular **"0.1.1 extension" is a specification
  revision, not a crate or format version**: modules using `LOOP.BOUND`/`CALL`
  remain module format 0.1.0 / ABI 1, and `lbm --version` prints the CLI
  version, module format (0.1.0) and ABI (1) separately. `CHANGELOG.md`
  records user-visible changes under `Unreleased`.
* **Signed policy bundles and policy operations (P1-6, ADR-021).**
  `SignedPolicy` in `lbm-scp` distributes a `VerifyPolicy` with a deterministic
  binary encoding and an Ed25519 signature over
  `"LBM-POLICY-SIGNATURE-V0.1" || policy_hash`. Decode rejects stale embedded
  hashes (`PolicyHashMismatch`), unsorted grants, unknown effect bits and
  trailing bytes; `TrustStore` verification reuses the capsule rotation,
  validity-window and revocation rules. CLI `lbm policy hash|sign|inspect|
  verify` plus `--policy-bundle <file> --policy-key/--policy-hash
  [--policy-signer]` on every policy-taking command. A bundle signature proves
  distribution origin only — the receiver's verifier remains authoritative.
  Procedures: `docs/operations/POLICY.md` and `docs/operations/KEY-MANAGEMENT.md`.

## Guarantees and limits

* The 0.1 core capability vocabulary is `FILE_READ`, `HASH_COMPUTE`,
  `MEMORY_ALLOC`, `OUTPUT_EMIT`. The opt-in broker (ADR-025) adds
  `FILE_WRITE`, `NET_CONNECT`, `CLOCK_READ` and `CRYPTO_SIGN` under explicit
  host grants, sandbox rules, quotas and audit; the default policy remains
  deny-all. `NETWORK`, `PROCESS_SPAWN`, `NET_SEND`, `RANDOM_READ` and
  `EXTERNAL_STATE_MUTATION` remain unrepresentable even though their effect
  bits exist in `EffectSet`.
* Unknown opcodes are rejected. Terminators may not appear as instructions.
* Cycles are allowed only through headers declaring a legal `LOOP.BOUND`; back
  edges to undeclared targets remain `UNBOUNDED_LOOP`. The bound is enforced by
  the interpreter (trap `LOOP_BOUND = 4`) and mirrored by the WASM backend; it
  is an explicit visit bound, not a semantic termination proof.
* Default policy is deny-all: `PURE` effects, no capability grants. A module
  holds only *claims*; the host policy and the `CapabilityHost` hold authority.
* Capability lifecycle is enforced at call time, before quota is charged or the
  host is invoked: `grant_state` reads the host's logical clock (`now()`) and
  revocation oracle (`is_revoked()`); a grant with `expiry != 0` expires when
  `now >= expiry` and fails closed when the host has no clock, while a
  non-empty `revocation_id` reported by the host yields
  `CAPABILITY_REVOKED`. `expiry == 0` never expires; default hosts report no
  clock and nothing revoked.
* Budgets are enforced twice: static estimates at verification, and interpreter
  metering at runtime (`min(caller config, module budget)` for fuel, memory and
  the opt-in wall-clock guard). Fuel is the deterministic deadline; the
  wall-clock guard is off by default and its `Timeout` is timing-dependent by
  definition. `input_limit` is checked before execution; `output_limit` is
  checked before the `OUTPUT_EMIT` host call, so an over-limit emission never
  reaches the host. Arithmetic is checked; overflow and division by zero trap.
* Registry persistence never exposes a torn write: files are replaced
  atomically and objects are written before the index; `load` re-validates
  every referenced object, and a missing/altered object is an error rather
  than a silent fallback. The writer lock is advisory and an orphaned lock
  fails closed until an operator removes it (ADR-009).
* Modules may declare several functions; `Runtime::run` executes the first and
  `Runtime::run_function` selects a function by id. Internal `CALL`s are
  acyclic and share the caller's budgets; recursion is rejected statically.
* Unknown TLV tags are rejected in 0.1, including non-critical ones.
* A signature proves origin/integrity of bytes only, never permission. A module
  cannot ship its own proof; EVIDENCE/DATA/VIEW extras are preserved but ignored
  by the verifier. Stored registry records, SCP requests/evidence and proof
  records never substitute for verification.
* `VerifiedModule` is constructible only by `lbm-verifier` and is bound to one
  `policy_hash`; the runtime re-checks acceptance, policy hash and module hash
  before every execution.

## Documentation

| Document | Content |
|----------|---------|
| `docs/guide/use-cases.md` | task-oriented tour: 8 real scenarios (author, security owner, policy admin, audit, supply chain, operator, CI/SDK, AI agent) with commands and visible results |
| `docs/guide/performance-productivity.md` | honest performance vs productivity analysis: measured micro-benchmarks, comparison with general-purpose languages, and graded marketing claims with pilot-readiness caveats |
| `docs/guide/production-validation.md` | killer scenario (AI-agent commit-zone gateway) and a five-stage, gated path to production validation with concrete SLOs |
| `docs/guide/SHADOW-GATEWAY.md` | shadow verification gateway: input records, never-execute boundary, sanitization runbook, `lbm-shadow-report/1` schema and `stage1-real-traffic` promotion rule |
| `docs/guide/SOAK.md` | sustained soak harness: real workload, RSS/latency/registry/drift sampling, `lbm-soak-report/1` schema, 7×24 runbook and `stage2-soak` rule |
| `docs/guide/ROLLOUT.md` | graded rollout evidence: sanitized phase records, `lbm-rollout-report/1` schema, `lbm-rollout record/check` and `stage3-rollout` promotion rule |
| `docs/guide/LIVE-RELEASE-TRUST.md` | live release trust evidence: `cosign verify-blob` + `gh attestation verify` capture for a real tagged release, report schema and `stage3-live-release-trust` rule |
| `docs/guide/commit-zone-demo.md` | reproducible agent commit-zone demo: injected note → rejected plan → verify/prove → broker audit → signed evidence |
| `docs/guide/DEMO-SCENARIOS.md` | three capability demos (`scripts/demo-scenarios.sh`): 0.1/0.2 functional determinism, dual-stack performance baselines and fail-closed security boundaries |
| `docs/guide/EXAMPLES.md` | runnable KnotLang examples (`examples/knotlang/`, `scripts/examples.sh`): Harmony ledger, capability authority, multi-file linking, 0.2 structured values, CFG-inlined branch helpers, deterministic Snake step kernel, generated host stubs, standard library catalog and fail-closed cases |
| `docs/guide/HOST-STUBS.md` | generate Python/Rust host skeletons and evidence verifiers from 0.2 `entry_signature` / `input_template` (`scripts/gen-host-stub.py --self-test`) |
| `docs/guide/STDLIB.md` | curated pure standard library modules (`stdlib/knotlang/`: `math`, `logic`, `option`, `result`, `array`, `bytes`; 41 `pub fn` including 10 ADR-039 generic APIs) with target compatibility and `--require-pub` usage |
| `docs/guide/FORMATTER.md` | deterministic whitespace-only, token- and comment-preserving `knot fmt` (`--check` / `--write`) |
| `docs/guide/LSP.md` | Python-stdlib-only LSP 3.17 bridge (`scripts/knot-lsp.py --stdio`): diagnostics, formatting, generic-aware document symbols, definition, signature help, symbol-aware completion and hover backed by the `knot` CLI |
| `docs/guide/TEST-CASES.md` | 99-case KnotLang test table: capability × scenario matrix with concrete inputs, expected diagnostics/traps/hashes, priority and automated anchors |
| `docs/guide/differential-oracle.md` | Stage 1 oracle: generated plan corpus, native/interpreter/WASM cross-checks and canonical/hash/verdict invariants |
| `docs/security/RED-TEAM-CORPUS.md` | deterministic prompt-injection plan corpus: ten attack families, deny-all gateway rejection, benign control and triage |
| `docs/security/CHAOS-CAMPAIGN.md` | Stage 2 fault injection: 13 fail-closed cases across binary/capsule/registry/capability/deadline boundaries, report and triage |
| `docs/security/RELEASE-PROOF.md` | offline release integrity: checksum chain, SBOM structure and Sigstore bundle digest binding, with a 13-tamper fail-closed campaign |
| `docs/guide/slo-baseline.md` | Stage 3 local baseline: verification P99, evidence completeness and tamper rejection, proof turnaround, capability escapes |
| `docs/security/RELEASE-GATE.md` | single go/no-go decision over all Stage 0–3 evidence: pilot vs production mode, ADR waivers, open items and tamper detection |
| `docs/security/FLYWHEEL.md` | Stage 4 data flywheel: rejected plans become fuzz seeds, manifest and replay checks |
| `docs/security/EXTERNAL-REVIEW-PACKAGE.md` | ready-to-send third-party review package: TCB scope, threat map, artifacts, finding handling and engagement checklist (review not yet performed, ADR-020) |
| `docs/operations/PILOT-ROLLOUT.md` | controlled pilot playbook: shadow → canary → GA phases, sanitization, SLOs, kill switch, evidence retention and exit checklist |
| `docs/TRANSPARENCY.md` | generated evidence snapshot: campaigns, waivers, open work and the local data-flywheel loop |
| `docs/guide/INSTALL-VERIFICATION.md` | offline install verification of the unpacked release binary (exit criterion 6) |
| `docs/guide/COMPAT.md` | P2-6 forward-compatibility analysis: unknown tags, negotiation and migration checks |
| `docs/guide/GOLDEN-VECTORS.md` | P2-5 golden conformance vectors: `lbm-vectors/1` schema, four families and replay instructions for third-party implementations |
| `docs/guide/JSON-SCHEMA.md` | JSON Schema manifest, supported Draft 2020-12 subset and structural validation of committed exports (`lbm-schema`) |
| `docs/guide/DELEGATION.md` | P2-4 capability delegation chains: token format, attenuation lattice, verification, CLI and honest boundaries |
| `docs/guide/authoring-programs.md` | user guide: authoring `ProgramPlan` JSON, bounded loops and calls, CLI build/verify/run with typed inputs, policy flags and capability lifecycle |
| `SECURITY.md` | vulnerability reporting, scope, verification controls, embedder hardening |
| `docs/security/SECURITY-REVIEW-CHECKLIST.md` | Stage 0 external review scope, evidence and exit criteria (ADR-020; review not yet performed) |
| `docs/security/FUZZ-CAMPAIGN.md` | reproducible 72-hour cargo-fuzz campaign, artifacts, triage and gate closure (ADR-023; campaign not yet run) |
| `docs/RELEASE.md` | release runbook: pipeline stages, cutting a release, verifying signed artifacts, rollback |
| `docs/SEMVER.md` | versioning policy: crate semver rules, public API definition, changelog discipline, specification revision vs module format/ABI, auxiliary schema ids |
| `CHANGELOG.md` | user-visible changes (Keep a Changelog; `Unreleased` section for pending entries) |
| `docs/guide/observability.md` | `lbm-cli/1` JSON envelopes, execution events, sink composition, diagnostic reference |
| `docs/operations/PERFORMANCE.md` | benchmark harness, baseline and regression gate, verification cache, interpreter allocation notes, cross-language comparison methodology and results |
| `docs/operations/POLICY.md` | signed policy bundles: wire format, CLI, distribution/pinning, rotation and policy incident runbooks |
| `docs/operations/REGISTRY-SERVICE.md` | `lbm-registry-server`: config, bearer tokens, roles, tenant quotas, API, retention and audit |
| `docs/operations/CAPABILITY-BROKER.md` | `lbm-broker`: config, sandbox rules, host integration, audit and limits |
| `docs/operations/MCP-SERVER.md` | `lbm-mcp`: client config, handshake, four tools, argv mapping, `lbm-cli/1` result envelope and security model |
| `docs/decisions/ADR-026-mcp-agent-interface.md` | MCP stdio server decision: thin CLI adapter, no new dependencies, no authority change |
| `docs/ROADMAP-production.md` | prioritized production-readiness plan (P0/P1/P2 gaps, milestones, exit criteria) |
| `docs/specification/LBM-0.1.md` | overview, pipeline, frozen decisions, dependency DAG, deviations, acceptance mapping |
| `docs/specification/BSIR-0.1.md` | semantic IR, block arguments, terminators, bounded loop headers, effect/capability model |
| `docs/specification/TYPE-0.1.md` | type table and type kinds |
| `docs/specification/OPCODE-0.1.md` | opcode ids, signatures, costs, effects, `LOOP.BOUND` semantics |
| `docs/specification/BINARY-0.1.md` | header, section table, TLV tags, canonicalization, hash domains |
| `docs/specification/VERIFIER-0.1.md` | policy, six check families, diagnostics, acceptance |
| `docs/specification/EFFECT-0.1.md` | effect bits, declared vs actual effects, capability grants, delegation, hosts |
| `docs/specification/RESOURCE-0.1.md` | budgets, fuel cost model, static estimate with loop multiplier, runtime meters |
| `docs/specification/EVIDENCE-0.1.md` | report, certificate, execution evidence, Ed25519 envelope, HumanView |
| `docs/specification/PROOF-0.1.md` | properties, three proof engines, records, trust boundary |
| `docs/specification/SCP-0.1.md` | capsule wire format, signature envelope, receiver acceptance, composition |
| `docs/specification/REGISTRY-0.1.md` | model, audit records, revocation, image format, re-verification on instantiation |
| `docs/specification/WASM-0.1.md` | supported fragment, exports, trap global, control-flow encoding, tests |
| `docs/specification/FUZZ-0.1.md` | deterministic campaign, generator, invariants, CLI, limits |
| `docs/specification/DIAGNOSTICS-0.1.md` | reference table of every `DiagCode` and its meaning |
| `docs/specification/CAP-VALUES-0.2-DRAFT.md` | non-normative 0.2 draft: prototype capability-value rules, structured control flow, cross-module components, diagnostics, encodings and open questions |
| `docs/specification/KNOTLANG-0.1.md` | KnotLang language v0.1: lexical grammar, module header, imports/type declarations, structured types, three-source declarations, Harmony gate, CLI, stable diagnostics and reference program |
| `docs/architecture/KNOT-LBM-ARCH-003.md` | KnotLang + LBM unified Rust architecture specification v0.3: KSIR three-source semantics, Harmony Sema, Lowering, LBM 0.1 backend and phase gates (implemented across Phases 0–6) |
| `docs/architecture/system-architecture.md` | layers, data flow, trust-boundary objects |
| `docs/architecture/trust-model.md` | parties, threats, TCB, out-of-scope |
| `docs/architecture/execution-model.md` | lifecycle, semantics, budgets, traps, evidence |
| `docs/decisions/ADR-001-ir.md` | why an in-tree BSIR |
| `docs/decisions/ADR-002-binary.md` | why fixed header + TLV, and the recorded field-shape decisions |
| `docs/decisions/ADR-003-runtime.md` | why a Rust interpreter + explicit runtime/broker |
| `docs/decisions/ADR-004-verification.md` | why six check families, policy-bound tokens, non-authoritative evidence |
| `docs/decisions/ADR-005-bounded-loops.md` | `LOOP.BOUND` extension: rules, static multiplier, alternatives |
| `docs/decisions/ADR-006-post-0.1-boundaries.md` | boundaries for proof, SCP, registry, WASM, fuzz |
| `docs/decisions/ADR-007-internal-calls.md` | `CALL` extension: acyclic call graph, typing, effects, budgets, alternatives |
| `docs/decisions/ADR-008-capability-lifecycle.md` | capability expiry and revocation enforced at call time via host clock and revocation oracle |
| `docs/decisions/ADR-009-registry-durability.md` | crash-safe registry writes, writer lock, object integrity on load, format-version migration hook |
| `docs/decisions/ADR-010-deterministic-deadlines.md` | fuel-only default, opt-in wall-clock guard, host-call budgets and post-call deadline enforcement |
| `docs/decisions/ADR-011-security-gate.md` | cargo-fuzz targets/corpora, audit/deny/SBOM gate, CI matrix, advisory upgrade, signed release workflow |
| `docs/decisions/ADR-012-trust-store-and-signed-evidence.md` | multi-key trust store with rotation/revocation, capsule v2 freshness/replay, host-signed evidence |
| `docs/decisions/ADR-013-production-execution-engine.md` | interpreter is the only production engine; WASM is diagnostic-only |
| `docs/decisions/ADR-015-repairing-model-generation-loop.md` | provider-agnostic bounded validate-and-repair generation loop and JSON-Lines sidecar bridge |
| `docs/decisions/ADR-016-proof-engine-depth.md` | solver invocation with model validation, interprocedural interval, certificates, parallel deterministic BMC, SMT call inlining |
| `docs/decisions/ADR-017-cli-json-and-events.md` | `lbm-cli/1` JSON envelopes, execution events and object-safe sink, diagnostics reference |
| `docs/decisions/ADR-018-performance-baseline-and-cache.md` | dependency-free benchmark harness, committed baseline and CI gate, verified-module cache, operand borrowing |
| `docs/decisions/ADR-019-api-and-documentation-governance.md` | semver policy, version-axis clarity, changelog discipline, `missing_docs` and rustdoc gates |
| `docs/decisions/ADR-020-external-review-waiver.md` | P0-7 waiver: no independent security review performed; pilot-scoped risk acceptance and compensating controls |
| `docs/decisions/ADR-021-signed-policy-bundles.md` | `SignedPolicy` bundles, CLI policy surface, trust boundary and dependency direction |
| `docs/decisions/ADR-022-p2-deferred.md` | P2 platform/ecosystem items deferred beyond the 0.1 production milestone |
| `docs/decisions/ADR-023-fuzz-campaign-gate-waiver.md` | 72-hour fuzz campaign gate not run; pilot waiver and public-release requirement |
| `docs/decisions/ADR-024-registry-service.md` | single-node authenticated registry service: auth, tenants, quotas, retention, audit and explicit non-goals |
| `docs/decisions/ADR-025-brokered-capabilities.md` | opt-in brokered `FILE_WRITE`/`NET_CONNECT`/`CLOCK_READ`/`CRYPTO_SIGN`: sandbox, quotas, audit and trust boundary |
| `docs/decisions/ADR-026-mcp-agent-interface.md` | MCP stdio server as a thin CLI adapter with no authority change |
| `docs/decisions/ADR-027-compat-tooling.md` | P2-6 read-only forward-compatibility analysis without a 0.1 format change |
| `docs/decisions/ADR-028-golden-vectors.md` | P2-5 in-repository golden conformance vectors, drift and replay |
| `docs/decisions/ADR-029-capability-delegation.md` | P2-4 additive host-side signed, attenuating delegation chains |
| `docs/decisions/ADR-030-capability-values-draft.md` | proposed 0.2 draft prototype for capability values and hash-pinned components (non-normative, 0.1 unchanged) |
| `docs/decisions/ADR-033-0.2-semantic-baseline.md` | proposed semantic decisions for 0.2 draft §10 (control flow, derivation, quota, cross-module and migration baseline) |
| `docs/decisions/ADR-034-0.2-semantic-contract-proposal.md` | accepted Stage A additive `LBM02SC\0` / ABI 2 Semantic Contract revision: structured values, hash-pinned three-source contract, capability-values separation and promotion gates (`docs/specification/LBM-0.2-SEMANTIC-CONTRACT-DRAFT.md`) |
| `docs/decisions/ADR-031-production-evidence-tooling.md` | production-validation evidence tooling: shadow gateway, soak harness, live release-trust capture, gate promotion rules and review/pilot documents |
| `docs/decisions/ADR-035-bounded-loops-proposal.md` | proposed / NOT ADOPTED: evaluation of KnotLang bounded loops and mutable local state; keeps the pure functional rule kernel + host-driven frame loop |
| `docs/decisions/ADR-036-module-visibility.md` | accepted (compiler-only, backward-compatible): `pub`/`private` soft keywords, `owner_module` export table and optional `--require-pub` strict mode |
| `docs/decisions/ADR-037-arithmetic-overflow-trap.md` | accepted (Stage A semantic hardening, append-only): checked `u64` add/sub/mul with stable `SC-T007 ArithmeticOverflow` trap, no silent wrapping |
| `docs/decisions/ADR-038-stage-a-bitwise-and-bytes-primitives.md` | accepted (Stage A expressiveness, append-only): bitwise and `bytes` opcodes `35..43`, `SC-T008 ShiftOverflow` and `SC-T009 BytesLimitExceeded`, specification v0.2.2 |
| `docs/decisions/ADR-039-frontend-generic-function-monomorphization.md` | accepted (compiler-only, backward-compatible): generic function declarations and explicit/inferred type arguments with deterministic frontend monomorphization, zero ABI drift |
| `docs/operations/KEY-MANAGEMENT.md` | trust-store rotation/overlap, revocation and host signing key procedure |

## Examples and checks

```sh
# author programs from declarative plans (also try examples/plans/file_digest.plan.json)
cargo run -p lbm-cli -- plan build examples/plans/arithmetic.plan.json -o /tmp/arithmetic-plan.lbm
cargo run -p lbm-cli -- prove /tmp/arithmetic-plan.lbm --function 0 --property returns:2097152
cargo run -p lbm-cli -- plan build examples/plans/sum_with_helper.plan.json -o /tmp/sum.lbm
cargo run -p lbm-cli -- run /tmp/sum.lbm --input u64:4

# end-to-end SDK tour: dual-mode generation, verification, execution, evidence, HumanView
cargo run -p lbm-sdk --example end_to_end

# side-rail lifecycle: model plan, bounded proof, registry persistence, signed capsule, WASM
cargo run -p lbm-sdk --example lifecycle

# one-shot local gate: fmt check + clippy -D warnings (plus the MSRV clippy when
# the 1.85.0 toolchain is installed) + workspace tests + 20k fuzz inputs
./scripts/check.sh

# rebuild tests/fixtures/*.lbm from the built-in examples
./tools/regenerate-fixtures.sh

# security gate: advisories, license/ban/source policy, deterministic SBOM
cargo audit
cargo deny check
python3 scripts/sbom.py --check > /dev/null

# dual-stack performance regression gates (0.1 + 0.2 Stage A)
./scripts/bench.sh 2.0
./scripts/bench-sc.sh 2.0
./scripts/bench-compare.sh --skip-competitors

# reproducible functional / performance / security capability demos
./scripts/demo-scenarios.sh

# runnable KnotLang examples with independent oracles and fail-closed cases
./scripts/examples.sh

# play a Snake-style deterministic Kernel verified by KnotLang / LBM02SC
python3 examples/knotlang/06-snake-kernel/play.py --interactive

# Stage A CFG-inlined branch helpers with structured values
./scripts/examples.sh --example branch-helpers

# generate Python/Rust host skeletons and evidence verifiers
./scripts/examples.sh --example host-stubs

# coverage-guided fuzzing (needs nightly + `cargo install cargo-fuzz --locked`)
./scripts/fuzz-targets.sh 10
```

CI (`.github/workflows/ci.yml`) runs `scripts/check.sh` on Linux, macOS and
Windows for both stable Rust and the MSRV 1.85.0, plus a `docs` job
(`RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps`), a `bench` job
(`./scripts/bench.sh 10.0` and `./scripts/bench-sc.sh 10.0`), a `fuzz` job (`cargo test -p lbm-fuzz` and a
100k-input campaign), a `fuzz-targets` job (cargo-fuzz, 20 s per target) and a
`security` job (cargo-audit, cargo-deny, CycloneDX SBOM artifact). Tags `v*`
trigger `.github/workflows/release.yml`
(tests + release binary per OS, archives with docs, SBOM, `SHA256SUMS`,
keyless Sigstore signature bundles, build provenance attestations and a GitHub
Release; see `docs/RELEASE.md`). The WASM differential tests automatically run
when `node` is on `PATH` and otherwise skip execution while keeping the
pure-Rust structural checks.

## Testing

`cargo test --workspace` runs 973 tests: crate unit/integration tests (including
15 MCP protocol/round-trip tests, 4 KnotLang parser corpus tests, 18 Harmony H1–H7 tests, 11 KnotLang sema tests, KSIR codec
round-trip/untrusted-input tests, Harmony Sema H1–H7 tests, KSIR→BSIR lowering
rejection/determinism tests and `knot-cli` end-to-end tests) plus
thirty-eight integration suites in `tests/suite/tests/`:

* `binary.rs` — framing, bounds, ordering, overlap, per-section hashes, TLV rules
* `verifier.rs` — every check family, positive and negative cases
* `runtime.rs` — execution, limits, traps, capability mediation and lifecycle
  (expiry/revocation refused before the host is invoked), policy binding
* `interoperability.rs` — fixtures, pinned hashes, dual-mode convergence,
  HumanView traceability, forged-proof rejection, Ed25519 envelope
* `fuzz_smoke.rs` — deterministic mutation smoke runs (no panics, bounded time)
* `loops.rs` — bounded loops: verification, runtime traps, fuel multiplier,
  malformed `LOOP.BOUND` declarations
* `calls.rs` — internal `CALL`: typing from the callee, undefined target,
  recursion/diamond call graphs, effect propagation, interprocedural fuel and
  payload bounds, callee loop traps, bounded proofs across calls
* `model_generator.rs` — declarative plans (including `loop_bound` and `call`
  ops, shipped example plans and verifier-side call checks), `RuleModel`,
  dual-mode convergence, policy checks
* `scp.rs` — capsule canonical bytes, tampering/order rejection, receiver
  acceptance, signatures, requests/evidence non-authority, composition
* `registry.rs` — content addressing, audit records, revocation, persistence
  and fresh re-verification on instantiation
* `registry_durability.rs` — atomic saves, stale-temp recovery, object
  integrity on load, truncated/newer format rejection, writer lock and
  concurrent/threaded contention
* `deadlines.rs` — fuel-only determinism with slow hosts, opt-in wall-clock
  guard, module-budget capping, host-call budgets, cooperative
  `CAPABILITY_TIMEOUT` and late-result/emission discard
* `wasm.rs` — WASM structural validity and Node.js differential execution
  against the interpreter, including multi-function `CALL` modules and the
  shipped loop + call plan (skipped without Node)
* `trust.rs` — trust store rotation/validity/revocation, capsule v2 freshness/replay, signed evidence
* `model_repair.rs` — bounded validate-and-repair loop, typed rejections, JSON-Lines candidate bridge, adversarial plans
* `observability.rs` — runtime events, sink composition, diagnostic reference coverage
* `performance.rs` — `VerificationCache` behaviour and benchmark baseline schema
* `governance.rs` — per-crate lint gates (`forbid(unsafe_code)`, `deny(missing_docs)`), versioning/changelog documents, and policy/waiver record assertions
* `policy.rs` — signed policy bundles: deterministic encoding, signature/tamper binding, malformed-input rejection, trust-store rotation/revocation, and verifier authority over signed policies
* `p2_broker.rs` — brokered `FILE_WRITE` end to end under a verified module, sandbox/audit assertions, and continued rejection of unknown operations
* `p2_service.rs` — HTTP registry service: health, bearer authentication, register/list/instantiate/revoke, and access-log assertions
* `commit_zone.rs` — agent commit-zone gateway demo: rejected injected plan, verify/prove, broker audit and signed evidence
* `differential.rs` — Stage 1 three-way oracle over synthetic and adversarial plans
* `redteam.rs` — ten injected-intent attack families rejected under deny-all policy, benign control
* `chaos.rs` — Stage 2 fail-closed fault injection across binary/capsule/registry/capability/deadline boundaries
* `release_proof.rs` — offline release integrity and 13-tamper fail-closed campaign
* `slo.rs` — Stage 3 local SLO baseline and aggregated capability escapes
* `release_gate.rs` — pilot/production go/no-go aggregation and tamper detection
* `flywheel.rs` — rejected plans to replayable fuzz seeds and transparency honesty
* `install_check.rs` — offline install verification evidence and version envelope
* `compat.rs` — P2-6 unknown-tag classification, negotiation and framing rejection
* `vectors.rs` — golden vectors drift, replay, tamper rejection and digest stability
* `delegation.rs` — P2-4 delegation chains: campaign report, attenuation, policy bits, trust anchoring, revocation/windows and module binding
* `capval.rs` — 0.2 draft prototype: campaign snapshot, affine ownership/escapes, effect bounds, static/runtime derivation rules, lifecycle/quotas, control-flow ownership including branch result joins/yield, nested loop-carried bindings, early loop exit with `break`, early `Return` from loops, carried bound monotonicity, step budget and prototype codec
* `capval_component.rs` — 0.2 draft prototype: component campaign snapshot, hash-pinned imports/exports, cross-module capability flow and shared root pools, link/verify/runtime rejection paths and component codec
* `schema.rs` — JSON Schema validation of committed exports, manifest uniqueness and `$schema`/`$id`/`schema` self-description
* `knotlang.rs` — ARCH-003 Phase 0–6 conformance: T1–T8 semantic cases, stable `K001`–`K1001` catalog, dependency direction and lint gates, KSIR canonical hash/round-trip, `Verified` authority rejection, lowering rejection, determinism and LBM 0.1 compatibility

Crate-level suites: `lbm-proof` (9 tests: static proofs, bounded proofs,
counterexamples, record forgery, SMT script obligations, certificates and
solver invocation), `lbm-fuzz` (6 campaign tests including committed
cargo-fuzz corpus replay and drift checks), `lbm-cli` (13 black-box CLI
tests covering prove/SMT/records, JSON envelopes,
WASM output, capsule build/inspect/tamper rejection, the registry
add/list/instantiate/revoke/audit lifecycle and lock/corruption fail-closed
behaviour, typed `run --input` / `--function`, `plan build` in IR and
direct-binary modes, policy flags for capability plans, capability lifecycle
`--now` / `--revoke`, `policy hash/sign/inspect/verify` and `--policy-bundle`
authentication, JSON envelopes and version/help output), plus unit tests in `lbm-hash`,
`lbm-memory`, `lbm-opcode`, `lbm-resource`, `lbm-capability` (including
`invoke_within` default delegation) and `lbm-sdk`; `lbm-shadow` (28 tests:
corpus counting/labels, CLI `run`/`check` and tamper rejection), `lbm-soak` (19
tests: percentile and eligibility rules, report validation and a short live
soak), `lbm-rollout` (12 tests: five-phase eligibility, threshold breaches,
policy drift and tamper detection) and `lbm-live-trust` (23 tests: 13
cross-platform unit/integration checks and 10 unix-only fake-tool end-to-end
cases).

Pinned example hashes (canonical bytes are byte-identical across processes
and unchanged by the 0.1.1 extension):

| Example | ModuleHash |
|---------|------------|
| arithmetic | `5fbdceb9734dd2d4131295f0b46efccd1d17555efd356da9ee813f1de9ae8e5e` |
| file-digest | `0de0111392e2138679e6946ed07906d5f4f368c1354c1cbbde649cc3a5622b37` |
| branch | `1c4ae009c6c1f2f41edb5a4a245e0b8f14c323f9fd7e3838032cc79ef5cf026d` |
| division | `66300b71893bfd52184c9470e577213bda45f7fadecd1da1d55a9f6e4069bfa5` |
| emit | `b59d3be10e44141831dc2837a5d81988ba173126925dd5a375c48fa77633eb6b` |

`tests/fixtures/*.lbm` are generated from those examples with `lbm build`.

## Status

Delivered: the full 0.1 core (spec, binary format, parser, canonicalizer,
encoder, hash domains, pinned fixtures, verifier, interpreter/runtime,
evidence, HumanView, generator boundary, SDK, CLI) and the subsequent
extensions — bounded loops, acyclic internal calls, model-driven generator,
descriptive proofs, SCP exchange, semantic registry, numeric WASM backend,
deterministic fuzzing in CI. End-user authoring is available through
`lbm plan build` (IR and direct-binary modes), typed `lbm run --input` /
`--function`, policy flags for capability-using modules, and call-time
capability lifecycle enforcement (host clock + revocation oracle, CLI
`--now` / `--revoke`), documented in `docs/guide/authoring-programs.md` with
example plans in `examples/plans/`.

Production-readiness work is tracked in `docs/ROADMAP-production.md`:
**done** — P0-1 capability lifecycle (ADR-008), P0-4 registry durability
(ADR-009), P0-2 deterministic deadlines and host-call budgets (ADR-010),
P0-6 security engineering gate (ADR-011), P0-5 trust store and signed
evidence (ADR-012), P0-3 production execution-engine decision (ADR-013),
P1-1 model repair loop (ADR-015), P1-2 proof engine depth (ADR-016),
P1-3 CLI JSON envelopes and observability events (ADR-017), P1-4 performance
baseline and verification cache (ADR-018), P1-5 API and documentation
governance (ADR-019), P1-6 signed policy bundles and policy operations
(ADR-021).
**Waived / open** — P0-7 external review has not been performed; ADR-020
records a written pilot-scoped risk acceptance, so production-ready exit
criterion 2 remains unmet. The 72-hour coverage-guided fuzz campaign has not
been run; ADR-023 waives it for the pilot and keeps it a required public-release
gate (audit, deny and SBOM checks are clean and enforced in CI). P2-1 and P2-2
are now product-usable: `lbm-registry-server` provides an authenticated,
multi-tenant single-node registry service (ADR-024) and
`lbm-capability-broker` provides opt-in sandboxed `FILE_WRITE`,
`NET_CONNECT`, `CLOCK_READ` and `CRYPTO_SIGN` hosts (ADR-025), and
`lbm-delegation` provides an additive, host-side capability delegation
protocol with signed attenuating chains (ADR-029). P2-7 (MCP, ADR-026),
P2-5 golden vectors (ADR-028), P2-6 analysis tooling (ADR-027) and the
non-normative 0.2 capability-values prototype `lbm-capval` (ADR-030 and ADR-033, proposed;
no 0.1 format change, including a hash-pinned cross-module component
prototype) are also delivered; language bindings (P2-3), external
standardisation and a P2-6 format revision remain deferred by ADR-022. The
workspace is therefore pilot-ready under written waivers, not unconditionally
production-ready. The production-evidence pipeline (`lbm-shadow`, `lbm-soak`,
`lbm-live-trust`), the external-review package and the pilot rollout playbook
(ADR-031) are delivered; the committed shadow and soak reports are synthetic /
short smoke runs below the gate thresholds and no live release-trust report
exists, so `production` remains `blocked` and `stage3-rollout` remains `Open`.
The 0.1.1 trust-hardening batch (ADR-032) makes the two Stage 0 waivers
evidence-promotable from committed reports (`lbm-fuzz-campaign/1`,
`lbm-security-review/1`), validates type-annotation shape in the verifier,
hardens broker file access against symlink swaps and samples soak RSS on
Windows. KnotLang + KSIR (ARCH-003, `docs/specification/KNOTLANG-0.1.md`)
implements the full independent frontend → KSIR → Harmony Sema → BSIR →
LBM 0.1 → verifier → interpreter → evidence pipeline with six CLI commands
and T1–T8 conformance; the 0.1 module format, verifier, runtime and pinned
example hashes remain unchanged.

Versioning at a glance: crate version `0.1.0`, module format `0.1.0`, ABI `1`,
specification revision `0.1.1` (the bounded-loop and call extensions are an
additive specification revision on top of format 0.1.0). `lbm --version` prints
the first three separately; see `docs/SEMVER.md`.

Still out of scope: an LLM-backed generator model (the repair trait and
JSON-Lines sidecar bridge exist; the model itself is external), in-process SMT
solving (an external solver is invoked as a process), native code backends,
registry replication/HA (the included service is single-node), capabilities
and byte operations in the WASM backend, recursion (internal calls must be
acyclic), `PROCESS_SPAWN`/`NET_SEND`/state mutation, and semantic termination
proofs beyond explicit loop bounds.

## License

Apache-2.0. See `LICENSE`.
