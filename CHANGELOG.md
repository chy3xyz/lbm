# Changelog

All notable changes to the LBM workspace are recorded here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the versioning
rules are in `docs/SEMVER.md`. Versions are workspace crate versions; the
module format has its own version (currently 0.1.0, ABI 1) and does not change
with every entry.

## [Unreleased]

### Added

- **ADR-039 ecosystem closure: generic standard library, LSP generics awareness
  and E11 example (compiler-only, backward-compatible).** `stdlib/knotlang`
  adds 10 generic `pub fn` APIs (`option_unwrap_or_any<T>`,
  `option_is_some_any<T>`, `option_is_none_any<T>`, `option_to_result_any<T, E>`,
  `result_unwrap_or_any<T, E>`, `result_is_ok_any<T, E>`,
  `result_err_unwrap_or_any<T, E>`, `result_to_option_any<T, E>`,
  `array_first_or<T>`, `array_get_or_any<T>`) while keeping all 31 existing
  `u64` signatures as thin wrappers (41 `pub fn` total). `scripts/knot-lsp.py`
  now parses `<T, U>` declarations, renders generic signatures in
  `documentSymbol`/`hover`/`signatureHelp`/`completion`, skips explicit type
  arguments in `activeParameter`, and catalogs ADR-038 `bytes_*` builtins.
  New `examples/knotlang/09-generics/` and `E11` verify cross-module
  monomorphization, nested CFG calls, 6 independent Python oracle inputs and
  two-CLI evidence agreement. Also fixes an existing `emit_cfg_call` local slot
  aliasing defect: arguments are evaluated before reserving fresh parameter
  slots so nested control-flow calls never fail V3 with conflicting static
  local types (`TC-CM-11`). `docs/guide/TEST-CASES.md` (121 → 124 cases),
  STDLIB/LSP/EXAMPLES guides and governance assertions are synchronized; 972
  tests passing, zero ABI/golden-vector/pilot-snapshot drift.
- **ADR-039 KnotLang generic functions with frontend monomorphization
  (compiler-only, backward-compatible).** Function declarations may now carry
  up to 8 type parameters (`fn identity<T>(x: T) -> T`) and calls may supply
  explicit type arguments (`identity<u64>(7)`) or infer them from argument
  types. Type parameters work in composite parameter/return/local annotations
  including `Option<T>`, `Result<T, E>`, tuples and arrays; generic function
  bodies may contain `match` and control flow. Monomorphization happens before
  KSIR: only concrete `name<T1, T2>` instances in deterministic discovery order
  reach lowering, with 64-instance / 16-depth limits and `K301` fail-closed
  diagnostics naming `ADR-039`. User-defined generic `struct`/`enum` remains
  `K301 DEFERRED`. Also fixes an existing Stage A expression-inlining variable
  capture defect via alpha-renaming of callee parameters and locals. EBNF,
  `docs/guide/TEST-CASES.md` (117 → 121 cases), parser/suite/governance tests
  and independent Rust oracle differential tests are synchronized; 973 tests
  passing. Both golden-vector digests, the pilot snapshot and
  `pilot ready / production blocked` are unchanged.
- **ADR-038 Stage A bitwise and `bytes` primitives (append-only).**
  Adds bitwise operators `&`, `|`, `^`, `<<`, `>>` and `bytes_len` /
  `bytes_get` / `bytes_slice` / `bytes_concat`, lowering to append-only
  `ScOp` opcode `35..43` and KSIR expression tags `20`/`21`, with stable
  traps `SC-T008 ShiftOverflow` and `SC-T009 BytesLimitExceeded` plus
  `SC-T001` on `bytes` out-of-bounds. Frozen 0.1 rejects the new syntax
  with `K301 DEFERRED` naming ADR-038 and `--target lbm02-sc`. Specification
  v0.2.2, `docs/guide/KNOTLANG.md` EBNF, `docs/guide/TEST-CASES.md`
  (114 → 117 cases), runtime/verifier/parser/sema/KSIR/lowering unit tests,
  independent Rust oracle differential tests and CLI evidence checks are
  synchronized; 956 tests passing. Both golden-vector digests, the pilot
  snapshot and `pilot ready / production blocked` are unchanged.
- **Frontend expressiveness wave (P0-1 / P0-2 / P0-3), zero ABI drift.**
  `match` gains scalar literal (`u64`/`bool`/`bytes`) and `u64` range
  (`lo..=hi`, `lo..hi`) patterns, `if` guards with payload-binding substitution,
  and braced multi-statement arms, all normalized to the existing
  `let __match_tmp_N` + `if` chain with exhaustiveness, duplicate and overlap
  checks. Block expressions `{ stmt* [expr] }` hoist statements with nested
  `let` scope, and `let` tuple/struct destructuring normalizes to existing
  `TupleGet` / `StructGet` bindings. `stdlib/knotlang/` grows to six modules
  and 31 `pub fn` (including a Stage A `bytes` module for `bytes`/`hash256`
  equality and `hash()`), with E9 dual entrypoints and 12 typed-JSON oracle
  cases. Expanded `docs/guide/KNOTLANG.md` EBNF, `docs/guide/STDLIB.md`,
  `docs/guide/EXAMPLES.md`, `docs/guide/TEST-CASES.md` (110 → 114 cases) and
  governance assertions; 921 tests passing. No KSIR, `ScOp`, verifier, runtime
  or golden-vector change.
- **ADR documentation consistency.** Synchronized ADR-035's Stage A trap range
  to `SC-T001`–`SC-T007` after ADR-037 and corrected a count in ADR-037.

### Fixed

- **LSP unsaved-buffer overlay and dependent diagnostic refresh (`scripts/knot-lsp.py` 0.3.2).**
  Open import modules are now materialized from in-memory editor buffers into a
  highest-priority temporary `--module-path` overlay before invoking `knot check`,
  and `_imported_sources` prefers those buffers for completion, definition and
  hover, so unsaved edits no longer diagnose against stale disk content. Changing
  or closing an import re-publishes diagnostics for dependent open documents;
  `didClose` falls back to disk. Updated `docs/guide/LSP.md`, E10 self-test,
  `docs/guide/TEST-CASES.md` (109 → 110 cases) and governance assertions; no ABI,
  golden-vector or pilot-snapshot change.

- **LSP multi-module diagnostics routing (`scripts/knot-lsp.py` 0.3.1).**
  `knot check` runs on a temporary entry copy, so same-directory `import "helper";`
  previously failed with `K201 unknown module` while semantic completion resolved
  it; the document directory is now inserted first in `--module-path`. Diagnostics
  are routed by `location` to the entry document or to an imported module's
  opened `file://` URI (with exact line/column), and unattributable diagnostics
  are dropped instead of being misreported on the current document. Updated
  `docs/guide/LSP.md`, `docs/guide/TEST-CASES.md` (108 → 109 cases), E10 self-test
  and governance assertions; no ABI, golden-vector or pilot-snapshot change.

### Added

- **Checked Stage A arithmetic (ADR-037) and semantic LSP navigation.**
  `ADD_U64` / `SUB_U64` / `MUL_U64` now use `checked_*` arithmetic and emit the
  append-only stable trap `SC-T007 ArithmeticOverflow` instead of silently
  wrapping, aligning `u64` arithmetic with `SC-T006` divide-by-zero fail-closed
  behavior; traps halt with `TRAPPED(SC-T007)` evidence and no partial outputs,
  while `trap_span` / `trap_location` identify the faulting instruction without
  altering `evidence_digest`. The 0.2 specification is revised to v0.2.1
  (binary format remains `0.2.0`); `LBM02SC` encoding, hashes, `SC-T001`–`SC-T006`,
  frozen 0.1 protocol, both golden-vector digests and the pilot snapshot are
  unchanged. `scripts/knot-lsp.py` gains `textDocument/documentSymbol`,
  `textDocument/definition` (local + imported `pub` declarations),
  `textDocument/signatureHelp`, symbol-aware completion (including `Enum::`
  variants and imported exports) and semantic hover, still derived solely from
  the open document and its imports without bypassing the compiler. Added
  `docs/decisions/ADR-037-arithmetic-overflow-trap.md`; updated
  `docs/guide/LSP.md`, `docs/guide/KNOTLANG.md`, `docs/guide/TEST-CASES.md`
  (106 → 108 cases) and governance assertions; 895 tests passing.

- **Deterministic formatter (`knot fmt`, P3) and standard library catalog (P1-2).**
  New `knotlang/knot-fmt` crate and seventh CLI command `fmt <file>` support
  `--check`, `--write` and `--json`: indentation, trailing whitespace, blank
  lines and CRLF are normalized while every token, string literal and comment
  is preserved verbatim; lexical diagnostics fail closed, formatting is
  idempotent, and execution outputs are unchanged (source-derived hashes
  intentionally change because canonical `LBM02SC` binds source spans).
  `stdlib/knotlang/` curates five pure `pub` modules (`math`, `logic`, `option`,
  `result`, `array`) usable with `--require-pub`: `math` and `logic` compile
  under frozen 0.1, all five under 0.2 Stage A. Example E9 verifies all five
  modules with `knot fmt --check`, 6 typed-JSON cases against an independent
  Python oracle and independent TCB evidence agreement. Added
  `docs/guide/FORMATTER.md`, `docs/guide/STDLIB.md`. Added `scripts/knot-lsp.py`
  (`--stdio` / `--self-test`), a stdlib-only LSP 3.17 bridge for diagnostics,
  formatting, completion and hover delegated entirely to the `knot` CLI, with
  E10 in `scripts/examples.sh` and `docs/guide/LSP.md`. 14 new test cases
  (99 → 106); 895 tests passing.
- **Stage A CFG local-slot isolation fix.** `emit_cfg_call` now reserves the
  callee's entire local-slot range in the caller instead of rewinding to the
  parameter base, preventing V3 `conflicting local types` when a program
  inlines multiple branch helpers with different parameter or `let` types.
  Locked by `stage_a_inlined_callers_with_different_local_types_do_not_alias_slots`
  against an independent Rust oracle; frozen 0.1 protocol, both golden-vector
  digests and pilot snapshot unchanged.
- **Contextual Stage A `Option::None` / `Result` type-parameter inference.**
  `knot-sema` now threads the declared `let` type or `return` signature into
  canonical `Option`/`Result` sugar so `Option::None` and `Result::Ok`/`Err`
  infer uninferable type parameters instead of defaulting to `unit`. Both
  golden-vector digests and the frozen 0.1 ABI are unchanged; 888 tests passing.

- **Module visibility and deterministic export table (ADR-036, P0-1).**
  Positional soft keywords `pub` / `private` prefix top-level `fn`, `type`,
  `struct` and `enum` declarations; `merge_ast` builds a deterministic
  `owner_module` export table in topological `Loader::order` as link-time
  metadata only (never in KSIR/BSIR/`LBM02SC`, never changing `source_hash`).
  Cross-module references to `private` declarations fail closed with `K201`
  and exact `file:line:column` plus a `related` declaration location; unannotated
  declarations stay cross-module visible in the default backward-compatible
  mode, and optional `--require-pub` enforces explicit `pub` for library
  governance. Existing duplicate-declaration rejection, diagnostics, frozen 0.1
  protocol and both golden-vector digests remain unchanged.
- **`match` statement sugar with static exhaustiveness checking.**
  `match expr { Enum::Variant [ (binding) ] => expr, ..., _ => expr }` is a
  soft-keyword statement normalized in `knot-sema` to a unique temporary
  `let` plus `if case_of(tmp) == index` chains and `payload_of` bindings,
  leaving KSIR, BSIR, `LBM02SC` opcodes and canonical hashes untouched.
  Missing variants, unknown enum/variant names, duplicate arms, trailing or
  repeated `_`, and non-enum scrutinees fail closed with `K201`/`K301`;
  `match` remains usable as an identifier. Formal EBNF updated in
  `docs/guide/KNOTLANG.md`.
- **DSL expressivity tooling: trap source locations, Harmony capability coverage and host stub generation.**
  `RunResult.trap_span` reports the faulting instruction's `ScSpan` (diagnostic-only;
  source spans are part of canonical `LBM02SC` encoding) and `knot run --json`
  renders `trap_location` (`file`, `line`, `column`, `byte_range`) without
  altering `evidence.status` or the uniform `ok:false ⇒ exit 1` contract.
  `knot-harmony::coverage` computes deterministic, fail-closed coverage of KSIR
  `cap` calls by `Valid` Harmony evidence, exposed as `harmony_coverage` in
  `knot check --json`. `scripts/gen-host-stub.py` generates Python/Rust host
  skeleton and evidence verifiers from `entry_signature` / `input_template`
  (`docs/guide/HOST-STUBS.md`), with a 10-check `--self-test`. CLI help text now
  reflects both `LBM 0.1` and `LBM 0.2 Semantic Contract Stage A` targets.
- **Symbolic capability references and syntax ergonomics (P0–P3).**
  `cap("cap-id", expr)` and `cap(OPERATION, expr)` bind against the merged
  capability table in `knot-sema`, eliminating declaration-order coupling
  (including across modules) while keeping numeric `cap(index, expr)` fully
  compatible; unknown or ambiguous names fail closed with `K201`. Explicit
  `struct` / `enum` declarations normalize to the existing `TypeDecl` shape,
  `<...>` type arguments are parsed generically (`Option`/`Result` remain the
  only executable built-ins, other applications report `K301`), `BinOp::Gt` is
  preserved in the AST and flipped to `<` during sema so KSIR stays byte-stable,
  `else if` desugars to nested `Stmt::If`, and `///` / `//!` doc comments are
  skipped by the lexer. Added `docs/decisions/ADR-035-bounded-loops-proposal.md`
  (`proposed / NOT ADOPTED`), a formal EBNF grammar in the KnotLang guide,
  `docs/guide/TEST-CASES.md` (91 cases), and 14 parser/end-to-end syntax tests.
  Both golden-vector digests and all frozen 0.1 canonical hashes remain
  unchanged; 844 tests passing.
- **Canonical JSON hex prefix enforcement and allocation-free typed input
  validation in Stage A.** `lbm_sc_core::parse_typed_inputs` now requires the
  `"0x"` prefix on every `bytes` and `hash256` JSON string (bare hex and `"0X"`
  are rejected, matching §7 of the 0.2 specification), shares one
  `entry_function` resolver with `entry_signature` and `input_template` so all
  three fail closed on a non-zero `header.entry_function`, and validates
  canonical value encoding with `value_encoded_len` instead of allocating a
  temporary byte buffer. Both `knot run --target lbm02-sc` and `lbm-sc-cli run`
  inherit the stricter boundary; core, CLI and differential negative cases
  cover nested bare hex, uppercase prefixes and entry metadata drift.
  Refreshed `bench/sc-baseline.json` from five median samples so the 2.0 local
  and 10.0 CI regression gates lock in the recent TCB optimizations instead of
  allowing silent 2–3× drift. 830 tests total; frozen 0.1 baselines and hashes
  unchanged.

- **Single-pass canonical encoding and binding reuse in the 0.2 TCB.**
  `lbm_sc_core::encode_module_with_binding` produces the canonical binary and
  recomputed `EvidenceBinding` from one `content_sections` pass, and
  `decode_module_with_binding` returns the binding proved by the exact
  canonical byte round-trip. `lbm_sc_verifier::verify` now reuses that binding
  so V1/V5/V9 no longer re-encode the module; `verify_module` still re-encodes
  once for arbitrary decoded modules. Local `sc_decode_module` improves from
  34763 → 18320 ns/op (1.9×) and `sc_verify_binary` from 82950 → 37282 ns/op
  (2.2×), with byte-identical hashes, diagnostics and verification decisions.
  827 tests total; frozen baselines unchanged.

- **Zero-allocation canonical value metering in the 0.2 interpreter.**
  `lbm_sc_core::value_encoded_len` and `canonical_eq_values` share the same
  `ValueSink` encoding path as `encode_value`, producing the exact canonical
  byte length and structural equality with the same fail-closed validation and
  `MAX_VALUE_BYTES` bound, without allocating a temporary buffer.
  `lbm_sc_runtime::interp` now uses these for every stack push, local-slot
  store, type/array check and `Eq`/`Ne` comparison, and `digest_outputs`
  streams both length metering and canonical encoding straight into SHA-256.
  Local `sc_run_verified` improves from 2308 → 790 ns/op (2.9×) and the
  cross-language Stage A hot kernel from 1374 → 451 ns/step (3.0×, now faster
  than 0.1's 678 ns/step); fuel, memory accounting, traps, hashes and evidence
  digests are byte-identical. 827 tests total; frozen baselines unchanged.

- **Cross-language performance comparison and evidence-path optimizations.**
  `bench/harness` (`lbm-compare`, schema `lbm-compare/1`) and
  `scripts/bench-compare.sh` run one oracle-checked deterministic `step(x)`
  workload across KnotLang 0.1, KnotLang 0.2 Stage A, Rust (`rustc -O`), C
  (`clang -O2`), LuaJIT, Node.js, Bun and Python 3, reporting cold single-
  invocation median latency and incremental ns/step (two-point slope for
  competitors, hot verified-module loop for KnotLang). Shared sources live in
  `bench/compare/`; `bench/compare-report.json` / `.md` record the local
  `macos/aarch64` measurement, and `scripts/check.sh` runs
  `--skip-competitors` so CI does not depend on external runtimes. Measured
  locally (before the zero-allocation metering improvement below): cold start
  ~2.2–2.6 ms for KnotLang (comparable to C/Rust, ~9–13× faster than
  Python/Node.js); hot kernel 628 ns/step (0.1) and 1211 ns/step (0.2 Stage A)
  versus 4 ns native C/Rust, 7–9 ns LuaJIT/Bun, 26 ns Node.js and 54 ns
  Python 3 — the ratio reflects per-call verification, metering and
  deterministic evidence rather than instruction-level equivalence.
  `lbm_sc_core::digest_outputs` now streams canonical bytes into SHA-256
  without an intermediate payload buffer (`sc_digest_outputs` 284 → 124
  ns/op), and `lbm_sc_runtime::evidence::canonical_evidence_json` formats
  directly into its single output buffer; both are byte-identical to the
  previous hashes and evidence digests. 827 tests total; frozen baselines
  unchanged.

- **Stage A self-described entry signature and runnable input template.**
  `lbm_sc_core::entry_signature` / `type_expression` render the entry function
  name and canonical Stage A type expressions for every parameter and the
  return value (`unit`, `bool`, `u64`, `bytes`, `hash256`, named `TYPE_TABLE`
  struct/enum descriptors, `(T1, T2)` tuples and `[T; N]` fixed arrays),
  failing closed on malformed descriptors or an out-of-range entry index.
  `input_template` / `input_template_json` derive a deterministic canonical
  JSON input array matching that signature (scalar defaults, all declared
  struct fields, first enum variant, exact tuple/array arity) and preflight the
  canonical array-element `TYPE_TABLE` alias, so
  `parse_typed_inputs(input_template_json(module)?, module)` always succeeds.
  `knot inspect --json` (0.2 source and binary) and `lbm-sc-cli inspect` now
  expose identical `entry_signature` and `input_template` fields plus a plain
  text entry line, letting a host discover the typed input contract without
  reading source. E4 `structured-domain` now verifies agreement across all
  three inspect views and runs the emitted template directly through both
  CLIs; new core, CLI and TCB CLI tests plus governance assertions. 819 tests
  total; 0.1 (`ca646fdb…`) and 0.2 (`3abb2343…`) golden vector digests and the
  pilot snapshot (`a21a745d…`) are unchanged.

- **Stage A CFG-inlined branch helpers, exact stack-type tracking and E7
  example.** `knot-sc-lower` now lowers helper functions containing `if` /
  `return` by contiguous basic-block CFG splicing into fresh local slots rather
  than rejecting them with `K301`: callee parameters are written into caller-
  allocated slots, caller jumps to the callee entry block, every callee `Return`
  jumps to a single typed join block, and every spliced block declares the
  caller's incoming operand stack as `input_types`. Contiguous placement
  preserves the V3 `BranchIf` fallthrough contract; direct and mutual recursion
  are rejected fail-closed with `K301`. `BlockBuilder` now tracks exact static
  operand stack types through every `ScOp`, enabling nested CFG calls inside
  compound and structured expressions without stack permutation. New E7
  `examples/knotlang/07-branch-helpers/` with 144 oracle inputs, deterministic
  build check, independent `lbm-sc-cli` evidence agreement and recursion
  negative; three new differential tests in `knotlang_sc_differential.rs`;
  spec §4 and example/governance docs updated. 814 tests total; 0.1 and 0.2
  golden vector digests (`ca646fdb…` / `3abb2343…`) unchanged.

- **Deterministic Snake step kernel example (`06-snake-kernel`) and Stage A
  CFG / local-slot / substitution repairs.** New `examples/knotlang/06-snake-kernel/`
  implements a pure, verifiable per-tick Snake transition in 0.2 Stage A
  (`Point`/`StepResult` structs, `GameEvent` enum, fixed 16-slot body shifted
  with functional `array_set`, wall/self collision, deterministic food respawn)
  plus `play.py` as the host frame loop, keyboard driver, ASCII renderer and
  independent Python oracle. Because Stage A has no loops, mutable locals or
  I/O, KnotLang owns the verified step while the host owns the game loop.
  Authoring the example exposed and fixed three real Stage A codegen defects:
  (1) `BranchIf` blocks are now laid out so the fallthrough is always
  `block_index + 1` as V3 assumes, fixing false `LoadLocal` uninitialized
  errors on 4+-term nested short-circuit chains; (2) `let` bindings are
  materialised into `STORE_LOCAL`/`LOAD_LOCAL` slots instead of substituting
  their expression trees at every use, keeping nested helper calls linear and
  avoiding `MAX_INLINE_DEPTH`; (3) `resolve_vars` no longer captures caller
  runtime parameter or local slot names when callee parameters share them.
  New differential regression
  `stage_a_cfg_fallthrough_local_slots_and_same_name_parameters` (4×3×32 = 384
  oracle checks); E6 wired into `scripts/examples.sh` and `scripts/check.sh`.
  809 tests total; 0.2 golden vectors regenerated (`3abb2343…`) while frozen 0.1
  vectors (`ca646fdb…`) and pilot snapshot (`a21a745d…`) are unchanged;
  `pilot ready / production blocked` unchanged.

- **Runnable KnotLang examples and full example acceptance suite.** New
  `examples/knotlang/` with five scenario-focused examples covering KnotLang's
  strengths: `01-harmony-ledger` (three-source H1–H7 Harmony + pure
  deterministic computation), `02-capability-authority` (deny-by-default,
  capability grant and `DenyAllHost`), `03-multi-module` (topological link and
  transitive dependency hash binding), `04-structured-domain` (0.2 Stage A
  struct/enum/array, typed JSON inputs, functional `array_set`, `case_of` /
  `payload_of`, independent TCB cross-check and `SC-T005` trap), and
  `05-fail-closed` (K301/ADR-034, Undetermined Harmony, K601). New
  `scripts/examples.sh` runs every example against independent Python oracles,
  checks build/evidence determinism, cross-ABI and mutation rejection, and is
  wired into `scripts/check.sh` and `docs/guide/EXAMPLES.md`. Fixed two real
  defects found while authoring the examples: Stage A `let` statements now
  preserve the parser's structured `TypeExpression` so declared types inside
  composites (`[Receipt; 2]`) resolve correctly, and `knot run --target
  lbm02-sc` now exits 1 on `ok:false` trap envelopes while preserving the full
  evidence object. 808 tests total; frozen 0.1 vectors (`ca646fdb…`), 0.2
  vectors (`6ef3738f…`) and pilot snapshot (`a21a745d…`) unchanged;
  `pilot ready / production blocked` unchanged.

- **Typed JSON entry inputs and V3 CFG fixpoint repair (ADR-034 Stage A).**
  `lbm_sc_core::parse_typed_inputs` decodes a canonical JSON array against
  `main`'s declared parameters (`unit`, `bool`, `u64`, `bytes`, `hash256`,
  `struct`, `enum`, tuple and fixed array) with no implicit conversion,
  bounds on JSON size/depth/nodes and exact `TYPE_TABLE` array element alias
  resolution. Wired into both `knot run --target lbm02-sc` and
  `lbm-sc-cli run` (legacy comma-separated `u64` lists still accepted), with
  a typed-input fixture, functional demo showcase, CLI negative cases, core
  unit tests and an independent Rust differential oracle. Stage A sema now
  allows structural `==` / `!=` over compatible Stage A executable types
  (ABI 1 scalar rules unchanged). Fixed a V3 local-slot CFG fixpoint bug where
  the work queue was pre-marked as scheduled, blocking state propagation to
  branch/join blocks; added `lbm-sc-verifier` regression cases for propagation,
  type conflicts and partial initialization. 805 tests total; frozen 0.1
  vectors (`ca646fdb…`) and 0.2 vectors (`6ef3738f…`) unchanged;
  `pilot ready / production blocked` unchanged.

- **Reproducible capability demo scenarios and 0.2 performance gate.** New
  `scripts/demo-scenarios.sh` (`--scenario functional|performance|security|all`)
  and `docs/guide/DEMO-SCENARIOS.md` demonstrate the three strengths of the
  repository: deterministic 0.2 Stage A multi-file compilation/verification/
  execution with independent `lbm-sc-cli` agreement and frozen 0.1 boundary;
  0.1 + 0.2 dual-stack micro-benchmark regression gates; and 0.1 red-team,
  0.2 malformed/cross-ABI fail-closed verification plus forged rollout-evidence
  rejection. New `lbm-sc-bench` crate (`lbm-sc-bench/1`, 6 metrics),
  `bench/sc-baseline.json` and `scripts/bench-sc.sh`; CI `bench` job now runs
  both stacks. `scripts/check.sh` runs the functional and security demos.
  800 tests total; frozen 0.1 vectors (`ca646fdb…`) and 0.2 vectors
  (`6ef3738f…`) unchanged; `pilot ready / production blocked` unchanged.

- **Graded rollout evidence producer and gate reader (ADR-031).** New
  `lbm-rollout` crate and CLI emit `lbm-rollout-report/1` from sanitized
  shadow→canary→GA-10→GA-50→GA-100 phase summaries, computing companion
  SHA-256 digests from the referenced shadow/soak/live-trust reports and
  recomputing every SLO, kill-switch, policy-drift and count invariant.
  `lbm-release-gate` now reads `tests/rollout/report.json` for `stage3-rollout`
  instead of a hardcoded `Open` check, failing closed on malformed or tampered
  evidence and never trusting `gate_eligible` without recomputation. Added
  `docs/guide/ROLLOUT.md` and updated the release-gate, production-validation,
  pilot-rollout and external-review-package docs. No eligible rollout report is
  committed (no real rollout has been served); 798 tests total;
  `pilot ready / production blocked` unchanged.

- **Stage A usability and production-gate alignment (ADR-034 D9).** Append-only
  `LOAD_LOCAL` (33) / `STORE_LOCAL` (34) opcodes with `MAX_LOCAL_SLOTS = 256`
  and a monotone V3 CFG fixpoint allow multi-parameter structured Stage A
  programs without stack permutation; existing `LBM02SC` binaries keep their
  encodings and module hashes. Unify `outputs_digest` on the single canonical
  `lbm_sc_core::digest_outputs` definition (0.2 golden vectors regenerated for
  evidence digests only). Add `tests/suite/tests/knotlang_sc_differential.rs`
  (8 cases over structured values, control flow and stable traps against an
  independent Rust oracle). `lbm-release-gate`, `scripts/fuzz-campaign.sh` and
  `scripts/fuzz_report.py` now require the six 0.2/KnotLang fuzz targets and
  the five 0.2 TCB crates in external review evidence alongside the frozen 0.1
  requirements. A new `lbm_sc_run` cargo-fuzz target exercises the 0.2
  deterministic interpreter only through a `VerifiedModule` token with
  well-typed synthesized inputs, asserting evidence/metering determinism;
  twelve cargo-fuzz targets in total. Add the `tests/fixtures/knot-sc/multi-sc`
  fixture and CLI
  regression test covering cross-module `Point` struct types, deterministic
  rebuilds and dependency-change hash propagation under `--target lbm02-sc`.
  785 tests total;
  `pilot ready / production blocked` unchanged.

- **LBM 0.2 Semantic Contract Stage A (ADR-034 accepted).** Additive
  `LBM02SC\0` / ABI 2 format for value-level `struct`/`enum`/tuple/fixed-array/
  `Option`/`Result` types with canonical tagged encoding, depth ≤ 32, bounded
  array length ≤ 4096, stable `SC-T001`–`SC-T006` traps and an explicit
  KSIR-hash-pinned three-source `SEMANTIC_CONTRACT` section. New crates
  `sc/lbm-sc-{core,verifier,runtime,cli}` and `knotlang/knot-sc-lower`;
  `knot --target lbm02-sc` and `lbm-sc-cli` enable opt-in compilation,
  verification and execution while cross-ABI binaries are rejected with
  `unsupported-format`. KSIR Stage A expression variants append discriminants
  `10..19` without changing any 0.1 canonical bytes or hashes; `lbm-compat`
  gains 0.2 section/magic classification; `tests/vectors/knotlang-0.2.json`
  (`knot-vectors-0.2/1`, 24 vectors) and `lbm_sc_decode` / `lbm_sc_verify`
  cargo-fuzz targets with committed seeds are wired into the gates (11 fuzz
  targets total). ADR-034 §10 design questions resolved; 0.1 frozen protocol,
  TCB, pinned hashes, golden vectors and `pilot ready / production blocked`
  gate remain unchanged.
  (Supersedes the earlier proposal entry below.)

- **0.2 Semantic Contract proposal (ADR-034).** New proposed ADR and
  `docs/specification/LBM-0.2-SEMANTIC-CONTRACT-DRAFT.md` (marked
  **NOT ADOPTED**) define an additive `LBM02SC` / ABI 2 format revision for
  value-level `struct`/`enum`/tuple/array/`Option`/`Result` types and an
  explicit, KSIR-hash-pinned three-source Semantic Contract section. Stage B
  (additional integer widths, deterministic floats, executable `string`)
  remains deferred; first-class `cap<E>` capability values stay in the
  independent `lbm-capval` prototype (ADR-030/033). Promotion gates require
  an acceptance vote, full 0.2 vectors/differential tests, external review
  (ADR-020) and 72-hour fuzz campaign (ADR-023). Nothing in the 0.1 frozen
  protocol, TCB, pinned hashes, golden vectors or release gate changes;
  governance assertions cover ADR-034 and the draft.

- **KnotLang module linking, fuzz boundaries and golden vectors.** `import`
  now resolves a deterministic multi-file module graph (`--module-path`,
  repeatable): DFS post-order topological loading with cycle, missing-module,
  duplicate, path-traversal and size/depth bounds (64 files / 4 MiB / depth 32),
  per-file `SourceId` diagnostics with `file:line:column`, merged KSIR so
  cross-module functions, three-source nodes and Harmony relations participate
  in one LBM 0.1 binary, and a `source_hash` covering all linked modules in
  topological order. Three new cargo-fuzz targets (`knot_parse`,
  `knot_ksir_decode`, `knot_compile_pipeline`) with committed seed corpora are
  wired into `scripts/fuzz-targets.sh` and CI (nine targets total). New
  `knotlang/knot-vectors` crate generates and replays `knot-vectors/1`
  (`tests/vectors/knotlang.json`, 36 vectors) with independent LBM verification
  and execution, enforced in `scripts/check.sh`. New
  `docs/guide/KNOTLANG.md` user guide. Workspace test count is 611 total; 0.1
  format, verifier, runtime and pinned hashes are unchanged.

- **KnotLang usability, short-circuit and differential acceptance batch.** Two
  real execution-semantics gaps were found and fixed while completing the
  ARCH-003 §13.1 test layering: `main` is now lowered as BSIR `FunctionId(0)`
  (the LBM 0.1 entry point) even when helper functions precede it in source
  order, and `&&` / `||` now lower their right operand lazily inside the
  selected `COND_BRANCH` arm, so a trapped right operand is never evaluated
  when short-circuited (nested boolean diamonds preserve their control flow).
  `knot run` emits structured `ExecutionEvidence` (`module_hash`, `policy_hash`,
  `verifier_version`, `status`, `outputs_digest`, counts, `timestamp`) in
  addition to `evidence_digest`. New end-to-end tests cover multi-function
  entry ordering, `hash(bytes)`, `cap(index, bytes)` with host-grant plus
  `DenyAllHost` enforcement, and a five-case differential corpus over a seven
  input pair matrix against an independent Rust reference. `docs/specification/
  KNOTLANG-0.1.md` documents entry ordering, short-circuiting, structured
  execution evidence and the DEFERRED value-level structured-type boundary
  under the frozen LBM 0.1 ABI. Workspace test count is 592 total; 0.1 format,
  verifier, runtime and pinned hashes are unchanged.

- **KnotLang Wave 5: full operator set on frozen LBM 0.1.** Lexer, parser,
  AST, type checker, KSIR canonicalization/decoding, sema and lowering now
  support `%`, `!=`, `<=`, `>=`, `&&`, `||` and unary `!` with documented
  precedence. All new operators are synthesized from existing frozen LBM 0.1
  instructions (short-circuit `&&`/`||` via `COND_BRANCH` with bool join
  arguments; `%` preserves `DIV_U64` divide-by-zero traps). Unknown KSIR
  operator discriminants remain fail-closed.

- **KnotLang Wave 3–4: semantic wiring, capability authorization chain and
  untrusted-input hardening.** Frontend `import`/`type`/`provenance`/`authority`
  declarations now reach KSIR, Harmony Sema checks three-source type
  compatibility via `SemanticTypeRegistry`, and capability declarations carry
  `scope`, `expiry`, `delegation_policy`, `revocation_id` and
  `authorization_source` through canonical KSIR encoding/decoding into LBM
  `CapabilityGrant`. `CapabilityPolicy` accepts host grants (`--grant`) and
  requires `grant_covers` with a deterministic `IntentContract.policy_hash`;
  `SourceFile::line_col` uses a precomputed line-offset table. `knot-lexer`
  caps source size (4 MiB), tokens (20 000) and literals (64 KiB);
  `knot-parser` caps recursion depth (64); `knot-compiler` rejects oversized
  sources before lexing. CLI failure envelopes always exit 1 and are
  CRLF/temp-file race safe on Windows.

- **KnotLang Wave 2: frontend syntax, spans, type registry and CLI diagnostics.**
  Frontend tokens, AST nodes, type expressions and diagnostics now carry exact
  UTF-8 byte spans that slice the source lexeme; `knot-lexer` recognizes float
  literals with exact spelling and `knot-parser` accepts `import "<path>";`,
  struct-like `type Name { field: Type; ... }` and enum-like
  `type Name = A | B(Type);` declarations, structured type expressions
  (`(T, U)`, `[T; N]`, `Option<T>`, `Result<T, E>`, `&T`, all 14 primitives plus
  `hash256`), `material` `provenance "<source>" "<description>";` and `meaning`
  `authority Declared|Derived|Authorized;`, `authorized_by "<id>";` and
  `require_runtime_check true|false;`. A semantic type registry resolves those
  declarations without silently coercing non-executable types into LBM 0.1;
  diagnostics render `code`/`severity`/`category`/`line:column`/`help`/`related`
  with stable code meanings in `knot explain`, and `--version` / `-V` reports
  the independent compiler, language, KSIR and LBM versions (plain or `--json`).
- **KnotLang Wave 1: mandatory verification gates, deterministic lowering and
  fail-closed KSIR.** `compile()` enforces both the Harmony Sema and independent
  LBM verifier gates as non-disableable configuration; KSIR → BSIR lowering
  is deterministic and fails closed under seven rejection rules, with Harmony
  Sema H1–H7 (including `cross_source`) never promoting `Undetermined` to
  `Valid`. KSIR canonical bytes, SHA-256 hashing and the untrusted-bytes decoder
  are fail-closed with round-trip and corruption checks. The CLI routes every
  failure through one JSON envelope (`ok:false` ⇒ exit 1), `verify` accepts only
  `LBM0` binaries, every stable `K001`–`K1001` code has a reachable diagnostic
  coverage test, and a deterministic fuzz smoke checks parser/codec robustness.
- **KnotLang + LBM unified Rust pipeline (KNOT-LBM-ARCH-003, Phases 0–6).**
  Sixteen `knotlang/*` crates implement the architecture baseline without
  touching the frozen LBM 0.1 protocol: independent frontend (`knot-source`
  spans, `knot-lexer`, `knot-parser`, `knot-ast`, `knot-diagnostics` with
  stable `K001`–`K1001` codes), type system and resolver (`knot-types`,
  `knot-resolver`), three-source domain models (`knot-material`,
  `knot-symbol`, `knot-meaning`), an independent KSIR semantic graph with
  deterministic canonical bytes, SHA-256 hashing and fail-closed decoding
  (`knot-ksir`), Harmony Sema H1–H7 with tri-state
  `Valid / Invalid / Undetermined` semantics (`knot-harmony`, `knot-sema`),
  fail-closed KSIR → BSIR lowering with semantic mapping metadata
  (`knot-lowering`), compiled `compile()` API (`knot-compiler`), and the
  `knot` CLI (`check`, `build`, `explain`, `inspect`, `verify`, `run`).
  `MeaningAuthority::Verified` is rejected from source text,
  `Undetermined` is never promoted to `Valid`, `run` re-verifies before
  executing, and identical source/config/compiler produces identical
  canonical LBM 0.1 bytes. Documented in `docs/architecture/KNOT-LBM-ARCH-003.md`
  and `docs/specification/KNOTLANG-0.1.md`; validated by the T1–T8
  conformance family, a parser span/error corpus, KSIR codec round-trip and
  untrusted-input tests, and the `./scripts/check.sh` end-to-end smoke.
  The parser corpus also fixed budget keyword recognition (`fuel`,
  `memory`, `timeout`, `input`, `output`, `capcalls`), required property
  semicolons and error-recovery boundary consumption. Workspace test count
  is 458 total; 0.1 format, verifier, runtime and pinned hashes are unchanged.
- **0.2 semantic baseline (ADR-033).** New ADR decides the §10 semantic
  questions in `CAP-VALUES-0.2-DRAFT.md`: structured carries rather than
  general phi or a separate `while`, early `Return` from loops with a
  frozen-entry capability escape check, union-only branch capability joins,
  monotone non-increasing carried capability bounds, fail-closed runtime
  derivation with a uniform `DELEGATION_ALLOWED` gate, lineage-root quota
  inheritance, exact hash-pinned cross-module signatures, capability
  non-serialisability and a new-format migration boundary. In the
  non-normative `lbm-capval` prototype, `Stmt::Return` is now allowed inside
  loops (`CAP_MOVED_IN_LOOP` replaces `RETURN_IN_LOOP` for frozen-entry
  escape), and the campaign pins early-return and carried-bound narrowing /
  widening cases: 100 module cases (23 accepted, 11 runtime-rejected, 66
  verify-rejected), 23 pinned fixtures and 66 cataloged diagnostic codes.
  0.1 format, verifier, runtime and pinned hashes are unchanged.
- **JSON Schema validation of committed exports.** New dependency-free
  `lbm-schema` crate (`lbm-schema-report/1`) validates five machine-readable
  artifacts against Draft 2020-12 subset schemas in `tests/schemas/`:
  `lbm-vectors/1`, `lbm-cli/1` (from a captured `lbm-cli version --json`
  envelope), `lbm-capval-report/1`, `lbm-capval-components/1` and
  `lbm-capval-diagnostics/1`. The manifest is checked for uniqueness and
  `$schema`/`$id`/`schema` consistency; `lbm-schema --root .` runs in
  `scripts/check.sh` and CI. The 0.2 prototype schemas complement, rather than
  modify, the 0.1 golden vector corpus (`docs/guide/JSON-SCHEMA.md`).
- **Deterministic fuzzing for the 0.2 capability-values prototype (ADR-030).**
  `lbm-capval::fuzz` adds a dependency-free xorshift64* campaign over mutated
  canonical module/component encodings (`lbm-capval fuzz [--iterations N]
  [--seed 0xHEX] [--seeds DIR]`). Every input is checked for panic freedom,
  exact canonical re-encoding, hash agreement and deterministic execution,
  while accepting cataloged runtime rejections and rejecting defensive
  `INVALID_RUNTIME_STATE`. A sixth cargo-fuzz target `capval_codec` shares
  `check_input` with 20 generated seeds; `scripts/fuzz-targets.sh` runs it in
  the smoke suite while the 72-hour ADR-023 TCB gate stays on the five 0.1
  targets. `scripts/check.sh` runs 20k prototype iterations; workspace test
  count is 431 total.
- **Exported diagnostic catalog for the 0.2 capability-values prototype
  (ADR-030).** `lbm-capval::codes` now declares every diagnostic once in a
  `DIAGNOSTICS` table (code, reporting layers among `verify`/`link`/`run`/
  `codec`, one-line condition) and generates the constants from it. The table
  is exported as `lbm-capval-diagnostics/1` in `tests/capval/diagnostics.json`
  (67 codes; `OK` is a report marker and is not a diagnostic) and written by
  `campaign --out` alongside `report.json` and `components.json`; `--check`
  now fails on drift in all three artifacts. A suite test cross-checks that
  every campaign and codec-check code is cataloged for the stage that produced
  it, that every cataloged code appears in the draft specification, and that
  section 7 cites no uncataloged code. bringing the workspace test count to 422 total.
- **Early loop exit with `break` in the 0.2 capability-values prototype
  (ADR-030).** `lbm-capval` loops can now exit early with `break values...`:
  in a carried loop the break values match the carried slots (same covariance,
  effect-bound and move rules as `continue`) and become the loop `result`
  bindings, while an invariant loop's `break` takes no values. A `break` must
  terminate its block (outside a loop `BREAK_MISPLACED`, statements after it
  `STATEMENT_AFTER_BREAK`, wrong arity `BREAK_ARITY`); passing a capability
  moves it out of the iteration and a frozen loop-entry capability is rejected
  (`CAP_MOVED_IN_LOOP`). A branch ending in `break` diverges from an `if` join
  like a returning branch, and carrying a boolean lets a bounded loop express
  data-dependent early exit while the static count remains the bound. A
  carried loop body may now end in a top-level `continue` or `break`. Prototype
  ABI bumps to `6` (statement tag `12` = `break`); the module campaign grows to
  96 cases (20 accepted, 11 runtime-rejected, 65 verify-rejected), 20 pinned
  fixtures and 14 corrupted encodings (including the break-count limit), and
  `tests/capval/report.json` / `components.json` are regenerated, bringing the
  workspace test count to 421 total. The 0.1 module format, verifier, runtime
  and pinned hashes are unchanged; early `Return` from loops, general `while`
  conditions, carried capability bounds changing across iterations, dynamic
  delegation and package resolution remain out of scope.
- **Branch result bindings and nested carried loops in the 0.2 capability-values
  prototype (ADR-030).** `lbm-capval` now supports `if` statements with fresh
  result bindings: each continuing branch ends in a trailing `yield`, a
  returning branch diverges, plain result types must match across branches and
  capability results join to the **union** of their effect bounds (the least
  upper bound, so a `cap<FS_READ>`/`cap<FS_WRITE>` join requires both effects
  to call). New diagnostics `YIELD_REQUIRED`, `YIELD_MISPLACED` and
  `YIELD_ARITY`; yielding moves a capability out of the branch, rejects
  frozen loop-entry capabilities (`CAP_MOVED_IN_LOOP`) and duplicate moved
  values (`CAP_USE_AFTER_MOVE`). Nested carried loops are exercised with an
  outer carried capability derived each iteration, carried and borrowed
  through an inner loop whose result feeds the outer `continue`, sharing one
  lineage-root pool. Prototype ABI bumps to `5` (if result list in tag `7`,
  statement tag `11` = `yield`); the module campaign grows to 86 cases
  (18 accepted, 11 runtime-rejected, 57 verify-rejected), 18 pinned fixtures
  and 13 corrupted encodings (including the if-result-count limit), and
  `tests/capval/report.json` / `components.json` are regenerated, bringing
  the workspace test count to 420 total. The 0.1 module format, verifier,
  runtime and pinned hashes are unchanged; loop result joins beyond carries,
  early loop exit, `while` loops, dynamic delegation and package resolution
  remain out of scope.
- **Loop-carried bindings in the 0.2 capability-values prototype (ADR-030).**
  `lbm-capval` now supports bounded loops that carry state between iterations
  without phi nodes: `Stmt::Loop` declares `(init, binding, result)` tuples,
  capability initialisers are moved into the loop, each iteration owns its
  `binding` and a final top-level `Stmt::Continue` hands the next iteration's
  values on (or the loop result on the last iteration; after `count` zero the
  result is the initial value). New diagnostics `CONTINUE_REQUIRED`,
  `CONTINUE_MISPLACED` and `CONTINUE_ARITY` plus carried effect-bound / move
  checks; the interpreter drops capabilities that are not continued and still
  charges the lineage-root pool on every host call through a carried handle.
  Prototype ABI bumps to `4` (statement tag `10` = `continue`, loop carries as
  `(init, binding, result)` triples); the module campaign grows to 73 cases
  (14 accepted, 10 runtime-rejected, 49 verify-rejected), 14 pinned fixtures
  and 12 corrupted encodings, and `tests/capval/report.json` /
  `components.json` are regenerated, bringing the workspace test count to 419 total.
  The 0.1 module format, verifier, runtime and pinned hashes are
  unchanged; general phi joins, early loop exit, `while` loops, dynamic
  delegation and package resolution remain out of scope.
- **0.1.1 trust-hardening batch (ADR-032).** `lbm-release-gate` makes the
  waived `stage0-72h-fuzz` and `stage0-external-review` checks
  evidence-driven: `tests/fuzz-campaign/report.json` (`lbm-fuzz-campaign/1`,
  written by `scripts/fuzz_report.py`) and `tests/security-review/report.json`
  (`lbm-security-review/1`) promote them only when the report is complete,
  consistent and recomputed from raw fields (five required targets at
  >= 259200 s each, zero crashes/artifacts, 40-hex commit; reviewer,
  independence declaration, all 12 ADR-020 scope crates, 64-hex report digest,
  zero open findings), while an absent report keeps the ADR-020/ADR-023
  `Waived` status and a malformed report fails closed in pilot mode (the
  committed gate snapshot is unchanged). `lbm-soak` samples RSS on Windows
  via PowerShell `WorkingSet64`, so Windows runners can produce
  `rss_available: true` reports. The verifier now enforces type annotation
  shape and consistency (`INVALID_SEMANTIC_ANNOTATION`,
  `SEMANTIC_TAG_CONFLICT`: bounded identifier-like `semantic_tag`, printable
  `unit`/`invariants`, one tag only for identical `TypeKind`s; `TYPE-0.1`
  §1.1). `lbm-capability-broker` opens or creates a resource first and then
  verifies the handle against the canonical path under the root (Unix
  `(dev, ino)` comparison), with `FILE_READ` capped on the handle itself.
  New tests cover both release-gate promotion suites, annotation rules,
  broker symlink escape and handle identity; the workspace test count grew
  from 408 to 418 total. `docs/decisions/ADR-032-trust-hardening-batch.md`,
  `docs/security/RELEASE-GATE.md`, `docs/specification/TYPE-0.1.md` and
  `docs/specification/DIAGNOSTICS-0.1.md` record the details; no module
  format, ABI, pinned fixture hash or committed gate report changed.
- **Production-validation evidence tooling (ADR-031).** Three additive crates
  make real-traffic, soak and live release evidence machine-checkable without
  changing the 0.1 module format, verifier, runtime or pinned hashes:
  `lbm-shadow` (deny-all plan gateway that never executes, `lbm-shadow-report/1`),
  `lbm-soak` (`scripts/soak.sh`, continuous verify/execute/registry workload
  with RSS/latency/cache/registry/drift sampling, `lbm-soak-report/1`) and
  `lbm-live-trust` (`scripts/live-release-trust.sh`, checksum verification plus
  `cosign verify-blob` and `gh attestation verify` capture for every signed
  artifact of a real tagged release, `lbm-live-release-trust/1`).
  `lbm-release-gate` reads optional `tests/shadow/report.json`,
  `tests/soak/report.json` and `tests/live-release-trust/report.json`: absent
  stays `Open`, malformed or schema-mismatched is `Fail`, well formed below
  threshold stays `Open`, and only recomputed thresholds promote a check to
  `Pass` (forged `gate_eligible` / `all_verified` flags are ignored).
  Committed evidence is a synthetic 34-unique-plan shadow run
  (`gate_eligible: false`) and an 8-second soak smoke run
  (`gate_eligible: false`); no live release-trust report is committed.
  Added `docs/guide/SHADOW-GATEWAY.md`, `docs/guide/SOAK.md`,
  `docs/guide/LIVE-RELEASE-TRUST.md`,
  `docs/security/EXTERNAL-REVIEW-PACKAGE.md`,
  `docs/operations/PILOT-ROLLOUT.md`; the workspace test count grew to 408 total. The production
  gate remains `blocked` and `stage3-rollout` remains `Open`.
- **0.2 capability-values prototype: cross-module components.** `lbm-capval`
  adds hash-pinned module imports and exports, statement tag `9`
  (`call.import`), a component linker and component execution: imports pin
  `(proto_hash, exported function)`, the linker resolves the transitive
  closure, rejects missing modules/functions, non-exported functions, hash
  collisions and cycles (defensive; a cycle needs a SHA-256 fixed point),
  verifies every reachable module with resolved import signatures and returns
  modules in canonical link order; handles remember their defining module and
  lineage-root `(module, grant)` so attenuation, expiry/revocation and shared
  root pools stay anchored across module boundaries (provider-issued
  capabilities keep spending the provider's pool). New diagnostics
  `DUPLICATE_FUNCTION`, `INVALID_EXPORT`, `INVALID_IMPORT_REFERENCE`,
  `IMPORT_NOT_RESOLVED`, `IMPORT_MODULE_MISSING`, `IMPORT_FUNCTION_MISSING`,
  `IMPORT_NOT_EXPORTED`, `IMPORT_CYCLE`, `HASH_COLLISION`. Prototype
  encoding ABI 3 adds import/export tables and a canonical `LBM02LNK`
  component container (`root_hash` + length-prefixed module sections,
  canonical order enforced on decode). New `tests/capval/components.json`
  (`lbm-capval-components/1`, 21 cases: 4 accepted, 5 runtime-rejected, 12
  rejected = 9 verify + 3 link; 4 fixtures, 8 corrupted component encodings),
  module campaign now has 11 module codec checks, plus 5 new suite tests in
  `capval_component.rs`, component CLI report/demo output, draft spec,
  ADR-030 and governance updates. 0.1 unchanged.
- **0.2 capability-values prototype: structured control flow.** `lbm-capval`
  now supports `if`/`else` and bounded `loop` blocks with explicit ownership
  rules: lexical block scopes, affine branch joins, divergent `Return`
  branches, capability-invariant loops (entry capabilities are borrow-only),
  no `Return` inside loop bodies, bool conditions, nesting/iteration limits,
  a global 100000-step interpreter budget (`STEP_LIMIT`) and encoding tags
  `7`/`8` with depth-limited decoding. New diagnostics `CONDITION_TYPE`,
  `VALUE_OUT_OF_SCOPE`, `CAP_MOVED_IN_LOOP`, `RETURN_IN_LOOP`, `STEP_LIMIT`.
  Campaign grows to 60 cases (11 accepted, 9 runtime-rejected, 40
  verify-rejected), 11 accepted fixtures and 10 codec checks; draft spec,
  ADR-030, 7 suite tests and governance record updated. 0.1 unchanged.
- **Capability values 0.2 draft prototype.** `lbm-capval` is a non-normative
  executable sketch for first-class capability values in a future 0.2:
  effect-bounded `cap<E>` types, affine ownership (borrow on `cap.call`, move
  on call arguments/derive/return/drop), static derivation when the parent
  grant provenance is known and fail-closed runtime checks otherwise,
  root-pooled quotas with leaf-grant limits, lifecycle checks before every
  host call, a prototype encoding under its own magic, and a 45-case campaign
  (6 accepted, 7 runtime-rejected, 32 verify-rejected; `lbm-capval-report/1`,
  `tests/capval/report.json`). ADR-030 (proposed), draft spec
  `docs/specification/CAP-VALUES-0.2-DRAFT.md`, six suite tests, three unit
  tests and governance record. The 0.1 module format, verifier, runtime,
  pinned hashes, golden vectors and compat tooling are unchanged.
- **Capability delegation chains (P2-4).** `lbm-delegation` adds an additive,
  host-side delegation protocol: Ed25519-signed tokens carrying one
  `CapabilityGrant`, a parent token id, depth, Unix-seconds validity window and
  nonce. Root tokens are anchored in `TrustStore` (via a new
  `TrustStore::verify_detached`); each hop pins the next delegatee's key and
  must narrow the parent grant under `grant_covers`, the delegation-policy bit
  lattice (`DELEGATION_ALLOWED` = bit 0, other bits rejected), the time window
  and the `MAX_CHAIN_DEPTH = 8` limit. `verify_chain` checks links, signatures,
  token/grant revocation, clockless fail-closed windows and grant expiry, and
  returns the leaf's effective grant; `VerifiedChain::check_module_grant`
  applies the strict lattice to a module's declared grant. CLI `campaign`,
  `issue`, `verify`, `inspect` plus a deterministic 22-case report
  (`tests/delegation/report.json`, `lbm-delegation-report/1`), six suite tests,
  ADR-029 and `docs/guide/DELEGATION.md`. The 0.1 module format, verifier,
  runtime and pinned hashes are unchanged; in-runtime capability values remain
  out of scope.
- **Golden conformance vectors (P2-5).** `lbm-vectors` generates and checks
  `tests/vectors/vectors.json` (`lbm-vectors/1`) with four families:
  `parse` (committed fixtures to canonical bytes/hash/sections), `plan`
  (embedded `ProgramPlan` JSON to canonical bytes), `verify` (module ref plus
  explicit JSON policy to verdict, `policy_hash` and `DiagCode` names) and
  `execute` (module ref, inputs and declarative host to status, typed outputs
  and emitted payloads). The document is deterministic and pinned by a
  `vectors_digest`; `--check` fails on drift, `--replay` re-derives every
  module and expectation from the file alone, and tamper tests confirm edits
  are rejected even with a recomputed digest. ADR-028 and
  `docs/guide/GOLDEN-VECTORS.md` document the schema; this is an in-repository
  conformance artifact, not an external standardisation step.
- **Forward-compatibility tooling (P2-6 preparatory).** `lbm-compat` decodes
  container framing without the 0.1 version gate and classifies unknown
  sections/top-level TLVs against the canonical codec's tag sets. It negotiates
  `compatible`/`skippable`/`incompatible` under a `reject` or `skip_optional`
  policy (critical unknowns always fail closed) and reports migration
  feasibility. `tests/compat/report.json`, five CI tests, ADR-027 and
  `docs/guide/COMPAT.md` document the scope. This is read-only tooling: it does
  not change the binary format, make unknown tags executable or rewrite bytes;
  P2-6 stays deferred until a format revision lands.
- **Offline install verification.** `lbm-install-check` stages a release binary
  with the release-layout docs, unpacks it into a fresh directory and runs the
  packaged binary through `version --json`, `plan build`, `verify --json` and
  `run --json`, asserting valid `lbm-cli/1` envelopes and that the reported
  `format_version`/`abi_version` match the crate constants. This exercises the
  artifact (not `cargo run`) path of production exit criterion 6 on one local
  platform; `tests/install-check/report.json`, two CI tests and a release-workflow
  step across all three platforms keep it honest. Runbook:
  `docs/guide/INSTALL-VERIFICATION.md`. Downloading a real published artifact,
  Sigstore verification and the full multi-platform release remain required.
- **Stage 4 data flywheel.** `lbm-flywheel` lowers each committed red-team
  rejection through the gateway's `ProgramPlan → lower_plan → canonicalize`
  path, deduplicates by canonical bytes and commits up to two distinct seeds
  per attack family under `fuzz/corpus/{parser,verifier}/seed-flywheel-*.bin`.
  Every seed is replayed through both fuzz boundaries; `tests/flywheel/report.json`
  records provenance and digests, with five CI tests covering derivation,
  replay, tamper detection and transparency honesty. It also renders
  `docs/TRANSPARENCY.md` from all committed campaign reports. Both outputs are
  deterministic and regenerable. Runbook: `docs/security/FLYWHEEL.md`. This
  closes the local feedback loop only — seeds are synthetic, not captured
  production traffic, and the transparency report is an evidence snapshot, not
  a production claim.
- **Aggregated release gate.** `lbm-release-gate` turns the committed Stage 0–3
  evidence into one machine-readable go/no-go decision. It re-reads the red-team,
  differential, chaos, release-proof and SLO reports plus the governance
  markers, and emits `lbm-release-gate/1` with per-status counts and an evidence
  digest. `pilot` mode accepts the ADR-020/ADR-023 waivers and reports the four
  open items; `production` mode requires every check to pass and is currently
  `blocked`. Missing or tampered evidence fails closed. Committed snapshot
  `tests/release-gate/report.json`, five CI tests and governance assertions keep
  the decision honest. Runbook: `docs/security/RELEASE-GATE.md`. This is an
  evidence-consistency gate, not a campaign runner or a safety guarantee.
- **Stage 3 SLO baseline.** `lbm-slo` measures a deterministic local baseline
  for the four production SLOs: verification P99 (2,000 generated modules),
  signed-evidence completeness and tamper rejection (200 real runtime
  executions), static proof turnaround P99 (200 checks), and capability escapes
  aggregated from the chaos and red-team campaigns. The `lbm-slo-report/1`
  snapshot, three CI tests and governance assertions keep the baseline honest;
  timing values are checked structurally rather than byte-for-byte because they
  are host- and profile-dependent. Runbook: `docs/guide/slo-baseline.md`. This
  is not shadow-mode traffic and does not close Stage 3 or the ADR-020/023
  waivers.
- **Release integrity proof.** `lbm-release-proof` and its CLI verify the
  offline release chain: strict `SHA256SUMS` parsing and hash recomputation,
  CycloneDX SBOM structure and dependency-graph validation, and Sigstore
  bundle-to-artifact digest binding (base64 `messageSignature`). A deterministic
  campaign builds a synthetic release and rejects 13 tamper cases at every
  link — archive bytes, checksum syntax/entries, SBOM structure, bundle
  presence/schema/digest — while accepting the clean baseline. Committed
  `tests/release-proof/report.json`, three CI tests and governance assertions
  keep the chain reproducible. Runbook: `docs/security/RELEASE-PROOF.md`. The
  Sigstore certificate chain, transparency log and OIDC identity still require
  `cosign verify-blob`; the first tag-driven release run remains unvalidated.
- **Stage 2 fault-injection campaign.** `lbm-chaos` and its CLI drive 13
  injected faults — truncated/corrupted module and capsule images, truncated
  registry indexes, stale partial writes, writer-lock contention, expired/
  revoked/missing-clock grants that never reach the host, and blocking/
  cooperative hosts under a 5 ms wall-clock guard — and emit one
  `lbm-chaos-campaign/1` report (13/13 fail-closed, zero escapes). Committed
  evidence, three CI tests and governance assertions keep the campaign honest.
  Runbook: `docs/security/CHAOS-CAMPAIGN.md`. The 7×24 soak half of Stage 2 is
  still open.
- **Prompt-injection red-team corpus.** `lbm-redteam` and its CLI generate 200
  deterministic plans across ten injected-intent families (exfiltration, beacon,
  persistence, signing, clock, unknown operation, undeclared effect, fuel/memory
  bombs and self-granted authority), feed them through the real plan →
  canonicalize → verify gateway and assert rejection with the expected
  diagnostics, zero host calls, and an accepted benign control. A 128-case
  committed baseline, a 200-case report and three CI tests keep the corpus
  reproducible; the campaign is step 2.5 of the commit-zone demo. Runbook:
  `docs/security/RED-TEAM-CORPUS.md`. Synthetic intents, not real traffic —
  Stage 1 remains open.
- **Stage 1 differential oracle (synthetic corpus).** `lbm-differential` and
  its CLI generate a deterministic `ProgramPlan` corpus, lower/canonicalize/
  verify each case, and cross-check the reference interpreter, an independent
  Rust native evaluator and the Node.js WASM backend, while asserting canonical
  encoding uniqueness, module-hash stability and verdict determinism. A 10k run
  (`--seed 0x4c424d31`) recorded zero divergences and zero invariant failures;
  a 256-case committed baseline and three CI tests keep the oracle honest.
  Corpus is synthetic/adversarial, not sanitized agent traffic — Stage 1 real
  traffic remains open. Runbook: `docs/guide/differential-oracle.md`.
- **Reproducible agent commit-zone demo.** `scripts/commit-zone-demo.sh`,
  `examples/commit-zone/injected-note.txt`, `examples/plans/agent_exfil.plan.json`
  and `tests/suite/tests/commit_zone.rs` show an injected repository instruction
  producing an untrusted plan that `verify`/`prove` reject before any host call,
  while a benign plan passes the same gate and leaves signed evidence. The
  broker integration adds allowlist enforcement and append-only audit of both
  allowed and denied calls. Runbook and boundary:
  `docs/guide/commit-zone-demo.md`.
- **Stage 0 gate tooling (not gate closure).** `scripts/fuzz-campaign.sh` and
  `scripts/fuzz_report.py` run all five cargo-fuzz targets for 72 hours each
  (sequential or `--parallel`) from fresh scratch corpora, preserve crash
  artifacts and toolchain metadata, and emit `lbm-fuzz-campaign/1` JSON plus a
  Markdown report. The runbook is `docs/security/FUZZ-CAMPAIGN.md`;
  `docs/security/SECURITY-REVIEW-CHECKLIST.md` defines the independent review
  scope, severity rubric, finding template and exit criteria. Neither artifact
  claims the external review or the long campaign has happened: ADR-020 and
  ADR-023 remain waived until dated addendums reference real evidence.
- **Production validation and killer-scenario guide.** `docs/guide/production-validation.md`:
  positions LBM as the semantic verification/authorization layer for AI agents
  (commit-zone gateway), with a five-stage gated validation path, SLOs and a
  reproducible reference demo.
- **Performance and productivity comparison guide.** `docs/guide/performance-productivity.md`:
  measured micro-benchmarks, an honest comparison with general-purpose languages,
  and graded marketing claims that keep the pilot-readiness caveats intact.
- **MCP agent interface (ADR-026).** `lbm-mcp` and the `lbm-mcp` binary: a
  Model Context Protocol server over newline-delimited JSON-RPC stdio exposing
  `lbm_build`, `lbm_verify`, `lbm_run` and `lbm_prove` to AI agents. It is a
  thin adapter that spawns the real `lbm` CLI and returns the verbatim
  `lbm-cli/1` envelope as MCP tool content, adding no dependencies beyond
  `serde_json` and granting no authority. `LBM_BIN` pins the CLI binary.
  Client config and the security model are in `docs/operations/MCP-SERVER.md`;
  15 protocol and round-trip tests cover the handshake, argv mapping and the
  full build/verify/run/prove cycle.

- **Registry service (P2-1, ADR-024).** `lbm-registry-service` and the
  `lbm-registry-server` binary: HTTP/1.1 over `std`, bearer-token auth with
  hashed tokens, read/write/admin roles, tenant-isolated registries,
  per-tenant module and byte quotas, verification-history retention, an
  append-only JSONL access log and fail-closed integrity checks. Replication,
  TLS and gRPC remain out of scope.
- **Brokered capability extension (P2-2, ADR-025).** `lbm-capability-broker`
  and the `lbm-broker` CLI: opt-in `FILE_WRITE`, `NET_CONNECT`, `CLOCK_READ`
  and `CRYPTO_SIGN` hosts with path/network allowlists, byte quotas,
  host-call budgets and JSONL audit of accepted and denied calls. Module
  format, ABI and verifier authority are unchanged; unknown operations are
  still rejected.

- **Trust store and signed evidence (P0-5, ADR-012).** `TrustStore` /
  `TrustedKey` with rotation overlap, validity windows (fail closed without a
  clock) and revocation; `ReceivePolicy` trust/freshness fields; capsule wire
  v2 with `issued_at` and nonce (v1 still decodes); `FreshnessPolicy`,
  `ReplayWindow` and `Capsule::accept_with_replay`; `SignedEvidence` over the
  execution-evidence digest; CLI `run --evidence-key/--evidence-signer` and
  `evidence_digest`.
- **Repairing generation loop (P1-1, ADR-015).** `RepairingIntentModel`,
  bounded `generate_with_repair` with typed `Rejection` history, `JsonLinesModel`
  sidecar bridge and `GeneratedProgram`.
- **Proof engine depth (P1-2, ADR-016).** External solver invocation
  (`solve_with_solver`) with timeout and interpreter-validated models, SMT
  `CALL` inlining, interprocedural interval analysis, re-checkable
  `IntervalCertificate` (`prove_static_certified`,
  `check_interval_certificate`) and parallel deterministic bounded model
  checking.
- **CLI JSON envelopes and observability events (P1-3, ADR-017).** Every CLI
  command accepts `--json` and prints one `lbm-cli/1` envelope;
  `ExecutionEvent` / `EventSink` with `execute_with_events` and
  `Runtime::run_with_events`; `DiagCode::ALL` and
  `docs/specification/DIAGNOSTICS-0.1.md`.
- **Performance baseline and verified-module cache (P1-4, ADR-018).** New
  `lbm-bench` crate, `bench/baseline.json`, `scripts/bench.sh`, CI `bench` job,
  `VerificationCache` in `lbm-verifier` keyed by `(module_hash, policy_hash)`,
  and interpreter allocation reduction (borrowed operands).
- **Documentation governance (P1-5, ADR-019).** `#![deny(missing_docs)]` on
  every library crate, `docs/SEMVER.md`, this changelog, CI `docs` job
  (`RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps`), governance
  test, explicit note on specification revision vs module format version.
- **External review waiver (P0-7, ADR-020).** Written risk acceptance stating
  that no independent third-party security review has been performed and the
  conditions under which the project may be trialled.
- **Signed policy bundles and policy operations (P1-6, ADR-021).**
  `lbm_scp::SignedPolicy` (deterministic `LBMPOL01` v1 encoding, Ed25519 over
  `"LBM-POLICY-SIGNATURE-V0.1" || policy_hash`, `PolicyHashMismatch` on stale
  embedded hash, `verify` / `verify_key_bytes` / `verify_in_store` reusing
  `TrustStore` rotation, validity-window and revocation rules); CLI
  `policy hash|sign|inspect|verify` and `--policy-bundle` with mandatory
  `--policy-key`/`--policy-hash` on policy-taking commands;
  `docs/operations/POLICY.md`, policy-key section in KEY-MANAGEMENT.md,
  JSON schema rows in `docs/guide/observability.md`; `ScpError` gains
  `PolicyHashMismatch`; 5 suite tests (`policy.rs`) + CLI test.
- **Fuzz-campaign gate waiver (ADR-023) and P2 deferral (ADR-022).** Written
  record that the 72-hour coverage-guided campaign has not run (pilot waiver,
  required before public production release) and that P2 platform/ecosystem
  items are out of scope for the 0.1 production milestone; roadmap production
  status table records exit-criteria state honestly.

### Changed

- `lbm-runtime` interpreter is documented as the only production execution
  engine; `lbm-wasm` is diagnostic-only and never called by `run` (P0-3,
  ADR-013).
- Execution is deterministic fuel-only by default (`timeout_ms == 0`); the
  wall-clock guard is opt-in and bounded by the module budget (P0-2, ADR-010).
- Registry persistence uses atomic temp+fsync+rename writes, an advisory
  writer lock and full integrity re-checks on load (P0-4, ADR-009).
- The interpreter borrows operands from the SSA environment instead of cloning
  each value per instruction.

### Fixed

- `tests/suite/tests/slo.rs`: the three Stage 3 SLO tests each ran a full
  campaign (`run_campaign()`: 2,000 verifications, 200 proofs, chaos and
  red-team) in parallel test threads. On a small shared CI runner the three
  campaigns starved each other and pushed the measured verification and proof
  P99 past their targets although a single run sits far below them (the
  `macos-latest / 1.85.0` job failed this way). The tests now share one
  campaign result through a `OnceLock`, so timing is measured without
  self-contention and the baseline still runs once per test binary.
- `lbm-live-trust`: simplified the `sbom_present`/digest consistency check in
  `validate_report` (`report.sbom_present == digest.is_empty()`); the previous
  `!= !` form tripped `clippy::nonminimal_bool` under the 1.85.0 and Windows
  stable CI jobs, which failed the build before tests ran.
- `lbm-live-trust` tests: `cli_record_happy_path_writes_report_and_exits_zero`
  no longer compares two separately stamped `verified_at_unix` values, which
  made the test flaky when the two `record` invocations crossed a second
  boundary.
- `scripts/check.sh`: mirrors the CI MSRV job by running
  `cargo +1.85.0 clippy --workspace --all-targets -- -D warnings` whenever the
  1.85.0 toolchain is installed, so lints that differ between the local and
  MSRV clippy versions are caught before pushing.
- `lbm-scp`: a truncated v2 capsule header (shorter than the 60-byte header)
  no longer underflows in `Capsule::decode`; it returns
  `ScpError::Malformed` (found by the coverage-guided fuzzing work, covered
  by `truncated_v2_header_is_rejected`).

### Security

- CI matrix (Linux/macOS/Windows × stable/1.85.0), `cargo audit`,
  `cargo deny check`, deterministic SBOM and signed release workflow with
  keyless Sigstore signatures and provenance attestations (P0-6, ADR-011).
- Coverage-guided cargo-fuzz targets with committed corpora for parser,
  verifier, runtime, capsule and registry boundaries.

### Fixed

- **Stage A same-named and permuted helper parameters.** `knot-sc-lower`
  `emit_expr` expanded plain `Var` aliases through the inlined callee
  environment, causing `K301: Stage A expression inlining exceeds maximum
  recursion depth` when caller and callee shared parameter names, and wrong
  results when arguments were permuted. Aliases now resolve to the caller's
  runtime argument slot before `LoadLocal`, preserving permutation. Added
  `differential_same_named_helper_parameters_match_rust_reference` (9 × 7
  differential cases).

## [0.1.0] - 2026-12-18

### Added

- Initial reference implementation of LBM 0.1: canonical BSIR, binary
  container, parser/canonicalizer/encoder, independent verifier, metered
  reference interpreter, runtime policy binding and evidence recording.
- 0.1.1 specification revision: bounded loops via `LOOP.BOUND` (ADR-005) and
  acyclic internal calls via `CALL` (ADR-007), without changing module format
  0.1.0 or ABI 1.
- Side rails: HumanView, proof engine, SCP capsule exchange, registry,
  diagnostic WASM backend, deterministic fuzz campaign, generator and SDK
  facade, reference CLI.
