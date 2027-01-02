# KnotLang Examples

`examples/knotlang/` contains runnable examples organized around the things
KnotLang does best: three-source Harmony evidence, deny-by-default capability
authority, deterministic multi-file linking, Stage A structured values,
CFG-inlined branch helpers, deterministic step-kernel game logic, and
fail-closed rejection of unsound programs.

Run the entire suite with independent oracles and determinism checks:

```bash
./scripts/examples.sh
```

Or run one example:

```bash
./scripts/examples.sh --example harmony-ledger
./scripts/examples.sh --example capability-authority
./scripts/examples.sh --example multi-module
./scripts/examples.sh --example structured-domain
./scripts/examples.sh --example fail-closed
./scripts/examples.sh --example snake-kernel
./scripts/examples.sh --example branch-helpers
./scripts/examples.sh --example host-stubs
./scripts/examples.sh --example stdlib
./scripts/examples.sh --example lsp
./scripts/examples.sh --example generics
python3 examples/knotlang/06-snake-kernel/play.py --interactive
```

Artifacts are written to `target/examples/` (override with `EXAMPLES_OUT`).
The suite is also part of `./scripts/check.sh` and CI.

| Example | Target | What it demonstrates | What the suite verifies |
|---|---|---|---|
| `01-harmony-ledger` | LBM 0.1 | Three-source `material`/`symbol`/`meaning` + H1–H7 Harmony relations, `provenance`/`authorized_by`, short-circuit divisor guard, helper-first function layout | `check`/`explain`/`inspect` H1–H7 all `Valid`; 2 identical builds; independent 0.1 verifier; 7 input vectors against a Python oracle including overflow trap `TRAPPED(1)`; `module_hash` and `verifier_version` bound in evidence |
| `02-capability-authority` | LBM 0.1 | `effect FS_READ`, `capability "reader" FILE_READ ... authorized_by`, `cap(0, ...)` | `check` succeeds (semantics valid) but default deny-by-default policy fails `build` with `K1001` (`EffectNotAllowed`, `CapabilityNotAllowed`); explicit `--effect`/`--grant` builds and verifies; `verify` without grant fails `K1001`; `run` is refused by `DenyAllHost` with `CAPABILITY_DENIED` |
| `03-multi-module` | LBM 0.1 | `import "math"` → `import "policy"` topological link, cross-module functions and three-source declarations | DFS module order `policy → math → main`; 2 identical builds; 6 oracle inputs including overflow trap; editing transitive `policy.knot` changes `source_hash`, `ksir_hash` and `binary_hash`; import cycle rejected |
| `04-structured-domain` | LBM 0.2 Stage A | `struct`, `enum`, fixed arrays, typed JSON entry inputs, functional `array_set`, `case_of`/`payload_of`, stable trap classification | 2 identical builds; `knot verify --target lbm02-sc` and independent `lbm-sc-cli verify/inspect/run` agree on `module_hash` / `semantic_contract_hash` / `evidence_digest`; `entry_signature` and `input_template` agree across source/binary/TCB `inspect` and the template runs directly; 7 typed-JSON inputs against a Python oracle; `SC-T005` trap; malformed input, explicit cross-ABI mismatch and mutated binary all fail closed |
| `05-fail-closed` | LBM 0.1 / 0.2 | Structured syntax under 0.1, external material effects, `authority Verified` | `K301` + `ADR-034` + `--target lbm02-sc`; H1–H7 `Undetermined` never promoted (`K401`/`K701`–`K704`); `K601` refuses compiler-minted `Verified` authority |
| `06-snake-kernel` | LBM 0.2 Stage A | Pure deterministic Snake `step` kernel: `Point`/`StepResult` structs, `GameEvent` enum, 16-slot fixed body with functional `array_set` shift, self/wall collision, deterministic food respawn; host (`play.py`) owns the frame loop, keyboard and ASCII rendering | 7 oracle steps across eating, turning, wall crash and self collision; deterministic `evidence_digest` on replay; 6 fail-closed negatives (invalid `len`/`dir`/`turn`/`width`, malformed JSON, explicit cross-ABI mismatch); independent `lbm-sc-cli` verification and evidence match |
| `07-branch-helpers` | LBM 0.2 Stage A | CFG-inlined helper functions with `if`/`return`, nested branch calls, short-circuit conditions, structured `Pair` parameters and returns, calls inside compound and structured expressions | 144 typed-JSON inputs against an independent Python oracle; 2 identical builds; independent `lbm-sc-cli` verification and evidence digest match; recursive helper rejected with `K301` |
| `host-stubs` | LBM 0.2 Stage A | `scripts/gen-host-stub.py --self-test`: generates Python and Rust host skeletons + evidence verifiers from `entry_signature` / `input_template` | 10 checks: inspect fail-closed validation, generated default run, malformed input rejection, `TRAPPED(SC-T005)` envelope handling, Rust stub `rustc --edition 2024` check, generator fail-closed checks; artifacts stay in a temp dir |
| `08-stdlib` | LBM 0.2 Stage A | All six `stdlib/knotlang/` modules (`math`, `logic`, `option`, `result`, `array`, `bytes`) with `--require-pub`, typed JSON `Option`/`Result`/`bytes`/`hash256` inputs and canonical `knot fmt --check` | `fmt --check` on all catalog modules and both example entrypoints; `entry_signature` shape; 12 typed-JSON inputs against an independent Python oracle; independent `lbm-sc-cli` verification and evidence digest agreement; malformed input fail-closed |
| `09-generics` | LBM 0.2 Stage A | ADR-039 generic functions (`identity<T>`, `pick<T, U>`), generic stdlib (`option`/`result`/`array` `*_any` APIs) across `u64`, `bool`, `Option<bool>`, `Result<u64, bool>`, `[T; 2]`, explicit and inferred type arguments, nested CFG calls | `fmt --check` on all catalog modules and entrypoint; `check`/`build`/`verify`/`inspect`; 6 typed-JSON inputs against an independent Python oracle; independent `lbm-sc-cli` verification and `module_hash` / `semantic_contract_hash` / `evidence_digest` agreement |
| `lsp` | LBM 0.1 / 0.2 | `scripts/knot-lsp.py --self-test` + stdio handshake: LSP 3.17 diagnostics, formatting, completion and hover backed by `knot check`/`fmt`/`explain` | self-test checks: valid document empty diagnostics, `K301` line mapping, formatting edit + idempotency, stdlib completion, `K301` hover, generic declaration symbols/signature/help/hover with explicit type arguments, multi-module diagnostic routing, unsaved-buffer overlay, unknown-method `-32601`, framing round-trip and real stdio `initialize`/`shutdown`/`exit` |

## Notes

* `knot verify` dispatches by binary magic when `--target` is omitted:
  `LBM0` goes to the frozen 0.1 verifier and `LBM02SC\0` goes to the 0.2
  verifier. Cross-ABI rejection (`unsupported-format`) happens when an explicit
  `--target` mismatches the binary magic.
* Under 0.1, `run` reports a trap as `ok: true` with
  `status: Trapped(TrapCode(1))`. Under 0.2, a trap produces
  `ok: false` with `evidence.status: TRAPPED(SC-Tnnn)` and exit code 1,
  preserving the full evidence envelope.
* `06-snake-kernel` demonstrates the intended split for interactive programs:
  Stage A has no loops, mutable variables or I/O (§6 V8), so KnotLang owns the
  verified, deterministic per-tick transition while the host owns the frame
  loop, input and rendering. The Python oracle re-implements the rules
  independently; every step is checked against the compiled `LBM02SC` binary.
* `07-branch-helpers` shows Stage A helper functions with `if`/`return`
  control flow: the compiler splices the callee's verified basic-block CFG into
  the caller, preserving the V3 `BranchIf` fallthrough contract and the
  operand stack already held at the call site. Recursion and mutual recursion
  are rejected fail-closed with `K301` because Stage A has no `CALL` opcode.
* `09-generics` demonstrates ADR-039 compiler-only frontend monomorphization:
  generic functions are specialized on demand into concrete KSIR functions and
  lowered through the existing Stage A CFG-splicing pipeline. V3 assigns one
  static type per local slot, so `emit_cfg_call` evaluates arguments before
  reserving fresh parameter slots to keep nested calls from aliasing locals of
  different types; see `TC-CM-11`.
* These examples are capability demos, not production evidence. They do not
  replace ADR-020 external security review, ADR-023 / ADR-034 D9 72-hour fuzz
  campaigns, or real production rollout records. `pilot ready / production
  blocked` remains unchanged.
