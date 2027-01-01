# KnotLang user guide

KnotLang is a structured, AI-generatable source language for programs whose
semantic intent, observable effects and runtime authority are declared
explicitly. It compiles to canonical **LBM 0.1** binaries (`LBM0`, ABI 1) that
are independently verified before execution.

Normative references: [KnotLang 0.1 specification](../specification/KNOTLANG-0.1.md)
and [ARCH-003 architecture](../architecture/KNOT-LBM-ARCH-003.md). The
[golden vectors](GOLDEN-VECTORS.md) pin the reference compiler behaviour.

## Four layers and core principles

| Layer | Name | Responsibility |
|---|---|---|
| L1 | KnotLang | developer- and AI-facing source language |
| L2 | KSIR | formal three-source (material / symbol / meaning) semantics and relations |
| L3 | BSIR | typed, executable intermediate representation |
| L4 | LBM | canonical, verifiable, signable, executable protocol |

Standard pipeline:

```text
KnotLang Source -> AST -> KSIR -> Harmony Sema -> BSIR -> LBM Binary
                -> Independent Verifier -> Interpreter -> ExecutionEvidence
```

KnotLang cannot bypass KSIR to emit BSIR; KSIR and BSIR never merge; LBM 0.1
carries no high-level three-source semantics. If Harmony Sema or the independent
verifier fails, **no executable artifact is produced or run**.

**Engineering principle: semantics before execution, constraints before
authorization, verification before running, evidence before trust.** In
particular, natural-language `intent` never grants capability, `Undetermined`
is never promoted to `Valid`, capabilities never widen automatically, and a
successful compilation is not a claim that real-world behaviour is safe.

## Minimal runnable example

`tests/fixtures/knot/hello.knot`:

```knot
module "knot.example.hello";

effect PURE;

material Counter {
    property value: u64;
    state Ready;
    effect PURE;
}

symbol CountView {
    representation Scalar;
    source Counter;
}

meaning Compute {
    intent "compute deterministic result";
    scope Counter;
    priority 1;
    authority Declared;
    evidence PURE;
    condition "pure state";
}

harmony material_symbol Counter -> CountView {
    mapping "scalar projection";
}

harmony symbol_meaning CountView -> Compute {
    condition "declared intent";
}

harmony material_meaning Counter -> Compute {
    condition "pure state";
}

fn main() -> u64 {
    let a: u64 = 1024;
    let b: u64 = a + a;
    if b < 4096 {
        return b * a;
    } else {
        return b + a;
    }
}
```

All six commands are available through `cargo run -q -p knot-cli -- <command>`:

```sh
# 1. check: syntax, types and three-source semantic checks (no binary emitted)
cargo run -q -p knot-cli -- check tests/fixtures/knot/hello.knot --json

# 2. explain: diagnostic catalogue (`knot explain`), or code explanations +
#    KSIR nodes/relations + H1-H7 statuses for a source file
cargo run -q -p knot-cli -- explain --json
cargo run -q -p knot-cli -- explain tests/fixtures/knot/hello.knot --json

# 3. inspect: KSIR hash, BSIR/binary structure (source or LBM0 binary)
cargo run -q -p knot-cli -- inspect tests/fixtures/knot/hello.knot --json

# 4. build: compile and emit a canonical LBM0 binary
cargo run -q -p knot-cli -- build tests/fixtures/knot/hello.knot \
    --out /tmp/hello.lbm --json

# 5. verify: independent LBM verifier (accepts LBM0 binaries only)
cargo run -q -p knot-cli -- verify /tmp/hello.lbm --json

# 6. run: re-verify, then execute with DenyAllHost and emit execution evidence
cargo run -q -p knot-cli -- run /tmp/hello.lbm --json
# status: Returned, outputs[0]: U64(2097152), evidence_digest: <64 hex chars>
```

Every command accepts `--json` and returns a uniform envelope: `ok: true` with
`command` and `compiler_version` on success, or a single `ok: false` envelope
with `error` and structured `diagnostics` (exit code 1) on failure.
`knot --version` prints `knot 0.3.0 (KnotLang 0.1, KSIR 0.1, LBM 0.1)`.
`verify` rejects `.knot` source explicitly; build first. `run` accepts an
LBM0 binary or source, but always re-verifies before the interpreter sees it.

## Language elements

### Module header

```knot
module "knot.example.reader";
effect PURE;
effect FS_READ;
capability "reader" FILE_READ "example.txt" quota 1
    scope "data" expiry 0 delegation_policy 1 revocation_id "rev-1";
budget fuel 50000 memory 32768 timeout 100 input 1024 output 1024 capcalls 2;
```

* `module "<name>";` is mandatory.
* `effect <NAME>;` is repeatable: `PURE`, `FS_READ`, `FS_WRITE`, `NET_CONNECT`,
  `NET_SEND`, `CLOCK_READ`, `RANDOM_READ`, `PROCESS_SPAWN`, `CRYPTO_SIGN`,
  `STATE_MUTATE`.
* `capability` declares an explicit grant; optional `authorized_by "<id>"`
  records the external authorizing identity as evidence, never as authority.
* `budget` requires all six non-zero resource limits under LBM 0.1.
* `import "<path>";` and `type Name { ... }` / `type Name = A | B(T);`
  declarations may accompany the header.

### Three-source declarations

| Domain | Body items | Check |
|---|---|---|
| `material` | `property <name>: <type> [mutable];`, `state <Name>;`, `effect <NAME>;`, `provenance "<uri>" "<text>";`, `type <TypeExpr>;` | H1 / `K401`: typed executable property and declared state |
| `symbol` | `representation <Kind>;`, `source <Material>;`, `property ...;`, `type <TypeExpr>;` | H2 / `K501`: valid representation and typed structure |
| `meaning` | `intent "<text>";`, `scope <Material>;`, `priority N;`, `authority <Kind>;`, `authorized_by "<id>";`, `require_runtime_check [true\|false];`, `evidence <NAME>;`, `condition "<text>";` | H3 / `K601`: goal, scope, condition and non-`Verified` authority |

`representation` accepts `Scalar`, `Vector`, `Matrix`, `Tensor`, `Graph`,
`Text`, `Image`, `Audio`, `StructuredData` or a custom name. `authority`
accepts `Declared`, `Derived`, `Authorized`; **`Verified` is rejected (`K601`)**
because a compiler must never assert verified authority from source text.
Conditions may carry statically checkable state predicates such as
`state = Ready`; descriptive text alone does not prove external facts.

### Harmony relations (H1–H7)

```knot
harmony material_symbol Counter -> CountView { mapping "scalar projection"; }
harmony symbol_meaning CountView -> Compute { condition "declared intent"; }
harmony material_meaning Counter -> Compute { condition "pure state"; }
```

Relation kinds: `material_symbol`, `symbol_meaning`, `material_meaning`,
`cross_source`. H1–H3 check domain validity; H4 checks material-symbol
mappings (`K701`); H5 checks symbol-meaning assignment conditions (`K702`);
H6 checks material-meaning scope, state and effect compatibility (`K703`);
H7 checks global consistency of all mandatory relations (`K704`). Each check
returns `Valid`, `Invalid` or `Undetermined`; `Undetermined` is never promoted
to `Valid` and is visualized by `knot explain`/`knot check` and recorded in the
golden vectors.

### Functions, expressions and types

```knot
fn helper(n: u64) -> u64 { return n + 1; }

fn main() -> u64 {
    let a: u64 = 1024;
    let ok: bool = a > 0 && !(a == 1);
    if ok {
        return helper(a) + (a % 7);
    } else {
        return 0;
    }
}
```

* Statements: `let [name [: Type]] = expr;`, `return [expr];`,
  `if expr { ... } [else { ... }]`. Every path must return (`K301`).
* Expressions: `u64` and `bool` literals, `b"..."` byte strings, variables,
  unary `!`, binary `+ - * / % == != < <= > >= && ||` (`&&`/`||` short-circuit),
  `hash(bytes)`, `cap(index, bytes)`, and same-module calls.
* Precedence (high to low): `!`; `* / %`; `+ -`; `< <= > >=`; `== !=`; `&&`;
  `||`. All binary operators are left-associative; no implicit conversions.
* When `main` exists, lowering maps it to BSIR `FunctionId(0)` regardless of
  helper declaration order.
* **Executable LBM 0.1 type subset:** `unit`, `bool`, `u64`, `bytes`,
  `hash256`. Structured type expressions (`(T, U)`, `[T; N]`, `Option<T>`,
  `Result<T, E>`, `&T`), user-defined `type` declarations, float literals and
  other primitives (`i8`…`i64`, `u8`…`u32`, `f32`, `f64`, `string`) are parsed
  and retained as semantic metadata where legal, but rejected in executable
  signatures and expressions (`K301` / `K801`).
* Built-ins: `hash(b"...")` produces a `hash256` digest; `cap(i, b"...")`
  invokes declared capability `i` with a `bytes` argument and returns `bytes`.
  A `cap` call requires the matching module `effect` and a host grant covering
  the declared capability.

### Authorization model: deny by default

The host `VerifyPolicy` starts with `PURE` and **no capability grants**. The CLI
accepts:

| Option | Effect |
|---|---|
| `--effect <NAME>` | add an effect bit to the host verification policy (repeatable) |
| `--grant <OP[:REV[:QUOTA]]>` | add a wildcard host capability grant (repeatable or comma-separated, max 64); delegation may only narrow |
| `--input <u64,..>` | supply at most 64 `u64` arguments to `run` |

```sh
cargo run -q -p knot-cli -- build reader.knot \
    --effect FS_READ --grant 'FILE_READ:rev-1:1' --out /tmp/reader.lbm
cargo run -q -p knot-cli -- verify /tmp/reader.lbm --effect FS_READ \
    --grant 'FILE_READ:rev-1:1'
cargo run -q -p knot-cli -- run /tmp/reader.lbm --effect FS_READ \
    --grant 'FILE_READ:rev-1:1' --json
```

Pass the same `--effect`/`--grant` set to `build`, `check`, `verify` and `run`:
lowering and the independent verifier both check capability coverage against
the host policy. Unauthorized effects or capabilities produce `K1001` and no
binary. At execution time `run` binds `DenyAllHost`, so runtime side effects
stay denied even when the policy granted them; a `cap` invocation is refused
with `CAPABILITY_DENIED`.

Every completed `run` returns structured `ExecutionEvidence` (`evidence` object
with `module_hash`, `policy_hash`, `verifier_version`, `status`,
`fuel_consumed`, `memory_peak`, `outputs_digest`, `outputs_count`,
`emitted_count`, `timestamp`) and `evidence_digest`. This is runtime evidence
for that execution, not a proof of external truth.

## Untrusted-input limits and deterministic builds

All source, imports, binaries, semantic declarations and runtime data are
treated as untrusted. Before lexing, the compiler rejects sources larger than
`MAX_SOURCE_BYTES = 4 MiB` (`K001`); the lexer caps tokens at 20 000 and
literal length at 64 KiB (`K101`); the parser caps nesting at `MAX_DEPTH = 64`
(`K001`). CLI options are strictly validated: unknown flags, missing values,
more than 64 `--input` values or 64 `--grant` values fail closed. KSIR decoding
enforces independent size, count and depth ceilings.

Given the same source, compiler version, compiler configuration, target ABI and
dependency versions, canonicalization produces byte-identical LBM0 binaries and
hashes (`ksir_hash`, `binary_hash`). Wall-clock time never enters the binary;
it appears only in runtime `ExecutionEvidence.timestamp`.

## DEFERRED boundary and diagnostics

LBM 0.1 is a **frozen protocol** (`crates/` is immutable for this work): the
ABI, opcode registry, canonicalization and verifier behaviour do not change for
KnotLang. Consequently:

* Value-level `struct`/`enum` construction and field/variant access on `type`
  declarations, and non-executable base types (`f64`, `string`, `i8`…, tuples,
  arrays, `Option`, `Result`, references), are **DEFERRED**: rejected with
  `K301` (or `K801` at lowering) rather than silently coerced or dropped.
* Expressing a richer three-source Semantic Contract in the executable format
  requires a future **LBM 0.2 Semantic Contract** proposal. The LBM 0.2 CapVal
  prototype is not part of the production 0.1 path.
* Semantic and verification gates cannot be disabled through `CompilerConfig`.

The stable diagnostic catalogue spans `K001`–`K1001`:

| Range | Meaning |
|---|---|
| `K001` | lexical error / untrusted-input ceiling |
| `K101` | syntax error |
| `K201` | name or module resolution failure |
| `K301` | type mismatch or invalid type rule (including DEFERRED types) |
| `K401` / `K501` / `K601` | H1 material / H2 symbol / H3 meaning validity |
| `K701` / `K702` / `K703` / `K704` | H4–H7 harmony consistency |
| `K801` | KSIR → BSIR lowering failure |
| `K901` | LBM canonical encoding failure |
| `K1001` | independent LBM verifier failure (wraps `lbm_code`) |

Query the catalogue with `knot explain --json` (or plain `knot explain`), and
inspect a specific file's codes, explanations, KSIR relations and H1–H7
statuses with `knot explain <file> --json`. JSON diagnostics include `code`,
`category`, `severity`, `description`, `message`, `span`, `related` and `help`;
`K1001` diagnostics additionally carry `lbm_code`, `function`, `block`,
`instruction` and `opcode`.

## LBM 0.2 Semantic Contract Stage A (`--target lbm02-sc`)

ADR-034 introduces an **additive** target selected explicitly with
`knot-cli --target lbm02-sc` (alias `0.2`); the default target remains frozen
LBM 0.1 (`lbm01`, `LBM0` / ABI 1). Stage A compiles KSIR (`target_abi = 2`)
through `knot-sc-lower` into a canonical `LBM02SC\0` (ABI 2, version `0.2.0`)
binary, which is always gated by `lbm_sc_verifier::verify` before it is
returned. No LBM 0.1 canonical representation is fabricated for ABI 2 binaries.

```sh
knot-cli build --target lbm02-sc hello.knot --out hello.lbm02sc
knot-cli verify --target lbm02-sc hello.lbm02sc --json
knot-cli run --target lbm02-sc hello.lbm02sc --json
```

### Structured types and expressions

Stage A adds executable structural types (`struct`, `enum`, tuples, fixed
arrays, `Option`, `Result`), constructor/accessor expressions and functional
builtins:

```knot
type Point { property x: u64; property y: u64; }
type Shape { Circle(u64); Rect; }

fn main() -> u64 {
    let p: Point = Point { x: 3, y: 4 };
    let s: Shape = Shape::Circle(7);
    let a: [u64; 2] = [10, 20];
    let t: (u64, bool) = (1, true);
    let o: Option<u64> = Option::Some(0);
    let r: Result<u64, unit> = Result::Ok(0);
    return p.x + p.y + a[1] + payload_of(s, Shape::Circle)
         + payload_of(o, Option::Some) + payload_of(r, Result::Ok); // 34
}
```

* `p.x`, `t.0`, `a[i]` project struct fields, tuple elements and array slots.
* `case_of(e)` returns the enum variant index (`u64`);
  `payload_of(e, Enum::Variant)` projects the named variant payload.
* `array_set(a, i, v)` returns a functionally updated fixed-size array.
* Branching (`if`/`else`), `hash(b"...")` and helper calls remain available;
  tuple nested projection uses an intermediate `let` binding rather than
  chained `.1.0` syntax.
* `==` / `!=` perform structural equality over any two compatible Stage A
  executable types (including `hash256`, `bytes`, structs, enums, tuples and
  arrays); ABI 1 keeps its frozen scalar equality rules.

### Typed JSON entry inputs

`knot run --target lbm02-sc` and `lbm-sc-cli run` accept a JSON array in
`--input` decoded against `main`'s declared parameters by
`lbm_sc_core::parse_typed_inputs` (legacy comma-separated `u64` input lists
remain supported). No implicit conversion is performed; missing/extra struct
fields, unknown enum variants, wrong array lengths, malformed hex or wrong
arity fail closed with a JSON error envelope:

```sh
knot run --target lbm02-sc tests/fixtures/knot-sc/typed-input/main.knot \
  --input '[{"x":3,"y":4},{"case":"Circle","payload":7},[10,20],[5,true],"0x0102","0xa12871fee210fb8619291eaea194581cbd2531e4b23759d225f6806923f63222"]' --json
# outputs: [50]
```

Canonical shapes: `unit` = `null`; `bool` = JSON boolean; `u64` = unsigned JSON
integer; `bytes` = `"0x"` + even hex digits; `hash256` = `"0x"` + 64 hex digits;
`struct` = object with exactly the declared fields; `enum` =
`{"case":"Variant"}` with `"payload"` iff that variant carries one; `tuple` /
`array` = array with exact arity / declared length. The `"0x"` prefix is
mandatory on every `bytes` / `hash256` string: bare hex and `"0X"` are rejected
so canonical JSON shapes remain unambiguous.

### Entry signature and input template

`knot inspect --json` (Stage A source or `LBM02SC` binary) and
`lbm-sc-cli inspect` both expose `entry_signature` and `input_template` with
identical values, so a host can discover `main`'s exact parameter and return
types without reading the source:

```sh
knot build --target lbm02-sc main.knot --out main.lbm02sc --json
knot inspect --json main.lbm02sc | python3 -c 'import json,sys; print(json.dumps(json.load(sys.stdin)["input_template"]))'
# feed the printed array straight back into `knot run --input` or `lbm-sc-cli run --input`
```

Type expressions use canonical Stage A syntax (`Point`, `[Receipt; 2]`,
`(u64, bool)`, `bytes`, `hash256`, `unit`). The template fills every declared
field and element with deterministic defaults (`0`, `false`, `null`, `"0x"`, 32
zero bytes, first enum variant) and is guaranteed to pass
`parse_typed_inputs`; a module lacking a canonical `TYPE_TABLE` alias for an
array element type fails closed instead of emitting an unusable template.

### Trap classification

Runtime traps are deterministic and carry stable identifiers emitted in the
execution evidence status `TRAPPED(SC-T00N)` with empty `outputs`:

| Code | Trap |
|---|---|
| `SC-T001` | `OutOfBounds` (array index outside declared length) |
| `SC-T002` | `DepthOverflow` (recursive depth ceiling) |
| `SC-T003` | `BudgetExhausted` (fuel / memory ceiling) |
| `SC-T004` | `TypeMismatch` |
| `SC-T005` | `InvalidCase` (`payload_of` on a different variant) |
| `SC-T006` | `DivideByZero` |

### Compatibility boundary with 0.1

`LBM0` (ABI 1) and `LBM02SC` (ABI 2) are separate formats; there is **no
automatic cross-ABI conversion** in either direction. Structured Stage A source
compiled under `--target lbm01` is rejected with `K301` naming ADR-034 and
`--target lbm02-sc`; `LBM02SC` binaries are rejected by 0.1 readers and `LBM0`
binaries by 0.2 readers with `unsupported-format`. `lbm-compat` provides
read-only `classify_sc_magic` / `sc_section_name` / `negotiate_sc_abi`
classification that explicitly rejects cross-ABI negotiation while leaving all
0.1 inspection behaviour unchanged.

### Production gate status

Stage A is covered by `tests/vectors/knotlang-0.2.json` (`knot-vectors-0.2/1`,
24 vectors, checked and replayed at the end of `scripts/check.sh`),
`tests/suite/tests/knotlang_sc_differential.rs` (10 structured-value,
typed-input, control-flow and trap cases against an independent Rust oracle), the
`lbm_sc_decode`, `lbm_sc_verify` and `lbm_sc_run` `cargo-fuzz` targets
(12 targets total in `scripts/fuzz-targets.sh`) and `crates/lbm-compat` unit
tests. Multi-file `--module-path` linking also works under `--target lbm02-sc`
(`tests/fixtures/knot-sc/multi-sc/`): cross-module struct types and functions are
lowered into a single `SEMANTIC_CONTRACT`, and any dependency change alters
`source_hash`, `ksir_hash`, `module_hash` and `semantic_contract_hash`.
`LBM02SC` opcodes 33/34 (`LOAD_LOCAL`/`STORE_LOCAL`, up to 256 local
slots) allow any parameter and `let` binding to be read at any stack depth; all
0.2 evidence uses the one canonical `lbm_sc_core::digest_outputs` definition.
The V3 static verifier propagates local-slot types through a monotone CFG
fixpoint over every reachable basic block, so locals initialized at entry stay
usable across `if`/`else` joins; conflicting or partially initialized paths
still fail closed. The aggregated `lbm-release-gate` and `scripts/fuzz-campaign.sh` now require
the six 0.2 / KnotLang fuzz targets and the five 0.2 TCB crates in external review scope
alongside the frozen 0.1 requirements (ADR-034 D9). This is the 0.2 Stage A
implementation; the frozen 0.1 production gate remains unchanged.

### Capability demos and 0.2 performance baseline

`./scripts/demo-scenarios.sh` (`docs/guide/DEMO-SCENARIOS.md`) runs three
reproducible scenarios covering function, performance and security:

* `--scenario functional` compiles `tests/fixtures/knot-sc/multi-sc/main.knot`
  for `--target lbm02-sc`, asserts deterministic hashes and execution evidence
  (`U64(2055)` / `U64(2063)`), checks agreement with the independent
  `lbm-sc-cli`, verifies the frozen 0.1 `hello.knot` boundary (`K301` +
  `ADR-034` under `--target lbm01`), runs typed structured JSON entry inputs
  (`tests/fixtures/knot-sc/typed-input/main.knot`) through both `knot` and
  `lbm-sc-cli`, and replays both golden vector sets plus both differential
  suites.
* `--scenario performance` runs `scripts/bench.sh 2.0` (12 frozen 0.1 metrics)
  and `scripts/bench-sc.sh 2.0` (6 Stage A metrics from `lbm-sc-bench`, schema
  `lbm-sc-bench/1`, baseline `bench/sc-baseline.json`), with a 10.0 factor in
  CI.
* `--scenario security` runs the 200-case 0.1 red-team corpus, six malformed
  and cross-ABI `LBM02SC` negative cases, and a forged rollout-evidence
  tampering case against `lbm-release-gate`.

Stage A helper calls now also handle same-named and permuted parameters
(`fn main(a, b)` calling `fn add(a, b)` or `add(b, a)`): plain `Var` aliases in
the inlined callee environment resolve to the caller's runtime argument slot
before `LoadLocal`, avoiding self-referential expansion (`K301`) and preserving
argument order. Covered by
`differential_same_named_helper_parameters_match_rust_reference`.

## Runnable examples

`examples/knotlang/` provides six scenario-oriented examples with a dedicated
acceptance runner (`./scripts/examples.sh`, documented in
`docs/guide/EXAMPLES.md`):

1. `01-harmony-ledger` — 0.1 three-source Harmony (H1–H7 all `Valid`),
   short-circuit and helper-first entry layout; 7 oracle inputs including
   overflow trap.
2. `02-capability-authority` — deny-by-default `K1001`, explicit
   `--effect`/`--grant` authorization and `DenyAllHost` `CAPABILITY_DENIED`.
3. `03-multi-module` — topological `import` linking, deterministic builds and
   transitive dependency hash binding.
4. `04-structured-domain` — 0.2 Stage A `struct`/`enum`/array values, typed
   JSON entry inputs, functional `array_set`, `case_of`/`payload_of`,
   independent `lbm-sc-cli` evidence agreement and `SC-T005` trap.
5. `05-fail-closed` — `K301`/`ADR-034`, `Undetermined` Harmony and `K601`
   forged `Verified` authority.
6. `06-snake-kernel` — a deterministic Snake step kernel on Stage A: fixed 16
   slot body shifted with functional `array_set`, `GameEvent` enum, wall/self
   collision and deterministic food respawn; `play.py` drives the frame loop,
   keyboard and ASCII rendering and checks every step against an independent
   Python oracle.
7. `07-branch-helpers` — Stage A helper functions with `if`/`return` control
   flow, nested branch calls, short-circuit conditions and structured `Pair`
   parameters/returns; 144 oracle inputs, deterministic build and independent
   TCB evidence agreement, plus `K301` recursion rejection.

Stage A rejects unbounded loops, mutable locals and I/O (§6 V8), so
interactive programs follow this split: KnotLang compiles, independently
verifies and executes the pure per-tick transition (typed JSON structured
state in, structured `StepResult` out, with `abi_version: 2` and
`semantic_contract_hash` evidence), while the host owns the event loop,
rendering and runtime state. `let` bindings are materialised into
`STORE_LOCAL`/`LOAD_LOCAL` slots and every `BranchIf` fallthrough is the
immediately following block so nested short-circuit chains pass V3; caller
runtime parameter and local slot names are never captured by callee
substitution. Helper functions with `if`/`return` are lowered by contiguous
CFG splicing into fresh local slots, preserving the caller's operand stack
across the call; recursion (direct or mutual) is rejected with `K301` because
Stage A has no `CALL` opcode.

`scripts/check.sh` runs the full example suite on every CI job. Under 0.2, a
trap envelope reports `ok: false` with `evidence.status: TRAPPED(SC-Tnnn)` and
exit code 1; under frozen 0.1 a trap is reported as `ok: true` with
`status: Trapped(TrapCode(1))`.
