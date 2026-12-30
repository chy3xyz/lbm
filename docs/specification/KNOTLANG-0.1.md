# KnotLang Language Specification v0.1

**Document ID:** KNOT-LANG-0.1  
**Version:** 0.1  
**Status:** Architecture Baseline Implementation  
**Related:** `docs/architecture/KNOT-LBM-ARCH-003.md` (§4, §5, §6, §7, §10, §12)  
**Target Protocol:** LBM 0.1 / Magic `LBM0` / ABI 1  
**Date:** 2026-12-30

---

## 1. Purpose

ARCH-003 §4.3 leaves the concrete KnotLang syntax to be frozen by the KnotLang Language Specification v0.1. This document freezes the syntax accepted by `knot-lexer` and `knot-parser`, the type subset that lowers to LBM 0.1, and the command-line contract.

KnotLang is a structured, AI-generatable source language. It is not a syntax wrapper over Rust and LBM is not its private runtime. Compilation always follows:

`KnotLang Source → AST → KSIR → Harmony Sema → BSIR → LBM Binary → Independent Verifier → Interpreter → Evidence`

---

## 2. Lexical Structure

- Identifiers: `[A-Za-z_][A-Za-z0-9_]*`
- Unsigned integer literals: decimal digits, parsed as `u64`
- Floating-point literals: decimal fraction and/or scientific exponent (`1.5`, `1e3`, `2.5E-4`, `1.25e+2`), validated as `f64` and kept as exact `Float(String)` spelling
- String literals: `"..."` with escapes `\n`, `\r`, `\t`, `\"`, `\\` (descriptive only, not executable)
- Byte-string literals: `b"..."` with the same escapes
- Comments: `//` line comments and `/* ... */` block comments
- Punctuation: `{ } ( ) [ ] : ; , -> = == != < <= > >= & && | || ! + - * / % ::`
- Keywords: `module`, `effect`, `capability`, `budget`, `fuel`, `memory`, `timeout`, `input`, `output`, `capcalls`, `material`, `symbol`, `meaning`, `harmony`, `fn`, `let`, `if`, `else`, `return`, `mutable`, `property`, `state`, `representation`, `source`, `intent`, `scope`, `priority`, `authority`, `evidence`, `mapping`, `condition`, `cap`, `hash`, `true`, `false`, `type`, `import`, `provenance`, `authorized_by`, `require_runtime_check`

Every token, AST node, declaration, type expression and diagnostic carries a `Span { source_id, start, end }` (UTF-8 byte offsets). Spans slice the exact source lexeme and never exceed source bounds (ARCH-003 §4.1). Lexical errors produce `K001`; syntax errors produce `K101`.

---

## 3. Module Header

```text
module "knot.example.hello";
effect PURE;
capability "cap-read" FILE_READ "example.txt" quota 1;
budget fuel 100000 memory 65536 timeout 1000 input 4096 output 4096 capcalls 4;
```

| Declaration | Meaning |
|---|---|
| `module "<name>";` | Mandatory logical module id |
| `effect <NAME>;` | Repeats to declare effect bits (`PURE`, `FS_READ`, `FS_WRITE`, `NET_CONNECT`, `NET_SEND`, `CLOCK_READ`, `RANDOM_READ`, `PROCESS_SPAWN`, `CRYPTO_SIGN`, `STATE_MUTATE`) |
| `capability "<id>" <OP> "<resource>" [quota N] [scope "<text>"] [expiry N] [delegation_policy N] [revocation_id "<text>"] [authorized_by "<text>"];` | Explicit capability grant declaration with optional traceable authorization fields; never derived from natural language |
| `budget fuel N memory N timeout N input N output N capcalls N;` | Resource budget; all non-zero limits required by LBM 0.1 |

### 3.1 Imports, module linking and type declarations

`import` and `type` may appear with the header or among top-level items:

```text
import "helper";

type Point {
    x: u64;
    y: [u8; 2];
}
type Status = Ok | Err(u64);
```

| Declaration | Meaning |
|---|---|
| `import "<name>";` | Imported module name; deterministic mapping to `<module-path>/<name>.knot` (see below) |
| `type Name { field: Type; ... }` | Struct-like named type with typed fields (§5.1) |
| `type Name = A \| B(Type);` | Enum-like named type with `\|`-separated variants; a variant may carry one parenthesized payload type |

#### 3.1.1 Deterministic module linking

`knot-compiler` resolves `import "name";` before semantic analysis:

1. **Search path.** `--module-path <dir>` (repeatable, max 32) lists search directories in priority order; when absent, the entry file's directory is used. The first existing `<dir>/<name>.knot` file (verified to stay inside the canonicalized search directory) is loaded. No implicit fallback to the entry directory exists when `--module-path` is given.
2. **Fail-closed name validation.** `<name>` must be non-empty ASCII matching `[A-Za-z0-9_-]+(\.[A-Za-z0-9_-]+)*`: no leading/trailing dot, no `..`, no `/`, `\`, `:`, no `.knot` suffix and no other illegal characters. Absolute paths, parent-directory traversal, non-`.knot` targets and symlinks escaping the search directory are rejected (`K201`) before any file read.
3. **Module identity.** An imported file's `module "<name>";` declaration must equal the import target name; mismatches are rejected (`K201`, with a `related` location pointing at the mismatched declaration). Two different files declaring the same logical module name are rejected as a duplicate module name (`K201`); duplicate imports within one file are also `K201`.
4. **Dependency graph.** Imports are traversed depth-first in declaration order using post-order topological ordering (dependencies precede importers). Cycles are detected and reported with the full import chain (`K201`), as are missing modules (`K201`). All errors are deterministic and carry `file:line:column` locations via `knot-source::SourceId` / `SourceFile::line_col`.
5. **Single compilation unit.** All loaded modules are merged into one AST in topological order and analyzed once. Functions, `material` / `symbol` / `meaning` nodes, `harmony` relations and `type` declarations from every module participate in the same KSIR, Harmony Sema and lowering pass; cross-module function calls and three-source relations are therefore valid. Imported `effect` and `capability` headers are merged in topological order (an imported capability without explicit `scope` keeps its own module name as scope). The entry module's `module` name and `budget` own the compilation unit; an imported `budget` declaration is rejected (`K201`) rather than silently ignored. All declarations share one global namespace, so duplicate function, node or type names across modules are rejected (`K201`). The entry module's `main` still maps to BSIR `FunctionId(0)` and a single canonical LBM 0.1 binary is emitted.
6. **Hashes.** `source_hash` is SHA-256 over length-prefixed `(logical module name, per-module content hash)` chunks in topological order; `ksir_hash` covers the merged KSIR. Any semantic change in a dependency changes the merged KSIR and therefore the final `binary_hash`.
7. **Resource ceilings (§10).** At most 64 modules, 4 MiB total source bytes, import depth 32; exceeding any ceiling fails closed (`K201` / `K001`).

The string API `knot_compiler::compile(&str, &CompilerConfig)` keeps single-source semantics (imports are only syntax/name checked); file-based APIs (`compile_file`, `compile_file_with_paths`, `load_modules` + `compile_loaded`) link imports.

---

## 4. Three-Source Declarations

### 4.1 Material domain

```text
material Counter {
    property value: u64;
    state Ready;
    effect PURE;
    provenance "fs:///tmp/counter" "external counter state";
    type (u64, hash256);
}
```

`property <name>: <type> [mutable];`, `state <Name>;`, `effect <NAME>;`, `provenance "<source>" "<description>";` and `type <TypeExpr>;` are the allowed body items. `provenance` records the external resource identity and human-readable provenance description (ARCH-003 §6.4). A material must have at least one typed executable property and a declared state (H1 / `K401`).

### 4.2 Symbol domain

```text
symbol CountView {
    representation Scalar;
    source Counter;
}
```

`representation` accepts `Scalar`, `Vector`, `Matrix`, `Tensor`, `Graph`, `Text`, `Image`, `Audio`, `StructuredData`, or a custom name. `source` must name a declared material (H2 / `K501`, `K201`). Allowed body items are `representation <Kind>;`, `source <Material>;`, `property <name>: <type> [mutable];` and `type <TypeExpr>;`.

### 4.3 Meaning domain

```text
meaning Compute {
    intent "compute deterministic result";
    scope Counter;
    priority 1;
    authority Authorized;
    authorized_by "operator-1";
    require_runtime_check false;
    evidence PURE;
    condition "pure state";
}
```

`authority` accepts `Declared`, `Derived`, `Authorized`, `Verified`. **`Verified` is rejected by the compiler (`K601`)**: the compiler MUST NOT assign verified authority from source text (ARCH-003 §6.6); only `Declared`, `Derived` and `Authorized` are recorded as structured `authority_kind`. `authorized_by "<id>";` names the external authorizing identity. `require_runtime_check true|false;` (or bare `require_runtime_check;` = `true`) declares whether an explicit runtime check is required; `Authorized` authority and `require_runtime_check true` are subject to the §6 lowering gate (an explicit capability grant / runtime check implementation is required). Its span is retained for diagnostics. A meaning must have a goal, scope, and at least one `condition` (H3 / `K601`).

### 4.4 Harmony relations

```text
harmony material_symbol Counter -> CountView {
    mapping "scalar projection";
}
harmony symbol_meaning CountView -> Compute {
    condition "declared intent";
}
harmony material_meaning Counter -> Compute {
    condition "pure state";
}
```

Relation kinds: `material_symbol`, `symbol_meaning`, `material_meaning`, `cross_source`. All three mandatory relations must be present (H7 / `K704`). Declaring a relation never proves it: H4–H6 verify explicit mappings, conditions, scope, effect compatibility and capability requirements, producing `K701`, `K702`, `K703`, and `Undetermined` where external facts cannot be statically proven.

---

## 5. Types and Functions

### 5.1 Types

The 14 primitive names are `unit`, `bool`, `i8`, `i16`, `i32`, `i64`, `u8`, `u16`, `u32`, `u64`, `f32`, `f64`, `string`, `bytes`, plus `hash256` (256-bit digest). A base type name may also refer to a declared type (§3.1).

Structured type expressions are composable and carry exact spans:

| Syntax | Shape |
|---|---|
| `<Base>` | `StructuredType::Base` (primitive, `hash256` or user-defined name) |
| `(T, U)` | tuple; `(T)` is grouping, `(T,)` is a one-element tuple |
| `[T; N]` | fixed-size array of `N` elements (`N` is a `u64` integer literal) |
| `Option<T>` | optional value |
| `Result<T, E>` | fallible result |
| `&T` | reference |

Primitives and structured expressions may be used in type declarations, `type <TypeExpr>;` items and properties (`property`, `type` field). The LBM 0.1 lowering accepts only the exact executable subset:

| KnotLang type | LBM 0.1 type | Notes |
|---|---|---|
| `unit` | `Unit` | empty return list |
| `bool` | `Bool` | synthesized via pure `LT_U64` comparison |
| `u64` | `U64` | `+ - * / % == != < <= > >=` (see §5.3) |
| `bytes` | `Bytes` | `b"..."` literals, `hash(...)`, `cap(...)` |
| `hash256` | `Hash256` | result of `hash(bytes)` |

String literals are descriptive (intent/mapping/condition text) and are rejected in executable expressions (`K301`), preventing silent downgrade into byte storage. Other primitives and composite/structured types (including value-level struct/enum construction and field/variant access on `type` declarations) are **DEFERRED** under the frozen LBM 0.1 ABI (ARCH-003 §9.2, §14.3): they are rejected in executable function signatures and expressions (`K301`) or recorded as semantic metadata (ARCH-003 §8.5), never silently discarded or coerced. Value-level structured types require a future LBM 0.2 Semantic Contract proposal.

### 5.2 Statements and expressions

```text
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

- `let <name> [: <type>] = <expr>;`
- `return [<expr>];`
- `if <expr> { <stmts> } [else { <stmts> }]`
- Expressions: integers, booleans, `b"..."` bytes, variables, unary `!`, binary `+ - * / % == != < <= > >= && ||`, `hash(bytes)`, `cap(index, bytes)`, and same-module function calls.
- Floating-point literals (`1.5`, `1e3`, `2.5E-4`) are recognized by the lexer with exact spelling and span, but have no executable expression form in LBM 0.1 (`K101` in expression position).

Every control-flow path must return (`K301`). Function bodies lower to SSA basic blocks with block arguments at `if` joins; no general phi node is introduced. When a `main` function is declared, lowering maps it to BSIR `FunctionId(0)` (the LBM 0.1 entry point) regardless of helper declaration order; all other functions retain stable source order so internal call ids remain deterministic. Parser diagnostics (`K101`) point to the exact offending token span; lexical diagnostics (`K001`) to the invalid character or literal.

### 5.3 Operators, types and precedence

All binary operators are left-associative; unary `!` is prefix and right-associative. Precedence from highest to lowest:

| Precedence | Operators | Operand types | Result type |
|---|---|---|---|
| 1 | `!` (prefix) | `bool` | `bool` |
| 2 | `* / %` | `u64` | `u64` |
| 3 | `+ -` | `u64` | `u64` |
| 4 | `< <= > >=` | `u64` | `bool` |
| 5 | `== !=` | matching `bool`, `u64`, `string`, `bytes` | `bool` |
| 6 | `&&` | `bool` | `bool` |
| 7 | `\|\|` | `bool` | `bool` |

`a > b` is desugared in the AST to `b < a`. Parentheses override precedence. Strict type compatibility forbids implicit conversions (`K301`); `==`/`!=` on `string`/`bytes` and `bool` pass source type checking but are rejected by LBM 0.1 lowering (`K801`) because the frozen 0.1 opcode registry only provides `EQ.U64`.

All operators lower exclusively through frozen LBM 0.1 opcodes (`§9.2`, ABI 1):

- `%` = `a - (a / b) * b` via `DIV_U64`, `MUL_U64`, `SUB_U64`; `DIV_U64` runs first so a zero divisor raises the existing `DIVISION_BY_ZERO` trap.
- `!=`, `<=`, `>=`, `!` invert `EQ_U64` / `LT_U64` (`<=` compares `b < a`, `>=` compares `a < b`) with a `COND_BRANCH` diamond returning a typed `bool` join-block argument.
- `&&` and `||` are **short-circuiting**: `rhs` is lowered only inside the selected `COND_BRANCH` arm (`&&`: `a ? b : false`; `||`: `a ? true : b`), so a trapped right operand is never evaluated when the result is already determined. Since LBM 0.1 types `Bool` separately from `U64`, boolean composition never emits arithmetic opcodes on bool values.

Boolean values are LBM 0.1 `Bool` (`0`/`1`), synthesized by pure `0 < 1` / `0 < 0` comparisons when constants are needed. Every synthesized instruction is checked against `lbm-opcode::lookup` before emission, so no unsupported opcode or ill-typed operand reaches the independent verifier.

---

## 6. Harmony Status and Lowering Gate

Harmony Sema returns `Valid`, `Invalid`, or `Undetermined` for each of H1–H7. `Undetermined` is never promoted to `Valid`. Lowering rejects any module where a mandatory check is not `Valid` (`K801`), where a meaning requires authorization without a capability, where a required runtime check has no explicit implementation, or where a type/operation cannot map to LBM 0.1.

---

## 7. CLI

```bash
knot --version | -V [--json]               # compiler, language, KSIR and LBM versions
knot check <file> [--module-path <dir>] [--json]                 # syntax, type, three-source checks
knot build <file> [--out <path>] [--module-path <dir>] [--json]  # compile and emit canonical LBM binary
knot explain [file] [--module-path <dir>] [--json]               # diagnostic code catalog or file explanations + relations
knot inspect <file> [--module-path <dir>] [--json]               # KSIR hash, BSIR / binary structure
knot verify <file> [--json]                                      # independent LBM 0.1 verifier (LBM0 binary only)
knot run <file> [--input u64,..] [--module-path <dir>] [--json]  # re-verify then execute
```

Version constants are managed independently (ARCH-003 §14.1): `COMPILER_VERSION = "0.3.0"` (`knot-compiler`), `LANGUAGE_VERSION = "0.1"`, `KSIR_VERSION = "0.1"` (`knot-ksir`), and LBM `0.1` (`SPEC_VERSION_MAJOR.SPEC_VERSION_MINOR`). `--version` prints `knot 0.3.0 (KnotLang 0.1, KSIR 0.1, LBM 0.1)` or a `command: "version"` JSON envelope with `compiler_version`, `language_version`, `ksir_version` and `lbm_version`.

`knot explain` without a file prints the stable diagnostic catalog (code, category, meaning and description); with `<file>` it renders the file's diagnostics with code explanations plus KSIR three-source nodes/relations and Harmony statuses. `knot verify` accepts **only LBM Binary** with magic `LBM0` (`.knot` source and other non-LBM0 inputs are rejected explicitly; build source first with `knot build`).

`--module-path <dir>` (repeatable, max 32; default: entry file's directory) sets the module search directories used to resolve `import "name";` as `<dir>/name.knot` for `check`, `build`, `inspect`, `explain` and `run` (§3.1.1); `check --json` includes the topological `modules` list. `--grant OPERATION[:REVOCATION_ID[:QUOTA]]` adds a host capability grant to `VerifyPolicy` (up to 64, repeatable/comma-separated); lowering and independent verification reject declarations not covered by the host grants. `--effect <NAME>` adds an effect bit to the host `VerifyPolicy` for `build`, `verify` and `run`; `--input <u64,..>` supplies at most 64 `u64` inputs to `run`. The default policy is deny-by-default (`PURE`, no capability grants). `run` always re-verifies before executing; unverified binaries never reach the interpreter. Runtime side effects remain denied by `DenyAllHost` even with policy grants. `run` emits structured `ExecutionEvidence` (`evidence` object with `module_hash`, `policy_hash`, `verifier_version`, `status`, `fuel_consumed`, `memory_peak`, `outputs_digest`, `outputs_count`, `emitted_count`, `timestamp`) plus its `evidence_digest`.

All commands share a uniform JSON envelope when `--json` is set: success prints `ok: true` with `command` and `compiler_version`; every failure prints a single `ok: false` envelope with `command`, `compiler_version`, `error`, `diagnostics` (and `explanations` for `explain`) and exits with code 1.

---

## 8. Diagnostics

Stable codes (ARCH-003 §12.2): `K001` lexical, `K101` syntax, `K201` resolution, `K301` type, `K401` material, `K501` symbol, `K601` meaning, `K701` material-symbol, `K702` symbol-meaning, `K703` material-meaning, `K704` global harmony, `K801` lowering, `K901` encoding, `K1001` LBM verification. `knot explain` prints the catalog.

`Diagnostic::render(Some(&SourceFile))` renders `error[Kxxx] <category> at <name>:<line>:<column>: <message>` with optional `help:` and `related [Kxxx] at <location>: <message>` lines; without source it prints the raw span. JSON diagnostics carry `code`, `category`, `severity`, `description` (stable code meaning), `message`, `span`, `location` (`file:line:column` resolved from the source map, `null` when no source is known), `related` (with per-related `location`) and `help`. Module linking errors reuse `K201` (missing/cyclic/invalid import, module name mismatch, duplicate module/function/node/type) and `K001` (per-file size ceiling); no new diagnostic codes are introduced. LBM verifier diagnostics are wrapped as `K1001` with `lbm_code`, `function`, `block`, `instruction` and `opcode`.

---

## 9. Reference Program

`tests/fixtures/knot/hello.knot` is the canonical conformance fixture:

```text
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

Expected result: `U64(2097152)`, `status: Returned`, Harmony Sema `Valid`, LBM 0.1 verification `accepted`.

## 10. Untrusted input limits

`knot-lexer` caps source size at `MAX_SOURCE_BYTES = 4 MiB`, token count at
20 000 and literal length at 64 KiB (`K101`). `knot-parser` caps recursion at
`MAX_DEPTH = 64` (`K001`) and `knot-compiler` rejects oversized sources before
lexing. For multi-file linking, `knot-compiler` additionally caps the module
graph at 64 files, 4 MiB total source bytes and import depth 32 (`ModuleLimits`,
`K201` / `K001`), and rejects path traversal and non-`.knot` targets before any
file read (§3.1.1). `knot-ksir` decoding enforces its own size, count and depth
ceilings.
