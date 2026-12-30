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
- String literals: `"..."` with escapes `\n`, `\r`, `\t`, `\"`, `\\` (descriptive only, not executable)
- Byte-string literals: `b"..."` with the same escapes
- Comments: `//` line comments and `/* ... */` block comments
- Punctuation: `{ } ( ) : ; , -> = == < + - * / ::`
- Keywords: `module`, `effect`, `capability`, `budget`, `fuel`, `memory`, `timeout`, `input`, `output`, `capcalls`, `material`, `symbol`, `meaning`, `harmony`, `fn`, `let`, `if`, `else`, `return`, `mutable`, `property`, `state`, `representation`, `source`, `intent`, `scope`, `priority`, `authority`, `evidence`, `mapping`, `condition`, `cap`, `hash`, `true`, `false`

Every token carries a `Span { source_id, start, end }` (byte offsets). Lexical errors produce `K001`; syntax errors produce `K101`.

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
| `capability "<id>" <OP> "<resource>" [quota N];` | Explicit capability grant declaration; never derived from natural language |
| `budget fuel N memory N timeout N input N output N capcalls N;` | Resource budget; all non-zero limits required by LBM 0.1 |

---

## 4. Three-Source Declarations

### 4.1 Material domain

```text
material Counter {
    property value: u64;
    state Ready;
    effect PURE;
}
```

`property <name>: <type> [mutable];`, `state <Name>;`, and `effect <NAME>;` are the allowed body items. A material must have at least one typed executable property and a declared state (H1 / `K401`).

### 4.2 Symbol domain

```text
symbol CountView {
    representation Scalar;
    source Counter;
}
```

`representation` accepts `Scalar`, `Vector`, `Matrix`, `Tensor`, `Graph`, `Text`, `Image`, `Audio`, `StructuredData`, or a custom name. `source` must name a declared material (H2 / `K501`, `K201`).

### 4.3 Meaning domain

```text
meaning Compute {
    intent "compute deterministic result";
    scope Counter;
    priority 1;
    authority Declared;
    evidence PURE;
    condition "pure state";
}
```

`authority` accepts `Declared`, `Derived`, `Authorized`, `Verified`. **`Verified` is rejected by the compiler (`K601`)**: the compiler MUST NOT assign verified authority from source text (ARCH-003 §6.6). A meaning must have a goal, scope, and at least one `condition` (H3 / `K601`).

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

The `knot-types` crate defines the full type universe (§5.2–§5.4): primitives, tuples, arrays, vectors, structs, enums, option/result, function, reference, capability and semantic types. The LBM 0.1 lowering accepts only the exact executable subset:

| KnotLang type | LBM 0.1 type | Notes |
|---|---|---|
| `unit` | `Unit` | empty return list |
| `bool` | `Bool` | synthesized via pure `LT_U64` comparison |
| `u64` | `U64` | `+ - * / == <` |
| `bytes` | `Bytes` | `b"..."` literals, `hash(...)`, `cap(...)` |
| `hash256` | `Hash256` | result of `hash(bytes)` |

String literals are descriptive (intent/mapping/condition text) and are rejected in executable expressions (`K301`), preventing silent downgrade into byte storage. Composite and semantic types are represented as non-executable KSIR metadata (§8.5), never silently discarded or coerced.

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
- Expressions: integers, booleans, `b"..."` bytes, variables, `+ - * / == <`, `hash(bytes)`, `cap(index, bytes)`, and same-module function calls.

Every control-flow path must return (`K301`). Function bodies lower to SSA basic blocks with block arguments at `if` joins; no general phi node is introduced.

---

## 6. Harmony Status and Lowering Gate

Harmony Sema returns `Valid`, `Invalid`, or `Undetermined` for each of H1–H7. `Undetermined` is never promoted to `Valid`. Lowering rejects any module where a mandatory check is not `Valid` (`K801`), where a meaning requires authorization without a capability, where a required runtime check has no explicit implementation, or where a type/operation cannot map to LBM 0.1.

---

## 7. CLI

```bash
knot check <file> [--json]                 # syntax, type, three-source checks
knot build <file> [--out <path>] [--json]  # compile and emit canonical LBM binary
knot explain [file] [--json]               # diagnostic catalog or semantic relations
knot inspect <file> [--json]               # KSIR hash, BSIR / binary structure
knot verify <file> [--json]                # independent LBM 0.1 verifier
knot run <file> [--input u64,..] [--json]  # re-verify then execute
```

`--effect <NAME>` adds an effect bit to the host `VerifyPolicy` for `build`, `verify` and `run`. The default policy is deny-by-default (`PURE`, no capability grants). `run` always re-verifies before executing; unverified binaries never reach the interpreter.

---

## 8. Diagnostics

Stable codes (ARCH-003 §12.2): `K001` lexical, `K101` syntax, `K201` resolution, `K301` type, `K401` material, `K501` symbol, `K601` meaning, `K701` material-symbol, `K702` symbol-meaning, `K703` material-meaning, `K704` global harmony, `K801` lowering, `K901` encoding, `K1001` LBM verification. `knot explain` prints the catalog.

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
