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
  declarations may accompany the header. The explicit `struct` / `enum`
  spellings described under [Functions, expressions and types](#functions-expressions-and-types)
  are accepted in the same positions and normalize to the same `TypeDecl`.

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

* Statements: `let [name [: Type]] = expr;`, `let (a, _, b) = expr;`,
  `let Point { x, y: renamed } = expr;`, `return [expr];`,
  `if expr { ... } [else if expr { ... }]* [else { ... }]`, and
  `match expr { pattern [if guard] => (expr | { stmt* return expr; }), ..., _ => ... }`.
  `else if` is syntactic sugar for a nested `Stmt::If` inside the `else_body`,
  so KSIR and canonical hashes are identical to the explicitly nested form.
  `let` destructuring normalizes to a temporary `let __destructure_tmp_N = expr;`
  plus one `let` per binding using existing `TupleGet` / `StructGet` projections;
  tuple arity mismatch, struct name mismatch, unknown field, type mismatch and
  duplicate bindings fail closed with `K201`/`K301`, and spanned diagnostics
  never expose the internal temporary name.
  `match` is a soft-keyword statement normalized during Harmony Sema to a unique
  temporary `let` plus `if ... { ... } else { ... }` chains; no KSIR/BSIR/`ScOp`
  extension is involved. Patterns cover enum variants (`Enum::Variant[(binding)]`),
  scalar literals (`u64`, `bool`, `bytes`), `u64` ranges (`lo..=hi` closed,
  `lo..hi` half-open), and `_`. An optional `if expr` guard applies to any
  pattern and may reference the pattern's payload binding (which is projected via
  `payload_of` in the guard and bound via `let` in the arm body). Enum arms lower
  to `case_of(tmp) == index` (plus `&& guard`), literal arms to `tmp == literal`,
  and range arms to `tmp >= lo && tmp <= hi` (or `tmp < hi` for `lo..hi`). Arm bodies may be a
  single expression (`return expr;`) or a braced statement block that must return
  on every path; commas between arms are optional and a trailing comma is allowed.
  Exhaustiveness is checked statically: enum scrutinees need all variants or an
  unguarded `_`; scalar literal/range matches require a trailing unguarded `_`;
  guarded arms never count toward exhaustiveness. Missing variants/fallback,
  unknown enum/variant names, type mismatches, invalid range bounds, non-bool
  guards, non-returning arm blocks, and non-enum scrutinees with enum patterns
  fail closed with `K301`; duplicate or overlapping arms, arms after `_`, and
  repeated `_` fail closed with `K201`. Every path must return (`K301`).
* Expressions: `u64` and `bool` literals, `b"..."` byte strings, variables,
  block expressions `{ stmt* [expr] }`, unary `!`, binary
  `+ - * / % == != < <= > >= && ||` (`&&`/`||` short-circuit),
  `hash(bytes)`, `cap(cap_ref, bytes)`, and same-module calls.
  A block expression hoists its statements in order ahead of the enclosing
  statement, evaluates its tail expression (without a trailing semicolon) as
  the block value, and isolates block-local `let` bindings in a nested scope.
  Without a tail expression the block has `unit` type: it is accepted only as
  `return { stmt* };` (normalized to `<stmts>; return;`) or a unit-typed `match`
  arm body; any other value position fails closed with `K301` because KSIR has
  no `unit` value literal. Block statements in `&&`/`||` right operands are
  rejected with `K301` to preserve short-circuit semantics. `if` conditions and
  `match` guards keep struct-literal/block parsing disabled so `if flag { ... }`
  stays unambiguous.
* Precedence (high to low): `!`; `* / %`; `+ -`; `< <= > >=`; `== !=`; `&&`;
  `||`. All binary operators are left-associative; no implicit conversions.
  The AST preserves `>` as `BinOp::Gt` with source operand order for readable
  diagnostics; Harmony Sema flips `a > b` to `b < a` before KSIR construction,
  so KSIR nodes and canonical 0.1 hashes stay byte-identical to `<`.
* When `main` exists, lowering maps it to BSIR `FunctionId(0)` regardless of
  helper declaration order.
* **Executable LBM 0.1 type subset:** `unit`, `bool`, `u64`, `bytes`,
  `hash256`. Structured type expressions (`(T, U)`, `[T; N]`, `Option<T>`,
  `Result<T, E>`, `&T`), user-defined `type` declarations, float literals and
  other primitives (`i8`…`i64`, `u8`…`u32`, `f32`, `f64`, `string`) are parsed
  and retained as semantic metadata where legal, but rejected in executable
  signatures and expressions (`K301` / `K801`).
* **Explicit `struct` / `enum` declarations:**
  `struct Name { property x: T; ... }`, `enum Name = A(T) | B;` and
  `enum Name { A(T); B; }` normalize to the existing `TypeDecl` AST/KSIR shape;
  legacy `type Name { ... }` and `type Name = A | B(T);` remain supported.
  The optional `property` prefix is accepted on braced struct fields and enum
  variants. `struct` requires fields only and `enum` requires variants only;
  mixing fields and variants in one braced body is a syntax error (`K101`).
  Value-level construction and field/variant access remain DEFERRED under
  `--target lbm01` (`K301` naming ADR-034), and are executable on Stage A.
* **Generic type arguments:** `<...>` parses a comma-separated list of type
  expressions after any named type atom. `Option<T>` (arity 1) and
  `Result<T, E>` (arity 2) normalize to `StructuredType::Option` /
  `StructuredType::Result`; wrong arity is a syntax error (`K101`). Any other
  `Name<...>` produces `StructuredType::Applied` and is rejected by sema with
  `K301` stating that only `Option<T>` and `Result<T, E>` are built in. `&T`
  parses as `StructuredType::Reference` but is non-executable under both 0.1
  and Stage A (`K301`).
* **Documentation comments:** `///` and `//!` line comments, alongside `//`
  and `/* ... */`, are skipped by the lexer; they never alter following token
  spans or canonical hashes.
* Built-ins: `hash(b"...")` produces a `hash256` digest; `cap(cap_ref, b"...")`
  invokes a declared capability with a `bytes` argument and returns `bytes`.
  `cap_ref` accepts a numeric index (`cap(i, b"...")`), a quoted capability id
  (`cap("cap-id", b"...")`, bound by `CapabilityDecl.id`) or a bare operation
  name (`cap(FILE_READ, b"...")`, bound by the unique
  `CapabilityDecl.operation`). An unknown id/operation or more than one
  capability with the same operation is `K201` (use the quoted id to
  disambiguate). Symbolic references are resolved against the merged capability
  table after import linking, so declaration and module order cannot silently
  retarget a `cap` call. A `cap` call requires the matching module `effect` and
  a host grant covering the declared capability.

### Module visibility and export table

`pub` and `private` are positional soft keywords prefixing top-level `fn`,
`type`, `struct` and `enum` declarations (ADR-036); they remain valid ordinary
identifiers elsewhere. `merge_ast` builds a deterministic export table in
topological `Loader::order` recording `(name, owner_module, kind, visibility,
span)` as link-time metadata only — never serialized into KSIR, BSIR or
`LBM02SC`, and never altering `source_hash`. An explicit `private` declaration
is visible only inside its owning module; cross-module calls or type references
fail closed with `K201` carrying exact `file:line:column`, a `related` location
at the declaration and an actionable help line. Unannotated declarations stay
cross-module visible in the default backward-compatible mode (so existing 0.1 /
0.2 fixtures and golden vectors are unchanged); `--require-pub` enables a strict
library-governance mode where cross-module references must target an explicit
`pub` declaration. Same-module references are always allowed, and duplicate
declaration rejection is unchanged.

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

## Formal grammar (EBNF)

The following EBNF describes the recursive-descent syntax accepted by
`knot-parser` / `knot-lexer` (terminals in `"..."`, `*`/`+`/`?` repetition and
optionality, `|` alternatives). It covers both the frozen 0.1 surface and the
additive Stage A constructs; semantic restrictions are enforced later by Harmony
Sema and lowering.

```ebnf
(* Lexical terminals *)
ident           ::= [A-Za-z_] [A-Za-z0-9_]*
int             ::= [0-9]+                              (* u64 range *)
float           ::= [0-9]+ "." [0-9]+ ([eE] [+-]? [0-9]+)?
                  | [0-9]+ [eE] [+-]? [0-9]+
quote           ::= '"'
string          ::= quote (char | escape)* quote
bytes           ::= "b" quote (char | escape)* quote
escape          ::= "\" ("n" | "r" | "t" | quote | "\")
comment         ::= ("//" | "///" | "//!") char_non_nl* (* to end of line *)
                  | "/*" ... "*/"                       (* must be closed *)
char_non_nl     ::= (* any character other than newline *)

(* Module and header declarations *)
module          ::= "module" string ";" header_decl* item*
header_decl     ::= effect_decl | capability_decl | budget_decl
                  | import_decl | type_decl
item            ::= material_decl | symbol_decl | meaning_decl
                  | harmony_decl | function_decl
                  | import_decl | type_decl
effect_decl     ::= "effect" ident ";"
capability_decl ::= "capability" string ident string cap_clause* ";"
cap_clause      ::= "quota" int
                  | "scope" string
                  | "expiry" int
                  | "delegation_policy" int             (* 0..=255 *)
                  | "revocation_id" string
                  | "authorized_by" string
budget_decl     ::= "budget" "fuel" int "memory" int "timeout" int
                    "input" int "output" int "capcalls" int ";"
import_decl     ::= "import" string ";"

(* Type declarations: `type` keeps both legacy shapes; `struct`/`enum` are explicit.
   `pub`/`private` are positional soft keywords, never occupying plain identifiers *)
visibility      ::= "pub" | "private"
type_decl       ::= [visibility] ( "type" ident (enum_arms | "{" (field | braced_variant)* "}")
                  | "struct" ident "{" field* "}"
                  | "enum" ident (enum_arms | "{" braced_variant* "}") )
enum_arms       ::= "=" variant_arm ("|" variant_arm)* ";"
field           ::= ["property"] ident ":" type_expr ";"
braced_variant  ::= ["property"] ident ["(" type_expr ")"] ";"
variant_arm     ::= ident ["(" type_expr ")"]

(* Three-source declarations *)
material_decl   ::= "material" ident "{" material_item* "}"
material_item   ::= property_decl | state_decl | effect_decl
                  | provenance_decl | "type" type_expr ";"
property_decl   ::= "property" ident ":" type_expr ["mutable"] ";"
state_decl      ::= "state" ident ";"
provenance_decl ::= "provenance" string string ";"
symbol_decl     ::= "symbol" ident "{" symbol_item* "}"
symbol_item     ::= "representation" ident ";"
                  | "source" ident ";"
                  | property_decl
                  | "type" type_expr ";"
meaning_decl    ::= "meaning" ident "{" meaning_item* "}"
meaning_item    ::= "intent" string ";"
                  | "scope" ident ";"
                  | "priority" int ";"
                  | "authority" ident ";"
                  | "authorized_by" string ";"
                  | "require_runtime_check" ["true" | "false"] ";"
                  | "evidence" ident ";"
                  | "condition" string ";"
harmony_decl    ::= "harmony" harmony_kind ident "->" ident "{" harmony_item* "}"
harmony_kind    ::= "material_symbol" | "symbol_meaning"
                  | "material_meaning" | "cross_source"
harmony_item    ::= "mapping" string ";" | "condition" string ";"

(* Functions and statements *)
function_decl   ::= [visibility] "fn" ident ["<" ident ("," ident)* ">"] (* ADR-039 *)
                    "(" [param ("," param)*] ")" ["->" type_expr] "{" stmt* "}"
param           ::= ident ":" type_expr
stmt            ::= let_stmt | let_destructure_stmt | return_stmt | if_stmt | match_stmt
let_stmt        ::= "let" ident [":" type_expr] "=" expr ";"
let_destructure_stmt ::= "let" tuple_pattern "=" expr ";"
                       | "let" struct_pattern "=" expr ";"
tuple_pattern   ::= "(" (ident | "_") ("," (ident | "_"))+ ")"
struct_pattern  ::= ident "{" (ident [":" (ident | "_")]) ("," (ident [":" (ident | "_")]))* "}"
return_stmt     ::= "return" [expr] ";"
if_stmt         ::= "if" expr "{" stmt* "}"
                    ["else" (if_stmt | "{" stmt* "}")]
match_stmt      ::= "match" expr "{" match_arm ([","] match_arm)* [","] "}"
match_arm       ::= match_pattern ["if" expr] "=>" (expr | "{" stmt* "}")
match_pattern   ::= ident "::" ident ["(" ident ")"] | scalar_literal | range_pattern | "_"
scalar_literal  ::= int | "true" | "false" | bytes
range_pattern   ::= int ("..=" | "..") int

(* Expression precedence, lowest to highest; all binary operators left-associative.
   Bitwise layers are Stage A / ABI 2 only (ADR-038); under --target lbm01 they
   report K301 DEFERRED naming ADR-038 and `--target lbm02-sc`. *)
expr            ::= or_expr
or_expr         ::= and_expr ("||" and_expr)*
and_expr        ::= bit_or_expr ("&&" bit_or_expr)*
bit_or_expr     ::= bit_xor_expr ("|" bit_xor_expr)*
bit_xor_expr    ::= bit_and_expr ("^" bit_and_expr)*
bit_and_expr    ::= eq_expr ("&" eq_expr)*
eq_expr         ::= rel_expr (("==" | "!=") rel_expr)*
rel_expr        ::= shift_expr (("<" | "<=" | ">" | ">=") shift_expr)*
shift_expr      ::= add_expr (("<<" | ">>") add_expr)*
add_expr        ::= mul_expr (("+" | "-") mul_expr)*
mul_expr        ::= unary_expr (("*" | "/" | "%") unary_expr)*
unary_expr      ::= "!" unary_expr | postfix_expr
postfix_expr    ::= primary_expr ( "." (int | ident) | "[" expr "]" )*
primary_expr    ::= int | float | string | bytes | "true" | "false"
                  | ident ( "::" ident ["(" expr ")"]           (* enum variant *)
                          | ["<" type_expr ("," type_expr)* ">"] (* explicit type args, ADR-039 *)
                            "(" [expr ("," expr)*] ")"         (* call / builtin *)
                          | "{" [field_init ("," field_init)*] "}" (* struct pack *)
                          | ε )
                  | "hash" "(" expr ")"
                  | "bytes_len" "(" expr ")"                    (* Stage A / ADR-038 *)
                  | "bytes_get" "(" expr "," expr ")"
                  | "bytes_slice" "(" expr "," expr "," expr ")"
                  | "bytes_concat" "(" expr "," expr ")"
                  | "cap" "(" cap_ref "," expr ")"
                  | "(" expr ["," expr]* [","] ")"             (* grouping or tuple *)
                  | "{" stmt* [expr] "}"                       (* block expression *)
                  | "[" [expr ("," expr)* [","]] "]"           (* array *)
cap_ref         ::= int | string | ident                        (* index | id | operation *)
field_init      ::= ident ":" expr

(* Type expressions *)
type_expr       ::= "&" type_expr
                  | type_atom ["<" type_expr ("," type_expr)* ">"]
type_atom       ::= ident
                  | "(" [type_expr ("," type_expr)* [","]] ")"
                  | "[" type_expr ";" int "]"
```

Notes on the grammar:

* `struct` accepts `field` bodies only, `enum` accepts variant bodies only;
  `type` accepts either shape but fields and variants cannot be mixed. The
  `property` prefix on braced fields/variants is optional.
* A single parenthesized expression without a trailing comma is grouping;
  two or more elements form a tuple (`(T,)` with one element is `K101`). In
  type expressions `(T)` is `T`, while `(T,)` is a one-element tuple.
* `<...>` is accepted on any named `type_atom`: `Option<T>` and `Result<T, E>`
  are normalized to their dedicated AST types (arity errors are `K101`), and
  every other `Name<...>` becomes `StructuredType::Applied` and is rejected by
  sema with `K301`. `&T` parses but is non-executable on both targets.
* Soft keywords (`type`, `provenance`, `authorized_by`,
  `require_runtime_check`, `struct`, `enum`) remain legal as identifiers in
  name positions; `if` conditions and `match` guards disable struct-literal
  parsing so `if flag { ... }` stays unambiguous.
* `..` / `..=` are range tokens only inside `match` patterns; a range requires
  `lo <= hi`, and range/literal arms must not overlap (`K201`/`K301`).
* Block expressions are parsed only where `allow_struct_literal` is enabled;
  `if` conditions, `match` scrutinees and guards disable it so a leading `{`
  remains the body/guard delimiter. Only `let`, `return`, `if` and `match`
  statements are accepted inside a block expression before its optional tail.
* Recursion is bounded by `MAX_DEPTH = 64`; syntax errors are recoverable
  `K101` diagnostics, and untrusted-input ceilings are `K001` / `K101` as
  described in the next section.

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

* The same declarations can be spelled with explicit keywords:
  `struct Point { property x: u64; property y: u64; }` and
  `enum Shape { Circle(u64); Rect; }` (or
  `enum Shape = Circle(u64) | Rect;`). Both normalize to legacy `type`
  `TypeDecl` nodes, so KSIR, canonical hashes and golden vectors are identical.
  Generic type arguments are parsed uniformly (`Option<T>`, `Result<T, E>`
  normalize to the built-in types; other `Name<...>` produce
  `StructuredType::Applied` and fail with `K301`), `else if` desugars to nested
  `Stmt::If`, `>` is normalized to flipped `<`, and `///` / `//!` doc comments
  are ignored by the lexer (see [Formal grammar (EBNF)](#formal-grammar-ebnf)).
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
* `Option::None` and `Result::Ok` / `Result::Err` infer uninferable type
  parameters from the enclosing `let` annotation or function `return` signature
  (e.g. `let o: Option<u64> = Option::None;`), while standalone expressions keep
  the canonical `unit` default.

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
| `SC-T007` | `ArithmeticOverflow` (`ADD_U64`, `SUB_U64`, `MUL_U64` are checked and never wrap silently; ADR-037) |
| `SC-T008` | `ShiftOverflow` (`ShlU64`, `ShrU64` with shift amount `>= 64`; ADR-038) |
| `SC-T009` | `BytesLimitExceeded` (dynamic `bytes` result longer than `MAX_BYTES_LEN = 65536`; ADR-038) |

### Stage A bitwise and `bytes` primitives (ADR-038)

Stage A (ABI 2) adds append-only bitwise operators `&`, `|`, `^`, `<<`, `>>`
(all operands `u64`, result `u64`) and four `bytes` builtins: `bytes_len(bytes)
-> u64`, `bytes_get(bytes, u64) -> u64`, `bytes_slice(bytes, u64, u64) -> bytes`
(half-open `[lo, hi)`) and `bytes_concat(bytes, bytes) -> bytes`. `bytes`
literals use the `b"..."` form; typed JSON entry inputs use `"0x"`-prefixed
lowercase hex. Shift amounts `>= 64` trap with `SC-T008`, out-of-bounds
`bytes_get` / `bytes_slice` traps with `SC-T001`, and dynamic concatenation
above `MAX_BYTES_LEN = 65536` traps with `SC-T009`. These map to append-only
`ScOp` opcodes `35..43`, `ScTrap` discriminants `8`/`9` and KSIR expression
tags `20`/`21`; all existing canonical encodings are unchanged.

### Generic functions and frontend monomorphization (ADR-039)

Functions may declare up to 8 type parameters (`fn identity<T>(x: T) -> T`) and
calls may supply explicit type arguments (`identity<u64>(7)`) or infer them from
argument types (`identity(7)`). Type parameters may appear in composite
parameter/return/local annotations (`Option<T>`, `Result<T, E>`, tuples, arrays,
references). Monomorphization is **compiler-only**: KSIR contains only concrete
functions named `name<T1, T2>` and appended in deterministic discovery order,
so `ScType`, `ScOp`, V1–V9, the runtime and both binary formats are unchanged.
Limits are 64 instances and 16 nesting levels; duplicate/unbound type
parameters, explicit-argument arity mismatches, non-generic turbofish,
recursive instantiation and non-executable substitutions all fail closed with
`K301` naming `ADR-039`. User-defined generic `struct` / `enum` declarations
and `Box<u64>`-style type applications remain `K301 DEFERRED` (only `Option<T>`
and `Result<T, E>` are built in). Explicit `>>` token splitting in nested type
arguments is a pre-existing lexer boundary and is not expanded by ADR-039.

### Compatibility boundary with 0.1

`LBM0` (ABI 1) and `LBM02SC` (ABI 2) are separate formats; there is **no
automatic cross-ABI conversion** in either direction. Structured Stage A source
compiled under `--target lbm01` is rejected with `K301` naming ADR-034 (or
ADR-038 for bitwise operators and `bytes` builtins) and `--target lbm02-sc`;
`LBM02SC` binaries are rejected by 0.1 readers and `LBM0`
binaries by 0.2 readers with `unsupported-format`. `lbm-compat` provides
read-only `classify_sc_magic` / `sc_section_name` / `negotiate_sc_abi`
classification that explicitly rejects cross-ABI negotiation while leaving all
0.1 inspection behaviour unchanged.

[ADR-035: KnotLang bounded loops and mutable local state proposal](../decisions/ADR-035-bounded-loops-proposal.md)
is **proposed / NOT ADOPTED**: this round introduces no KnotLang-level bounded
`for`/`while` syntax, no mutable local assignment, and no new `LBM02SC` opcodes
or verifier rules. The accepted split remains a pure functional rule kernel
plus a host-driven frame loop (see `examples/knotlang/06-snake-kernel/`); 0.1
frozen protocol, Stage A and `pilot ready / production blocked` are unchanged.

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

`examples/knotlang/` provides ten scenario-oriented examples with a dedicated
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

Stage A rejects unbounded loops, mutable locals and I/O (§6 V8; ADR-035 is
`proposed / NOT ADOPTED`), so interactive programs follow this split:
KnotLang compiles, independently verifies and executes the pure per-tick
transition (typed JSON structured state in, structured `StepResult` out, with
`abi_version: 2` and
`semantic_contract_hash` evidence), while the host owns the event loop,
rendering and runtime state. `let` bindings are materialised into
`STORE_LOCAL`/`LOAD_LOCAL` slots and every `BranchIf` fallthrough is the
immediately following block so nested short-circuit chains pass V3; caller
runtime parameter and local slot names are never captured by callee
substitution. Helper functions with `if`/`return` are lowered by contiguous
CFG splicing into fresh local slots, preserving the caller's operand stack
across the call; recursion (direct or mutual) is rejected with `K301` because
Stage A has no `CALL` opcode. V3 assigns one static type per local slot across
the whole function, so an inlined callee's parameter and `let` slot range stays
reserved in the caller: two calls to differently typed branch helpers never
alias a slot.

8. `host-stubs` — `scripts/gen-host-stub.py --self-test` generates Python and
   Rust host skeletons plus evidence verifiers from `entry_signature` /
   `input_template` (`docs/guide/HOST-STUBS.md`).
9. `08-stdlib` — exercises all five modules in `stdlib/knotlang/`
   (`math`, `logic`, `option`, `result`, `array`) against an independent Python
   oracle with `--require-pub`, canonical `knot fmt --check` and independent
   TCB evidence agreement (`docs/guide/STDLIB.md`).
10. `lsp` — `scripts/knot-lsp.py --self-test` plus a stdio handshake for LSP 3.17
    diagnostics, formatting, completion and hover backed by the `knot` CLI
    (`docs/guide/LSP.md`).

`scripts/check.sh` runs the full example suite on every CI job. Under 0.2, a
trap envelope reports `ok: false` with `evidence.status: TRAPPED(SC-Tnnn)` and
exit code 1; under frozen 0.1 a trap is reported as `ok: true` with
`status: Trapped(TrapCode(1))`. For 0.2 source execution, `knot run --json`
also emits a diagnostic-only `trap_location` (`file`, `line`, `column`,
`byte_range`) derived from the faulting instruction's `ScSpan`; binary-only
runs fall back to `byte_range` alone and never fabricate a path. Source spans
are part of the canonical `LBM02SC` encoding, so `trap_location` is consistent
with `module_hash` and `evidence_digest`.

`knot check --json` additionally exposes `harmony_coverage`: deterministic
coverage of KSIR `cap` calls by `Valid` Harmony evidence, with per-capability
`call_count`, `covered` and `covering_evidence` in canonical order. A missing
covering relation, out-of-bounds capability index, or `Undetermined` Harmony
status makes `harmony_coverage.passed` false.

## Deterministic formatting (`knot fmt`)

`knot fmt <file>` prints canonical formatting, `--write` updates the file in
place and `--check` verifies canonical formatting with exit code 1 on drift.
The formatter is whitespace-only, token- and comment-preserving, idempotent and
fail-closed on lexical diagnostics (`docs/guide/FORMATTER.md`). Because source
spans participate in canonical `LBM02SC` encoding, formatting intentionally
changes `source_hash` and `module_hash` while preserving observable execution
outputs; do not implicitly reformat frozen fixtures or golden-vector sources.

`scripts/knot-lsp.py --stdio` exposes a stdlib-only LSP 3.17 bridge for editor
diagnostics, formatting, completion and hover (`docs/guide/LSP.md`); it is a
thin client of `knot check`/`fmt`/`explain` and never bypasses verification.
