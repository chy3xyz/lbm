# Type System 0.1

Status: frozen for 0.1.0 · Implemented by `lbm-types` (data), `lbm-verifier`
(typing rules).

A type is `Shape + Structure + SemanticTag + Unit + Invariant`:

```text
TypeDefinition {
    kind: TypeKind,            // structural shape
    semantic_tag: Option<Str>, // e.g. FILE_CONTENT, Amount
    unit: Option<Str>,         // e.g. "ms", "USD"
    invariants: Vec<Str>,      // declared invariants (documentation in 0.1)
}
```

Semantic annotations are structured fields, never parsed out of a single string
field, so later passes (resource analysis, semantic search, ABI compatibility)
can use them directly.

## 1. Kinds

```text
Unit  Bool  U8 U16 U32 U64  I8 I16 I32 I64  F32 F64
Bytes { max_len: Option<u32> }
String { max_len: Option<u32> }
Array { element: TypeId, max_len: Option<u32> }
Tuple { fields: Vec<TypeId> }
Option { inner: TypeId }
Result { ok: TypeId, err: TypeId }
Hash256
```

`TypeId` is the index into the module's type table. The verifier checks that
every referenced type id exists (`INVALID_TYPE_REFERENCE`).

`semantic_tag`, `unit` and `invariants` do **not** create trust: a tag such as
`FILE_CONTENT` is metadata, not proof and not authority.

### 1.1 Annotation shape rules (checked by the verifier)

The annotations are part of the canonical type table and therefore of the
module hash, so 0.1 bounds their shape to keep them token-like and
deterministic. A violation is `INVALID_SEMANTIC_ANNOTATION`:

| Field | Allowed shape |
|-------|---------------|
| `semantic_tag` | 1–64 ASCII bytes: a letter `[A-Za-z]` followed by `[A-Za-z0-9_.:-]` |
| `unit` | 1–32 printable ASCII bytes (`0x21..=0x7E`); no whitespace |
| `invariants[i]` | 1–128 bytes of printable ASCII plus inner spaces; no leading or trailing whitespace |

In addition, a `semantic_tag` may be shared by several type ids only when
their structural `TypeKind`s are identical; reusing a tag for a different
shape is `SEMANTIC_TAG_CONFLICT` (for example `Money` on both `U64` and
`Bytes`). These checks validate shape and consistency only — the verifier
does not parse, evaluate or prove the content of an invariant, and a passing
module makes no claim that any invariant holds. Semantic contracts that must
be enforced need the future Semantic Contract layer (runtime obligations and
external evidence), not a type tag.

## 2. Typing of SSA values

Every value has a structural kind derived statically:

| Value | Kind |
|-------|------|
| block argument | `types[argument.ty].kind` |
| instruction result | result kind of the opcode output class |

Opcode operand classes (`lbm-opcode::OperandType`):

| Class | Accepted kinds | Result kind |
|-------|----------------|-------------|
| `U64` | `U64` | `U64` |
| `Bool` | `Bool` | `Bool` |
| `Bytes` | `Bytes { .. }` | `Bytes` |
| `Hash256` | `Hash256` | `Hash256` |
| `Any` | any | `Bytes` (only for dynamic `CAP.CALL`) |

No implicit conversions exist in 0.1. An operand of the wrong class is
`OPERAND_TYPE_MISMATCH`; a `RETURN` value whose kind differs from the declared
return type is `RETURN_TYPE_MISMATCH`.

## 3. Function boundaries

* Entry block arguments are the function parameters: same length, and each
  `argument.ty` must equal the corresponding `signature.params[i]` (`TypeId`
  equality, not just structural equality).
* Every branch must pass exactly as many arguments as the target block declares,
  and each argument's kind must equal the target argument's declared kind.
* `RETURN` must supply exactly `signature.returns.len()` values whose kinds
  match the declared return types.

## 4. Rules for 0.1

* No implicit unsafe conversions between kinds.
* Integer arithmetic never wraps: overflow traps at runtime (see Opcodes).
* All operations are total on their typed domain; there are no partial
  arithmetic semantics in 0.1 (`CONST.BYTES` etc. are total).
* Array/bytes bounds: `Bytes.max_len` is an upper bound used by resource checks
  and documentation; 0.1 has no indexing opcode, so out-of-bounds access cannot
  be expressed. When indexing arrives (0.2) it must be checked.
* External input must pass type verification: only values produced by typed
  instructions/arguments exist; there is no "raw bytes reinterpreted as value"
  escape hatch.
* A private type cannot bypass the public structural checks: every type is in
  the same table and checked identically.

## 5. Not in 0.1

User-defined executable typing rules, dependent types, refinement proving,
subtyping, generics and implicit coercions are all out of scope. Semantic tags
remain descriptive metadata; enforcement of invariants is a future (Evidence)
feature and must then be backed by independent certificates.
