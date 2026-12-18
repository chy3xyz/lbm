# LBM 0.1 Binary Format

Status: frozen for 0.1.0 · Applies to `lbm-binary`, `lbm-parser`, `lbm-canonical`, `lbm-hash`.

All integers are little-endian and fixed width. All offsets are bytes from the
start of the file. All arithmetic on offsets/lengths is checked; overflow is a
rejection, never a wrap.

## 1. File layout

```text
offset 0                  Header (64 bytes)
offset 64                 Section table (56 bytes × section_count)
offset 64 + 56 * count    Section bodies, packed, ordered by section type
```

No gaps, no trailing bytes, no padding. Sections are contiguous and sorted
ascending by `section_type`.

## 2. Header (64 bytes)

| Offset | Size | Field | Notes |
|-------:|-----:|-------|-------|
| 0  | 4  | Magic | `4C 42 4D 30` = `"LBM0"` |
| 4  | 2  | `major` | must be `0` |
| 6  | 2  | `minor` | must be `1` |
| 8  | 2  | `patch` | informative (`0`) |
| 10 | 2  | `abi_version` | must be `1` |
| 12 | 4  | `flags` | must be `0` in 0.1 |
| 16 | 4  | `section_count` | bounded by parser config |
| 20 | 4  | `section_table_offset` | must be `64` |
| 24 | 4  | reserved | must be `0` |
| 28 | 32 | `schema_hash` | `SHA256("LBM-SCHEMA-V0.1")` = `813d367a…57e827` |
| 60 | 4  | reserved | must be `0` |

`module_hash` is **not** stored in the header: it is derived from the canonical
module bytes (see §6) and referenced by the external signature envelope. This
removes the hash-of-itself circularity.

## 3. Section table entry (56 bytes)

| Offset | Size | Field |
|-------:|-----:|-------|
| 0  | 2  | `section_type` |
| 2  | 2  | `flags` (must be `0`) |
| 4  | 4  | reserved (must be `0`) |
| 8  | 8  | `offset` |
| 16 | 8  | `length` |
| 24 | 32 | `section_hash` |

Reserved is `u32` (not `u64`) so that the record is exactly 56 bytes while
keeping a full 32-byte SHA-256 section hash.

Parser invariants on the table:

1. `section_count ≤ config.max_sections`;
2. every `section_type` is known and unique;
3. `offset ≥ 64 + 56 * section_count`;
4. `offset + length` does not overflow and stays inside the input;
5. `section_hash == SHA256("LBM-SECTION-V0.1" || section_type_le || body)`;
6. ranges are pairwise disjoint (no overlap);
7. all five required sections are present.

Section order in the file is *not* required to be canonical at parse time: the
canonicalizer sorts sections, so an unordered but well-formed module is
normalized rather than rejected.

### Section types

| Code | Section | Required | Content |
|-----:|---------|----------|---------|
| `0x0001` | INTENT | yes | intent contract + module id |
| `0x0002` | TYPE | yes | type table |
| `0x0003` | GRAPH | yes | functions + resource budget |
| `0x0004` | EFFECT | yes | declared module effects |
| `0x0005` | CAP | yes | capability grants |
| `0x0006` | DATA | no | opaque TLVs |
| `0x0007` | EVIDENCE | no | opaque TLVs |
| `0x0008` | VIEW | no | opaque TLVs |

`SIGNATURE` is never a section; the signature envelope lives outside the module
bytes.

## 4. TLV

```text
tag:    u16
flags:  u16   (bit 0 = CRITICAL, all other bits reserved = 0)
length: u32   (length of value)
value:  [u8; length]
```

Rules:

1. A TLV sequence must cover its container exactly; trailing bytes shorter than
   the 8-byte header are malformed.
2. Value length must not exceed the remaining bytes of the container.
3. TLV count is bounded by `ParserConfig::max_tlv_count` (shared counter across
   nested containers).
4. Nesting depth is bounded by `ParserConfig::max_tlv_depth` (8 by default) and
   is enforced by the typed codec; parsing is iterative per level, never
   unbounded recursion.
5. **0.1 is strict:** any unknown tag — critical or not — is rejected. The
   CRITICAL flag is still validated as part of the framing vocabulary so that a
   future minor version can define optional-field skipping without ambiguity.
6. Duplicate single-valued fields are rejected. Repeated fields are only legal
   where listed as repeated below, and keep list order.
7. Canonical order inside a section: ascending tag, stable sort (repeated
   fields keep their emitter order).

## 5. Section bodies

### 5.1 INTENT (`0x0001`)

| Tag | Field | Encoding |
|----:|-------|----------|
| `0x0001` | `intent_id` | UTF-8 |
| `0x0002` | `goal` | UTF-8 |
| `0x0003` | `input_contract` | UTF-8 |
| `0x0004` | `output_contract` | UTF-8 |
| `0x0005` | `policy_hash` | 32 bytes (optional, omitted when absent) |
| `0x0006` | `module_id` | UTF-8 (logical module identity) |

`module_id` lives here because the 64-byte header has no room for a
variable-length string and 0.1 has no separate identity section.

### 5.2 TYPE (`0x0002`)

Top level: repeated tag `0x0001`, one per type in table order; the entry index
is the `TypeId`.

Entry body:

| Tag | Field |
|----:|-------|
| `0x0001` | type kind (see below) |
| `0x0002` | semantic tag (UTF-8, optional) |
| `0x0003` | unit (UTF-8, optional) |
| `0x0004` | invariant (UTF-8, repeated, order preserved) |

Type kind encoding: one discriminant byte followed by a fixed payload.

| Disc | Kind | Payload |
|-----:|------|---------|
| 0 | Unit | — |
| 1 | Bool | — |
| 2–11 | U8, U16, U32, U64, I8, I16, I32, I64, F32, F64 | — |
| 12 | Bytes | `max_len: u32` (`0xFFFFFFFF` = unbounded) |
| 13 | String | `max_len: u32` (`0xFFFFFFFF` = unbounded) |
| 14 | Array | `element: u32`, `max_len: u32` |
| 15 | Tuple | `count: u32`, `count × TypeId u32` |
| 16 | Option | `inner: u32` |
| 17 | Result | `ok: u32`, `err: u32` |
| 18 | Hash256 | — |

### 5.3 GRAPH (`0x0003`)

| Tag | Field |
|----:|-------|
| `0x0001` | function (repeated, module order) |
| `0x0002` | resource budget, exactly 44 bytes: `fuel_limit u64`, `memory_limit u64`, `timeout_ms u64`, `input_limit u64`, `output_limit u64`, `capability_call_limit u32` |

Function body:

| Tag | Field |
|----:|-------|
| `0x0001` | `function_id: u32` |
| `0x0002` | `name_id: UTF-8` |
| `0x0003` | param `TypeId: u32` (repeated, order preserved) |
| `0x0005` | `effects: u64` bitset |
| `0x0004` | return `TypeId: u32` (repeated, order preserved) |
| `0x0006` | `entry_block: u32` |
| `0x0007` | basic block (repeated) |

Body tags in ascending order are emitted as `1,2,3,4,5,6,7`; the table above is
listed by meaning. (In the encoder, params precede returns precede effects; the
canonical sort keeps that because 3 < 4 < 5.)

Basic block body:

| Tag | Field |
|----:|-------|
| `0x0001` | `block_id: u32` |
| `0x0002` | block argument, 8 bytes: `value_id u32`, `type_id u32` (repeated) |
| `0x0003` | instruction (repeated) |
| `0x0004` | terminator (exactly one) |

Instruction body:

| Tag | Field |
|----:|-------|
| `0x0001` | `result: u32` (optional; omitted when the instruction returns nothing) |
| `0x0002` | `opcode: u16` |
| `0x0003` | operand `ValueId: u32` (repeated) |
| `0x0004` | immediate: `kind: u8` + payload, omitted when `kind = 0` |

Immediate kinds: `0` = none, `1` = `u64` (8 bytes LE), `2` = bytes (raw),
`3` = capability reference (`u32`).

Terminator body:

| Tag | Field |
|----:|-------|
| `0x0001` | `code: u8` — `1` BRANCH, `2` COND_BRANCH, `3` RETURN, `4` TRAP |

By code:

| Code | Additional tags |
|-----:|-----------------|
| 1 BRANCH | `0x0002` target `u32`; `0x0003` arg `u32` (repeated) |
| 2 COND_BRANCH | `0x0002` condition `u32`; `0x0003` then_block `u32`; `0x0004` then arg (repeated); `0x0005` else_block `u32`; `0x0006` else arg (repeated) |
| 3 RETURN | `0x0002` value `u32` (repeated) |
| 4 TRAP | `0x0002` trap code `u32` |

Branch arguments are matched positionally to the target block's arguments; the
verifier checks arity and types.

### 5.4 EFFECT (`0x0004`)

| Tag | Field |
|----:|-------|
| `0x0001` | `declared: u64` effect bitset (unknown bits rejected) |

### 5.5 CAP (`0x0005`)

Top level: repeated tag `0x0001`, one per grant; index is the capability index
used by `CAP.CALL` immediates.

Grant body:

| Tag | Field |
|----:|-------|
| `0x0001` | `capability_id` UTF-8 |
| `0x0002` | `resource_id` UTF-8 |
| `0x0003` | `operation` UTF-8 |
| `0x0004` | `scope` UTF-8 |
| `0x0005` | `quota: u64` |
| `0x0006` | `expiry: u64` |
| `0x0007` | `delegation_policy: u8` |
| `0x0008` | `revocation_id` UTF-8 |

### 5.6 DATA / EVIDENCE / VIEW

Each is an opaque TLV list. The canonicalizer preserves the records and sorts
them by tag (stable). Their content is not interpreted by the 0.1 verifier;
in particular a VIEW or EVIDENCE section never influences verification results.

## 6. Canonical encoding and hashes

Canonicalization rules (`lbm-canonical`):

1. Sections sorted ascending by type, packed from `64 + 56 * count`.
2. TLVs sorted ascending by tag per section (stable).
3. Fixed-width little-endian integers only.
4. Reserved fields, header flags and section flags are zero.
5. ABI version and schema hash are normalized to the current constants.
6. Unknown tags rejected; duplicate single-valued fields rejected.
7. No behavioural optimization is performed: canonicalization only reorders and
   re-frames.

Hashes:

```text
SectionHash(s) = SHA256("LBM-SECTION-V0.1" || le16(s.type) || s.body)
ModuleHash     = SHA256("LBM-MODULE-V0.1"  || canonical_module_bytes)
SchemaHash     = SHA256("LBM-SCHEMA-V0.1")
```

Properties guaranteed by the conformance suite:

```text
canonicalize(canonicalize(M)) == canonicalize(M)
decode(encode(M)) == canonicalize(M)          (as IR equality)
encode(decode(canonical_bytes)) == canonical_bytes
```

## 7. Limits (`ParserConfig`)

| Limit | Default |
|-------|--------:|
| `max_module_size` | 1 MiB |
| `max_sections` | 64 |
| `max_tlv_depth` | 8 |
| `max_tlv_count` | 65 536 |

Exceeding a limit is always a rejection.
