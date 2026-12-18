# ADR-002: LBM Binary 0.1 — fixed header, section table, typed TLV, canonical bytes

* Status: accepted
* Date: 2026-12-17
* Scope: `lbm-binary`, `lbm-parser`, `lbm-canonical`, `lbm-encoder`, `lbm-hash`

## Context

The binary form is untrusted input produced by AI or external tools. It must be
parseable with strict bounded checks, reproducible byte-for-byte after
canonicalization, hashable without self-reference, and extensible through
sections. The specification freezes a 64-byte header, a section table and TLV
bodies; the draft left a few field shapes open.

## Decision

1. **Header** is exactly 64 bytes, little-endian:
   `magic "LBM0" (4) | version (u16×3) | abi_version (u16) | flags (u16) |
   section_count (u16) | section_table_offset (u64) | schema_hash (32)`.
   `ModuleHash` is **not** stored in the header; it is
   `SHA256("LBM-MODULE-V0.1" || canonical_bytes)`.
2. **SectionEntry** is exactly 56 bytes:
   `type (u16) | flags (u16) | reserved (u32) | offset (u64) | length (u64) |
   hash (32)`. The draft's 4-byte reserved field is a `u32` so the entry stays
   56 bytes with a full 32-byte SHA-256 section hash. Reserved bytes must be 0.
3. **Bodies are TLV** (`tag u16 | flags u16 | length u32 | value`), all
   integers little-endian. Every field has an explicit tag; unknown tags are
   **rejected** in 0.1 even when a TLV is not marked critical.
4. **Sections** are `0x0001..0x0008` (INTENT, TYPE, GRAPH, EFFECT, CAP, DATA,
   EVIDENCE, VIEW). `INTENT, TYPE, GRAPH, EFFECT, CAP` are required. Duplicate
   or unknown section types are rejected.
5. **Canonicalization** is purely structural: sections sorted by type and packed
   contiguously, TLVs sorted by tag (stable sort for repeated tags), header
   normalized (ABI, schema hash, flags 0), reserved fields zero. No behavioural
   optimisation. Canonicalization is idempotent.
6. **Hash domains**:
   * `ModuleHash = SHA256("LBM-MODULE-V0.1" || canonical_bytes)`
   * `SectionHash = SHA256("LBM-SECTION-V0.1" || le16(type) || body)`
   * `schema_hash = SHA256("LBM-SCHEMA-V0.1")`
7. **Parser is two-phase**: framing (lengths, bounds, overlap, per-section hash,
   required sections) then TLV decoding. It never reorders and never repairs.

## Deviations from the draft documents

| Draft | Implemented | Reason |
|-------|-------------|--------|
| `ModuleId` in header | Carried as INTENT tag `0x0006` | 64-byte fixed header cannot hold a variable-length id |
| `SectionEntry.reserved` u32 (implied) | explicit `u32`, zero-checked | keeps 56-byte entry and 32-byte hash |
| `ResourceBudget` section | encoded in GRAPH tag `0x0002` (44 bytes) | no RESOURCE section type in frozen 0x0001..0x0008 |
| optional unknown TLV could be skipped | rejected | skippable tags make canonical bytes depend on reader version |
| signature inside module | external `SignatureEnvelope` over `ModuleHash` | avoids self-reference and key distribution in bytes |

## Consequences

* A module's identity is purely its canonical bytes; any tool can recompute it.
* Reordering or padding is normalized, so equivalent inputs converge; unknown
  field extensions require a new minor version that defines the tag.
* The parser can reject arbitrary hostile bytes without allocation blow-ups:
  module size, section count, TLV count and nesting depth are all bounded by
  `ParserConfig` / `CodecLimits`.
* DATA/EVIDENCE/VIEW extras survive round-trips (`canonicalize_with_extras`) but
  are opaque to the verifier.

## Alternatives considered

* Protobuf / CBOR / Borsh — non-canonical or schema-dependent encodings, and
  unknown-field handling would silently change bytes.
* JSON — explicitly disallowed as internal representation.
* Length-prefixed flat records without tags — no forward-compatible extension
  point and harder to reject precisely.
