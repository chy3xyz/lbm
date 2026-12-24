//! `lbm-binary`: low-level LBM 0.1 container primitives.
//!
//! Everything in this crate is pure byte manipulation over fixed-width,
//! little-endian fields and TLV records. It performs *framing* validation
//! (bounds, magic, reserved fields, integer overflow) but knows nothing about
//! program semantics.
//!
//! Layout (frozen for 0.1):
//!
//! ```text
//! offset 0   Header (64 bytes)
//! offset 64  Section table (56 bytes * section_count)
//! ...        Section bodies, each a canonical TLV sequence
//! ```
//!
//! Design notes:
//! * `ModuleHash` is deliberately **not** stored inside the header. It is
//!   derived from the canonical module bytes and referenced by the external
//!   signature envelope, which removes any circular hash dependency.
//! * A section entry is 56 bytes: `type u16 | flags u16 | reserved u32 |
//!   offset u64 | length u64 | hash [32]`. The reserved field is `u32` (not
//!   `u64`) precisely to keep the 56-byte record with a full 32-byte SHA-256.

#![forbid(unsafe_code)]
#![deny(missing_docs)]

use lbm_core::{ABI_VERSION, Hash256, ModuleVersion};
use lbm_hash::schema_hash;
use thiserror::Error;

/// File magic at offset 0 of every module.
pub const MAGIC: [u8; 4] = *b"LBM0";
/// Fixed size of the module header in bytes.
pub const HEADER_SIZE: usize = 64;
/// Fixed size of one section table entry in bytes.
pub const SECTION_ENTRY_SIZE: usize = 56;
/// Size of a TLV record header (`tag u16 | flags u16 | length u32`).
pub const TLV_HEADER_SIZE: usize = 8;
/// TLV flag bit reserved for marking an unknown tag as critical.
///
/// 0.1 is strict: the typed codec rejects every unknown tag whether or not
/// this bit is set (`docs/specification/BINARY-0.1.md` §4 rule 5). The bit is
/// decoded as part of the framing vocabulary so a future minor version can
/// define optional-field skipping without ambiguity.
pub const TLV_FLAG_CRITICAL: u16 = 0x0001;

/// Reasons low-level framing failed to decode or encode.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum BinaryError {
    /// The input is shorter than required.
    #[error("truncated input: need {needed} bytes, have {available}")]
    Truncated {
        /// Bytes required to continue.
        needed: usize,
        /// Bytes available.
        available: usize,
    },
    /// The magic bytes are not `LBM0`.
    #[error("bad magic: expected LBM0")]
    BadMagic,
    /// The module specification version is not supported.
    #[error("unsupported specification version")]
    UnsupportedVersion,
    /// The ABI version is not supported.
    #[error("unsupported ABI version")]
    UnsupportedAbi,
    /// The schema hash does not match the 0.1 schema.
    #[error("schema hash mismatch")]
    SchemaHashMismatch,
    /// A reserved field is not zero.
    #[error("reserved field must be zero")]
    NonZeroReserved,
    /// A range or offset calculation overflowed.
    #[error("integer overflow while computing a range")]
    IntegerOverflow,
    /// A TLV record is malformed.
    #[error("malformed TLV: {0}")]
    MalformedTlv(String),
    /// A value does not fit the encoding.
    #[error("value too large to encode: {0}")]
    ValueTooLarge(String),
}

// ---------------------------------------------------------------------------
// Section types
// ---------------------------------------------------------------------------

/// Section type codes defined by the 0.1 container format.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[repr(u16)]
pub enum SectionType {
    /// Intent and contract metadata.
    Intent = 0x0001,
    /// Type table.
    Type = 0x0002,
    /// Function and block graph.
    Graph = 0x0003,
    /// Effect declaration table.
    Effect = 0x0004,
    /// Capability table.
    Cap = 0x0005,
    /// Data constants.
    Data = 0x0006,
    /// Embedded evidence records.
    Evidence = 0x0007,
    /// HumanView payload.
    View = 0x0008,
}

impl SectionType {
    /// Sections without which a module is structurally invalid in 0.1.
    pub const REQUIRED: [SectionType; 5] = [
        SectionType::Intent,
        SectionType::Type,
        SectionType::Graph,
        SectionType::Effect,
        SectionType::Cap,
    ];

    /// Numeric section code.
    pub const fn code(self) -> u16 {
        self as u16
    }

    /// Map a numeric code back to a section type, or `None` if unknown.
    pub fn from_code(code: u16) -> Option<Self> {
        match code {
            0x0001 => Some(Self::Intent),
            0x0002 => Some(Self::Type),
            0x0003 => Some(Self::Graph),
            0x0004 => Some(Self::Effect),
            0x0005 => Some(Self::Cap),
            0x0006 => Some(Self::Data),
            0x0007 => Some(Self::Evidence),
            0x0008 => Some(Self::View),
            _ => None,
        }
    }

    /// True for the five sections every 0.1 module must contain.
    pub fn is_required(self) -> bool {
        Self::REQUIRED.contains(&self)
    }

    /// Upper-case section name as used in diagnostics.
    pub const fn name(self) -> &'static str {
        match self {
            Self::Intent => "INTENT",
            Self::Type => "TYPE",
            Self::Graph => "GRAPH",
            Self::Effect => "EFFECT",
            Self::Cap => "CAP",
            Self::Data => "DATA",
            Self::Evidence => "EVIDENCE",
            Self::View => "VIEW",
        }
    }
}

// ---------------------------------------------------------------------------
// Header
// ---------------------------------------------------------------------------

/// Fixed 64-byte module header (without hash; the module hash is derived from the bytes).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Header {
    /// Specification version.
    pub version: ModuleVersion,
    /// ABI version.
    pub abi_version: u16,
    /// Header flags (currently zero).
    pub flags: u32,
    /// Hash of the schema the module was encoded against.
    pub schema_hash: Hash256,
}

impl Default for Header {
    fn default() -> Self {
        Self {
            version: ModuleVersion::CURRENT,
            abi_version: ABI_VERSION,
            flags: 0,
            schema_hash: schema_hash(),
        }
    }
}

/// Decoded header together with the two table fields it carries.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DecodedHeader {
    /// Decoded header fields.
    pub header: Header,
    /// Number of entries in the section table.
    pub section_count: u32,
    /// Byte offset of the section table.
    pub section_table_offset: u32,
}

/// Encode a header plus section table fields into the 64-byte fixed layout.
pub fn encode_header(
    header: &Header,
    section_count: u32,
    table_offset: u64,
) -> Result<[u8; HEADER_SIZE], BinaryError> {
    if table_offset > u32::MAX as u64 {
        return Err(BinaryError::ValueTooLarge("section table offset".into()));
    }
    let mut out = [0u8; HEADER_SIZE];
    out[0..4].copy_from_slice(&MAGIC);
    out[4..6].copy_from_slice(&header.version.major.to_le_bytes());
    out[6..8].copy_from_slice(&header.version.minor.to_le_bytes());
    out[8..10].copy_from_slice(&header.version.patch.to_le_bytes());
    out[10..12].copy_from_slice(&header.abi_version.to_le_bytes());
    out[12..16].copy_from_slice(&header.flags.to_le_bytes());
    out[16..20].copy_from_slice(&section_count.to_le_bytes());
    out[20..24].copy_from_slice(&(table_offset as u32).to_le_bytes());
    // 24..28 reserved = 0
    out[28..60].copy_from_slice(header.schema_hash.as_bytes());
    // 60..64 reserved = 0
    Ok(out)
}

/// Decode and validate the fixed 64-byte header.
pub fn decode_header(bytes: &[u8]) -> Result<DecodedHeader, BinaryError> {
    if bytes.len() < HEADER_SIZE {
        return Err(BinaryError::Truncated {
            needed: HEADER_SIZE,
            available: bytes.len(),
        });
    }
    if bytes[0..4] != MAGIC {
        return Err(BinaryError::BadMagic);
    }
    let version = ModuleVersion::new(
        u16::from_le_bytes([bytes[4], bytes[5]]),
        u16::from_le_bytes([bytes[6], bytes[7]]),
        u16::from_le_bytes([bytes[8], bytes[9]]),
    );
    if !version.is_supported() {
        return Err(BinaryError::UnsupportedVersion);
    }
    let abi_version = u16::from_le_bytes([bytes[10], bytes[11]]);
    if abi_version != ABI_VERSION {
        return Err(BinaryError::UnsupportedAbi);
    }
    let flags = u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);
    let section_count = u32::from_le_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
    let section_table_offset = u32::from_le_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
    let reserved0 = u32::from_le_bytes([bytes[24], bytes[25], bytes[26], bytes[27]]);
    let mut schema = [0u8; 32];
    schema.copy_from_slice(&bytes[28..60]);
    let schema_hash_value = Hash256::from_bytes(schema);
    let reserved1 = u32::from_le_bytes([bytes[60], bytes[61], bytes[62], bytes[63]]);

    if reserved0 != 0 || reserved1 != 0 {
        return Err(BinaryError::NonZeroReserved);
    }
    if schema_hash_value != schema_hash() {
        return Err(BinaryError::SchemaHashMismatch);
    }
    Ok(DecodedHeader {
        header: Header {
            version,
            abi_version,
            flags,
            schema_hash: schema_hash_value,
        },
        section_count,
        section_table_offset,
    })
}

// ---------------------------------------------------------------------------
// Section table
// ---------------------------------------------------------------------------

/// One entry of the section table (`type | flags | reserved | offset | length | hash`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SectionEntry {
    /// Section type code.
    pub section_type: u16,
    /// Section flags.
    pub flags: u16,
    /// Reserved field, must be zero.
    pub reserved: u32,
    /// Byte offset of the section body.
    pub offset: u64,
    /// Byte length of the section body.
    pub length: u64,
    /// Hash of the section body.
    pub hash: Hash256,
}

impl SectionEntry {
    /// Construct an entry with a zero reserved field.
    pub fn new(section_type: u16, flags: u16, offset: u64, length: u64, hash: Hash256) -> Self {
        Self {
            section_type,
            flags,
            reserved: 0,
            offset,
            length,
            hash,
        }
    }

    /// End offset with overflow checking.
    pub fn end(&self) -> Option<u64> {
        self.offset.checked_add(self.length)
    }

    /// Encode the entry into its 56-byte form.
    pub fn encode(&self) -> [u8; SECTION_ENTRY_SIZE] {
        let mut out = [0u8; SECTION_ENTRY_SIZE];
        out[0..2].copy_from_slice(&self.section_type.to_le_bytes());
        out[2..4].copy_from_slice(&self.flags.to_le_bytes());
        out[4..8].copy_from_slice(&self.reserved.to_le_bytes());
        out[8..16].copy_from_slice(&self.offset.to_le_bytes());
        out[16..24].copy_from_slice(&self.length.to_le_bytes());
        out[24..56].copy_from_slice(self.hash.as_bytes());
        out
    }

    /// Decode one 56-byte section table entry.
    pub fn decode(bytes: &[u8]) -> Result<Self, BinaryError> {
        if bytes.len() < SECTION_ENTRY_SIZE {
            return Err(BinaryError::Truncated {
                needed: SECTION_ENTRY_SIZE,
                available: bytes.len(),
            });
        }
        let section_type = u16::from_le_bytes([bytes[0], bytes[1]]);
        let flags = u16::from_le_bytes([bytes[2], bytes[3]]);
        let reserved = u32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]);
        if reserved != 0 {
            return Err(BinaryError::NonZeroReserved);
        }
        let offset = u64::from_le_bytes(bytes[8..16].try_into().expect("slice length checked"));
        let length = u64::from_le_bytes(bytes[16..24].try_into().expect("slice length checked"));
        let mut hash = [0u8; 32];
        hash.copy_from_slice(&bytes[24..56]);
        Ok(Self {
            section_type,
            flags,
            reserved,
            offset,
            length,
            hash: Hash256::from_bytes(hash),
        })
    }
}

// ---------------------------------------------------------------------------
// TLV
// ---------------------------------------------------------------------------

/// One tag-length-value record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Tlv {
    /// Numeric tag.
    pub tag: u16,
    /// Flag bits (bit 0 = critical).
    pub flags: u16,
    /// Raw value bytes.
    pub value: Vec<u8>,
}

impl Tlv {
    /// Create a TLV with no flags set.
    pub fn new(tag: u16, value: Vec<u8>) -> Self {
        Self {
            tag,
            flags: 0,
            value,
        }
    }

    /// True when the critical flag bit is set.
    ///
    /// In 0.1 this bit is informational only: unknown tags are rejected
    /// regardless of its value. See [`TLV_FLAG_CRITICAL`].
    pub fn is_critical(&self) -> bool {
        self.flags & TLV_FLAG_CRITICAL != 0
    }
}

/// Append one TLV record to `out`.
pub fn write_tlv(out: &mut Vec<u8>, tag: u16, flags: u16, value: &[u8]) -> Result<(), BinaryError> {
    let length = u32::try_from(value.len())
        .map_err(|_| BinaryError::ValueTooLarge("TLV value exceeds u32".into()))?;
    out.extend_from_slice(&tag.to_le_bytes());
    out.extend_from_slice(&flags.to_le_bytes());
    out.extend_from_slice(&length.to_le_bytes());
    out.extend_from_slice(value);
    Ok(())
}

/// Parse a TLV sequence that must cover `body` exactly.
///
/// `max_count` bounds the number of records; `counter` is shared across nested
/// containers so the total TLV budget of a module is enforced in one place.
pub fn parse_tlv_list(
    body: &[u8],
    max_count: u64,
    counter: &mut u64,
) -> Result<Vec<Tlv>, BinaryError> {
    let mut out = Vec::new();
    let mut cursor = 0usize;
    while cursor < body.len() {
        if body.len() - cursor < TLV_HEADER_SIZE {
            return Err(BinaryError::MalformedTlv(
                "trailing bytes shorter than TLV header".into(),
            ));
        }
        let tag = u16::from_le_bytes([body[cursor], body[cursor + 1]]);
        let flags = u16::from_le_bytes([body[cursor + 2], body[cursor + 3]]);
        let length = u32::from_le_bytes([
            body[cursor + 4],
            body[cursor + 5],
            body[cursor + 6],
            body[cursor + 7],
        ]) as usize;
        cursor += TLV_HEADER_SIZE;
        let end = cursor
            .checked_add(length)
            .ok_or(BinaryError::IntegerOverflow)?;
        if end > body.len() {
            return Err(BinaryError::MalformedTlv(format!(
                "TLV tag 0x{tag:04x} declares {length} bytes but only {} remain",
                body.len() - cursor
            )));
        }
        *counter = counter.checked_add(1).ok_or(BinaryError::IntegerOverflow)?;
        if *counter > max_count {
            return Err(BinaryError::MalformedTlv(
                "TLV count exceeds configured limit".into(),
            ));
        }
        out.push(Tlv {
            tag,
            flags,
            value: body[cursor..end].to_vec(),
        });
        cursor = end;
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// Little-endian helpers
// ---------------------------------------------------------------------------

/// Read a little-endian `u16` at `offset`, or `None` when out of bounds.
pub fn read_u16(bytes: &[u8], offset: usize) -> Option<u16> {
    let slice = bytes.get(offset..offset.checked_add(2)?)?;
    Some(u16::from_le_bytes([slice[0], slice[1]]))
}

/// Read a little-endian `u32` at `offset`, or `None` when out of bounds.
pub fn read_u32(bytes: &[u8], offset: usize) -> Option<u32> {
    let slice = bytes.get(offset..offset.checked_add(4)?)?;
    Some(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

/// Read a little-endian `u64` at `offset`, or `None` when out of bounds.
pub fn read_u64(bytes: &[u8], offset: usize) -> Option<u64> {
    let slice = bytes.get(offset..offset.checked_add(8)?)?;
    Some(u64::from_le_bytes(slice.try_into().ok()?))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn header_roundtrip() {
        let header = Header::default();
        let bytes = encode_header(&header, 5, 64).unwrap();
        let decoded = decode_header(&bytes).unwrap();
        assert_eq!(decoded.header, header);
        assert_eq!(decoded.section_count, 5);
        assert_eq!(decoded.section_table_offset, 64);
    }

    #[test]
    fn section_entry_is_56_bytes() {
        let entry = SectionEntry::new(0x0003, 0, 64, 128, Hash256::ZERO);
        let bytes = entry.encode();
        assert_eq!(bytes.len(), 56);
        assert_eq!(SectionEntry::decode(&bytes).unwrap(), entry);
    }

    #[test]
    fn tlv_rejects_truncation() {
        let mut body = Vec::new();
        write_tlv(&mut body, 1, 0, b"abc").unwrap();
        let truncated = &body[..body.len() - 1];
        let mut counter = 0;
        assert!(parse_tlv_list(truncated, 16, &mut counter).is_err());
    }

    #[test]
    fn tlv_roundtrip() {
        let mut body = Vec::new();
        write_tlv(&mut body, 0x0002, 0, b"hello").unwrap();
        write_tlv(&mut body, 0x0001, 0, b"world").unwrap();
        let mut counter = 0;
        let list = parse_tlv_list(&body, 16, &mut counter).unwrap();
        assert_eq!(list.len(), 2);
        assert_eq!(list[0].value, b"hello");
        assert_eq!(list[1].tag, 0x0001);
    }
}
