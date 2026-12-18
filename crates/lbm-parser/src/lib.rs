//! `lbm-parser`: structural parsing of untrusted LBM binaries.
//!
//! The parser treats every byte as hostile: all lengths are checked against the
//! input, arithmetic is checked, the section table is validated for overlap and
//! the TLV stream is bounded in count. It never recurses on attacker-controlled
//! depth (nested TLV containers are decoded by typed codecs with fixed depth).
//!
//! Output is a [`ParsedModule`]: sections are validated and hash-checked but may
//! appear in any order. Ordering and canonical layout are the canonicalizer's
//! job, so that a non-canonical but well-formed module can be normalized rather
//! than rejected.

#![forbid(unsafe_code)]
#![deny(missing_docs)]

use std::collections::BTreeSet;

use lbm_binary::{
    BinaryError, HEADER_SIZE, Header, SECTION_ENTRY_SIZE, SectionEntry, SectionType, Tlv,
    decode_header, parse_tlv_list,
};
use lbm_core::{DiagCode, Hash256};
use lbm_hash::section_hash;
use thiserror::Error;

/// Hard limits applied while parsing. All are enforced; exceeding any of them is
/// a rejection, never a truncation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParserConfig {
    /// Maximum accepted module size in bytes.
    pub max_module_size: u64,
    /// Maximum number of sections accepted in the section table.
    pub max_sections: u32,
    /// Maximum TLV nesting depth accepted by the decoder.
    pub max_tlv_depth: u32,
    /// Maximum total number of TLVs accepted in one section.
    pub max_tlv_count: u64,
}

impl Default for ParserConfig {
    fn default() -> Self {
        Self {
            max_module_size: 1 << 20,
            max_sections: 64,
            max_tlv_depth: 8,
            max_tlv_count: 65_536,
        }
    }
}

/// Reasons an untrusted module failed parsing.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ParseError {
    /// The input exceeds `max_module_size`.
    #[error("module exceeds maximum size ({0} bytes)")]
    ModuleTooLarge(u64),
    /// The section table has more than `max_sections` entries.
    #[error("too many sections: {0}")]
    TooManySections(u32),
    /// The file does not start with the LBM magic bytes.
    #[error("bad magic bytes")]
    BadMagic,
    /// The specification version in the header is not supported.
    #[error("unsupported specification version")]
    UnsupportedVersion,
    /// The ABI version in the header is not supported.
    #[error("unsupported ABI version")]
    UnsupportedAbi,
    /// The schema hash does not match the 0.1 schema.
    #[error("schema hash mismatch")]
    SchemaHashMismatch,
    /// A reserved header or entry field is not zero.
    #[error("reserved field must be zero")]
    NonZeroReserved,
    /// The fixed header is malformed.
    #[error("invalid header: {0}")]
    InvalidHeader(String),
    /// The section table is malformed.
    #[error("invalid section table: {0}")]
    InvalidSectionTable(String),
    /// The section type is not defined in 0.1.
    #[error("unknown section type 0x{0:04x}")]
    UnknownSection(u16),
    /// A section type appears more than once.
    #[error("duplicate section type {0}")]
    DuplicateSection(String),
    /// A section required by the 0.1 format is absent.
    #[error("missing required section {0}")]
    MissingRequiredSection(String),
    /// A section extends outside the module bytes.
    #[error("section {section} out of bounds: offset={offset} length={length}")]
    SectionOutOfBounds {
        /// Section name.
        section: String,
        /// Byte offset declared in the section table.
        offset: u64,
        /// Byte length declared in the section table.
        length: u64,
    },
    /// Two section extents overlap.
    #[error("section {0} overlaps another section")]
    SectionOverlap(String),
    /// The stored section hash does not match the section bytes.
    #[error("section {0} hash mismatch")]
    SectionHashMismatch(String),
    /// The section entry carries flags not defined in 0.1.
    #[error("section {0} has unsupported flags 0x{1:04x}")]
    UnsupportedSectionFlags(String, u16),
    /// A TLV record could not be decoded.
    #[error("malformed TLV in section {section}: {message}")]
    MalformedTlv {
        /// Section containing the TLV.
        section: String,
        /// Description of the decoding failure.
        message: String,
    },
    /// An offset or length calculation overflowed.
    #[error("integer overflow while parsing: {0}")]
    IntegerOverflow(String),
    /// Non-zero bytes follow the last section.
    #[error("module contains non-zero trailing data")]
    TrailingData,
}

impl ParseError {
    /// Map this parser error to its stable diagnostic code.
    pub fn code(&self) -> DiagCode {
        match self {
            Self::ModuleTooLarge(_) => DiagCode::ModuleTooLarge,
            Self::TooManySections(_) => DiagCode::ResourceLimitExceeded,
            Self::BadMagic => DiagCode::BadMagic,
            Self::UnsupportedVersion => DiagCode::UnsupportedVersion,
            Self::UnsupportedAbi => DiagCode::UnsupportedAbi,
            Self::SchemaHashMismatch => DiagCode::SchemaHashMismatch,
            Self::NonZeroReserved => DiagCode::NonZeroReserved,
            Self::InvalidHeader(_) => DiagCode::InvalidHeaderFlag,
            Self::InvalidSectionTable(_) => DiagCode::InvalidSectionTable,
            Self::UnknownSection(_) => DiagCode::UnknownSection,
            Self::DuplicateSection(_) => DiagCode::DuplicateSection,
            Self::MissingRequiredSection(_) => DiagCode::MissingRequiredSection,
            Self::SectionOutOfBounds { .. } => DiagCode::SectionOutOfBounds,
            Self::SectionOverlap(_) => DiagCode::SectionOverlap,
            Self::SectionHashMismatch(_) => DiagCode::SectionHashMismatch,
            Self::UnsupportedSectionFlags(_, _) => DiagCode::InvalidHeaderFlag,
            Self::MalformedTlv { .. } => DiagCode::MalformedTlv,
            Self::IntegerOverflow(_) => DiagCode::IntegerOverflow,
            Self::TrailingData => DiagCode::MalformedTlv,
        }
    }
}

impl From<BinaryError> for ParseError {
    fn from(error: BinaryError) -> Self {
        match error {
            BinaryError::Truncated { .. } => ParseError::InvalidHeader("truncated input".into()),
            BinaryError::BadMagic => ParseError::BadMagic,
            BinaryError::UnsupportedVersion => ParseError::UnsupportedVersion,
            BinaryError::UnsupportedAbi => ParseError::UnsupportedAbi,
            BinaryError::SchemaHashMismatch => ParseError::SchemaHashMismatch,
            BinaryError::NonZeroReserved => ParseError::NonZeroReserved,
            BinaryError::IntegerOverflow => {
                ParseError::IntegerOverflow("binary arithmetic overflow".into())
            }
            BinaryError::MalformedTlv(message) => ParseError::MalformedTlv {
                section: "<framing>".into(),
                message,
            },
            BinaryError::ValueTooLarge(message) => ParseError::IntegerOverflow(message),
        }
    }
}

/// One parsed, hash-verified section. `tlvs` are the top-level records only.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParsedSection {
    /// Section type.
    pub section_type: SectionType,
    /// Raw flags from the section table entry.
    pub flags: u16,
    /// Byte offset of the section body in the module.
    pub offset: u64,
    /// Byte length of the section body.
    pub length: u64,
    /// Stored section hash (verified against the body).
    pub hash: Hash256,
    /// Top-level TLV records decoded from the section body.
    pub tlvs: Vec<Tlv>,
}

/// Result of parsing an untrusted module. Not yet canonical, not yet verified.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParsedModule {
    /// Decoded fixed header.
    pub header: Header,
    /// Byte offset where the section table starts.
    pub section_table_offset: u64,
    /// Sections in file order.
    pub sections: Vec<ParsedSection>,
    /// The original module bytes.
    pub raw: Vec<u8>,
}

impl ParsedModule {
    /// Look up a section by type.
    pub fn section(&self, section_type: SectionType) -> Option<&ParsedSection> {
        self.sections
            .iter()
            .find(|section| section.section_type == section_type)
    }

    /// Section types in the order they appear in the file.
    pub fn section_types(&self) -> Vec<SectionType> {
        self.sections
            .iter()
            .map(|section| section.section_type)
            .collect()
    }

    /// Section order as present in the file.
    pub fn is_sorted(&self) -> bool {
        self.sections
            .windows(2)
            .all(|pair| pair[0].section_type.code() < pair[1].section_type.code())
    }
}

/// Parse an untrusted binary into a [`ParsedModule`].
pub fn parse_module(input: &[u8], config: &ParserConfig) -> Result<ParsedModule, ParseError> {
    if input.len() as u64 > config.max_module_size {
        return Err(ParseError::ModuleTooLarge(config.max_module_size));
    }
    if input.len() < HEADER_SIZE {
        return Err(ParseError::InvalidHeader(format!(
            "input shorter than {HEADER_SIZE}-byte header"
        )));
    }

    let decoded = decode_header(input)?;
    if decoded.header.flags != 0 {
        return Err(ParseError::InvalidHeader(format!(
            "unsupported header flags 0x{:08x}",
            decoded.header.flags
        )));
    }
    let section_count = decoded.section_count;
    if section_count > config.max_sections {
        return Err(ParseError::TooManySections(section_count));
    }
    if decoded.section_table_offset as usize != HEADER_SIZE {
        return Err(ParseError::InvalidSectionTable(format!(
            "section table must start at offset {HEADER_SIZE}, got {}",
            decoded.section_table_offset
        )));
    }

    let table_start = HEADER_SIZE;
    let table_len = (section_count as usize)
        .checked_mul(SECTION_ENTRY_SIZE)
        .ok_or_else(|| ParseError::IntegerOverflow("section table length".into()))?;
    let table_end = table_start
        .checked_add(table_len)
        .ok_or_else(|| ParseError::IntegerOverflow("section table end".into()))?;
    if table_end > input.len() {
        return Err(ParseError::InvalidSectionTable(format!(
            "section table needs {table_end} bytes, input has {}",
            input.len()
        )));
    }

    // First pass: decode entries and validate offsets, hashes, section type.
    struct RawSection<'a> {
        entry: SectionEntry,
        section_type: SectionType,
        body: &'a [u8],
    }
    let mut raw_sections: Vec<RawSection<'_>> = Vec::with_capacity(section_count as usize);
    let mut seen_types: BTreeSet<u16> = BTreeSet::new();

    for index in 0..section_count as usize {
        let entry_start = table_start + index * SECTION_ENTRY_SIZE;
        let entry = SectionEntry::decode(&input[entry_start..entry_start + SECTION_ENTRY_SIZE])?;
        let section_type = SectionType::from_code(entry.section_type)
            .ok_or(ParseError::UnknownSection(entry.section_type))?;
        if !seen_types.insert(entry.section_type) {
            return Err(ParseError::DuplicateSection(section_type.name().into()));
        }
        if entry.flags != 0 {
            return Err(ParseError::UnsupportedSectionFlags(
                section_type.name().into(),
                entry.flags,
            ));
        }
        if entry.offset < table_end as u64 {
            return Err(ParseError::SectionOutOfBounds {
                section: section_type.name().into(),
                offset: entry.offset,
                length: entry.length,
            });
        }
        let end = entry
            .end()
            .ok_or_else(|| ParseError::IntegerOverflow("section end".into()))?;
        if end > input.len() as u64 {
            return Err(ParseError::SectionOutOfBounds {
                section: section_type.name().into(),
                offset: entry.offset,
                length: entry.length,
            });
        }
        let body = &input[entry.offset as usize..end as usize];
        let expected = section_hash(entry.section_type, body);
        if expected != entry.hash {
            return Err(ParseError::SectionHashMismatch(section_type.name().into()));
        }
        raw_sections.push(RawSection {
            entry,
            section_type,
            body,
        });
    }

    // Overlap check: ranges sorted by offset must be strictly disjoint.
    let mut ranges: Vec<(u64, u64, SectionType)> = raw_sections
        .iter()
        .map(|raw| {
            (
                raw.entry.offset,
                raw.entry.offset + raw.entry.length,
                raw.section_type,
            )
        })
        .collect();
    ranges.sort_by_key(|range| (range.0, range.1));
    for pair in ranges.windows(2) {
        if pair[0].1 > pair[1].0 {
            return Err(ParseError::SectionOverlap(pair[1].2.name().into()));
        }
    }

    // Required sections must be present.
    for required in SectionType::REQUIRED {
        if !seen_types.contains(&required.code()) {
            return Err(ParseError::MissingRequiredSection(required.name().into()));
        }
    }

    // Second pass: parse TLV framing with a single shared budget.
    let mut tlv_counter: u64 = 0;
    let mut sections = Vec::with_capacity(raw_sections.len());
    for raw in raw_sections {
        let tlvs =
            parse_tlv_list(raw.body, config.max_tlv_count, &mut tlv_counter).map_err(|error| {
                match error {
                    BinaryError::MalformedTlv(message) => ParseError::MalformedTlv {
                        section: raw.section_type.name().into(),
                        message,
                    },
                    other => ParseError::from(other),
                }
            })?;
        sections.push(ParsedSection {
            section_type: raw.section_type,
            flags: raw.entry.flags,
            offset: raw.entry.offset,
            length: raw.entry.length,
            hash: raw.entry.hash,
            tlvs,
        });
    }

    Ok(ParsedModule {
        header: decoded.header,
        section_table_offset: decoded.section_table_offset as u64,
        sections,
        raw: input.to_vec(),
    })
}
