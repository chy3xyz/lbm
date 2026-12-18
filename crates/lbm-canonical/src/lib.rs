//! `lbm-canonical`: canonical module representation and canonicalization.
//!
//! A [`CanonicalModule`] owns three things that are always consistent with each
//! other:
//!
//! * the typed IR ([`Module`]),
//! * the canonical byte image, and
//! * the module hash (`SHA256("LBM-MODULE-V0.1" || canonical bytes)`).
//!
//! Canonical layout rules (0.1):
//! 1. Sections sorted by section type, packed from offset `64 + 56 * count`.
//! 2. Within a section, TLVs sorted by tag (repeated fields keep list order).
//! 3. Fixed-width little-endian integers only.
//! 4. Reserved fields are zero; header flags are zero; ABI and schema hash are
//!    normalized to the current values.
//!
//! Canonicalization never changes program behaviour: it only reorders sections
//! and TLV fields and recomputes derived hashes.

#![forbid(unsafe_code)]
#![deny(missing_docs)]

mod codec;

use lbm_binary::{
    BinaryError, HEADER_SIZE, SECTION_ENTRY_SIZE, SectionEntry, SectionType, Tlv, encode_header,
};

use lbm_core::{Hash256, ModuleVersion};
use lbm_hash::{module_hash, schema_hash, section_hash};
use lbm_ir::{Module, ModuleHeader, ModuleId};
use lbm_parser::ParsedModule;
use thiserror::Error;

/// Decode limits shared by the canonicalizer's typed TLV codec.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CodecLimits {
    /// Maximum TLV nesting depth accepted by the decoder.
    pub max_tlv_depth: u32,
    /// Maximum total number of TLVs accepted in one section.
    pub max_tlv_count: u64,
}

impl Default for CodecLimits {
    fn default() -> Self {
        Self {
            max_tlv_depth: 8,
            max_tlv_count: 65_536,
        }
    }
}

/// Reasons a module cannot be canonicalized or encoded.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum CanonicalError {
    /// A section's typed TLV payload could not be decoded.
    #[error("invalid encoding in section {section}: {message}")]
    InvalidEncoding {
        /// Name of the offending section.
        section: String,
        /// Description of the decoding failure.
        message: String,
    },
    /// An integer field overflowed its declared width.
    #[error("integer overflow while canonicalizing: {0}")]
    IntegerOverflow(String),
    /// A value exceeds the 0.1 encoding limits.
    #[error("value too large to encode: {0}")]
    ValueTooLarge(String),
    /// A section required by the 0.1 format is absent.
    #[error("required section {0} is missing")]
    MissingSection(String),
    /// The same section appears more than once.
    #[error("section {0} appears more than once")]
    DuplicateSection(String),
    /// A section reserved by the 0.1 format was passed as an extra section.
    #[error("section {0} cannot be supplied as an extra section")]
    ReservedSection(String),
}

impl From<BinaryError> for CanonicalError {
    fn from(error: BinaryError) -> Self {
        match error {
            BinaryError::IntegerOverflow => {
                Self::IntegerOverflow("binary arithmetic overflow".into())
            }
            other => Self::ValueTooLarge(other.to_string()),
        }
    }
}

/// An IR module together with its canonical byte image and content hash.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CanonicalModule {
    module: Module,
    bytes: Vec<u8>,
    module_hash: Hash256,
    present_sections: Vec<SectionType>,
    extras: Vec<(SectionType, Vec<Tlv>)>,
}

impl CanonicalModule {
    /// Borrow the decoded IR module.
    pub fn module(&self) -> &Module {
        &self.module
    }

    /// Consume the wrapper and return the owned IR module.
    pub fn into_module(self) -> Module {
        self.module
    }

    /// Canonical bytes. `encode(decode(bytes)) == bytes` for any `CanonicalModule`.
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// Domain-separated hash of the canonical bytes.
    pub fn module_hash(&self) -> Hash256 {
        self.module_hash
    }

    /// Section types present in the canonical image, in section-id order.
    pub fn present_sections(&self) -> &[SectionType] {
        &self.present_sections
    }

    /// True when `section_type` is present in the canonical image.
    pub fn has_section(&self, section_type: SectionType) -> bool {
        self.present_sections.contains(&section_type)
    }

    /// Extra (non-reserved) sections carried into the canonical image.
    pub fn extra_sections(&self) -> &[(SectionType, Vec<Tlv>)] {
        &self.extras
    }
}

/// Canonicalize a builder-constructed module (no extra sections).
pub fn canonicalize(module: Module) -> Result<CanonicalModule, CanonicalError> {
    canonicalize_with_extras(module, Vec::new())
}

/// Canonicalize a module while preserving opaque sections (DATA/EVIDENCE/VIEW).
pub fn canonicalize_with_extras(
    mut module: Module,
    extras: Vec<(SectionType, Vec<Tlv>)>,
) -> Result<CanonicalModule, CanonicalError> {
    // Normalize header metadata so that decoded and built modules agree.
    let header = ModuleHeader {
        version: ModuleVersion::new(
            module.header.version.major,
            module.header.version.minor,
            module.header.version.patch,
        ),
        abi_version: lbm_core::ABI_VERSION,
        module_id: ModuleId(module.header.module_id.0.clone()),
        schema_hash: schema_hash(),
    };
    module.header = header.clone();
    let binary_header = lbm_binary::Header {
        version: header.version,
        abi_version: header.abi_version,
        flags: 0,
        schema_hash: header.schema_hash,
    };

    let mut sections: Vec<(SectionType, Vec<u8>)> = vec![
        (
            SectionType::Intent,
            codec::encode_intent(&module.intent, &header.module_id)?,
        ),
        (SectionType::Type, codec::encode_types(&module.types)?),
        (
            SectionType::Graph,
            codec::encode_graph(&module.functions, &module.resources)?,
        ),
        (SectionType::Effect, codec::encode_effect(&module.effects)?),
        (
            SectionType::Cap,
            codec::encode_capabilities(&module.capabilities)?,
        ),
    ];

    let mut normalized_extras: Vec<(SectionType, Vec<Tlv>)> = Vec::new();
    for (section_type, tlvs) in extras {
        if section_type.is_required() {
            return Err(CanonicalError::ReservedSection(section_type.name().into()));
        }
        let mut sorted = tlvs;
        sorted.sort_by_key(|tlv| tlv.tag); // stable: repeated fields keep order
        let body = codec::encode_raw_tlvs(&sorted)?;
        sections.push((section_type, body));
        normalized_extras.push((section_type, sorted));
    }
    normalized_extras.sort_by_key(|(section_type, _)| section_type.code());

    // Sections sorted by type; duplicates impossible because required types are
    // fixed and extras were rejected above if they collided with required ones.
    sections.sort_by_key(|(section_type, _)| section_type.code());

    let section_count = u32::try_from(sections.len())
        .map_err(|_| CanonicalError::ValueTooLarge("too many sections".into()))?;
    let table_offset = HEADER_SIZE as u64;
    let table_bytes = (sections.len() as u64)
        .checked_mul(SECTION_ENTRY_SIZE as u64)
        .ok_or_else(|| CanonicalError::IntegerOverflow("section table size".into()))?;
    let mut cursor = table_offset
        .checked_add(table_bytes)
        .ok_or_else(|| CanonicalError::IntegerOverflow("section table end".into()))?;

    let mut entries: Vec<SectionEntry> = Vec::with_capacity(sections.len());
    for (section_type, body) in &sections {
        let length = body.len() as u64;
        let hash = section_hash(section_type.code(), body);
        entries.push(SectionEntry::new(
            section_type.code(),
            0,
            cursor,
            length,
            hash,
        ));
        cursor = cursor
            .checked_add(length)
            .ok_or_else(|| CanonicalError::IntegerOverflow("section offset".into()))?;
    }

    let header_bytes = encode_header(&binary_header, section_count, table_offset)?;
    let mut bytes = Vec::with_capacity(
        usize::try_from(cursor)
            .map_err(|_| CanonicalError::IntegerOverflow("canonical size".into()))?,
    );
    bytes.extend_from_slice(&header_bytes);
    for entry in &entries {
        bytes.extend_from_slice(&entry.encode());
    }
    for (_, body) in &sections {
        bytes.extend_from_slice(body);
    }

    let digest = module_hash(&bytes);
    let present_sections = sections.iter().map(|(ty, _)| *ty).collect();

    Ok(CanonicalModule {
        module,
        bytes,
        module_hash: digest,
        present_sections,
        extras: normalized_extras,
    })
}

/// Convert a structurally parsed module into canonical form.
///
/// The parsed sections are decoded into BSIR, then re-encoded canonically. This
/// is the normalization step that turns a well-formed but unordered module into
/// a byte-for-byte reproducible one.
pub fn from_parsed(
    parsed: &ParsedModule,
    limits: CodecLimits,
) -> Result<CanonicalModule, CanonicalError> {
    let mut seen = Vec::new();
    for section in &parsed.sections {
        if seen.contains(&section.section_type) {
            return Err(CanonicalError::DuplicateSection(
                section.section_type.name().into(),
            ));
        }
        seen.push(section.section_type);
    }

    let find = |section_type: SectionType| -> Result<&[Tlv], CanonicalError> {
        parsed
            .section(section_type)
            .map(|section| section.tlvs.as_slice())
            .ok_or_else(|| CanonicalError::MissingSection(section_type.name().into()))
    };

    let mut ctx = codec::CodecCtx::new(limits);
    let (intent, module_id) = codec::decode_intent(find(SectionType::Intent)?, "INTENT")?;
    let types = codec::decode_types(find(SectionType::Type)?, &mut ctx, "TYPE")?;
    let (functions, resources) = codec::decode_graph(find(SectionType::Graph)?, &mut ctx, "GRAPH")?;
    let effects = codec::decode_effect(find(SectionType::Effect)?, "EFFECT")?;
    let capabilities = codec::decode_capabilities(find(SectionType::Cap)?, &mut ctx, "CAP")?;

    let mut extras = Vec::new();
    for section in &parsed.sections {
        if !section.section_type.is_required() {
            extras.push((section.section_type, section.tlvs.clone()));
        }
    }

    let module = Module {
        header: ModuleHeader {
            version: parsed.header.version,
            abi_version: parsed.header.abi_version,
            module_id,
            schema_hash: parsed.header.schema_hash,
        },
        intent,
        types,
        functions,
        effects,
        capabilities,
        resources,
    };
    canonicalize_with_extras(module, extras)
}

/// Structural equality of programs. Two modules are semantically equal when
/// their normalized IR is equal; the byte image is then necessarily identical.
pub fn semantic_eq(left: &Module, right: &Module) -> bool {
    left == right
}

/// Convenience: canonicalize and return both IR and hash.
pub fn canonicalize_module(module: Module) -> Result<(Module, Hash256, Vec<u8>), CanonicalError> {
    let canonical = canonicalize(module)?;
    let hash = canonical.module_hash();
    let bytes = canonical.bytes().to_vec();
    Ok((canonical.into_module(), hash, bytes))
}

/// Encode the five required sections into their canonical TLV bodies.
///
/// This is the shared low-level codec used by [`canonicalize`]; generators
/// that assemble their own container framing (direct-binary mode) call it and
/// then hand the resulting bytes to the parser and canonicalizer.
pub fn encode_section_bodies(
    module: &Module,
) -> Result<Vec<(SectionType, Vec<u8>)>, CanonicalError> {
    Ok(vec![
        (
            SectionType::Intent,
            codec::encode_intent(&module.intent, &module.header.module_id)?,
        ),
        (SectionType::Type, codec::encode_types(&module.types)?),
        (
            SectionType::Graph,
            codec::encode_graph(&module.functions, &module.resources)?,
        ),
        (SectionType::Effect, codec::encode_effect(&module.effects)?),
        (
            SectionType::Cap,
            codec::encode_capabilities(&module.capabilities)?,
        ),
    ])
}
