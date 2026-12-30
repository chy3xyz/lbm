//! P2-6 forward-compatibility tooling for LBM 0.1 containers.
//!
//! `docs/ROADMAP-production.md` P2-6 asks for optional-tag skipping, feature
//! negotiation and migration tooling when future minor versions appear. The
//! 0.1 format deliberately rejects unknown section types and TLV tags
//! ([ADR-022](../)) and the binary layout is frozen, so changing the reference
//! parser would alter pinned module hashes and the trust boundary. This crate
//! is an **opt-in, read-only analysis layer** instead: it decodes container
//! framing without enforcing the 0.1 version gate, classifies every section
//! and top-level TLV as known or unknown, and reports how a 0.1 reader would
//! treat them under the `TLV_FLAG_CRITICAL` rule already present in the format.
//!
//! Nothing here makes an unknown tag executable, rewrites module bytes or
//! changes the verifier. It produces an `lbm-compat-report/1` document with
//! three capabilities:
//!
//! 1. **inspect** — enumerate sections/TLVs and flag unknowns;
//! 2. **negotiate** — decide whether a module's version/ABI/schema and
//!    required features are acceptable to a 0.1 reader, or whether unknowns
//!    are non-critical and skippable;
//! 3. **migration check** — state whether a future module could be projected
//!    to a 0.1-clean module (all unknowns non-critical) or requires a format
//!    revision. Actual byte-rewriting migration is explicitly out of scope.
//!
//! **Scope boundary:** this is tooling, not a format change. It does not close
//! P2-6's "module feature negotiation and migration tooling require a module
//! format revision" requirement; it prepares the analysis primitives and a
//! fail-closed policy that such a revision would use. See ADR-027.

#![forbid(unsafe_code)]
#![deny(missing_docs)]

mod sc;
pub use sc::{
    AbiNegotiation, ContainerFormat, LBM01_ABI_VERSION, LBM01_MAGIC, SC_ABI_VERSION,
    SC_FORMAT_VERSION, SC_MAGIC, ScCompatError, ScHeaderView, ScSectionView, classify_sc_magic,
    cross_abi_conversion_allowed, negotiate_abi, negotiate_sc_abi, sc_header_view, sc_section_name,
};

use std::collections::BTreeSet;
use std::fs;
use std::path::Path;

use lbm_binary::{
    HEADER_SIZE, MAGIC, SECTION_ENTRY_SIZE, SectionEntry, SectionType, TLV_FLAG_CRITICAL,
    parse_tlv_list, read_u16, read_u32,
};
use lbm_core::{ABI_VERSION, Hash256, ModuleVersion, SPEC_VERSION_MAJOR, SPEC_VERSION_MINOR};
use lbm_hash::schema_hash;
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Report schema identifier.
pub const REPORT_SCHEMA: &str = "lbm-compat-report/1";

/// Errors raised while inspecting container framing.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum CompatError {
    /// The input is too short for a fixed-width field.
    #[error("truncated: need {needed} bytes, have {available}")]
    Truncated {
        /// Bytes required.
        needed: usize,
        /// Bytes available.
        available: usize,
    },
    /// The magic bytes are not `LBM0`.
    #[error("bad magic: expected LBM0")]
    BadMagic,
    /// A reserved field was non-zero.
    #[error("non-zero reserved field in header or section entry")]
    NonZeroReserved,
    /// The section table does not fit in the input.
    #[error("section table does not fit: need {needed}, have {available}")]
    SectionTable {
        /// Bytes required.
        needed: usize,
        /// Bytes available.
        available: usize,
    },
    /// A section body range is invalid.
    #[error("section {index} range out of bounds or overflowing")]
    SectionRange {
        /// Zero-based section index.
        index: usize,
    },
    /// A section body hash does not match its stored hash.
    #[error("section {index} hash mismatch")]
    SectionHash {
        /// Zero-based section index.
        index: usize,
    },
    /// A TLV sequence is malformed.
    #[error("section {index} malformed TLV: {detail}")]
    MalformedTlv {
        /// Zero-based section index.
        index: usize,
        /// Parser detail.
        detail: String,
    },
}

/// How a reader should treat an unknown section or TLV.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum UnknownPolicy {
    /// Reject the module (fail closed) regardless of the critical flag.
    Reject,
    /// Skip an unknown item only when its critical flag is not set.
    SkipOptional,
}

impl UnknownPolicy {
    /// Stable lowercase name.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Reject => "reject",
            Self::SkipOptional => "skip_optional",
        }
    }
}

/// Classification of one section in a container.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SectionView {
    /// Zero-based index in the section table.
    pub index: usize,
    /// Numeric section type code.
    pub section_type: u16,
    /// Known section name, or `UNKNOWN`.
    pub name: String,
    /// Section flags.
    pub flags: u16,
    /// Whether the section type is known to 0.1.
    pub known: bool,
    /// Whether the section is one of the five required 0.1 sections.
    pub required: bool,
    /// Top-level TLVs in this section.
    pub tlvs: Vec<TlvView>,
}

/// Classification of one top-level TLV record.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TlvView {
    /// Numeric tag.
    pub tag: u16,
    /// Flag bits.
    pub flags: u16,
    /// Value length in bytes.
    pub value_len: usize,
    /// Whether the tag is known at the top level of its section.
    pub known: bool,
    /// Whether bit 0 (`TLV_FLAG_CRITICAL`) is set.
    pub critical: bool,
}

/// Raw framing facts decoded from a container, without version enforcement.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Framing {
    /// Declared module version.
    pub version: ModuleVersion,
    /// Declared ABI version.
    pub abi_version: u16,
    /// Header flags.
    pub header_flags: u32,
    /// Declared schema hash.
    pub schema_hash: Hash256,
    /// Section count.
    pub section_count: u32,
    /// Section table offset.
    pub section_table_offset: u32,
    /// Section views.
    pub sections: Vec<SectionView>,
}

/// The decision produced by feature negotiation.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Negotiation {
    /// All required features are present and no blocking unknown exists.
    Compatible,
    /// Unknowns exist but are non-critical and can be skipped under policy.
    Skippable,
    /// A blocking difference exists (version/ABI/schema/critical unknown).
    Incompatible,
}

impl Negotiation {
    /// Stable lowercase name.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Compatible => "compatible",
            Self::Skippable => "skippable",
            Self::Incompatible => "incompatible",
        }
    }
}

/// A single migration observation.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MigrationNote {
    /// Machine-readable reason code.
    pub code: String,
    /// Human-readable detail.
    pub detail: String,
    /// Whether this note blocks projection to a 0.1-clean module.
    pub blocking: bool,
}

/// Result of inspecting one module.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Inspection {
    /// Source path, relative or as supplied.
    pub source: String,
    /// Raw framing facts.
    pub framing: FramingSummary,
    /// Negotiation decision under the requested policy.
    pub negotiation: Negotiation,
    /// Migration notes.
    pub migration: Vec<MigrationNote>,
    /// Whether a 0.1-clean projection is possible without a format revision.
    pub migratable: bool,
}

/// Serialize-safe subset of [`Framing`] used in reports.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FramingSummary {
    /// Declared module version.
    pub version: String,
    /// Declared ABI version.
    pub abi_version: u16,
    /// Schema hash hex.
    pub schema_hash: String,
    /// Section count.
    pub section_count: u32,
    /// Sections.
    pub sections: Vec<SectionView>,
}

/// Known top-level TLV tags per 0.1 section, from the canonical codec.
///
/// Nested TLVs (inside a graph function, block, instruction, type entry or
/// capability grant) are deliberately treated as opaque: the 0.1 parser
/// validates them only after the top-level framing passes. Classifying nested
/// tags would duplicate the canonical codec and risk drift.
fn known_top_level_tags(section_type: Option<SectionType>) -> &'static [u16] {
    match section_type {
        Some(SectionType::Intent) => &[1, 2, 3, 4, 5, 6],
        Some(SectionType::Type) => &[1],
        Some(SectionType::Graph) => &[1, 2],
        Some(SectionType::Effect) => &[1],
        Some(SectionType::Cap) => &[1],
        // DATA/EVIDENCE/VIEW are defined section codes but the 0.1 canonical
        // codec emits no top-level TLVs for them; any TLV there is unknown.
        Some(SectionType::Data | SectionType::Evidence | SectionType::View) => &[],
        None => &[],
    }
}

/// Decode container framing without enforcing the 0.1 version/ABI gate.
pub fn inspect_framing(bytes: &[u8]) -> Result<Framing, CompatError> {
    if bytes.len() < HEADER_SIZE {
        return Err(CompatError::Truncated {
            needed: HEADER_SIZE,
            available: bytes.len(),
        });
    }
    if bytes[0..4] != MAGIC {
        return Err(CompatError::BadMagic);
    }
    let version = ModuleVersion::new(
        read_u16(bytes, 4).unwrap_or(0),
        read_u16(bytes, 6).unwrap_or(0),
        read_u16(bytes, 8).unwrap_or(0),
    );
    let abi_version = read_u16(bytes, 10).unwrap_or(0);
    let header_flags = read_u32(bytes, 12).unwrap_or(0);
    let section_count = read_u32(bytes, 16).unwrap_or(0);
    let section_table_offset = read_u32(bytes, 20).unwrap_or(0);
    let mut schema = [0u8; 32];
    schema.copy_from_slice(&bytes[28..60]);
    let schema_hash_value = Hash256::from_bytes(schema);
    if read_u32(bytes, 24) != Some(0) || read_u32(bytes, 60) != Some(0) {
        return Err(CompatError::NonZeroReserved);
    }

    let table_start = section_table_offset as usize;
    let table_len = (section_count as usize)
        .checked_mul(SECTION_ENTRY_SIZE)
        .ok_or(CompatError::SectionTable {
            needed: usize::MAX,
            available: bytes.len(),
        })?;
    let table_end = table_start
        .checked_add(table_len)
        .ok_or(CompatError::SectionTable {
            needed: usize::MAX,
            available: bytes.len(),
        })?;
    if table_end > bytes.len() {
        return Err(CompatError::SectionTable {
            needed: table_end,
            available: bytes.len(),
        });
    }

    let mut budget: u64 = 0;
    let mut sections = Vec::with_capacity(section_count as usize);
    for index in 0..section_count as usize {
        let start = table_start + index * SECTION_ENTRY_SIZE;
        let entry = SectionEntry::decode(&bytes[start..start + SECTION_ENTRY_SIZE])
            .map_err(|_| CompatError::SectionRange { index })?;
        if entry.reserved != 0 {
            return Err(CompatError::NonZeroReserved);
        }
        let body_start = entry.offset as usize;
        let body_end = entry
            .end()
            .and_then(|end| usize::try_from(end).ok())
            .ok_or(CompatError::SectionRange { index })?;
        if body_start < table_end || body_end > bytes.len() || body_end < body_start {
            return Err(CompatError::SectionRange { index });
        }
        let body = &bytes[body_start..body_end];
        if lbm_hash::section_hash(entry.section_type, body) != entry.hash {
            return Err(CompatError::SectionHash { index });
        }
        let section_type = SectionType::from_code(entry.section_type);
        let known_tags = known_top_level_tags(section_type);
        let tlvs = parse_tlv_list(body, u64::MAX, &mut budget).map_err(|error| {
            CompatError::MalformedTlv {
                index,
                detail: error.to_string(),
            }
        })?;
        let tlv_views: Vec<TlvView> = tlvs
            .iter()
            .map(|tlv| TlvView {
                tag: tlv.tag,
                flags: tlv.flags,
                value_len: tlv.value.len(),
                known: known_tags.contains(&tlv.tag),
                critical: tlv.flags & TLV_FLAG_CRITICAL != 0,
            })
            .collect();
        sections.push(SectionView {
            index,
            section_type: entry.section_type,
            name: section_type
                .map(SectionType::name)
                .unwrap_or("UNKNOWN")
                .to_string(),
            flags: entry.flags,
            known: section_type.is_some(),
            required: section_type.is_some_and(SectionType::is_required),
            tlvs: tlv_views,
        });
    }

    Ok(Framing {
        version,
        abi_version,
        header_flags,
        schema_hash: schema_hash_value,
        section_count,
        section_table_offset,
        sections,
    })
}

fn as_summary(framing: &Framing) -> FramingSummary {
    FramingSummary {
        version: framing.version.to_string(),
        abi_version: framing.abi_version,
        schema_hash: hex::encode(framing.schema_hash.as_bytes()),
        section_count: framing.section_count,
        sections: framing.sections.clone(),
    }
}

/// Inspect one module and decide negotiation + migration feasibility.
pub fn inspect_module(
    source: &str,
    bytes: &[u8],
    unknown_policy: UnknownPolicy,
) -> Result<Inspection, CompatError> {
    let framing = inspect_framing(bytes)?;
    let mut notes = Vec::new();
    let mut has_unknown = false;
    let mut has_critical_unknown = false;

    let current_version =
        framing.version.major == SPEC_VERSION_MAJOR && framing.version.minor == SPEC_VERSION_MINOR;
    let current_abi = framing.abi_version == ABI_VERSION;
    let current_schema = framing.schema_hash == schema_hash();

    if !current_version {
        notes.push(MigrationNote {
            code: "version_mismatch".into(),
            detail: format!(
                "module version {} vs supported {}.{}",
                framing.version, SPEC_VERSION_MAJOR, SPEC_VERSION_MINOR
            ),
            blocking: true,
        });
    }
    if !current_abi {
        notes.push(MigrationNote {
            code: "abi_mismatch".into(),
            detail: format!("module ABI {} vs {}", framing.abi_version, ABI_VERSION),
            blocking: true,
        });
    }
    if !current_schema {
        notes.push(MigrationNote {
            code: "schema_hash_mismatch".into(),
            detail: "module schema hash differs from 0.1 schema".into(),
            blocking: true,
        });
    }
    if framing.header_flags != 0 {
        notes.push(MigrationNote {
            code: "header_flags".into(),
            detail: format!("unexpected header flags {:#x}", framing.header_flags),
            blocking: true,
        });
    }

    let required_codes: BTreeSet<u16> = SectionType::REQUIRED.iter().map(|s| s.code()).collect();
    let present: BTreeSet<u16> = framing.sections.iter().map(|s| s.section_type).collect();
    for code in &required_codes {
        if !present.contains(code) {
            let name = SectionType::from_code(*code)
                .map(SectionType::name)
                .unwrap_or("?");
            notes.push(MigrationNote {
                code: "missing_required_section".into(),
                detail: format!("required section {name} is absent"),
                blocking: true,
            });
        }
    }

    for section in &framing.sections {
        if !section.known {
            has_unknown = true;
            let critical = section.flags & TLV_FLAG_CRITICAL != 0;
            if critical {
                has_critical_unknown = true;
            }
            notes.push(MigrationNote {
                code: "unknown_section".into(),
                detail: format!(
                    "section 0x{:04x} (flags {:#x}, critical={})",
                    section.section_type, section.flags, critical
                ),
                blocking: unknown_policy == UnknownPolicy::Reject || critical,
            });
        }
        for tlv in &section.tlvs {
            if tlv.known {
                continue;
            }
            has_unknown = true;
            if tlv.critical {
                has_critical_unknown = true;
            }
            notes.push(MigrationNote {
                code: "unknown_tlv".into(),
                detail: format!(
                    "{} tag 0x{:04x} len={} critical={}",
                    section.name, tlv.tag, tlv.value_len, tlv.critical
                ),
                blocking: unknown_policy == UnknownPolicy::Reject || tlv.critical,
            });
        }
    }

    let hard_incompatible = !current_version
        || !current_abi
        || !current_schema
        || has_critical_unknown
        || (unknown_policy == UnknownPolicy::Reject && has_unknown);
    let negotiation = if hard_incompatible {
        Negotiation::Incompatible
    } else if has_unknown {
        Negotiation::Skippable
    } else {
        Negotiation::Compatible
    };

    let migratable = notes.iter().all(|note| !note.blocking);
    Ok(Inspection {
        source: source.to_string(),
        framing: as_summary(&framing),
        negotiation,
        migration: notes,
        migratable,
    })
}

/// Inspect a module file from disk.
pub fn inspect_file(path: &Path, unknown_policy: UnknownPolicy) -> Result<Inspection, CompatError> {
    let bytes = fs::read(path).map_err(|_| CompatError::Truncated {
        needed: 1,
        available: 0,
    })?;
    inspect_module(&path.to_string_lossy(), &bytes, unknown_policy)
}

/// Aggregate compat report.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Report {
    /// Report schema identifier.
    pub schema: String,
    /// Policy used for the campaign.
    pub unknown_policy: String,
    /// Inspected modules.
    pub inspections: Vec<Inspection>,
    /// Count of `compatible` decisions.
    pub compatible: usize,
    /// Count of `skippable` decisions.
    pub skippable: usize,
    /// Count of `incompatible` decisions.
    pub incompatible: usize,
    /// Honest scope statement.
    pub notes: String,
}

/// Build a compat report over provided module files under a policy.
pub fn run_campaign(
    paths: &[String],
    unknown_policy: UnknownPolicy,
) -> Result<Report, CompatError> {
    let mut inspections = Vec::new();
    for path in paths {
        inspections.push(inspect_file(Path::new(path), unknown_policy)?);
    }
    let compatible = inspections
        .iter()
        .filter(|i| i.negotiation == Negotiation::Compatible)
        .count();
    let skippable = inspections
        .iter()
        .filter(|i| i.negotiation == Negotiation::Skippable)
        .count();
    let incompatible = inspections
        .iter()
        .filter(|i| i.negotiation == Negotiation::Incompatible)
        .count();
    Ok(Report {
        schema: REPORT_SCHEMA.to_string(),
        unknown_policy: unknown_policy.as_str().to_string(),
        inspections,
        compatible,
        skippable,
        incompatible,
        notes: concat!(
            "Read-only framing analysis of committed 0.1 fixtures. It does not change ",
            "the binary format, make unknown tags executable, or rewrite bytes. Full ",
            "P2-6 feature negotiation and migration require a format revision (ADR-027)."
        )
        .to_string(),
    })
}

/// Build a synthetic container from section bodies for testing and demos.
///
/// `sections` is a list of `(section_type_code, flags, body)`. The returned
/// bytes have a valid 0.1 header, section table and per-section hashes, so
/// `inspect_framing` accepts them. This constructs *framing only* — the bodies
/// are not valid canonical program sections and are never fed to the verifier.
pub fn build_synthetic_container(sections: &[(u16, u16, Vec<u8>)]) -> Vec<u8> {
    let table_len = sections.len() * SECTION_ENTRY_SIZE;
    let bodies_start = HEADER_SIZE + table_len;
    let mut out = Vec::new();
    let header = lbm_binary::Header::default();
    let encoded = lbm_binary::encode_header(&header, sections.len() as u32, HEADER_SIZE as u64)
        .expect("synthetic header always encodes");
    out.extend_from_slice(&encoded);

    let mut offsets = Vec::with_capacity(sections.len());
    let mut cursor = bodies_start;
    for (_, _, body) in sections {
        offsets.push((cursor, body.len()));
        cursor += body.len();
    }
    for (index, (section_type, flags, body)) in sections.iter().enumerate() {
        let (offset, _len) = offsets[index];
        let entry = SectionEntry::new(
            *section_type,
            *flags,
            offset as u64,
            body.len() as u64,
            lbm_hash::section_hash(*section_type, body),
        );
        out.extend_from_slice(&entry.encode());
    }
    for (_, _, body) in sections {
        out.extend_from_slice(body);
    }
    out
}

/// A minimal 0.1-clean synthetic container: the five required sections,
/// each with a single known top-level TLV and an empty value.
pub fn synthetic_clean_module() -> Vec<u8> {
    let sections: Vec<(u16, u16, Vec<u8>)> = SectionType::REQUIRED
        .iter()
        .map(|section| {
            let mut body = Vec::new();
            lbm_binary::write_tlv(&mut body, 1, 0, b"x").unwrap_or_default();
            (section.code(), 0, body)
        })
        .collect();
    build_synthetic_container(&sections)
}

/// A synthetic container with one unknown non-critical top-level TLV
/// (tag `0x00ff`, critical bit clear) added to the INTENT section.
pub fn synthetic_unknown_optional() -> Vec<u8> {
    let mut sections: Vec<(u16, u16, Vec<u8>)> = SectionType::REQUIRED
        .iter()
        .map(|section| {
            let mut body = Vec::new();
            lbm_binary::write_tlv(&mut body, 1, 0, b"x").unwrap_or_default();
            (section.code(), 0, body)
        })
        .collect();
    let mut body = Vec::new();
    lbm_binary::write_tlv(&mut body, 1, 0, b"x").unwrap_or_default();
    lbm_binary::write_tlv(&mut body, 0x00ff, 0, b"future").unwrap_or_default();
    sections[0] = (SectionType::Intent.code(), 0, body);
    build_synthetic_container(&sections)
}

/// A synthetic container with one unknown **critical** top-level TLV
/// (tag `0x00ff`, `TLV_FLAG_CRITICAL` set) in the INTENT section.
pub fn synthetic_unknown_critical() -> Vec<u8> {
    let mut sections: Vec<(u16, u16, Vec<u8>)> = SectionType::REQUIRED
        .iter()
        .map(|section| {
            let mut body = Vec::new();
            lbm_binary::write_tlv(&mut body, 1, 0, b"x").unwrap_or_default();
            (section.code(), 0, body)
        })
        .collect();
    let mut body = Vec::new();
    lbm_binary::write_tlv(&mut body, 1, 0, b"x").unwrap_or_default();
    lbm_binary::write_tlv(&mut body, 0x00ff, TLV_FLAG_CRITICAL, b"must-understand")
        .unwrap_or_default();
    sections[0] = (SectionType::Intent.code(), 0, body);
    build_synthetic_container(&sections)
}

/// A synthetic container with an extra unknown section (code `0x0099`,
/// non-critical flags) appended after the five required sections.
pub fn synthetic_unknown_section() -> Vec<u8> {
    let mut sections: Vec<(u16, u16, Vec<u8>)> = SectionType::REQUIRED
        .iter()
        .map(|section| {
            let mut body = Vec::new();
            lbm_binary::write_tlv(&mut body, 1, 0, b"x").unwrap_or_default();
            (section.code(), 0, body)
        })
        .collect();
    let mut body = Vec::new();
    lbm_binary::write_tlv(&mut body, 1, 0, b"future-section").unwrap_or_default();
    sections.push((0x0099, 0, body));
    build_synthetic_container(&sections)
}

/// One expected outcome in the full campaign.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Expectation {
    /// Source label.
    pub source: String,
    /// Expected negotiation decision.
    pub expected: String,
    /// Expected `migratable` flag.
    pub migratable: bool,
}

/// Full deterministic campaign: five committed fixtures under `reject`, plus
/// synthetic future-module cases under `skip_optional`. Returns the report and
/// the expectations the caller should assert against it.
pub fn run_full_campaign(root: &Path) -> Result<(Report, Vec<Expectation>), CompatError> {
    let fixture_names = ["arithmetic", "branch", "division", "emit", "file-digest"];

    let mut inspections = Vec::new();
    let mut expectations = Vec::new();
    // Committed fixtures must be compatible under the strict policy. Use a
    // stable relative source label so the report is reproducible from any cwd.
    for name in fixture_names {
        let label = format!("tests/fixtures/{name}.lbm");
        let path = root.join(&label);
        let bytes = fs::read(&path).map_err(|_| CompatError::Truncated {
            needed: 1,
            available: 0,
        })?;
        let inspection = inspect_module(&label, &bytes, UnknownPolicy::Reject)?;
        expectations.push(Expectation {
            source: inspection.source.clone(),
            expected: Negotiation::Compatible.as_str().to_string(),
            migratable: true,
        });
        inspections.push(inspection);
    }

    // Synthetic cases exercise the three negotiation outcomes.
    let synthetic: Vec<(&str, Vec<u8>, Negotiation, bool)> = vec![
        (
            "synthetic:clean",
            synthetic_clean_module(),
            Negotiation::Compatible,
            true,
        ),
        (
            "synthetic:unknown-optional",
            synthetic_unknown_optional(),
            Negotiation::Skippable,
            true,
        ),
        (
            "synthetic:unknown-critical",
            synthetic_unknown_critical(),
            Negotiation::Incompatible,
            false,
        ),
        (
            "synthetic:unknown-section",
            synthetic_unknown_section(),
            Negotiation::Skippable,
            true,
        ),
    ];
    for (label, bytes, expected, migratable) in synthetic {
        let inspection = inspect_module(label, &bytes, UnknownPolicy::SkipOptional)?;
        expectations.push(Expectation {
            source: label.to_string(),
            expected: expected.as_str().to_string(),
            migratable,
        });
        inspections.push(inspection);
    }

    let compatible = inspections
        .iter()
        .filter(|i| i.negotiation == Negotiation::Compatible)
        .count();
    let skippable = inspections
        .iter()
        .filter(|i| i.negotiation == Negotiation::Skippable)
        .count();
    let incompatible = inspections
        .iter()
        .filter(|i| i.negotiation == Negotiation::Incompatible)
        .count();
    let report = Report {
        schema: REPORT_SCHEMA.to_string(),
        unknown_policy: "fixtures=reject, synthetic=skip_optional".to_string(),
        inspections,
        compatible,
        skippable,
        incompatible,
        notes: concat!(
            "Read-only framing analysis: five committed 0.1 fixtures (strict policy) plus four ",
            "synthetic future-module cases (skip-optional policy). It does not change the binary ",
            "format, make unknown tags executable, or rewrite bytes. Full P2-6 feature negotiation ",
            "and migration require a format revision (ADR-027)."
        )
        .to_string(),
    };
    Ok((report, expectations))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn synthetic_modules_negotiate_as_designed() {
        let clean = inspect_module("clean", &synthetic_clean_module(), UnknownPolicy::Reject)
            .expect("clean inspects");
        assert_eq!(clean.negotiation, Negotiation::Compatible);
        assert!(clean.migratable);
        assert!(clean.migration.is_empty());

        let optional = inspect_module(
            "optional",
            &synthetic_unknown_optional(),
            UnknownPolicy::SkipOptional,
        )
        .expect("optional inspects");
        assert_eq!(optional.negotiation, Negotiation::Skippable);
        assert!(optional.migratable);
        assert!(optional.migration.iter().any(|n| n.code == "unknown_tlv"));

        let strict = inspect_module(
            "strict",
            &synthetic_unknown_optional(),
            UnknownPolicy::Reject,
        )
        .expect("strict inspects");
        assert_eq!(strict.negotiation, Negotiation::Incompatible);

        let critical = inspect_module(
            "critical",
            &synthetic_unknown_critical(),
            UnknownPolicy::SkipOptional,
        )
        .expect("critical inspects");
        assert_eq!(critical.negotiation, Negotiation::Incompatible);
        assert!(
            critical
                .migration
                .iter()
                .any(|n| n.code == "unknown_tlv" && n.blocking)
        );

        let section = inspect_module(
            "section",
            &synthetic_unknown_section(),
            UnknownPolicy::SkipOptional,
        )
        .expect("section inspects");
        assert_eq!(section.negotiation, Negotiation::Skippable);
        assert!(
            section
                .migration
                .iter()
                .any(|n| n.code == "unknown_section")
        );
    }

    #[test]
    fn constants_and_policy_names_are_stable() {
        assert_eq!(REPORT_SCHEMA, "lbm-compat-report/1");
        assert_eq!(UnknownPolicy::Reject.as_str(), "reject");
        assert_eq!(UnknownPolicy::SkipOptional.as_str(), "skip_optional");
        assert_eq!(Negotiation::Compatible.as_str(), "compatible");
        assert_eq!(Negotiation::Skippable.as_str(), "skippable");
        assert_eq!(Negotiation::Incompatible.as_str(), "incompatible");
    }

    #[test]
    fn bad_magic_is_rejected() {
        let mut bytes = vec![0u8; HEADER_SIZE];
        bytes[0..4].copy_from_slice(b"NOPE");
        assert_eq!(inspect_framing(&bytes), Err(CompatError::BadMagic));
    }
}
