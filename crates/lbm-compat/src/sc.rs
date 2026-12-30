//! Incremental classification of the additive LBM 0.2 Semantic Contract format.
//!
//! The frozen LBM 0.1 container (`LBM0`, ABI 1) and the LBM 0.2 Semantic
//! Contract container (`LBM02SC\0`, ABI 2, version `0.2.0`) are distinct
//! formats. This module adds read-only magic/section/ABI classification and
//! explicitly rejects cross-ABI automatic conversion in both directions
//! (`LBM0` → 0.2 and `LBM02SC` → 0.1). Existing 0.1 inspection APIs and their
//! behaviour are untouched.

use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Fixed 8-byte magic of the LBM 0.2 Semantic Contract format.
pub const SC_MAGIC: &[u8; 8] = b"LBM02SC\0";
/// Canonical version string of the LBM 0.2 Semantic Contract format.
pub const SC_FORMAT_VERSION: &str = "0.2.0";
/// ABI version of the LBM 0.2 Semantic Contract format.
pub const SC_ABI_VERSION: u16 = 2;
/// Frozen LBM 0.1 magic prefix.
pub const LBM01_MAGIC: &[u8; 4] = b"LBM0";
/// Frozen LBM 0.1 ABI version.
pub const LBM01_ABI_VERSION: u16 = 1;

/// Classification of a container by its magic bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ContainerFormat {
    /// Frozen LBM 0.1 protocol (`LBM0`, ABI 1).
    Lbm01,
    /// LBM 0.2 Semantic Contract (`LBM02SC\0`, ABI 2).
    Lbm02Sc,
    /// Unrecognized magic.
    Unknown,
}

impl std::fmt::Display for ContainerFormat {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

impl ContainerFormat {
    /// Stable lowercase name.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Lbm01 => "lbm01",
            Self::Lbm02Sc => "lbm02sc",
            Self::Unknown => "unknown",
        }
    }

    /// Declared ABI version of a known format.
    pub fn abi_version(self) -> Option<u16> {
        match self {
            Self::Lbm01 => Some(LBM01_ABI_VERSION),
            Self::Lbm02Sc => Some(SC_ABI_VERSION),
            Self::Unknown => None,
        }
    }
}

/// Decision of ABI negotiation between a module and a reader.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AbiNegotiation {
    /// Module and reader use the same ABI; no conversion is involved.
    SameAbi,
    /// Cross-ABI conversion is forbidden; the module must be rejected.
    CrossAbiRejected,
    /// At least one side has unrecognized magic.
    UnknownFormat,
}

impl AbiNegotiation {
    /// Stable lowercase name.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::SameAbi => "same_abi",
            Self::CrossAbiRejected => "cross_abi_rejected",
            Self::UnknownFormat => "unknown_format",
        }
    }
}

/// Errors raised while classifying `LBM02SC` containers or negotiating ABI.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ScCompatError {
    /// Cross-ABI automatic conversion is never permitted.
    #[error(
        "cross-ABI conversion from {from} to {to} is forbidden (LBM0/ABI 1 and LBM02SC/ABI 2 are distinct formats)"
    )]
    CrossAbi {
        /// Detected module format.
        from: ContainerFormat,
        /// Requested reader format.
        to: ContainerFormat,
    },
    /// Magic bytes do not identify a known container format.
    #[error("unknown container magic")]
    UnknownFormat,
    /// Input is shorter than the fixed-width `LBM02SC` header.
    #[error("truncated LBM02SC header: need {needed} bytes, have {available}")]
    Truncated {
        /// Bytes required.
        needed: usize,
        /// Bytes available.
        available: usize,
    },
    /// Declared format version is not `0.2.0`.
    #[error("invalid LBM02SC format version: expected {SC_FORMAT_VERSION}, got {actual:?}")]
    InvalidVersion {
        /// Version string decoded from the header.
        actual: String,
    },
    /// Declared ABI version is not `2`.
    #[error("invalid LBM02SC ABI version: expected {SC_ABI_VERSION}, got {actual}")]
    InvalidAbi {
        /// ABI version decoded from the header.
        actual: u16,
    },
    /// Framed section table is malformed or out of bounds.
    #[error("malformed LBM02SC section framing")]
    MalformedSections,
}

/// One framed section from an `LBM02SC` container.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScSectionView {
    /// Numeric section code (`1..=8`).
    pub code: u32,
    /// Stable section name, or `UNKNOWN`.
    pub name: String,
    /// Declared payload byte length.
    pub length: u64,
}

/// Read-only header and section framing facts for an `LBM02SC` container.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScHeaderView {
    /// Declared format version string.
    pub version: String,
    /// Declared ABI version.
    pub abi_version: u16,
    /// Framed sections in canonical order.
    pub sections: Vec<ScSectionView>,
}

/// Classify a container by its leading magic bytes without decoding further.
pub fn classify_sc_magic(bytes: &[u8]) -> ContainerFormat {
    if bytes.starts_with(SC_MAGIC) {
        ContainerFormat::Lbm02Sc
    } else if bytes.starts_with(LBM01_MAGIC) {
        ContainerFormat::Lbm01
    } else {
        ContainerFormat::Unknown
    }
}

/// Stable name of a canonical `LBM02SC` section code.
pub fn sc_section_name(code: u32) -> &'static str {
    match code {
        1 => "HEADER",
        2 => "TYPE_TABLE",
        3 => "CONSTANT_POOL",
        4 => "FUNCTIONS",
        5 => "SEMANTIC_CONTRACT",
        6 => "BUDGET",
        7 => "EFFECTS",
        8 => "EVIDENCE_BINDING",
        _ => "UNKNOWN",
    }
}

fn read_u16(bytes: &[u8], offset: usize) -> Option<u16> {
    let raw = bytes.get(offset..offset.checked_add(2)?)?;
    Some(u16::from_le_bytes([raw[0], raw[1]]))
}

fn read_u32(bytes: &[u8], offset: usize) -> Option<u32> {
    let raw = bytes.get(offset..offset.checked_add(4)?)?;
    Some(u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]))
}

fn read_u64(bytes: &[u8], offset: usize) -> Option<u64> {
    let raw = bytes.get(offset..offset.checked_add(8)?)?;
    let mut buf = [0u8; 8];
    buf.copy_from_slice(raw);
    Some(u64::from_le_bytes(buf))
}

/// Decode the `LBM02SC` header and section framing without version enforcement
/// on section bodies. Rejects malformed magic, version, ABI or framing.
pub fn sc_header_view(bytes: &[u8]) -> Result<ScHeaderView, ScCompatError> {
    if classify_sc_magic(bytes) != ContainerFormat::Lbm02Sc {
        return Err(ScCompatError::UnknownFormat);
    }
    if bytes.len() < 9 {
        return Err(ScCompatError::Truncated {
            needed: 9,
            available: bytes.len(),
        });
    }
    let version_len = usize::from(bytes[8]);
    let version_end = 9usize
        .checked_add(version_len)
        .ok_or(ScCompatError::MalformedSections)?;
    let version =
        std::str::from_utf8(bytes.get(9..version_end).ok_or(ScCompatError::Truncated {
            needed: version_end,
            available: bytes.len(),
        })?)
        .map_err(|_| ScCompatError::InvalidVersion {
            actual: "<invalid utf8>".to_string(),
        })?
        .to_string();
    if version != SC_FORMAT_VERSION {
        return Err(ScCompatError::InvalidVersion { actual: version });
    }
    let abi_offset = version_end;
    let abi_version = read_u16(bytes, abi_offset).ok_or(ScCompatError::Truncated {
        needed: abi_offset + 2,
        available: bytes.len(),
    })?;
    if abi_version != SC_ABI_VERSION {
        return Err(ScCompatError::InvalidAbi {
            actual: abi_version,
        });
    }
    let mut cursor = abi_offset
        .checked_add(2)
        .ok_or(ScCompatError::MalformedSections)?;
    let mut sections = Vec::new();
    while cursor < bytes.len() {
        let code = read_u32(bytes, cursor).ok_or(ScCompatError::MalformedSections)?;
        let length = read_u64(
            bytes,
            cursor
                .checked_add(4)
                .ok_or(ScCompatError::MalformedSections)?,
        )
        .ok_or(ScCompatError::MalformedSections)?;
        let body_start = cursor
            .checked_add(12)
            .ok_or(ScCompatError::MalformedSections)?;
        let body_len = usize::try_from(length).map_err(|_| ScCompatError::MalformedSections)?;
        let body_end = body_start
            .checked_add(body_len)
            .ok_or(ScCompatError::MalformedSections)?;
        if body_end > bytes.len() {
            return Err(ScCompatError::MalformedSections);
        }
        sections.push(ScSectionView {
            code,
            name: sc_section_name(code).to_string(),
            length,
        });
        cursor = body_end;
    }
    Ok(ScHeaderView {
        version,
        abi_version,
        sections,
    })
}

/// Decide ABI negotiation between a module format and a reader format.
///
/// Cross-ABI combinations are always rejected; no automatic translation from
/// `LBM0` to `LBM02SC` or from `LBM02SC` to `LBM0` is permitted.
pub fn negotiate_abi(module: ContainerFormat, reader: ContainerFormat) -> AbiNegotiation {
    if module == ContainerFormat::Unknown || reader == ContainerFormat::Unknown {
        AbiNegotiation::UnknownFormat
    } else if module == reader {
        AbiNegotiation::SameAbi
    } else {
        AbiNegotiation::CrossAbiRejected
    }
}

/// Negotiate a module's ABI against a reader, rejecting cross-ABI inputs.
///
/// For an `LBM02SC` module, validates the header and section framing before
/// returning [`ContainerFormat::Lbm02Sc`]. For an `LBM0` module being read by
/// an 0.1 reader, returns [`ContainerFormat::Lbm01`] without reimplementing
/// the frozen 0.1 parser.
pub fn negotiate_sc_abi(
    module_bytes: &[u8],
    reader: ContainerFormat,
) -> Result<ContainerFormat, ScCompatError> {
    let module = classify_sc_magic(module_bytes);
    let negotiation = negotiate_abi(module, reader);
    match negotiation {
        AbiNegotiation::SameAbi => {
            if module == ContainerFormat::Lbm02Sc {
                let _ = sc_header_view(module_bytes)?;
            }
            Ok(module)
        }
        AbiNegotiation::CrossAbiRejected => Err(ScCompatError::CrossAbi {
            from: module,
            to: reader,
        }),
        AbiNegotiation::UnknownFormat => Err(ScCompatError::UnknownFormat),
    }
}

/// True only when a module and reader share the same known ABI.
pub fn cross_abi_conversion_allowed(from: ContainerFormat, to: ContainerFormat) -> bool {
    negotiate_abi(from, to) == AbiNegotiation::SameAbi
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sc_section(code: u32, payload: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&code.to_le_bytes());
        out.extend_from_slice(&(payload.len() as u64).to_le_bytes());
        out.extend_from_slice(payload);
        out
    }

    fn synthetic_sc() -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(SC_MAGIC);
        out.push(u8::try_from(SC_FORMAT_VERSION.len()).expect("short version"));
        out.extend_from_slice(SC_FORMAT_VERSION.as_bytes());
        out.extend_from_slice(&SC_ABI_VERSION.to_le_bytes());
        for code in 1..=8 {
            out.extend_from_slice(&sc_section(code, b"x"));
        }
        out
    }

    #[test]
    fn classify_magic_distinguishes_01_02_and_unknown() {
        assert_eq!(
            classify_sc_magic(b"LBM02SC\0rest"),
            ContainerFormat::Lbm02Sc
        );
        assert_eq!(classify_sc_magic(b"LBM0\0\0\0\0"), ContainerFormat::Lbm01);
        assert_eq!(classify_sc_magic(b"LBM0"), ContainerFormat::Lbm01);
        assert_eq!(classify_sc_magic(b"NOPE"), ContainerFormat::Unknown);
        assert_eq!(classify_sc_magic(b""), ContainerFormat::Unknown);
        assert_eq!(
            ContainerFormat::Lbm01.abi_version(),
            Some(LBM01_ABI_VERSION)
        );
        assert_eq!(ContainerFormat::Lbm02Sc.abi_version(), Some(SC_ABI_VERSION));
        assert_eq!(ContainerFormat::Unknown.abi_version(), None);
        assert_eq!(ContainerFormat::Lbm02Sc.as_str(), "lbm02sc");
    }

    #[test]
    fn sc_section_names_cover_all_canonical_codes() {
        let expected = [
            "HEADER",
            "TYPE_TABLE",
            "CONSTANT_POOL",
            "FUNCTIONS",
            "SEMANTIC_CONTRACT",
            "BUDGET",
            "EFFECTS",
            "EVIDENCE_BINDING",
        ];
        for (index, name) in expected.iter().enumerate() {
            assert_eq!(sc_section_name(index as u32 + 1), *name);
        }
        assert_eq!(sc_section_name(0), "UNKNOWN");
        assert_eq!(sc_section_name(9), "UNKNOWN");
    }

    #[test]
    fn header_view_decodes_valid_and_rejects_malformed() {
        let bytes = synthetic_sc();
        let view = sc_header_view(&bytes).expect("valid SC header");
        assert_eq!(view.version, SC_FORMAT_VERSION);
        assert_eq!(view.abi_version, SC_ABI_VERSION);
        assert_eq!(view.sections.len(), 8);
        assert_eq!(view.sections[4].name, "SEMANTIC_CONTRACT");
        assert_eq!(view.sections[7].name, "EVIDENCE_BINDING");

        assert_eq!(
            sc_header_view(b"LBM0\0\0\0\0"),
            Err(ScCompatError::UnknownFormat)
        );
        assert_eq!(
            sc_header_view(b"LBM02SC\0"),
            Err(ScCompatError::Truncated {
                needed: 9,
                available: 8
            })
        );
        let mut bad_version = bytes.clone();
        bad_version[11] = b'3';
        assert!(matches!(
            sc_header_view(&bad_version),
            Err(ScCompatError::InvalidVersion { .. })
        ));
        let mut bad_abi = bytes.clone();
        bad_abi[14..16].copy_from_slice(&1u16.to_le_bytes());
        assert_eq!(
            sc_header_view(&bad_abi),
            Err(ScCompatError::InvalidAbi { actual: 1 })
        );
        let mut truncated = bytes.clone();
        truncated.pop();
        assert_eq!(
            sc_header_view(&truncated),
            Err(ScCompatError::MalformedSections)
        );
    }

    #[test]
    fn cross_abi_conversion_is_rejected_in_both_directions() {
        assert_eq!(
            negotiate_abi(ContainerFormat::Lbm01, ContainerFormat::Lbm02Sc),
            AbiNegotiation::CrossAbiRejected
        );
        assert_eq!(
            negotiate_abi(ContainerFormat::Lbm02Sc, ContainerFormat::Lbm01),
            AbiNegotiation::CrossAbiRejected
        );
        assert_eq!(
            negotiate_abi(ContainerFormat::Lbm01, ContainerFormat::Lbm01),
            AbiNegotiation::SameAbi
        );
        assert_eq!(
            negotiate_abi(ContainerFormat::Lbm02Sc, ContainerFormat::Lbm02Sc),
            AbiNegotiation::SameAbi
        );
        assert_eq!(
            negotiate_abi(ContainerFormat::Unknown, ContainerFormat::Lbm01),
            AbiNegotiation::UnknownFormat
        );
        assert!(!cross_abi_conversion_allowed(
            ContainerFormat::Lbm01,
            ContainerFormat::Lbm02Sc
        ));
        assert!(!cross_abi_conversion_allowed(
            ContainerFormat::Lbm02Sc,
            ContainerFormat::Lbm01
        ));
        assert!(cross_abi_conversion_allowed(
            ContainerFormat::Lbm02Sc,
            ContainerFormat::Lbm02Sc
        ));
    }

    #[test]
    fn negotiate_sc_abi_fails_closed_on_cross_abi_and_unknown_magic() {
        let sc = synthetic_sc();
        let lbm01 = crate::synthetic_clean_module();
        assert_eq!(
            negotiate_sc_abi(&sc, ContainerFormat::Lbm02Sc),
            Ok(ContainerFormat::Lbm02Sc)
        );
        assert_eq!(
            negotiate_sc_abi(&lbm01, ContainerFormat::Lbm01),
            Ok(ContainerFormat::Lbm01)
        );
        assert_eq!(
            negotiate_sc_abi(&lbm01, ContainerFormat::Lbm02Sc),
            Err(ScCompatError::CrossAbi {
                from: ContainerFormat::Lbm01,
                to: ContainerFormat::Lbm02Sc,
            })
        );
        assert_eq!(
            negotiate_sc_abi(&sc, ContainerFormat::Lbm01),
            Err(ScCompatError::CrossAbi {
                from: ContainerFormat::Lbm02Sc,
                to: ContainerFormat::Lbm01,
            })
        );
        assert_eq!(
            negotiate_sc_abi(b"NOPE", ContainerFormat::Lbm01),
            Err(ScCompatError::UnknownFormat)
        );
    }

    #[test]
    fn negotiation_names_are_stable() {
        assert_eq!(AbiNegotiation::SameAbi.as_str(), "same_abi");
        assert_eq!(
            AbiNegotiation::CrossAbiRejected.as_str(),
            "cross_abi_rejected"
        );
        assert_eq!(AbiNegotiation::UnknownFormat.as_str(), "unknown_format");
    }
}
