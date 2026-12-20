//! Offline release-integrity verification for LBM 0.1.
//!
//! `docs/RELEASE.md` documents a keyless Sigstore release: archives, a
//! CycloneDX SBOM and a `SHA256SUMS` file, each signed with a `.bundle`, plus
//! build-provenance attestations. That document lists manual verification
//! commands but has no automated, testable integrity chain. This crate closes
//! that gap by verifying, **offline**, the parts that can be verified without
//! network access:
//!
//! 1. `SHA256SUMS` is strictly parsed (no path traversal, duplicates or extra
//!    entries) and every listed file's SHA-256 is recomputed;
//! 2. the CycloneDX SBOM is structurally validated (schema, unique refs, all
//!    dependency refs resolvable);
//! 3. every signed file has a Sigstore bundle whose `messageSignature` digest
//!    is bound to that exact file's bytes.
//!
//! A deterministic campaign builds a synthetic release and applies tampering
//! at each link, asserting fail-closed rejection with a specific diagnostic.
//!
//! **Scope boundary:** this is *offline structural verification*. It does not
//! verify the Sigstore certificate chain, the transparency-log entry or the
//! OIDC identity. Running `cosign verify-blob` and `gh attestation verify` is
//! still required before trusting a real release.

#![forbid(unsafe_code)]
#![deny(missing_docs)]

use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;

/// Report schema identifier.
pub const REPORT_SCHEMA: &str = "lbm-release-proof/1";
/// Name of the CycloneDX SBOM shipped in a release.
pub const SBOM_FILE: &str = "sbom.cdx.json";
/// Name of the checksum manifest shipped in a release.
pub const CHECKSUMS_FILE: &str = "SHA256SUMS";

static CAMPAIGN_SEQ: AtomicU64 = AtomicU64::new(0);

type Mutation = Box<dyn Fn(&Path, &ExpectedRelease) -> Result<(), ProofError>>;

/// Errors raised while setting up or verifying a release.
#[derive(Debug, Error)]
pub enum ProofError {
    /// A filesystem operation failed.
    #[error("filesystem error at {path}: {source}")]
    File {
        /// Affected path.
        path: PathBuf,
        /// Underlying error.
        source: std::io::Error,
    },
    /// A generated document could not be serialized.
    #[error("serialization failed: {0}")]
    Serialization(String),
}

/// Stable diagnostic codes emitted by the verifier.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DiagnosticCode {
    /// An expected release file is absent.
    MissingFile,
    /// A checksum line is malformed.
    ChecksumFormat,
    /// A checksum entry names a path outside the release directory.
    ChecksumPathTraversal,
    /// A checksum entry appears more than once.
    ChecksumDuplicate,
    /// A checksum entry names a file that is not part of the release.
    ChecksumExtra,
    /// An expected signed file has no checksum entry.
    ChecksumMissingEntry,
    /// A file's SHA-256 differs from its checksum entry.
    ChecksumMismatch,
    /// The SBOM is not valid JSON.
    SbomInvalidJson,
    /// The SBOM has the wrong `bomFormat` or `specVersion`.
    SbomSchema,
    /// Two SBOM components share a `bom-ref`.
    SbomDuplicateRef,
    /// A dependency references an unknown component.
    SbomDanglingRef,
    /// A component misses a required field.
    SbomComponentField,
    /// A signed file has no `.bundle`.
    BundleMissing,
    /// A bundle is not valid JSON.
    BundleInvalidJson,
    /// A bundle misses a required Sigstore field.
    BundleSchema,
    /// A bundle declares an unexpected media type.
    BundleMediaType,
    /// The bundle digest is not bound to the signed file's bytes.
    BundleDigestMismatch,
}

impl DiagnosticCode {
    /// Stable snake_case name, used in reports and assertions.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::MissingFile => "missing_file",
            Self::ChecksumFormat => "checksum_format",
            Self::ChecksumPathTraversal => "checksum_path_traversal",
            Self::ChecksumDuplicate => "checksum_duplicate",
            Self::ChecksumExtra => "checksum_extra",
            Self::ChecksumMissingEntry => "checksum_missing_entry",
            Self::ChecksumMismatch => "checksum_mismatch",
            Self::SbomInvalidJson => "sbom_invalid_json",
            Self::SbomSchema => "sbom_schema",
            Self::SbomDuplicateRef => "sbom_duplicate_ref",
            Self::SbomDanglingRef => "sbom_dangling_ref",
            Self::SbomComponentField => "sbom_component_field",
            Self::BundleMissing => "bundle_missing",
            Self::BundleInvalidJson => "bundle_invalid_json",
            Self::BundleSchema => "bundle_schema",
            Self::BundleMediaType => "bundle_media_type",
            Self::BundleDigestMismatch => "bundle_digest_mismatch",
        }
    }
}

/// One integrity failure.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Diagnostic {
    /// Stable code for the failure.
    pub code: DiagnosticCode,
    /// Release-relative file the failure was found in.
    pub path: String,
    /// Human-readable detail.
    pub detail: String,
}

/// Result of verifying one release directory.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct VerificationResult {
    /// Files that make up the expected signed set.
    pub expected_files: Vec<String>,
    /// All integrity failures found; empty means accepted.
    pub diagnostics: Vec<Diagnostic>,
    /// Whether the offline integrity chain is intact.
    pub accepted: bool,
}

/// Description of the release expected at a given tag.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExpectedRelease {
    /// Release tag, for example `v0.1.1`.
    pub tag: String,
    /// Archive file names, as produced by the release workflow.
    pub archives: Vec<String>,
}

impl ExpectedRelease {
    /// All files that the release workflow signs.
    pub fn signed_files(&self) -> Vec<String> {
        let mut files = self.archives.clone();
        files.push(SBOM_FILE.to_string());
        files.push(CHECKSUMS_FILE.to_string());
        files.sort();
        files
    }
}

/// Verify a release directory against an expected file set.
///
/// All checks run even after a failure so the report shows every broken link;
/// only filesystem errors abort verification.
pub fn verify_release(
    dir: &Path,
    expected: &ExpectedRelease,
) -> Result<VerificationResult, ProofError> {
    let mut diagnostics = Vec::new();
    let signed = expected.signed_files();
    let expected_set: HashSet<&str> = signed.iter().map(String::as_str).collect();

    for name in &signed {
        if !dir.join(name).is_file() {
            diagnostics.push(Diagnostic {
                code: DiagnosticCode::MissingFile,
                path: name.clone(),
                detail: "expected release file is absent".to_string(),
            });
        }
    }

    let mut checksums: Vec<(String, String)> = Vec::new();
    let checksums_path = dir.join(CHECKSUMS_FILE);
    if checksums_path.is_file() {
        let text = fs::read_to_string(&checksums_path).map_err(|source| ProofError::File {
            path: checksums_path.clone(),
            source,
        })?;
        parse_checksums(&text, &mut diagnostics);
        checksums = text.lines().filter_map(parse_checksum_line).collect();

        let mut seen = HashSet::new();
        for (_digest, name) in &checksums {
            if !seen.insert(name.as_str()) {
                diagnostics.push(Diagnostic {
                    code: DiagnosticCode::ChecksumDuplicate,
                    path: name.clone(),
                    detail: "duplicate entry in SHA256SUMS".to_string(),
                });
            }
            if !expected_set.contains(name.as_str()) {
                diagnostics.push(Diagnostic {
                    code: DiagnosticCode::ChecksumExtra,
                    path: name.clone(),
                    detail: "checksum entry is not an expected signed file".to_string(),
                });
            }
        }
        for name in &signed {
            if name != CHECKSUMS_FILE && !seen.contains(name.as_str()) {
                diagnostics.push(Diagnostic {
                    code: DiagnosticCode::ChecksumMissingEntry,
                    path: name.clone(),
                    detail: "expected signed file has no checksum entry".to_string(),
                });
            }
        }
    }

    for (digest, name) in &checksums {
        let path = dir.join(name);
        if !path.is_file() {
            continue;
        }
        let actual = sha256_file(&path)?;
        if actual != *digest {
            diagnostics.push(Diagnostic {
                code: DiagnosticCode::ChecksumMismatch,
                path: name.clone(),
                detail: format!("expected {digest}, computed {actual}"),
            });
        }
    }

    let sbom_path = dir.join(SBOM_FILE);
    if sbom_path.is_file() {
        validate_sbom(&sbom_path, &mut diagnostics)?;
    }

    for name in &signed {
        let path = dir.join(name);
        if !path.is_file() {
            continue;
        }
        let bundle_path = dir.join(format!("{name}.bundle"));
        if !bundle_path.is_file() {
            diagnostics.push(Diagnostic {
                code: DiagnosticCode::BundleMissing,
                path: format!("{name}.bundle"),
                detail: "signed file has no Sigstore bundle".to_string(),
            });
            continue;
        }
        validate_bundle(&bundle_path, &path, name, &mut diagnostics)?;
    }

    let accepted = diagnostics.is_empty();
    Ok(VerificationResult {
        expected_files: signed,
        diagnostics,
        accepted,
    })
}

fn parse_checksum_line(line: &str) -> Option<(String, String)> {
    let space = line.find(' ')?;
    let digest = &line[..space];
    if digest.len() != 64 || !digest.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let rest = line[space + 1..].trim_start_matches([' ', '*']);
    if rest.is_empty() {
        return None;
    }
    Some((digest.to_ascii_lowercase(), rest.to_string()))
}

fn parse_checksums(text: &str, diagnostics: &mut Vec<Diagnostic>) {
    for (index, line) in text.lines().enumerate() {
        if line.is_empty() {
            continue;
        }
        let Some(space) = line.find(' ') else {
            diagnostics.push(Diagnostic {
                code: DiagnosticCode::ChecksumFormat,
                path: CHECKSUMS_FILE.to_string(),
                detail: format!("line {} has no hash/name separator", index + 1),
            });
            continue;
        };
        let digest = &line[..space];
        if digest.len() != 64 || !digest.bytes().all(|b| b.is_ascii_hexdigit()) {
            diagnostics.push(Diagnostic {
                code: DiagnosticCode::ChecksumFormat,
                path: CHECKSUMS_FILE.to_string(),
                detail: format!("line {} has a malformed SHA-256", index + 1),
            });
        }
        let name = line[space + 1..].trim_start_matches([' ', '*']);
        if name.is_empty() || name.contains('/') || name.contains('\\') || name == ".." {
            diagnostics.push(Diagnostic {
                code: DiagnosticCode::ChecksumPathTraversal,
                path: CHECKSUMS_FILE.to_string(),
                detail: format!("line {} names an unsafe path", index + 1),
            });
        }
    }
}

fn validate_sbom(path: &Path, diagnostics: &mut Vec<Diagnostic>) -> Result<(), ProofError> {
    let text = fs::read_to_string(path).map_err(|source| ProofError::File {
        path: path.to_path_buf(),
        source,
    })?;
    let bom: serde_json::Value = match serde_json::from_str(&text) {
        Ok(value) => value,
        Err(error) => {
            diagnostics.push(Diagnostic {
                code: DiagnosticCode::SbomInvalidJson,
                path: SBOM_FILE.to_string(),
                detail: error.to_string(),
            });
            return Ok(());
        }
    };
    if bom.get("bomFormat").and_then(|v| v.as_str()) != Some("CycloneDX")
        || bom.get("specVersion").and_then(|v| v.as_str()) != Some("1.5")
    {
        diagnostics.push(Diagnostic {
            code: DiagnosticCode::SbomSchema,
            path: SBOM_FILE.to_string(),
            detail: "expected CycloneDX 1.5".to_string(),
        });
    }

    let root_ref = bom
        .get("metadata")
        .and_then(|v| v.get("component"))
        .and_then(|v| v.get("bom-ref"))
        .and_then(|v| v.as_str());
    if root_ref.is_none() {
        diagnostics.push(Diagnostic {
            code: DiagnosticCode::SbomComponentField,
            path: SBOM_FILE.to_string(),
            detail: "metadata.component.bom-ref is missing".to_string(),
        });
    }

    let mut refs: HashSet<String> = HashSet::new();
    let components = bom.get("components").and_then(|v| v.as_array());
    if let Some(components) = components {
        for component in components {
            let Some(reference) = component.get("bom-ref").and_then(|v| v.as_str()) else {
                diagnostics.push(Diagnostic {
                    code: DiagnosticCode::SbomComponentField,
                    path: SBOM_FILE.to_string(),
                    detail: "component has no bom-ref".to_string(),
                });
                continue;
            };
            if !refs.insert(reference.to_string()) {
                diagnostics.push(Diagnostic {
                    code: DiagnosticCode::SbomDuplicateRef,
                    path: SBOM_FILE.to_string(),
                    detail: format!("duplicate component ref {reference}"),
                });
            }
            for field in ["name", "version", "purl"] {
                if component
                    .get(field)
                    .and_then(|v| v.as_str())
                    .unwrap_or_default()
                    .is_empty()
                {
                    diagnostics.push(Diagnostic {
                        code: DiagnosticCode::SbomComponentField,
                        path: SBOM_FILE.to_string(),
                        detail: format!("component {reference} misses {field}"),
                    });
                }
            }
        }
    }
    if let Some(root_ref) = root_ref {
        refs.insert(root_ref.to_string());
    }
    if let Some(dependencies) = bom.get("dependencies").and_then(|v| v.as_array()) {
        for dependency in dependencies {
            let reference = dependency.get("ref").and_then(|v| v.as_str()).unwrap_or("");
            if !refs.contains(reference) {
                diagnostics.push(Diagnostic {
                    code: DiagnosticCode::SbomDanglingRef,
                    path: SBOM_FILE.to_string(),
                    detail: format!("dependency source {reference} is unknown"),
                });
            }
            if let Some(targets) = dependency.get("dependsOn").and_then(|v| v.as_array()) {
                for target in targets {
                    let target = target.as_str().unwrap_or("");
                    if !refs.contains(target) {
                        diagnostics.push(Diagnostic {
                            code: DiagnosticCode::SbomDanglingRef,
                            path: SBOM_FILE.to_string(),
                            detail: format!("dependency {reference} points at unknown {target}"),
                        });
                    }
                }
            }
        }
    }
    Ok(())
}

fn validate_bundle(
    bundle_path: &Path,
    artifact_path: &Path,
    artifact_name: &str,
    diagnostics: &mut Vec<Diagnostic>,
) -> Result<(), ProofError> {
    let label = format!("{artifact_name}.bundle");
    let text = fs::read_to_string(bundle_path).map_err(|source| ProofError::File {
        path: bundle_path.to_path_buf(),
        source,
    })?;
    let bundle: serde_json::Value = match serde_json::from_str(&text) {
        Ok(value) => value,
        Err(error) => {
            diagnostics.push(Diagnostic {
                code: DiagnosticCode::BundleInvalidJson,
                path: label,
                detail: error.to_string(),
            });
            return Ok(());
        }
    };
    let media_type = bundle
        .get("mediaType")
        .and_then(|v| v.as_str())
        .unwrap_or("");
    if !media_type.contains("sigstore.bundle") {
        diagnostics.push(Diagnostic {
            code: DiagnosticCode::BundleMediaType,
            path: label.clone(),
            detail: format!("unexpected media type {media_type:?}"),
        });
    }
    let material = bundle.get("verificationMaterial");
    let signature = bundle
        .get("messageSignature")
        .and_then(|v| v.get("messageDigest"));
    let algorithm = signature
        .and_then(|v| v.get("algorithm"))
        .and_then(|v| v.as_str());
    let digest = signature
        .and_then(|v| v.get("digest"))
        .and_then(|v| v.as_str());
    let (Some(material), Some(signature)) = (material, signature) else {
        diagnostics.push(Diagnostic {
            code: DiagnosticCode::BundleSchema,
            path: label,
            detail: "verificationMaterial or messageSignature is missing".to_string(),
        });
        return Ok(());
    };
    if !material.is_object() || signature.get("digest").is_none() {
        diagnostics.push(Diagnostic {
            code: DiagnosticCode::BundleSchema,
            path: label.clone(),
            detail: "malformed verificationMaterial or messageSignature".to_string(),
        });
    }
    if algorithm != Some("SHA2_256") {
        diagnostics.push(Diagnostic {
            code: DiagnosticCode::BundleSchema,
            path: label.clone(),
            detail: format!("unexpected digest algorithm {algorithm:?}"),
        });
    }
    let Some(digest) = digest else {
        return Ok(());
    };
    let Some(decoded) = b64_decode(digest) else {
        diagnostics.push(Diagnostic {
            code: DiagnosticCode::BundleSchema,
            path: label.clone(),
            detail: "messageDigest.digest is not valid base64".to_string(),
        });
        return Ok(());
    };
    let actual = sha256_file(artifact_path)?;
    let actual_bytes = hex_to_bytes(&actual).unwrap_or_default();
    if decoded != actual_bytes {
        diagnostics.push(Diagnostic {
            code: DiagnosticCode::BundleDigestMismatch,
            path: label,
            detail: format!("bundle digest is not bound to {artifact_name}"),
        });
    }
    Ok(())
}

fn sha256_file(path: &Path) -> Result<String, ProofError> {
    let bytes = fs::read(path).map_err(|source| ProofError::File {
        path: path.to_path_buf(),
        source,
    })?;
    Ok(hex_lower(&Sha256::digest(&bytes)))
}

fn hex_lower(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(DIGITS[(byte >> 4) as usize] as char);
        out.push(DIGITS[(byte & 0x0f) as usize] as char);
    }
    out
}

fn b64_encode(data: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    let mut index = 0;
    while index + 3 <= data.len() {
        let value = ((data[index] as u32) << 16)
            | ((data[index + 1] as u32) << 8)
            | (data[index + 2] as u32);
        out.push(ALPHABET[((value >> 18) & 63) as usize] as char);
        out.push(ALPHABET[((value >> 12) & 63) as usize] as char);
        out.push(ALPHABET[((value >> 6) & 63) as usize] as char);
        out.push(ALPHABET[(value & 63) as usize] as char);
        index += 3;
    }
    let remainder = data.len() - index;
    if remainder == 1 {
        let value = (data[index] as u32) << 16;
        out.push(ALPHABET[((value >> 18) & 63) as usize] as char);
        out.push(ALPHABET[((value >> 12) & 63) as usize] as char);
        out.push_str("==");
    } else if remainder == 2 {
        let value = ((data[index] as u32) << 16) | ((data[index + 1] as u32) << 8);
        out.push(ALPHABET[((value >> 18) & 63) as usize] as char);
        out.push(ALPHABET[((value >> 12) & 63) as usize] as char);
        out.push(ALPHABET[((value >> 6) & 63) as usize] as char);
        out.push('=');
    }
    out
}

fn b64_decode(input: &str) -> Option<Vec<u8>> {
    fn value(byte: u8) -> Option<u32> {
        match byte {
            b'A'..=b'Z' => Some((byte - b'A') as u32),
            b'a'..=b'z' => Some((byte - b'a' + 26) as u32),
            b'0'..=b'9' => Some((byte - b'0' + 52) as u32),
            b'+' => Some(62),
            b'/' => Some(63),
            _ => None,
        }
    }
    let mut out = Vec::with_capacity(input.len() / 4 * 3);
    let mut accumulator = 0u32;
    let mut bits = 0u32;
    for byte in input.bytes() {
        if byte == b'=' {
            break;
        }
        accumulator = (accumulator << 6) | value(byte)?;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((accumulator >> bits) as u8);
            accumulator &= (1u32 << bits) - 1;
        }
    }
    Some(out)
}

/// Outcome of one release-integrity campaign case.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CampaignOutcome {
    /// Stable case identifier.
    pub id: String,
    /// What was changed from the clean release.
    pub mutation: String,
    /// Diagnostic code the case must produce.
    pub expected_code: String,
    /// Codes actually observed.
    pub observed_codes: Vec<String>,
    /// Whether the verifier accepted the release.
    pub accepted: bool,
    /// Whether the case behaved as expected.
    pub pass: bool,
}

/// Aggregate release-integrity campaign report.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CampaignReport {
    /// Report schema identifier.
    pub schema: String,
    /// Total number of cases, including the clean baseline.
    pub cases: usize,
    /// Whether the clean baseline was accepted.
    pub baseline_accepted: bool,
    /// Number of tampered releases that were rejected.
    pub rejected: usize,
    /// Whether every case behaved as expected.
    pub pass: bool,
    /// What the campaign checks and what it deliberately does not check.
    pub verification_scope: String,
    /// Per-case outcomes.
    pub outcomes: Vec<CampaignOutcome>,
}

/// Build a clean synthetic release and verify tampering at every integrity link.
pub fn run_campaign() -> Result<CampaignReport, ProofError> {
    let expected = ExpectedRelease {
        tag: "v0.1.1".to_string(),
        archives: vec![
            "lbm-v0.1.1-x86_64-unknown-linux-gnu.tar.gz".to_string(),
            "lbm-v0.1.1-x86_64-pc-windows-msvc.zip".to_string(),
        ],
    };

    let sequence = CAMPAIGN_SEQ.fetch_add(1, Ordering::Relaxed);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let root = std::env::temp_dir().join(format!("lbm-release-proof-{nanos}-{sequence}"));
    fs::create_dir_all(&root).map_err(|source| ProofError::File {
        path: root.clone(),
        source,
    })?;
    let base = root.join("clean");
    fs::create_dir_all(&base).map_err(|source| ProofError::File {
        path: base.clone(),
        source,
    })?;
    write_clean_release(&base, &expected)?;

    let baseline = verify_release(&base, &expected)?;
    let mut outcomes = Vec::new();
    outcomes.push(CampaignOutcome {
        id: "baseline-clean".to_string(),
        mutation: "none".to_string(),
        expected_code: "-".to_string(),
        observed_codes: baseline
            .diagnostics
            .iter()
            .map(|item| item.code.as_str().to_string())
            .collect(),
        accepted: baseline.accepted,
        pass: baseline.accepted,
    });

    let cases: Vec<(&str, &str, &str, Mutation)> = vec![
        (
            "archive-byte-flip",
            "flip one byte in a release archive",
            DiagnosticCode::ChecksumMismatch.as_str(),
            Box::new(|dir, expected| {
                let path = dir.join(&expected.archives[0]);
                let mut bytes = fs::read(&path).map_err(|source| ProofError::File {
                    path: path.clone(),
                    source,
                })?;
                bytes[0] ^= 0x01;
                fs::write(&path, bytes).map_err(|source| ProofError::File { path, source })
            }),
        ),
        (
            "checksum-hex-flip",
            "alter one checksum hex digit",
            DiagnosticCode::ChecksumMismatch.as_str(),
            Box::new(|dir, _| {
                rewrite_checksums(dir, |text| {
                    let mut chars: Vec<char> = text.chars().collect();
                    chars[0] = if chars[0] == 'a' { 'b' } else { 'a' };
                    chars.into_iter().collect()
                })
            }),
        ),
        (
            "checksum-missing-entry",
            "remove one checksum entry",
            DiagnosticCode::ChecksumMissingEntry.as_str(),
            Box::new(|dir, _| {
                rewrite_checksums(dir, |text| {
                    text.lines().skip(1).collect::<Vec<_>>().join("\n") + "\n"
                })
            }),
        ),
        (
            "checksum-path-traversal",
            "point a checksum entry outside the release dir",
            DiagnosticCode::ChecksumPathTraversal.as_str(),
            Box::new(|dir, _| {
                rewrite_checksums(dir, |text| text.replacen(SBOM_FILE, "../outside.json", 1))
            }),
        ),
        (
            "checksum-duplicate-entry",
            "duplicate a checksum entry",
            DiagnosticCode::ChecksumDuplicate.as_str(),
            Box::new(|dir, _| {
                rewrite_checksums(dir, |text| {
                    let first = text.lines().next().unwrap_or("").to_string();
                    format!("{text}{first}\n")
                })
            }),
        ),
        (
            "checksum-malformed-line",
            "write a malformed checksum line",
            DiagnosticCode::ChecksumFormat.as_str(),
            Box::new(|dir, _| rewrite_checksums(dir, |text| format!("not-a-checksum\n{text}"))),
        ),
        (
            "sbom-format-tamper",
            "change the SBOM spec version, then re-sign",
            DiagnosticCode::SbomSchema.as_str(),
            Box::new(|dir, expected| {
                let path = dir.join(SBOM_FILE);
                let text = fs::read_to_string(&path).map_err(|source| ProofError::File {
                    path: path.clone(),
                    source,
                })?;
                fs::write(&path, text.replace("\"1.5\"", "\"1.4\""))
                    .map_err(|source| ProofError::File { path, source })?;
                resign_release(dir, expected)
            }),
        ),
        (
            "sbom-dangling-ref",
            "reference an unknown component, then re-sign",
            DiagnosticCode::SbomDanglingRef.as_str(),
            Box::new(|dir, expected| {
                let path = dir.join(SBOM_FILE);
                let text = fs::read_to_string(&path).map_err(|source| ProofError::File {
                    path: path.clone(),
                    source,
                })?;
                let mut bom: serde_json::Value = serde_json::from_str(&text)
                    .map_err(|error| ProofError::Serialization(error.to_string()))?;
                if let Some(dependencies) =
                    bom.get_mut("dependencies").and_then(|v| v.as_array_mut())
                {
                    if let Some(root) = dependencies.iter_mut().find(|item| {
                        item.get("ref").and_then(|v| v.as_str()) == Some("lbm-workspace")
                    }) {
                        if let Some(targets) =
                            root.get_mut("dependsOn").and_then(|v| v.as_array_mut())
                        {
                            if let Some(first) = targets.first_mut() {
                                *first = serde_json::Value::String("pkg:cargo/ghost@9".to_string());
                            }
                        }
                    }
                }
                fs::write(
                    &path,
                    serde_json::to_string_pretty(&bom).unwrap_or_default(),
                )
                .map_err(|source| ProofError::File { path, source })?;
                resign_release(dir, expected)
            }),
        ),
        (
            "bundle-missing",
            "delete one signature bundle",
            DiagnosticCode::BundleMissing.as_str(),
            Box::new(|dir, expected| {
                let path = dir.join(format!("{}.bundle", expected.archives[1]));
                fs::remove_file(&path).map_err(|source| ProofError::File { path, source })
            }),
        ),
        (
            "bundle-digest-tamper",
            "change a bundle digest without touching the artifact",
            DiagnosticCode::BundleDigestMismatch.as_str(),
            Box::new(|dir, expected| {
                let path = dir.join(format!("{}.bundle", expected.archives[0]));
                let text = fs::read_to_string(&path).map_err(|source| ProofError::File {
                    path: path.clone(),
                    source,
                })?;
                let mut value: serde_json::Value = serde_json::from_str(&text)
                    .map_err(|e| ProofError::Serialization(e.to_string()))?;
                if let Some(digest) = value
                    .get_mut("messageSignature")
                    .and_then(|v| v.get_mut("messageDigest"))
                    .and_then(|v| v.get_mut("digest"))
                {
                    *digest = serde_json::Value::String(b64_encode(&[0u8; 32]));
                }
                fs::write(
                    &path,
                    serde_json::to_string_pretty(&value).unwrap_or_default(),
                )
                .map_err(|source| ProofError::File { path, source })
            }),
        ),
        (
            "bundle-invalid-json",
            "replace a bundle with invalid JSON",
            DiagnosticCode::BundleInvalidJson.as_str(),
            Box::new(|dir, _expected| {
                let path = dir.join(format!("{SBOM_FILE}.bundle"));
                fs::write(&path, "{not json").map_err(|source| ProofError::File { path, source })
            }),
        ),
        (
            "bundle-schema-tamper",
            "remove the messageSignature from a bundle",
            DiagnosticCode::BundleSchema.as_str(),
            Box::new(|dir, expected| {
                let path = dir.join(format!("{}.bundle", expected.archives[0]));
                let text = fs::read_to_string(&path).map_err(|source| ProofError::File {
                    path: path.clone(),
                    source,
                })?;
                let mut value: serde_json::Value = serde_json::from_str(&text)
                    .map_err(|e| ProofError::Serialization(e.to_string()))?;
                value
                    .as_object_mut()
                    .map(|object| object.remove("messageSignature"));
                fs::write(
                    &path,
                    serde_json::to_string_pretty(&value).unwrap_or_default(),
                )
                .map_err(|source| ProofError::File { path, source })
            }),
        ),
        (
            "signed-file-missing",
            "delete a signed archive entirely",
            DiagnosticCode::MissingFile.as_str(),
            Box::new(|dir, expected| {
                let path = dir.join(&expected.archives[0]);
                fs::remove_file(&path).map_err(|source| ProofError::File { path, source })
            }),
        ),
    ];

    for (id, mutation, expected_code, apply) in cases {
        let case_dir = root.join(id);
        copy_dir(&base, &case_dir)?;
        apply(&case_dir, &expected)?;
        let result = verify_release(&case_dir, &expected)?;
        let observed: Vec<String> = result
            .diagnostics
            .iter()
            .map(|item| item.code.as_str().to_string())
            .collect();
        let pass = !result.accepted && observed.iter().any(|code| code == expected_code);
        outcomes.push(CampaignOutcome {
            id: id.to_string(),
            mutation: mutation.to_string(),
            expected_code: expected_code.to_string(),
            observed_codes: observed,
            accepted: result.accepted,
            pass,
        });
    }

    let rejected = outcomes.iter().filter(|item| !item.accepted).count();
    let pass = outcomes.iter().all(|item| item.pass);
    let _ = fs::remove_dir_all(&root);

    Ok(CampaignReport {
        schema: REPORT_SCHEMA.to_string(),
        cases: outcomes.len(),
        baseline_accepted: baseline.accepted,
        rejected,
        pass,
        verification_scope: "Offline integrity only: checksum chain, SBOM structure and \
             bundle-to-artifact digest binding. This does not verify the Sigstore \
             certificate chain, transparency-log entry or OIDC identity; cosign \
             verify-blob and gh attestation verify remain required for trust."
            .to_string(),
        outcomes,
    })
}

fn rewrite_checksums(
    dir: &Path,
    transform: impl FnOnce(String) -> String,
) -> Result<(), ProofError> {
    let path = dir.join(CHECKSUMS_FILE);
    let text = fs::read_to_string(&path).map_err(|source| ProofError::File {
        path: path.clone(),
        source,
    })?;
    fs::write(&path, transform(text)).map_err(|source| ProofError::File { path, source })
}

fn copy_dir(from: &Path, to: &Path) -> Result<(), ProofError> {
    fs::create_dir_all(to).map_err(|source| ProofError::File {
        path: to.to_path_buf(),
        source,
    })?;
    for entry in fs::read_dir(from).map_err(|source| ProofError::File {
        path: from.to_path_buf(),
        source,
    })? {
        let entry = entry.map_err(|source| ProofError::File {
            path: from.to_path_buf(),
            source,
        })?;
        let target = to.join(entry.file_name());
        fs::copy(entry.path(), &target).map_err(|source| ProofError::File {
            path: target,
            source,
        })?;
    }
    Ok(())
}

fn write_clean_release(dir: &Path, expected: &ExpectedRelease) -> Result<(), ProofError> {
    for (index, archive) in expected.archives.iter().enumerate() {
        let path = dir.join(archive);
        fs::write(&path, format!("synthetic-lbm-archive-{index}\n"))
            .map_err(|source| ProofError::File { path, source })?;
    }
    let bom = serde_json::json!({
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "serialNumber": "urn:uuid:00000000-0000-5000-8000-000000000001",
        "version": 1,
        "metadata": {
            "component": {
                "type": "application",
                "bom-ref": "lbm-workspace",
                "name": "lbm-workspace",
                "version": "0.1.0"
            }
        },
        "components": [
            {
                "type": "library",
                "bom-ref": "pkg:cargo/serde@1",
                "name": "serde",
                "version": "1",
                "purl": "pkg:cargo/serde@1"
            }
        ],
        "dependencies": [
            {"ref": "lbm-workspace", "dependsOn": ["pkg:cargo/serde@1"]},
            {"ref": "pkg:cargo/serde@1", "dependsOn": []}
        ]
    });
    let path = dir.join(SBOM_FILE);
    fs::write(
        &path,
        serde_json::to_string_pretty(&bom).unwrap_or_default(),
    )
    .map_err(|source| ProofError::File { path, source })?;
    resign_release(dir, expected)
}

fn resign_release(dir: &Path, expected: &ExpectedRelease) -> Result<(), ProofError> {
    let mut signed = expected.archives.clone();
    signed.push(SBOM_FILE.to_string());
    signed.sort();
    let mut lines = Vec::new();
    for name in &signed {
        let path = dir.join(name);
        let digest = sha256_file(&path)?;
        lines.push(format!("{digest}  {name}"));
        write_bundle(dir, name, &path)?;
    }
    let checksums_path = dir.join(CHECKSUMS_FILE);
    fs::write(&checksums_path, format!("{}\n", lines.join("\n"))).map_err(|source| {
        ProofError::File {
            path: checksums_path.clone(),
            source,
        }
    })?;
    write_bundle(dir, CHECKSUMS_FILE, &checksums_path)
}

fn write_bundle(dir: &Path, name: &str, artifact: &Path) -> Result<(), ProofError> {
    let digest = sha256_file(artifact)?;
    let bytes = hex_to_bytes(&digest).unwrap_or_default();
    let bundle = serde_json::json!({
        "mediaType": "application/vnd.dev.sigstore.bundle+json;version=0.1",
        "verificationMaterial": {
            "x509CertificateChain": {"certificates": [{"rawBytes": b64_encode(b"synthetic-cert")}]},
            "tlogEntries": [{"logIndex": "1"}]
        },
        "messageSignature": {
            "messageDigest": {
                "algorithm": "SHA2_256",
                "digest": b64_encode(&bytes)
            },
            "signature": b64_encode(b"synthetic-signature")
        }
    });
    let path = dir.join(format!("{name}.bundle"));
    fs::write(
        &path,
        serde_json::to_string_pretty(&bundle).unwrap_or_default(),
    )
    .map_err(|source| ProofError::File { path, source })
}

fn hex_to_bytes(text: &str) -> Option<Vec<u8>> {
    if text.len() % 2 != 0 {
        return None;
    }
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for pair in bytes.chunks_exact(2) {
        let high = (pair[0] as char).to_digit(16)? as u8;
        let low = (pair[1] as char).to_digit(16)? as u8;
        out.push((high << 4) | low);
    }
    Some(out)
}
