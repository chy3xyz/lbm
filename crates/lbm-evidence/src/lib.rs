//! `lbm-evidence`: evidence objects produced by verification and execution.
//!
//! Evidence is descriptive, never authoritative on its own: a certificate or
//! execution attestation records *what a named verifier or runtime observed*.
//! The verifier never trusts evidence shipped inside a module, and the runtime
//! does not treat a module's self-declared tests as proof.
//!
//! `SignatureEnvelope` proves origin and integrity of a canonical module. It
//! deliberately lives outside the module bytes, because a signature over the
//! header cannot be part of the header itself.
//!
//! `SignedEvidence` is the host-signed form of an [`ExecutionEvidence`]: an
//! Ed25519 signature over `"LBM-EVIDENCE-SIGNATURE-V0.1" || evidence_digest`
//! naming the signer. It proves the signer asserted that evidence record; it
//! does not make the record authoritative (the receiver still re-runs the
//! verifier/runtime if it needs to trust the outcome).

#![forbid(unsafe_code)]
#![deny(missing_docs)]

use std::time::{SystemTime, UNIX_EPOCH};

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use lbm_canonical::CanonicalModule;
use lbm_core::{Hash256, VERIFIER_VERSION};
use lbm_hash::sha256_parts;
use lbm_verifier::{VerificationReport, VerifiedModule};
use serde::Serialize;
use thiserror::Error;

const SIGNATURE_MAGIC: [u8; 4] = *b"LBMS";
const SIGNATURE_DOMAIN: &[u8] = b"LBM-SIGNATURE-V0.1";
/// Algorithm id for Ed25519 signatures in signature envelopes.
pub const SIGNATURE_ALGORITHM_ED25519: u16 = 1;
const EVIDENCE_SIGNATURE_MAGIC: [u8; 4] = *b"LBME";
const EVIDENCE_SIGNATURE_DOMAIN: &[u8] = b"LBM-EVIDENCE-SIGNATURE-V0.1";

/// Reasons an evidence envelope or signed evidence record could not be decoded.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum EvidenceError {
    /// The signature envelope bytes are malformed.
    #[error("malformed signature envelope: {0}")]
    MalformedEnvelope(String),
    /// The encoded algorithm id is not supported.
    #[error("unsupported signature algorithm {0}")]
    UnsupportedAlgorithm(u16),
    /// The signed-evidence bytes are malformed.
    #[error("malformed signed evidence: {0}")]
    MalformedSignedEvidence(String),
}

/// Current wall-clock time as seconds since the Unix epoch (0 if before it).
pub fn unix_timestamp() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or(0)
}

// ---------------------------------------------------------------------------
// Verification certificate
// ---------------------------------------------------------------------------

/// Snapshot of a verification report, stamped with time and verifier version.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct VerificationCertificate {
    /// Hash of the module described.
    pub module_hash: Hash256,
    /// Hash of the policy the module was checked against.
    pub policy_hash: Hash256,
    /// Verifier version that produced the report.
    pub verifier_version: String,
    /// Names of the checks that were run.
    pub checks_performed: Vec<String>,
    /// Whether the verification was accepted.
    pub accepted: bool,
    /// Number of diagnostics recorded.
    pub diagnostics_count: usize,
    /// Creation time in seconds since the Unix epoch.
    pub timestamp: u64,
}

impl VerificationCertificate {
    /// Project a verification report into a certificate.
    pub fn from_report(report: &VerificationReport) -> Self {
        Self {
            module_hash: report.module_hash,
            policy_hash: report.policy_hash,
            verifier_version: VERIFIER_VERSION.to_string(),
            checks_performed: report
                .checks_performed
                .iter()
                .map(|check| check.to_string())
                .collect(),
            accepted: report.accepted(),
            diagnostics_count: report.diagnostics.len(),
            timestamp: unix_timestamp(),
        }
    }

    /// Project the report of a verified module into a certificate.
    pub fn from_verified(verified: &VerifiedModule) -> Self {
        Self::from_report(verified.report())
    }
}

// ---------------------------------------------------------------------------
// Execution attestation
// ---------------------------------------------------------------------------

/// Record of one runtime execution.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct ExecutionEvidence {
    /// Hash of the executed module.
    pub module_hash: Hash256,
    /// Policy hash the module was bound to at run time.
    pub policy_hash: Hash256,
    /// Verifier version string recorded at run time.
    pub verifier_version: String,
    /// Execution status label (e.g. `RETURNED`, `TRAPPED(1)`).
    pub status: String,
    /// Fuel consumed by the execution.
    pub fuel_consumed: u64,
    /// Peak metered memory in bytes.
    pub memory_peak: u64,
    /// Digest over the returned outputs.
    pub outputs_digest: Hash256,
    /// Number of returned values.
    pub outputs_count: usize,
    /// Number of `OUTPUT_EMIT` payloads emitted.
    pub emitted_count: usize,
    /// Execution time in seconds since the Unix epoch.
    pub timestamp: u64,
}

impl ExecutionEvidence {
    /// Construct an execution evidence record stamped with the current time.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        module_hash: Hash256,
        policy_hash: Hash256,
        status: impl Into<String>,
        fuel_consumed: u64,
        memory_peak: u64,
        outputs_digest: Hash256,
        outputs_count: usize,
        emitted_count: usize,
    ) -> Self {
        Self {
            module_hash,
            policy_hash,
            verifier_version: VERIFIER_VERSION.to_string(),
            status: status.into(),
            fuel_consumed,
            memory_peak,
            outputs_digest,
            outputs_count,
            emitted_count,
            timestamp: unix_timestamp(),
        }
    }
}

/// Digest binding an evidence object to its content.
pub fn evidence_digest(evidence: &ExecutionEvidence) -> Hash256 {
    let material = format!(
        "LBM-EVIDENCE-V0.1|{}|{}|{}|{}|{}|{}|{}|{}|{}",
        evidence.module_hash,
        evidence.policy_hash,
        evidence.status,
        evidence.fuel_consumed,
        evidence.memory_peak,
        evidence.outputs_digest,
        evidence.outputs_count,
        evidence.emitted_count,
        evidence.timestamp
    );
    sha256_parts(&[material.as_bytes()])
}

// ---------------------------------------------------------------------------
// Signature envelope
// ---------------------------------------------------------------------------

/// Signature envelope over a canonical module. Not part of the module bytes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignatureEnvelope {
    /// Hash of the module that was signed.
    pub module_hash: Hash256,
    /// Signature algorithm id (`SIGNATURE_ALGORITHM_ED25519`).
    pub algorithm: u16,
    /// Identifier of the signing key.
    pub signer_id: String,
    /// Raw 64-byte Ed25519 signature.
    pub signature: [u8; 64],
    /// Free-form reference to an external verification certificate.
    pub certificate_reference: String,
}

fn signing_payload(module_hash: &Hash256) -> Vec<u8> {
    let mut payload = Vec::with_capacity(SIGNATURE_DOMAIN.len() + 32);
    payload.extend_from_slice(SIGNATURE_DOMAIN);
    payload.extend_from_slice(module_hash.as_bytes());
    payload
}

impl SignatureEnvelope {
    /// Sign the module hash with an Ed25519 signing key.
    pub fn sign(
        signing_key: &SigningKey,
        module: &CanonicalModule,
        signer_id: impl Into<String>,
        certificate_reference: impl Into<String>,
    ) -> Self {
        let module_hash = module.module_hash();
        let signature = signing_key.sign(&signing_payload(&module_hash));
        Self {
            module_hash,
            algorithm: SIGNATURE_ALGORITHM_ED25519,
            signer_id: signer_id.into(),
            signature: signature.to_bytes(),
            certificate_reference: certificate_reference.into(),
        }
    }

    /// True when the signature is valid for `module` and the envelope's module
    /// hash matches the module's actual canonical hash.
    pub fn verify(&self, verifying_key: &VerifyingKey, module: &CanonicalModule) -> bool {
        if self.algorithm != SIGNATURE_ALGORITHM_ED25519 {
            return false;
        }
        if self.module_hash != module.module_hash() {
            return false;
        }
        let Ok(signature) = Signature::from_slice(&self.signature) else {
            return false;
        };
        verifying_key
            .verify_strict(&signing_payload(&self.module_hash), &signature)
            .is_ok()
    }

    /// Canonical byte encoding of the envelope:
    /// `"LBMS" | algorithm u16 | signer_len u16 | cert_len u16 | signer | cert | module_hash[32] | signature[64]`.
    pub fn encode(&self) -> Result<Vec<u8>, EvidenceError> {
        let signer = self.signer_id.as_bytes();
        let cert = self.certificate_reference.as_bytes();
        let signer_len = u16::try_from(signer.len())
            .map_err(|_| EvidenceError::MalformedEnvelope("signer id too long".into()))?;
        let cert_len = u16::try_from(cert.len()).map_err(|_| {
            EvidenceError::MalformedEnvelope("certificate reference too long".into())
        })?;
        let mut out = Vec::new();
        out.extend_from_slice(&SIGNATURE_MAGIC);
        out.extend_from_slice(&self.algorithm.to_le_bytes());
        out.extend_from_slice(&signer_len.to_le_bytes());
        out.extend_from_slice(&cert_len.to_le_bytes());
        out.extend_from_slice(signer);
        out.extend_from_slice(cert);
        out.extend_from_slice(self.module_hash.as_bytes());
        out.extend_from_slice(&self.signature);
        Ok(out)
    }

    /// Decode a binary signature envelope produced by [`SignatureEnvelope::encode`].
    pub fn decode(bytes: &[u8]) -> Result<Self, EvidenceError> {
        if bytes.len() < 10 {
            return Err(EvidenceError::MalformedEnvelope("truncated header".into()));
        }
        if bytes[0..4] != SIGNATURE_MAGIC {
            return Err(EvidenceError::MalformedEnvelope("bad magic".into()));
        }
        let algorithm = u16::from_le_bytes([bytes[4], bytes[5]]);
        if algorithm != SIGNATURE_ALGORITHM_ED25519 {
            return Err(EvidenceError::UnsupportedAlgorithm(algorithm));
        }
        let signer_len = u16::from_le_bytes([bytes[6], bytes[7]]) as usize;
        let cert_len = u16::from_le_bytes([bytes[8], bytes[9]]) as usize;
        let expected = 10usize
            .checked_add(signer_len)
            .and_then(|v| v.checked_add(cert_len))
            .and_then(|v| v.checked_add(32))
            .and_then(|v| v.checked_add(64))
            .ok_or_else(|| EvidenceError::MalformedEnvelope("length overflow".into()))?;
        if bytes.len() != expected {
            return Err(EvidenceError::MalformedEnvelope(format!(
                "expected {expected} bytes, got {}",
                bytes.len()
            )));
        }
        let mut cursor = 10;
        let signer_id = String::from_utf8(bytes[cursor..cursor + signer_len].to_vec())
            .map_err(|_| EvidenceError::MalformedEnvelope("signer id is not UTF-8".into()))?;
        cursor += signer_len;
        let certificate_reference = String::from_utf8(bytes[cursor..cursor + cert_len].to_vec())
            .map_err(|_| {
                EvidenceError::MalformedEnvelope("certificate reference is not UTF-8".into())
            })?;
        cursor += cert_len;
        let mut module_hash = [0u8; 32];
        module_hash.copy_from_slice(&bytes[cursor..cursor + 32]);
        cursor += 32;
        let mut signature = [0u8; 64];
        signature.copy_from_slice(&bytes[cursor..cursor + 64]);
        Ok(Self {
            module_hash: Hash256::from_bytes(module_hash),
            algorithm,
            signer_id,
            signature,
            certificate_reference,
        })
    }
}

/// Generate a deterministic signing key from a 32-byte seed (intended for tests
/// and reproducible examples; production keys come from a KMS).
pub fn signing_key_from_seed(seed: [u8; 32]) -> SigningKey {
    SigningKey::from_bytes(&seed)
}

// ---------------------------------------------------------------------------
// Host-signed execution evidence
// ---------------------------------------------------------------------------

fn evidence_signature_payload(digest: &Hash256) -> Vec<u8> {
    let mut payload = Vec::with_capacity(EVIDENCE_SIGNATURE_DOMAIN.len() + 32);
    payload.extend_from_slice(EVIDENCE_SIGNATURE_DOMAIN);
    payload.extend_from_slice(digest.as_bytes());
    payload
}

/// An execution evidence record signed by a named host key.
///
/// `evidence_digest` binds every field of the [`ExecutionEvidence`] (see
/// [`evidence_digest`]); `verify` checks the signature over that digest and
/// that the digest still matches the evidence supplied.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignedEvidence {
    /// Hex-encoded [`evidence_digest`] of the signed record.
    pub evidence_digest: String,
    /// Signature algorithm id (`SIGNATURE_ALGORITHM_ED25519`).
    pub algorithm: u16,
    /// Identifier of the signing key.
    pub signer_id: String,
    /// Raw 64-byte Ed25519 signature over the domain-separated digest.
    pub signature: [u8; 64],
}

impl SignedEvidence {
    /// Sign `evidence` with `signing_key` under `signer_id`.
    pub fn sign(
        signing_key: &SigningKey,
        signer_id: impl Into<String>,
        evidence: &ExecutionEvidence,
    ) -> Self {
        let digest = evidence_digest(evidence);
        let signature = signing_key.sign(&evidence_signature_payload(&digest));
        Self {
            evidence_digest: digest.to_hex(),
            algorithm: SIGNATURE_ALGORITHM_ED25519,
            signer_id: signer_id.into(),
            signature: signature.to_bytes(),
        }
    }

    /// The evidence digest this signature is over, as bytes.
    pub fn digest(&self) -> Option<Hash256> {
        Hash256::from_hex(&self.evidence_digest)
    }

    /// True when the signature is valid for this signer key and the digest is
    /// still the digest of `evidence`.
    pub fn verify(&self, verifying_key: &VerifyingKey, evidence: &ExecutionEvidence) -> bool {
        if self.algorithm != SIGNATURE_ALGORITHM_ED25519 {
            return false;
        }
        let Some(digest) = self.digest() else {
            return false;
        };
        if digest != evidence_digest(evidence) {
            return false;
        }
        let Ok(signature) = Signature::from_slice(&self.signature) else {
            return false;
        };
        verifying_key
            .verify_strict(&evidence_signature_payload(&digest), &signature)
            .is_ok()
    }

    /// Canonical encoding:
    /// `"LBME" | algorithm u16 | signer_len u16 | digest [32] | signature [64] | signer`.
    pub fn encode(&self) -> Result<Vec<u8>, EvidenceError> {
        let signer = self.signer_id.as_bytes();
        let signer_len = u16::try_from(signer.len())
            .map_err(|_| EvidenceError::MalformedSignedEvidence("signer id too long".into()))?;
        let digest = self.digest().ok_or_else(|| {
            EvidenceError::MalformedSignedEvidence("evidence digest is not 32-byte hex".into())
        })?;
        let mut out = Vec::with_capacity(4 + 2 + 2 + 32 + 64 + signer.len());
        out.extend_from_slice(&EVIDENCE_SIGNATURE_MAGIC);
        out.extend_from_slice(&self.algorithm.to_le_bytes());
        out.extend_from_slice(&signer_len.to_le_bytes());
        out.extend_from_slice(digest.as_bytes());
        out.extend_from_slice(&self.signature);
        out.extend_from_slice(signer);
        Ok(out)
    }

    /// Decode binary signed evidence produced by [`SignedEvidence::encode`].
    pub fn decode(bytes: &[u8]) -> Result<Self, EvidenceError> {
        if bytes.len() < 8 {
            return Err(EvidenceError::MalformedSignedEvidence(
                "truncated header".into(),
            ));
        }
        if bytes[0..4] != EVIDENCE_SIGNATURE_MAGIC {
            return Err(EvidenceError::MalformedSignedEvidence("bad magic".into()));
        }
        let algorithm = u16::from_le_bytes([bytes[4], bytes[5]]);
        if algorithm != SIGNATURE_ALGORITHM_ED25519 {
            return Err(EvidenceError::UnsupportedAlgorithm(algorithm));
        }
        let signer_len = u16::from_le_bytes([bytes[6], bytes[7]]) as usize;
        let expected = 8usize
            .checked_add(32)
            .and_then(|value| value.checked_add(64))
            .and_then(|value| value.checked_add(signer_len))
            .ok_or_else(|| EvidenceError::MalformedSignedEvidence("length overflow".into()))?;
        if bytes.len() != expected {
            return Err(EvidenceError::MalformedSignedEvidence(format!(
                "expected {expected} bytes, got {}",
                bytes.len()
            )));
        }
        let mut digest = [0u8; 32];
        digest.copy_from_slice(&bytes[8..40]);
        let mut signature = [0u8; 64];
        signature.copy_from_slice(&bytes[40..104]);
        let signer_id = String::from_utf8(bytes[104..].to_vec())
            .map_err(|_| EvidenceError::MalformedSignedEvidence("signer id is not UTF-8".into()))?;
        Ok(Self {
            evidence_digest: Hash256::from_bytes(digest).to_hex(),
            algorithm,
            signer_id,
            signature,
        })
    }
}
