//! `lbm-scp`: SCP (Semantic Capsule Protocol) 0.1 — program exchange between
//! agents and runtimes.
//!
//! A **capsule** is a deterministic container carrying:
//!
//! * zero or more canonical LBM modules (each referenced by name, module id,
//!   version and `ModuleHash`),
//! * capability **requests** — what the sender would like to be allowed, never
//!   a grant,
//! * opaque **evidence references** — what the sender claims to have, never
//!   trusted as proof.
//!
//! Trust model (the same as the rest of LBM):
//!
//! 1. A capsule is **untrusted bytes**. [`Capsule::decode`] validates container
//!    structure and content hashes only; it never executes or verifies modules.
//! 2. [`Capsule::accept`] re-parses and re-canonicalizes every module with the
//!    receiver's own parser, checks that the module bytes are canonical and
//!    match the declared metadata, and runs the **receiver's** verifier under
//!    the **receiver's** policy. A sender's signature, evidence references or
//!    capability requests never influence the verification verdict.
//! 3. A signature (Ed25519, detached, over `"LBM-SCP-SIGNATURE-V0.1" ||
//!    capsule_id`) proves origin and integrity of the exact capsule bytes. It
//!    is not a safety verdict; the receiver can require it via
//!    [`ReceivePolicy::trusted_signer`] or, for key rotation and revocation,
//!    via [`ReceivePolicy::trust_store`]. Freshness (issue time, nonce and
//!    replay) is a receiver-side policy ([`FreshnessPolicy`],
//!    [`ReplayWindow`]); it never changes module verification.
//! 4. Composing a subset of an accepted capsule into a new capsule creates a
//!    **new** capsule that must be accepted again from scratch
//!    ([`AcceptedCapsule::compose`]), so the whole composition — not just its
//!    parts — is re-verified against the receiver's policy.
//!
//! Wire format (all integers little-endian, canonical ordering enforced on
//! decode):
//!
//! ```text
//! Header (60 bytes in version 2; version 1 capsules with the 36-byte
//! header are still decoded, with no timestamp and no nonce)
//!   0..8   magic "LBMSCP01"
//!   8..10  version u16 = 2
//!   10..12 flags u16 = 0
//!   12..16 module_count u32
//!   16..20 request_count u32
//!   20..24 evidence_count u32
//!   24..28 reserved u32 = 0
//!   28..36 body_len u64
//!   36..44 issued_at u64 (0 = not stated)
//!   44..60 nonce [16] (all zero = not stated)
//!
//! ModuleEntry        (sorted by module_id, version, module_hash)
//!   name_len u16 | module_id_len u16 | major u16 | minor u16 | patch u16 |
//!   reserved u16 = 0 | module_hash [32] | module_len u32 |
//!   name utf8 | module_id utf8 | canonical module bytes
//!
//! CapabilityRequestEntry (sorted by operation, resource_id, scope, id)
//!   capability_id_len u16 | resource_id_len u16 | operation_len u16 |
//!   scope_len u16 | justification_len u32 |
//!   capability_id utf8 | resource_id utf8 | operation utf8 | scope utf8 |
//!   justification utf8
//!
//! EvidenceRefEntry   (sorted by digest)
//!   kind u16 | signer_len u16 | reserved u32 = 0 | digest [32] |
//!   payload_len u32 | signer utf8 | payload bytes
//! ```
//!
//! `capsule_id = SHA-256("LBM-SCP-CAPSULE-V0.1" || canonical capsule bytes)`.
//! The id is not stored inside the capsule (no self-reference), exactly like
//! `ModuleHash`.
//!
//! **Signed policy bundles** ([`SignedPolicy`]) distribute a host
//! [`VerifyPolicy`] as deterministic, signer-bound bytes. A signature over
//! `"LBM-POLICY-SIGNATURE-V0.1" || policy_hash` proves *who distributed this
//! policy* and that the embedded hash still matches the policy contents. It
//! never grants authority: the receiver still decides whether to trust the
//! signer key (or merely pin the policy hash) and the receiver's verifier
//! remains the only source of a `VerifiedModule`.

#![forbid(unsafe_code)]
#![deny(missing_docs)]

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use lbm_canonical::{CanonicalModule, CodecLimits, from_parsed};
use lbm_capability::is_supported_operation;
use lbm_core::{Diagnostic, EffectSet, Hash256, ModuleVersion};
use lbm_hash::{module_hash, sha256_parts};
use lbm_ir::CapabilityGrant;
use lbm_parser::{ParserConfig, parse_module};
use lbm_verifier::{VerifiedModule, VerifyPolicy, verify};
use thiserror::Error;

/// Magic bytes at the start of a capsule.
pub const CAPSULE_MAGIC: [u8; 8] = *b"LBMSCP01";
/// Capsule wire format version written by this crate (v2 carries freshness fields).
pub const CAPSULE_VERSION: u16 = 2;
/// Version 1 capsules (36-byte header, no freshness fields) remain decodable.
pub const LEGACY_CAPSULE_VERSION: u16 = 1;
/// Size of the v2 capsule header in bytes.
pub const HEADER_SIZE: usize = 60;
const LEGACY_HEADER_SIZE: usize = 36;
/// Domain separation prefix for capsule ids.
pub const CAPSULE_DOMAIN: &[u8] = b"LBM-SCP-CAPSULE-V0.1";
/// Domain separation prefix for capsule signatures.
pub const SIGNATURE_DOMAIN: &[u8] = b"LBM-SCP-SIGNATURE-V0.1";
/// Magic bytes at the start of an encoded [`CapsuleSignature`].
pub const SIGNATURE_MAGIC: [u8; 4] = *b"SCPS";
/// Algorithm id for Ed25519 capsule signatures.
pub const SIGNATURE_ALGORITHM_ED25519: u16 = 1;
/// Magic bytes at the start of an encoded signed policy bundle.
pub const POLICY_BUNDLE_MAGIC: [u8; 8] = *b"LBMPOL01";
/// Wire version of signed policy bundles written by this crate.
pub const POLICY_BUNDLE_VERSION: u16 = 1;
/// Domain separation prefix for policy bundle signatures.
pub const POLICY_SIGNATURE_DOMAIN: &[u8] = b"LBM-POLICY-SIGNATURE-V0.1";
/// Maximum capability grants in one signed policy bundle.
pub const MAX_POLICY_CAPABILITIES: usize = 1024;
const POLICY_GRANT_MIN_BYTES: usize = 2 * 5 + 8 + 8 + 1;

/// Maximum modules in one capsule.
pub const MAX_MODULES: usize = 64;
/// Maximum capability requests in one capsule.
pub const MAX_REQUESTS: usize = 64;
/// Maximum evidence references in one capsule.
pub const MAX_EVIDENCE: usize = 64;
/// Maximum byte length of a module name.
pub const MAX_NAME_LEN: usize = 256;
/// Maximum byte length of a string or payload field.
pub const MAX_FIELD_LEN: usize = 4_096;
/// Maximum size of a module embedded in a capsule (8 MiB).
pub const MAX_MODULE_BYTES: usize = 8 << 20;
/// Maximum encoded capsule size (16 MiB).
pub const MAX_CAPSULE_BYTES: usize = 16 << 20;

/// Kinds of evidence *references* a capsule may carry. They are opaque
/// pointers (e.g. a digest of a proof or certificate); the receiver never
/// treats their presence as a verification result.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EvidenceKind {
    /// Reference to a verification certificate.
    VerificationCertificate = 1,
    /// Reference to an execution attestation.
    ExecutionAttestation = 2,
    /// Reference to a formal proof record.
    FormalProof = 3,
    /// Reference to a test attestation.
    TestAttestation = 4,
}

impl EvidenceKind {
    fn from_code(code: u16) -> Option<Self> {
        Some(match code {
            1 => Self::VerificationCertificate,
            2 => Self::ExecutionAttestation,
            3 => Self::FormalProof,
            4 => Self::TestAttestation,
            _ => return None,
        })
    }
}

/// Errors returned while building, encoding, signing or accepting capsules.
#[derive(Clone, Debug, PartialEq, Eq, Error)]
pub enum ScpError {
    /// Capsule bytes or fields are malformed.
    #[error("malformed capsule: {0}")]
    Malformed(String),
    /// The capsule wire version is not supported.
    #[error("unsupported capsule version {0}")]
    UnsupportedVersion(u16),
    /// A capsule size or count limit was exceeded.
    #[error("capsule limit exceeded: {0}")]
    LimitExceeded(String),
    /// Capsule records are not in canonical order.
    #[error("capsule is not in canonical order: {0}")]
    NonCanonical(String),
    /// Two modules share the same exchange name.
    #[error("duplicate module name '{0}'")]
    DuplicateName(String),
    /// A module's metadata does not match its canonical content.
    #[error("module '{name}' has invalid metadata: {reason}")]
    InvalidMetadata {
        /// Module name.
        name: String,
        /// What is inconsistent.
        reason: String,
    },
    /// A module's declared hash does not match its bytes.
    #[error("module '{name}' hash does not match its canonical bytes")]
    ModuleHashMismatch {
        /// Module name.
        name: String,
    },
    /// A module failed to parse or canonicalize.
    #[error("module '{name}' failed to parse or canonicalize: {reason}")]
    InvalidModule {
        /// Module name.
        name: String,
        /// Underlying parse/canonicalization error.
        reason: String,
    },
    /// The receiver's verifier rejected a module.
    #[error("module '{name}' was rejected by the receiver's verifier")]
    VerificationFailed {
        /// Module name.
        name: String,
        /// Diagnostics from the receiver's verifier.
        diagnostics: Vec<Diagnostic>,
    },
    /// A capability request names an operation outside the MVP vocabulary.
    #[error("capability request '{capability_id}' names unknown operation '{operation}'")]
    InvalidRequest {
        /// Capability id from the request.
        capability_id: String,
        /// Unknown operation name.
        operation: String,
    },
    /// The receive policy requires a signature but none was supplied.
    #[error("a trusted signer is required for acceptance")]
    SignatureRequired,
    /// The capsule signature is invalid.
    #[error("capsule signature is invalid: {0}")]
    InvalidSignature(String),
    /// A composition referenced a module not present in the capsule.
    #[error("module '{0}' is not part of this capsule")]
    UnknownModule(String),
    /// A composition was requested with no module names.
    #[error("capsule contains no modules")]
    EmptyComposition,
    /// No key in the trust store matches the signature's signer id.
    #[error("no trusted key for signer '{0}'")]
    UnknownSigner(String),
    /// All keys for the signer are revoked.
    #[error("signer '{0}' is revoked")]
    SignerRevoked(String),
    /// The signature time (or missing clock) is outside key validity windows.
    #[error("signature is outside the signer key's validity window: {0}")]
    SignatureOutsideValidity(String),
    /// The capsule's timestamp fails the receiver's freshness policy.
    #[error("capsule is not fresh: {0}")]
    StaleCapsule(String),
    /// The capsule's nonce was already accepted within the retention window.
    #[error("capsule nonce was already accepted: replay detected ({0})")]
    ReplayDetected(String),
    /// A signed policy bundle's embedded policy hash does not match its policy.
    #[error("policy bundle hash does not match its policy contents")]
    PolicyHashMismatch,
}

// ---------------------------------------------------------------------------
// Capsule data model
// ---------------------------------------------------------------------------

/// A module inside a capsule. `bytes` must be canonical LBM 0.1 bytes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CapsuleModule {
    /// Exchange name of the module within the capsule.
    pub name: String,
    /// Logical module id from the module header.
    pub module_id: String,
    /// Module version from the module header.
    pub version: ModuleVersion,
    /// Content hash of the canonical bytes.
    pub module_hash: Hash256,
    /// Canonical module bytes.
    pub bytes: Vec<u8>,
}

/// A capability *request*: what the sender would like the receiver to grant.
/// It carries no authority; the receiver decides independently.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CapabilityRequest {
    /// Capability kind requested.
    pub capability_id: String,
    /// Target resource.
    pub resource_id: String,
    /// Operation requested.
    pub operation: String,
    /// Scope requested.
    pub scope: String,
    /// Sender's justification text.
    pub justification: String,
}

/// Opaque reference to evidence produced elsewhere.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EvidenceRef {
    /// Kind of evidence referenced.
    pub kind: EvidenceKind,
    /// Digest of the referenced evidence.
    pub digest: Hash256,
    /// Signer id associated with the evidence.
    pub signer: String,
    /// Opaque payload bytes.
    pub payload: Vec<u8>,
}

/// A signed or unsigned capsule: a set of modules plus requested capabilities
/// and opaque evidence references. Capsules carry no authority.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Capsule {
    modules: Vec<CapsuleModule>,
    request: Vec<CapabilityRequest>,
    evidence: Vec<EvidenceRef>,
    issued_at: Option<u64>,
    nonce: Option<[u8; 16]>,
}

impl Capsule {
    /// Create an empty capsule.
    pub fn new() -> Self {
        Self::default()
    }

    /// Add a canonical module under an exchange alias.
    pub fn add_module(
        &mut self,
        name: impl Into<String>,
        module: &CanonicalModule,
    ) -> Result<(), ScpError> {
        let name = name.into();
        validate_name(&name)?;
        if self.modules.iter().any(|existing| existing.name == name) {
            return Err(ScpError::DuplicateName(name));
        }
        let header = &module.module().header;
        let entry = CapsuleModule {
            name,
            module_id: header.module_id.0.clone(),
            version: header.version,
            module_hash: module.module_hash(),
            bytes: module.bytes().to_vec(),
        };
        if self.modules.len() >= MAX_MODULES {
            return Err(ScpError::LimitExceeded("too many modules".into()));
        }
        self.modules.push(entry);
        Ok(())
    }

    /// Append a capability request after validating its fields and count limit.
    pub fn add_capability_request(&mut self, request: CapabilityRequest) -> Result<(), ScpError> {
        if self.request.len() >= MAX_REQUESTS {
            return Err(ScpError::LimitExceeded(
                "too many capability requests".into(),
            ));
        }
        for field in [
            &request.capability_id,
            &request.resource_id,
            &request.operation,
            &request.scope,
            &request.justification,
        ] {
            validate_field(field, "capability request field")?;
        }
        self.request.push(request);
        Ok(())
    }

    /// Append an evidence reference after validating its fields and count limit.
    pub fn add_evidence_ref(&mut self, evidence: EvidenceRef) -> Result<(), ScpError> {
        if self.evidence.len() >= MAX_EVIDENCE {
            return Err(ScpError::LimitExceeded(
                "too many evidence references".into(),
            ));
        }
        validate_short_str(&evidence.signer, "evidence signer")?;
        if evidence.payload.len() > MAX_FIELD_LEN {
            return Err(ScpError::LimitExceeded("evidence payload too large".into()));
        }
        self.evidence.push(evidence);
        Ok(())
    }

    /// Modules in the capsule, in canonical name order.
    pub fn modules(&self) -> &[CapsuleModule] {
        &self.modules
    }

    /// Capability requests carried by the capsule.
    pub fn capability_requests(&self) -> &[CapabilityRequest] {
        &self.request
    }

    /// Evidence references carried by the capsule.
    pub fn evidence_refs(&self) -> &[EvidenceRef] {
        &self.evidence
    }

    /// Sender-stated issue time (Unix seconds). Receiver-side freshness policy
    /// ([`FreshnessPolicy`]) decides whether it is trusted; it never affects
    /// module verification.
    pub fn issued_at(&self) -> Option<u64> {
        self.issued_at
    }

    /// Sender-chosen nonce for replay detection ([`ReplayWindow`]).
    pub fn nonce(&self) -> Option<[u8; 16]> {
        self.nonce
    }

    /// Attach an issue time (`0` clears it).
    pub fn with_issued_at(mut self, issued_at: u64) -> Self {
        self.issued_at = (issued_at != 0).then_some(issued_at);
        self
    }

    /// Attach a nonce (all-zero clears it).
    pub fn with_nonce(mut self, nonce: [u8; 16]) -> Self {
        self.nonce = (nonce != [0u8; 16]).then_some(nonce);
        self
    }

    /// Sort entries into canonical order (module key, request key, digest).
    pub fn canonicalize(&mut self) {
        self.modules.sort_by(|a, b| {
            (
                &a.module_id,
                a.version.major,
                a.version.minor,
                a.version.patch,
                a.module_hash,
            )
                .cmp(&(
                    &b.module_id,
                    b.version.major,
                    b.version.minor,
                    b.version.patch,
                    b.module_hash,
                ))
        });
        self.request.sort_by(|a, b| {
            (&a.operation, &a.resource_id, &a.scope, &a.capability_id).cmp(&(
                &b.operation,
                &b.resource_id,
                &b.scope,
                &b.capability_id,
            ))
        });
        self.evidence
            .sort_by_key(|evidence| (evidence.kind as u16, evidence.digest));
    }

    fn validate(&self) -> Result<(), ScpError> {
        if self.modules.len() > MAX_MODULES
            || self.request.len() > MAX_REQUESTS
            || self.evidence.len() > MAX_EVIDENCE
        {
            return Err(ScpError::LimitExceeded("entry count limit exceeded".into()));
        }
        for (index, module) in self.modules.iter().enumerate() {
            if self.modules[..index]
                .iter()
                .any(|other| other.name == module.name)
            {
                return Err(ScpError::DuplicateName(module.name.clone()));
            }
            if self.modules[..index]
                .iter()
                .any(|other| other.module_id == module.module_id && other.version == module.version)
            {
                return Err(ScpError::InvalidMetadata {
                    name: module.name.clone(),
                    reason: format!(
                        "another module already provides {} {:?}.{:?}.{:?}",
                        module.module_id,
                        module.version.major,
                        module.version.minor,
                        module.version.patch
                    ),
                });
            }
            validate_name(&module.name)?;
            validate_short_str(&module.module_id, "module id")?;
            if module.bytes.len() > MAX_MODULE_BYTES {
                return Err(ScpError::LimitExceeded(format!(
                    "module '{}' exceeds {MAX_MODULE_BYTES} bytes",
                    module.name
                )));
            }
            if module_hash(&module.bytes) != module.module_hash {
                return Err(ScpError::ModuleHashMismatch {
                    name: module.name.clone(),
                });
            }
        }
        for request in &self.request {
            for field in [
                &request.capability_id,
                &request.resource_id,
                &request.operation,
                &request.scope,
                &request.justification,
            ] {
                validate_field(field, "capability request field")?;
            }
        }
        for evidence in &self.evidence {
            validate_short_str(&evidence.signer, "evidence signer")?;
            if evidence.payload.len() > MAX_FIELD_LEN {
                return Err(ScpError::LimitExceeded("evidence payload too large".into()));
            }
        }
        Ok(())
    }

    /// Canonical capsule bytes. Entries are sorted first, so insertion order
    /// never changes the wire image.
    pub fn encode(&self) -> Result<Vec<u8>, ScpError> {
        let mut sorted = self.clone();
        sorted.canonicalize();
        sorted.validate()?;

        let mut body = Vec::new();
        for module in &sorted.modules {
            let name = module.name.as_bytes();
            let module_id = module.module_id.as_bytes();
            let name_len = u16::try_from(name.len())
                .map_err(|_| ScpError::LimitExceeded("module name too long".into()))?;
            let id_len = u16::try_from(module_id.len())
                .map_err(|_| ScpError::LimitExceeded("module id too long".into()))?;
            let bytes_len = u32::try_from(module.bytes.len())
                .map_err(|_| ScpError::LimitExceeded("module too large".into()))?;
            body.extend_from_slice(&name_len.to_le_bytes());
            body.extend_from_slice(&id_len.to_le_bytes());
            body.extend_from_slice(&module.version.major.to_le_bytes());
            body.extend_from_slice(&module.version.minor.to_le_bytes());
            body.extend_from_slice(&module.version.patch.to_le_bytes());
            body.extend_from_slice(&0u16.to_le_bytes());
            body.extend_from_slice(module.module_hash.as_bytes());
            body.extend_from_slice(&bytes_len.to_le_bytes());
            body.extend_from_slice(name);
            body.extend_from_slice(module_id);
            body.extend_from_slice(&module.bytes);
        }
        for request in &sorted.request {
            let fields: [&str; 5] = [
                &request.capability_id,
                &request.resource_id,
                &request.operation,
                &request.scope,
                &request.justification,
            ];
            let lengths: [u16; 4] = [
                u16::try_from(fields[0].len()).map_err(|_| {
                    ScpError::LimitExceeded("capability request field too long".into())
                })?,
                u16::try_from(fields[1].len()).map_err(|_| {
                    ScpError::LimitExceeded("capability request field too long".into())
                })?,
                u16::try_from(fields[2].len()).map_err(|_| {
                    ScpError::LimitExceeded("capability request field too long".into())
                })?,
                u16::try_from(fields[3].len()).map_err(|_| {
                    ScpError::LimitExceeded("capability request field too long".into())
                })?,
            ];
            let justification_len = u32::try_from(fields[4].len())
                .map_err(|_| ScpError::LimitExceeded("justification too long".into()))?;
            for length in lengths {
                body.extend_from_slice(&length.to_le_bytes());
            }
            body.extend_from_slice(&justification_len.to_le_bytes());
            for field in fields {
                body.extend_from_slice(field.as_bytes());
            }
        }
        for evidence in &sorted.evidence {
            let signer = evidence.signer.as_bytes();
            let signer_len = u16::try_from(signer.len())
                .map_err(|_| ScpError::LimitExceeded("evidence signer too long".into()))?;
            let payload_len = u32::try_from(evidence.payload.len())
                .map_err(|_| ScpError::LimitExceeded("evidence payload too large".into()))?;
            body.extend_from_slice(&(evidence.kind as u16).to_le_bytes());
            body.extend_from_slice(&signer_len.to_le_bytes());
            body.extend_from_slice(&0u32.to_le_bytes());
            body.extend_from_slice(evidence.digest.as_bytes());
            body.extend_from_slice(&payload_len.to_le_bytes());
            body.extend_from_slice(signer);
            body.extend_from_slice(&evidence.payload);
        }

        let total = HEADER_SIZE
            .checked_add(body.len())
            .ok_or_else(|| ScpError::LimitExceeded("capsule size overflow".into()))?;
        if total > MAX_CAPSULE_BYTES {
            return Err(ScpError::LimitExceeded(format!(
                "capsule would be {total} bytes, limit is {MAX_CAPSULE_BYTES}"
            )));
        }
        let module_count = u32::try_from(sorted.modules.len())
            .map_err(|_| ScpError::LimitExceeded("too many modules".into()))?;
        let request_count = u32::try_from(sorted.request.len())
            .map_err(|_| ScpError::LimitExceeded("too many requests".into()))?;
        let evidence_count = u32::try_from(sorted.evidence.len())
            .map_err(|_| ScpError::LimitExceeded("too many evidence refs".into()))?;

        let mut out = Vec::with_capacity(total + 24);
        out.extend_from_slice(&CAPSULE_MAGIC);
        out.extend_from_slice(&CAPSULE_VERSION.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&module_count.to_le_bytes());
        out.extend_from_slice(&request_count.to_le_bytes());
        out.extend_from_slice(&evidence_count.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&(body.len() as u64).to_le_bytes());
        out.extend_from_slice(&self.issued_at.unwrap_or(0).to_le_bytes());
        out.extend_from_slice(&self.nonce.unwrap_or([0u8; 16]));
        out.extend_from_slice(&body);
        Ok(out)
    }

    /// Parse untrusted capsule bytes. Structural validation and per-module
    /// content hashes are checked; module semantics and policy are not.
    pub fn decode(bytes: &[u8]) -> Result<Self, ScpError> {
        if bytes.len() > MAX_CAPSULE_BYTES {
            return Err(ScpError::LimitExceeded("capsule too large".into()));
        }
        let mut reader = Reader::new(bytes);
        if reader.take(8)? != CAPSULE_MAGIC {
            return Err(ScpError::Malformed("bad magic".into()));
        }
        let version = reader.u16()?;
        if version != CAPSULE_VERSION && version != LEGACY_CAPSULE_VERSION {
            return Err(ScpError::UnsupportedVersion(version));
        }
        let header_size = if version == LEGACY_CAPSULE_VERSION {
            LEGACY_HEADER_SIZE
        } else {
            HEADER_SIZE
        };
        let flags = reader.u16()?;
        if flags != 0 {
            return Err(ScpError::Malformed("non-zero header flags".into()));
        }
        let module_count = reader.u32()? as usize;
        let request_count = reader.u32()? as usize;
        let evidence_count = reader.u32()? as usize;
        let reserved = reader.u32()?;
        if reserved != 0 {
            return Err(ScpError::Malformed("non-zero reserved field".into()));
        }
        let body_len = reader.u64()?;
        if module_count > MAX_MODULES
            || request_count > MAX_REQUESTS
            || evidence_count > MAX_EVIDENCE
        {
            return Err(ScpError::LimitExceeded(
                "header entry count too large".into(),
            ));
        }
        let remaining = bytes.len().checked_sub(header_size).ok_or_else(|| {
            ScpError::Malformed(format!(
                "capsule is shorter than its {header_size}-byte header"
            ))
        })?;
        if body_len != remaining as u64 {
            return Err(ScpError::Malformed(format!(
                "body_len {body_len} does not match remaining {remaining} bytes"
            )));
        }
        let (issued_at, nonce) = if version == LEGACY_CAPSULE_VERSION {
            (None, None)
        } else {
            let issued_at = reader.u64()?;
            let nonce_bytes = reader.take(16)?;
            let mut nonce = [0u8; 16];
            nonce.copy_from_slice(nonce_bytes);
            (
                (issued_at != 0).then_some(issued_at),
                (nonce != [0u8; 16]).then_some(nonce),
            )
        };

        let mut modules: Vec<CapsuleModule> = Vec::with_capacity(module_count);
        for _ in 0..module_count {
            let name_len = reader.u16()? as usize;
            let id_len = reader.u16()? as usize;
            let major = reader.u16()?;
            let minor = reader.u16()?;
            let patch = reader.u16()?;
            let entry_reserved = reader.u16()?;
            if entry_reserved != 0 {
                return Err(ScpError::Malformed(
                    "non-zero module entry reserved field".into(),
                ));
            }
            let hash_bytes = reader.take(32)?;
            let mut hash = [0u8; 32];
            hash.copy_from_slice(hash_bytes);
            let bytes_len = reader.u32()? as usize;
            if name_len > MAX_NAME_LEN || id_len > MAX_FIELD_LEN {
                return Err(ScpError::LimitExceeded(
                    "module name/id length out of range".into(),
                ));
            }
            if bytes_len > MAX_MODULE_BYTES {
                return Err(ScpError::LimitExceeded("module entry too large".into()));
            }
            let name = reader.utf8(name_len)?;
            let module_id = reader.utf8(id_len)?;
            let module_bytes = reader.take(bytes_len)?.to_vec();
            let entry = CapsuleModule {
                name,
                module_id,
                version: ModuleVersion {
                    major,
                    minor,
                    patch,
                },
                module_hash: Hash256::from_bytes(hash),
                bytes: module_bytes,
            };
            if module_hash(&entry.bytes) != entry.module_hash {
                return Err(ScpError::ModuleHashMismatch {
                    name: entry.name.clone(),
                });
            }
            if let Some(previous) = modules.last() {
                let previous_key = (
                    &previous.module_id,
                    previous.version.major,
                    previous.version.minor,
                    previous.version.patch,
                    previous.module_hash,
                );
                let current_key = (
                    &entry.module_id,
                    entry.version.major,
                    entry.version.minor,
                    entry.version.patch,
                    entry.module_hash,
                );
                if current_key <= previous_key {
                    return Err(ScpError::NonCanonical(
                        "module entries are not strictly sorted".into(),
                    ));
                }
            }
            modules.push(entry);
        }

        let mut requests: Vec<CapabilityRequest> = Vec::with_capacity(request_count);
        for _ in 0..request_count {
            let capability_id_len = reader.u16()? as usize;
            let resource_id_len = reader.u16()? as usize;
            let operation_len = reader.u16()? as usize;
            let scope_len = reader.u16()? as usize;
            let justification_len = reader.u32()? as usize;
            for length in [
                capability_id_len,
                resource_id_len,
                operation_len,
                scope_len,
                justification_len,
            ] {
                if length > MAX_FIELD_LEN {
                    return Err(ScpError::LimitExceeded(
                        "capability request field too large".into(),
                    ));
                }
            }
            let capability_id = reader.utf8(capability_id_len)?;
            let resource_id = reader.utf8(resource_id_len)?;
            let operation = reader.utf8(operation_len)?;
            let scope = reader.utf8(scope_len)?;
            let justification = reader.utf8(justification_len)?;
            let request = CapabilityRequest {
                capability_id,
                resource_id,
                operation,
                scope,
                justification,
            };
            if let Some(previous) = requests.last() {
                let previous_key = (
                    &previous.operation,
                    &previous.resource_id,
                    &previous.scope,
                    &previous.capability_id,
                );
                let current_key = (
                    &request.operation,
                    &request.resource_id,
                    &request.scope,
                    &request.capability_id,
                );
                if current_key <= previous_key {
                    return Err(ScpError::NonCanonical(
                        "capability requests are not strictly sorted".into(),
                    ));
                }
            }
            requests.push(request);
        }

        let mut evidence: Vec<EvidenceRef> = Vec::with_capacity(evidence_count);
        for _ in 0..evidence_count {
            let kind_code = reader.u16()?;
            let signer_len = reader.u16()? as usize;
            let entry_reserved = reader.u32()?;
            if entry_reserved != 0 {
                return Err(ScpError::Malformed(
                    "non-zero evidence reserved field".into(),
                ));
            }
            let kind = EvidenceKind::from_code(kind_code)
                .ok_or_else(|| ScpError::Malformed(format!("unknown evidence kind {kind_code}")))?;
            let digest_bytes = reader.take(32)?;
            let mut digest = [0u8; 32];
            digest.copy_from_slice(digest_bytes);
            let payload_len = reader.u32()? as usize;
            if signer_len > MAX_NAME_LEN || payload_len > MAX_FIELD_LEN {
                return Err(ScpError::LimitExceeded("evidence field too large".into()));
            }
            let signer = reader.utf8(signer_len)?;
            let payload = reader.take(payload_len)?.to_vec();
            let entry = EvidenceRef {
                kind,
                digest: Hash256::from_bytes(digest),
                signer,
                payload,
            };
            if let Some(previous) = evidence.last() {
                let previous_key = (previous.kind as u16, previous.digest);
                let current_key = (entry.kind as u16, entry.digest);
                if current_key <= previous_key {
                    return Err(ScpError::NonCanonical(
                        "evidence references are not strictly sorted".into(),
                    ));
                }
            }
            evidence.push(entry);
        }

        if !reader.is_empty() {
            return Err(ScpError::Malformed(
                "trailing bytes after capsule body".into(),
            ));
        }
        let capsule = Self {
            modules,
            request: requests,
            evidence,
            issued_at,
            nonce,
        };
        capsule.validate()?;
        Ok(capsule)
    }

    /// `SHA-256("LBM-SCP-CAPSULE-V0.1" || canonical capsule bytes)`.
    pub fn capsule_id(&self) -> Result<Hash256, ScpError> {
        let bytes = self.encode()?;
        Ok(capsule_id(&bytes))
    }

    /// Sign these capsule bytes with an Ed25519 key. The signature is detached
    /// from the capsule and binds the canonical bytes.
    pub fn sign(
        &self,
        signing_key: &SigningKey,
        signer_id: impl Into<String>,
    ) -> Result<CapsuleSignature, ScpError> {
        let bytes = self.encode()?;
        CapsuleSignature::sign(signing_key, signer_id, &bytes)
    }

    /// Extract a subset capsule by exchange names. The result is a new
    /// capsule; nothing about the original acceptance carries over.
    pub fn subset(&self, names: &[&str]) -> Result<Capsule, ScpError> {
        if names.is_empty() {
            return Err(ScpError::EmptyComposition);
        }
        let mut subset = Capsule::new();
        for name in names {
            let module = self
                .modules
                .iter()
                .find(|module| module.name == *name)
                .ok_or_else(|| ScpError::UnknownModule((*name).to_string()))?;
            subset.modules.push(module.clone());
        }
        if subset.modules.len() > MAX_MODULES {
            return Err(ScpError::LimitExceeded("too many modules".into()));
        }
        Ok(subset)
    }

    /// Accept this capsule on the receiver side: re-parse, re-canonicalize,
    /// check metadata against the bytes, and verify every module under
    /// `policy.verify`. Capability requests and evidence references are
    /// carried through but never grant anything or change the verdict.
    pub fn accept(
        &self,
        policy: &ReceivePolicy,
        signature: Option<&CapsuleSignature>,
    ) -> Result<AcceptedCapsule, ScpError> {
        self.accept_inner(policy, signature, None)
    }

    /// Like [`Capsule::accept`], and additionally records the capsule nonce in
    /// `replay` so the same nonce cannot be accepted twice. Requires
    /// `policy.freshness` (the policy supplies the clock and retention).
    pub fn accept_with_replay(
        &self,
        policy: &ReceivePolicy,
        signature: Option<&CapsuleSignature>,
        replay: &mut ReplayWindow,
    ) -> Result<AcceptedCapsule, ScpError> {
        if policy.freshness.is_none() {
            return Err(ScpError::Malformed(
                "replay-checked acceptance requires a freshness policy".into(),
            ));
        }
        self.accept_inner(policy, signature, Some(replay))
    }

    fn accept_inner(
        &self,
        policy: &ReceivePolicy,
        signature: Option<&CapsuleSignature>,
        replay: Option<&mut ReplayWindow>,
    ) -> Result<AcceptedCapsule, ScpError> {
        let bytes = self.encode()?;
        let id = capsule_id(&bytes);

        // Freshness is receiver-side policy about the envelope, checked before
        // any expensive module work. It never changes module verification.
        if let Some(freshness) = &policy.freshness {
            freshness.check(self)?;
            if let (Some(window), Some(nonce)) = (replay, self.nonce) {
                let retention = freshness
                    .max_age
                    .saturating_add(freshness.max_future)
                    .max(1);
                window.check_and_insert(nonce, freshness.now, retention)?;
            }
        }

        let signature_checked = if !policy.trust_store.is_empty() {
            match signature {
                Some(signature) => {
                    policy.trust_store.verify(signature, &bytes, policy.now)?;
                    true
                }
                None => return Err(ScpError::SignatureRequired),
            }
        } else {
            match (&policy.trusted_signer, signature) {
                (Some((signer_id, key)), Some(signature)) => {
                    signature.verify(key, &bytes, signer_id)?;
                    true
                }
                (Some(_), None) => return Err(ScpError::SignatureRequired),
                (None, Some(signature)) => {
                    if signature.capsule_id != id {
                        return Err(ScpError::InvalidSignature(
                            "signature capsule id does not match capsule bytes".into(),
                        ));
                    }
                    false
                }
                (None, None) => false,
            }
        };

        let mut accepted_modules: Vec<AcceptedModule> = Vec::with_capacity(self.modules.len());
        let mut aggregate_effects = EffectSet::PURE;

        for entry in &self.modules {
            let parsed = parse_module(&entry.bytes, &ParserConfig::default()).map_err(|error| {
                ScpError::InvalidModule {
                    name: entry.name.clone(),
                    reason: error.to_string(),
                }
            })?;
            let canonical = from_parsed(&parsed, CodecLimits::default()).map_err(|error| {
                ScpError::InvalidModule {
                    name: entry.name.clone(),
                    reason: error.to_string(),
                }
            })?;
            // The wire image must already be canonical; accepting a
            // non-canonical encoding would make the ModuleHash ambiguous.
            if canonical.bytes() != entry.bytes.as_slice() {
                return Err(ScpError::InvalidModule {
                    name: entry.name.clone(),
                    reason: "module bytes are not in canonical form".into(),
                });
            }
            let header = &canonical.module().header;
            if canonical.module_hash() != entry.module_hash
                || header.module_id.0 != entry.module_id
                || header.version != entry.version
            {
                return Err(ScpError::InvalidMetadata {
                    name: entry.name.clone(),
                    reason: "declared module metadata does not match the module bytes".into(),
                });
            }
            aggregate_effects = aggregate_effects.union(canonical.module().effects.declared);
            let verified = verify(&canonical, &policy.verify).map_err(|error| {
                ScpError::VerificationFailed {
                    name: entry.name.clone(),
                    diagnostics: error.report.diagnostics,
                }
            })?;
            accepted_modules.push(AcceptedModule {
                name: entry.name.clone(),
                verified,
            });
        }

        // Defence in depth: the whole composition must respect the policy too.
        if !policy.verify.allowed_effects.contains(aggregate_effects) {
            return Err(ScpError::VerificationFailed {
                name: "<aggregate>".into(),
                diagnostics: vec![Diagnostic::new(
                    lbm_core::DiagCode::EffectNotAllowed,
                    format!(
                        "composed capsule declares {aggregate_effects}, policy allows only {}",
                        policy.verify.allowed_effects
                    ),
                )],
            });
        }

        for request in &self.request {
            if !is_supported_operation(&request.operation) {
                return Err(ScpError::InvalidRequest {
                    capability_id: request.capability_id.clone(),
                    operation: request.operation.clone(),
                });
            }
        }

        Ok(AcceptedCapsule {
            capsule_id: id,
            signature_checked,
            modules: accepted_modules,
            capability_requests: self.request.clone(),
            evidence_refs: self.evidence.clone(),
            aggregate_effects,
        })
    }
}

/// A module accepted by the receiver's verifier.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AcceptedModule {
    /// Exchange name the module was accepted under.
    pub name: String,
    /// Verified module token issued by the receiver's verifier.
    pub verified: VerifiedModule,
}

/// Receiver-side policy. There is no "trust the sender" switch: verification
/// always uses the receiver's own `VerifyPolicy`.
///
/// Signature checks use exactly one mechanism: a non-empty `trust_store` takes
/// precedence over the single-key `trusted_signer` legacy shortcut.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ReceivePolicy {
    /// Policy the receiver's verifier checks every module against.
    pub verify: VerifyPolicy,
    /// When set (and `trust_store` is empty), a valid signature by exactly
    /// this signer is required.
    pub trusted_signer: Option<(String, VerifyingKey)>,
    /// Multi-key trust store with rotation overlap, validity windows and
    /// revocation. When non-empty, a signature from a trusted, active key is
    /// required.
    pub trust_store: TrustStore,
    /// Receiver clock used to evaluate time-bounded keys in `trust_store`
    /// (`None` fails closed for time-bounded keys).
    pub now: Option<u64>,
    /// Optional capsule freshness policy (issue time window, nonce presence,
    /// replay via [`Capsule::accept_with_replay`]).
    pub freshness: Option<FreshnessPolicy>,
}

/// One trusted signer key.
///
/// * `not_before` / `not_after` are Unix seconds; `0` on both means the key is
///   not time-bounded. A time-bounded key requires the receiver to supply
///   `ReceivePolicy::now` and fails closed without it.
/// * `revoked` keys never authenticate a capsule, whatever the time.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TrustedKey {
    /// Signer identifier this key authenticates.
    pub signer_id: String,
    /// Ed25519 verifying key.
    pub key: VerifyingKey,
    /// Start of validity window in Unix seconds (0 = unbounded).
    pub not_before: u64,
    /// End of validity window in Unix seconds (0 = unbounded).
    pub not_after: u64,
    /// Revoked keys never authenticate capsules.
    pub revoked: bool,
}

impl TrustedKey {
    /// Unbounded, active key for `signer_id`.
    pub fn new(signer_id: impl Into<String>, key: VerifyingKey) -> Self {
        Self {
            signer_id: signer_id.into(),
            key,
            not_before: 0,
            not_after: 0,
            revoked: false,
        }
    }

    /// Restrict the key to the validity window `[not_before, not_after]` (0 = unbounded).
    pub fn with_window(mut self, not_before: u64, not_after: u64) -> Self {
        self.not_before = not_before;
        self.not_after = not_after;
        self
    }

    fn time_valid(&self, now: Option<u64>) -> Result<bool, ScpError> {
        if self.not_before == 0 && self.not_after == 0 {
            return Ok(true);
        }
        let Some(now) = now else {
            return Err(ScpError::SignatureOutsideValidity(format!(
                "key for '{}' is time-bounded but no receiver clock was supplied",
                self.signer_id
            )));
        };
        if self.not_before != 0 && now < self.not_before {
            return Ok(false);
        }
        if self.not_after != 0 && now > self.not_after {
            return Ok(false);
        }
        Ok(true)
    }
}

/// Multi-key trust store supporting rotation overlap (several active keys per
/// signer id) and revocation. Keys are matched by `signer_id`; a signature
/// verifies if *any* non-revoked, time-valid key for that signer id accepts
/// it. An empty store is not "trust everything": receipt falls back to
/// `ReceivePolicy::trusted_signer` or to unsigned acceptance.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TrustStore {
    keys: Vec<TrustedKey>,
}

impl TrustStore {
    /// Create an empty trust store.
    pub fn new() -> Self {
        Self::default()
    }

    /// Add a key after validating its signer id and validity window.
    pub fn add_key(&mut self, key: TrustedKey) -> Result<(), ScpError> {
        validate_short_str(&key.signer_id, "signer id")?;
        if key.not_before != 0 && key.not_after != 0 && key.not_before > key.not_after {
            return Err(ScpError::Malformed(format!(
                "key for '{}' has not_before after not_after",
                key.signer_id
            )));
        }
        self.keys.push(key);
        Ok(())
    }

    /// Append a key and return the store (builder style).
    pub fn with_key(mut self, key: TrustedKey) -> Result<Self, ScpError> {
        self.add_key(key)?;
        Ok(self)
    }

    /// Mark every key of `signer_id` revoked; returns how many were marked.
    pub fn revoke(&mut self, signer_id: &str) -> usize {
        let mut marked = 0;
        for key in &mut self.keys {
            if key.signer_id == signer_id && !key.revoked {
                key.revoked = true;
                marked += 1;
            }
        }
        marked
    }

    /// All keys in the store, in insertion order.
    pub fn keys(&self) -> &[TrustedKey] {
        &self.keys
    }

    /// Number of keys in the store.
    pub fn len(&self) -> usize {
        self.keys.len()
    }

    /// True when the store holds no keys.
    pub fn is_empty(&self) -> bool {
        self.keys.is_empty()
    }

    /// Verify `signature` over `capsule_bytes` against the store.
    ///
    /// Error precedence for a known signer: all keys revoked -> `SignerRevoked`;
    /// otherwise a valid signature by a non-revoked, time-valid key succeeds.
    /// If no key was eligible because of its validity window, the error is
    /// `SignatureOutsideValidity` (a missing clock fails closed the same way).
    pub fn verify(
        &self,
        signature: &CapsuleSignature,
        capsule_bytes: &[u8],
        now: Option<u64>,
    ) -> Result<(), ScpError> {
        let signer = signature.signer_id.as_str();
        self.verify_with(signer, now, |key| {
            signature.verify(key, capsule_bytes, signer).is_ok()
        })
    }

    /// Verify a signed policy bundle against the store with the same
    /// rotation-window and revocation rules as capsule signatures.
    ///
    /// A bundle whose embedded hash does not match its policy contents, or
    /// whose algorithm is unsupported, is rejected before any key is tried.
    pub fn verify_signed_policy(
        &self,
        signed: &SignedPolicy,
        now: Option<u64>,
    ) -> Result<(), ScpError> {
        if signed.policy_hash != signed.policy.hash() {
            return Err(ScpError::PolicyHashMismatch);
        }
        if signed.algorithm != SIGNATURE_ALGORITHM_ED25519 {
            return Err(ScpError::InvalidSignature(format!(
                "unsupported algorithm {}",
                signed.algorithm
            )));
        }
        let signer = signed.signer_id.as_str();
        self.verify_with(signer, now, |key| signed.verify(key))
    }

    /// Verify a detached Ed25519 signature over a domain-separated `message`
    /// (`signature` is the raw 64-byte signature, not a capsule envelope).
    ///
    /// Key lookup, rotation overlap, validity windows and revocation follow
    /// exactly the same rules as [`TrustStore::verify`] and
    /// [`TrustStore::verify_signed_policy`]. When `expected_key` is supplied,
    /// only a trusted key with identical bytes is eligible, so a caller can
    /// bind a signed artifact to a public key named inside that artifact (used
    /// by `lbm-delegation` to anchor a root delegation token). The caller owns
    /// the signature payload and must include its own domain separator.
    pub fn verify_detached(
        &self,
        signer_id: &str,
        message: &[u8],
        signature: &[u8; 64],
        expected_key: Option<&VerifyingKey>,
        now: Option<u64>,
    ) -> Result<(), ScpError> {
        let Ok(signature) = Signature::from_slice(signature) else {
            return Err(ScpError::InvalidSignature(
                "malformed signature bytes".into(),
            ));
        };
        self.verify_with(signer_id, now, |key| {
            if let Some(expected) = expected_key {
                if key != expected {
                    return false;
                }
            }
            key.verify_strict(message, &signature).is_ok()
        })
    }

    fn verify_with<F>(
        &self,
        signer: &str,
        now: Option<u64>,
        mut verified_by: F,
    ) -> Result<(), ScpError>
    where
        F: FnMut(&VerifyingKey) -> bool,
    {
        let candidates: Vec<&TrustedKey> = self
            .keys
            .iter()
            .filter(|key| key.signer_id == signer)
            .collect();
        if candidates.is_empty() {
            return Err(ScpError::UnknownSigner(signer.to_string()));
        }
        if candidates.iter().all(|key| key.revoked) {
            return Err(ScpError::SignerRevoked(signer.to_string()));
        }
        let mut window_error: Option<ScpError> = None;
        let mut eligible = 0usize;
        for key in candidates.into_iter().filter(|key| !key.revoked) {
            match key.time_valid(now) {
                Ok(true) => {
                    eligible += 1;
                    if verified_by(&key.key) {
                        return Ok(());
                    }
                }
                Ok(false) => {}
                Err(error) => window_error = Some(error),
            }
        }
        if let Some(error) = window_error {
            if eligible == 0 {
                return Err(error);
            }
        }
        if eligible == 0 {
            return Err(ScpError::SignatureOutsideValidity(format!(
                "no key for signer '{signer}' is valid at the supplied time"
            )));
        }
        Err(ScpError::InvalidSignature(format!(
            "signature did not verify under any active trusted key for signer '{signer}'"
        )))
    }
}

/// Receiver-side freshness requirements for capsule envelopes.
///
/// * `now` — receiver clock in Unix seconds.
/// * `max_age` — the capsule must satisfy `issued_at + max_age >= now`.
/// * `max_future` — clock-skew allowance: `issued_at <= now + max_future`.
/// * `require_nonce` — reject capsules that state no nonce; replay of a nonce
///   is detected when acceptance goes through [`Capsule::accept_with_replay`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FreshnessPolicy {
    /// Receiver clock in Unix seconds.
    pub now: u64,
    /// Maximum accepted capsule age in seconds.
    pub max_age: u64,
    /// Maximum accepted clock skew into the future in seconds.
    pub max_future: u64,
    /// When true, capsules without a nonce are rejected.
    pub require_nonce: bool,
}

impl FreshnessPolicy {
    fn check(&self, capsule: &Capsule) -> Result<(), ScpError> {
        let Some(issued_at) = capsule.issued_at else {
            return Err(ScpError::StaleCapsule(
                "capsule states no issued_at timestamp".into(),
            ));
        };
        if issued_at > self.now.saturating_add(self.max_future) {
            return Err(ScpError::StaleCapsule(format!(
                "issued_at {issued_at} is more than {}s in the future of {now}",
                self.max_future,
                now = self.now
            )));
        }
        if issued_at.saturating_add(self.max_age) < self.now {
            return Err(ScpError::StaleCapsule(format!(
                "issued_at {issued_at} is older than max_age {}s at {now}",
                self.max_age,
                now = self.now
            )));
        }
        if self.require_nonce && capsule.nonce.is_none() {
            return Err(ScpError::StaleCapsule(
                "capsule states no nonce (a freshness policy requires one)".into(),
            ));
        }
        Ok(())
    }
}

/// Receiver-local replay guard: remembers accepted nonces and rejects a
/// second acceptance within the retention window.
#[derive(Clone, Debug, Default)]
pub struct ReplayWindow {
    seen: std::collections::BTreeMap<[u8; 16], u64>,
}

impl ReplayWindow {
    /// Create an empty replay window.
    pub fn new() -> Self {
        Self::default()
    }

    /// Number of nonces currently retained.
    pub fn len(&self) -> usize {
        self.seen.len()
    }

    /// True when no nonces are retained.
    pub fn is_empty(&self) -> bool {
        self.seen.is_empty()
    }

    /// Forget nonces older than `retention_secs` relative to `now`.
    pub fn prune(&mut self, now: u64, retention_secs: u64) {
        self.seen
            .retain(|_, seen_at| now.saturating_sub(*seen_at) <= retention_secs);
    }

    /// Record `nonce` at `now`; fails with `ReplayDetected` when it was already
    /// recorded within the retention window.
    pub fn check_and_insert(
        &mut self,
        nonce: [u8; 16],
        now: u64,
        retention_secs: u64,
    ) -> Result<(), ScpError> {
        self.prune(now, retention_secs);
        if self.seen.contains_key(&nonce) {
            return Err(ScpError::ReplayDetected(hex16(&nonce)));
        }
        self.seen.insert(nonce, now);
        Ok(())
    }
}

fn hex16(bytes: &[u8; 16]) -> String {
    let mut out = String::with_capacity(32);
    for byte in bytes {
        out.push_str(&format!("{byte:02x}"));
    }
    out
}

/// Result of accepting a capsule. Modules are `VerifiedModule` tokens issued
/// by the receiver's verifier; capability requests remain requests.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AcceptedCapsule {
    capsule_id: Hash256,
    signature_checked: bool,
    modules: Vec<AcceptedModule>,
    capability_requests: Vec<CapabilityRequest>,
    evidence_refs: Vec<EvidenceRef>,
    aggregate_effects: EffectSet,
}

impl AcceptedCapsule {
    /// Content id of the accepted capsule bytes.
    pub fn capsule_id(&self) -> Hash256 {
        self.capsule_id
    }

    /// True when the receiver required and validated a trusted signature.
    pub fn signature_checked(&self) -> bool {
        self.signature_checked
    }

    /// Accepted modules, in canonical name order.
    pub fn modules(&self) -> &[AcceptedModule] {
        &self.modules
    }

    /// Verified module accepted under `name`, if any.
    pub fn module(&self, name: &str) -> Option<&VerifiedModule> {
        self.modules
            .iter()
            .find(|module| module.name == name)
            .map(|module| &module.verified)
    }

    /// Capability requests carried by the accepted capsule (not grants).
    pub fn capability_requests(&self) -> &[CapabilityRequest] {
        &self.capability_requests
    }

    /// Evidence references carried by the accepted capsule.
    pub fn evidence_refs(&self) -> &[EvidenceRef] {
        &self.evidence_refs
    }

    /// Union of the effects declared by all accepted modules.
    pub fn aggregate_effects(&self) -> EffectSet {
        self.aggregate_effects
    }

    /// Compose a subset of the accepted modules into a new capsule and accept
    /// it again under `policy`. The composed capsule is a fresh object: it
    /// gets a new id and every module plus the aggregate constraints are
    /// re-verified; nothing is inherited from this acceptance.
    pub fn compose(
        &self,
        names: &[&str],
        policy: &ReceivePolicy,
        signature: Option<&CapsuleSignature>,
    ) -> Result<AcceptedCapsule, ScpError> {
        if names.is_empty() {
            return Err(ScpError::EmptyComposition);
        }
        let mut capsule = Capsule::new();
        for name in names {
            let module = self
                .modules
                .iter()
                .find(|module| module.name == *name)
                .ok_or_else(|| ScpError::UnknownModule((*name).to_string()))?;
            capsule.add_module(module.name.clone(), module.verified.module())?;
        }
        capsule.accept(policy, signature)
    }
}

// ---------------------------------------------------------------------------
// Capsule signature envelope
// ---------------------------------------------------------------------------

/// Detached Ed25519 signature over capsule bytes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CapsuleSignature {
    /// Id of the capsule bytes the signature is bound to.
    pub capsule_id: Hash256,
    /// Signature algorithm id (`SIGNATURE_ALGORITHM_ED25519`).
    pub algorithm: u16,
    /// Identifier of the signing key.
    pub signer_id: String,
    /// Raw 64-byte Ed25519 signature.
    pub signature: [u8; 64],
}

fn signature_payload(capsule_id: &Hash256) -> Vec<u8> {
    let mut payload = Vec::with_capacity(SIGNATURE_DOMAIN.len() + 32);
    payload.extend_from_slice(SIGNATURE_DOMAIN);
    payload.extend_from_slice(capsule_id.as_bytes());
    payload
}

/// `SHA-256("LBM-SCP-CAPSULE-V0.1" || capsule_bytes)`.
pub fn capsule_id(capsule_bytes: &[u8]) -> Hash256 {
    sha256_parts(&[CAPSULE_DOMAIN, capsule_bytes])
}

impl CapsuleSignature {
    /// Sign `capsule_bytes` with `signing_key` under `signer_id`.
    pub fn sign(
        signing_key: &SigningKey,
        signer_id: impl Into<String>,
        capsule_bytes: &[u8],
    ) -> Result<Self, ScpError> {
        let signer_id = signer_id.into();
        validate_short_str(&signer_id, "signer id")?;
        let id = capsule_id(capsule_bytes);
        let signature = signing_key.sign(&signature_payload(&id));
        Ok(Self {
            capsule_id: id,
            algorithm: SIGNATURE_ALGORITHM_ED25519,
            signer_id,
            signature: signature.to_bytes(),
        })
    }

    /// Verify against the exact capsule bytes and the expected signer.
    pub fn verify(
        &self,
        key: &VerifyingKey,
        capsule_bytes: &[u8],
        expected_signer: &str,
    ) -> Result<(), ScpError> {
        if self.algorithm != SIGNATURE_ALGORITHM_ED25519 {
            return Err(ScpError::InvalidSignature(format!(
                "unsupported algorithm {}",
                self.algorithm
            )));
        }
        if self.signer_id != expected_signer {
            return Err(ScpError::InvalidSignature(format!(
                "signer '{}' is not the trusted signer '{}'",
                self.signer_id, expected_signer
            )));
        }
        if self.capsule_id != capsule_id(capsule_bytes) {
            return Err(ScpError::InvalidSignature(
                "signature is bound to different capsule bytes".into(),
            ));
        }
        let Ok(signature) = Signature::from_slice(&self.signature) else {
            return Err(ScpError::InvalidSignature(
                "malformed signature bytes".into(),
            ));
        };
        key.verify_strict(&signature_payload(&self.capsule_id), &signature)
            .map_err(|_| ScpError::InvalidSignature("ed25519 verification failed".into()))
    }

    /// `"SCPS" | algorithm u16 | signer_len u16 | capsule_id [32] | signature [64] | signer`.
    pub fn encode(&self) -> Result<Vec<u8>, ScpError> {
        let signer = self.signer_id.as_bytes();
        let signer_len = u16::try_from(signer.len())
            .map_err(|_| ScpError::LimitExceeded("signer id too long".into()))?;
        let mut out = Vec::with_capacity(4 + 2 + 2 + 32 + 64 + signer.len());
        out.extend_from_slice(&SIGNATURE_MAGIC);
        out.extend_from_slice(&self.algorithm.to_le_bytes());
        out.extend_from_slice(&signer_len.to_le_bytes());
        out.extend_from_slice(self.capsule_id.as_bytes());
        out.extend_from_slice(&self.signature);
        out.extend_from_slice(signer);
        Ok(out)
    }

    /// Decode a signature envelope produced by [`CapsuleSignature::encode`].
    pub fn decode(bytes: &[u8]) -> Result<Self, ScpError> {
        let mut reader = Reader::new(bytes);
        if reader.take(4)? != SIGNATURE_MAGIC {
            return Err(ScpError::InvalidSignature("bad signature magic".into()));
        }
        let algorithm = reader.u16()?;
        if algorithm != SIGNATURE_ALGORITHM_ED25519 {
            return Err(ScpError::InvalidSignature(format!(
                "unsupported algorithm {algorithm}"
            )));
        }
        let signer_len = reader.u16()? as usize;
        let id_bytes = reader.take(32)?;
        let mut id = [0u8; 32];
        id.copy_from_slice(id_bytes);
        let signature_bytes = reader.take(64)?;
        let mut signature = [0u8; 64];
        signature.copy_from_slice(signature_bytes);
        let signer_id = reader.utf8(signer_len)?;
        if !reader.is_empty() {
            return Err(ScpError::InvalidSignature(
                "trailing bytes after signature".into(),
            ));
        }
        Ok(Self {
            capsule_id: Hash256::from_bytes(id),
            algorithm,
            signer_id,
            signature,
        })
    }
}

// ---------------------------------------------------------------------------
// Signed policy bundles
// ---------------------------------------------------------------------------

/// A [`VerifyPolicy`] signed by a named Ed25519 key, for distribution and
/// pinning.
///
/// The signature payload is `"LBM-POLICY-SIGNATURE-V0.1" || policy_hash[32]`.
/// The embedded `policy_hash` must equal [`VerifyPolicy::hash`] of `policy`;
/// `decode`, `encode`, `verify` and `verify_in_store` all enforce this so a
/// modified policy field cannot ride under an old signature.
///
/// Wire format (all integers little-endian, version 1):
///
/// ```text
/// magic "LBMPOL01" [8] | version u16 = 1 | algorithm u16 = 1 |
/// reserved u32 = 0 | allowed_effects u64 | max_fuel u64 |
/// max_memory u64 | policy_hash [32] | capability_count u32 |
/// per grant (sorted by all grant fields in declaration order):
///   capability_id_len u16 | resource_id_len u16 | operation_len u16 |
///   scope_len u16 | revocation_id_len u16 | quota u64 | expiry u64 |
///   delegation_policy u8 | strings in the order above |
/// signer_id_len u16 | signer_id utf8 | signature [64]
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignedPolicy {
    /// The policy being distributed.
    pub policy: VerifyPolicy,
    /// Hash of `policy` (`VerifyPolicy::hash`), bound by the signature.
    pub policy_hash: Hash256,
    /// Signature algorithm id (`SIGNATURE_ALGORITHM_ED25519`).
    pub algorithm: u16,
    /// Identifier of the signing key.
    pub signer_id: String,
    /// Raw 64-byte Ed25519 signature over the domain-separated policy hash.
    pub signature: [u8; 64],
}

fn policy_signature_payload(policy_hash: &Hash256) -> Vec<u8> {
    let mut payload = Vec::with_capacity(POLICY_SIGNATURE_DOMAIN.len() + 32);
    payload.extend_from_slice(POLICY_SIGNATURE_DOMAIN);
    payload.extend_from_slice(policy_hash.as_bytes());
    payload
}

fn validate_capability_grant(grant: &CapabilityGrant) -> Result<(), ScpError> {
    validate_short_str(&grant.capability_id, "capability id")?;
    validate_short_str(&grant.resource_id, "resource id")?;
    validate_short_str(&grant.operation, "capability operation")?;
    validate_short_str(&grant.scope, "capability scope")?;
    validate_short_str(&grant.revocation_id, "revocation id")?;
    Ok(())
}

fn validate_policy(policy: &VerifyPolicy) -> Result<(), ScpError> {
    if policy.allowed_capabilities.len() > MAX_POLICY_CAPABILITIES {
        return Err(ScpError::LimitExceeded(format!(
            "policy has more than {MAX_POLICY_CAPABILITIES} capability grants"
        )));
    }
    for grant in &policy.allowed_capabilities {
        validate_capability_grant(grant)?;
    }
    Ok(())
}

fn compare_grants(a: &CapabilityGrant, b: &CapabilityGrant) -> std::cmp::Ordering {
    (
        a.capability_id.as_str(),
        a.resource_id.as_str(),
        a.operation.as_str(),
        a.scope.as_str(),
        a.quota,
        a.expiry,
        a.delegation_policy,
        a.revocation_id.as_str(),
    )
        .cmp(&(
            b.capability_id.as_str(),
            b.resource_id.as_str(),
            b.operation.as_str(),
            b.scope.as_str(),
            b.quota,
            b.expiry,
            b.delegation_policy,
            b.revocation_id.as_str(),
        ))
}

impl SignedPolicy {
    /// Sign `policy` with `signing_key` under `signer_id`.
    pub fn sign(
        signing_key: &SigningKey,
        signer_id: impl Into<String>,
        policy: VerifyPolicy,
    ) -> Result<Self, ScpError> {
        let signer_id = signer_id.into();
        validate_short_str(&signer_id, "signer id")?;
        validate_policy(&policy)?;
        let policy_hash = policy.hash();
        let signature = signing_key.sign(&policy_signature_payload(&policy_hash));
        Ok(Self {
            policy,
            policy_hash,
            algorithm: SIGNATURE_ALGORITHM_ED25519,
            signer_id,
            signature: signature.to_bytes(),
        })
    }

    /// True when the embedded hash still matches `policy`, the algorithm is
    /// Ed25519 and the signature verifies under `verifying_key`.
    pub fn verify(&self, verifying_key: &VerifyingKey) -> bool {
        if self.algorithm != SIGNATURE_ALGORITHM_ED25519 {
            return false;
        }
        if self.policy_hash != self.policy.hash() {
            return false;
        }
        let Ok(signature) = Signature::from_slice(&self.signature) else {
            return false;
        };
        verifying_key
            .verify_strict(&policy_signature_payload(&self.policy_hash), &signature)
            .is_ok()
    }

    /// [`SignedPolicy::verify`] for callers holding the raw 32-byte key.
    pub fn verify_key_bytes(&self, verifying_key: &[u8; 32]) -> bool {
        match VerifyingKey::from_bytes(verifying_key) {
            Ok(key) => self.verify(&key),
            Err(_) => false,
        }
    }

    /// Verify against a [`TrustStore`] using the same rotation-window and
    /// revocation rules as capsule signatures.
    pub fn verify_in_store(&self, store: &TrustStore, now: Option<u64>) -> Result<(), ScpError> {
        store.verify_signed_policy(self, now)
    }

    /// Canonical binary encoding of the signed bundle.
    pub fn encode(&self) -> Result<Vec<u8>, ScpError> {
        validate_policy(&self.policy)?;
        validate_short_str(&self.signer_id, "signer id")?;
        if self.algorithm != SIGNATURE_ALGORITHM_ED25519 {
            return Err(ScpError::InvalidSignature(format!(
                "unsupported algorithm {}",
                self.algorithm
            )));
        }
        if self.policy_hash != self.policy.hash() {
            return Err(ScpError::PolicyHashMismatch);
        }
        let mut grants: Vec<&CapabilityGrant> = self.policy.allowed_capabilities.iter().collect();
        grants.sort_by(|a, b| compare_grants(a, b));
        let count = u32::try_from(grants.len())
            .map_err(|_| ScpError::LimitExceeded("too many capability grants".into()))?;
        let signer = self.signer_id.as_bytes();
        let signer_len = u16::try_from(signer.len())
            .map_err(|_| ScpError::LimitExceeded("signer id too long".into()))?;
        let mut out = Vec::new();
        out.extend_from_slice(&POLICY_BUNDLE_MAGIC);
        out.extend_from_slice(&POLICY_BUNDLE_VERSION.to_le_bytes());
        out.extend_from_slice(&self.algorithm.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&self.policy.allowed_effects.bits().to_le_bytes());
        out.extend_from_slice(&self.policy.max_fuel.to_le_bytes());
        out.extend_from_slice(&self.policy.max_memory.to_le_bytes());
        out.extend_from_slice(self.policy_hash.as_bytes());
        out.extend_from_slice(&count.to_le_bytes());
        for grant in grants {
            for field in [
                grant.capability_id.as_str(),
                grant.resource_id.as_str(),
                grant.operation.as_str(),
                grant.scope.as_str(),
                grant.revocation_id.as_str(),
            ] {
                let len = u16::try_from(field.len())
                    .map_err(|_| ScpError::LimitExceeded("policy field too long".into()))?;
                out.extend_from_slice(&len.to_le_bytes());
            }
            out.extend_from_slice(&grant.quota.to_le_bytes());
            out.extend_from_slice(&grant.expiry.to_le_bytes());
            out.push(grant.delegation_policy);
            for field in [
                grant.capability_id.as_bytes(),
                grant.resource_id.as_bytes(),
                grant.operation.as_bytes(),
                grant.scope.as_bytes(),
                grant.revocation_id.as_bytes(),
            ] {
                out.extend_from_slice(field);
            }
        }
        out.extend_from_slice(&signer_len.to_le_bytes());
        out.extend_from_slice(signer);
        out.extend_from_slice(&self.signature);
        Ok(out)
    }

    /// Decode and structurally validate a signed policy bundle.
    ///
    /// Rejects bad magic, unsupported versions or algorithms, non-zero
    /// reserved fields, unknown effect bits, over-long or non-canonical grants,
    /// trailing bytes, and a policy whose hash differs from the embedded
    /// `policy_hash`. It does not verify the signature (no key is supplied);
    /// call [`SignedPolicy::verify`] or [`SignedPolicy::verify_in_store`].
    pub fn decode(bytes: &[u8]) -> Result<Self, ScpError> {
        let mut reader = Reader::new(bytes);
        if reader.take(8)? != POLICY_BUNDLE_MAGIC {
            return Err(ScpError::Malformed("bad policy bundle magic".into()));
        }
        let version = reader.u16()?;
        if version != POLICY_BUNDLE_VERSION {
            return Err(ScpError::Malformed(format!(
                "unsupported policy bundle version {version}"
            )));
        }
        let algorithm = reader.u16()?;
        if algorithm != SIGNATURE_ALGORITHM_ED25519 {
            return Err(ScpError::InvalidSignature(format!(
                "unsupported algorithm {algorithm}"
            )));
        }
        if reader.u32()? != 0 {
            return Err(ScpError::Malformed(
                "policy bundle reserved flags must be zero".into(),
            ));
        }
        let effects_bits = reader.u64()?;
        let max_fuel = reader.u64()?;
        let max_memory = reader.u64()?;
        let hash_bytes = reader.take(32)?;
        let mut embedded_hash = [0u8; 32];
        embedded_hash.copy_from_slice(hash_bytes);
        let policy_hash = Hash256::from_bytes(embedded_hash);
        let count = reader.u32()? as usize;
        if count > MAX_POLICY_CAPABILITIES {
            return Err(ScpError::LimitExceeded(format!(
                "policy bundle has more than {MAX_POLICY_CAPABILITIES} capability grants"
            )));
        }
        if count > reader.remaining() / POLICY_GRANT_MIN_BYTES {
            return Err(ScpError::Malformed(
                "policy bundle capability count exceeds payload".into(),
            ));
        }
        let mut capabilities: Vec<CapabilityGrant> = Vec::with_capacity(count);
        let mut previous: Option<CapabilityGrant> = None;
        for _ in 0..count {
            let capability_id_len = reader.u16()? as usize;
            let resource_id_len = reader.u16()? as usize;
            let operation_len = reader.u16()? as usize;
            let scope_len = reader.u16()? as usize;
            let revocation_id_len = reader.u16()? as usize;
            for (len, what) in [
                (capability_id_len, "capability id"),
                (resource_id_len, "resource id"),
                (operation_len, "capability operation"),
                (scope_len, "capability scope"),
                (revocation_id_len, "revocation id"),
            ] {
                if len > MAX_NAME_LEN {
                    return Err(ScpError::LimitExceeded(format!("{what} too long")));
                }
            }
            let quota = reader.u64()?;
            let expiry = reader.u64()?;
            let delegation = reader.take(1)?[0];
            let capability_id = reader.utf8(capability_id_len)?;
            let resource_id = reader.utf8(resource_id_len)?;
            let operation = reader.utf8(operation_len)?;
            let scope = reader.utf8(scope_len)?;
            let revocation_id = reader.utf8(revocation_id_len)?;
            let grant = CapabilityGrant {
                capability_id,
                resource_id,
                operation,
                scope,
                quota,
                expiry,
                delegation_policy: delegation,
                revocation_id,
            };
            validate_capability_grant(&grant)?;
            if let Some(previous_grant) = &previous {
                if compare_grants(previous_grant, &grant) == std::cmp::Ordering::Greater {
                    return Err(ScpError::NonCanonical(
                        "policy bundle capability grants are not in canonical order".into(),
                    ));
                }
            }
            previous = Some(grant.clone());
            capabilities.push(grant);
        }
        let signer_len = reader.u16()? as usize;
        if signer_len > MAX_NAME_LEN {
            return Err(ScpError::LimitExceeded("signer id too long".into()));
        }
        let signer_id = reader.utf8(signer_len)?;
        validate_short_str(&signer_id, "signer id")?;
        let signature_bytes = reader.take(64)?;
        let mut signature = [0u8; 64];
        signature.copy_from_slice(signature_bytes);
        if !reader.is_empty() {
            return Err(ScpError::Malformed(
                "trailing bytes after policy bundle".into(),
            ));
        }
        let allowed_effects = EffectSet::from_bits(effects_bits)
            .ok_or_else(|| ScpError::Malformed("policy bundle has unknown effect bits".into()))?;
        let policy = VerifyPolicy {
            allowed_effects,
            allowed_capabilities: capabilities,
            max_fuel,
            max_memory,
        };
        if policy.hash() != policy_hash {
            return Err(ScpError::PolicyHashMismatch);
        }
        Ok(Self {
            policy,
            policy_hash,
            algorithm,
            signer_id,
            signature,
        })
    }
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

fn validate_name(name: &str) -> Result<(), ScpError> {
    if name.is_empty() || name.len() > MAX_NAME_LEN {
        return Err(ScpError::LimitExceeded(format!(
            "module name must be 1..={MAX_NAME_LEN} bytes"
        )));
    }
    if name.chars().any(|c| c.is_control()) {
        return Err(ScpError::Malformed(
            "module name contains control characters".into(),
        ));
    }
    Ok(())
}

fn validate_short_str(value: &str, what: &str) -> Result<(), ScpError> {
    if value.len() > MAX_NAME_LEN {
        return Err(ScpError::LimitExceeded(format!("{what} too long")));
    }
    if value.chars().any(|c| c == '\0') {
        return Err(ScpError::Malformed(format!("{what} contains NUL")));
    }
    Ok(())
}

fn validate_field(value: &str, what: &str) -> Result<(), ScpError> {
    if value.len() > MAX_FIELD_LEN {
        return Err(ScpError::LimitExceeded(format!("{what} too long")));
    }
    Ok(())
}

/// Bounds-checked, panic-free reader for untrusted capsule bytes.
struct Reader<'a> {
    data: &'a [u8],
    position: usize,
}

impl<'a> Reader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, position: 0 }
    }

    fn take(&mut self, length: usize) -> Result<&'a [u8], ScpError> {
        let end = self
            .position
            .checked_add(length)
            .ok_or_else(|| ScpError::Malformed("offset overflow".into()))?;
        let slice = self
            .data
            .get(self.position..end)
            .ok_or_else(|| ScpError::Malformed("unexpected end of capsule".into()))?;
        self.position = end;
        Ok(slice)
    }

    fn u16(&mut self) -> Result<u16, ScpError> {
        let bytes = self.take(2)?;
        Ok(u16::from_le_bytes([bytes[0], bytes[1]]))
    }

    fn u32(&mut self) -> Result<u32, ScpError> {
        let bytes = self.take(4)?;
        Ok(u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
    }

    fn u64(&mut self) -> Result<u64, ScpError> {
        let bytes = self.take(8)?;
        let mut array = [0u8; 8];
        array.copy_from_slice(bytes);
        Ok(u64::from_le_bytes(array))
    }

    fn utf8(&mut self, length: usize) -> Result<String, ScpError> {
        let bytes = self.take(length)?;
        String::from_utf8(bytes.to_vec())
            .map_err(|_| ScpError::Malformed("field is not valid UTF-8".into()))
    }

    fn remaining(&self) -> usize {
        self.data.len().saturating_sub(self.position)
    }

    fn is_empty(&self) -> bool {
        self.position == self.data.len()
    }
}
