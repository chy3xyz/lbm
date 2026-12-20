//! P2-4 capability delegation chains for LBM 0.1.
//!
//! `delegation_policy` in a 0.1 capability grant is an opaque tag: the
//! verifier only records it, and the runtime never interprets it
//! ([EFFECT-0.1 §6](../specification/EFFECT-0.1.md)). This crate adds an
//! **additive, host-side delegation protocol** ([ADR-029](../decisions/ADR-029-capability-delegation.md)):
//! a chain of signed, monotonically attenuating *delegation tokens* that lets
//! a principal hand a narrower capability to an agent, which can hand an even
//! narrower one to another agent, while the host can verify the whole chain
//! before use.
//!
//! Nothing in the 0.1 module format, verifier, interpreter or pinned fixtures
//! changes. Tokens are separate artifacts that live beside modules; a host
//! verifies a chain, takes the leaf token's effective grant and uses it as a
//! policy grant for module verification/execution (or compares it against a
//! module's declared grant with [`VerifiedChain::check_module_grant`]).
//!
//! ## Token semantics
//!
//! Each token carries one [`CapabilityGrant`] and is signed with Ed25519 by its
//! issuer (the *delegator*). The token names the *delegatee* and pins the
//! delegatee's Ed25519 public key, so the next token's signature can be checked
//! against the key named in its parent — no separate key lookup is needed for
//! intermediate hops. Only the root token is anchored in a [`TrustStore`] (same
//! rotation, validity-window and revocation rules as capsules and signed
//! policies).
//!
//! Attenuation rules (each hop must satisfy all of them):
//!
//! * the child grant must be covered by the parent grant under
//!   [`lbm_capability::grant_covers`] (ids, operation, scope prefix, quota,
//!   expiry and inherited `revocation_id`);
//! * **delegation-policy bits only narrow**: this protocol assigns bit 0 of
//!   `delegation_policy` the meaning `DELEGATION_ALLOWED`
//!   ([`DELEGATION_ALLOWED`]); a parent without that bit cannot issue a child
//!   token at all, and a child may never set a bit its parent does not have;
//!   any other bit is rejected as [`DelegationError::UnsupportedPolicy`];
//! * token time windows `[not_before, not_after]` (Unix seconds, `0` =
//!   unbounded on that side) must lie inside the parent's window; verifying a
//!   bounded token without a clock fails closed;
//! * `depth` equals the token's index in the chain (root = 0) and may not
//!   exceed [`MAX_CHAIN_DEPTH`];
//! * `parent` is the parent token's id (`SHA-256("LBM-DELEGATION-TOKEN-V0.1" ||
//!   unsigned body)`), all-zero for the root; `delegator` / `delegator_key`
//!   must equal the parent's `delegatee` / `delegatee_key`.
//!
//! ## Wire format (all integers little-endian, version 1)
//!
//! ```text
//! magic "LBMDEL01" [8] | version u16 = 1 | algorithm u16 = 1 | depth u16 |
//! reserved u32 = 0 | parent [32] | delegator_key [32] | delegatee_key [32] |
//! not_before u64 | not_after u64 | nonce [16] |
//! delegator_len u16 | delegatee_len u16 | capability_id_len u16 |
//! resource_id_len u16 | operation_len u16 | scope_len u16 |
//! revocation_id_len u16 | quota u64 | expiry u64 | delegation_policy u8 |
//! delegator utf8 | delegatee utf8 | capability_id utf8 | resource_id utf8 |
//! operation utf8 | scope utf8 | revocation_id utf8 | signature [64]
//! ```
//!
//! `token_id = SHA-256("LBM-DELEGATION-TOKEN-V0.1" || body before signature)`
//! and the signature is Ed25519 over
//! `"LBM-DELEGATION-SIGNATURE-V0.1" || token_id[32]`.
//!
//! ## Honest boundaries
//!
//! * This is an **additive host-side protocol**, not a module-format feature.
//!   Modules cannot receive or trade tokens at runtime; 0.1 has no
//!   inter-procedural capability flow.
//! * The 0.1 verifier still uses [`lbm_capability::grant_covers`], which
//!   ignores the opaque `delegation_policy` tag for historical compatibility.
//!   Hosts that want the delegation lattice to bind module grants must call
//!   [`VerifiedChain::check_module_grant`] (for example, by normalising leaf
//!   grants to tag `0` before handing them to the verifier).
//! * Token validity windows are only enforced when a chain is verified with a
//!   clock; an unbounded token (`0`/`0`) works without one, a bounded token
//!   fails closed without a clock, and the leaf grant's `expiry` is still
//!   enforced by the runtime's logical clock as before.
//! * Revocation is explicit: hosts check token ids and grant revocation ids
//!   through [`RevocationList`] at verification time and via the runtime
//!   `is_revoked` oracle at call time. There is no network revocation service.

#![forbid(unsafe_code)]
#![deny(missing_docs)]

use std::collections::BTreeSet;
use std::fmt;

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use lbm_capability::{grant_covers, is_supported_operation};
use lbm_core::Hash256;
use lbm_hash::sha256_parts;
use lbm_ir::CapabilityGrant;
use lbm_scp::{ScpError, TrustStore};
use serde::{Deserialize, Serialize};
use thiserror::Error;

pub mod campaign;

/// Schema identifier for the CLI's single-action JSON output.
pub const ACTION_SCHEMA: &str = "lbm-delegation-action/1";

/// Magic bytes at the start of an encoded delegation token.
pub const TOKEN_MAGIC: [u8; 8] = *b"LBMDEL01";

/// Version of the delegation token wire format implemented here.
pub const TOKEN_VERSION: u16 = 1;

/// Signature algorithm id: Ed25519 (matches `lbm-scp`).
pub const SIGNATURE_ALGORITHM_ED25519: u16 = 1;

/// Domain separator for token ids.
pub const TOKEN_DOMAIN: &[u8] = b"LBM-DELEGATION-TOKEN-V0.1";

/// Domain separator for token signatures.
pub const SIGNATURE_DOMAIN: &[u8] = b"LBM-DELEGATION-SIGNATURE-V0.1";

/// Maximum `depth` of a token (root = 0), i.e. at most eight delegation hops
/// below the root token.
pub const MAX_CHAIN_DEPTH: usize = 8;

/// `delegation_policy` bit meaning "this grant may be delegated further".
pub const DELEGATION_ALLOWED: u8 = 0x01;

/// The set of `delegation_policy` bits this protocol assigns a meaning to.
pub const DELEGATION_POLICY_KNOWN: u8 = DELEGATION_ALLOWED;

/// Maximum byte length of any string field in a token.
pub const MAX_NAME_LEN: usize = 256;

/// Maximum total encoded size of a token, in bytes.
pub const MAX_TOKEN_BYTES: usize = 2048;

/// Errors raised while issuing, decoding or verifying delegation tokens.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum DelegationError {
    /// A token field or framing fact is invalid.
    #[error("malformed delegation token: {0}")]
    Malformed(String),
    /// The encoded token ends before a required field.
    #[error("truncated token: need {needed} bytes, have {available}")]
    Truncated {
        /// Bytes required.
        needed: usize,
        /// Bytes available.
        available: usize,
    },
    /// The magic bytes are not `LBMDEL01`.
    #[error("bad token magic: expected LBMDEL01")]
    BadMagic,
    /// The token version is not supported.
    #[error("unsupported token version {0}")]
    UnsupportedVersion(u16),
    /// The signature algorithm is not Ed25519.
    #[error("unsupported signature algorithm {0}")]
    UnsupportedAlgorithm(u16),
    /// `delegation_policy` uses bits without an assigned meaning.
    #[error("unsupported delegation_policy bits 0x{0:02x}")]
    UnsupportedPolicy(u8),
    /// The grant's operation is outside the supported capability vocabulary.
    #[error("unsupported grant operation '{0}'")]
    UnsupportedOperation(String),
    /// A bounded field exceeds its limit or the token is too large.
    #[error("limit exceeded: {0}")]
    LimitExceeded(String),
    /// A chain must contain at least one token.
    #[error("empty delegation chain")]
    EmptyChain,
    /// The chain (or the token being issued) exceeds the depth limit.
    #[error("chain depth {depth} exceeds maximum {max}")]
    ChainTooDeep {
        /// Attempted or found depth.
        depth: usize,
        /// Maximum allowed depth ([`MAX_CHAIN_DEPTH`]).
        max: usize,
    },
    /// A token's `depth` field does not match its position in the chain.
    #[error("token at index {index} has depth {found}, expected {expected}")]
    DepthMismatch {
        /// Zero-based position in the chain.
        index: usize,
        /// Expected depth (= index).
        expected: u16,
        /// Stored depth.
        found: u16,
    },
    /// A token's `parent` does not equal the previous token's id (or the root
    /// token's `parent` is not all-zero).
    #[error("token at index {index} does not link to its parent token id")]
    ParentLinkMismatch {
        /// Zero-based position in the chain.
        index: usize,
    },
    /// A token's `delegator` / `delegator_key` is not the previous token's
    /// `delegatee` / `delegatee_key`.
    #[error("token at index {index} is not issued by the previous delegatee")]
    SignerLinkMismatch {
        /// Zero-based position in the chain.
        index: usize,
    },
    /// A token's grant widens its parent's grant or delegation-policy bits.
    #[error("token at index {index} widens its parent grant: {detail}")]
    AttenuationViolation {
        /// Zero-based position in the chain.
        index: usize,
        /// Deterministic explanation.
        detail: String,
    },
    /// The parent grant does not carry [`DELEGATION_ALLOWED`].
    #[error("token at index {index} cannot delegate: parent grant has no DELEGATION_ALLOWED bit")]
    DelegationNotAllowed {
        /// Zero-based position in the chain.
        index: usize,
    },
    /// An Ed25519 signature did not verify.
    #[error("token at index {index} signature is invalid: {detail}")]
    InvalidSignature {
        /// Zero-based position in the chain.
        index: usize,
        /// Deterministic explanation.
        detail: String,
    },
    /// The signing key passed to `delegate` is not the parent's delegatee key.
    #[error("delegation signing key does not match the parent delegatee key")]
    SignerKeyMismatch,
    /// The root signer id is not present in the trust store.
    #[error("root signer '{0}' is not in the trust store")]
    UnknownRootSigner(String),
    /// Every key of the root signer is revoked.
    #[error("root signer '{0}' is revoked")]
    RootSignerRevoked(String),
    /// The root signer's key is outside its validity window, or no clock was
    /// supplied for a time-bounded key.
    #[error("root key for '{0}' is outside its validity window or no clock was supplied")]
    RootSignatureOutsideValidity(String),
    /// Any other root-signature rejection reported by the trust store.
    #[error("root signature rejected: {0}")]
    RootRejected(String),
    /// A token id in the chain is revoked.
    #[error("token at index {index} ({token_id}) is revoked")]
    TokenRevoked {
        /// Zero-based position in the chain.
        index: usize,
        /// Hex id of the revoked token.
        token_id: String,
    },
    /// A grant's `revocation_id` is revoked.
    #[error("grant revocation id '{0}' is revoked")]
    GrantRevoked(String),
    /// A token has a time window but verification was given no clock.
    #[error("token at index {index} has a time window but no clock was supplied")]
    ClockRequired {
        /// Zero-based position in the chain.
        index: usize,
    },
    /// The clock is before the token's `not_before`.
    #[error("token at index {index} is not valid before {not_before}")]
    NotYetValid {
        /// Zero-based position in the chain.
        index: usize,
        /// Start of the token window.
        not_before: u64,
    },
    /// The clock is after the token's `not_after`.
    #[error("token at index {index} expired after {not_after}")]
    Expired {
        /// Zero-based position in the chain.
        index: usize,
        /// End of the token window.
        not_after: u64,
    },
    /// The clock is after the grant's logical `expiry`.
    #[error("grant at index {index} expired after {expiry}")]
    GrantExpired {
        /// Zero-based position in the chain.
        index: usize,
        /// Grant expiry.
        expiry: u64,
    },
    /// `not_before` is after `not_after` on a token.
    #[error("invalid time window: not_before {not_before} is after not_after {not_after}")]
    InvalidWindow {
        /// Start of the window.
        not_before: u64,
        /// End of the window.
        not_after: u64,
    },
    /// A caller-supplied request or argument is invalid.
    #[error("invalid request: {0}")]
    Request(String),
    /// JSON serialization or parsing failed.
    #[error("json error: {0}")]
    Json(String),
    /// File system operation failed.
    #[error("io error: {0}")]
    Io(String),
}

impl DelegationError {
    /// Stable machine-readable error code recorded in reports.
    pub fn code(&self) -> &'static str {
        match self {
            Self::Malformed(_) => "MALFORMED",
            Self::Truncated { .. } => "TRUNCATED",
            Self::BadMagic => "BAD_MAGIC",
            Self::UnsupportedVersion(_) => "UNSUPPORTED_VERSION",
            Self::UnsupportedAlgorithm(_) => "UNSUPPORTED_ALGORITHM",
            Self::UnsupportedPolicy(_) => "UNSUPPORTED_DELEGATION_POLICY",
            Self::UnsupportedOperation(_) => "UNSUPPORTED_OPERATION",
            Self::LimitExceeded(_) => "LIMIT_EXCEEDED",
            Self::EmptyChain => "EMPTY_CHAIN",
            Self::ChainTooDeep { .. } => "CHAIN_TOO_DEEP",
            Self::DepthMismatch { .. } => "DEPTH_MISMATCH",
            Self::ParentLinkMismatch { .. } => "PARENT_LINK_MISMATCH",
            Self::SignerLinkMismatch { .. } => "SIGNER_LINK_MISMATCH",
            Self::AttenuationViolation { .. } => "ATTENUATION_VIOLATION",
            Self::DelegationNotAllowed { .. } => "DELEGATION_NOT_ALLOWED",
            Self::InvalidSignature { .. } => "INVALID_SIGNATURE",
            Self::SignerKeyMismatch => "SIGNER_KEY_MISMATCH",
            Self::UnknownRootSigner(_) => "UNKNOWN_ROOT_SIGNER",
            Self::RootSignerRevoked(_) => "ROOT_SIGNER_REVOKED",
            Self::RootSignatureOutsideValidity(_) => "ROOT_SIGNATURE_OUTSIDE_VALIDITY",
            Self::RootRejected(_) => "ROOT_REJECTED",
            Self::TokenRevoked { .. } => "TOKEN_REVOKED",
            Self::GrantRevoked(_) => "GRANT_REVOKED",
            Self::ClockRequired { .. } => "CLOCK_REQUIRED",
            Self::NotYetValid { .. } => "NOT_YET_VALID",
            Self::Expired { .. } => "EXPIRED",
            Self::GrantExpired { .. } => "GRANT_EXPIRED",
            Self::InvalidWindow { .. } => "INVALID_WINDOW",
            Self::Request(_) => "REQUEST",
            Self::Json(_) => "JSON",
            Self::Io(_) => "IO",
        }
    }
}

/// JSON shape of a capability grant, matching the executable schema in
/// `lbm-vectors` and the `CapabilityGrant` fields.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GrantSpec {
    /// Capability kind or `"*"`.
    pub capability_id: String,
    /// Resource identifier or `"*"`.
    pub resource_id: String,
    /// Operation from the supported vocabulary.
    pub operation: String,
    /// Scope string (`"*"`, empty, or a path prefix).
    pub scope: String,
    /// Usage quota (`0` = unlimited).
    #[serde(default)]
    pub quota: u64,
    /// Logical expiry (`0` = never).
    #[serde(default)]
    pub expiry: u64,
    /// Delegation-policy tag bits.
    #[serde(default)]
    pub delegation_policy: u8,
    /// Revocation identifier (empty = none).
    #[serde(default)]
    pub revocation_id: String,
}

impl GrantSpec {
    /// Snapshot a grant into its JSON shape.
    pub fn from_grant(grant: &CapabilityGrant) -> Self {
        Self {
            capability_id: grant.capability_id.clone(),
            resource_id: grant.resource_id.clone(),
            operation: grant.operation.clone(),
            scope: grant.scope.clone(),
            quota: grant.quota,
            expiry: grant.expiry,
            delegation_policy: grant.delegation_policy,
            revocation_id: grant.revocation_id.clone(),
        }
    }

    /// Convert the JSON shape back into a grant.
    pub fn to_grant(&self) -> CapabilityGrant {
        CapabilityGrant {
            capability_id: self.capability_id.clone(),
            resource_id: self.resource_id.clone(),
            operation: self.operation.clone(),
            scope: self.scope.clone(),
            quota: self.quota,
            expiry: self.expiry,
            delegation_policy: self.delegation_policy,
            revocation_id: self.revocation_id.clone(),
        }
    }
}

/// Parameters for issuing one delegation token.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TokenSpec {
    /// Signer id of the delegatee (the next holder).
    pub delegatee: String,
    /// Ed25519 public key of the delegatee.
    pub delegatee_key: [u8; 32],
    /// Grant this token delegates (must be covered by the parent grant).
    pub grant: CapabilityGrant,
    /// Start of the token validity window in Unix seconds (`0` = unbounded).
    pub not_before: u64,
    /// End of the token validity window in Unix seconds (`0` = unbounded).
    pub not_after: u64,
    /// 16-byte uniqueness nonce.
    pub nonce: [u8; 16],
}

impl TokenSpec {
    /// Build a spec with unbounded time (`0`/`0`) and an all-zero nonce.
    pub fn new(
        delegatee: impl Into<String>,
        delegatee_key: [u8; 32],
        grant: CapabilityGrant,
    ) -> Self {
        Self {
            delegatee: delegatee.into(),
            delegatee_key,
            grant,
            not_before: 0,
            not_after: 0,
            nonce: [0u8; 16],
        }
    }

    /// Restrict the validity window (Unix seconds, `0` = unbounded).
    pub fn with_window(mut self, not_before: u64, not_after: u64) -> Self {
        self.not_before = not_before;
        self.not_after = not_after;
        self
    }

    /// Set the 16-byte nonce.
    pub fn with_nonce(mut self, nonce: [u8; 16]) -> Self {
        self.nonce = nonce;
        self
    }
}

/// A signed, attenuating capability delegation token.
///
/// Fields are private: every token is produced by [`DelegationToken::issue_root`],
/// [`DelegationToken::delegate`] or [`DelegationToken::decode`], which validate
/// structure, grant policy bits, windows and name lengths, and compute the
/// token id. Accessors expose the contents.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DelegationToken {
    algorithm: u16,
    depth: u16,
    parent: Hash256,
    delegator: String,
    delegator_key: [u8; 32],
    delegatee: String,
    delegatee_key: [u8; 32],
    grant: CapabilityGrant,
    not_before: u64,
    not_after: u64,
    nonce: [u8; 16],
    signature: [u8; 64],
    token_id: Hash256,
}

fn validate_name(value: &str, what: &str) -> Result<(), DelegationError> {
    if value.is_empty() {
        return Err(DelegationError::Malformed(format!("{what} is empty")));
    }
    if value.len() > MAX_NAME_LEN {
        return Err(DelegationError::LimitExceeded(format!(
            "{what} is longer than {MAX_NAME_LEN} bytes"
        )));
    }
    Ok(())
}

fn validate_grant_field(value: &str, what: &str) -> Result<(), DelegationError> {
    if value.len() > MAX_NAME_LEN {
        return Err(DelegationError::LimitExceeded(format!(
            "{what} is longer than {MAX_NAME_LEN} bytes"
        )));
    }
    Ok(())
}

fn validate_grant(grant: &CapabilityGrant) -> Result<(), DelegationError> {
    if grant.delegation_policy & !DELEGATION_POLICY_KNOWN != 0 {
        return Err(DelegationError::UnsupportedPolicy(grant.delegation_policy));
    }
    if !is_supported_operation(&grant.operation) {
        return Err(DelegationError::UnsupportedOperation(
            grant.operation.clone(),
        ));
    }
    validate_grant_field(&grant.capability_id, "capability id")?;
    validate_grant_field(&grant.resource_id, "resource id")?;
    validate_grant_field(&grant.operation, "operation")?;
    validate_grant_field(&grant.scope, "scope")?;
    validate_grant_field(&grant.revocation_id, "revocation id")?;
    Ok(())
}

fn validate_window(not_before: u64, not_after: u64) -> Result<(), DelegationError> {
    if not_before != 0 && not_after != 0 && not_before > not_after {
        return Err(DelegationError::InvalidWindow {
            not_before,
            not_after,
        });
    }
    Ok(())
}

/// Check that `child` narrows `parent` in both the `grant_covers` lattice and
/// the delegation-policy bit lattice.
fn check_attenuation(
    parent: &CapabilityGrant,
    child: &CapabilityGrant,
    index: usize,
) -> Result<(), DelegationError> {
    validate_grant(child)?;
    if child.delegation_policy & !parent.delegation_policy != 0 {
        return Err(DelegationError::AttenuationViolation {
            index,
            detail: format!(
                "delegation_policy 0x{:02x} is not a subset of parent 0x{:02x}",
                child.delegation_policy, parent.delegation_policy
            ),
        });
    }
    if !grant_covers(parent, child) {
        return Err(DelegationError::AttenuationViolation {
            index,
            detail: "grant is not covered by the parent grant".into(),
        });
    }
    Ok(())
}

fn check_child_window(
    parent: &DelegationToken,
    not_before: u64,
    not_after: u64,
    index: usize,
) -> Result<(), DelegationError> {
    validate_window(not_before, not_after)?;
    if parent.not_before != 0 && (not_before == 0 || not_before < parent.not_before) {
        return Err(DelegationError::AttenuationViolation {
            index,
            detail: "not_before widens the parent window".into(),
        });
    }
    if parent.not_after != 0 && (not_after == 0 || not_after > parent.not_after) {
        return Err(DelegationError::AttenuationViolation {
            index,
            detail: "not_after widens the parent window".into(),
        });
    }
    Ok(())
}

fn signature_payload(token_id: &Hash256) -> Vec<u8> {
    let mut payload = Vec::with_capacity(SIGNATURE_DOMAIN.len() + 32);
    payload.extend_from_slice(SIGNATURE_DOMAIN);
    payload.extend_from_slice(token_id.as_bytes());
    payload
}

impl DelegationToken {
    /// Issue a root token: the token's `delegator` is `delegator` and its
    /// signing key is `signing_key`; its `parent` is all-zero and its `depth`
    /// is `0`.
    pub fn issue_root(
        signing_key: &SigningKey,
        delegator: &str,
        spec: TokenSpec,
    ) -> Result<Self, DelegationError> {
        validate_name(delegator, "delegator")?;
        validate_name(&spec.delegatee, "delegatee")?;
        validate_grant(&spec.grant)?;
        validate_window(spec.not_before, spec.not_after)?;
        VerifyingKey::from_bytes(&spec.delegatee_key)
            .map_err(|_| DelegationError::Malformed("invalid delegatee public key".into()))?;
        let delegator_key = signing_key.verifying_key().to_bytes();
        let mut token = Self {
            algorithm: SIGNATURE_ALGORITHM_ED25519,
            depth: 0,
            parent: Hash256::ZERO,
            delegator: delegator.to_string(),
            delegator_key,
            delegatee: spec.delegatee,
            delegatee_key: spec.delegatee_key,
            grant: spec.grant,
            not_before: spec.not_before,
            not_after: spec.not_after,
            nonce: spec.nonce,
            signature: [0u8; 64],
            token_id: Hash256::ZERO,
        };
        let unsigned = token.encode_unsigned()?;
        token.token_id = sha256_parts(&[TOKEN_DOMAIN, &unsigned]);
        let signature = signing_key.sign(&signature_payload(&token.token_id));
        token.signature = signature.to_bytes();
        Ok(token)
    }

    /// Issue a child token delegated by this token's delegatee.
    ///
    /// `signing_key` must be the private key of this token's `delegatee_key`.
    /// The parent grant must carry [`DELEGATION_ALLOWED`]; the child grant,
    /// its delegation-policy bits and its time window may only narrow the
    /// parent's; `depth` becomes `depth + 1` and must not exceed
    /// [`MAX_CHAIN_DEPTH`].
    pub fn delegate(
        &self,
        signing_key: &SigningKey,
        spec: TokenSpec,
    ) -> Result<Self, DelegationError> {
        if signing_key.verifying_key().to_bytes() != self.delegatee_key {
            return Err(DelegationError::SignerKeyMismatch);
        }
        validate_name(&spec.delegatee, "delegatee")?;
        let index = usize::from(self.depth) + 1;
        if index > MAX_CHAIN_DEPTH {
            return Err(DelegationError::ChainTooDeep {
                depth: index,
                max: MAX_CHAIN_DEPTH,
            });
        }
        if self.grant.delegation_policy & DELEGATION_ALLOWED == 0 {
            return Err(DelegationError::DelegationNotAllowed { index });
        }
        check_attenuation(&self.grant, &spec.grant, index)?;
        check_child_window(self, spec.not_before, spec.not_after, index)?;
        VerifyingKey::from_bytes(&spec.delegatee_key)
            .map_err(|_| DelegationError::Malformed("invalid delegatee public key".into()))?;
        let mut token = Self {
            algorithm: SIGNATURE_ALGORITHM_ED25519,
            depth: u16::try_from(index).map_err(|_| {
                DelegationError::LimitExceeded("delegation depth does not fit in u16".into())
            })?,
            parent: self.token_id,
            delegator: self.delegatee.clone(),
            delegator_key: self.delegatee_key,
            delegatee: spec.delegatee,
            delegatee_key: spec.delegatee_key,
            grant: spec.grant,
            not_before: spec.not_before,
            not_after: spec.not_after,
            nonce: spec.nonce,
            signature: [0u8; 64],
            token_id: Hash256::ZERO,
        };
        let unsigned = token.encode_unsigned()?;
        token.token_id = sha256_parts(&[TOKEN_DOMAIN, &unsigned]);
        let signature = signing_key.sign(&signature_payload(&token.token_id));
        token.signature = signature.to_bytes();
        Ok(token)
    }

    /// Signature algorithm id.
    pub fn algorithm(&self) -> u16 {
        self.algorithm
    }

    /// Depth of this token in its chain (root = 0).
    pub fn depth(&self) -> u16 {
        self.depth
    }

    /// Parent token id, all-zero for a root token.
    pub fn parent(&self) -> Hash256 {
        self.parent
    }

    /// Signer id of the issuer (for a non-root token, the parent's delegatee).
    pub fn delegator(&self) -> &str {
        &self.delegator
    }

    /// Ed25519 public key of the issuer.
    pub fn delegator_key(&self) -> [u8; 32] {
        self.delegator_key
    }

    /// Signer id of the recipient.
    pub fn delegatee(&self) -> &str {
        &self.delegatee
    }

    /// Ed25519 public key of the recipient.
    pub fn delegatee_key(&self) -> [u8; 32] {
        self.delegatee_key
    }

    /// Grant delegated by this token.
    pub fn grant(&self) -> &CapabilityGrant {
        &self.grant
    }

    /// Start of the token validity window (`0` = unbounded).
    pub fn not_before(&self) -> u64 {
        self.not_before
    }

    /// End of the token validity window (`0` = unbounded).
    pub fn not_after(&self) -> u64 {
        self.not_after
    }

    /// 16-byte uniqueness nonce.
    pub fn nonce(&self) -> [u8; 16] {
        self.nonce
    }

    /// Raw 64-byte Ed25519 signature.
    pub fn signature(&self) -> [u8; 64] {
        self.signature
    }

    /// Token id: `SHA-256("LBM-DELEGATION-TOKEN-V0.1" || unsigned body)`.
    pub fn token_id(&self) -> Hash256 {
        self.token_id
    }

    /// The exact message the token signature covers:
    /// `"LBM-DELEGATION-SIGNATURE-V0.1" || token_id`.
    pub fn signing_payload(&self) -> Vec<u8> {
        signature_payload(&self.token_id)
    }

    /// True when this token's signature verifies under `key`.
    pub fn signed_by(&self, key: &VerifyingKey) -> bool {
        let Ok(signature) = Signature::from_slice(&self.signature) else {
            return false;
        };
        key.verify_strict(&self.signing_payload(), &signature)
            .is_ok()
    }

    fn encode_unsigned(&self) -> Result<Vec<u8>, DelegationError> {
        if self.algorithm != SIGNATURE_ALGORITHM_ED25519 {
            return Err(DelegationError::UnsupportedAlgorithm(self.algorithm));
        }
        validate_name(&self.delegator, "delegator")?;
        validate_name(&self.delegatee, "delegatee")?;
        validate_grant(&self.grant)?;
        validate_window(self.not_before, self.not_after)?;
        let mut out = Vec::with_capacity(256);
        out.extend_from_slice(&TOKEN_MAGIC);
        out.extend_from_slice(&TOKEN_VERSION.to_le_bytes());
        out.extend_from_slice(&self.algorithm.to_le_bytes());
        out.extend_from_slice(&self.depth.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(self.parent.as_bytes());
        out.extend_from_slice(&self.delegator_key);
        out.extend_from_slice(&self.delegatee_key);
        out.extend_from_slice(&self.not_before.to_le_bytes());
        out.extend_from_slice(&self.not_after.to_le_bytes());
        out.extend_from_slice(&self.nonce);
        let fields = [
            self.delegator.as_str(),
            self.delegatee.as_str(),
            self.grant.capability_id.as_str(),
            self.grant.resource_id.as_str(),
            self.grant.operation.as_str(),
            self.grant.scope.as_str(),
            self.grant.revocation_id.as_str(),
        ];
        for field in fields {
            let len = u16::try_from(field.len())
                .map_err(|_| DelegationError::LimitExceeded("string field too long".into()))?;
            out.extend_from_slice(&len.to_le_bytes());
        }
        out.extend_from_slice(&self.grant.quota.to_le_bytes());
        out.extend_from_slice(&self.grant.expiry.to_le_bytes());
        out.push(self.grant.delegation_policy);
        for field in fields {
            out.extend_from_slice(field.as_bytes());
        }
        Ok(out)
    }

    /// Canonical encoding of the signed token.
    pub fn encode(&self) -> Result<Vec<u8>, DelegationError> {
        let mut out = self.encode_unsigned()?;
        out.extend_from_slice(&self.signature);
        if out.len() > MAX_TOKEN_BYTES {
            return Err(DelegationError::LimitExceeded(format!(
                "token is {} bytes, maximum is {MAX_TOKEN_BYTES}",
                out.len()
            )));
        }
        Ok(out)
    }

    /// Decode and structurally validate an encoded token.
    ///
    /// Validates magic, version, algorithm, reserved field, bounds, string
    /// lengths, grant policy bits and operation vocabulary, time window,
    /// trailing bytes and the derived token id. It does **not** verify any
    /// signature: use [`verify_chain`] (or [`DelegationToken::signed_by`]) for
    /// that.
    pub fn decode(bytes: &[u8]) -> Result<Self, DelegationError> {
        if bytes.len() > MAX_TOKEN_BYTES {
            return Err(DelegationError::LimitExceeded(format!(
                "token is {} bytes, maximum is {MAX_TOKEN_BYTES}",
                bytes.len()
            )));
        }
        let mut reader = Reader::new(bytes);
        if reader.take(8)? != TOKEN_MAGIC {
            return Err(DelegationError::BadMagic);
        }
        let version = reader.u16()?;
        if version != TOKEN_VERSION {
            return Err(DelegationError::UnsupportedVersion(version));
        }
        let algorithm = reader.u16()?;
        if algorithm != SIGNATURE_ALGORITHM_ED25519 {
            return Err(DelegationError::UnsupportedAlgorithm(algorithm));
        }
        let depth = reader.u16()?;
        if reader.u32()? != 0 {
            return Err(DelegationError::Malformed(
                "reserved field must be zero".into(),
            ));
        }
        let parent = Hash256::from_bytes(reader.array32()?);
        let delegator_key = reader.array32()?;
        let delegatee_key = reader.array32()?;
        let not_before = reader.u64()?;
        let not_after = reader.u64()?;
        let nonce = reader.array16()?;
        let mut lens = [0usize; 7];
        for slot in &mut lens {
            *slot = usize::from(reader.u16()?);
        }
        let quota = reader.u64()?;
        let expiry = reader.u64()?;
        let delegation_policy = reader.take(1)?[0];
        for (len, what) in lens.iter().zip([
            "delegator",
            "delegatee",
            "capability id",
            "resource id",
            "operation",
            "scope",
            "revocation id",
        ]) {
            if *len > MAX_NAME_LEN {
                return Err(DelegationError::LimitExceeded(format!(
                    "{what} is longer than {MAX_NAME_LEN} bytes"
                )));
            }
        }
        let delegator = reader.utf8(lens[0])?;
        let delegatee = reader.utf8(lens[1])?;
        let capability_id = reader.utf8(lens[2])?;
        let resource_id = reader.utf8(lens[3])?;
        let operation = reader.utf8(lens[4])?;
        let scope = reader.utf8(lens[5])?;
        let revocation_id = reader.utf8(lens[6])?;
        let unsigned_len = reader.position();
        let signature = reader.array64()?;
        if !reader.is_empty() {
            return Err(DelegationError::Malformed(
                "trailing bytes after signature".into(),
            ));
        }
        validate_name(&delegator, "delegator")?;
        validate_name(&delegatee, "delegatee")?;
        validate_window(not_before, not_after)?;
        let grant = CapabilityGrant {
            capability_id,
            resource_id,
            operation,
            scope,
            quota,
            expiry,
            delegation_policy,
            revocation_id,
        };
        validate_grant(&grant)?;
        let token_id = sha256_parts(&[TOKEN_DOMAIN, &bytes[..unsigned_len]]);
        Ok(Self {
            algorithm,
            depth,
            parent,
            delegator,
            delegator_key,
            delegatee,
            delegatee_key,
            grant,
            not_before,
            not_after,
            nonce,
            signature,
            token_id,
        })
    }
}

impl fmt::Display for DelegationToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "token {} depth={} {} -> {} op={} scope={}",
            self.token_id.to_hex(),
            self.depth,
            self.delegator,
            self.delegatee,
            self.grant.operation,
            self.grant.scope
        )
    }
}

/// Set of revoked token ids and grant revocation ids checked during chain
/// verification.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RevocationList {
    tokens: BTreeSet<Hash256>,
    grants: BTreeSet<String>,
}

impl RevocationList {
    /// Empty revocation list.
    pub fn new() -> Self {
        Self::default()
    }

    /// Revoke one token by id; every chain containing that token is rejected.
    pub fn revoke_token(&mut self, token_id: Hash256) {
        self.tokens.insert(token_id);
    }

    /// Revoke a grant revocation id. Empty ids are ignored because an empty
    /// `revocation_id` means "no revocation id".
    pub fn revoke_grant(&mut self, revocation_id: impl Into<String>) {
        let id = revocation_id.into();
        if !id.is_empty() {
            self.grants.insert(id);
        }
    }

    /// True when `token_id` is revoked.
    pub fn is_token_revoked(&self, token_id: &Hash256) -> bool {
        self.tokens.contains(token_id)
    }

    /// True when `revocation_id` is revoked.
    pub fn is_grant_revoked(&self, revocation_id: &str) -> bool {
        !revocation_id.is_empty() && self.grants.contains(revocation_id)
    }

    /// Number of revoked entries (token ids plus grant ids).
    pub fn len(&self) -> usize {
        self.tokens.len() + self.grants.len()
    }

    /// True when nothing is revoked.
    pub fn is_empty(&self) -> bool {
        self.tokens.is_empty() && self.grants.is_empty()
    }
}

/// Result of verifying a delegation chain from a trusted root to a leaf.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedChain {
    tokens: Vec<DelegationToken>,
    effective: CapabilityGrant,
    chain_id: Hash256,
    root_token_id: Hash256,
    root: String,
    subject: String,
    depth: usize,
}

impl VerifiedChain {
    /// Tokens from root to leaf.
    pub fn tokens(&self) -> &[DelegationToken] {
        &self.tokens
    }

    /// Leaf grant: the authority that survived every attenuation hop.
    pub fn effective_grant(&self) -> &CapabilityGrant {
        &self.effective
    }

    /// Id of the leaf token, usable as a revocation handle or audit key.
    pub fn chain_id(&self) -> Hash256 {
        self.chain_id
    }

    /// Id of the root token.
    pub fn root_token_id(&self) -> Hash256 {
        self.root_token_id
    }

    /// Signer id of the trusted root delegator.
    pub fn root(&self) -> &str {
        &self.root
    }

    /// Signer id of the leaf delegatee.
    pub fn subject(&self) -> &str {
        &self.subject
    }

    /// Number of delegation hops below the root (`tokens.len() - 1`).
    pub fn depth(&self) -> usize {
        self.depth
    }

    /// Check that a module's declared grant stays inside this chain's leaf
    /// grant, including the delegation-policy bits: this is the strict
    /// version. The 0.1 verifier's own policy check, `grant_covers`, ignores
    /// the opaque `delegation_policy` tag; hosts that apply the delegation
    /// lattice to module grants should call this before handing
    /// `effective_grant()` to the verifier.
    pub fn check_module_grant(&self, grant: &CapabilityGrant) -> Result<(), DelegationError> {
        check_attenuation(&self.effective, grant, self.depth)
    }
}

fn map_root_error(error: ScpError) -> DelegationError {
    match error {
        ScpError::UnknownSigner(signer) => DelegationError::UnknownRootSigner(signer),
        ScpError::SignerRevoked(signer) => DelegationError::RootSignerRevoked(signer),
        ScpError::SignatureOutsideValidity(detail) => {
            DelegationError::RootSignatureOutsideValidity(detail)
        }
        ScpError::InvalidSignature(detail) => {
            DelegationError::InvalidSignature { index: 0, detail }
        }
        other => DelegationError::RootRejected(other.to_string()),
    }
}

/// Verify a delegation chain from root to leaf.
///
/// Checks, in order for each token: structural fields, position vs `depth`,
/// parent-link and signer-link to the previous token, revocation of the token
/// id and grant revocation id, token time window, signature (root against
/// `trust` with key-id lookup, rotation, validity window and revocation; each
/// hop against the previous token's `delegatee_key`), delegation permission
/// ([`DELEGATION_ALLOWED`]), grant attenuation, window narrowing and grant
/// expiry against `now`.
///
/// `now` is Unix seconds; `None` fails closed for a token with a time window
/// and skips the grant `expiry` check (the runtime enforces active grants
/// against its logical clock as before).
pub fn verify_chain(
    chain: &[DelegationToken],
    trust: &TrustStore,
    now: Option<u64>,
    revocations: &RevocationList,
) -> Result<VerifiedChain, DelegationError> {
    if chain.is_empty() {
        return Err(DelegationError::EmptyChain);
    }
    let last_index = chain.len() - 1;
    if last_index > MAX_CHAIN_DEPTH {
        return Err(DelegationError::ChainTooDeep {
            depth: last_index,
            max: MAX_CHAIN_DEPTH,
        });
    }
    for (index, token) in chain.iter().enumerate() {
        if token.algorithm != SIGNATURE_ALGORITHM_ED25519 {
            return Err(DelegationError::UnsupportedAlgorithm(token.algorithm));
        }
        if usize::from(token.depth) != index {
            return Err(DelegationError::DepthMismatch {
                index,
                expected: u16::try_from(index).unwrap_or(u16::MAX),
                found: token.depth,
            });
        }
        validate_grant(&token.grant)?;
        validate_window(token.not_before, token.not_after)?;
        if revocations.is_token_revoked(&token.token_id) {
            return Err(DelegationError::TokenRevoked {
                index,
                token_id: token.token_id.to_hex(),
            });
        }
        if revocations.is_grant_revoked(&token.grant.revocation_id) {
            return Err(DelegationError::GrantRevoked(
                token.grant.revocation_id.clone(),
            ));
        }
        if token.not_before != 0 || token.not_after != 0 {
            let Some(clock) = now else {
                return Err(DelegationError::ClockRequired { index });
            };
            if token.not_before != 0 && clock < token.not_before {
                return Err(DelegationError::NotYetValid {
                    index,
                    not_before: token.not_before,
                });
            }
            if token.not_after != 0 && clock > token.not_after {
                return Err(DelegationError::Expired {
                    index,
                    not_after: token.not_after,
                });
            }
        }
        if let Some(clock) = now {
            if token.grant.expiry != 0 && clock > token.grant.expiry {
                return Err(DelegationError::GrantExpired {
                    index,
                    expiry: token.grant.expiry,
                });
            }
        }
        if index == 0 {
            if token.depth != 0 || token.parent != Hash256::ZERO {
                return Err(DelegationError::ParentLinkMismatch { index });
            }
            let verifying_key = VerifyingKey::from_bytes(&token.delegator_key).map_err(|_| {
                DelegationError::InvalidSignature {
                    index,
                    detail: "invalid delegator public key".into(),
                }
            })?;
            trust
                .verify_detached(
                    &token.delegator,
                    &token.signing_payload(),
                    &token.signature,
                    Some(&verifying_key),
                    now,
                )
                .map_err(map_root_error)?;
        } else {
            let parent = &chain[index - 1];
            if token.parent != parent.token_id {
                return Err(DelegationError::ParentLinkMismatch { index });
            }
            if token.delegator != parent.delegatee || token.delegator_key != parent.delegatee_key {
                return Err(DelegationError::SignerLinkMismatch { index });
            }
            if parent.grant.delegation_policy & DELEGATION_ALLOWED == 0 {
                return Err(DelegationError::DelegationNotAllowed { index });
            }
            check_attenuation(&parent.grant, &token.grant, index)?;
            check_child_window(parent, token.not_before, token.not_after, index)?;
            let verifying_key = VerifyingKey::from_bytes(&parent.delegatee_key).map_err(|_| {
                DelegationError::InvalidSignature {
                    index,
                    detail: "invalid delegatee public key".into(),
                }
            })?;
            if !token.signed_by(&verifying_key) {
                return Err(DelegationError::InvalidSignature {
                    index,
                    detail: "ed25519 verification failed under the parent delegatee key".into(),
                });
            }
        }
    }
    let leaf = &chain[last_index];
    Ok(VerifiedChain {
        tokens: chain.to_vec(),
        effective: leaf.grant.clone(),
        chain_id: leaf.token_id,
        root_token_id: chain[0].token_id,
        root: chain[0].delegator.clone(),
        subject: leaf.delegatee.clone(),
        depth: last_index,
    })
}

/// Decode every token in `encoded` and verify the resulting chain.
pub fn verify_encoded_chain(
    encoded: &[Vec<u8>],
    trust: &TrustStore,
    now: Option<u64>,
    revocations: &RevocationList,
) -> Result<VerifiedChain, DelegationError> {
    let mut tokens = Vec::with_capacity(encoded.len());
    for bytes in encoded {
        tokens.push(DelegationToken::decode(bytes)?);
    }
    verify_chain(&tokens, trust, now, revocations)
}

struct Reader<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, pos: 0 }
    }

    fn position(&self) -> usize {
        self.pos
    }

    fn remaining(&self) -> usize {
        self.bytes.len() - self.pos
    }

    fn is_empty(&self) -> bool {
        self.remaining() == 0
    }

    fn take(&mut self, len: usize) -> Result<&'a [u8], DelegationError> {
        if self.remaining() < len {
            return Err(DelegationError::Truncated {
                needed: len,
                available: self.remaining(),
            });
        }
        let slice = &self.bytes[self.pos..self.pos + len];
        self.pos += len;
        Ok(slice)
    }

    fn u16(&mut self) -> Result<u16, DelegationError> {
        let bytes = self.take(2)?;
        Ok(u16::from_le_bytes([bytes[0], bytes[1]]))
    }

    fn u32(&mut self) -> Result<u32, DelegationError> {
        let bytes = self.take(4)?;
        Ok(u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
    }

    fn u64(&mut self) -> Result<u64, DelegationError> {
        let bytes = self.take(8)?;
        let mut array = [0u8; 8];
        array.copy_from_slice(bytes);
        Ok(u64::from_le_bytes(array))
    }

    fn array16(&mut self) -> Result<[u8; 16], DelegationError> {
        let bytes = self.take(16)?;
        let mut array = [0u8; 16];
        array.copy_from_slice(bytes);
        Ok(array)
    }

    fn array32(&mut self) -> Result<[u8; 32], DelegationError> {
        let bytes = self.take(32)?;
        let mut array = [0u8; 32];
        array.copy_from_slice(bytes);
        Ok(array)
    }

    fn array64(&mut self) -> Result<[u8; 64], DelegationError> {
        let bytes = self.take(64)?;
        let mut array = [0u8; 64];
        array.copy_from_slice(bytes);
        Ok(array)
    }

    fn utf8(&mut self, len: usize) -> Result<String, DelegationError> {
        let bytes = self.take(len)?;
        String::from_utf8(bytes.to_vec())
            .map_err(|_| DelegationError::Malformed("string field is not valid UTF-8".into()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(seed: u8) -> SigningKey {
        SigningKey::from_bytes(&[seed; 32])
    }

    fn grant(scope: &str, delegation_policy: u8) -> CapabilityGrant {
        CapabilityGrant {
            capability_id: "*".into(),
            resource_id: "*".into(),
            operation: "OUTPUT_EMIT".into(),
            scope: scope.into(),
            quota: 10,
            expiry: 0,
            delegation_policy,
            revocation_id: "rev-emit".into(),
        }
    }

    #[test]
    fn token_roundtrip_and_tamper_detection() {
        let root_key = key(1);
        let spec = TokenSpec::new("agent-a", key(2).verifying_key().to_bytes(), grant("*", 1));
        let token = DelegationToken::issue_root(&root_key, "host-root", spec).expect("issues");
        let bytes = token.encode().expect("encodes");
        let decoded = DelegationToken::decode(&bytes).expect("decodes");
        assert_eq!(decoded, token);
        assert_eq!(decoded.token_id(), token.token_id());
        assert!(decoded.signed_by(&root_key.verifying_key()));

        let mut extra = bytes.clone();
        extra.push(0);
        assert!(matches!(
            DelegationToken::decode(&extra),
            Err(DelegationError::Malformed(_))
        ));

        let mut truncated = bytes.clone();
        truncated.truncate(bytes.len() - 1);
        assert!(matches!(
            DelegationToken::decode(&truncated),
            Err(DelegationError::Truncated { .. })
        ));

        let mut bad_policy = grant("*", 1);
        bad_policy.delegation_policy = 0x02;
        assert!(matches!(
            DelegationToken::issue_root(
                &root_key,
                "host-root",
                TokenSpec::new("agent-a", key(2).verifying_key().to_bytes(), bad_policy)
            ),
            Err(DelegationError::UnsupportedPolicy(0x02))
        ));
    }

    #[test]
    fn chain_narrows_and_links() {
        let root_key = key(1);
        let agent_key = key(2);
        let worker_key = key(3);
        let root = DelegationToken::issue_root(
            &root_key,
            "host-root",
            TokenSpec::new(
                "agent-a",
                agent_key.verifying_key().to_bytes(),
                grant("*", 1),
            ),
        )
        .expect("root");
        let child = root
            .delegate(
                &agent_key,
                TokenSpec::new(
                    "worker",
                    worker_key.verifying_key().to_bytes(),
                    grant("reports/q1", 0),
                ),
            )
            .expect("child");
        assert_eq!(child.depth(), 1);
        assert_eq!(child.parent(), root.token_id());
        let trust = TrustStore::new()
            .with_key(lbm_scp::TrustedKey::new(
                "host-root",
                root_key.verifying_key(),
            ))
            .expect("store");
        let verified = verify_chain(&[root.clone(), child], &trust, None, &RevocationList::new())
            .expect("verifies");
        assert_eq!(verified.depth(), 1);
        assert_eq!(verified.effective_grant().scope, "reports/q1");
        assert!(verified.check_module_grant(&grant("reports/q1", 0)).is_ok());
        assert!(verified.check_module_grant(&grant("*", 0)).is_err());
    }
}
