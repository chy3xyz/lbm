//! `lbm-encoder`: emits canonical LBM 0.1 bytes.
//!
//! Encoding is not "serialize whatever the struct holds": every byte image is
//! produced by the canonicalizer, so `encode(decode(canonical)) == canonical`
//! holds by construction. The round-trip properties live in `lbm-canonical` and
//! the conformance suite.

#![forbid(unsafe_code)]
#![deny(missing_docs)]

use lbm_canonical::{CanonicalError, CanonicalModule, canonicalize};
use lbm_ir::Module;

/// Canonicalize and encode a module.
pub fn encode_module(module: &Module) -> Result<Vec<u8>, CanonicalError> {
    let canonical = canonicalize(module.clone())?;
    Ok(canonical.bytes().to_vec())
}

/// Canonicalize and return the canonical module (IR + bytes + hash).
pub fn encode_to_canonical(module: Module) -> Result<CanonicalModule, CanonicalError> {
    canonicalize(module)
}

/// Bytes of an already-canonical module. This is a cheap accessor, not a new
/// encoding: the canonicalizer produced these bytes once.
pub fn encode_canonical(module: &CanonicalModule) -> &[u8] {
    module.bytes()
}
