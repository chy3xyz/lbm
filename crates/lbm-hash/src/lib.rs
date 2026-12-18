//! `lbm-hash`: SHA-256 helpers with fixed domain separation.
//!
//! Every hash in LBM 0.1 is domain separated so that a section hash can never be
//! confused with a module hash, and a schema hash can never collide with the
//! hash of user data.

#![forbid(unsafe_code)]
#![deny(missing_docs)]

use lbm_core::{Hash256, MODULE_HASH_DOMAIN, SCHEMA_HASH_DOMAIN, SECTION_HASH_DOMAIN};
use sha2::{Digest, Sha256};

/// `SHA256(data)` without an extra domain prefix; used for non-domain-tagged digests.
pub fn sha256(data: &[u8]) -> Hash256 {
    sha256_parts(&[data])
}

/// `SHA256(part_0 || part_1 || ...)` computed without allocating a joined buffer.
pub fn sha256_parts(parts: &[&[u8]]) -> Hash256 {
    let mut hasher = Sha256::new();
    for part in parts {
        hasher.update(part);
    }
    let digest = hasher.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    Hash256::from_bytes(out)
}

/// `SHA256("LBM-MODULE-V0.1" || canonical_module_bytes)`.
pub fn module_hash(canonical_bytes: &[u8]) -> Hash256 {
    sha256_parts(&[MODULE_HASH_DOMAIN, canonical_bytes])
}

/// `SHA256("LBM-SECTION-V0.1" || section_type_le || section_body)`.
pub fn section_hash(section_type: u16, body: &[u8]) -> Hash256 {
    sha256_parts(&[SECTION_HASH_DOMAIN, &section_type.to_le_bytes(), body])
}

/// Hash identifying the 0.1 schema (`SHA256("LBM-SCHEMA-V0.1")`).
pub fn schema_hash() -> Hash256 {
    sha256(SCHEMA_HASH_DOMAIN)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn domains_are_separated() {
        let a = module_hash(b"payload");
        let b = section_hash(0x0003, b"payload");
        let c = sha256(b"payload");
        assert_ne!(a, b);
        assert_ne!(a, c);
        assert_ne!(b, c);
    }

    #[test]
    fn schema_hash_is_stable() {
        let first = schema_hash();
        let second = schema_hash();
        assert_eq!(first, second);
        assert_eq!(first, sha256(b"LBM-SCHEMA-V0.1"));
        // Pinned so an accidental change of the domain string is caught.
        assert_eq!(
            first.to_hex(),
            "813d367aebe35efb805cf6102d42da61580a03638869962a3a69c3a5e557e827"
        );
    }
}
