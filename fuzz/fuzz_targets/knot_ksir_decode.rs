#![no_main]
//! ARCH-003 production KnotLang canonical KSIR fail-closed decoder boundary.
//!
//! Arbitrary bytes are fed to `knot_ksir::from_canonical_bytes`. The decoder
//! bounds input size, sequence item counts, field lengths and recursion depth
//! before allocating; this target asserts that decoding never panics and that
//! any accepted module is fully canonical (never a partially decoded or
//! unverified module), while every rejection carries a structured error.

use libfuzzer_sys::fuzz_target;

use knot_ksir::{KSIR_VERSION, canonical_bytes, from_canonical_bytes, ksir_hash, ksir_hash_hex};

fuzz_target!(|data: &[u8]| {
    match from_canonical_bytes(data) {
        Ok(module) => {
            assert_eq!(module.header.ksir_version, KSIR_VERSION);
            // Fail-closed canonicality: an accepted module must re-encode to
            // exactly the untrusted bytes, so no unverified/altered representation
            // can escape the decoder.
            let reencoded = canonical_bytes(&module);
            assert_eq!(
                reencoded.as_slice(),
                data,
                "accepted KSIR bytes must be canonical"
            );
            assert_eq!(
                from_canonical_bytes(&reencoded),
                Ok(module.clone()),
                "KSIR decoding must be deterministic"
            );
            assert_eq!(ksir_hash(&module).len(), 32);
            assert_eq!(ksir_hash_hex(&module).len(), 64);
        }
        Err(error) => {
            assert!(
                !error.message.is_empty(),
                "decode rejection must carry a reason"
            );
            assert!(
                error.offset <= data.len(),
                "decode error offset {} exceeds input length {}",
                error.offset,
                data.len()
            );
            assert!(
                error.to_string().contains("KSIR decode error at byte"),
                "decode error must be structured"
            );
        }
    }
});
