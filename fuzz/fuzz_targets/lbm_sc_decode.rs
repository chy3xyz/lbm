#![no_main]
//! LBM 0.2 Semantic Contract (`LBM02SC` / ABI 2) canonical decoder boundary.
//!
//! Arbitrary bytes are fed to `lbm_sc_core::decode_module`. The target asserts
//! that decoding never panics, that every accepted module is fully canonical
//! (re-encodes to exactly the untrusted bytes), and that both acceptance and
//! rejection are deterministic.

use libfuzzer_sys::fuzz_target;

use lbm_sc_core::{MAGIC, decode_module, encode_module};

fuzz_target!(|data: &[u8]| {
    match decode_module(data) {
        Ok(module) => {
            assert!(data.starts_with(MAGIC), "accepted bytes must carry LBM02SC magic");
            assert_eq!(
                encode_module(&module),
                Ok(data.to_vec()),
                "accepted LBM02SC bytes must be canonical"
            );
            assert_eq!(
                decode_module(data),
                Ok(module),
                "LBM02SC decoding must be deterministic"
            );
        }
        Err(error) => {
            assert!(
                !error.to_string().is_empty(),
                "decode rejection must carry a reason"
            );
            assert_eq!(
                decode_module(data),
                Err(error),
                "LBM02SC decode rejection must be deterministic"
            );
        }
    }
});
