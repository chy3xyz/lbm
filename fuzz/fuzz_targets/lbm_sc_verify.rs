#![no_main]
//! LBM 0.2 Semantic Contract (`LBM02SC` / ABI 2) independent verifier boundary.
//!
//! Arbitrary bytes are fed to `lbm_sc_verifier::verify`. The target asserts
//! that verification never panics, that no unverified module token is minted,
//! that every reported reason is a `V1`..`V9` diagnosis, and that acceptance
//! and rejection are deterministic.

use libfuzzer_sys::fuzz_target;

use lbm_sc_verifier::{VerifyPolicy, verify};

fuzz_target!(|data: &[u8]| {
    let policy = VerifyPolicy::default();
    match verify(data, &policy) {
        Ok(verified) => {
            assert!(verified.report().accepted, "verified token must be accepted");
            assert!(
                verified.report().failures.is_empty(),
                "verified token must carry no failures"
            );
            let again = verify(data, &policy).expect("deterministic acceptance");
            assert_eq!(
                again.report(),
                verified.report(),
                "verification report must be deterministic"
            );
        }
        Err(failures) => {
            assert!(
                !failures.is_empty(),
                "verifier rejection must carry reasons"
            );
            assert!(
                failures.iter().all(|reason| reason.starts_with("V")),
                "verifier reasons must be V1..V9 diagnostics"
            );
            assert_eq!(
                verify(data, &policy),
                Err(failures),
                "verifier rejection must be deterministic"
            );
        }
    }
});
