//! Deterministic untrusted-input fuzz smoke for KnotLang and KSIR
//! (ARCH-003 §13.1, §13.3, §15 Phase 3).
//!
//! Bounded to <= 200 mutations so CI stays fast; no external RNG crate is used.
#![allow(non_snake_case)]

use std::collections::HashSet;

use knot_compiler::{CompilationError, CompilationStatus, CompilerConfig, analyze_source, compile};
use knot_diagnostics::CATALOG;
use knot_ksir::{canonical_bytes, from_canonical_bytes, ksir_hash};

const VALID_PROGRAM: &str = include_str!("../../fixtures/knot/hello.knot");
const ASCII_MUTATIONS: &[u8] = b"abcXYZ0123456789 ;{}\n\"()->:=+*/<,_@#$";

/// Fixed-seed xorshift64* generator for reproducible fuzz smoke tests.
struct Rng(u64);

impl Rng {
    fn new(seed: u64) -> Self {
        Self(seed)
    }

    fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }

    fn below(&mut self, bound: usize) -> usize {
        (self.next_u64() as usize) % bound
    }
}

fn mutate_source(source: &str, rng: &mut Rng, index: usize) -> String {
    let bytes = source.as_bytes();
    let mut out = bytes.to_vec();
    match index % 5 {
        0 => {
            let cut = rng.below(bytes.len() + 1);
            out.truncate(cut);
        }
        1 => {
            let pos = rng.below(bytes.len());
            out[pos] = ASCII_MUTATIONS[rng.below(ASCII_MUTATIONS.len())];
        }
        2 => {
            let pos = rng.below(bytes.len());
            let len = 1 + rng.below(8.min(bytes.len() - pos));
            out.drain(pos..pos + len);
        }
        3 => {
            let pos = rng.below(bytes.len() + 1);
            let len = 1 + rng.below(6);
            for _ in 0..len {
                out.insert(pos, ASCII_MUTATIONS[rng.below(ASCII_MUTATIONS.len())]);
            }
        }
        _ => {
            let pos = rng.below(bytes.len());
            let len = 1 + rng.below(8.min(bytes.len() - pos));
            let chunk = out[pos..pos + len].to_vec();
            let target = rng.below(out.len() + 1);
            out.splice(target..target, chunk);
        }
    }
    String::from_utf8(out).expect("ASCII mutations stay valid UTF-8")
}

fn error_diagnostics(error: &CompilationError) -> Vec<&knot_diagnostics::Diagnostic> {
    match error {
        CompilationError::Diagnostics(diagnostics)
        | CompilationError::Verification(diagnostics) => diagnostics.iter().collect(),
        CompilationError::Encoding(diagnostic) => vec![diagnostic],
    }
}

/// 110 deterministic source mutations: no panic, stable diagnostics, no
/// unverified artifact, and identical binaries on repeated compilation.
#[test]
fn compile_untrusted_source_mutations_is_fail_closed_and_deterministic() {
    let config = CompilerConfig::default();
    assert!(compile(VALID_PROGRAM, &config).is_ok());
    let mut rng = Rng::new(0x4b4e_4f54_5f46_555a);
    let mut seen = HashSet::new();

    for index in 0..110 {
        let mutated = mutate_source(VALID_PROGRAM, &mut rng, index);
        if !seen.insert(mutated.clone()) {
            continue;
        }
        let first = compile(&mutated, &config);
        let second = compile(&mutated, &config);
        match (first, second) {
            (Ok(first), Ok(second)) => {
                assert_eq!(first.status, CompilationStatus::Success);
                assert!(first.binary.starts_with(b"LBM0"));
                assert!(
                    first
                        .evidence_metadata
                        .harmony
                        .as_ref()
                        .is_some_and(|harmony| harmony.passed)
                );
                assert!(first.evidence_metadata.verification.is_some());
                let canonical = first.canonical().expect("successful artifact is canonical");
                assert!(lbm_verifier::verify(&canonical, &config.policy).is_ok());
                assert_eq!(first.binary, second.binary);
                assert_eq!(first.binary_hash, second.binary_hash);
            }
            (Err(first), Err(second)) => {
                assert_eq!(first, second, "failure must be deterministic");
                let diagnostics = error_diagnostics(&first);
                assert!(!diagnostics.is_empty(), "failure must carry diagnostics");
                assert!(diagnostics.iter().any(|d| d.is_error()));
                assert!(diagnostics.iter().all(|d| CATALOG.contains(&d.code)));
            }
            _ => panic!("compile must be deterministic for identical input"),
        }
    }
}

/// 61 deterministic truncated/flipped/random byte inputs: KSIR decoding never
/// panics and never accepts bytes that fail to re-encode identically.
#[test]
fn ksir_decode_random_and_truncated_bytes_is_fail_closed() {
    let (Some(ksir), _, _) = analyze_source(VALID_PROGRAM, &CompilerConfig::default()) else {
        panic!("valid fixture must produce KSIR");
    };
    let bytes = canonical_bytes(&ksir);
    let mut rng = Rng::new(0x4b53_4952_5f46_555a);
    let domain = format!("KNOT-KSIR-V{}\n", knot_ksir::KSIR_VERSION);
    let mut inputs: Vec<Vec<u8>> = Vec::new();

    for step in 1..=24 {
        inputs.push(bytes[..bytes.len() * step / 25].to_vec());
    }
    inputs.push(bytes[..bytes.len() - 1].to_vec());

    for _ in 0..24 {
        let mut flipped = bytes.clone();
        let pos = rng.below(flipped.len());
        flipped[pos] ^= 1u8 << rng.below(8);
        inputs.push(flipped);
    }

    for _ in 0..12 {
        let len = rng.below(96);
        let mut raw: Vec<u8> = (0..len).map(|_| rng.next_u64() as u8).collect();
        if rng.below(2) == 0 {
            raw.splice(0..0, domain.as_bytes().iter().copied());
        }
        inputs.push(raw);
    }
    assert_eq!(inputs.len(), 61);

    for input in &inputs {
        match from_canonical_bytes(input) {
            Ok(decoded) => {
                assert_eq!(
                    canonical_bytes(&decoded),
                    *input,
                    "accepted untrusted bytes must re-encode identically"
                );
                assert_eq!(ksir_hash(&decoded).len(), 32);
            }
            Err(error) => {
                assert!(!error.message.is_empty());
                assert!(error.offset <= input.len());
            }
        }
    }
}
