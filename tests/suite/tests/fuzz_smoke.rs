//! Deterministic mutation smoke test: the parser, canonicalizer and verifier
//! must reject malformed input without panicking, looping or allocating
//! unbounded memory. This is the seed corpus for the Sprint 6 fuzzing work.

mod common;

use common::*;
use lbm_parser::{ParserConfig, parse_module};

/// Tiny xorshift PRNG so the corpus is reproducible across machines.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }

    fn below(&mut self, bound: usize) -> usize {
        (self.next() % bound as u64) as usize
    }
}

#[test]
fn mutated_binaries_never_panic() {
    let seeds = [
        fixture_bytes("arithmetic"),
        fixture_bytes("file-digest"),
        fixture_bytes("branch"),
        fixture_bytes("division"),
        fixture_bytes("emit"),
    ];
    let config = ParserConfig::default();
    let mut rng = Rng(0x9E37_79B9_7F4A_7C15);
    let mut accepted = 0usize;
    let mut rejected = 0usize;

    for round in 0..2_000u32 {
        let seed = &seeds[round as usize % seeds.len()];
        let mut bytes = seed.clone();
        match rng.next() % 5 {
            0 => {
                // Flip a random byte.
                let index = rng.below(bytes.len());
                bytes[index] ^= 1u8 << (rng.next() % 8);
            }
            1 => {
                // Overwrite a random byte.
                let index = rng.below(bytes.len());
                bytes[index] = rng.next() as u8;
            }
            2 => {
                // Truncate.
                let cut = rng.below(bytes.len().max(1));
                bytes.truncate(cut);
            }
            3 => {
                // Splice a chunk of another seed onto the end.
                let other = &seeds[rng.below(seeds.len())];
                let start = rng.below(other.len());
                let length = rng.below(other.len() - start);
                bytes.extend_from_slice(&other[start..start + length]);
            }
            _ => {
                // Mutate a length field in the header/section table to a large value.
                if bytes.len() > 128 {
                    let index = 64 + rng.below(bytes.len() - 64);
                    let value = rng.next() as u32;
                    let width = 4.min(bytes.len() - index);
                    bytes[index..index + width].copy_from_slice(&value.to_le_bytes()[..width]);
                }
            }
        }

        let result = std::panic::catch_unwind(|| {
            match parse_module(&bytes, &config) {
                Err(_) => "rejected",
                Ok(parsed) => {
                    match lbm_canonical::from_parsed(&parsed, lbm_canonical::CodecLimits::default())
                    {
                        Err(_) => "rejected",
                        Ok(module) => {
                            // If it canonicalizes, the verifier must terminate with a verdict.
                            let _ = lbm_verifier::verify(
                                &module,
                                &lbm_verifier::VerifyPolicy::default(),
                            );
                            "accepted"
                        }
                    }
                }
            }
        });
        let outcome = result.expect("mutation must never panic");
        if outcome == "accepted" {
            accepted += 1;
        } else {
            rejected += 1;
        }
    }

    assert!(
        rejected > 1_000,
        "expected the vast majority of mutations to be rejected"
    );
    // A few structural mutations may still form a valid module; the verifier
    // decides those, so `accepted` here is only informational.
    assert!(accepted + rejected == 2_000);
}

#[test]
fn random_garbage_is_rejected_fast() {
    let config = ParserConfig::default();
    let mut rng = Rng(0xDEAD_BEEF_CAFE_F00D);
    for length in 0..512usize {
        let bytes: Vec<u8> = (0..length).map(|_| rng.next() as u8).collect();
        assert!(parse_module(&bytes, &config).is_err());
    }
}
