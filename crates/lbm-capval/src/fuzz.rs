//! Deterministic, dependency-free fuzzing of the 0.2 prototype byte boundary.
//!
//! This is a non-normative prototype campaign, deliberately separate from the
//! 0.1 `lbm-fuzz` campaign and from the 72-hour TCB release gate. It feeds
//! pseudo-random and mutated module/component encodings into the prototype
//! decoder, verifier, linker and interpreter and asserts:
//!
//! * no panic in `decode`, `encode`, `decode_component`, `encode_component`,
//!   `verify`, `link` or `execute_component`;
//! * every decoded module and component re-encodes to the exact bytes read
//!   (canonical encoding, no alternative spellings);
//! * prototype hashes match SHA-256 of the canonical bytes;
//! * any accepted execution is deterministic under a fresh `RecordingHost`.
//!
//! Inputs are derived solely from `(base_seed, iteration)`, so a failure can
//! be reproduced with [`input_for`]. The same [`check_input`] entry point is
//! used by the `capval_codec` cargo-fuzz target.

use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::OnceLock;

use lbm_hash::sha256;

use crate::campaign::demo_modules;
use crate::codec::{
    LINK_MAGIC, MAGIC, decode, decode_component, encode, encode_component, proto_hash,
};
use crate::codes::{DiagnosticSpec, INVALID_RUNTIME_STATE, Stage};
use crate::component_campaign::component_demo;
use crate::eval::{RecordingHost, RunError, execute, execute_component};
use crate::link::{link, proto_hash_of};
use crate::verify::{Policy, verify};

/// Default PRNG seed (ASCII "LBM2FUZZ").
pub const DEFAULT_SEED: u64 = 0x4C42_4D32_4655_5A5A;
/// Default number of generated inputs.
pub const DEFAULT_ITERATIONS: u64 = 10_000;
/// Hard cap on generated input size (8 KiB).
pub const MAX_INPUT_BYTES: usize = 8 * 1024;
/// Campaign seed used by [`seed_inputs`] for the committed cargo-fuzz corpus.
pub const CORPUS_SEED: u64 = 0x4C42_4D32_434F_5250;

/// Campaign parameters.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FuzzConfig {
    /// Base seed of the deterministic PRNG.
    pub base_seed: u64,
    /// Number of inputs to generate and check.
    pub iterations: u64,
}

impl Default for FuzzConfig {
    fn default() -> Self {
        Self {
            base_seed: DEFAULT_SEED,
            iterations: DEFAULT_ITERATIONS,
        }
    }
}

/// Coverage counters for one campaign.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FuzzStats {
    /// Total inputs checked.
    pub iterations: u64,
    /// Inputs that decoded as a canonical prototype module.
    pub modules_decoded: u64,
    /// Modules that passed full verification under the demo policy.
    pub modules_verified: u64,
    /// Inputs that decoded as a canonical linked component.
    pub components_decoded: u64,
    /// Decoded components or verified modules that executed successfully.
    pub executed: u64,
}

/// A violated invariant or caught panic, with the exact reproducible input.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FuzzFailure {
    /// Seed of the campaign that produced the failing input.
    pub base_seed: u64,
    /// Zero-based iteration index.
    pub iteration: u64,
    /// Stage at which the failure occurred.
    pub stage: &'static str,
    /// Violated invariant or panic message.
    pub message: String,
    /// Exact input bytes that reproduce the failure.
    pub input: Vec<u8>,
}

impl std::fmt::Display for FuzzFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "capval fuzz failure at iteration {} (seed 0x{:016x}, stage {}): {}",
            self.iteration, self.base_seed, self.stage, self.message
        )
    }
}

impl std::error::Error for FuzzFailure {}

/// Per-input coverage counters from [`check_input`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FuzzOutcome {
    /// Whether the input decoded as a canonical module.
    pub module_decoded: bool,
    /// Whether that module passed verification.
    pub module_verified: bool,
    /// Whether the input decoded as a canonical component.
    pub component_decoded: bool,
    /// Whether an execution succeeded.
    pub executed: bool,
}

struct Rng(u64);

impl Rng {
    fn new(seed: u64) -> Self {
        Self(seed | 1)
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

fn demo_policy() -> &'static Policy {
    static POLICY: OnceLock<Policy> = OnceLock::new();
    POLICY.get_or_init(|| demo_modules().1)
}

fn canonical_seeds() -> &'static Vec<Vec<u8>> {
    static SEEDS: OnceLock<Vec<Vec<u8>>> = OnceLock::new();
    SEEDS.get_or_init(|| {
        let (root, deps, policy) = component_demo();
        let component = link(&root, &deps, &policy).expect("component demo links");
        let module = demo_modules().0;
        vec![
            encode(&module),
            encode_component(&component),
            encode_header_only(),
            encode_component_header_only(),
        ]
    })
}

fn encode_header_only() -> Vec<u8> {
    crate::codec::encode_header()
}

fn encode_component_header_only() -> Vec<u8> {
    crate::codec::encode_component_header()
}

fn mutate(seed: &[u8], rng: &mut Rng) -> Vec<u8> {
    let mut out = seed.to_vec();
    let mutations = 1 + rng.below(5);
    for _ in 0..mutations {
        match rng.below(5) {
            0 if !out.is_empty() => {
                let index = rng.below(out.len());
                out[index] ^= (rng.next_u64() as u8) | 1;
            }
            1 if !out.is_empty() => {
                let index = rng.below(out.len());
                out.insert(index, rng.next_u64() as u8);
            }
            2 if !out.is_empty() => {
                let index = rng.below(out.len());
                out.truncate(index);
            }
            3 if out.len() >= 8 => {
                let magic = if rng.below(2) == 0 { MAGIC } else { LINK_MAGIC };
                out[..8].copy_from_slice(&magic);
            }
            _ => {
                let extra = 1 + rng.below(24);
                for _ in 0..extra {
                    out.push(rng.next_u64() as u8);
                }
            }
        }
        if out.len() > MAX_INPUT_BYTES {
            out.truncate(MAX_INPUT_BYTES);
        }
    }
    out
}

/// Deterministic input derived from `(base_seed, iteration)`.
pub fn input_for(base_seed: u64, iteration: u64) -> Vec<u8> {
    let mixed = base_seed ^ iteration.wrapping_mul(0x9E37_79B9_7F4A_7C15) ^ 0xD1B5_4A32_D192_ED03;
    let mut rng = Rng::new(mixed);
    if rng.below(100) < 70 {
        let seeds = canonical_seeds();
        let seed = &seeds[rng.below(seeds.len())];
        mutate(seed, &mut rng)
    } else {
        let len = rng.below(512);
        let mut out = Vec::with_capacity(len);
        for _ in 0..len {
            out.push(rng.next_u64() as u8);
        }
        if rng.below(2) == 0 {
            let magic = if rng.below(2) == 0 { MAGIC } else { LINK_MAGIC };
            if out.len() < 8 {
                out.resize(8, 0);
            }
            out[..8].copy_from_slice(&magic);
        }
        out
    }
}

/// Deterministic starter corpus for the `capval_codec` cargo-fuzz target.
pub fn seed_inputs() -> Vec<Vec<u8>> {
    let mut inputs = canonical_seeds().clone();
    let mut rng = Rng::new(CORPUS_SEED);
    for seed in canonical_seeds() {
        for _ in 0..4 {
            inputs.push(mutate(seed, &mut rng));
        }
    }
    inputs
}

/// Verify that a runtime outcome is deterministic and, on rejection, uses a
/// cataloged runtime status rather than a defensive invariant violation.
fn check_runtime<T: PartialEq>(
    kind: &str,
    first: Result<T, RunError>,
    second: Result<T, RunError>,
) -> Result<bool, String> {
    if first != second {
        return Err(format!("{kind} execution is not deterministic"));
    }
    match first {
        Ok(_) => Ok(true),
        Err(error) => {
            if error.code == INVALID_RUNTIME_STATE {
                return Err(format!("{kind} hit defensive runtime invariant: {error}"));
            }
            match DiagnosticSpec::find(error.code) {
                Some(spec) if spec.reported_by(Stage::Run) => Ok(false),
                _ => Err(format!(
                    "{kind} reported uncataloged runtime code {}",
                    error.code
                )),
            }
        }
    }
}

fn check_inner(bytes: &[u8]) -> Result<FuzzOutcome, String> {
    let policy = demo_policy();
    let mut outcome = FuzzOutcome::default();

    if let Ok(module) = decode(bytes) {
        outcome.module_decoded = true;
        if encode(&module) != bytes {
            return Err("decoded module does not re-encode to the exact input".to_string());
        }
        if proto_hash(bytes) != proto_hash_of(&module) {
            return Err("module proto_hash disagrees with SHA-256 of input".to_string());
        }
        let diagnostics = verify(&module, policy);
        if diagnostics.is_empty() {
            outcome.module_verified = true;
            if module.imports.is_empty() {
                let first = execute(&module, &mut RecordingHost::new(), 0);
                let second = execute(&module, &mut RecordingHost::new(), 0);
                outcome.executed = check_runtime("verified module", first, second)?;
            }
        }
    }

    if let Ok(component) = decode_component(bytes) {
        outcome.component_decoded = true;
        if encode_component(&component) != bytes {
            return Err("decoded component does not re-encode to the exact input".to_string());
        }
        let root = component
            .modules
            .first()
            .ok_or_else(|| "decoded component has no root module".to_string())?;
        if root.hash != sha256(&encode(&root.module)) || root.hash != proto_hash_of(&root.module) {
            return Err("component root hash disagrees with root module".to_string());
        }
        if sha256(bytes) != sha256(&encode_component(&component)) {
            return Err("component hash disagrees with SHA-256 of input".to_string());
        }
        let first = execute_component(&component, &mut RecordingHost::new(), 0);
        let second = execute_component(&component, &mut RecordingHost::new(), 0);
        outcome.executed |= check_runtime("decoded component", first, second)?;
    }

    Ok(outcome)
}

/// Check one untrusted input for panics and canonical/execution invariants.
pub fn check_input(bytes: &[u8]) -> Result<FuzzOutcome, String> {
    match catch_unwind(AssertUnwindSafe(|| check_inner(bytes))) {
        Ok(result) => result,
        Err(panic) => {
            let message = panic
                .downcast_ref::<&str>()
                .copied()
                .or_else(|| panic.downcast_ref::<String>().map(String::as_str))
                .unwrap_or("panic without a message");
            Err(format!("panic: {message}"))
        }
    }
}

/// Run the deterministic 0.2 prototype fuzz campaign.
pub fn run_campaign(config: &FuzzConfig) -> Result<FuzzStats, FuzzFailure> {
    let mut stats = FuzzStats::default();
    for iteration in 0..config.iterations {
        let input = input_for(config.base_seed, iteration);
        let outcome = check_input(&input).map_err(|message| FuzzFailure {
            base_seed: config.base_seed,
            iteration,
            stage: "capval-fuzz",
            message,
            input: input.clone(),
        })?;
        stats.iterations += 1;
        stats.modules_decoded += u64::from(outcome.module_decoded);
        stats.modules_verified += u64::from(outcome.module_verified);
        stats.components_decoded += u64::from(outcome.component_decoded);
        stats.executed += u64::from(outcome.executed);
    }
    Ok(stats)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn deterministic_inputs_and_seed_corpus_are_stable() {
        assert_eq!(input_for(DEFAULT_SEED, 7), input_for(DEFAULT_SEED, 7));
        assert_ne!(input_for(DEFAULT_SEED, 7), input_for(DEFAULT_SEED, 8));
        assert_eq!(seed_inputs(), seed_inputs());
        assert_eq!(seed_inputs().len(), 20);
        for input in seed_inputs() {
            assert!(check_input(&input).is_ok(), "corpus seed failed invariants");
        }
    }

    #[test]
    fn canonical_demo_encodings_pass_all_invariants() {
        let (module, _) = demo_modules();
        let module_bytes = encode(&module);
        let outcome = check_input(&module_bytes).expect("module invariants");
        assert!(outcome.module_decoded);
        assert!(outcome.module_verified);
        assert!(outcome.executed);

        let (root, deps, policy) = component_demo();
        let component = link(&root, &deps, &policy).expect("demo links");
        let outcome = check_input(&encode_component(&component)).expect("component invariants");
        assert!(outcome.component_decoded);
        assert!(outcome.executed);
    }

    #[test]
    fn short_deterministic_campaign_is_clean() {
        let stats = run_campaign(&FuzzConfig {
            base_seed: DEFAULT_SEED,
            iterations: 500,
        })
        .expect("deterministic campaign passes");
        assert_eq!(stats.iterations, 500);
        assert!(stats.modules_decoded > 0);
        assert!(stats.components_decoded > 0);
    }
}
