//! `lbm-fuzz`: a deterministic, dependency-free fuzzing campaign for every
//! boundary that consumes **untrusted bytes**:
//!
//! 1. `parse_module` → `from_parsed` → `verify` → `Runtime::run`,
//! 2. `Capsule::decode` / `encode` / `accept` (SCP container),
//! 3. `Registry::decode` / `encode` (registry image).
//!
//! Invariants checked for every generated input:
//!
//! * none of the above may panic (panics are caught per input and reported
//!   as [`FuzzFailure`] with the exact seed, iteration and bytes),
//! * canonicalization is idempotent: canonical bytes re-parse, re-canonicalize
//!   to the same bytes and the same module hash,
//! * `decode_module` agrees with `parse_module` + `from_parsed`,
//! * `encode_module(canonical.module())` reproduces the canonical bytes,
//! * the verifier report is self-consistent (`accepted() ==
//!   diagnostics.is_empty()`) and accepted tokens carry matching hashes,
//! * decoded capsules / registry images re-encode and decode back to equal
//!   values.
//!
//! The generator is deterministic: every input is derived from
//! `(base_seed, iteration)` alone, so any failure can be reproduced with
//! [`input_for`] or the `lbm-fuzz` binary.

#![forbid(unsafe_code)]
#![deny(missing_docs)]

use std::fmt;
use std::panic::{AssertUnwindSafe, catch_unwind};

use lbm_registry::Registry;
use lbm_scp::{CapabilityRequest, Capsule, EvidenceKind, EvidenceRef, ReceivePolicy};
use lbm_sdk::{
    CanonicalModule, CodecLimits, DenyAllHost, ExecutionConfig, ParserConfig, Runtime,
    VerifyPolicy, build_example, decode_module, encode_module, from_parsed, parse_module,
    semantic_eq, verify,
};

/// Default PRNG seed (ASCII "LBM_FUZZ").
pub const DEFAULT_SEED: u64 = 0x4C42_4D5F_4655_5A5A;
/// Default number of generated inputs.
pub const DEFAULT_ITERATIONS: u64 = 10_000;
/// Hard cap on generated input size (16 KiB); keeps a campaign fast and
/// predictable while still exercising truncation/extension paths.
pub const MAX_INPUT_BYTES: usize = 16 * 1024;

/// Campaign parameters.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FuzzConfig {
    /// Seed of the deterministic PRNG that generates inputs.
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
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FuzzStats {
    /// Total inputs checked.
    pub iterations: u64,
    /// Inputs that parsed structurally.
    pub parsed: u64,
    /// Inputs that also canonicalized.
    pub canonicalized: u64,
    /// Inputs that passed verification under the default (PURE) policy.
    pub verified: u64,
    /// Accepted modules that were executed by the runtime.
    pub executed: u64,
    /// Inputs that decoded as an SCP capsule.
    pub capsule_decoded: u64,
    /// Inputs that decoded as a registry image.
    pub registry_decoded: u64,
}

/// A violated invariant or caught panic, with everything needed to reproduce.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FuzzFailure {
    /// Seed of the campaign that produced the failing input.
    pub base_seed: u64,
    /// Zero-based iteration index of the failing input.
    pub iteration: u64,
    /// Stage at which the failure occurred.
    pub stage: &'static str,
    /// Description of the violated invariant or panic message.
    pub message: String,
    /// Exact input bytes that reproduce the failure.
    pub input: Vec<u8>,
}

impl fmt::Display for FuzzFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "fuzz failure at iteration {} (seed 0x{:016x}, stage {}): {}",
            self.iteration, self.base_seed, self.stage, self.message
        )
    }
}

impl std::error::Error for FuzzFailure {}

/// SplitMix64 finalizer: a bijective mixer used for seed derivation.
pub fn splitmix64(mut value: u64) -> u64 {
    value = value.wrapping_add(0x9E37_79B9_7F4A_7C15);
    let mut z = value;
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^ (z >> 31)
}

/// xorshift64* PRNG. Deterministic across platforms.
struct Rng(u64);

impl Rng {
    fn new(seed: u64) -> Self {
        Self(splitmix64(seed) | 1)
    }

    fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }

    fn below(&mut self, bound: u64) -> u64 {
        if bound == 0 {
            0
        } else {
            self.next_u64() % bound
        }
    }

    fn byte(&mut self) -> u8 {
        (self.next_u64() >> 56) as u8
    }

    fn fill(&mut self, len: usize) -> Vec<u8> {
        (0..len).map(|_| self.byte()).collect()
    }
}

fn seeds_for_iteration(base_seed: u64, iteration: u64) -> Rng {
    Rng::new(base_seed ^ splitmix64(iteration.wrapping_add(1)))
}

/// Seed corpus: canonical built-in examples, one SCP capsule and one registry
/// image, plus the empty encodings of both containers.
pub fn seed_corpus() -> Vec<Vec<u8>> {
    let mut corpus = Vec::new();
    for name in lbm_sdk::EXAMPLE_NAMES {
        if let Ok(canonical) = build_example(name) {
            corpus.push(canonical.bytes().to_vec());
        }
    }

    // A small capsule carrying the arithmetic module, one capability request
    // and one evidence reference.
    let mut capsule = Capsule::new();
    if let Ok(arith) = build_example("arithmetic") {
        let _ = capsule.add_module("arith", &arith);
        if let Ok(capsule_bytes) = capsule.encode() {
            corpus.push(capsule_bytes);
        }
        let _ = capsule.add_capability_request(CapabilityRequest {
            capability_id: "cap-read".into(),
            resource_id: "res.input".into(),
            operation: "FILE_READ".into(),
            scope: "/inputs".into(),
            justification: "read the input document".into(),
        });
        let _ = capsule.add_evidence_ref(EvidenceRef {
            kind: EvidenceKind::FormalProof,
            digest: lbm_sdk::Hash256::ZERO,
            signer: "prover@lbm.example".into(),
            payload: vec![0xAB; 16],
        });
        if let Ok(capsule_bytes) = capsule.encode() {
            corpus.push(capsule_bytes);
        }

        let mut registry = Registry::new();
        if registry
            .register("arith", &arith, &VerifyPolicy::default())
            .is_ok()
        {
            if let Ok(image) = registry.encode() {
                corpus.push(image);
            }
        }
    }
    if let Ok(empty_capsule) = Capsule::new().encode() {
        corpus.push(empty_capsule);
    }
    if let Ok(empty_registry) = Registry::new().encode() {
        corpus.push(empty_registry);
    }
    corpus
}

/// Deterministically generate the `iteration`-th input from `base_seed`.
/// Equivalent to what [`run_fuzz`] feeds to the checker at that iteration.
pub fn input_for(base_seed: u64, iteration: u64) -> Vec<u8> {
    let corpus = seed_corpus();
    let mut rng = seeds_for_iteration(base_seed, iteration);
    generate(&mut rng, &corpus)
}

fn generate(rng: &mut Rng, corpus: &[Vec<u8>]) -> Vec<u8> {
    match rng.below(8) {
        0 | 1 => {
            // Pure random bytes.
            let len = if rng.below(16) == 0 {
                1024 + rng.below(2048) as usize
            } else {
                rng.below(384) as usize
            };
            rng.fill(len)
        }
        2 => {
            // LBM-looking prefix with random tail.
            let mut bytes = b"LBM".to_vec();
            let tail = rng.below(256) as usize;
            bytes.extend(rng.fill(tail));
            bytes
        }
        3 => {
            // Capsule-looking prefix with random tail.
            let mut bytes = b"LBMSCP01".to_vec();
            let tail = rng.below(256) as usize;
            bytes.extend(rng.fill(tail));
            bytes
        }
        4 => {
            // Registry-looking prefix with random tail.
            let mut bytes = b"LBMREG01".to_vec();
            let tail = rng.below(256) as usize;
            bytes.extend(rng.fill(tail));
            bytes
        }
        _ => {
            // Mutate a seed; some rounds are zero so valid seeds reach the
            // verifier and runtime on a regular basis.
            let seed = &corpus[rng.below(corpus.len() as u64) as usize];
            let mut bytes = seed.clone();
            let rounds = match rng.below(5) {
                0 => 0,
                1 => 1,
                2 => 1 + rng.below(2) as usize,
                3 => 1 + rng.below(4) as usize,
                _ => 1 + rng.below(8) as usize,
            };
            for _ in 0..rounds {
                mutate(rng, &mut bytes);
            }
            bytes
        }
    }
}

fn mutate(rng: &mut Rng, bytes: &mut Vec<u8>) {
    if bytes.is_empty() {
        bytes.push(rng.byte());
        return;
    }
    let len = bytes.len() as u64;
    match rng.below(12) {
        0 => {
            let index = rng.below(len) as usize;
            bytes[index] ^= 1 << rng.below(8);
        }
        1 => {
            let index = rng.below(len) as usize;
            bytes[index] = rng.byte();
        }
        2 => {
            let cut = rng.below(len) as usize;
            bytes.truncate(cut);
        }
        3 => {
            let extra = 1 + rng.below(32) as usize;
            let tail = rng.fill(extra);
            bytes.extend_from_slice(&tail);
        }
        4 => {
            // Zero a range.
            let start = rng.below(len) as usize;
            let count = rng.below((len - start as u64).max(1)) as usize;
            for byte in &mut bytes[start..start + count] {
                *byte = 0;
            }
        }
        5 => {
            // Duplicate a range in place.
            let start = rng.below(len) as usize;
            let count = rng.below((len - start as u64).max(1)) as usize;
            let chunk = bytes[start..start + count].to_vec();
            let at = rng.below(bytes.len() as u64 + 1) as usize;
            bytes.splice(at..at, chunk);
        }
        6 => {
            // Delete a range.
            let start = rng.below(len) as usize;
            let count = 1 + rng.below((len - start as u64).max(1)) as usize - 1;
            let count = count.min(bytes.len() - start);
            bytes.drain(start..start + count);
        }
        7 => {
            // Swap two bytes.
            let first = rng.below(len) as usize;
            let second = rng.below(len) as usize;
            bytes.swap(first, second);
        }
        8 => {
            // Saturate a 2-byte little-endian field near the start (TLV tags,
            // lengths, counts, offsets usually live there).
            let window = bytes.len().saturating_sub(2).min(128) as u64;
            let index = rng.below(window.max(1)) as usize;
            if index + 1 < bytes.len() {
                bytes[index] = 0xFF;
                bytes[index + 1] = 0xFF;
            }
        }
        9 => {
            // Overwrite a run with one repeated byte.
            let start = rng.below(len) as usize;
            let count = rng.below((len - start as u64).max(1)) as usize;
            let fill = rng.byte();
            for byte in &mut bytes[start..start + count] {
                *byte = fill;
            }
        }
        10 => {
            // Insert a run of a single byte.
            let at = rng.below(len + 1) as usize;
            let count = 1 + rng.below(16) as usize;
            let fill = rng.byte();
            bytes.splice(at..at, std::iter::repeat_n(fill, count));
        }
        _ => {
            // Flip every byte in a small window (burst corruption).
            let start = rng.below(len) as usize;
            let count = (1 + rng.below(8) as usize).min(bytes.len() - start);
            for byte in &mut bytes[start..start + count] {
                *byte ^= 0xA5;
            }
        }
    }
    if bytes.len() > MAX_INPUT_BYTES {
        bytes.truncate(MAX_INPUT_BYTES);
    }
}

type StageResult = Result<(), (&'static str, String)>;

fn parse_and_canonicalize(
    bytes: &[u8],
    stats: &mut FuzzStats,
) -> Result<Option<CanonicalModule>, (&'static str, String)> {
    let parsed = match parse_module(bytes, &ParserConfig::default()) {
        Ok(parsed) => parsed,
        Err(_) => return Ok(None),
    };
    stats.parsed += 1;
    let canonical = match from_parsed(&parsed, CodecLimits::default()) {
        Ok(canonical) => canonical,
        Err(_) => return Ok(None),
    };
    stats.canonicalized += 1;

    // Canonicalization is idempotent: bytes -> parse -> canonicalize is stable.
    let reparsed = parse_module(canonical.bytes(), &ParserConfig::default()).map_err(|error| {
        (
            "canonical_reparse",
            format!("canonical bytes lost structure: {error}"),
        )
    })?;
    let recanonical = from_parsed(&reparsed, CodecLimits::default()).map_err(|error| {
        (
            "canonical_reparse",
            format!("canonical bytes lost canonical form: {error}"),
        )
    })?;
    if recanonical.bytes() != canonical.bytes() {
        return Err((
            "canonical_idempotence",
            "re-canonicalizing canonical bytes changed them".into(),
        ));
    }
    if recanonical.module_hash() != canonical.module_hash() {
        return Err((
            "canonical_idempotence",
            "re-canonicalizing canonical bytes changed the module hash".into(),
        ));
    }
    if !semantic_eq(canonical.module(), recanonical.module()) {
        return Err((
            "canonical_idempotence",
            "semantic_eq refuses two identical canonical modules".into(),
        ));
    }

    // The canonical encoder reproduces the canonical bytes.
    let encoded = encode_module(canonical.module()).map_err(|error| {
        (
            "encode",
            format!("encoder failed on canonical module: {error}"),
        )
    })?;
    if encoded != canonical.bytes() {
        return Err((
            "encode",
            "encoder output differs from the canonical bytes".into(),
        ));
    }

    // SDK decode (parse + canonicalize with default config) agrees.
    match decode_module(bytes) {
        Ok(decoded) => {
            if decoded.bytes() != canonical.bytes() {
                return Err((
                    "decode",
                    "decode_module disagrees with parse_module + from_parsed".into(),
                ));
            }
        }
        Err(error) => {
            return Err((
                "decode",
                format!("decode_module failed where parse + canonicalize succeeded: {error}"),
            ));
        }
    }
    Ok(Some(canonical))
}

fn verify_canonical(
    canonical: &CanonicalModule,
    stats: &mut FuzzStats,
    execute: bool,
) -> StageResult {
    match verify(canonical, &VerifyPolicy::default()) {
        Ok(verified) => {
            stats.verified += 1;
            let report = verified.report();
            if !report.accepted() || !report.diagnostics.is_empty() {
                return Err((
                    "verifier_report",
                    "accepted token carries an inconsistent report".into(),
                ));
            }
            if verified.module_hash() != canonical.module_hash() {
                return Err((
                    "verifier_report",
                    "accepted token is bound to a different module hash".into(),
                ));
            }
            if execute {
                // Verified modules execute (or fail with a structured error)
                // but never panic.
                let runtime = Runtime::new(ExecutionConfig::default());
                let mut host = DenyAllHost;
                if runtime.run(&verified, &mut host).is_ok() {
                    stats.executed += 1;
                }
            }
        }
        Err(error) => {
            if error.report.accepted() || error.report.diagnostics.is_empty() {
                return Err((
                    "verifier_report",
                    "rejection lacks diagnostics or is marked accepted".into(),
                ));
            }
        }
    }
    Ok(())
}

fn check_module_boundary(bytes: &[u8], stats: &mut FuzzStats) -> StageResult {
    let Some(canonical) = parse_and_canonicalize(bytes, stats)? else {
        return Ok(());
    };
    verify_canonical(&canonical, stats, true)
}

fn check_capsule_boundary(bytes: &[u8], stats: &mut FuzzStats) -> StageResult {
    let capsule = match Capsule::decode(bytes) {
        Ok(capsule) => capsule,
        Err(_) => return Ok(()),
    };
    stats.capsule_decoded += 1;
    let wire = capsule.encode().map_err(|error| {
        (
            "capsule_encode",
            format!("decoded capsule failed to encode: {error}"),
        )
    })?;
    let again = Capsule::decode(&wire).map_err(|error| {
        (
            "capsule_roundtrip",
            format!("re-encoded capsule failed to decode: {error}"),
        )
    })?;
    let second = again.encode().map_err(|error| {
        (
            "capsule_roundtrip",
            format!("re-decoded capsule failed to encode: {error}"),
        )
    })?;
    if second != wire {
        return Err((
            "capsule_roundtrip",
            "capsule encoding is not stable across decode/encode".into(),
        ));
    }
    // `accept` must be total and never mutate history; verdicts are allowed
    // to fail, only panics are failures (caught by the campaign loop).
    let policy = ReceivePolicy::default();
    let _ = capsule.accept(&policy, None);
    Ok(())
}

fn check_registry_boundary(bytes: &[u8], stats: &mut FuzzStats) -> StageResult {
    let registry = match Registry::decode(bytes) {
        Ok(registry) => registry,
        Err(_) => return Ok(()),
    };
    stats.registry_decoded += 1;
    let wire = registry.encode().map_err(|error| {
        (
            "registry_encode",
            format!("decoded registry failed to encode: {error}"),
        )
    })?;
    let again = Registry::decode(&wire).map_err(|error| {
        (
            "registry_roundtrip",
            format!("re-encoded registry failed to decode: {error}"),
        )
    })?;
    if again != registry {
        return Err((
            "registry_roundtrip",
            "registry round-trip is not stable".into(),
        ));
    }
    Ok(())
}

fn check(bytes: &[u8], stats: &mut FuzzStats) -> StageResult {
    check_module_boundary(bytes, stats)?;
    check_capsule_boundary(bytes, stats)?;
    check_registry_boundary(bytes, stats)
}

fn panic_message(payload: Box<dyn std::any::Any + Send>) -> String {
    if let Some(text) = payload.downcast_ref::<&str>() {
        (*text).to_string()
    } else if let Some(text) = payload.downcast_ref::<String>() {
        text.clone()
    } else {
        "non-string panic payload".into()
    }
}

/// Run the campaign. Returns [`Err`] on the first violation or panic.
pub fn run_fuzz(config: &FuzzConfig) -> Result<FuzzStats, FuzzFailure> {
    let corpus = seed_corpus();
    let mut stats = FuzzStats::default();
    for iteration in 0..config.iterations {
        let mut rng = seeds_for_iteration(config.base_seed, iteration);
        let input = generate(&mut rng, &corpus);
        let outcome = catch_unwind(AssertUnwindSafe(|| check(&input, &mut stats)));
        match outcome {
            Ok(Ok(())) => {
                stats.iterations += 1;
            }
            Ok(Err((stage, message))) => {
                return Err(FuzzFailure {
                    base_seed: config.base_seed,
                    iteration,
                    stage,
                    message,
                    input,
                });
            }
            Err(payload) => {
                return Err(FuzzFailure {
                    base_seed: config.base_seed,
                    iteration,
                    stage: "panic",
                    message: panic_message(payload),
                    input,
                });
            }
        }
    }
    Ok(stats)
}

fn raise_on_violation(result: StageResult) {
    if let Err((stage, message)) = result {
        panic!("lbm-fuzz invariant violated at stage {stage}: {message}");
    }
}

/// **Parser / canonicalizer boundary** for one raw input. Panics when a
/// canonicalization or encoding invariant is violated. This is the body of
/// the cargo-fuzz target `parser` and is also used to replay the committed
/// corpus (`fuzz/corpus/parser/`).
pub fn fuzz_parser(bytes: &[u8]) {
    let mut stats = FuzzStats::default();
    raise_on_violation(parse_and_canonicalize(bytes, &mut stats).map(|_| ()));
}

/// **Verifier boundary**: parse + canonicalize + verify, checking report
/// consistency. Body of cargo-fuzz target `verifier`.
pub fn fuzz_verifier(bytes: &[u8]) {
    let mut stats = FuzzStats::default();
    let result = parse_and_canonicalize(bytes, &mut stats).and_then(|canonical| match canonical {
        Some(canonical) => verify_canonical(&canonical, &mut stats, false),
        None => Ok(()),
    });
    raise_on_violation(result);
}

/// **Runtime boundary**: like [`fuzz_verifier`], and every accepted module is
/// executed under the default fuel-only configuration with `DenyAllHost`.
/// Body of cargo-fuzz target `runtime`.
pub fn fuzz_runtime(bytes: &[u8]) {
    let mut stats = FuzzStats::default();
    let result = parse_and_canonicalize(bytes, &mut stats).and_then(|canonical| match canonical {
        Some(canonical) => verify_canonical(&canonical, &mut stats, true),
        None => Ok(()),
    });
    raise_on_violation(result);
}

/// **SCP capsule boundary**: decode -> encode -> decode round-trip and a total
/// `accept`. Body of cargo-fuzz target `capsule`.
pub fn fuzz_capsule(bytes: &[u8]) {
    let mut stats = FuzzStats::default();
    raise_on_violation(check_capsule_boundary(bytes, &mut stats));
}

/// **Registry image boundary**: decode -> encode -> decode round-trip. Body of
/// cargo-fuzz target `registry`.
pub fn fuzz_registry(bytes: &[u8]) {
    let mut stats = FuzzStats::default();
    raise_on_violation(check_registry_boundary(bytes, &mut stats));
}

/// Every boundary in one pass (convenience target).
pub fn fuzz_all(bytes: &[u8]) {
    let mut stats = FuzzStats::default();
    raise_on_violation(check(bytes, &mut stats));
}

/// Target names of the committed cargo-fuzz corpora.
pub const FUZZ_TARGETS: [&str; 5] = ["parser", "verifier", "runtime", "capsule", "registry"];

/// Split [`seed_corpus`] into `(target, bytes)` seeds for the committed
/// cargo-fuzz corpora. Module seeds feed `parser`, `verifier` and `runtime`;
/// capsules feed `capsule`; registry images feed `registry`.
pub fn corpus_seeds() -> Vec<(&'static str, Vec<u8>)> {
    let mut seeds = Vec::new();
    for seed in seed_corpus() {
        if seed.starts_with(b"LBMSCP01") {
            seeds.push(("capsule", seed));
        } else if seed.starts_with(b"LBMREG01") {
            seeds.push(("registry", seed));
        } else {
            seeds.push(("parser", seed.clone()));
            seeds.push(("verifier", seed.clone()));
            seeds.push(("runtime", seed));
        }
    }
    seeds
}

/// Dispatch one corpus input to the entry point of `target`.
pub fn fuzz_for_target(target: &str, bytes: &[u8]) {
    match target {
        "parser" => fuzz_parser(bytes),
        "verifier" => fuzz_verifier(bytes),
        "runtime" => fuzz_runtime(bytes),
        "capsule" => fuzz_capsule(bytes),
        "registry" => fuzz_registry(bytes),
        other => panic!("unknown fuzz target: {other}"),
    }
}
