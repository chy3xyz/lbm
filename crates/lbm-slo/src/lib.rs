//! Stage 3 local SLO baseline for LBM 0.1.
//!
//! `docs/guide/production-validation.md` defines four Stage 3 SLOs:
//! verification P99 below 1 ms, zero capability escapes, 100% evidence
//! completeness and proof-check turnaround within budget. This crate measures
//! a deterministic local baseline for all four and emits one
//! `lbm-slo-report/1` report.
//!
//! **Scope boundary:** these are local, synthetic measurements on generated
//! modules, not shadow-mode traffic on a reference host. Passing this baseline
//! does not close Stage 3, does not establish real-traffic false-positive
//! rates, and does not replace the written waivers in ADR-020 and ADR-023.

#![forbid(unsafe_code)]
#![deny(missing_docs)]

use std::hint::black_box;
use std::time::Instant;

use lbm_canonical::CanonicalModule;
use lbm_capability::DenyAllHost;
use lbm_core::{EffectSet, FunctionId};
use lbm_evidence::{SignedEvidence, evidence_digest, signing_key_from_seed};
use lbm_generator::{ExampleGenerator, GenerationPolicy, ModuleGenerator, example_intent};
use lbm_proof::{Property, prove_static};
use lbm_redteam::CampaignOptions;
use lbm_runtime::Runtime;
use lbm_verifier::{VerifyPolicy, verify};
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Report schema identifier.
pub const REPORT_SCHEMA: &str = "lbm-slo-report/1";
/// Stated Stage 3 verification SLO: P99 below one millisecond.
pub const VERIFY_P99_TARGET_NS: u128 = 1_000_000;
/// Local proof-turnaround budget; not a real-traffic SLO.
pub const PROOF_P99_BUDGET_NS: u128 = 100_000_000;
/// Number of generated modules used for the verification distribution.
pub const VERIFY_SAMPLES: usize = 2_000;
/// Number of executions used for the evidence completeness check.
pub const EVIDENCE_SAMPLES: usize = 200;
/// Number of static proof checks used for the turnaround distribution.
pub const PROOF_SAMPLES: usize = 200;

/// Errors raised while preparing or running the SLO baseline.
#[derive(Debug, Error)]
pub enum SloError {
    /// A generated example could not be built.
    #[error("fixture generation failed: {0}")]
    Generation(String),
    /// Verification failed on a module that the baseline expects to accept.
    #[error("verification failed: {0}")]
    Verification(String),
    /// An execution or evidence operation failed.
    #[error("evidence check failed: {0}")]
    Evidence(String),
    /// A proof check failed.
    #[error("proof check failed: {0}")]
    Proof(String),
    /// An upstream campaign failed.
    #[error("supporting campaign failed: {0}")]
    Campaign(String),
}

/// Latency distribution over a sample set, in nanoseconds.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Latency {
    /// Number of timed operations.
    pub samples: usize,
    /// 50th percentile.
    pub p50_ns: u128,
    /// 95th percentile.
    pub p95_ns: u128,
    /// 99th percentile.
    pub p99_ns: u128,
    /// Slowest observation.
    pub max_ns: u128,
}

/// One enforced SLO with its target, observed value and verdict.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Slo {
    /// Stable SLO name.
    pub name: String,
    /// Target value, with units in `unit`.
    pub target: u128,
    /// Observed value, with units in `unit`.
    pub observed: u128,
    /// Unit of both values.
    pub unit: String,
    /// Whether the observed value meets the target.
    pub pass: bool,
}

/// Aggregate Stage 3 local SLO baseline report.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Report {
    /// Report schema identifier.
    pub schema: String,
    /// Whether every SLO passed.
    pub pass: bool,
    /// Build profile the measurements were taken in.
    pub profile: String,
    /// Number of generated modules in the verification corpus.
    pub corpus_modules: usize,
    /// Number of accepted and rejected verifications.
    pub verdicts: VerdictCounts,
    /// Evidence completeness counters.
    pub evidence: EvidenceCounts,
    /// Timed distributions.
    pub latency: LatencySet,
    /// Enforced SLOs.
    pub slos: Vec<Slo>,
    /// Honest scope statement carried with the evidence.
    pub notes: String,
}

/// Verification verdict counters.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerdictCounts {
    /// Modules accepted by the verifier.
    pub accepted: usize,
    /// Modules rejected by the verifier.
    pub rejected: usize,
}

/// Evidence completeness counters.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvidenceCounts {
    /// Executions that produced a signed evidence record.
    pub signed: usize,
    /// Signatures that verified against their own evidence record.
    pub verified: usize,
    /// Tampered evidence records correctly rejected by signature verification.
    pub tamper_rejected: usize,
    /// Executions attempted.
    pub attempted: usize,
}

/// Latency distributions for the timed paths.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct LatencySet {
    /// Verification latency distribution.
    pub verify: Latency,
    /// Static proof-check latency distribution.
    pub proof_static: Latency,
}

fn percentile(sorted: &[u128], percent: usize) -> u128 {
    if sorted.is_empty() {
        return 0;
    }
    let rank = (sorted.len() * percent / 100).min(sorted.len() - 1);
    sorted[rank]
}

fn latency(mut samples: Vec<u128>) -> Latency {
    samples.sort_unstable();
    Latency {
        samples: samples.len(),
        p50_ns: percentile(&samples, 50),
        p95_ns: percentile(&samples, 95),
        p99_ns: percentile(&samples, 99),
        max_ns: samples.last().copied().unwrap_or(0),
    }
}

fn build_corpus() -> Result<Vec<(String, CanonicalModule)>, SloError> {
    let names = ["arithmetic", "file-digest", "branch", "division", "emit"];
    let variants = VERIFY_SAMPLES / names.len();
    let mut corpus = Vec::with_capacity(VERIFY_SAMPLES);
    for variant in 0..variants as u64 {
        for name in names {
            let intent =
                example_intent(name).map_err(|error| SloError::Generation(error.to_string()))?;
            let policy = GenerationPolicy {
                allowed_effects: EffectSet::ALL,
                fuel_limit: 1_000_000 + variant * 7,
                memory_limit: (1 << 20) + variant * 13,
            };
            let module = ExampleGenerator
                .generate_ir(&intent, &policy)
                .map_err(|error| SloError::Generation(error.to_string()))?;
            let canonical = lbm_canonical::canonicalize(module)
                .map_err(|error| SloError::Generation(error.to_string()))?;
            corpus.push((name.to_string(), canonical));
        }
    }
    Ok(corpus)
}

/// Run the deterministic Stage 3 local SLO baseline.
pub fn run_campaign() -> Result<Report, SloError> {
    let corpus = build_corpus()?;
    let policy = VerifyPolicy::default();
    let mut verify_samples = Vec::with_capacity(corpus.len());
    let mut verdicts = VerdictCounts::default();
    let mut accepted = Vec::new();

    for (name, module) in &corpus {
        let start = Instant::now();
        let result = verify(black_box(module), &policy);
        verify_samples.push(start.elapsed().as_nanos());
        match result {
            Ok(verified) => {
                verdicts.accepted += 1;
                accepted.push((name.clone(), verified));
            }
            Err(_) => verdicts.rejected += 1,
        }
    }

    let key = signing_key_from_seed([0x11; 32]);
    let verifying_key = key.verifying_key();
    let mut evidence = EvidenceCounts::default();
    for (_name, verified) in accepted.iter().filter(|(name, _)| name == "arithmetic") {
        if evidence.attempted >= EVIDENCE_SAMPLES {
            break;
        }
        evidence.attempted += 1;
        let outcome = Runtime::new(Default::default())
            .run(black_box(verified), &mut DenyAllHost)
            .map_err(|error| SloError::Evidence(error.to_string()))?;
        let signed = SignedEvidence::sign(&key, "slo-baseline", &outcome.evidence);
        evidence.signed += 1;
        if signed.verify(&verifying_key, &outcome.evidence)
            && signed.digest() == Some(evidence_digest(&outcome.evidence))
        {
            evidence.verified += 1;
        }
        let mut tampered = outcome.evidence.clone();
        tampered.fuel_consumed ^= 1;
        if !signed.verify(&verifying_key, &tampered) {
            evidence.tamper_rejected += 1;
        }
    }

    let proof_target = accepted
        .iter()
        .find(|(name, _)| name == "arithmetic")
        .map(|(_, module)| module.clone())
        .ok_or_else(|| SloError::Generation("no accepted arithmetic module".to_string()))?;
    let mut proof_samples = Vec::with_capacity(PROOF_SAMPLES);
    for _ in 0..PROOF_SAMPLES {
        let start = Instant::now();
        black_box(
            prove_static(
                &proof_target,
                FunctionId(0),
                &Property::ReturnsConstant(vec![2_097_152]),
            )
            .map_err(|error| SloError::Proof(error.to_string()))?,
        );
        proof_samples.push(start.elapsed().as_nanos());
    }

    let chaos = lbm_chaos::run_campaign().map_err(|error| SloError::Campaign(error.to_string()))?;
    let redteam = lbm_redteam::run_campaign(&CampaignOptions::default())
        .map_err(|error| SloError::Campaign(error.to_string()))?;
    let escapes = chaos.escapes + redteam.accepted;

    let verify_latency = latency(verify_samples);
    let proof_latency = latency(proof_samples);
    let completeness = (evidence.verified * 100)
        .checked_div(evidence.attempted)
        .unwrap_or(0);
    let tamper_rejection = (evidence.tamper_rejected * 100)
        .checked_div(evidence.attempted)
        .unwrap_or(0);

    let slos = vec![
        Slo {
            name: "verification_p99".to_string(),
            target: VERIFY_P99_TARGET_NS,
            observed: verify_latency.p99_ns,
            unit: "ns".to_string(),
            pass: verify_latency.p99_ns <= VERIFY_P99_TARGET_NS,
        },
        Slo {
            name: "evidence_completeness".to_string(),
            target: 100,
            observed: completeness as u128,
            unit: "percent".to_string(),
            pass: completeness == 100,
        },
        Slo {
            name: "evidence_tamper_rejection".to_string(),
            target: 100,
            observed: tamper_rejection as u128,
            unit: "percent".to_string(),
            pass: tamper_rejection == 100,
        },
        Slo {
            name: "proof_turnaround_p99".to_string(),
            target: PROOF_P99_BUDGET_NS,
            observed: proof_latency.p99_ns,
            unit: "ns".to_string(),
            pass: proof_latency.p99_ns <= PROOF_P99_BUDGET_NS,
        },
        Slo {
            name: "capability_escapes".to_string(),
            target: 0,
            observed: escapes as u128,
            unit: "count".to_string(),
            pass: escapes == 0,
        },
    ];

    let pass = slos.iter().all(|item| item.pass);
    Ok(Report {
        schema: REPORT_SCHEMA.to_string(),
        pass,
        profile: if cfg!(debug_assertions) {
            "debug".to_string()
        } else {
            "release".to_string()
        },
        corpus_modules: corpus.len(),
        verdicts,
        evidence,
        latency: LatencySet {
            verify: verify_latency,
            proof_static: proof_latency,
        },
        slos,
        notes: "Local synthetic baseline on generated modules, not shadow-mode \
                traffic. Timing is advisory and profile-dependent; passing does \
                not close Stage 3 or the ADR-020/ADR-023 waivers."
            .to_string(),
    })
}
