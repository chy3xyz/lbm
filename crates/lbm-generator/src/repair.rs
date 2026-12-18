//! Bounded validate-and-repair loop for plan generation (ADR-015).
//!
//! A provider (a language model, a template service or a sidecar bridge)
//! proposes candidate plans; the generator lowers, policy-checks, canonicalizes
//! and verifies each candidate against the caller's validation policy, and
//! feeds every rejection back to the provider. After a bounded number of
//! attempts the last successful candidate is returned, or the session fails
//! with the full rejection history.
//!
//! The loop never grants authority: verification is the same receiver check
//! used everywhere else, and a plan that passes is only a candidate module.

use std::io::BufRead;

use lbm_canonical::{CanonicalModule, canonicalize};
use lbm_ir::IntentContract;
use lbm_verifier::{VerifyPolicy, verify};

use crate::{GenerationPolicy, GeneratorError, ProgramPlan, check_generation_policy, lower_plan};

/// Default number of candidates the repair loop tries before giving up.
pub const DEFAULT_MAX_ATTEMPTS: u32 = 3;

/// Stage at which a candidate plan was rejected.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RejectionStage {
    /// Candidate text was not a well-formed plan document.
    Parse,
    /// The plan lowered to an invalid module (bad references, duplicate ids,
    /// malformed shape, ...).
    Lower,
    /// The lowered module exceeded the generation policy (effects, budgets).
    GenerationPolicy,
    /// The lowered module failed canonicalization.
    Canonical,
    /// The canonical module was rejected by the verifier under the caller's
    /// validation policy.
    Verify,
}

impl RejectionStage {
    /// Short stage label used in feedback messages.
    pub fn label(self) -> &'static str {
        match self {
            Self::Parse => "parse",
            Self::Lower => "lower",
            Self::GenerationPolicy => "generation-policy",
            Self::Canonical => "canonical",
            Self::Verify => "verify",
        }
    }
}

/// One rejected candidate. Passed back to the provider on the next turn and
/// returned in the session history.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Rejection {
    /// 1-based attempt number that produced this rejection.
    pub attempt: u32,
    /// Stage at which the candidate was rejected.
    pub stage: RejectionStage,
    /// Human-readable rejection messages.
    pub messages: Vec<String>,
}

impl Rejection {
    fn new(attempt: u32, stage: RejectionStage, messages: Vec<String>) -> Self {
        Self {
            attempt,
            stage,
            messages,
        }
    }
}

/// A provider that can propose a candidate plan and revise it using feedback.
///
/// `feedback` holds every rejection of the previous attempts, oldest first;
/// it is empty on the first attempt. Returning `Err` means the provider itself
/// failed (transport error, no more candidates) and ends the session at once.
pub trait RepairingIntentModel {
    /// Propose one candidate plan (as text) given earlier rejections.
    fn propose(
        &mut self,
        intent: &IntentContract,
        policy: &GenerationPolicy,
        feedback: &[Rejection],
    ) -> Result<String, GeneratorError>;
}

/// Adapter from a one-shot [`crate::IntentModel`] (for example `RuleModel` or
/// `PlanModel`): it serializes the model's plan to JSON. Since the model
/// ignores feedback, retrying only helps if the model is stateful; for real
/// repair use a [`RepairingIntentModel`] directly.
pub struct IntentModelAdapter<M> {
    model: M,
}

impl<M> IntentModelAdapter<M> {
    /// Wrap a one-shot [`crate::IntentModel`].
    pub fn new(model: M) -> Self {
        Self { model }
    }
}

impl<M: crate::IntentModel> RepairingIntentModel for IntentModelAdapter<M> {
    fn propose(
        &mut self,
        intent: &IntentContract,
        policy: &GenerationPolicy,
        _feedback: &[Rejection],
    ) -> Result<String, GeneratorError> {
        let plan = self.model.plan(intent, policy)?;
        plan.to_json()
    }
}

/// A provider fed by newline-delimited plan JSON on any [`BufRead`] — a
/// sidecar process, a file of candidates or a test script. Blank lines are
/// skipped. The transport (HTTP, stdio, message queue) is the embedder's
/// concern: a small sidecar that terminates TLS and talks to a model can
/// answer with one candidate plan per line, which keeps this crate free of
/// network and TLS dependencies.
pub struct JsonLinesModel<R> {
    /// Underlying line-oriented reader.
    reader: R,
    candidate: u32,
}

impl<R: BufRead> JsonLinesModel<R> {
    /// Create a provider that reads candidates from `reader`.
    pub fn new(reader: R) -> Self {
        Self {
            reader,
            candidate: 0,
        }
    }

    /// Number of non-empty candidate lines read so far.
    pub fn candidates_read(&self) -> u32 {
        self.candidate
    }
}

impl<R: BufRead> RepairingIntentModel for JsonLinesModel<R> {
    fn propose(
        &mut self,
        _intent: &IntentContract,
        _policy: &GenerationPolicy,
        _feedback: &[Rejection],
    ) -> Result<String, GeneratorError> {
        let mut line = String::new();
        loop {
            line.clear();
            let read = self.reader.read_line(&mut line).map_err(|error| {
                GeneratorError::ModelUnavailable(format!("read failed: {error}"))
            })?;
            if read == 0 {
                return Err(GeneratorError::ModelUnavailable(format!(
                    "candidate stream ended after {} candidate(s)",
                    self.candidate
                )));
            }
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            self.candidate += 1;
            return Ok(trimmed.to_string());
        }
    }
}

/// Result of a successful generation session.
#[derive(Clone, Debug)]
pub struct GeneratedProgram {
    /// The plan that was accepted.
    pub plan: ProgramPlan,
    /// The canonical module lowered from the accepted plan.
    pub module: CanonicalModule,
    /// Number of candidates proposed, including rejected ones.
    pub attempts: u32,
    /// Rejections from earlier attempts, oldest first.
    pub rejections: Vec<Rejection>,
}

/// Validate one candidate text on its own, without a provider. Useful for
/// callers that already hold a candidate plan and want the same verdict the
/// repair loop would give.
pub fn validate_candidate(
    candidate: &str,
    intent: &IntentContract,
    policy: &GenerationPolicy,
    validation_policy: &VerifyPolicy,
) -> Result<(ProgramPlan, CanonicalModule), Rejection> {
    let plan = ProgramPlan::from_json(candidate)
        .map_err(|error| Rejection::new(0, RejectionStage::Parse, vec![error.to_string()]))?;
    let module = lower_plan(&plan, intent)
        .map_err(|error| Rejection::new(0, RejectionStage::Lower, vec![error.to_string()]))?;
    check_generation_policy(&module, policy).map_err(|error| {
        Rejection::new(0, RejectionStage::GenerationPolicy, vec![error.to_string()])
    })?;
    let canonical = canonicalize(module)
        .map_err(|error| Rejection::new(0, RejectionStage::Canonical, vec![error.to_string()]))?;
    verify(&canonical, validation_policy).map_err(|error| {
        let messages = error
            .report
            .diagnostics
            .iter()
            .map(|diagnostic| format!("{}: {}", diagnostic.code.as_str(), diagnostic.message))
            .collect();
        Rejection::new(0, RejectionStage::Verify, messages)
    })?;
    Ok((plan, canonical))
}

/// Run the bounded validate-and-repair loop.
///
/// Each candidate goes through parse → lower → generation policy →
/// canonicalize → verify. On rejection the feedback is appended and the
/// provider is asked again, up to `max_attempts` candidates in total.
/// `max_attempts` of zero is treated as one.
pub fn generate_with_repair<M: RepairingIntentModel + ?Sized>(
    model: &mut M,
    intent: &IntentContract,
    policy: &GenerationPolicy,
    validation_policy: &VerifyPolicy,
    max_attempts: u32,
) -> Result<GeneratedProgram, GeneratorError> {
    let max_attempts = max_attempts.max(1);
    let mut rejections: Vec<Rejection> = Vec::new();
    for attempt in 1..=max_attempts {
        let candidate = model.propose(intent, policy, &rejections)?;
        match validate_candidate(&candidate, intent, policy, validation_policy) {
            Ok((plan, module)) => {
                return Ok(GeneratedProgram {
                    plan,
                    module,
                    attempts: attempt,
                    rejections,
                });
            }
            Err(mut rejection) => {
                rejection.attempt = attempt;
                rejections.push(rejection);
            }
        }
    }
    let last = rejections
        .last()
        .map(|rejection| {
            format!(
                "{} ({})",
                rejection.stage.label(),
                rejection.messages.join("; ")
            )
        })
        .unwrap_or_else(|| "no candidate".into());
    Err(GeneratorError::RepairExhausted {
        attempts: max_attempts,
        last,
        rejections,
    })
}
