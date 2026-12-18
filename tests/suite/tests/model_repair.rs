//! Model generation loop: bounded validate-and-repair over an adversarial
//! plan corpus (P1-1, ADR-015).

use std::io::Cursor;

use lbm_core::EffectSet;
use lbm_generator::{
    GenerationPolicy, GeneratorError, JsonLinesModel, ProgramPlan, Rejection, RejectionStage,
    RepairingIntentModel, generate_with_repair, validate_candidate,
};
use lbm_ir::IntentContract;
use lbm_verifier::VerifyPolicy;

const ARITHMETIC: &str = include_str!("../../../examples/plans/arithmetic.plan.json");
const FILE_DIGEST: &str = include_str!("../../../examples/plans/file_digest.plan.json");

fn intent() -> IntentContract {
    IntentContract {
        intent_id: "intent.repair".into(),
        goal: "produce a pure arithmetic program".into(),
        input_contract: "none".into(),
        output_contract: "one u64".into(),
        policy_hash: None,
    }
}

fn permissive_generation() -> GenerationPolicy {
    GenerationPolicy {
        allowed_effects: EffectSet::ALL,
        fuel_limit: 1_000_000,
        memory_limit: 1 << 20,
    }
}

/// Scripted provider that records the feedback it was given on each turn.
struct ScriptedModel {
    candidates: Vec<String>,
    next: usize,
    seen_feedback: Vec<Vec<Rejection>>,
}

impl ScriptedModel {
    fn new(candidates: Vec<String>) -> Self {
        Self {
            candidates,
            next: 0,
            seen_feedback: Vec::new(),
        }
    }
}

impl RepairingIntentModel for ScriptedModel {
    fn propose(
        &mut self,
        _intent: &IntentContract,
        _policy: &GenerationPolicy,
        feedback: &[Rejection],
    ) -> Result<String, GeneratorError> {
        self.seen_feedback.push(feedback.to_vec());
        let Some(candidate) = self.candidates.get(self.next) else {
            return Err(GeneratorError::ModelUnavailable("script exhausted".into()));
        };
        self.next += 1;
        Ok(candidate.clone())
    }
}

/// Compact single-line plan text (the JSON Lines candidate form).
fn compact(plan: &str) -> String {
    ProgramPlan::from_json(plan).unwrap().to_json().unwrap()
}

/// Candidate plans with a generation policy, one per failure class. Every
/// candidate must be rejected at the listed stage.
fn adversarial_candidates() -> Vec<(RejectionStage, String, GenerationPolicy)> {
    let permissive = permissive_generation();
    let pure_only = GenerationPolicy {
        allowed_effects: EffectSet::PURE,
        ..permissive.clone()
    };
    let good = compact(ARITHMETIC);
    let rewrite = |from: &str, to: &str| {
        let text = good.replace(from, to);
        assert_ne!(text, good, "rewrite did nothing: {from}");
        text
    };
    vec![
        // Not a plan document at all.
        (
            RejectionStage::Parse,
            "{ \"module_id\": ".into(),
            permissive.clone(),
        ),
        // Unknown op name: deserialization rejects the plan document.
        (
            RejectionStage::Parse,
            rewrite("add_u64", "teleport_u64"),
            permissive.clone(),
        ),
        // Unknown effect name: lowering cannot map it.
        (
            RejectionStage::Lower,
            rewrite("[\"PURE\"]", "[\"TELEPORT\"]"),
            permissive.clone(),
        ),
        // Unknown terminator kind.
        (
            RejectionStage::Parse,
            rewrite("\"kind\":\"return\"", "\"kind\":\"jump\""),
            permissive.clone(),
        ),
        // Uses a capability the verifier's policy does not allow.
        (
            RejectionStage::Verify,
            compact(FILE_DIGEST),
            permissive.clone(),
        ),
        // Undefined operand reference: lowers, then the verifier rejects it.
        (
            RejectionStage::Verify,
            rewrite("\"lhs\":2,\"rhs\":1", "\"lhs\":99,\"rhs\":1"),
            permissive.clone(),
        ),
        // Declares an effect the generation policy does not allow.
        (
            RejectionStage::GenerationPolicy,
            rewrite("[\"PURE\"]", "[\"FS_READ\"]"),
            pure_only,
        ),
    ]
}

#[test]
fn adversarial_plan_corpus_is_rejected_at_the_expected_stage() {
    let intent = intent();
    let validation = VerifyPolicy::default();
    for (expected, candidate, generation) in adversarial_candidates() {
        let rejection = validate_candidate(&candidate, &intent, &generation, &validation)
            .err()
            .unwrap_or_else(|| panic!("candidate should be rejected at {expected:?}"));
        assert_eq!(
            rejection.stage, expected,
            "messages for {expected:?}: {:?}",
            rejection.messages
        );
        assert!(!rejection.messages.is_empty());
    }

    // The unmodified arithmetic plan passes the same validator.
    assert!(
        validate_candidate(
            &compact(ARITHMETIC),
            &intent,
            &permissive_generation(),
            &validation
        )
        .is_ok()
    );
}

#[test]
fn repair_loop_feeds_each_rejection_back_and_succeeds_on_a_valid_candidate() {
    // The loop runs with one generation policy. The PURE-only generation-policy
    // case is covered above; here every other corpus candidate is rejected
    // under the permissive policy and the loop converges on arithmetic.
    let cases: Vec<(RejectionStage, String, GenerationPolicy)> = adversarial_candidates()
        .into_iter()
        .filter(|(stage, _, _)| *stage != RejectionStage::GenerationPolicy)
        .collect();
    let expected_stages: Vec<RejectionStage> = cases.iter().map(|(stage, _, _)| *stage).collect();
    let mut candidates: Vec<String> = cases.into_iter().map(|(_, text, _)| text).collect();
    candidates.push(compact(ARITHMETIC));

    let budget = (expected_stages.len() + 1) as u32;
    let mut model = ScriptedModel::new(candidates);
    let outcome = generate_with_repair(
        &mut model,
        &intent(),
        &permissive_generation(),
        &VerifyPolicy::default(),
        budget,
    )
    .expect("repair loop should converge");

    assert_eq!(outcome.attempts, budget);
    let observed: Vec<RejectionStage> = outcome
        .rejections
        .iter()
        .map(|rejection| rejection.stage)
        .collect();
    assert_eq!(observed, expected_stages);
    for (index, rejection) in outcome.rejections.iter().enumerate() {
        assert_eq!(rejection.attempt, index as u32 + 1);
    }
    assert_eq!(
        outcome.module.module_hash(),
        validate_candidate(
            &compact(ARITHMETIC),
            &intent(),
            &permissive_generation(),
            &VerifyPolicy::default()
        )
        .unwrap()
        .1
        .module_hash()
    );

    // Feedback grows by one rejection per turn; the first turn has none.
    assert!(model.seen_feedback[0].is_empty());
    for (turn, feedback) in model.seen_feedback.iter().enumerate() {
        assert_eq!(feedback.len(), turn);
        if turn > 0 {
            assert_eq!(feedback[turn - 1], outcome.rejections[turn - 1]);
        }
    }
}

#[test]
fn repair_loop_is_bounded_and_reports_the_rejection_history() {
    let good = compact(ARITHMETIC);
    let lower_failure = good.replace("[\"PURE\"]", "[\"TELEPORT\"]");
    assert_ne!(lower_failure, good);
    let mut model = ScriptedModel::new(vec![
        "{".into(),
        lower_failure,
        good.clone(), // never reached: budget is two candidates
    ]);
    let error = generate_with_repair(
        &mut model,
        &intent(),
        &permissive_generation(),
        &VerifyPolicy::default(),
        2,
    )
    .expect_err("two bad candidates exhaust a budget of two");
    match error {
        GeneratorError::RepairExhausted {
            attempts,
            last,
            rejections,
        } => {
            assert_eq!(attempts, 2);
            assert_eq!(rejections.len(), 2);
            assert_eq!(rejections[0].stage, RejectionStage::Parse);
            assert_eq!(rejections[1].stage, RejectionStage::Lower);
            assert!(last.starts_with("lower ("), "{last}");
        }
        other => panic!("unexpected error: {other}"),
    }
    // The provider was asked exactly twice and never saw the unfetched third.
    assert_eq!(model.next, 2);
    assert_eq!(model.seen_feedback.len(), 2);

    // A zero budget is treated as one attempt.
    let mut single = ScriptedModel::new(vec![good]);
    let outcome = generate_with_repair(
        &mut single,
        &intent(),
        &permissive_generation(),
        &VerifyPolicy::default(),
        0,
    )
    .expect("a zero budget still attempts once");
    assert_eq!(outcome.attempts, 1);
}

#[test]
fn json_lines_provider_streams_candidates_through_the_same_loop() {
    // One candidate per line: JSON Lines uses the compact serialization.
    let good = compact(ARITHMETIC);
    assert!(!good.contains('\n'));
    let broken = good.replace("\"kind\":\"return\"", "\"kind\":\"jump\"");
    assert_ne!(broken, good);
    let mut script = String::new();
    script.push('\n');
    script.push_str("not json\n");
    script.push('\n');
    script.push_str(&broken);
    script.push('\n');
    script.push_str(&good);
    script.push('\n');
    let mut model = JsonLinesModel::new(Cursor::new(script.into_bytes()));
    let outcome = generate_with_repair(
        &mut model,
        &intent(),
        &permissive_generation(),
        &VerifyPolicy::default(),
        4,
    )
    .expect("streamed candidates converge");
    assert_eq!(outcome.attempts, 3);
    assert_eq!(outcome.rejections.len(), 2);
    assert_eq!(outcome.rejections[0].stage, RejectionStage::Parse);
    assert_eq!(outcome.rejections[1].stage, RejectionStage::Parse);
    assert_eq!(model.candidates_read(), 3);

    // Running out of candidates is a provider failure, not a validation
    // rejection: it stops the loop immediately.
    let mut short = JsonLinesModel::new(Cursor::new(good.into_bytes()));
    let mut policy = permissive_generation();
    policy.fuel_limit = 1;
    let error = generate_with_repair(&mut short, &intent(), &policy, &VerifyPolicy::default(), 5)
        .expect_err("a stream with one rejected candidate and then EOF fails");
    assert!(
        matches!(error, GeneratorError::ModelUnavailable(_)),
        "{error}"
    );
    assert_eq!(short.candidates_read(), 1);
}

#[test]
fn plan_json_roundtrips_and_rejects_structurally_broken_documents() {
    let plan = ProgramPlan::from_json(ARITHMETIC).unwrap();
    assert_eq!(
        ProgramPlan::from_json(&plan.to_json().unwrap()).unwrap(),
        plan
    );
    assert!(ProgramPlan::from_json("[]").is_err());
    assert!(ProgramPlan::from_json("{}").is_err());
    assert!(ProgramPlan::from_json("").is_err());
}
