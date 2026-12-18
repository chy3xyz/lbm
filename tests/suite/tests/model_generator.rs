//! Model-driven generator: declarative plans, dual-mode convergence and the
//! rule-based stand-in model.

mod common;

use common::*;
use lbm_capability::{DenyAllHost, LocalHost};
use lbm_core::{EffectSet, TrapCode, trap};
use lbm_generator::{
    GenerationPolicy, GeneratorError, ModelGenerator, ModuleGenerator, PlanModel, PlanOp, PlanType,
    ProgramPlan, RuleModel, example_intent, lower_plan,
};
use lbm_interpreter::{ExecutionConfig, ExecutionStatus, Value};
use lbm_ir::IntentContract;
use lbm_parser::{ParserConfig, parse_module};
use lbm_runtime::Runtime;
use lbm_verifier::VerifyPolicy;

fn permissive_generation_policy() -> GenerationPolicy {
    GenerationPolicy {
        allowed_effects: EffectSet::ALL,
        fuel_limit: 1_000_000,
        memory_limit: 1 << 20,
    }
}

fn plan_intent(intent_id: &str, goal: &str) -> IntentContract {
    IntentContract {
        intent_id: intent_id.into(),
        goal: goal.into(),
        input_contract: "per plan".into(),
        output_contract: "per plan".into(),
        policy_hash: None,
    }
}

#[test]
fn rule_model_dual_modes_converge_on_the_same_canonical_bytes() {
    let generator = ModelGenerator::new(RuleModel);
    for name in ["arithmetic", "file-digest", "branch", "division", "emit"] {
        let intent = example_intent(name).expect("known example");
        let policy = permissive_generation_policy();

        let module = generator
            .generate_ir(&intent, &policy)
            .unwrap_or_else(|error| panic!("{name}: ir mode failed: {error}"));
        let canonical_ir = canonical(&module);

        let raw = generator
            .generate_binary(&intent, &policy)
            .unwrap_or_else(|error| panic!("{name}: binary mode failed: {error}"));

        // The direct-binary container is deliberately non-canonical: sections
        // are emitted in reverse order.
        let parsed = parse_module(&raw, &ParserConfig::default())
            .unwrap_or_else(|error| panic!("{name}: direct binary must parse: {error}"));
        assert!(
            !parsed.is_sorted(),
            "{name}: direct mode emits reversed sections"
        );
        assert_ne!(
            raw,
            canonical_ir.bytes(),
            "{name}: raw container differs from canonical bytes"
        );

        // Receiver-side canonicalization converges to the IR-mode output.
        let decoded = parse(&raw).expect("direct binary canonicalizes");
        assert_eq!(
            decoded.bytes(),
            canonical_ir.bytes(),
            "{name}: dual modes must converge"
        );
        assert_eq!(decoded.module_hash(), canonical_ir.module_hash());
    }
}

#[test]
fn rule_model_modules_verify_and_execute_like_the_builtin_examples() {
    let generator = ModelGenerator::new(RuleModel);
    let policy = permissive_generation_policy();

    // arithmetic: (1024 + 1024) * 1024
    let arithmetic = canonical(
        &generator
            .generate_ir(&example_intent("arithmetic").unwrap(), &policy)
            .unwrap(),
    );
    let verified = lbm_verifier::verify(&arithmetic, &VerifyPolicy::default()).unwrap();
    let runtime = Runtime::new(ExecutionConfig::default());
    let outcome = runtime.run(&verified, &mut DenyAllHost).unwrap();
    assert_eq!(outcome.result.outputs, vec![Value::U64(2_097_152)]);

    // branch: x < 10 ? x * 2 : x + 1
    let branch = canonical(
        &generator
            .generate_ir(&example_intent("branch").unwrap(), &policy)
            .unwrap(),
    );
    let verified = lbm_verifier::verify(&branch, &VerifyPolicy::default()).unwrap();
    for (input, expected) in [(5u64, 10u64), (10, 11), (99, 100)] {
        let outcome = runtime
            .run_with_inputs(&verified, &[Value::U64(input)], &mut DenyAllHost)
            .unwrap();
        assert_eq!(outcome.result.outputs, vec![Value::U64(expected)]);
    }

    // division: 10 / 2 and a division-by-zero trap
    let division = canonical(
        &generator
            .generate_ir(&example_intent("division").unwrap(), &policy)
            .unwrap(),
    );
    let verified = lbm_verifier::verify(&division, &VerifyPolicy::default()).unwrap();
    let quotient = runtime
        .run_with_inputs(
            &verified,
            &[Value::U64(10), Value::U64(2)],
            &mut DenyAllHost,
        )
        .unwrap();
    assert_eq!(quotient.result.outputs, vec![Value::U64(5)]);
    let trapped = runtime
        .run_with_inputs(
            &verified,
            &[Value::U64(10), Value::U64(0)],
            &mut DenyAllHost,
        )
        .unwrap();
    assert_eq!(
        trapped.result.status,
        ExecutionStatus::Trapped(trap::DIVISION_BY_ZERO)
    );

    // file-digest: reads example.txt through the capability broker
    let digest = canonical(
        &generator
            .generate_ir(&example_intent("file-digest").unwrap(), &policy)
            .unwrap(),
    );
    let verified = lbm_verifier::verify(&digest, &lbm_sdk::example_policy("file-digest")).unwrap();
    let dir = std::env::temp_dir().join("lbm-model-generator-test");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("example.txt"), b"hello lbm").unwrap();
    let mut host = LocalHost::new(&dir);
    let outcome = runtime.run(&verified, &mut host).unwrap();
    assert_eq!(
        outcome.result.outputs,
        vec![Value::Hash256(lbm_hash::sha256(b"hello lbm"))]
    );
    let _ = std::fs::remove_dir_all(&dir);

    // emit: OUTPUT_EMIT reaches the host and is recorded
    let emit = canonical(
        &generator
            .generate_ir(&example_intent("emit").unwrap(), &policy)
            .unwrap(),
    );
    let verified = lbm_verifier::verify(&emit, &lbm_sdk::example_policy("emit")).unwrap();
    let mut host = LocalHost::new(".");
    let outcome = runtime.run(&verified, &mut host).unwrap();
    assert_eq!(host.outputs(), &[b"hello lbm".to_vec()]);
    assert_eq!(outcome.evidence.emitted_count, 1);
}

#[test]
fn json_plan_from_a_model_is_lowered_without_a_verifier_in_the_loop() {
    // A minimal plan document as an AI model would emit it: return 7.
    let json = r#"{
        "module_id": "lbm.plan.answer",
        "functions": [{
            "id": 0,
            "name": "answer",
            "params": [],
            "returns": ["u64"],
            "blocks": [{
                "id": 0,
                "ops": [{"op": "const_u64", "result": 1, "value": 7}],
                "terminator": {"kind": "return", "values": [1]}
            }]
        }]
    }"#;
    let plan = ProgramPlan::from_json(json).expect("plan JSON parses");
    assert!(!plan.to_json().unwrap().is_empty());
    assert_eq!(
        ProgramPlan::from_json(&plan.to_json().unwrap()).unwrap(),
        plan
    );
    assert_eq!(plan.resources.fuel_limit, 100_000);

    let generator = ModelGenerator::new(PlanModel { plan });
    let intent = plan_intent("intent.answer", "return 7");
    let module = generator
        .generate_ir(&intent, &permissive_generation_policy())
        .unwrap();
    let canonical_ir = canonical(&module);
    let raw = generator
        .generate_binary(&intent, &permissive_generation_policy())
        .unwrap();
    assert_eq!(parse(&raw).unwrap().bytes(), canonical_ir.bytes());

    let verified = lbm_verifier::verify(&canonical_ir, &VerifyPolicy::default()).unwrap();
    let outcome = Runtime::new(ExecutionConfig::default())
        .run(&verified, &mut DenyAllHost)
        .unwrap();
    assert_eq!(outcome.result.outputs, vec![Value::U64(7)]);
}

#[test]
fn bounded_loop_plan_verifies_and_runs_with_the_declared_bound() {
    let generator = ModelGenerator::new(RuleModel);
    let intent = plan_intent("intent.sum", "sum numbers with a bounded loop");
    let module = generator
        .generate_ir(&intent, &permissive_generation_policy())
        .unwrap();
    let canonical_ir = canonical(&module);
    let raw = generator
        .generate_binary(&intent, &permissive_generation_policy())
        .unwrap();
    assert_eq!(parse(&raw).unwrap().bytes(), canonical_ir.bytes());

    let verified = lbm_verifier::verify(&canonical_ir, &VerifyPolicy::default()).unwrap();
    let runtime = Runtime::new(ExecutionConfig::default());
    let outcome = runtime
        .run_with_inputs(&verified, &[Value::U64(5)], &mut DenyAllHost)
        .unwrap();
    assert_eq!(outcome.result.outputs, vec![Value::U64(15)]);

    let trapped = runtime
        .run_with_inputs(&verified, &[Value::U64(9)], &mut DenyAllHost)
        .unwrap();
    assert_eq!(
        trapped.result.status,
        ExecutionStatus::Trapped(TrapCode(4)),
        "plan's LOOP.BOUND(8) is enforced by the interpreter"
    );
}

#[test]
fn generator_never_verifies_but_the_independent_verifier_rejects_bad_plans() {
    // A plan with a branch to a missing block: lowering succeeds because the
    // generator holds no verifier; only verification rejects it.
    let bad = ProgramPlan::from_json(
        r#"{
            "module_id": "lbm.plan.broken",
            "functions": [{
                "params": [],
                "returns": ["u64"],
                "blocks": [{
                    "id": 0,
                    "ops": [{"op": "const_u64", "result": 1, "value": 1}],
                    "terminator": {"kind": "branch", "target": 9, "args": []}
                }]
            }]
        }"#,
    )
    .expect("plan parses");
    let intent = plan_intent("intent.broken", "broken control flow");
    let module = lower_plan(&bad, &intent).expect("lowering is mechanical");
    let canonical_bad = canonical(&module);
    let error = lbm_verifier::verify(&canonical_bad, &VerifyPolicy::default())
        .expect_err("verifier rejects the missing branch target");
    assert!(
        error
            .report
            .diagnostics
            .iter()
            .any(|diagnostic| diagnostic.code == lbm_core::DiagCode::UndefinedBlock),
        "{:?}",
        error.report.diagnostics
    );

    let generator = ModelGenerator::new(PlanModel { plan: bad });
    assert!(
        generator
            .generate_binary(&intent, &permissive_generation_policy())
            .is_ok()
    );
}

#[test]
fn invalid_plans_and_policy_violations_are_report_errors() {
    assert!(matches!(
        ProgramPlan::from_json("{ not json"),
        Err(GeneratorError::InvalidPlan(_))
    ));
    assert!(matches!(
        ProgramPlan::from_json(
            r#"{"functions":[{"blocks":[{"id":0,"ops":[{"op":"fly"}],"terminator":{"kind":"return"}}]}]}"#
        ),
        Err(GeneratorError::InvalidPlan(_))
    ));

    // Unknown effect name.
    let mut plan = ProgramPlan::from_json(
        r#"{
            "functions": [{
                "params": [],
                "returns": ["u64"],
                "effects": ["TELEPORT"],
                "blocks": [{
                    "id": 0,
                    "ops": [{"op": "const_u64", "result": 1, "value": 1}],
                    "terminator": {"kind": "return", "values": [1]}
                }]
            }]
        }"#,
    )
    .unwrap();
    let intent = plan_intent("intent.effects", "effect validation");
    assert!(matches!(
        lower_plan(&plan, &intent),
        Err(GeneratorError::InvalidPlan(_))
    ));

    // file-digest declares FS_READ; a PURE-only generation policy refuses it.
    let strict = GenerationPolicy::default();
    let generator = ModelGenerator::new(RuleModel);
    assert!(matches!(
        generator.generate_ir(&example_intent("file-digest").unwrap(), &strict),
        Err(GeneratorError::PolicyViolation(_))
    ));

    // Type-checking of the plan is the verifier's job: a plan whose function
    // declares FS_READ while its module declares PURE is lowered and then
    // rejected with UNDECLARED_EFFECT.
    plan.declared_effects = vec!["PURE".into()];
    plan.functions[0].effects = vec!["FS_READ".into()];
    let module = lower_plan(&plan, &intent).unwrap();
    let err = lbm_verifier::verify(&canonical(&module), &VerifyPolicy::default())
        .expect_err("module must declare the function effects");
    assert!(
        err.report
            .diagnostics
            .iter()
            .any(|d| d.code == lbm_core::DiagCode::UndeclaredEffect)
    );

    // Unknown intent is a generator error, not a verifier error.
    assert!(matches!(
        generator.generate_ir(
            &plan_intent("intent.unknown", "do something odd"),
            &permissive_generation_policy()
        ),
        Err(GeneratorError::UnknownIntent(_))
    ));
}

#[test]
fn plan_types_map_to_the_fixed_type_table() {
    let plan = ProgramPlan {
        module_id: "lbm.plan.types".into(),
        declared_effects: vec!["PURE".into()],
        capabilities: vec![],
        functions: vec![lbm_generator::PlanFunction {
            id: 0,
            name: "flag".into(),
            params: vec![PlanType::Bool],
            returns: vec![PlanType::Bool],
            effects: vec![],
            blocks: vec![lbm_generator::PlanBlock {
                id: 0,
                args: vec![lbm_generator::PlanArg {
                    value: 1,
                    ty: PlanType::Bool,
                }],
                ops: vec![PlanOp::ConstU64 {
                    result: 2,
                    value: 0,
                }],
                terminator: lbm_generator::PlanTerminator::Trap { code: 32 },
            }],
        }],
        resources: Default::default(),
    };
    let intent = plan_intent("intent.types", "bool passthrough");
    let module = lower_plan(&plan, &intent).unwrap();
    assert_eq!(module.types.len(), 4);
    // The verifier accepts the structural shape (the const result is unused,
    // which is allowed) and the trap code is an explicit trap at runtime.
    let verified = lbm_verifier::verify(&canonical(&module), &VerifyPolicy::default()).unwrap();
    let result = Runtime::new(ExecutionConfig::default())
        .run_with_inputs(&verified, &[Value::Bool(true)], &mut DenyAllHost)
        .unwrap();
    assert_eq!(result.result.status, ExecutionStatus::Trapped(TrapCode(32)));
}

#[test]
fn shipped_example_plans_lower_verify_and_run() {
    // arithmetic.plan.json: (1024 + 1024) * 1024 in pure SSA.
    let arithmetic =
        ProgramPlan::from_json(include_str!("../../../examples/plans/arithmetic.plan.json"))
            .expect("arithmetic plan parses");
    let generator = ModelGenerator::new(PlanModel { plan: arithmetic });
    let intent = plan_intent("intent.plan.arithmetic", "shipped arithmetic plan");
    let module = generator
        .generate_ir(&intent, &permissive_generation_policy())
        .unwrap();
    let canonical_ir = canonical(&module);
    let raw = generator
        .generate_binary(&intent, &permissive_generation_policy())
        .unwrap();
    assert_eq!(parse(&raw).unwrap().bytes(), canonical_ir.bytes());
    let verified = lbm_verifier::verify(&canonical_ir, &VerifyPolicy::default()).unwrap();
    let outcome = Runtime::new(ExecutionConfig::default())
        .run(&verified, &mut DenyAllHost)
        .unwrap();
    assert_eq!(outcome.result.outputs, vec![Value::U64(2_097_152)]);

    // sum_with_helper.plan.json: `sum_to(n)` accumulates through a `CALL` to
    // `add(a, b) = a + b` inside a bounded loop.
    let sum = ProgramPlan::from_json(include_str!(
        "../../../examples/plans/sum_with_helper.plan.json"
    ))
    .expect("sum plan parses");
    let generator = ModelGenerator::new(PlanModel { plan: sum });
    let intent = plan_intent("intent.plan.sum", "shipped bounded loop plan with a call");
    let module = generator
        .generate_ir(&intent, &permissive_generation_policy())
        .unwrap();
    let canonical_ir = canonical(&module);
    let raw = generator
        .generate_binary(&intent, &permissive_generation_policy())
        .unwrap();
    assert_eq!(parse(&raw).unwrap().bytes(), canonical_ir.bytes());
    let verified = lbm_verifier::verify(&canonical_ir, &VerifyPolicy::default()).unwrap();
    let runtime = Runtime::new(ExecutionConfig::default());
    for (input, expected) in [(0u64, 0u64), (1, 1), (4, 10), (7, 28)] {
        let outcome = runtime
            .run_with_inputs(&verified, &[Value::U64(input)], &mut DenyAllHost)
            .unwrap();
        assert_eq!(
            outcome.result.outputs,
            vec![Value::U64(expected)],
            "sum_to({input})"
        );
    }
    // LOOP.BOUND(8) allows 8 header entries: `sum_to(8)` needs 9 (eight
    // iterations plus the final zero check) and traps before overflowing.
    let trapped = runtime
        .run_with_inputs(&verified, &[Value::U64(8)], &mut DenyAllHost)
        .unwrap();
    assert_eq!(trapped.result.status, ExecutionStatus::Trapped(TrapCode(4)));
    // The helper is also directly callable by function id.
    let helper = runtime
        .run_function(
            &verified,
            lbm_core::FunctionId(1),
            &[Value::U64(40), Value::U64(2)],
            &mut DenyAllHost,
        )
        .unwrap();
    assert_eq!(helper.result.outputs, vec![Value::U64(42)]);
}

#[test]
fn call_op_plans_are_checked_by_the_verifier_not_the_lowerer() {
    // A `call` op whose callee declares FS_READ while the caller (and module)
    // stay PURE lowers fine, then the verifier flags the undeclared effect.
    let plan = ProgramPlan::from_json(
        r#"{
            "module_id": "lbm.plan.call-effects",
            "declared_effects": ["FS_READ"],
            "functions": [
                {
                    "id": 0, "name": "caller",
                    "params": [], "returns": ["u64"], "effects": [],
                    "blocks": [{
                        "id": 0,
                        "ops": [{"op": "call", "result": 1, "function": 1, "args": []}],
                        "terminator": {"kind": "return", "values": [1]}
                    }]
                },
                {
                    "id": 1, "name": "reader",
                    "params": [], "returns": ["u64"], "effects": ["FS_READ"],
                    "blocks": [{
                        "id": 0,
                        "ops": [{"op": "const_u64", "result": 2, "value": 9}],
                        "terminator": {"kind": "return", "values": [2]}
                    }]
                }
            ]
        }"#,
    )
    .expect("plan parses");
    let intent = plan_intent("intent.plan.call-effects", "call effect checks");
    let module = lower_plan(&plan, &intent).expect("lowering is mechanical");
    let policy = VerifyPolicy {
        allowed_effects: EffectSet::FS_READ,
        ..VerifyPolicy::default()
    };
    let error = lbm_verifier::verify(&canonical(&module), &policy)
        .expect_err("caller must declare the callee's effects");
    assert!(
        error.report.diagnostics.iter().any(|diagnostic| {
            diagnostic.code == lbm_core::DiagCode::UndeclaredEffect
                && diagnostic.message.contains("CALL to function 1")
        }),
        "{:?}",
        error.report.diagnostics
    );

    // Missing callee target -> INVALID_CALL (again from the verifier).
    let missing = ProgramPlan::from_json(
        r#"{
            "module_id": "lbm.plan.call-missing",
            "functions": [{
                "id": 0, "name": "caller",
                "params": [], "returns": ["u64"],
                "blocks": [{
                    "id": 0,
                    "ops": [{"op": "call", "result": 1, "function": 7, "args": []}],
                    "terminator": {"kind": "return", "values": [1]}
                }]
            }]
        }"#,
    )
    .expect("plan parses");
    let module = lower_plan(&missing, &intent).expect("lowering is mechanical");
    let error = lbm_verifier::verify(&canonical(&module), &VerifyPolicy::default())
        .expect_err("undefined call target is rejected");
    assert!(
        error
            .report
            .diagnostics
            .iter()
            .any(|diagnostic| diagnostic.code == lbm_core::DiagCode::InvalidCall),
        "{:?}",
        error.report.diagnostics
    );
}
