//! P1-2: interprocedural interval proofs, re-checkable interval
//! certificates, SMT inlining of internal calls and external solver
//! invocation (ADR-016).

use std::time::Duration;

use lbm_canonical::canonicalize;
use lbm_core::{ABI_VERSION, BlockId, EffectSet, FunctionId, ModuleVersion, TypeId, ValueId};
use lbm_generator::{ExampleGenerator, GenerationPolicy, ModuleGenerator, example_intent};
use lbm_ir::{
    BasicBlock, BlockArgument, CapabilityTable, EffectTable, Function, FunctionSignature,
    Immediate, Instruction, IntentContract, Module, ModuleHeader, ModuleId, ResourceBudget,
    Terminator,
};
use lbm_opcode::ids;
use lbm_proof::{
    AbstractValue, ConcreteValue, IntervalBlockState, IntervalCertificate, ProofError, ProofResult,
    Property, SolverConfig, SolverOutcome, check_interval_certificate, interval_certificate_digest,
    prove_static, prove_static_certified, smtlib2, solve_with_solver,
};
use lbm_types::{TypeDefinition, TypeKind, TypeTable};
use lbm_verifier::{VerifiedModule, VerifyPolicy, verify};

fn f0() -> FunctionId {
    FunctionId(0)
}

fn verified_example(name: &str) -> VerifiedModule {
    let intent = example_intent(name).expect("known example");
    let policy = GenerationPolicy {
        allowed_effects: EffectSet::ALL,
        fuel_limit: 1_000_000,
        memory_limit: 1 << 20,
    };
    let module = ExampleGenerator
        .generate_ir(&intent, &policy)
        .expect("example generates");
    let canonical = canonicalize(module).expect("canonicalizes");
    verify(
        &canonical,
        &VerifyPolicy {
            allowed_effects: EffectSet::FS_READ,
            allowed_capabilities: Vec::new(),
            max_fuel: 1_000_000,
            max_memory: 1 << 20,
        },
    )
    .expect("example verifies")
}

fn arg(value: u32, ty: TypeId) -> BlockArgument {
    BlockArgument {
        value: ValueId(value),
        ty,
    }
}

fn op(
    result: u32,
    opcode: lbm_core::OpcodeId,
    operands: &[u32],
    immediate: Immediate,
) -> Instruction {
    Instruction {
        result: Some(ValueId(result)),
        opcode,
        operands: operands.iter().map(|value| ValueId(*value)).collect(),
        immediate,
    }
}

/// `caller() = inc(41)` where `inc(x) = x + 1`; acyclic and call-free at
/// the top level only through the `CALL` instruction.
fn call_module() -> Module {
    let mut types = TypeTable::new();
    let u64_ty = types.push(TypeDefinition::new(TypeKind::U64));
    let caller = Function {
        id: FunctionId(0),
        name_id: "caller".into(),
        signature: FunctionSignature {
            params: Vec::new(),
            returns: vec![u64_ty],
            effects: EffectSet::PURE,
        },
        entry: BlockId(0),
        blocks: vec![BasicBlock {
            id: BlockId(0),
            arguments: Vec::new(),
            instructions: vec![
                op(1, ids::CONST_U64, &[], Immediate::U64(41)),
                op(2, ids::CALL, &[1], Immediate::U64(1)),
            ],
            terminator: Terminator::Return {
                values: vec![ValueId(2)],
            },
        }],
    };
    let inc = Function {
        id: FunctionId(1),
        name_id: "inc".into(),
        signature: FunctionSignature {
            params: vec![u64_ty],
            returns: vec![u64_ty],
            effects: EffectSet::PURE,
        },
        entry: BlockId(0),
        blocks: vec![BasicBlock {
            id: BlockId(0),
            arguments: vec![arg(10, u64_ty)],
            instructions: vec![
                op(11, ids::CONST_U64, &[], Immediate::U64(1)),
                op(12, ids::ADD_U64, &[10, 11], Immediate::None),
            ],
            terminator: Terminator::Return {
                values: vec![ValueId(12)],
            },
        }],
    };
    Module {
        header: ModuleHeader {
            version: ModuleVersion::CURRENT,
            abi_version: ABI_VERSION,
            module_id: ModuleId::new("lbm.test.proof.calls"),
            schema_hash: lbm_hash::schema_hash(),
        },
        intent: IntentContract {
            intent_id: "intent.test.proof.calls".into(),
            goal: "exercise interprocedural proof engines".into(),
            input_contract: "none".into(),
            output_contract: "u64".into(),
            policy_hash: None,
        },
        types,
        functions: vec![caller, inc],
        effects: EffectTable {
            declared: EffectSet::PURE,
        },
        capabilities: CapabilityTable::default(),
        resources: ResourceBudget {
            fuel_limit: 100_000,
            memory_limit: 65_536,
            timeout_ms: 1_000,
            input_limit: 4_096,
            output_limit: 4_096,
            capability_call_limit: 2,
        },
    }
}

#[test]
fn interval_certificates_recheck_and_reject_tampering() {
    let arithmetic = verified_example("arithmetic");
    let property = Property::ReturnsConstant(vec![2_097_152]);
    let (outcome, certificate) =
        prove_static_certified(&arithmetic, f0(), &property).expect("certified proof runs");
    assert!(matches!(outcome, ProofResult::Proved(_)));
    let certificate = certificate.expect("intraprocedural proof yields a certificate");
    assert_eq!(certificate.function, 0);
    assert_eq!(certificate.property, property);
    assert!(!certificate.blocks.is_empty());
    check_interval_certificate(&arithmetic, f0(), &property, &certificate)
        .expect("genuine certificate re-checks without the fixpoint");

    // The certificate survives a JSON round-trip unchanged.
    let json = serde_json::to_string(&certificate).unwrap();
    let decoded: IntervalCertificate = serde_json::from_str(&json).unwrap();
    assert_eq!(decoded, certificate);

    // A certificate copied to another module is rejected.
    let division = verified_example("division");
    assert!(matches!(
        check_interval_certificate(&division, f0(), &property, &certificate),
        Err(ProofError::InvalidCertificate(_))
    ));

    // Changing a recorded post-state and resealing the digest is still
    // caught by the local transfer re-computation.
    let mut widened = certificate.clone();
    let target = widened
        .blocks
        .iter_mut()
        .find_map(|state| {
            state
                .after
                .iter_mut()
                .find(|(_, value)| matches!(value, AbstractValue::U64 { lo, hi } if lo == hi))
        })
        .expect("arithmetic records a constant post-state");
    target.1 = AbstractValue::Top;
    widened.digest = interval_certificate_digest(
        &widened.module_hash,
        widened.function,
        &widened.property,
        &widened.blocks,
    )
    .unwrap();
    assert!(matches!(
        check_interval_certificate(&arithmetic, f0(), &property, &widened),
        Err(ProofError::InvalidCertificate(message)) if message.contains("local transfer")
    ));

    // Resealing a certificate that claims a different property is rejected
    // by re-checking the property against the recorded states.
    let mut false_claim = certificate.clone();
    let false_property = Property::ReturnsConstant(vec![0]);
    false_claim.property = false_property.clone();
    false_claim.digest = interval_certificate_digest(
        &false_claim.module_hash,
        false_claim.function,
        &false_claim.property,
        &false_claim.blocks,
    )
    .unwrap();
    assert!(matches!(
        check_interval_certificate(&arithmetic, f0(), &false_property, &false_claim),
        Err(ProofError::InvalidCertificate(message)) if message.contains("establish the property")
    ));

    // A tampered digest is rejected before any state is inspected.
    let mut broken_digest = certificate.clone();
    broken_digest.blocks.pop();
    assert!(matches!(
        check_interval_certificate(&arithmetic, f0(), &property, &broken_digest),
        Err(ProofError::InvalidCertificate(message)) if message.contains("digest")
    ));

    // Functions with CALLs are handled by the interprocedural engine but
    // yield no intraprocedural certificate.
    let calls = call_module();
    let verified = verify(
        &canonicalize(calls).expect("canonicalizes"),
        &VerifyPolicy::default(),
    )
    .expect("call module verifies");
    let (outcome, certificate) =
        prove_static_certified(&verified, f0(), &Property::ReturnsConstant(vec![42]))
            .expect("interprocedural proof runs");
    assert!(matches!(outcome, ProofResult::Proved(_)));
    assert!(certificate.is_none());
}

#[test]
fn interval_proofs_and_smt_encoding_follow_acyclic_calls() {
    let verified = verify(
        &canonicalize(call_module()).expect("canonicalizes"),
        &VerifyPolicy::default(),
    )
    .expect("call module verifies");

    // The interval engine inlines the acyclic callee: inc(41) = 42.
    for property in [Property::NoTrap, Property::ReturnsConstant(vec![42])] {
        match prove_static(&verified, f0(), &property).expect("proof runs") {
            ProofResult::Proved(record) => record
                .verify(&verified, f0())
                .expect("interprocedural static record verifies"),
            other => panic!("expected interprocedural proof for {property:?}, got {other:?}"),
        }
    }
    assert!(matches!(
        prove_static(&verified, f0(), &Property::ReturnsConstant(vec![41])).unwrap(),
        ProofResult::Unknown(_)
    ));

    // The SMT encoding inlines the callee instead of rejecting CALL.
    let script = smtlib2(&verified, f0(), &Property::ReturnsConstant(vec![42]))
        .expect("SMT encoding inlines acyclic calls");
    assert!(script.contains("(set-logic QF_BV)"));
    assert!(script.contains("(bvadd #x0000000000000029 #x0000000000000001)"));
    assert!(
        script.contains(
            "(distinct (bvadd #x0000000000000029 #x0000000000000001) #x000000000000002a)"
        )
    );
    assert!(!script.contains("declare-const"));
    assert!(!script.to_ascii_lowercase().contains("call"));
}

fn shell(script: &str) -> SolverConfig {
    SolverConfig {
        command: "sh".to_string(),
        args: vec!["-c".to_string(), script.to_string()],
        timeout: Some(Duration::from_secs(5)),
    }
}

#[test]
fn external_solver_answers_are_validated_against_the_interpreter() {
    let division = verified_example("division");
    let property = Property::NoDivisionByZero;

    // unsat -> proved.
    let outcome = solve_with_solver(
        &division,
        f0(),
        &property,
        &shell("cat >/dev/null; echo unsat"),
    )
    .expect("solver runs");
    assert_eq!(outcome, SolverOutcome::Proved);

    // sat with a genuine model -> refuted, validated by execution.
    let outcome = solve_with_solver(
        &division,
        f0(),
        &property,
        &shell(
            "cat >/dev/null; printf 'sat\\n((p0 #x0000000000000007) (p1 #x0000000000000000))\\n'",
        ),
    )
    .expect("solver runs");
    match outcome {
        SolverOutcome::Refuted(counterexample) => {
            assert_eq!(
                counterexample.inputs,
                vec![ConcreteValue::U64(7), ConcreteValue::U64(0)]
            );
            assert_eq!(counterexample.status, "TRAPPED(2)");
        }
        other => panic!("expected refuted, got {other:?}"),
    }

    // A sat answer whose model does not violate the property is rejected.
    assert!(matches!(
        solve_with_solver(
            &division,
            f0(),
            &property,
            &shell(
                "cat >/dev/null; printf 'sat\\n((p0 #x0000000000000007) (p1 #x0000000000000001))\\n'"
            ),
        ),
        Err(ProofError::Solver(message)) if message.contains("does not reproduce")
    ));

    // A sat answer without a model is rejected.
    assert!(matches!(
        solve_with_solver(
            &division,
            f0(),
            &property,
            &shell("cat >/dev/null; echo sat")
        ),
        Err(ProofError::Solver(_))
    ));

    // unknown carries the solver's reason.
    let outcome = solve_with_solver(
        &division,
        f0(),
        &property,
        &shell("cat >/dev/null; echo unknown; echo timed out"),
    )
    .expect("solver runs");
    assert_eq!(outcome, SolverOutcome::Unknown("timed out".to_string()));

    // Garbage answers and missing binaries surface as solver errors.
    assert!(matches!(
        solve_with_solver(
            &division,
            f0(),
            &property,
            &shell("cat >/dev/null; echo banana")
        ),
        Err(ProofError::Solver(_))
    ));
    let missing = SolverConfig {
        command: "lbm-definitely-not-a-real-solver-binary".to_string(),
        args: Vec::new(),
        timeout: Some(Duration::from_secs(1)),
    };
    assert!(matches!(
        solve_with_solver(&division, f0(), &property, &missing),
        Err(ProofError::Solver(message)) if message.contains("cannot start")
    ));

    // A solver that exceeds the wall-clock limit is killed and reported.
    let slow = SolverConfig {
        command: "sh".to_string(),
        args: vec!["-c".to_string(), "cat >/dev/null; exec sleep 5".to_string()],
        timeout: Some(Duration::from_millis(100)),
    };
    assert!(matches!(
        solve_with_solver(&division, f0(), &property, &slow),
        Err(ProofError::Solver(message)) if message.contains("timeout")
    ));

    // The obligation passed to the solver asks for the parameter values.
    let echoed = solve_with_solver(
        &division,
        f0(),
        &Property::ReturnsConstant(vec![0]),
        &shell("cat >/dev/null; echo unsat"),
    )
    .expect("solver runs");
    assert_eq!(echoed, SolverOutcome::Proved);

    // A real z3 binary, when installed, proves the arithmetic constant and
    // refutes division by zero with a validated model.
    let has_z3 = std::process::Command::new("z3")
        .arg("--version")
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .is_ok_and(|status| status.success());
    if has_z3 {
        let arithmetic = verified_example("arithmetic");
        let outcome = solve_with_solver(
            &arithmetic,
            f0(),
            &Property::ReturnsConstant(vec![2_097_152]),
            &SolverConfig::default(),
        )
        .expect("z3 runs");
        assert_eq!(outcome, SolverOutcome::Proved);

        let outcome = solve_with_solver(
            &division,
            f0(),
            &Property::NoDivisionByZero,
            &SolverConfig::default(),
        )
        .expect("z3 runs");
        match outcome {
            SolverOutcome::Refuted(counterexample) => {
                assert_eq!(counterexample.inputs[1], ConcreteValue::U64(0));
            }
            other => panic!("z3 should refute division by zero, got {other:?}"),
        }
    }
}

// Keep the block-state type referenced so the public certificate schema is
// exercised by an explicit construction in tests.
#[test]
fn certificate_block_state_is_constructible_and_comparable() {
    let state = IntervalBlockState {
        block: 0,
        entry: vec![(1, AbstractValue::U64 { lo: 0, hi: 10 })],
        after: vec![(2, AbstractValue::Bool(Some(true)))],
    };
    let json = serde_json::to_string(&state).unwrap();
    assert_eq!(
        serde_json::from_str::<IntervalBlockState>(&json).unwrap(),
        state
    );
    assert_ne!(
        state,
        IntervalBlockState {
            block: 1,
            ..state.clone()
        }
    );
}
