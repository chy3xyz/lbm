//! Formal proof engines against verified example modules.

use lbm_canonical::canonicalize;
use lbm_core::FunctionId;
use lbm_generator::{ExampleGenerator, GenerationPolicy, ModuleGenerator, example_intent};
use lbm_proof::{
    BoundedDomain, ConcreteValue, ProofError, ProofMethod, ProofRecord, ProofResult, Property,
    Verdict, check_bounded, prove, prove_static, smtlib2,
};
use lbm_verifier::{VerifiedModule, VerifyPolicy, verify};

fn verified_example(name: &str) -> VerifiedModule {
    let intent = example_intent(name).expect("known example");
    let policy = GenerationPolicy {
        allowed_effects: lbm_core::EffectSet::ALL,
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
            allowed_effects: lbm_core::EffectSet::FS_READ,
            allowed_capabilities: vec![
                lbm_ir::CapabilityGrant {
                    capability_id: "*".into(),
                    resource_id: "*".into(),
                    operation: "FILE_READ".into(),
                    scope: "*".into(),
                    quota: 0,
                    expiry: 0,
                    delegation_policy: 1,
                    revocation_id: "rev-example".into(),
                },
                lbm_ir::CapabilityGrant {
                    capability_id: "*".into(),
                    resource_id: "*".into(),
                    operation: "OUTPUT_EMIT".into(),
                    scope: "*".into(),
                    quota: 0,
                    expiry: 0,
                    delegation_policy: 1,
                    revocation_id: "rev-emit".into(),
                },
            ],
            max_fuel: 1_000_000,
            max_memory: 1 << 20,
        },
    )
    .expect("example verifies")
}

fn f0() -> FunctionId {
    FunctionId(0)
}

#[test]
fn arithmetic_is_proved_statically_without_inputs() {
    let module = verified_example("arithmetic");
    for property in [
        Property::NoTrap,
        Property::NoOverflow,
        Property::NoDivisionByZero,
        Property::ReturnsConstant(vec![2_097_152]),
    ] {
        match prove_static(&module, f0(), &property).expect("proof runs") {
            ProofResult::Proved(record) => {
                assert_eq!(record.verdict, Verdict::Proved);
                assert_eq!(record.function, 0);
                assert_eq!(record.module_hash, module.module_hash().to_hex());
                assert!(matches!(record.method, ProofMethod::StaticInterval { .. }));
                record
                    .verify(&module, f0())
                    .expect("static proof record verifies");
            }
            other => panic!("expected static proof for {property:?}, got {other:?}"),
        }
    }

    // A wrong constant must not be proved.
    let wrong = prove_static(&module, f0(), &Property::ReturnsConstant(vec![1])).unwrap();
    assert!(matches!(wrong, ProofResult::Unknown(_)));
}

#[test]
fn branch_overflow_is_inconclusive_statically_but_proved_in_a_bounded_domain() {
    let module = verified_example("branch");

    let static_result =
        prove_static(&module, f0(), &Property::NoOverflow).expect("static analysis runs");
    assert!(matches!(static_result, ProofResult::Unknown(_)));

    let domain = BoundedDomain::new(100);
    match prove(&module, f0(), &Property::NoOverflow, &domain).expect("proof runs") {
        ProofResult::Proved(record) => {
            assert_eq!(
                record.method,
                ProofMethod::BoundedEnumeration { domain, cases: 101 }
            );
            record
                .verify(&module, f0())
                .expect("bounded record verifies");
        }
        other => panic!("expected bounded proof, got {other:?}"),
    }

    // Over all u64, x * 2 overflows for large x; a bounded domain that
    // contains such an x must refute.
    match check_bounded(
        &module,
        f0(),
        &Property::NoOverflow,
        &BoundedDomain::new(1 << 63),
    )
    .expect_err("domain too large is reported")
    {
        ProofError::DomainTooLarge(_) => {}
        other => panic!("unexpected error: {other:?}"),
    }
}

#[test]
fn division_by_zero_is_refuted_with_a_concrete_counterexample() {
    let module = verified_example("division");
    let domain = BoundedDomain::new(4);
    match prove(&module, f0(), &Property::NoDivisionByZero, &domain).expect("proof runs") {
        ProofResult::Refuted(counterexample, record) => {
            assert_eq!(record.verdict, Verdict::Refuted);
            assert_eq!(counterexample.inputs.len(), 2);
            let ConcreteValue::U64(divisor) = &counterexample.inputs[1] else {
                panic!("second parameter must be u64");
            };
            assert_eq!(*divisor, 0);
            assert_eq!(counterexample.status, "TRAPPED(2)");
            assert!(counterexample.outputs.is_empty());
        }
        other => panic!("expected counterexample, got {other:?}"),
    }

    // NoTrap is also refuted; static interval analysis cannot see it.
    assert!(matches!(
        prove_static(&module, f0(), &Property::NoTrap).unwrap(),
        ProofResult::Unknown(_)
    ));
    assert!(matches!(
        prove(&module, f0(), &Property::NoTrap, &domain).unwrap(),
        ProofResult::Refuted(_, _)
    ));
}

#[test]
fn bounded_proof_record_is_independently_checkable_and_forgery_fails() {
    let branch = verified_example("branch");
    let division = verified_example("division");
    let domain = BoundedDomain::new(100);
    let ProofResult::Proved(record) =
        check_bounded(&branch, f0(), &Property::NoOverflow, &domain).unwrap()
    else {
        panic!("expected proved");
    };
    record
        .verify(&branch, f0())
        .expect("genuine record verifies");

    // A record copied to another module is rejected.
    assert!(matches!(
        record.verify(&division, f0()),
        Err(ProofError::InvalidRecord(_))
    ));

    // A record claiming a different property without a matching digest fails.
    let mut forged = record.clone();
    forged.property = Property::ReturnsConstant(vec![42]);
    assert!(matches!(
        forged.verify(&branch, f0()),
        Err(ProofError::InvalidRecord(_))
    ));

    // A record whose verdict is not Proved is never accepted as a certificate.
    let ProofResult::Refuted(_, refuted) =
        check_bounded(&division, f0(), &Property::NoDivisionByZero, &domain).unwrap()
    else {
        panic!("expected refuted");
    };
    assert!(matches!(
        refuted.verify(&division, f0()),
        Err(ProofError::InvalidRecord(_))
    ));

    // The record survives a JSON round-trip unchanged.
    let json = serde_json::to_string(&record).unwrap();
    let back: ProofRecord = serde_json::from_str(&json).unwrap();
    assert_eq!(back, record);
}

#[test]
fn smtlib2_obligations_cover_the_numeric_fragment() {
    let arithmetic = verified_example("arithmetic");
    let script = smtlib2(
        &arithmetic,
        f0(),
        &Property::ReturnsConstant(vec![2_097_152]),
    )
    .unwrap();
    assert!(script.contains("(set-logic QF_BV)"));
    assert!(script.contains("(check-sat)"));
    assert!(script.contains("(define-fun violation () Bool"));
    assert!(script.contains("(bvadd #x0000000000000400 #x0000000000000400)"));
    assert!(script.contains("(bvmul"));
    assert!(!script.contains("(declare-const p0"));

    let division = verified_example("division");
    let script = smtlib2(&division, f0(), &Property::NoDivisionByZero).unwrap();
    assert!(script.contains("(declare-const p0 (_ BitVec 64))"));
    assert!(script.contains("(declare-const p1 (_ BitVec 64))"));
    assert!(script.contains("(= p1 #x0000000000000000)"));
    // The quotient term appears in a return-value obligation.
    let returns = smtlib2(&division, f0(), &Property::ReturnsConstant(vec![0])).unwrap();
    assert!(returns.contains("(bvudiv p0 p1)"));
    assert!(returns.contains("(distinct (bvudiv p0 p1) #x0000000000000000)"));

    let branch = verified_example("branch");
    let script = smtlib2(&branch, f0(), &Property::NoOverflow).unwrap();
    assert!(script.contains("(bvult p0 #x000000000000000a)"));
    assert!(script.contains("(bvudiv (bvmul p0 #x0000000000000002) #x0000000000000002)"));
    assert_eq!(
        smtlib2(&branch, FunctionId(9), &Property::NoTrap),
        Err(ProofError::MissingFunction(FunctionId(9)))
    );

    // Non-pure modules are outside both proof engines.
    let emit = verified_example("emit");
    assert!(matches!(
        prove_static(&emit, f0(), &Property::NoTrap),
        Err(ProofError::Unsupported(_))
    ));
    assert!(matches!(
        smtlib2(&emit, f0(), &Property::NoTrap),
        Err(ProofError::Unsupported(_))
    ));
}
