//! Internal calls (`CALL`, opcode 0x0306): acyclic inter-function calls with
//! callee-typed results, effect propagation, interprocedural resource bounds
//! and shared runtime budgets.

mod common;

use common::*;
use lbm_capability::DenyAllHost;
use lbm_core::{
    BlockId, DiagCode, EffectSet, FunctionId, OpcodeId, TrapCode, TypeId, ValueId, trap,
};
use lbm_interpreter::{ExecutionConfig, ExecutionStatus, Value};
use lbm_ir::{
    BasicBlock, BlockArgument, CapabilityTable, EffectTable, Function, FunctionSignature,
    Immediate, Instruction, IntentContract, Module, ModuleHeader, ModuleId, ResourceBudget,
    Terminator,
};
use lbm_opcode::ids;
use lbm_proof::{
    BoundedDomain, ConcreteValue, ProofError, ProofMethod, ProofResult, Property, prove,
    prove_static, smtlib2,
};
use lbm_runtime::Runtime;
use lbm_types::{TypeDefinition, TypeKind, TypeTable};
use lbm_verifier::{VerificationError, VerifiedModule, VerifyPolicy};

fn arg(value: u32, ty: TypeId) -> BlockArgument {
    BlockArgument {
        value: ValueId(value),
        ty,
    }
}

fn op(result: u32, opcode: OpcodeId, operands: &[u32], immediate: Immediate) -> Instruction {
    Instruction {
        result: Some(ValueId(result)),
        opcode,
        operands: operands.iter().map(|value| ValueId(*value)).collect(),
        immediate,
    }
}

fn entry(ty: TypeId) -> BlockArgument {
    arg(1, ty)
}

fn signature(params: Vec<TypeId>, returns: Vec<TypeId>, effects: EffectSet) -> FunctionSignature {
    FunctionSignature {
        params,
        returns,
        effects,
    }
}

fn module_shell(
    types: TypeTable,
    functions: Vec<Function>,
    declared: EffectSet,
    fuel_limit: u64,
    memory_limit: u64,
) -> Module {
    Module {
        header: ModuleHeader {
            version: lbm_core::ModuleVersion::CURRENT,
            abi_version: lbm_core::ABI_VERSION,
            module_id: ModuleId::new("lbm.test.calls"),
            schema_hash: lbm_hash::schema_hash(),
        },
        intent: IntentContract {
            intent_id: "intent.test.calls".into(),
            goal: "exercise internal CALL".into(),
            input_contract: "per function".into(),
            output_contract: "per function".into(),
            policy_hash: None,
        },
        types,
        functions,
        effects: EffectTable { declared },
        capabilities: CapabilityTable::default(),
        resources: ResourceBudget {
            fuel_limit,
            memory_limit,
            timeout_ms: 1_000,
            input_limit: 4_096,
            output_limit: 4_096,
            capability_call_limit: 2,
        },
    }
}

/// `caller(x) = inc(x) + inc(x)` where `inc(x) = x + 1`.
fn double_call_module() -> Module {
    let mut types = TypeTable::new();
    let u64_ty = types.push(TypeDefinition::new(TypeKind::U64));

    let caller = Function {
        id: FunctionId(0),
        name_id: "caller".into(),
        signature: signature(vec![u64_ty], vec![u64_ty], EffectSet::PURE),
        entry: BlockId(0),
        blocks: vec![BasicBlock {
            id: BlockId(0),
            arguments: vec![entry(u64_ty)],
            instructions: vec![
                op(2, ids::CALL, &[1], Immediate::U64(1)),
                op(3, ids::CALL, &[1], Immediate::U64(1)),
                op(4, ids::ADD_U64, &[2, 3], Immediate::None),
            ],
            terminator: Terminator::Return {
                values: vec![ValueId(4)],
            },
        }],
    };
    let inc = Function {
        id: FunctionId(1),
        name_id: "inc".into(),
        signature: signature(vec![u64_ty], vec![u64_ty], EffectSet::PURE),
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
    module_shell(types, vec![caller, inc], EffectSet::PURE, 100_000, 65_536)
}

/// `wrapper(n) = sum_to(n) + 1`, where `sum_to` owns a bounded loop.
fn sum_wrapper_module(bound: u64, fuel_limit: u64) -> Module {
    let mut types = TypeTable::new();
    let u64_ty = types.push(TypeDefinition::new(TypeKind::U64));

    let wrapper = Function {
        id: FunctionId(0),
        name_id: "wrapper".into(),
        signature: signature(vec![u64_ty], vec![u64_ty], EffectSet::PURE),
        entry: BlockId(0),
        blocks: vec![BasicBlock {
            id: BlockId(0),
            arguments: vec![entry(u64_ty)],
            instructions: vec![
                op(2, ids::CALL, &[1], Immediate::U64(1)),
                op(3, ids::CONST_U64, &[], Immediate::U64(1)),
                op(4, ids::ADD_U64, &[2, 3], Immediate::None),
            ],
            terminator: Terminator::Return {
                values: vec![ValueId(4)],
            },
        }],
    };
    let sum_to = Function {
        id: FunctionId(1),
        name_id: "sum_to".into(),
        signature: signature(vec![u64_ty], vec![u64_ty], EffectSet::PURE),
        entry: BlockId(0),
        blocks: vec![
            BasicBlock {
                id: BlockId(0),
                arguments: vec![arg(20, u64_ty)],
                instructions: vec![op(21, ids::CONST_U64, &[], Immediate::U64(0))],
                terminator: Terminator::Branch {
                    target: BlockId(1),
                    args: vec![ValueId(20), ValueId(21)],
                },
            },
            BasicBlock {
                id: BlockId(1),
                arguments: vec![arg(30, u64_ty), arg(31, u64_ty)],
                instructions: vec![
                    Instruction {
                        result: None,
                        opcode: ids::LOOP_BOUND,
                        operands: vec![],
                        immediate: Immediate::U64(bound),
                    },
                    op(34, ids::EQ_U64, &[30, 21], Immediate::None),
                ],
                terminator: Terminator::CondBranch {
                    condition: ValueId(34),
                    then_block: BlockId(2),
                    then_args: vec![ValueId(31)],
                    else_block: BlockId(3),
                    else_args: vec![ValueId(30), ValueId(31)],
                },
            },
            BasicBlock {
                id: BlockId(2),
                arguments: vec![arg(36, u64_ty)],
                instructions: vec![],
                terminator: Terminator::Return {
                    values: vec![ValueId(36)],
                },
            },
            BasicBlock {
                id: BlockId(3),
                arguments: vec![arg(37, u64_ty), arg(38, u64_ty)],
                instructions: vec![
                    op(32, ids::CONST_U64, &[], Immediate::U64(1)),
                    op(33, ids::SUB_U64, &[37, 32], Immediate::None),
                    op(39, ids::ADD_U64, &[38, 37], Immediate::None),
                ],
                terminator: Terminator::Branch {
                    target: BlockId(1),
                    args: vec![ValueId(33), ValueId(39)],
                },
            },
        ],
    };
    module_shell(
        types,
        vec![wrapper, sum_to],
        EffectSet::PURE,
        fuel_limit,
        65_536,
    )
}

/// `caller() = blob()` where `blob` returns a 100-byte constant.
fn bytes_callee_module(memory_limit: u64) -> Module {
    let mut types = TypeTable::new();
    let bytes_ty = types.push(TypeDefinition::new(TypeKind::Bytes { max_len: None }));

    let caller = Function {
        id: FunctionId(0),
        name_id: "caller".into(),
        signature: signature(vec![], vec![bytes_ty], EffectSet::PURE),
        entry: BlockId(0),
        blocks: vec![BasicBlock {
            id: BlockId(0),
            arguments: vec![],
            instructions: vec![op(1, ids::CALL, &[], Immediate::U64(1))],
            terminator: Terminator::Return {
                values: vec![ValueId(1)],
            },
        }],
    };
    let blob = Function {
        id: FunctionId(1),
        name_id: "blob".into(),
        signature: signature(vec![], vec![bytes_ty], EffectSet::PURE),
        entry: BlockId(0),
        blocks: vec![BasicBlock {
            id: BlockId(0),
            arguments: vec![],
            instructions: vec![op(
                10,
                ids::CONST_BYTES,
                &[],
                Immediate::Bytes(vec![7u8; 100]),
            )],
            terminator: Terminator::Return {
                values: vec![ValueId(10)],
            },
        }],
    };
    module_shell(
        types,
        vec![caller, blob],
        EffectSet::PURE,
        100_000,
        memory_limit,
    )
}

/// `caller(x) = effectful(x)`; caller declares `caller_effects`, callee
/// declares `callee_effects` and the module declares `callee_effects`.
fn effect_module(caller_effects: EffectSet) -> Module {
    let mut types = TypeTable::new();
    let u64_ty = types.push(TypeDefinition::new(TypeKind::U64));
    let callee_effects = EffectSet::FS_READ;

    let caller = Function {
        id: FunctionId(0),
        name_id: "caller".into(),
        signature: signature(vec![u64_ty], vec![u64_ty], caller_effects),
        entry: BlockId(0),
        blocks: vec![BasicBlock {
            id: BlockId(0),
            arguments: vec![entry(u64_ty)],
            instructions: vec![op(2, ids::CALL, &[1], Immediate::U64(1))],
            terminator: Terminator::Return {
                values: vec![ValueId(2)],
            },
        }],
    };
    let callee = Function {
        id: FunctionId(1),
        name_id: "effectful".into(),
        signature: signature(vec![u64_ty], vec![u64_ty], callee_effects),
        entry: BlockId(0),
        blocks: vec![BasicBlock {
            id: BlockId(0),
            arguments: vec![arg(10, u64_ty)],
            instructions: vec![],
            terminator: Terminator::Return {
                values: vec![ValueId(10)],
            },
        }],
    };
    module_shell(types, vec![caller, callee], callee_effects, 100_000, 65_536)
}

fn run_u64(verified: &VerifiedModule, n: u64) -> lbm_interpreter::ExecutionResult {
    let runtime = Runtime::new(ExecutionConfig::default());
    runtime
        .run_with_inputs(verified, &[Value::U64(n)], &mut DenyAllHost)
        .expect("runtime protocol succeeds")
        .result
}

fn rejection_codes(module: &Module, policy: &VerifyPolicy) -> Vec<DiagCode> {
    match verify_with(module, policy) {
        Ok(_) => panic!("expected rejection, module was accepted"),
        Err(VerificationError { report }) => {
            assert!(!report.accepted());
            report.diagnostics.iter().map(|d| d.code).collect()
        }
    }
}

#[test]
fn call_verifies_runs_and_meters_fuel() {
    let module = double_call_module();
    let verified = verify_default(&module);
    // caller(5) = inc(5) + inc(5) = 6 + 6 = 12.
    let result = run_u64(&verified, 5);
    assert_eq!(result.status, ExecutionStatus::Returned);
    assert_eq!(result.outputs, vec![Value::U64(12)]);
    // 2 * (CALL 1 + CONST 1 + ADD 1) + caller ADD 1 = 7.
    assert_eq!(result.fuel_consumed, 7);

    // The static bound is exact for this straight-line function.
    let canonical = canonical(&module);
    let ir = canonical.module();
    assert_eq!(
        lbm_resource::estimate_function_fuel_in_module(ir, FunctionId(0), 1024),
        Some(7)
    );
    assert_eq!(
        lbm_resource::estimate_function_fuel_in_module(ir, FunctionId(1), 1024),
        Some(2)
    );
}

/// Caller takes a bool but passes it to a callee expecting u64.
fn wrong_operand_type_module() -> Module {
    let mut types = TypeTable::new();
    let u64_ty = types.push(TypeDefinition::new(TypeKind::U64));
    let bool_ty = types.push(TypeDefinition::new(TypeKind::Bool));

    let caller = Function {
        id: FunctionId(0),
        name_id: "caller".into(),
        signature: signature(vec![bool_ty], vec![u64_ty], EffectSet::PURE),
        entry: BlockId(0),
        blocks: vec![BasicBlock {
            id: BlockId(0),
            arguments: vec![entry(bool_ty)],
            instructions: vec![
                op(2, ids::CALL, &[1], Immediate::U64(1)),
                op(3, ids::CONST_U64, &[], Immediate::U64(1)),
                op(4, ids::ADD_U64, &[2, 3], Immediate::None),
            ],
            terminator: Terminator::Return {
                values: vec![ValueId(4)],
            },
        }],
    };
    let inc = Function {
        id: FunctionId(1),
        name_id: "inc".into(),
        signature: signature(vec![u64_ty], vec![u64_ty], EffectSet::PURE),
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
    module_shell(types, vec![caller, inc], EffectSet::PURE, 100_000, 65_536)
}

#[test]
fn bad_call_targets_and_shapes_are_rejected() {
    // Undefined callee id.
    let mut module = double_call_module();
    module.functions[0].blocks[0].instructions[0].immediate = Immediate::U64(9);
    assert!(
        rejection_codes(&module, &VerifyPolicy::default()).contains(&DiagCode::InvalidCall),
        "undefined callee must be INVALID_CALL"
    );

    // Target id that cannot fit a FunctionId.
    let mut module = double_call_module();
    module.functions[0].blocks[0].instructions[0].immediate = Immediate::U64(u64::MAX);
    assert!(rejection_codes(&module, &VerifyPolicy::default()).contains(&DiagCode::InvalidCall));

    // Wrong immediate kind.
    let mut module = double_call_module();
    module.functions[0].blocks[0].instructions[0].immediate = Immediate::None;
    assert!(
        rejection_codes(&module, &VerifyPolicy::default()).contains(&DiagCode::InvalidImmediate)
    );

    // Wrong operand count (callee takes one argument).
    let mut module = double_call_module();
    module.functions[0].blocks[0].instructions[0].operands = vec![ValueId(1), ValueId(1)];
    assert!(
        rejection_codes(&module, &VerifyPolicy::default())
            .contains(&DiagCode::OperandCountMismatch)
    );

    // Wrong operand type (bool passed where u64 is expected).
    let codes = rejection_codes(&wrong_operand_type_module(), &VerifyPolicy::default());
    assert!(codes.contains(&DiagCode::OperandTypeMismatch), "{codes:?}");

    // Missing result value.
    let mut module = double_call_module();
    module.functions[0].blocks[0].instructions[0].result = None;
    assert!(rejection_codes(&module, &VerifyPolicy::default()).contains(&DiagCode::MissingResult));

    // Callee returning two values cannot be called through a single-result CALL.
    let mut module = double_call_module();
    let inc = &mut module.functions[1];
    inc.signature.returns = vec![inc.signature.params[0], inc.signature.params[0]];
    inc.blocks[0].terminator = Terminator::Return {
        values: vec![ValueId(12), ValueId(12)],
    };
    let codes = rejection_codes(&module, &VerifyPolicy::default());
    assert!(codes.contains(&DiagCode::InvalidCall), "{codes:?}");
}

#[test]
fn recursive_call_graphs_are_rejected() {
    // Direct self-recursion: f0(x) = CALL f0(x).
    let mut module = double_call_module();
    let caller = &mut module.functions[0];
    caller.blocks[0].instructions = vec![op(2, ids::CALL, &[1], Immediate::U64(0))];
    caller.blocks[0].terminator = Terminator::Return {
        values: vec![ValueId(2)],
    };
    let codes = rejection_codes(&module, &VerifyPolicy::default());
    assert!(codes.contains(&DiagCode::RecursiveCall), "{codes:?}");

    // Mutual recursion: f0 -> f1 -> f0.
    let mut module = double_call_module();
    let inc = &mut module.functions[1];
    inc.blocks[0].instructions = vec![op(12, ids::CALL, &[10], Immediate::U64(0))];
    inc.blocks[0].terminator = Terminator::Return {
        values: vec![ValueId(12)],
    };
    let codes = rejection_codes(&module, &VerifyPolicy::default());
    assert!(codes.contains(&DiagCode::RecursiveCall), "{codes:?}");

    // A diamond (two paths to the same callee) is not a cycle.
    let mut module = double_call_module();
    let caller = &mut module.functions[0];
    caller.blocks[0]
        .instructions
        .insert(0, op(5, ids::CALL, &[1], Immediate::U64(1)));
    caller.blocks[0]
        .instructions
        .push(op(6, ids::ADD_U64, &[4, 5], Immediate::None));
    caller.blocks[0].terminator = Terminator::Return {
        values: vec![ValueId(6)],
    };
    let verified = verify_default(&module);
    // caller(5) = inc(5) + inc(5) + inc(5) = 18.
    assert_eq!(run_u64(&verified, 5).outputs, vec![Value::U64(18)]);
}

#[test]
fn callee_effects_must_be_declared_by_callers() {
    let policy = VerifyPolicy {
        allowed_effects: EffectSet::FS_READ,
        ..VerifyPolicy::default()
    };
    let codes = rejection_codes(&effect_module(EffectSet::PURE), &policy);
    assert!(codes.contains(&DiagCode::UndeclaredEffect), "{codes:?}");

    let verified = verify_with(&effect_module(EffectSet::FS_READ), &policy)
        .expect("caller declaring the callee's effects is accepted");
    let result = run_u64(&verified, 4);
    assert_eq!(result.status, ExecutionStatus::Returned);
    assert_eq!(result.outputs, vec![Value::U64(4)]);
}

#[test]
fn callee_loop_bounds_apply_and_traps_propagate() {
    let verified = verify_default(&sum_wrapper_module(8, 100_000));
    for n in [0u64, 1, 5, 7] {
        let expected = n * (n + 1) / 2 + 1;
        let result = run_u64(&verified, n);
        assert_eq!(result.status, ExecutionStatus::Returned, "n={n}");
        assert_eq!(result.outputs, vec![Value::U64(expected)], "n={n}");
    }
    // n = 8: the callee's 9th header visit traps and the status crosses the frame.
    let trapped = run_u64(&verified, 8);
    assert_eq!(trapped.status, ExecutionStatus::Trapped(trap::LOOP_BOUND));
    assert_eq!(trapped.status, ExecutionStatus::Trapped(TrapCode(4)));
    assert!(trapped.outputs.is_empty());
}

#[test]
fn static_fuel_bound_includes_transitive_callees() {
    // sum_to alone estimates to 48 (6 per straight-line unit * bound 8);
    // wrapper adds CALL 1, CONST 1 and ADD 1 => 51.
    let estimated = canonical(&sum_wrapper_module(8, 100_000));
    let ir = estimated.module();
    assert_eq!(
        lbm_resource::estimate_function_fuel_in_module(ir, FunctionId(1), 4_096),
        Some(48)
    );
    assert_eq!(
        lbm_resource::estimate_function_fuel_in_module(ir, FunctionId(0), 4_096),
        Some(51)
    );

    // fuel_limit 50 admits the callee (48) but not the caller (51).
    let module = sum_wrapper_module(8, 50);
    let codes = rejection_codes(&module, &VerifyPolicy::default());
    assert!(codes.contains(&DiagCode::StaticFuelExceeded), "{codes:?}");
    // The rejection is attributed to the caller only.
    match verify_with(&module, &VerifyPolicy::default()) {
        Ok(_) => panic!("expected rejection"),
        Err(VerificationError { report }) => {
            let flagged: Vec<_> = report
                .diagnostics
                .iter()
                .filter(|diagnostic| diagnostic.code == DiagCode::StaticFuelExceeded)
                .filter_map(|diagnostic| diagnostic.function)
                .collect();
            assert_eq!(flagged, vec![FunctionId(0)]);
        }
    }
    // Budget 51 accepts the module.
    let accepted_module = canonical(&sum_wrapper_module(8, 51));
    lbm_verifier::verify(&accepted_module, &VerifyPolicy::default()).expect("51 fuel admits both");
}

#[test]
fn static_constant_bytes_include_callee_payloads() {
    // Both the caller (through the call) and the callee own the 100-byte payload.
    let module = bytes_callee_module(64);
    let codes = rejection_codes(&module, &VerifyPolicy::default());
    let flagged = codes
        .iter()
        .filter(|code| **code == DiagCode::ResourceLimitExceeded)
        .count();
    assert!(flagged >= 2, "{codes:?}");

    let verified = verify_default(&bytes_callee_module(128));
    let result = lbm_interpreter::execute(
        &verified,
        FunctionId(0),
        &[],
        &ExecutionConfig::default(),
        &mut DenyAllHost,
    )
    .expect("call executes");
    assert_eq!(result.status, ExecutionStatus::Returned);
    assert_eq!(result.outputs, vec![Value::Bytes(vec![7u8; 100])]);
}

#[test]
fn bounded_proofs_follow_calls_and_interval_defers() {
    let verified = verify_default(&sum_wrapper_module(8, 100_000));

    match prove(
        &verified,
        FunctionId(0),
        &Property::NoTrap,
        &BoundedDomain::new(7),
    )
    .expect("bounded proof runs across the call")
    {
        ProofResult::Proved(record) => assert!(
            matches!(
                record.method,
                ProofMethod::BoundedEnumeration { cases: 8, .. }
            ),
            "interval defers on CALL and bounded enumeration proves: {:?}",
            record.method
        ),
        other => panic!("expected Proved for n in 0..=7, got {other:?}"),
    }

    match prove(
        &verified,
        FunctionId(0),
        &Property::NoTrap,
        &BoundedDomain::new(8),
    )
    .expect("bounded proof runs")
    {
        ProofResult::Refuted(counterexample, _) => {
            assert_eq!(counterexample.inputs, vec![ConcreteValue::U64(8)]);
            assert_eq!(counterexample.status, "TRAPPED(4)");
        }
        other => panic!("expected Refuted at n=8, got {other:?}"),
    }

    // Interval analysis does not model calls (unknown), and the SMT exporter
    // reports the boundary explicitly instead of emitting wrong bitvectors.
    assert!(matches!(
        prove_static(&verified, FunctionId(0), &Property::NoTrap),
        Ok(ProofResult::Unknown(_))
    ));
    assert!(matches!(
        smtlib2(&verified, FunctionId(0), &Property::NoTrap),
        Err(ProofError::Unsupported(_))
    ));
}
