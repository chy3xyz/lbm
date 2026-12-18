//! Bounded-loop extension: `LOOP.BOUND` declares an explicit iteration bound on
//! a loop header. Back edges remain rejected unless their target declares one.

mod common;

use common::*;
use lbm_core::{BlockId, DiagCode, EffectSet, FunctionId, TrapCode, ValueId, trap};
use lbm_interpreter::{ExecutionConfig, ExecutionStatus, Value};
use lbm_ir::{
    BasicBlock, BlockArgument, CapabilityTable, EffectTable, Function, FunctionSignature,
    Immediate, Instruction, Module, ModuleId, ResourceBudget, Terminator,
};
use lbm_opcode::ids;
use lbm_runtime::{Runtime, RuntimeError as HostRuntimeError};
use lbm_types::{TypeDefinition, TypeKind};
use lbm_verifier::{VerificationError, VerifiedModule, VerifyPolicy};

fn arg(value: u32, ty: lbm_core::TypeId) -> BlockArgument {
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
        operands: operands.iter().map(|v| ValueId(*v)).collect(),
        immediate,
    }
}

/// `sum_to(n)` = 1 + 2 + ... + n, implemented as a counted loop:
///
/// ```text
/// b0(x):            b1(i, acc):                       b2(result):
///   zero = 0          LOOP.BOUND(bound)                 return result
///   branch b1(x, 0)   done = (i == zero)
///                     cond done ? b2(acc) : b3(i, acc)
/// b3(i, acc):
///   one = 1
///   next = i - one      (only evaluated while i != 0, so no underflow)
///   acc2 = acc + i
///   branch b1(next, acc2)
/// ```
fn sum_to_module(bound: Option<u64>, fuel_limit: u64) -> Module {
    let mut types = lbm_types::TypeTable::new();
    let u64_ty = types.push(TypeDefinition::new(TypeKind::U64));

    let mut header = Vec::new();
    if let Some(limit) = bound {
        header.push(Instruction {
            result: None,
            opcode: ids::LOOP_BOUND,
            operands: vec![],
            immediate: Immediate::U64(limit),
        });
    }
    header.push(op(14, ids::EQ_U64, &[10, 2], Immediate::None));

    Module {
        header: lbm_ir::ModuleHeader {
            version: lbm_core::ModuleVersion::CURRENT,
            abi_version: lbm_core::ABI_VERSION,
            module_id: ModuleId::new("lbm.test.loops"),
            schema_hash: lbm_hash::schema_hash(),
        },
        intent: lbm_ir::IntentContract {
            intent_id: "intent.test.loops".into(),
            goal: "sum the integers 1..=n with a bounded loop".into(),
            input_contract: "one u64".into(),
            output_contract: "one u64".into(),
            policy_hash: None,
        },
        types,
        functions: vec![Function {
            id: FunctionId(0),
            name_id: "sum_to".into(),
            signature: FunctionSignature {
                params: vec![u64_ty],
                returns: vec![u64_ty],
                effects: EffectSet::PURE,
            },
            entry: BlockId(0),
            blocks: vec![
                BasicBlock {
                    id: BlockId(0),
                    arguments: vec![arg(1, u64_ty)],
                    instructions: vec![op(2, ids::CONST_U64, &[], Immediate::U64(0))],
                    terminator: Terminator::Branch {
                        target: BlockId(1),
                        args: vec![ValueId(1), ValueId(2)],
                    },
                },
                BasicBlock {
                    id: BlockId(1),
                    arguments: vec![arg(10, u64_ty), arg(11, u64_ty)],
                    instructions: header,
                    terminator: Terminator::CondBranch {
                        condition: ValueId(14),
                        then_block: BlockId(2),
                        then_args: vec![ValueId(11)],
                        else_block: BlockId(3),
                        else_args: vec![ValueId(10), ValueId(11)],
                    },
                },
                BasicBlock {
                    id: BlockId(2),
                    arguments: vec![arg(16, u64_ty)],
                    instructions: vec![],
                    terminator: Terminator::Return {
                        values: vec![ValueId(16)],
                    },
                },
                BasicBlock {
                    id: BlockId(3),
                    arguments: vec![arg(17, u64_ty), arg(18, u64_ty)],
                    instructions: vec![
                        op(12, ids::CONST_U64, &[], Immediate::U64(1)),
                        op(13, ids::SUB_U64, &[17, 12], Immediate::None),
                        op(19, ids::ADD_U64, &[18, 17], Immediate::None),
                    ],
                    terminator: Terminator::Branch {
                        target: BlockId(1),
                        args: vec![ValueId(13), ValueId(19)],
                    },
                },
            ],
        }],
        effects: EffectTable {
            declared: EffectSet::PURE,
        },
        capabilities: CapabilityTable::default(),
        resources: ResourceBudget {
            fuel_limit,
            memory_limit: 65_536,
            timeout_ms: 1_000,
            input_limit: 4_096,
            output_limit: 4_096,
            capability_call_limit: 2,
        },
    }
}

fn verify_bounded(module: &Module) -> VerifiedModule {
    verify_with(module, &VerifyPolicy::default()).expect("bounded loop module is accepted")
}

fn run_sum(verified: &VerifiedModule, n: u64) -> lbm_interpreter::ExecutionResult {
    let runtime = Runtime::new(ExecutionConfig::default());
    runtime
        .run_with_inputs(verified, &[Value::U64(n)], &mut lbm_capability::DenyAllHost)
        .expect("runtime protocol succeeds")
        .result
}

fn rejection_codes(module: &Module) -> Vec<DiagCode> {
    match verify_with(module, &VerifyPolicy::default()) {
        Ok(_) => panic!("expected rejection, module was accepted"),
        Err(VerificationError { report }) => {
            assert!(!report.accepted());
            report.diagnostics.iter().map(|d| d.code).collect()
        }
    }
}

#[test]
fn bounded_loop_verifies_and_sums_correctly() {
    let verified = verify_bounded(&sum_to_module(Some(8), 100_000));
    for n in [0u64, 1, 2, 5, 7] {
        let expected = n * (n + 1) / 2;
        let result = run_sum(&verified, n);
        assert_eq!(result.status, ExecutionStatus::Returned, "n={n}");
        assert_eq!(result.outputs, vec![Value::U64(expected)], "n={n}");
    }
    // Entry 1 + header (LOOP.BOUND + EQ) 2*6 + body 3*5 for n = 5.
    assert_eq!(run_sum(&verified, 5).fuel_consumed, 28);
}

#[test]
fn loop_bound_traps_when_exceeded() {
    let verified = verify_bounded(&sum_to_module(Some(8), 100_000));
    // n = 7 needs exactly 8 header visits: allowed. n = 8 needs 9: trapped.
    assert_eq!(run_sum(&verified, 7).outputs, vec![Value::U64(28)]);
    let trapped = run_sum(&verified, 8);
    assert_eq!(
        trapped.status,
        ExecutionStatus::Trapped(trap::LOOP_BOUND),
        "9th visit must hit the declared bound"
    );
    assert_eq!(trapped.status, ExecutionStatus::Trapped(TrapCode(4)));
    assert!(trapped.outputs.is_empty());
    // Fuel was not the limiting factor.
    assert!(trapped.fuel_consumed < 100_000);
    // A host can still read the status label in evidence.
    let runtime = Runtime::new(ExecutionConfig::default());
    let outcome = runtime
        .run_with_inputs(
            &verified,
            &[Value::U64(8)],
            &mut lbm_capability::DenyAllHost,
        )
        .expect("trap is a status, not a host error");
    assert_eq!(outcome.evidence.status, "TRAPPED(4)");
}

#[test]
fn bounded_loop_traps_are_sticky_when_bound_is_one() {
    // Bound 1 allows only the initial header visit: even n = 0 exits in time,
    // n >= 1 loops back once and traps.
    let verified = verify_bounded(&sum_to_module(Some(1), 100_000));
    assert_eq!(run_sum(&verified, 0).outputs, vec![Value::U64(0)]);
    assert_eq!(
        run_sum(&verified, 1).status,
        ExecutionStatus::Trapped(trap::LOOP_BOUND)
    );
}

#[test]
fn loop_without_bound_is_still_rejected() {
    let codes = rejection_codes(&sum_to_module(None, 100_000));
    assert!(codes.contains(&DiagCode::UnboundedLoop), "{codes:?}");
}

#[test]
fn zero_loop_bound_is_rejected() {
    let codes = rejection_codes(&sum_to_module(Some(0), 100_000));
    assert!(codes.contains(&DiagCode::InvalidLoopBound), "{codes:?}");
    // With no usable bound the back edge is also unbounded.
    assert!(codes.contains(&DiagCode::UnboundedLoop), "{codes:?}");
}

#[test]
fn loop_bound_must_be_first_instruction() {
    let mut module = sum_to_module(Some(8), 100_000);
    let header = &mut module.functions[0].blocks[1];
    // Move the LOOP.BOUND marker behind CONST.U64.
    let marker = header.instructions.remove(0);
    header.instructions.insert(1, marker);
    let codes = rejection_codes(&module);
    assert!(codes.contains(&DiagCode::InvalidLoopBound), "{codes:?}");
}

#[test]
fn duplicate_loop_bound_is_rejected() {
    let mut module = sum_to_module(Some(8), 100_000);
    let header = &mut module.functions[0].blocks[1];
    let duplicate = Instruction {
        result: None,
        opcode: ids::LOOP_BOUND,
        operands: vec![],
        immediate: Immediate::U64(16),
    };
    header.instructions.insert(1, duplicate);
    let codes = rejection_codes(&module);
    assert!(codes.contains(&DiagCode::InvalidLoopBound), "{codes:?}");
}

#[test]
fn static_fuel_estimate_multiplies_by_the_declared_bound() {
    // Straight-line sum is 6 fuel (entry 1 + header 2 + body 3); bound 8
    // gives an upper bound of 48. A 40-fuel budget is too small even though a
    // single iteration would fit.
    let codes = rejection_codes(&sum_to_module(Some(8), 40));
    assert!(codes.contains(&DiagCode::StaticFuelExceeded), "{codes:?}");

    assert!(verify_with(&sum_to_module(Some(8), 48), &VerifyPolicy::default()).is_ok());
    let codes = rejection_codes(&sum_to_module(Some(8), 47));
    assert!(codes.contains(&DiagCode::StaticFuelExceeded), "{codes:?}");
}

#[test]
fn bounded_loop_module_roundtrips_canonically() {
    let module = sum_to_module(Some(8), 100_000);
    let c1 = canonical(&module);
    let parsed = parse(c1.bytes()).expect("canonical bytes parse and canonicalize");
    assert_eq!(parsed.bytes(), c1.bytes());
    assert_eq!(parsed.module_hash(), c1.module_hash());

    let verified = lbm_verifier::verify(&parsed, &VerifyPolicy::default()).expect("verified");
    assert_eq!(run_sum(&verified, 6).outputs, vec![Value::U64(21)]);
}

#[test]
fn runtime_rejects_unaccepted_tokens_without_running_loops() {
    // Sanity: the runtime protocol guards still apply to loop-bearing modules.
    let verified = verify_bounded(&sum_to_module(Some(8), 100_000));
    let runtime = Runtime::new(ExecutionConfig::default());
    let error = runtime
        .run_function(
            &verified,
            FunctionId(9),
            &[Value::U64(1)],
            &mut lbm_capability::DenyAllHost,
        )
        .expect_err("missing function");
    assert!(matches!(
        error,
        HostRuntimeError::Interpreter(lbm_interpreter::RuntimeError::MissingFunction(FunctionId(
            9
        )))
    ));
}
