//! Verifier conformance: every rejection path must produce a structured
//! diagnostic and no false acceptances.

mod common;

use common::*;
use lbm_core::{BlockId, DiagCode, EffectSet, FunctionId, OpcodeId, TypeId, ValueId};
use lbm_ir::{
    BasicBlock, BlockArgument, CapabilityGrant, Function, FunctionSignature, Immediate,
    Instruction, Module, ModuleId, Terminator,
};
use lbm_opcode::ids;
use lbm_types::{TypeDefinition, TypeKind};
use lbm_verifier::{VerificationError, VerifiedModule, VerifyPolicy};

fn rejected(result: Result<VerifiedModule, VerificationError>) -> Vec<DiagCode> {
    match result {
        Ok(_) => panic!("expected rejection, module was accepted"),
        Err(error) => {
            assert!(
                !error.report.accepted(),
                "rejected report must not claim acceptance"
            );
            error.report.diagnostics.iter().map(|d| d.code).collect()
        }
    }
}

fn assert_has(codes: &[DiagCode], expected: DiagCode) {
    assert!(
        codes.contains(&expected),
        "expected diagnostic {expected:?} in {codes:?}"
    );
}

fn file_read_policy() -> VerifyPolicy {
    VerifyPolicy {
        allowed_effects: EffectSet::FS_READ,
        allowed_capabilities: vec![CapabilityGrant {
            capability_id: "*".into(),
            resource_id: "*".into(),
            operation: "FILE_READ".into(),
            scope: "*".into(),
            quota: 0,
            expiry: 0,
            delegation_policy: 1,
            revocation_id: "rev-example".into(),
        }],
        max_fuel: 1_000_000,
        max_memory: 1 << 20,
    }
}

fn emit_policy() -> VerifyPolicy {
    VerifyPolicy {
        allowed_effects: EffectSet::PURE,
        allowed_capabilities: vec![CapabilityGrant {
            capability_id: "*".into(),
            resource_id: "*".into(),
            operation: "OUTPUT_EMIT".into(),
            scope: "*".into(),
            quota: 0,
            expiry: 0,
            delegation_policy: 1,
            revocation_id: "rev-emit".into(),
        }],
        max_fuel: 1_000_000,
        max_memory: 1 << 20,
    }
}

// ---------------------------------------------------------------------------
// Positive cases
// ---------------------------------------------------------------------------

#[test]
fn all_examples_are_accepted_under_their_policy() {
    for name in ["arithmetic", "branch", "division"] {
        let verified = verify_with(&example_module(name), &VerifyPolicy::default())
            .unwrap_or_else(|error| panic!("{name} rejected: {error}"));
        assert!(verified.report().accepted());
        assert_eq!(verified.report().checks_performed.len(), 6);
    }
    let digest = verify_with(&example_module("file-digest"), &file_read_policy())
        .expect("file-digest accepted with FILE_READ policy");
    assert_eq!(digest.module_hash().to_hex(), FIXTURE_FILE_DIGEST_HASH);

    let emit = verify_with(&example_module("emit"), &emit_policy()).expect("emit accepted");
    assert!(emit.report().accepted());
}

#[test]
fn report_lists_every_performed_check() {
    let verified = verify_default(&example_module("arithmetic"));
    let checks = &verified.report().checks_performed;
    for expected in [
        "syntax",
        "types",
        "control_flow_ssa",
        "effects",
        "capabilities",
        "resources",
    ] {
        assert!(checks.contains(&expected), "missing {expected}");
    }
    assert!(verified.report().diagnostics.is_empty());
    assert_ne!(verified.policy_hash(), lbm_core::Hash256::ZERO);
}

#[test]
fn policy_hash_tracks_policy_content() {
    let base = VerifyPolicy::default();
    let tighter = VerifyPolicy {
        max_fuel: 10,
        ..VerifyPolicy::default()
    };
    assert_ne!(base.hash(), tighter.hash());
    assert_eq!(base.hash(), VerifyPolicy::default().hash());
}

// ---------------------------------------------------------------------------
// Opcode / type / SSA rejections
// ---------------------------------------------------------------------------

#[test]
fn unknown_opcode_is_rejected() {
    let mut module = example_module("arithmetic");
    module.functions[0].blocks[0].instructions[0].opcode = OpcodeId(0x00FF);
    let codes = rejected(verify_with(&module, &VerifyPolicy::default()));
    assert_has(&codes, DiagCode::UnknownOpcode);
}

#[test]
fn terminator_used_as_instruction_is_rejected() {
    let mut module = example_module("arithmetic");
    module.functions[0].blocks[0].instructions[0].opcode = ids::RETURN;
    let codes = rejected(verify_with(&module, &VerifyPolicy::default()));
    assert_has(&codes, DiagCode::TerminatorAsInstruction);
}

#[test]
fn operand_count_mismatch_is_rejected() {
    let mut module = example_module("arithmetic");
    module.functions[0].blocks[0].instructions[1].operands = vec![ValueId(1)];
    let codes = rejected(verify_with(&module, &VerifyPolicy::default()));
    assert_has(&codes, DiagCode::OperandCountMismatch);
}

#[test]
fn operand_type_mismatch_is_rejected() {
    let mut module = example_module("arithmetic");
    module
        .types
        .push(TypeDefinition::new(TypeKind::Bytes { max_len: None }));
    let bytes_ty = TypeId(1);
    let block = &mut module.functions[0].blocks[0];
    // v4 = CONST.BYTES("ab"); v2 = ADD.U64(v4, v4)
    block.instructions.insert(
        0,
        Instruction {
            result: Some(ValueId(4)),
            opcode: ids::CONST_BYTES,
            operands: vec![],
            immediate: Immediate::Bytes(b"ab".to_vec()),
        },
    );
    block.instructions[2].operands = vec![ValueId(4), ValueId(4)];
    let _ = bytes_ty;
    let codes = rejected(verify_with(&module, &VerifyPolicy::default()));
    assert_has(&codes, DiagCode::OperandTypeMismatch);
}

#[test]
fn invalid_immediate_is_rejected() {
    let mut module = example_module("arithmetic");
    module.functions[0].blocks[0].instructions[0].immediate = Immediate::None;
    let codes = rejected(verify_with(&module, &VerifyPolicy::default()));
    assert_has(&codes, DiagCode::InvalidImmediate);
}

#[test]
fn missing_result_is_rejected() {
    let mut module = example_module("arithmetic");
    module.functions[0].blocks[0].instructions[0].result = None;
    let codes = rejected(verify_with(&module, &VerifyPolicy::default()));
    assert_has(&codes, DiagCode::MissingResult);
}

#[test]
fn return_type_mismatch_is_rejected() {
    let mut module = example_module("arithmetic");
    module
        .types
        .push(TypeDefinition::new(TypeKind::Bytes { max_len: None }));
    module.functions[0].signature.returns = vec![TypeId(1)];
    let codes = rejected(verify_with(&module, &VerifyPolicy::default()));
    assert_has(&codes, DiagCode::ReturnTypeMismatch);
}

#[test]
fn missing_type_reference_is_rejected() {
    let mut module = example_module("arithmetic");
    module.functions[0].signature.returns = vec![TypeId(77)];
    let codes = rejected(verify_with(&module, &VerifyPolicy::default()));
    assert_has(&codes, DiagCode::InvalidTypeReference);
}

#[test]
fn undefined_value_is_rejected() {
    let mut module = example_module("arithmetic");
    module.functions[0].blocks[0].instructions[2].operands = vec![ValueId(2), ValueId(42)];
    let codes = rejected(verify_with(&module, &VerifyPolicy::default()));
    assert_has(&codes, DiagCode::UndefinedValue);
}

#[test]
fn use_before_definition_is_rejected() {
    let mut module = example_module("arithmetic");
    let instructions = &mut module.functions[0].blocks[0].instructions;
    // Reorder: MUL first, then ADD, then CONST. Definitions no longer precede uses.
    instructions.rotate_left(2);
    let codes = rejected(verify_with(&module, &VerifyPolicy::default()));
    assert_has(&codes, DiagCode::UseBeforeDefinition);
}

#[test]
fn duplicate_value_definition_is_rejected() {
    let mut module = example_module("arithmetic");
    module.functions[0].blocks[0].instructions[2].result = Some(ValueId(1));
    let codes = rejected(verify_with(&module, &VerifyPolicy::default()));
    assert_has(&codes, DiagCode::DuplicateValueDefinition);
}

#[test]
fn branch_argument_count_mismatch_is_rejected() {
    let mut module = example_module("arithmetic");
    let u64_ty = TypeId(0);
    module.functions = vec![Function {
        id: FunctionId(0),
        name_id: "branchy".into(),
        signature: FunctionSignature {
            params: vec![],
            returns: vec![],
            effects: EffectSet::PURE,
        },
        entry: BlockId(0),
        blocks: vec![
            BasicBlock {
                id: BlockId(0),
                arguments: vec![],
                instructions: vec![],
                terminator: Terminator::Branch {
                    target: BlockId(1),
                    args: vec![],
                },
            },
            BasicBlock {
                id: BlockId(1),
                arguments: vec![BlockArgument {
                    value: ValueId(10),
                    ty: u64_ty,
                }],
                instructions: vec![],
                terminator: Terminator::Trap {
                    code: lbm_core::trap::EXPLICIT,
                },
            },
        ],
    }];
    let codes = rejected(verify_with(&module, &VerifyPolicy::default()));
    assert_has(&codes, DiagCode::BlockArgumentMismatch);
}

#[test]
fn branch_argument_type_mismatch_is_rejected() {
    let mut module = example_module("arithmetic");
    module
        .types
        .push(TypeDefinition::new(TypeKind::Bytes { max_len: None }));
    let u64_ty = TypeId(0);
    module.functions = vec![Function {
        id: FunctionId(0),
        name_id: "branchy".into(),
        signature: FunctionSignature {
            params: vec![],
            returns: vec![],
            effects: EffectSet::PURE,
        },
        entry: BlockId(0),
        blocks: vec![
            BasicBlock {
                id: BlockId(0),
                arguments: vec![],
                instructions: vec![Instruction {
                    result: Some(ValueId(1)),
                    opcode: ids::CONST_BYTES,
                    operands: vec![],
                    immediate: Immediate::Bytes(b"x".to_vec()),
                }],
                terminator: Terminator::Branch {
                    target: BlockId(1),
                    args: vec![ValueId(1)],
                },
            },
            BasicBlock {
                id: BlockId(1),
                arguments: vec![BlockArgument {
                    value: ValueId(10),
                    ty: u64_ty,
                }],
                instructions: vec![],
                terminator: Terminator::Trap {
                    code: lbm_core::trap::EXPLICIT,
                },
            },
        ],
    }];
    let codes = rejected(verify_with(&module, &VerifyPolicy::default()));
    assert_has(&codes, DiagCode::BlockArgumentMismatch);
}

#[test]
fn loop_is_rejected_as_unbounded() {
    let mut module = example_module("arithmetic");
    module.functions = vec![Function {
        id: FunctionId(0),
        name_id: "looping".into(),
        signature: FunctionSignature {
            params: vec![],
            returns: vec![],
            effects: EffectSet::PURE,
        },
        entry: BlockId(0),
        blocks: vec![
            BasicBlock {
                id: BlockId(0),
                arguments: vec![],
                instructions: vec![],
                terminator: Terminator::Branch {
                    target: BlockId(1),
                    args: vec![],
                },
            },
            BasicBlock {
                id: BlockId(1),
                arguments: vec![],
                instructions: vec![],
                terminator: Terminator::Branch {
                    target: BlockId(0),
                    args: vec![],
                },
            },
        ],
    }];
    let codes = rejected(verify_with(&module, &VerifyPolicy::default()));
    assert_has(&codes, DiagCode::UnboundedLoop);
}

#[test]
fn unreachable_block_is_rejected() {
    let mut module = example_module("arithmetic");
    module.functions[0].blocks.push(BasicBlock {
        id: BlockId(7),
        arguments: vec![],
        instructions: vec![Instruction {
            result: Some(ValueId(9)),
            opcode: ids::CONST_U64,
            operands: vec![],
            immediate: Immediate::U64(1),
        }],
        terminator: Terminator::Return {
            values: vec![ValueId(9)],
        },
    });
    let codes = rejected(verify_with(&module, &VerifyPolicy::default()));
    assert_has(&codes, DiagCode::UnreachableBlock);
}

#[test]
fn missing_entry_block_is_rejected() {
    let mut module = example_module("arithmetic");
    module.functions[0].entry = BlockId(9);
    let codes = rejected(verify_with(&module, &VerifyPolicy::default()));
    assert_has(&codes, DiagCode::EntryBlockMissing);
}

#[test]
fn empty_function_is_rejected() {
    let mut module = example_module("arithmetic");
    module.functions[0].blocks.clear();
    let codes = rejected(verify_with(&module, &VerifyPolicy::default()));
    assert_has(&codes, DiagCode::EmptyFunction);
}

#[test]
fn module_without_functions_is_rejected() {
    let mut module = example_module("arithmetic");
    module.functions.clear();
    let codes = rejected(verify_with(&module, &VerifyPolicy::default()));
    assert_has(&codes, DiagCode::EmptyFunction);
}

#[test]
fn duplicate_function_ids_are_rejected() {
    let mut module = example_module("arithmetic");
    let clone = module.functions[0].clone();
    module.functions.push(clone);
    let codes = rejected(verify_with(&module, &VerifyPolicy::default()));
    assert_has(&codes, DiagCode::DuplicateFunction);
}

#[test]
fn duplicate_block_ids_are_rejected() {
    let mut module = example_module("arithmetic");
    let clone = module.functions[0].blocks[0].clone();
    module.functions[0].blocks.push(clone);
    let codes = rejected(verify_with(&module, &VerifyPolicy::default()));
    assert_has(&codes, DiagCode::DuplicateBlock);
}

#[test]
fn undefined_branch_target_is_rejected() {
    let mut module = example_module("arithmetic");
    module.functions[0].blocks[0].terminator = Terminator::Branch {
        target: BlockId(42),
        args: vec![],
    };
    let codes = rejected(verify_with(&module, &VerifyPolicy::default()));
    assert_has(&codes, DiagCode::UndefinedBlock);
}

// ---------------------------------------------------------------------------
// Effects
// ---------------------------------------------------------------------------

#[test]
fn undeclared_effect_is_rejected() {
    let mut module = example_module("file-digest");
    module.effects.declared = EffectSet::PURE;
    module.functions[0].signature.effects = EffectSet::PURE;
    let codes = rejected(verify_with(&module, &file_read_policy()));
    assert_has(&codes, DiagCode::UndeclaredEffect);
}

#[test]
fn effect_outside_policy_is_rejected() {
    let module = example_module("file-digest");
    let codes = rejected(verify_with(&module, &VerifyPolicy::default()));
    assert_has(&codes, DiagCode::EffectNotAllowed);
}

#[test]
fn function_declaring_undeclared_module_effect_is_rejected() {
    let mut module = example_module("file-digest");
    module.effects.declared = EffectSet::PURE;
    let codes = rejected(verify_with(&module, &file_read_policy()));
    assert_has(&codes, DiagCode::UndeclaredEffect);
}

// ---------------------------------------------------------------------------
// Capabilities
// ---------------------------------------------------------------------------

#[test]
fn capability_outside_host_policy_is_rejected() {
    let module = example_module("file-digest");
    let policy = VerifyPolicy {
        allowed_effects: EffectSet::FS_READ,
        allowed_capabilities: vec![],
        max_fuel: 1_000_000,
        max_memory: 1 << 20,
    };
    let codes = rejected(verify_with(&module, &policy));
    assert_has(&codes, DiagCode::CapabilityNotAllowed);
}

#[test]
fn capability_operation_outside_mvp_is_rejected() {
    let mut module = example_module("file-digest");
    module.capabilities.entries[0].operation = "NETWORK".into();
    let mut policy = file_read_policy();
    policy.allowed_capabilities.push(CapabilityGrant {
        capability_id: "*".into(),
        resource_id: "*".into(),
        operation: "NETWORK".into(),
        scope: "*".into(),
        quota: 0,
        expiry: 0,
        delegation_policy: 1,
        revocation_id: "rev-example".into(),
    });
    policy.allowed_effects = EffectSet::ALL;
    let codes = rejected(verify_with(&module, &policy));
    assert_has(&codes, DiagCode::CapabilityNotAllowed);
}

#[test]
fn capability_reference_must_be_declared() {
    let mut module = example_module("file-digest");
    module.functions[0].blocks[0].instructions[1].immediate = Immediate::CapabilityRef(9);
    let codes = rejected(verify_with(&module, &file_read_policy()));
    assert_has(&codes, DiagCode::InvalidCapabilityReference);
}

#[test]
fn duplicate_capability_ids_are_rejected() {
    let mut module = example_module("file-digest");
    let clone = module.capabilities.entries[0].clone();
    module.capabilities.entries.push(clone);
    let codes = rejected(verify_with(&module, &file_read_policy()));
    assert_has(&codes, DiagCode::DuplicateCapability);
}

#[test]
fn capability_call_count_must_fit_limit() {
    let mut module = example_module("emit");
    module.resources.capability_call_limit = 0;
    let codes = rejected(verify_with(&module, &emit_policy()));
    assert_has(&codes, DiagCode::CapabilityQuotaExceeded);
}

// ---------------------------------------------------------------------------
// Resources
// ---------------------------------------------------------------------------

#[test]
fn static_fuel_bound_against_module_budget() {
    let mut module = example_module("arithmetic");
    module.resources.fuel_limit = 1;
    let codes = rejected(verify_with(&module, &VerifyPolicy::default()));
    assert_has(&codes, DiagCode::StaticFuelExceeded);
}

#[test]
fn static_fuel_bound_against_policy_budget() {
    let module = example_module("arithmetic");
    let policy = VerifyPolicy {
        max_fuel: 2,
        ..VerifyPolicy::default()
    };
    let codes = rejected(verify_with(&module, &policy));
    assert_has(&codes, DiagCode::StaticFuelExceeded);
    assert_has(&codes, DiagCode::ResourceLimitExceeded);
}

#[test]
fn memory_budget_above_policy_is_rejected() {
    let mut module = example_module("arithmetic");
    module.resources.memory_limit = 1 << 40;
    let codes = rejected(verify_with(&module, &VerifyPolicy::default()));
    assert_has(&codes, DiagCode::ResourceLimitExceeded);
}

#[test]
fn constant_payload_larger_than_memory_budget_is_rejected() {
    let mut module = example_module("file-digest");
    module.resources.memory_limit = 2; // "seed" alone is 4 bytes
    let codes = rejected(verify_with(&module, &file_read_policy()));
    assert_has(&codes, DiagCode::ResourceLimitExceeded);
}

#[test]
fn zero_timeout_budget_is_rejected() {
    let mut module = example_module("arithmetic");
    module.resources.timeout_ms = 0;
    let codes = rejected(verify_with(&module, &VerifyPolicy::default()));
    assert_has(&codes, DiagCode::ResourceBudgetInvalid);
}

// ---------------------------------------------------------------------------
// Module composition: every combination is re-verified as a whole
// ---------------------------------------------------------------------------

fn combined_module() -> Module {
    let arithmetic = example_module("arithmetic");
    let digest = example_module("file-digest");
    let offset = arithmetic.types.len() as u32;

    let mut combined = arithmetic.clone();
    combined.header.module_id = ModuleId::new("lbm.example.combined.0.1");
    combined.intent.intent_id = "intent.combined".into();
    combined.intent.goal = "arithmetic + file digest in one module".into();

    for (_, definition) in digest.types.iter() {
        combined.types.push(definition.clone());
    }

    let mut digest_function = digest.functions[0].clone();
    digest_function.id = FunctionId(1);
    digest_function.name_id = "digest_example_file".into();
    for ty in digest_function.signature.returns.iter_mut() {
        *ty = TypeId(ty.raw() + offset);
    }
    combined.functions.push(digest_function);

    combined.capabilities = digest.capabilities.clone();
    combined.effects.declared = EffectSet::FS_READ;
    combined.resources.fuel_limit = 300_000;
    combined.resources.capability_call_limit = 4;
    combined
}

#[test]
fn combined_module_must_pass_all_constraints_again() {
    let combined = combined_module();

    // Under the pure default policy the combined module is rejected: the digest
    // half needs FS_READ and a FILE_READ capability.
    let codes = rejected(verify_with(&combined, &VerifyPolicy::default()));
    assert_has(&codes, DiagCode::EffectNotAllowed);
    assert_has(&codes, DiagCode::CapabilityNotAllowed);

    // Under the matching policy it is accepted.
    let verified = verify_with(&combined, &file_read_policy()).expect("combined accepted");
    assert_eq!(verified.report().diagnostics.len(), 0);

    // Tightening the combined fuel budget rejects the whole: constraints apply
    // to the combined module, not to each half independently.
    let mut tight = combined.clone();
    tight.resources.fuel_limit = 2;
    let codes = rejected(verify_with(&tight, &file_read_policy()));
    assert_has(&codes, DiagCode::StaticFuelExceeded);
}

// ---------------------------------------------------------------------------
// Type annotation shape rules (TYPE-0.1 §1.1)
// ---------------------------------------------------------------------------

#[test]
fn well_formed_type_annotations_are_accepted() {
    let mut module = example_module("arithmetic");
    module.types.push(
        TypeDefinition::new(TypeKind::U64)
            .with_semantic_tag("Money.USD:v1-a")
            .with_unit("cents")
            .with_invariant("non_negative(v)")
            .with_invariant("v <= max_supply"),
    );
    let verified =
        verify_with(&module, &VerifyPolicy::default()).expect("annotated type is accepted");
    assert!(verified.report().accepted());
}

#[test]
fn semantic_tag_shape_is_enforced() {
    let long = "a".repeat(65);
    for bad in [
        "",
        "1Money",
        "has space",
        "bad/slash",
        "émoji",
        long.as_str(),
    ] {
        let mut module = example_module("arithmetic");
        module
            .types
            .push(TypeDefinition::new(TypeKind::U64).with_semantic_tag(bad));
        let codes = rejected(verify_with(&module, &VerifyPolicy::default()));
        assert_has(&codes, DiagCode::InvalidSemanticAnnotation);
    }

    // 64 bytes is the inclusive limit.
    let mut module = example_module("arithmetic");
    module
        .types
        .push(TypeDefinition::new(TypeKind::U64).with_semantic_tag("a".repeat(64)));
    let verified =
        verify_with(&module, &VerifyPolicy::default()).expect("64-byte semantic tag is accepted");
    assert!(verified.report().accepted());
}

#[test]
fn unit_shape_is_enforced() {
    let long = "u".repeat(33);
    for bad in [
        "",
        "two words",
        " lead",
        "trail ",
        "tab\t",
        "bé",
        long.as_str(),
    ] {
        let mut module = example_module("arithmetic");
        module
            .types
            .push(TypeDefinition::new(TypeKind::U64).with_unit(bad));
        let codes = rejected(verify_with(&module, &VerifyPolicy::default()));
        assert_has(&codes, DiagCode::InvalidSemanticAnnotation);
    }

    // 32 bytes is the inclusive limit.
    let mut module = example_module("arithmetic");
    module
        .types
        .push(TypeDefinition::new(TypeKind::U64).with_unit("u".repeat(32)));
    let verified =
        verify_with(&module, &VerifyPolicy::default()).expect("32-byte unit is accepted");
    assert!(verified.report().accepted());
}

#[test]
fn invariant_shape_is_enforced() {
    let long = "i".repeat(129);
    for bad in [
        "",
        " leading",
        "trailing ",
        "has\ttab",
        "line\nbreak",
        "nön-ascii",
        long.as_str(),
    ] {
        let mut module = example_module("arithmetic");
        module
            .types
            .push(TypeDefinition::new(TypeKind::U64).with_invariant(bad));
        let codes = rejected(verify_with(&module, &VerifyPolicy::default()));
        assert_has(&codes, DiagCode::InvalidSemanticAnnotation);
    }

    // 128 bytes with inner spaces is accepted.
    let mut module = example_module("arithmetic");
    module
        .types
        .push(TypeDefinition::new(TypeKind::U64).with_invariant(format!(
            "{} {}",
            "x".repeat(63),
            "y".repeat(64)
        )));
    let verified = verify_with(&module, &VerifyPolicy::default())
        .expect("128-byte invariant with an inner space is accepted");
    assert!(verified.report().accepted());
}

#[test]
fn shared_semantic_tag_requires_identical_structural_kind() {
    let mut module = example_module("arithmetic");
    module
        .types
        .push(TypeDefinition::new(TypeKind::U64).with_semantic_tag("Money"));
    module
        .types
        .push(TypeDefinition::new(TypeKind::Bytes { max_len: None }).with_semantic_tag("Money"));
    let codes = rejected(verify_with(&module, &VerifyPolicy::default()));
    assert_has(&codes, DiagCode::SemanticTagConflict);

    // The same tag on two types with the same structural kind is allowed.
    let mut module = example_module("arithmetic");
    module
        .types
        .push(TypeDefinition::new(TypeKind::U64).with_semantic_tag("Money"));
    module
        .types
        .push(TypeDefinition::new(TypeKind::U64).with_semantic_tag("Money"));
    let verified = verify_with(&module, &VerifyPolicy::default())
        .expect("same tag on identical kinds is accepted");
    assert!(verified.report().accepted());
}
