//! `lbm-generator`: the AI generator boundary.
//!
//! Two generation modes are defined and both converge on the same verification
//! path:
//!
//! * **IR generation**: intent -> BSIR -> canonicalizer -> encoder.
//! * **Direct binary generation**: intent -> raw LBM bytes -> parser ->
//!   canonicalizer -> BSIR.
//!
//! Neither mode owns a verifier. A generator returns bytes or IR; only the
//! independent verifier turns either into an executable `VerifiedModule`.
//!
//! `ExampleGenerator` is a deterministic stand-in for a model: it builds real
//! modules for the 0.1 MVP opcodes and is what the conformance suite and CLI
//! examples use. It never grants capabilities — the caller's policy does.

#![forbid(unsafe_code)]
#![deny(missing_docs)]

pub mod model;
pub mod repair;

pub use model::{
    IntentModel, ModelGenerator, PlanArg, PlanBlock, PlanCapability, PlanFunction, PlanModel,
    PlanOp, PlanResources, PlanTerminator, PlanType, ProgramPlan, RuleModel,
    encode_direct_container, lower_plan, parse_effects,
};
pub use repair::{
    DEFAULT_MAX_ATTEMPTS, GeneratedProgram, IntentModelAdapter, JsonLinesModel, Rejection,
    RejectionStage, RepairingIntentModel, generate_with_repair, validate_candidate,
};

use lbm_canonical::{CanonicalError, canonicalize};
use lbm_core::{
    ABI_VERSION, BlockId, EffectSet, FunctionId, ModuleVersion, OpcodeId, TypeId, ValueId,
};
use lbm_encoder::encode_module;
use lbm_hash::schema_hash;
use lbm_ir::{
    BasicBlock, CapabilityGrant, CapabilityTable, EffectTable, Function, FunctionSignature,
    Immediate, Instruction, IntentContract, Module, ModuleHeader, ModuleId, ResourceBudget,
    Terminator,
};
use lbm_opcode::ids;
use lbm_types::{TypeDefinition, TypeKind};
use thiserror::Error;

/// Constraints the generator must respect while producing a module. The
/// generator treats these as targets; the verifier treats them as demands.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GenerationPolicy {
    /// Effects the generated module may declare and use.
    pub allowed_effects: EffectSet,
    /// Maximum fuel limit the generated module may declare.
    pub fuel_limit: u64,
    /// Maximum memory limit in bytes the generated module may declare.
    pub memory_limit: u64,
}

impl Default for GenerationPolicy {
    fn default() -> Self {
        Self {
            allowed_effects: EffectSet::PURE,
            fuel_limit: 1_000_000,
            memory_limit: 1 << 20,
        }
    }
}

/// Errors returned by generators and the repair loop.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum GeneratorError {
    /// No built-in generator recognises the intent.
    #[error("no generator knows how to satisfy intent '{0}'")]
    UnknownIntent(String),
    /// The generated module exceeds the generation policy.
    #[error("generated module violates generation policy: {0}")]
    PolicyViolation(String),
    /// Canonicalization of the generated module failed.
    #[error("canonicalization failed: {0}")]
    Canonical(#[from] CanonicalError),
    /// The plan is structurally invalid.
    #[error("invalid program plan: {0}")]
    InvalidPlan(String),
    /// The model provider could not be reached or was exhausted.
    #[error("model provider unavailable: {0}")]
    ModelUnavailable(String),
    /// Every repair attempt was rejected.
    #[error("plan generation failed after {attempts} attempt(s); last rejection: {last}")]
    RepairExhausted {
        /// Number of candidates proposed.
        attempts: u32,
        /// Text of the last rejection.
        last: String,
        /// Full rejection history, oldest first.
        rejections: Vec<Rejection>,
    },
}

/// Unified generator interface for both modes.
pub trait ModuleGenerator {
    /// Mode A: produce BSIR directly.
    fn generate_ir(
        &self,
        intent: &IntentContract,
        policy: &GenerationPolicy,
    ) -> Result<Module, GeneratorError>;

    /// Mode B: produce raw LBM bytes directly. The bytes must still pass the
    /// parser, canonicalizer and verifier before they can run.
    fn generate_binary(
        &self,
        intent: &IntentContract,
        policy: &GenerationPolicy,
    ) -> Result<Vec<u8>, GeneratorError>;
}

// ---------------------------------------------------------------------------
// Builders
// ---------------------------------------------------------------------------

fn base_header(module_id: &str) -> ModuleHeader {
    ModuleHeader {
        version: ModuleVersion::CURRENT,
        abi_version: ABI_VERSION,
        module_id: ModuleId::new(module_id),
        schema_hash: schema_hash(),
    }
}

fn instruction(
    result: u32,
    opcode: OpcodeId,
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

/// `(1024 + 1024) * 1024` in pure SSA: the "hello world" of BSIR.
pub fn build_arithmetic_module() -> Module {
    let mut types = lbm_types::TypeTable::new();
    let u64_ty = types.push(TypeDefinition::new(TypeKind::U64));

    Module {
        header: base_header("lbm.example.arithmetic.0.1"),
        intent: IntentContract {
            intent_id: "intent.arithmetic".into(),
            goal: "compute (1024 + 1024) * 1024 in pure SSA".into(),
            input_contract: "no inputs".into(),
            output_contract: "one u64".into(),
            policy_hash: None,
        },
        types,
        functions: vec![Function {
            id: FunctionId(0),
            name_id: "main".into(),
            signature: FunctionSignature {
                params: vec![],
                returns: vec![u64_ty],
                effects: EffectSet::PURE,
            },
            entry: BlockId(0),
            blocks: vec![BasicBlock {
                id: BlockId(0),
                arguments: vec![],
                instructions: vec![
                    instruction(1, ids::CONST_U64, &[], Immediate::U64(1024)),
                    instruction(2, ids::ADD_U64, &[1, 1], Immediate::None),
                    instruction(3, ids::MUL_U64, &[2, 1], Immediate::None),
                ],
                terminator: Terminator::Return {
                    values: vec![ValueId(3)],
                },
            }],
        }],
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
            capability_call_limit: 4,
        },
    }
}

/// Reads `example.txt` through capability 0, hashes it with `HASH.SHA256` and
/// returns the digest. Demonstrates effect declaration, capability reference and
/// crypto opcode in one straight-line block.
pub fn build_file_digest_module() -> Module {
    let mut types = lbm_types::TypeTable::new();
    let _bytes_ty = types.push(TypeDefinition::new(TypeKind::Bytes {
        max_len: Some(1 << 20),
    }));
    let hash_ty = types.push(TypeDefinition::new(TypeKind::Hash256));

    Module {
        header: base_header("lbm.example.file-digest.0.1"),
        intent: IntentContract {
            intent_id: "intent.file-digest".into(),
            goal: "hash the contents of example.txt with SHA-256".into(),
            input_contract: "no inputs; reads example.txt via FILE_READ capability".into(),
            output_contract: "one hash256".into(),
            policy_hash: None,
        },
        types,
        functions: vec![Function {
            id: FunctionId(0),
            name_id: "digest_example_file".into(),
            signature: FunctionSignature {
                params: vec![],
                returns: vec![hash_ty],
                effects: EffectSet::FS_READ,
            },
            entry: BlockId(0),
            blocks: vec![BasicBlock {
                id: BlockId(0),
                arguments: vec![],
                instructions: vec![
                    instruction(1, ids::CONST_BYTES, &[], Immediate::Bytes(b"seed".to_vec())),
                    instruction(2, ids::CAP_CALL, &[1], Immediate::CapabilityRef(0)),
                    instruction(3, ids::HASH_SHA256, &[2], Immediate::None),
                ],
                terminator: Terminator::Return {
                    values: vec![ValueId(3)],
                },
            }],
        }],
        effects: EffectTable {
            declared: EffectSet::FS_READ,
        },
        capabilities: CapabilityTable {
            entries: vec![CapabilityGrant {
                capability_id: "cap-read-example".into(),
                resource_id: "example.txt".into(),
                operation: "FILE_READ".into(),
                scope: "example-data".into(),
                quota: 1,
                expiry: 0,
                delegation_policy: 0,
                revocation_id: "rev-example".into(),
            }],
        },
        resources: ResourceBudget {
            fuel_limit: 200_000,
            memory_limit: 65_536,
            timeout_ms: 1_000,
            input_limit: 4_096,
            output_limit: 4_096,
            capability_call_limit: 2,
        },
    }
}

/// Branching example: takes one u64 argument and returns `x * 2` if `x < 10`,
/// otherwise `x + 1`. Exercises block arguments, `COND_BRANCH` and two returns.
pub fn build_branch_module() -> Module {
    let mut types = lbm_types::TypeTable::new();
    let u64_ty = types.push(TypeDefinition::new(TypeKind::U64));

    let entry_args = vec![lbm_ir::BlockArgument {
        value: ValueId(1),
        ty: u64_ty,
    }];

    Module {
        header: base_header("lbm.example.branch.0.1"),
        intent: IntentContract {
            intent_id: "intent.branch".into(),
            goal: "if x < 10 return x * 2 else return x + 1".into(),
            input_contract: "one u64 argument".into(),
            output_contract: "one u64".into(),
            policy_hash: None,
        },
        types,
        functions: vec![Function {
            id: FunctionId(0),
            name_id: "classify".into(),
            signature: FunctionSignature {
                params: vec![u64_ty],
                returns: vec![u64_ty],
                effects: EffectSet::PURE,
            },
            entry: BlockId(0),
            blocks: vec![
                BasicBlock {
                    id: BlockId(0),
                    arguments: entry_args,
                    instructions: vec![
                        instruction(2, ids::CONST_U64, &[], Immediate::U64(10)),
                        instruction(3, ids::LT_U64, &[1, 2], Immediate::None),
                    ],
                    terminator: Terminator::CondBranch {
                        condition: ValueId(3),
                        then_block: BlockId(1),
                        then_args: vec![],
                        else_block: BlockId(2),
                        else_args: vec![],
                    },
                },
                BasicBlock {
                    id: BlockId(1),
                    arguments: vec![],
                    instructions: vec![
                        instruction(4, ids::CONST_U64, &[], Immediate::U64(2)),
                        instruction(5, ids::MUL_U64, &[1, 4], Immediate::None),
                    ],
                    terminator: Terminator::Return {
                        values: vec![ValueId(5)],
                    },
                },
                BasicBlock {
                    id: BlockId(2),
                    arguments: vec![],
                    instructions: vec![
                        instruction(6, ids::CONST_U64, &[], Immediate::U64(1)),
                        instruction(7, ids::ADD_U64, &[1, 6], Immediate::None),
                    ],
                    terminator: Terminator::Return {
                        values: vec![ValueId(7)],
                    },
                },
            ],
        }],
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

/// Returns `x / y`, trapping with a division-by-zero trap at runtime when `y`
/// is zero (a static verifier cannot decide the divisor).
pub fn build_division_module() -> Module {
    let mut types = lbm_types::TypeTable::new();
    let u64_ty = types.push(TypeDefinition::new(TypeKind::U64));

    Module {
        header: base_header("lbm.example.division.0.1"),
        intent: IntentContract {
            intent_id: "intent.division".into(),
            goal: "divide x by y using u64 division".into(),
            input_contract: "two u64 arguments (x, y)".into(),
            output_contract: "one u64 quotient".into(),
            policy_hash: None,
        },
        types,
        functions: vec![Function {
            id: FunctionId(0),
            name_id: "divide".into(),
            signature: FunctionSignature {
                params: vec![u64_ty, u64_ty],
                returns: vec![u64_ty],
                effects: EffectSet::PURE,
            },
            entry: BlockId(0),
            blocks: vec![BasicBlock {
                id: BlockId(0),
                arguments: vec![
                    lbm_ir::BlockArgument {
                        value: ValueId(1),
                        ty: u64_ty,
                    },
                    lbm_ir::BlockArgument {
                        value: ValueId(2),
                        ty: u64_ty,
                    },
                ],
                instructions: vec![instruction(3, ids::DIV_U64, &[1, 2], Immediate::None)],
                terminator: Terminator::Return {
                    values: vec![ValueId(3)],
                },
            }],
        }],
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

/// Emits a value through an `OUTPUT_EMIT` capability and returns its hash.
pub fn build_emit_module() -> Module {
    let mut types = lbm_types::TypeTable::new();
    let _bytes_ty = types.push(TypeDefinition::new(TypeKind::Bytes { max_len: None }));
    let hash_ty = types.push(TypeDefinition::new(TypeKind::Hash256));

    Module {
        header: base_header("lbm.example.emit.0.1"),
        intent: IntentContract {
            intent_id: "intent.emit".into(),
            goal: "emit a greeting and return its digest".into(),
            input_contract: "no inputs".into(),
            output_contract: "one hash256".into(),
            policy_hash: None,
        },
        types,
        functions: vec![Function {
            id: FunctionId(0),
            name_id: "emit_greeting".into(),
            signature: FunctionSignature {
                params: vec![],
                returns: vec![hash_ty],
                effects: EffectSet::PURE,
            },
            entry: BlockId(0),
            blocks: vec![BasicBlock {
                id: BlockId(0),
                arguments: vec![],
                instructions: vec![
                    instruction(
                        1,
                        ids::CONST_BYTES,
                        &[],
                        Immediate::Bytes(b"hello lbm".to_vec()),
                    ),
                    instruction(2, ids::CAP_CALL, &[1], Immediate::CapabilityRef(0)),
                    instruction(3, ids::HASH_SHA256, &[2], Immediate::None),
                ],
                terminator: Terminator::Return {
                    values: vec![ValueId(3)],
                },
            }],
        }],
        effects: EffectTable {
            declared: EffectSet::PURE,
        },
        capabilities: CapabilityTable {
            entries: vec![CapabilityGrant {
                capability_id: "cap-emit-stdout".into(),
                resource_id: "operator-console".into(),
                operation: "OUTPUT_EMIT".into(),
                scope: "console".into(),
                quota: 1,
                expiry: 0,
                delegation_policy: 0,
                revocation_id: "rev-emit".into(),
            }],
        },
        resources: ResourceBudget {
            fuel_limit: 200_000,
            memory_limit: 65_536,
            timeout_ms: 1_000,
            input_limit: 4_096,
            output_limit: 4_096,
            capability_call_limit: 2,
        },
    }
}

/// All example module names accepted by [`ExampleGenerator`].
pub const EXAMPLE_NAMES: [&str; 5] = ["arithmetic", "file-digest", "branch", "division", "emit"];

/// Deterministic generator used for tests, examples and CLI scaffolding.
#[derive(Clone, Debug, Default)]
pub struct ExampleGenerator;

impl ExampleGenerator {
    fn select(&self, intent: &IntentContract) -> Result<Module, GeneratorError> {
        let key = intent.intent_id.to_ascii_lowercase();
        let goal = intent.goal.to_ascii_lowercase();
        if key.contains("arithmetic") || goal.contains("arithmetic") {
            Ok(build_arithmetic_module())
        } else if key.contains("digest") || goal.contains("digest") || goal.contains("hash") {
            Ok(build_file_digest_module())
        } else if key.contains("branch") {
            Ok(build_branch_module())
        } else if key.contains("division") {
            Ok(build_division_module())
        } else if key.contains("emit") {
            Ok(build_emit_module())
        } else {
            Err(GeneratorError::UnknownIntent(intent.intent_id.clone()))
        }
    }

    fn check_policy(module: &Module, policy: &GenerationPolicy) -> Result<(), GeneratorError> {
        check_generation_policy(module, policy)
    }
}

/// Generator-side policy screen: the generator refuses to emit a module that
/// would obviously violate its own generation policy. This is a convenience
/// only — the independent verifier still checks the module against the
/// receiver's `VerifyPolicy`.
pub(crate) fn check_generation_policy(
    module: &Module,
    policy: &GenerationPolicy,
) -> Result<(), GeneratorError> {
    if !policy.allowed_effects.contains(module.effects.declared) {
        return Err(GeneratorError::PolicyViolation(format!(
            "module declares {} but generator policy allows {}",
            module.effects.declared, policy.allowed_effects
        )));
    }
    if module.resources.fuel_limit > policy.fuel_limit {
        return Err(GeneratorError::PolicyViolation(
            "module fuel budget exceeds generator policy".into(),
        ));
    }
    if module.resources.memory_limit > policy.memory_limit {
        return Err(GeneratorError::PolicyViolation(
            "module memory budget exceeds generator policy".into(),
        ));
    }
    Ok(())
}

impl ModuleGenerator for ExampleGenerator {
    fn generate_ir(
        &self,
        intent: &IntentContract,
        policy: &GenerationPolicy,
    ) -> Result<Module, GeneratorError> {
        let module = self.select(intent)?;
        Self::check_policy(&module, policy)?;
        Ok(module)
    }

    fn generate_binary(
        &self,
        intent: &IntentContract,
        policy: &GenerationPolicy,
    ) -> Result<Vec<u8>, GeneratorError> {
        let module = self.generate_ir(intent, policy)?;
        Ok(encode_module(&module)?)
    }
}

/// Canonicalize and encode without going through the trait object, for tools.
pub fn encode_example(module: &Module) -> Result<Vec<u8>, GeneratorError> {
    let canonical = canonicalize(module.clone())?;
    Ok(canonical.bytes().to_vec())
}

/// Build an [`IntentContract`] for one of [`EXAMPLE_NAMES`].
pub fn example_intent(name: &str) -> Result<IntentContract, GeneratorError> {
    match name {
        "arithmetic" => Ok(IntentContract {
            intent_id: "intent.arithmetic".into(),
            goal: "compute arithmetic".into(),
            input_contract: "no inputs".into(),
            output_contract: "one u64".into(),
            policy_hash: None,
        }),
        "file-digest" => Ok(IntentContract {
            intent_id: "intent.file-digest".into(),
            goal: "hash a file".into(),
            input_contract: "none".into(),
            output_contract: "one hash256".into(),
            policy_hash: None,
        }),
        "branch" => Ok(IntentContract {
            intent_id: "intent.branch".into(),
            goal: "branch on input".into(),
            input_contract: "one u64".into(),
            output_contract: "one u64".into(),
            policy_hash: None,
        }),
        "division" => Ok(IntentContract {
            intent_id: "intent.division".into(),
            goal: "divide two integers".into(),
            input_contract: "two u64".into(),
            output_contract: "one u64".into(),
            policy_hash: None,
        }),
        "emit" => Ok(IntentContract {
            intent_id: "intent.emit".into(),
            goal: "emit output".into(),
            input_contract: "none".into(),
            output_contract: "one hash256".into(),
            policy_hash: None,
        }),
        other => Err(GeneratorError::UnknownIntent(other.to_string())),
    }
}

/// Helper to reference the arithmetic type table ids in tests/tools.
pub fn u64_type() -> TypeId {
    TypeId(0)
}
