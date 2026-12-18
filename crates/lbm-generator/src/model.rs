//! Model-driven generation.
//!
//! An AI model (or a deterministic stand-in such as [`RuleModel`]) produces a
//! declarative [`ProgramPlan`] — a small JSON document describing types,
//! blocks, SSA operations and terminators. The plan is **data, not authority**:
//!
//! * it cannot declare verification results, grants or fees;
//! * it cannot name an opcode outside the registry;
//! * lowering to BSIR is mechanical and never checks semantics — the
//!   independent verifier is the only thing that turns a generated module
//!   into a `VerifiedModule`;
//! * generator policy is a screen (declared effects, fuel and memory ceilings)
//!   that refuses plans whose declared budget already exceeds the generation
//!   contract.
//!
//! Two generation modes share the same plan:
//!
//! * **IR mode** lowers the plan to BSIR and hands the module to the
//!   canonicalizer / encoder.
//! * **Direct-binary mode** lowers the plan to BSIR as well, then assembles a
//!   raw LBM container itself (sections deliberately emitted in reverse
//!   order) that the receiver must still parse, canonicalize and verify.

use lbm_canonical::{CanonicalError, encode_section_bodies};
use lbm_core::{
    ABI_VERSION, BlockId, EffectSet, FunctionId, ModuleVersion, TrapCode, TypeId, ValueId,
};
use lbm_hash::{schema_hash, section_hash};
use lbm_ir::{
    BasicBlock, BlockArgument, CapabilityGrant, CapabilityTable, EffectTable, Function,
    FunctionSignature, Immediate, Instruction, IntentContract, Module, ModuleHeader, ModuleId,
    ResourceBudget, Terminator,
};
use lbm_opcode::ids;
use lbm_types::{TypeDefinition, TypeKind};
use serde::{Deserialize, Serialize};

use crate::{GenerationPolicy, GeneratorError, ModuleGenerator, check_generation_policy};

// ---------------------------------------------------------------------------
// Plan types (JSON boundary format)
// ---------------------------------------------------------------------------

/// Value types available in a declarative program plan.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PlanType {
    /// 64-bit unsigned integer.
    U64,
    /// Boolean.
    Bool,
    /// Byte string.
    Bytes,
    /// 256-bit hash.
    Hash256,
}

impl PlanType {
    /// Fixed type-table slot for each plan type. The table always contains
    /// all four entries in this order, so lowering is deterministic.
    fn type_id(self) -> TypeId {
        match self {
            Self::U64 => TypeId(0),
            Self::Bool => TypeId(1),
            Self::Bytes => TypeId(2),
            Self::Hash256 => TypeId(3),
        }
    }

    fn definition(self) -> TypeDefinition {
        let kind = match self {
            Self::U64 => TypeKind::U64,
            Self::Bool => TypeKind::Bool,
            Self::Bytes => TypeKind::Bytes { max_len: None },
            Self::Hash256 => TypeKind::Hash256,
        };
        TypeDefinition::new(kind)
    }
}

/// A block argument in a plan: value number and type.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlanArg {
    /// Value number bound by the block argument.
    pub value: u32,
    /// Type of the bound value.
    pub ty: PlanType,
}

/// One non-terminator operation. Every variant maps to exactly one registered
/// opcode; the variant name is the JSON `op` tag.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum PlanOp {
    /// Push a `u64` constant into `result`.
    ConstU64 {
        /// Value number defined.
        result: u32,
        /// Constant value.
        value: u64,
    },
    /// Push a byte-string constant (hex or ASCII per plan encoding) into `result`.
    ConstBytes {
        /// Value number defined.
        result: u32,
        /// Encoded byte string.
        bytes: String,
    },
    /// `result = lhs + rhs` (traps on overflow).
    AddU64 {
        /// Value number defined.
        result: u32,
        /// Left operand value number.
        lhs: u32,
        /// Right operand value number.
        rhs: u32,
    },
    /// `result = lhs - rhs` (traps on underflow).
    SubU64 {
        /// Value number defined.
        result: u32,
        /// Left operand value number.
        lhs: u32,
        /// Right operand value number.
        rhs: u32,
    },
    /// `result = lhs * rhs` (traps on overflow).
    MulU64 {
        /// Value number defined.
        result: u32,
        /// Left operand value number.
        lhs: u32,
        /// Right operand value number.
        rhs: u32,
    },
    /// `result = lhs / rhs` (traps on zero divisor).
    DivU64 {
        /// Value number defined.
        result: u32,
        /// Dividend value number.
        lhs: u32,
        /// Divisor value number.
        rhs: u32,
    },
    /// `result = (lhs == rhs)`.
    EqU64 {
        /// Value number defined.
        result: u32,
        /// Left operand value number.
        lhs: u32,
        /// Right operand value number.
        rhs: u32,
    },
    /// `result = (lhs < rhs)`.
    LtU64 {
        /// Value number defined.
        result: u32,
        /// Left operand value number.
        lhs: u32,
        /// Right operand value number.
        rhs: u32,
    },
    /// `result = SHA-256(input)`.
    HashSha256 {
        /// Value number defined.
        result: u32,
        /// Input bytes value number.
        input: u32,
    },
    /// Call capability table entry `capability` with bytes `argument`.
    CapCall {
        /// Value number defined.
        result: u32,
        /// Argument bytes value number.
        argument: u32,
        /// Capability table index.
        capability: u32,
    },
    /// Acyclic internal call (0.1.1 `CALL`). `args` are the callee's
    /// parameters in order and `result` takes its single return value.
    Call {
        /// Value number defined with the callee's return value.
        result: u32,
        /// Callee function id.
        function: u32,
        /// Argument value numbers in parameter order.
        #[serde(default)]
        args: Vec<u32>,
    },
    /// Loop header marker declaring the iteration bound.
    LoopBound {
        /// Maximum number of loop iterations.
        max_iterations: u64,
    },
}

/// Block terminators in a plan.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum PlanTerminator {
    /// Return the listed values from the function.
    Return {
        /// Returned value numbers.
        #[serde(default)]
        values: Vec<u32>,
    },
    /// Unconditional branch.
    Branch {
        /// Target block id.
        target: u32,
        /// Target block arguments.
        #[serde(default)]
        args: Vec<u32>,
    },
    /// Conditional branch on a boolean value.
    CondBranch {
        /// Boolean condition value number.
        condition: u32,
        /// Block taken when true.
        then_block: u32,
        /// Arguments passed to `then_block`.
        #[serde(default)]
        then_args: Vec<u32>,
        /// Block taken when false.
        else_block: u32,
        /// Arguments passed to `else_block`.
        #[serde(default)]
        else_args: Vec<u32>,
    },
    /// Explicit trap.
    Trap {
        /// Trap code (defaults to `EXPLICIT`).
        #[serde(default = "default_trap_code")]
        code: u32,
    },
}

fn default_trap_code() -> u32 {
    lbm_core::trap::EXPLICIT.raw()
}

/// One basic block of a plan.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlanBlock {
    /// Block id.
    pub id: u32,
    /// Block arguments.
    #[serde(default)]
    pub args: Vec<PlanArg>,
    /// Operations in order.
    #[serde(default)]
    pub ops: Vec<PlanOp>,
    /// Terminator ending the block.
    pub terminator: PlanTerminator,
}

/// One function of a plan.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlanFunction {
    /// Function id (unique within the plan).
    #[serde(default)]
    pub id: u32,
    /// Function name.
    #[serde(default)]
    pub name: String,
    /// Parameter types in order.
    #[serde(default)]
    pub params: Vec<PlanType>,
    /// Return types in order.
    #[serde(default)]
    pub returns: Vec<PlanType>,
    /// Effect names the function declares. The verifier checks these against
    /// the instructions actually executed.
    #[serde(default)]
    pub effects: Vec<String>,
    /// The first block is the entry block.
    pub blocks: Vec<PlanBlock>,
}

/// One capability grant requested by a plan.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlanCapability {
    /// Capability kind from the MVP vocabulary.
    pub capability_id: String,
    /// Target resource identifier.
    pub resource_id: String,
    /// Operation requested.
    pub operation: String,
    /// Scope of the grant (defaults to `*`).
    #[serde(default = "default_scope")]
    pub scope: String,
    /// Usage quota (defaults to 1).
    #[serde(default = "default_quota")]
    pub quota: u64,
    /// Expiry logical time (0 = never).
    #[serde(default)]
    pub expiry: u64,
    /// Opaque delegation policy tag.
    #[serde(default)]
    pub delegation_policy: u8,
    /// Revocation identifier (empty = none).
    #[serde(default)]
    pub revocation_id: String,
}

fn default_scope() -> String {
    "*".into()
}

fn default_quota() -> u64 {
    1
}

/// Resource budget declared by a plan.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlanResources {
    /// Fuel limit.
    #[serde(default = "default_fuel_limit")]
    pub fuel_limit: u64,
    /// Memory limit in bytes.
    #[serde(default = "default_memory_limit")]
    pub memory_limit: u64,
    /// Wall-clock timeout in milliseconds.
    #[serde(default = "default_timeout_ms")]
    pub timeout_ms: u64,
    /// Input size limit in bytes.
    #[serde(default = "default_input_limit")]
    pub input_limit: u64,
    /// Output size limit in bytes.
    #[serde(default = "default_output_limit")]
    pub output_limit: u64,
    /// Capability call limit.
    #[serde(default = "default_capability_call_limit")]
    pub capability_call_limit: u32,
}

fn default_fuel_limit() -> u64 {
    100_000
}
fn default_memory_limit() -> u64 {
    65_536
}
fn default_timeout_ms() -> u64 {
    1_000
}
fn default_input_limit() -> u64 {
    4_096
}
fn default_output_limit() -> u64 {
    4_096
}
fn default_capability_call_limit() -> u32 {
    4
}

impl Default for PlanResources {
    fn default() -> Self {
        Self {
            fuel_limit: default_fuel_limit(),
            memory_limit: default_memory_limit(),
            timeout_ms: default_timeout_ms(),
            input_limit: default_input_limit(),
            output_limit: default_output_limit(),
            capability_call_limit: default_capability_call_limit(),
        }
    }
}

impl PlanResources {
    fn to_budget(&self) -> ResourceBudget {
        ResourceBudget {
            fuel_limit: self.fuel_limit,
            memory_limit: self.memory_limit,
            timeout_ms: self.timeout_ms,
            input_limit: self.input_limit,
            output_limit: self.output_limit,
            capability_call_limit: self.capability_call_limit,
        }
    }
}

/// A complete declarative program plan.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProgramPlan {
    /// Logical module id.
    #[serde(default)]
    pub module_id: String,
    /// Module-level declared effects. When empty, the union of function
    /// declarations is used.
    #[serde(default)]
    pub declared_effects: Vec<String>,
    /// Capability grants requested.
    #[serde(default)]
    pub capabilities: Vec<PlanCapability>,
    /// Functions in declaration order.
    pub functions: Vec<PlanFunction>,
    /// Resource budget.
    #[serde(default)]
    pub resources: PlanResources,
}

impl ProgramPlan {
    /// Parse a plan from its JSON representation.
    pub fn from_json(json: &str) -> Result<Self, GeneratorError> {
        serde_json::from_str(json).map_err(|error| GeneratorError::InvalidPlan(error.to_string()))
    }

    /// Serialize the plan to JSON.
    pub fn to_json(&self) -> Result<String, GeneratorError> {
        serde_json::to_string(self).map_err(|error| GeneratorError::InvalidPlan(error.to_string()))
    }
}

/// Parse effect names (`PURE`, `FS_READ`, ...) into an [`EffectSet`].
pub fn parse_effects(names: &[String]) -> Result<EffectSet, GeneratorError> {
    let mut effects = EffectSet::PURE;
    for name in names {
        let parsed = match name.as_str() {
            "PURE" | "NONE" => EffectSet::PURE,
            "FS_READ" => EffectSet::FS_READ,
            "FS_WRITE" => EffectSet::FS_WRITE,
            "NET_CONNECT" => EffectSet::NET_CONNECT,
            "NET_SEND" => EffectSet::NET_SEND,
            "CLOCK_READ" => EffectSet::CLOCK_READ,
            "RANDOM_READ" => EffectSet::RANDOM_READ,
            "PROCESS_SPAWN" => EffectSet::PROCESS_SPAWN,
            "CRYPTO_SIGN" => EffectSet::CRYPTO_SIGN,
            "STATE_MUTATE" => EffectSet::STATE_MUTATE,
            other => {
                return Err(GeneratorError::InvalidPlan(format!(
                    "unknown effect name '{other}'"
                )));
            }
        };
        effects = effects.union(parsed);
    }
    Ok(effects)
}

// ---------------------------------------------------------------------------
// Lowering: plan -> BSIR
// ---------------------------------------------------------------------------

/// Mechanically lower a plan to a BSIR [`Module`]. No semantic check happens
/// here: malformed control flow, undefined values or undeclared effects are
/// left for the verifier to reject.
pub fn lower_plan(plan: &ProgramPlan, intent: &IntentContract) -> Result<Module, GeneratorError> {
    let mut types = lbm_types::TypeTable::new();
    for plan_type in [
        PlanType::U64,
        PlanType::Bool,
        PlanType::Bytes,
        PlanType::Hash256,
    ] {
        types.push(plan_type.definition());
    }

    let capabilities = CapabilityTable {
        entries: plan
            .capabilities
            .iter()
            .map(|capability| CapabilityGrant {
                capability_id: capability.capability_id.clone(),
                resource_id: capability.resource_id.clone(),
                operation: capability.operation.clone(),
                scope: capability.scope.clone(),
                quota: capability.quota,
                expiry: capability.expiry,
                delegation_policy: capability.delegation_policy,
                revocation_id: capability.revocation_id.clone(),
            })
            .collect(),
    };

    let mut functions = Vec::with_capacity(plan.functions.len());
    let mut union_effects = EffectSet::PURE;
    for (index, function) in plan.functions.iter().enumerate() {
        let effects = parse_effects(&function.effects)?;
        union_effects = union_effects.union(effects);
        let blocks = function
            .blocks
            .iter()
            .map(lower_block)
            .collect::<Result<Vec<_>, _>>()?;
        let entry = blocks.first().map(|block| block.id).unwrap_or(BlockId(0));
        functions.push(Function {
            id: FunctionId(function.id),
            name_id: if function.name.is_empty() {
                format!("f{index}")
            } else {
                function.name.clone()
            },
            signature: FunctionSignature {
                params: function.params.iter().map(|ty| ty.type_id()).collect(),
                returns: function.returns.iter().map(|ty| ty.type_id()).collect(),
                effects,
            },
            entry,
            blocks,
        });
    }

    let declared = if plan.declared_effects.is_empty() {
        union_effects
    } else {
        parse_effects(&plan.declared_effects)?
    };
    let module_id = if plan.module_id.is_empty() {
        intent.intent_id.clone()
    } else {
        plan.module_id.clone()
    };

    Ok(Module {
        header: ModuleHeader {
            version: ModuleVersion::CURRENT,
            abi_version: ABI_VERSION,
            module_id: ModuleId::new(module_id),
            schema_hash: schema_hash(),
        },
        intent: intent.clone(),
        types,
        functions,
        effects: EffectTable { declared },
        capabilities,
        resources: plan.resources.to_budget(),
    })
}

fn lower_block(block: &PlanBlock) -> Result<BasicBlock, GeneratorError> {
    let arguments = block
        .args
        .iter()
        .map(|argument| BlockArgument {
            value: ValueId(argument.value),
            ty: argument.ty.type_id(),
        })
        .collect();
    let instructions = block
        .ops
        .iter()
        .map(lower_op)
        .collect::<Result<Vec<_>, _>>()?;
    let terminator = match &block.terminator {
        PlanTerminator::Return { values } => Terminator::Return {
            values: values.iter().map(|value| ValueId(*value)).collect(),
        },
        PlanTerminator::Branch { target, args } => Terminator::Branch {
            target: BlockId(*target),
            args: args.iter().map(|value| ValueId(*value)).collect(),
        },
        PlanTerminator::CondBranch {
            condition,
            then_block,
            then_args,
            else_block,
            else_args,
        } => Terminator::CondBranch {
            condition: ValueId(*condition),
            then_block: BlockId(*then_block),
            then_args: then_args.iter().map(|value| ValueId(*value)).collect(),
            else_block: BlockId(*else_block),
            else_args: else_args.iter().map(|value| ValueId(*value)).collect(),
        },
        PlanTerminator::Trap { code } => Terminator::Trap {
            code: TrapCode(*code),
        },
    };
    Ok(BasicBlock {
        id: BlockId(block.id),
        arguments,
        instructions,
        terminator,
    })
}

fn lower_op(op: &PlanOp) -> Result<Instruction, GeneratorError> {
    let binary = |result: u32, lhs: u32, rhs: u32, opcode: lbm_core::OpcodeId| -> Instruction {
        Instruction {
            result: Some(ValueId(result)),
            opcode,
            operands: vec![ValueId(lhs), ValueId(rhs)],
            immediate: Immediate::None,
        }
    };
    let instruction = match op {
        PlanOp::ConstU64 { result, value } => Instruction {
            result: Some(ValueId(*result)),
            opcode: ids::CONST_U64,
            operands: vec![],
            immediate: Immediate::U64(*value),
        },
        PlanOp::ConstBytes { result, bytes } => Instruction {
            result: Some(ValueId(*result)),
            opcode: ids::CONST_BYTES,
            operands: vec![],
            immediate: Immediate::Bytes(bytes.as_bytes().to_vec()),
        },
        PlanOp::AddU64 { result, lhs, rhs } => binary(*result, *lhs, *rhs, ids::ADD_U64),
        PlanOp::SubU64 { result, lhs, rhs } => binary(*result, *lhs, *rhs, ids::SUB_U64),
        PlanOp::MulU64 { result, lhs, rhs } => binary(*result, *lhs, *rhs, ids::MUL_U64),
        PlanOp::DivU64 { result, lhs, rhs } => binary(*result, *lhs, *rhs, ids::DIV_U64),
        PlanOp::EqU64 { result, lhs, rhs } => binary(*result, *lhs, *rhs, ids::EQ_U64),
        PlanOp::LtU64 { result, lhs, rhs } => binary(*result, *lhs, *rhs, ids::LT_U64),
        PlanOp::HashSha256 { result, input } => Instruction {
            result: Some(ValueId(*result)),
            opcode: ids::HASH_SHA256,
            operands: vec![ValueId(*input)],
            immediate: Immediate::None,
        },
        PlanOp::CapCall {
            result,
            argument,
            capability,
        } => Instruction {
            result: Some(ValueId(*result)),
            opcode: ids::CAP_CALL,
            operands: vec![ValueId(*argument)],
            immediate: Immediate::CapabilityRef(*capability),
        },
        PlanOp::Call {
            result,
            function,
            args,
        } => Instruction {
            result: Some(ValueId(*result)),
            opcode: ids::CALL,
            operands: args.iter().map(|value| ValueId(*value)).collect(),
            immediate: Immediate::U64(u64::from(*function)),
        },
        PlanOp::LoopBound { max_iterations } => Instruction {
            result: None,
            opcode: ids::LOOP_BOUND,
            operands: vec![],
            immediate: Immediate::U64(*max_iterations),
        },
    };
    Ok(instruction)
}

// ---------------------------------------------------------------------------
// Direct-binary mode: container assembly owned by the generator
// ---------------------------------------------------------------------------

/// Assemble a raw LBM container around the module's section bodies.
///
/// Sections are deliberately emitted in **reverse** type order: the receiver's
/// parser accepts any section order and the canonicalizer restores the
/// canonical layout, so the resulting canonical bytes and `ModuleHash` are
/// identical to the IR mode. The generator never claims these bytes are
/// canonical or verified.
pub fn encode_direct_container(module: &Module) -> Result<Vec<u8>, GeneratorError> {
    let mut sections = encode_section_bodies(module)?;
    sections.sort_by_key(|(section_type, _)| section_type.code());
    sections.reverse();

    let table_offset = lbm_binary::HEADER_SIZE as u64;
    let table_bytes = (sections.len() as u64)
        .checked_mul(lbm_binary::SECTION_ENTRY_SIZE as u64)
        .ok_or_else(|| GeneratorError::InvalidPlan("section table size overflow".into()))?;
    let mut cursor = table_offset
        .checked_add(table_bytes)
        .ok_or_else(|| GeneratorError::InvalidPlan("section table offset overflow".into()))?;

    let mut entries = Vec::with_capacity(sections.len());
    for (section_type, body) in &sections {
        let length = body.len() as u64;
        entries.push(lbm_binary::SectionEntry::new(
            section_type.code(),
            0,
            cursor,
            length,
            section_hash(section_type.code(), body),
        ));
        cursor = cursor
            .checked_add(length)
            .ok_or_else(|| GeneratorError::InvalidPlan("section offset overflow".into()))?;
    }

    let header = lbm_binary::Header::default();
    let section_count = u32::try_from(sections.len())
        .map_err(|_| GeneratorError::InvalidPlan("too many sections".into()))?;
    let header_bytes = lbm_binary::encode_header(&header, section_count, table_offset)
        .map_err(CanonicalError::from)?;

    let mut out = Vec::with_capacity(cursor as usize);
    out.extend_from_slice(&header_bytes);
    for entry in &entries {
        out.extend_from_slice(&entry.encode());
    }
    for (_, body) in &sections {
        out.extend_from_slice(body);
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// Model interface and generator
// ---------------------------------------------------------------------------

/// The AI-model boundary: given an intent and the generation policy, produce
/// a declarative program plan. Implementations may call a language model, a
/// template library or a deterministic rule set; they never hold a verifier.
pub trait IntentModel {
    /// Propose a plan for `intent` under `policy`.
    fn plan(
        &self,
        intent: &IntentContract,
        policy: &GenerationPolicy,
    ) -> Result<ProgramPlan, GeneratorError>;
}

/// A model that always returns one fixed plan (useful for tests, SDK callers
/// that parsed a plan from JSON, and reproducible replays).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PlanModel {
    /// The fixed plan returned on every call.
    pub plan: ProgramPlan,
}

impl IntentModel for PlanModel {
    fn plan(
        &self,
        _intent: &IntentContract,
        _policy: &GenerationPolicy,
    ) -> Result<ProgramPlan, GeneratorError> {
        Ok(self.plan.clone())
    }
}

/// Dual-mode generator backed by an [`IntentModel`].
#[derive(Clone, Debug, Default)]
pub struct ModelGenerator<M: IntentModel> {
    model: M,
}

impl<M: IntentModel> ModelGenerator<M> {
    /// Wrap an intent model.
    pub fn new(model: M) -> Self {
        Self { model }
    }

    /// Borrow the wrapped model.
    pub fn model(&self) -> &M {
        &self.model
    }
}

impl<M: IntentModel> ModuleGenerator for ModelGenerator<M> {
    fn generate_ir(
        &self,
        intent: &IntentContract,
        policy: &GenerationPolicy,
    ) -> Result<Module, GeneratorError> {
        let plan = self.model.plan(intent, policy)?;
        let module = lower_plan(&plan, intent)?;
        check_generation_policy(&module, policy)?;
        Ok(module)
    }

    fn generate_binary(
        &self,
        intent: &IntentContract,
        policy: &GenerationPolicy,
    ) -> Result<Vec<u8>, GeneratorError> {
        let plan = self.model.plan(intent, policy)?;
        let module = lower_plan(&plan, intent)?;
        check_generation_policy(&module, policy)?;
        encode_direct_container(&module)
    }
}

// ---------------------------------------------------------------------------
// Deterministic rule-based model
// ---------------------------------------------------------------------------

/// Deterministic stand-in for a model: maps intent keywords to hand-written
/// plans. Covers the same scenarios as [`crate::ExampleGenerator`] plus a
/// bounded-loop plan (`sum`).
#[derive(Clone, Debug, Default)]
pub struct RuleModel;

impl RuleModel {
    fn select(&self, intent: &IntentContract) -> Result<ProgramPlan, GeneratorError> {
        let key = format!(
            "{} {}",
            intent.intent_id.to_ascii_lowercase(),
            intent.goal.to_ascii_lowercase()
        );
        if key.contains("arithmetic") {
            Ok(arithmetic_plan())
        } else if key.contains("digest") || key.contains("hash") {
            Ok(file_digest_plan())
        } else if key.contains("branch") {
            Ok(branch_plan())
        } else if key.contains("division") {
            Ok(division_plan())
        } else if key.contains("emit") {
            Ok(emit_plan())
        } else if key.contains("sum") || key.contains("loop") {
            Ok(sum_plan(8))
        } else {
            Err(GeneratorError::UnknownIntent(intent.intent_id.clone()))
        }
    }
}

impl IntentModel for RuleModel {
    fn plan(
        &self,
        intent: &IntentContract,
        _policy: &GenerationPolicy,
    ) -> Result<ProgramPlan, GeneratorError> {
        self.select(intent)
    }
}

fn u64_plan_function(
    name: &str,
    params: Vec<PlanType>,
    returns: Vec<PlanType>,
    blocks: Vec<PlanBlock>,
) -> PlanFunction {
    PlanFunction {
        id: 0,
        name: name.into(),
        params,
        returns,
        effects: vec![],
        blocks,
    }
}

fn arithmetic_plan() -> ProgramPlan {
    ProgramPlan {
        module_id: "lbm.plan.arithmetic".into(),
        declared_effects: vec!["PURE".into()],
        capabilities: vec![],
        functions: vec![u64_plan_function(
            "main",
            vec![],
            vec![PlanType::U64],
            vec![PlanBlock {
                id: 0,
                args: vec![],
                ops: vec![
                    PlanOp::ConstU64 {
                        result: 1,
                        value: 1024,
                    },
                    PlanOp::AddU64 {
                        result: 2,
                        lhs: 1,
                        rhs: 1,
                    },
                    PlanOp::MulU64 {
                        result: 3,
                        lhs: 2,
                        rhs: 1,
                    },
                ],
                terminator: PlanTerminator::Return { values: vec![3] },
            }],
        )],
        resources: PlanResources::default(),
    }
}

fn file_digest_plan() -> ProgramPlan {
    ProgramPlan {
        module_id: "lbm.plan.file-digest".into(),
        declared_effects: vec!["FS_READ".into()],
        capabilities: vec![PlanCapability {
            capability_id: "cap-read-example".into(),
            resource_id: "example.txt".into(),
            operation: "FILE_READ".into(),
            scope: "example-data".into(),
            quota: 1,
            expiry: 0,
            delegation_policy: 0,
            revocation_id: "rev-example".into(),
        }],
        functions: vec![PlanFunction {
            id: 0,
            name: "digest_example_file".into(),
            params: vec![],
            returns: vec![PlanType::Hash256],
            effects: vec!["FS_READ".into()],
            blocks: vec![PlanBlock {
                id: 0,
                args: vec![],
                ops: vec![
                    PlanOp::ConstBytes {
                        result: 1,
                        bytes: "seed".into(),
                    },
                    PlanOp::CapCall {
                        result: 2,
                        argument: 1,
                        capability: 0,
                    },
                    PlanOp::HashSha256 {
                        result: 3,
                        input: 2,
                    },
                ],
                terminator: PlanTerminator::Return { values: vec![3] },
            }],
        }],
        resources: PlanResources::default(),
    }
}

fn branch_plan() -> ProgramPlan {
    ProgramPlan {
        module_id: "lbm.plan.branch".into(),
        declared_effects: vec!["PURE".into()],
        capabilities: vec![],
        functions: vec![u64_plan_function(
            "classify",
            vec![PlanType::U64],
            vec![PlanType::U64],
            vec![
                PlanBlock {
                    id: 0,
                    args: vec![PlanArg {
                        value: 1,
                        ty: PlanType::U64,
                    }],
                    ops: vec![
                        PlanOp::ConstU64 {
                            result: 2,
                            value: 10,
                        },
                        PlanOp::LtU64 {
                            result: 3,
                            lhs: 1,
                            rhs: 2,
                        },
                    ],
                    terminator: PlanTerminator::CondBranch {
                        condition: 3,
                        then_block: 1,
                        then_args: vec![],
                        else_block: 2,
                        else_args: vec![],
                    },
                },
                PlanBlock {
                    id: 1,
                    args: vec![],
                    ops: vec![
                        PlanOp::ConstU64 {
                            result: 4,
                            value: 2,
                        },
                        PlanOp::MulU64 {
                            result: 5,
                            lhs: 1,
                            rhs: 4,
                        },
                    ],
                    terminator: PlanTerminator::Return { values: vec![5] },
                },
                PlanBlock {
                    id: 2,
                    args: vec![],
                    ops: vec![
                        PlanOp::ConstU64 {
                            result: 6,
                            value: 1,
                        },
                        PlanOp::AddU64 {
                            result: 7,
                            lhs: 1,
                            rhs: 6,
                        },
                    ],
                    terminator: PlanTerminator::Return { values: vec![7] },
                },
            ],
        )],
        resources: PlanResources::default(),
    }
}

fn division_plan() -> ProgramPlan {
    ProgramPlan {
        module_id: "lbm.plan.division".into(),
        declared_effects: vec!["PURE".into()],
        capabilities: vec![],
        functions: vec![u64_plan_function(
            "divide",
            vec![PlanType::U64, PlanType::U64],
            vec![PlanType::U64],
            vec![PlanBlock {
                id: 0,
                args: vec![
                    PlanArg {
                        value: 1,
                        ty: PlanType::U64,
                    },
                    PlanArg {
                        value: 2,
                        ty: PlanType::U64,
                    },
                ],
                ops: vec![PlanOp::DivU64 {
                    result: 3,
                    lhs: 1,
                    rhs: 2,
                }],
                terminator: PlanTerminator::Return { values: vec![3] },
            }],
        )],
        resources: PlanResources::default(),
    }
}

fn emit_plan() -> ProgramPlan {
    ProgramPlan {
        module_id: "lbm.plan.emit".into(),
        declared_effects: vec!["PURE".into()],
        capabilities: vec![PlanCapability {
            capability_id: "cap-emit-stdout".into(),
            resource_id: "operator-console".into(),
            operation: "OUTPUT_EMIT".into(),
            scope: "console".into(),
            quota: 1,
            expiry: 0,
            delegation_policy: 0,
            revocation_id: "rev-emit".into(),
        }],
        functions: vec![PlanFunction {
            id: 0,
            name: "emit_greeting".into(),
            params: vec![],
            returns: vec![PlanType::Hash256],
            effects: vec!["PURE".into()],
            blocks: vec![PlanBlock {
                id: 0,
                args: vec![],
                ops: vec![
                    PlanOp::ConstBytes {
                        result: 1,
                        bytes: "hello lbm".into(),
                    },
                    PlanOp::CapCall {
                        result: 2,
                        argument: 1,
                        capability: 0,
                    },
                    PlanOp::HashSha256 {
                        result: 3,
                        input: 2,
                    },
                ],
                terminator: PlanTerminator::Return { values: vec![3] },
            }],
        }],
        resources: PlanResources::default(),
    }
}

/// Bounded loop plan: `sum_to(n)` with an explicit `LOOP.BOUND`.
fn sum_plan(bound: u64) -> ProgramPlan {
    ProgramPlan {
        module_id: "lbm.plan.sum".into(),
        declared_effects: vec!["PURE".into()],
        capabilities: vec![],
        functions: vec![u64_plan_function(
            "sum_to",
            vec![PlanType::U64],
            vec![PlanType::U64],
            vec![
                PlanBlock {
                    id: 0,
                    args: vec![PlanArg {
                        value: 1,
                        ty: PlanType::U64,
                    }],
                    ops: vec![PlanOp::ConstU64 {
                        result: 2,
                        value: 0,
                    }],
                    terminator: PlanTerminator::Branch {
                        target: 1,
                        args: vec![1, 2],
                    },
                },
                PlanBlock {
                    id: 1,
                    args: vec![
                        PlanArg {
                            value: 10,
                            ty: PlanType::U64,
                        },
                        PlanArg {
                            value: 11,
                            ty: PlanType::U64,
                        },
                    ],
                    ops: vec![
                        PlanOp::LoopBound {
                            max_iterations: bound,
                        },
                        PlanOp::EqU64 {
                            result: 14,
                            lhs: 10,
                            rhs: 2,
                        },
                    ],
                    terminator: PlanTerminator::CondBranch {
                        condition: 14,
                        then_block: 2,
                        then_args: vec![11],
                        else_block: 3,
                        else_args: vec![10, 11],
                    },
                },
                PlanBlock {
                    id: 2,
                    args: vec![PlanArg {
                        value: 16,
                        ty: PlanType::U64,
                    }],
                    ops: vec![],
                    terminator: PlanTerminator::Return { values: vec![16] },
                },
                PlanBlock {
                    id: 3,
                    args: vec![
                        PlanArg {
                            value: 17,
                            ty: PlanType::U64,
                        },
                        PlanArg {
                            value: 18,
                            ty: PlanType::U64,
                        },
                    ],
                    ops: vec![
                        PlanOp::ConstU64 {
                            result: 12,
                            value: 1,
                        },
                        PlanOp::SubU64 {
                            result: 13,
                            lhs: 17,
                            rhs: 12,
                        },
                        PlanOp::AddU64 {
                            result: 19,
                            lhs: 18,
                            rhs: 17,
                        },
                    ],
                    terminator: PlanTerminator::Branch {
                        target: 1,
                        args: vec![13, 19],
                    },
                },
            ],
        )],
        resources: PlanResources::default(),
    }
}
