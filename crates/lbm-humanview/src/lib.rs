//! `lbm-humanview`: human-auditable view derived from canonical IR.
//!
//! HumanView is *generated*, never authored by an AI. Every line maps back to a
//! concrete IR node (function / block / instruction / capability index), which
//! is what makes the audit view trustworthy. If the module changes, the view's
//! `module_hash` no longer matches and the runtime refuses to treat the old
//! view as representing the new module.

#![forbid(unsafe_code)]
#![deny(missing_docs)]

use lbm_canonical::CanonicalModule;
use lbm_core::{BlockId, ValueId};
use lbm_effects::function_actual_effects;
use lbm_ir::{BasicBlock, Function, Immediate, Instruction, Module, Terminator};
use lbm_opcode::lookup;
use lbm_resource::estimate_module_fuel;
use lbm_types::{TypeDefinition, TypeTable};
use lbm_verifier::VerificationReport;
use serde::Serialize;

/// Counts of the major IR elements in the module.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct SummaryView {
    /// Number of functions.
    pub functions: usize,
    /// Total number of basic blocks.
    pub blocks: usize,
    /// Total number of instructions (excluding terminators).
    pub instructions: usize,
    /// Number of type definitions.
    pub types: usize,
    /// Number of capability grants.
    pub capabilities: usize,
}

/// Intent contract rendered for human reading.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct ContractView {
    /// Intent identifier.
    pub intent_id: String,
    /// Free-form goal text.
    pub goal: String,
    /// Input contract text.
    pub input_contract: String,
    /// Output contract text.
    pub output_contract: String,
    /// Function signatures in declaration order.
    pub functions: Vec<String>,
}

/// Effects declared or used at one scope.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct EffectLine {
    /// `module`, `f0.signature`, `f0.actual`
    pub scope: String,
    /// Effect names declared or used at this scope.
    pub effects: Vec<String>,
}

/// One capability grant rendered for human review.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct CapabilityLine {
    /// Capability table index.
    pub index: u32,
    /// Capability kind.
    pub capability_id: String,
    /// Target resource.
    pub resource_id: String,
    /// Operation requested.
    pub operation: String,
    /// Scope of the grant.
    pub scope: String,
    /// Usage quota (0 = unlimited).
    pub quota: u64,
    /// Expiry logical time (0 = never).
    pub expiry: u64,
    /// IR locations that reference this capability, e.g. `f0/b0/i1`.
    pub referenced_by: Vec<String>,
}

/// One basic block rendered as text.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct BlockView {
    /// Block label (e.g. `b0`).
    pub id: String,
    /// Block arguments rendered as `vN: type`.
    pub arguments: Vec<String>,
    /// Instructions rendered one per line.
    pub instructions: Vec<String>,
    /// Terminator rendered as one line.
    pub terminator: String,
}

/// One function with its rendered blocks.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct FunctionView {
    /// Function id.
    pub id: u32,
    /// Function name.
    pub name: String,
    /// Signature rendered as `name(params) -> returns`.
    pub signature: String,
    /// Entry block id.
    pub entry: String,
    /// Blocks in declaration order.
    pub blocks: Vec<BlockView>,
}

/// Resource budget and static fuel bound.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct ResourceView {
    /// Declared fuel limit.
    pub fuel_limit: u64,
    /// Declared memory limit in bytes.
    pub memory_limit: u64,
    /// Declared wall-clock timeout in milliseconds.
    pub timeout_ms: u64,
    /// Declared input size limit in bytes.
    pub input_limit: u64,
    /// Declared output size limit in bytes.
    pub output_limit: u64,
    /// Declared capability call limit.
    pub capability_call_limit: u32,
    /// Static fuel upper bound, when computable.
    pub fuel_upper_bound: Option<u64>,
}

/// Verification verdict rendered for human review.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct VerificationView {
    /// True when every check passed.
    pub accepted: bool,
    /// Syntax check result.
    pub syntax_valid: bool,
    /// Type check result.
    pub type_valid: bool,
    /// Control-flow check result.
    pub control_flow_valid: bool,
    /// Effect check result.
    pub effect_valid: bool,
    /// Capability check result.
    pub capability_valid: bool,
    /// Resource check result.
    pub resource_valid: bool,
    /// Names of checks performed.
    pub checks_performed: Vec<String>,
    /// Rendered diagnostics.
    pub diagnostics: Vec<String>,
}

/// Complete human-auditable view derived from a canonical module.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct HumanView {
    /// Hex module hash the view was generated from.
    pub module_hash: String,
    /// Logical module id.
    pub module_id: String,
    /// Module version rendered as `major.minor.patch`.
    pub version: String,
    /// Element counts.
    pub summary: SummaryView,
    /// Intent contract.
    pub contract: ContractView,
    /// Effect declarations per scope.
    pub effect_map: Vec<EffectLine>,
    /// Capability table.
    pub capability_map: Vec<CapabilityLine>,
    /// Functions with blocks and instructions.
    pub functions: Vec<FunctionView>,
    /// Resource budget.
    pub resource: ResourceView,
    /// Verification report, if one was attached by the caller.
    pub verification: Option<VerificationView>,
    /// Notes describing which IR section each block of the view is derived from.
    pub provenance: Vec<String>,
}

fn type_name(types: &TypeTable, id: lbm_core::TypeId) -> String {
    match types.get(id) {
        None => format!("<missing type {id}>"),
        Some(definition) => format_definition(&definition.kind, definition, types),
    }
}

fn format_definition(
    kind: &lbm_types::TypeKind,
    definition: &TypeDefinition,
    types: &TypeTable,
) -> String {
    use lbm_types::TypeKind;
    let structural = match kind {
        TypeKind::Bytes { max_len } => match max_len {
            Some(limit) => format!("bytes(max_len={limit})"),
            None => "bytes".to_string(),
        },
        TypeKind::String { max_len } => match max_len {
            Some(limit) => format!("string(max_len={limit})"),
            None => "string".to_string(),
        },
        TypeKind::Array { element, max_len } => format!(
            "array<{}>{}({} max)",
            kind.name(),
            type_name(types, *element),
            max_len
                .map(|v| v.to_string())
                .unwrap_or_else(|| "no".into())
        ),
        TypeKind::Tuple { fields } => {
            let parts: Vec<String> = fields.iter().map(|id| type_name(types, *id)).collect();
            format!("tuple({})", parts.join(", "))
        }
        TypeKind::Option { inner } => format!("option<{}>", type_name(types, *inner)),
        TypeKind::Result { ok, err } => {
            format!(
                "result<{}, {}>",
                type_name(types, *ok),
                type_name(types, *err)
            )
        }
        other => other.name().to_string(),
    };
    let mut rendered = structural;
    if let Some(tag) = &definition.semantic_tag {
        rendered.push_str(&format!(" @{tag}"));
    }
    if let Some(unit) = &definition.unit {
        rendered.push_str(&format!(" [unit={unit}]"));
    }
    if !definition.invariants.is_empty() {
        rendered.push_str(&format!(" {{{}}}", definition.invariants.join("; ")));
    }
    rendered
}

fn format_instruction(index: usize, instruction: &Instruction) -> String {
    let name = lookup(instruction.opcode)
        .map(|definition| definition.name)
        .unwrap_or("UNKNOWN_OPCODE");
    let result = instruction
        .result
        .map(|value| format!("v{} = ", value.raw()))
        .unwrap_or_default();
    let operands: Vec<String> = instruction
        .operands
        .iter()
        .map(|value| format!("v{}", value.raw()))
        .collect();
    let immediate = match &instruction.immediate {
        Immediate::None => String::new(),
        Immediate::U64(value) => format!(" {value}"),
        Immediate::Bytes(bytes) => format!(" bytes[{}]", bytes.len()),
        Immediate::CapabilityRef(capability) => format!(" cap#{capability}"),
    };
    format!(
        "i{index}: {result}{name}({}){immediate}   ; op=0x{:04X}",
        operands.join(", "),
        instruction.opcode.raw()
    )
}

fn format_terminator(terminator: &Terminator) -> String {
    match terminator {
        Terminator::Branch { target, args } => format!(
            "BRANCH b{}({})",
            target,
            args.iter()
                .map(|v| format!("v{}", v.raw()))
                .collect::<Vec<_>>()
                .join(", ")
        ),
        Terminator::CondBranch {
            condition,
            then_block,
            then_args,
            else_block,
            else_args,
        } => format!(
            "COND_BRANCH v{} ? b{}({}) : b{}({})",
            condition.raw(),
            then_block,
            then_args
                .iter()
                .map(|v| format!("v{}", v.raw()))
                .collect::<Vec<_>>()
                .join(", "),
            else_block,
            else_args
                .iter()
                .map(|v| format!("v{}", v.raw()))
                .collect::<Vec<_>>()
                .join(", ")
        ),
        Terminator::Return { values } => format!(
            "RETURN {}",
            values
                .iter()
                .map(|v| format!("v{}", v.raw()))
                .collect::<Vec<_>>()
                .join(", ")
        ),
        Terminator::Trap { code } => format!("TRAP {}", code.raw()),
    }
}

fn format_block(block: &BasicBlock) -> BlockView {
    BlockView {
        id: format!("b{}", block.id),
        arguments: block
            .arguments
            .iter()
            .map(|argument| format!("v{}: type#{}", argument.value.raw(), argument.ty))
            .collect(),
        instructions: block
            .instructions
            .iter()
            .enumerate()
            .map(|(index, instruction)| format_instruction(index, instruction))
            .collect(),
        terminator: format_terminator(&block.terminator),
    }
}

fn format_signature(module: &Module, function: &Function) -> String {
    let params: Vec<String> = function
        .signature
        .params
        .iter()
        .map(|id| type_name(&module.types, *id))
        .collect();
    let returns: Vec<String> = function
        .signature
        .returns
        .iter()
        .map(|id| type_name(&module.types, *id))
        .collect();
    format!(
        "{}({}) -> ({}) effects={}",
        function.name_id,
        params.join(", "),
        returns.join(", "),
        function.signature.effects
    )
}

/// Generate the audit view for a canonical module.
pub fn generate(module: &CanonicalModule, report: Option<&VerificationReport>) -> HumanView {
    let ir = module.module();

    let blocks: usize = ir.functions.iter().map(|f| f.blocks.len()).sum();
    let instructions: usize = ir
        .functions
        .iter()
        .flat_map(|f| f.blocks.iter())
        .map(|b| b.instructions.len())
        .sum();

    let summary = SummaryView {
        functions: ir.functions.len(),
        blocks,
        instructions,
        types: ir.types.len(),
        capabilities: ir.capabilities.entries.len(),
    };

    let contract = ContractView {
        intent_id: ir.intent.intent_id.clone(),
        goal: ir.intent.goal.clone(),
        input_contract: ir.intent.input_contract.clone(),
        output_contract: ir.intent.output_contract.clone(),
        functions: ir
            .functions
            .iter()
            .map(|function| format!("f{}: {}", function.id, format_signature(ir, function)))
            .collect(),
    };

    // Effect map: module-level declaration plus per-function declaration/actual.
    let mut effect_map = vec![EffectLine {
        scope: "module".into(),
        effects: ir
            .effects
            .declared
            .names()
            .into_iter()
            .map(str::to_string)
            .collect(),
    }];
    for function in &ir.functions {
        effect_map.push(EffectLine {
            scope: format!("f{}.signature", function.id),
            effects: function
                .signature
                .effects
                .names()
                .into_iter()
                .map(str::to_string)
                .collect(),
        });
        let actual = function_actual_effects(ir, function);
        effect_map.push(EffectLine {
            scope: format!("f{}.actual", function.id),
            effects: actual.names().into_iter().map(str::to_string).collect(),
        });
    }

    // Capability map: declarations plus the IR locations that use them.
    let mut capability_map: Vec<CapabilityLine> = ir
        .capabilities
        .entries
        .iter()
        .enumerate()
        .map(|(index, grant)| CapabilityLine {
            index: index as u32,
            capability_id: grant.capability_id.clone(),
            resource_id: grant.resource_id.clone(),
            operation: grant.operation.clone(),
            scope: grant.scope.clone(),
            quota: grant.quota,
            expiry: grant.expiry,
            referenced_by: Vec::new(),
        })
        .collect();
    for function in &ir.functions {
        for block in &function.blocks {
            for (index, instruction) in block.instructions.iter().enumerate() {
                if let Immediate::CapabilityRef(capability) = instruction.immediate {
                    if let Some(line) = capability_map.get_mut(capability as usize) {
                        line.referenced_by
                            .push(format!("f{}/b{}/i{index}", function.id, block.id));
                    }
                }
            }
        }
    }

    let functions: Vec<FunctionView> = ir
        .functions
        .iter()
        .map(|function| FunctionView {
            id: function.id.raw(),
            name: function.name_id.clone(),
            signature: format_signature(ir, function),
            entry: format!("b{}", function.entry),
            blocks: function.blocks.iter().map(format_block).collect(),
        })
        .collect();

    let resource = ResourceView {
        fuel_limit: ir.resources.fuel_limit,
        memory_limit: ir.resources.memory_limit,
        timeout_ms: ir.resources.timeout_ms,
        input_limit: ir.resources.input_limit,
        output_limit: ir.resources.output_limit,
        capability_call_limit: ir.resources.capability_call_limit,
        fuel_upper_bound: estimate_module_fuel(ir),
    };

    let verification = report.map(|report| VerificationView {
        accepted: report.accepted(),
        syntax_valid: report.syntax_valid,
        type_valid: report.type_valid,
        control_flow_valid: report.control_flow_valid,
        effect_valid: report.effect_valid,
        capability_valid: report.capability_valid,
        resource_valid: report.resource_valid,
        checks_performed: report
            .checks_performed
            .iter()
            .map(|check| check.to_string())
            .collect(),
        diagnostics: report
            .diagnostics
            .iter()
            .map(|diagnostic| diagnostic.to_string())
            .collect(),
    });

    let provenance = vec![
        "summary <- Module.functions / Module.types / Module.capabilities".to_string(),
        "contract <- Module.intent + Function.signature".to_string(),
        "effect_map <- Module.effects + Function.signature.effects + opcode registry".to_string(),
        "capability_map <- Module.capabilities + CAP.CALL immediates".to_string(),
        "functions <- GRAPH section: Function -> BasicBlock -> Instruction / Terminator"
            .to_string(),
        "resource <- GRAPH section resource budget TLV".to_string(),
        "verification <- VerificationReport issued by the independent verifier".to_string(),
    ];

    HumanView {
        module_hash: module.module_hash().to_hex(),
        module_id: ir.header.module_id.0.clone(),
        version: ir.header.version.to_string(),
        summary,
        contract,
        effect_map,
        capability_map,
        functions,
        resource,
        verification,
        provenance,
    }
}

impl HumanView {
    /// JSON rendering for tooling. Never used as the wire format of a module.
    pub fn to_json(&self) -> String {
        serde_json::to_string_pretty(self).unwrap_or_else(|_| "{}".to_string())
    }

    /// True when this view was derived from exactly this module (hash match).
    /// A host compares before trusting the view.
    pub fn matches_module(&self, module: &CanonicalModule) -> bool {
        self.module_hash == module.module_hash().to_hex()
    }

    /// Plain-text audit rendering.
    pub fn render_text(&self) -> String {
        let mut out = String::new();
        out.push_str("=== LBM HumanView ===\n");
        out.push_str(&format!("module_id   : {}\n", self.module_id));
        out.push_str(&format!("module_hash : {}\n", self.module_hash));
        out.push_str(&format!("version     : {}\n\n", self.version));

        out.push_str("-- Summary --\n");
        out.push_str(&format!(
            "functions={} blocks={} instructions={} types={} capabilities={}\n\n",
            self.summary.functions,
            self.summary.blocks,
            self.summary.instructions,
            self.summary.types,
            self.summary.capabilities
        ));

        out.push_str("-- Intent / Contract --\n");
        out.push_str(&format!("intent_id       : {}\n", self.contract.intent_id));
        out.push_str(&format!("goal            : {}\n", self.contract.goal));
        out.push_str(&format!(
            "input_contract  : {}\n",
            self.contract.input_contract
        ));
        out.push_str(&format!(
            "output_contract : {}\n",
            self.contract.output_contract
        ));
        for function in &self.contract.functions {
            out.push_str(&format!("  {function}\n"));
        }
        out.push('\n');

        out.push_str("-- Effects --\n");
        for line in &self.effect_map {
            out.push_str(&format!(
                "  {:<14}: {}\n",
                line.scope,
                line.effects.join(", ")
            ));
        }
        out.push('\n');

        out.push_str("-- Capabilities --\n");
        if self.capability_map.is_empty() {
            out.push_str("  (none)\n");
        }
        for line in &self.capability_map {
            out.push_str(&format!(
                "  [{}] {} {} on {} scope={} quota={} expiry={} used_by={}\n",
                line.index,
                line.capability_id,
                line.operation,
                line.resource_id,
                line.scope,
                line.quota,
                line.expiry,
                if line.referenced_by.is_empty() {
                    "-".to_string()
                } else {
                    line.referenced_by.join(",")
                }
            ));
        }
        out.push('\n');

        out.push_str("-- Functions --\n");
        for function in &self.functions {
            out.push_str(&format!(
                "f{} {}  [{}]  entry=b{}\n",
                function.id, function.signature, function.name, function.entry
            ));
            for block in &function.blocks {
                out.push_str(&format!(
                    "  b{} args=[{}]\n",
                    block.id,
                    block.arguments.join(", ")
                ));
                for line in &block.instructions {
                    out.push_str(&format!("      {line}\n"));
                }
                out.push_str(&format!("      {}\n", block.terminator));
            }
        }
        out.push('\n');

        out.push_str("-- Resources --\n");
        out.push_str(&format!(
            "fuel_limit={} fuel_upper_bound={:?} memory_limit={} timeout_ms={} input_limit={} output_limit={} capability_call_limit={}\n\n",
            self.resource.fuel_limit,
            self.resource.fuel_upper_bound,
            self.resource.memory_limit,
            self.resource.timeout_ms,
            self.resource.input_limit,
            self.resource.output_limit,
            self.resource.capability_call_limit
        ));

        out.push_str("-- Verification --\n");
        match &self.verification {
            None => out.push_str("  not verified yet\n"),
            Some(view) => {
                out.push_str(&format!(
                    "  accepted={} syntax={} types={} cfg={} effects={} capabilities={} resources={}\n",
                    view.accepted,
                    view.syntax_valid,
                    view.type_valid,
                    view.control_flow_valid,
                    view.effect_valid,
                    view.capability_valid,
                    view.resource_valid
                ));
                for diagnostic in &view.diagnostics {
                    out.push_str(&format!("    ! {diagnostic}\n"));
                }
            }
        }
        out.push('\n');

        out.push_str("-- Provenance --\n");
        for line in &self.provenance {
            out.push_str(&format!("  {line}\n"));
        }
        out
    }
}

/// Convenience: build a view and verify its traceability against the module.
pub fn generate_checked(
    module: &CanonicalModule,
    report: Option<&VerificationReport>,
) -> Option<HumanView> {
    let view = generate(module, report);
    if view.matches_module(module) {
        Some(view)
    } else {
        None
    }
}

/// Block id formatting helper kept public for tools.
pub fn block_ref(block: BlockId, value: ValueId) -> String {
    format!("b{block}/v{value}")
}
