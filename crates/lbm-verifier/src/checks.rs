//! Static checks behind `lbm_verifier::verify`.
//!
//! Every function returns diagnostics for one dimension only, so the report can
//! state exactly which family of checks failed. Checks never stop at the first
//! error: a module is rejected with the complete list.

use std::collections::{BTreeMap, BTreeSet, HashMap};

use lbm_canonical::CanonicalModule;
use lbm_capability::{grant_covers, is_supported_operation};
use lbm_core::{ABI_VERSION, BlockId, DiagCode, Diagnostic, FunctionId, OpcodeId, TypeId, ValueId};
use lbm_effects::instruction_effect;
use lbm_hash::{module_hash, schema_hash};
use lbm_ir::{BasicBlock, Function, Immediate, Instruction, Module, Terminator};
use lbm_opcode::{ImmediateKind, OperandType, ids, lookup};
use lbm_resource::{
    call_target, estimate_function_fuel_in_module, static_constant_bytes_in_module,
};
use lbm_types::TypeKind;

use crate::VerifyPolicy;

// ---------------------------------------------------------------------------
// Syntax / container consistency
// ---------------------------------------------------------------------------

pub(crate) fn syntax_checks(module: &CanonicalModule) -> Vec<Diagnostic> {
    let mut diags = Vec::new();
    let ir = module.module();

    if module_hash(module.bytes()) != module.module_hash() {
        diags.push(Diagnostic::new(
            DiagCode::ModuleHashMismatch,
            "stored module hash does not match canonical bytes",
        ));
    }
    if !ir.header.version.is_supported() {
        diags.push(Diagnostic::new(
            DiagCode::UnsupportedVersion,
            format!("unsupported module version {}", ir.header.version),
        ));
    }
    if ir.header.abi_version != ABI_VERSION {
        diags.push(Diagnostic::new(
            DiagCode::UnsupportedAbi,
            format!("unsupported ABI version {}", ir.header.abi_version),
        ));
    }
    if ir.header.schema_hash != schema_hash() {
        diags.push(Diagnostic::new(
            DiagCode::SchemaHashMismatch,
            "module was built against a different schema",
        ));
    }
    for required in lbm_binary::SectionType::REQUIRED {
        if !module.has_section(required) {
            diags.push(Diagnostic::new(
                DiagCode::MissingRequiredSection,
                format!("required section {} is missing", required.name()),
            ));
        }
    }
    if ir.functions.is_empty() {
        diags.push(Diagnostic::new(
            DiagCode::EmptyFunction,
            "module contains no functions; nothing is executable",
        ));
    }
    diags
}

// ---------------------------------------------------------------------------
// Types
// ---------------------------------------------------------------------------

fn diagnostic_at(
    code: DiagCode,
    message: impl Into<String>,
    function: FunctionId,
    block: BasicBlockRef,
    index: Option<u32>,
    opcode: Option<OpcodeId>,
) -> Diagnostic {
    let mut diagnostic = Diagnostic::new(code, message).with_function(function);
    if let Some(block_id) = block.0 {
        diagnostic = diagnostic.with_block(block_id);
    }
    diagnostic.instruction = index;
    diagnostic.opcode = opcode;
    diagnostic
}

/// Tiny wrapper so `diagnostic_at` can accept "no block" for module-level items.
#[derive(Clone, Copy)]
struct BasicBlockRef(Option<BlockId>);

pub(crate) fn type_checks(module: &CanonicalModule) -> Vec<Diagnostic> {
    let ir = module.module();
    let mut diags = Vec::new();

    for (owner, target) in ir.types.dangling_references() {
        diags.push(Diagnostic::new(
            DiagCode::InvalidTypeReference,
            format!("type {owner} references missing type {target}"),
        ));
    }

    for function in &ir.functions {
        check_function_types(ir, function, &mut diags);
    }
    check_type_annotations(ir, &mut diags);
    diags
}

/// Maximum accepted length in bytes of a type's `semantic_tag`.
const MAX_SEMANTIC_TAG_BYTES: usize = 64;
/// Maximum accepted length in bytes of a type's `unit`.
const MAX_UNIT_BYTES: usize = 32;
/// Maximum accepted length in bytes of one invariant annotation.
const MAX_INVARIANT_BYTES: usize = 128;

/// A semantic tag is an identifier-like token: an ASCII letter followed by up
/// to 63 ASCII letters, digits or `_ . : -`. 0.1 does not interpret the tag
/// beyond this shape, but the bytes are part of the canonical type table and
/// therefore of the module hash.
fn valid_semantic_tag(tag: &str) -> bool {
    let mut bytes = tag.bytes();
    let Some(first) = bytes.next() else {
        return false;
    };
    tag.len() <= MAX_SEMANTIC_TAG_BYTES
        && first.is_ascii_alphabetic()
        && bytes
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'.' | b':' | b'-'))
}

/// A unit is 1–32 printable ASCII characters with no whitespace, e.g. `bytes`,
/// `ms`, `KiB/s` or `%`.
fn valid_unit(unit: &str) -> bool {
    !unit.is_empty()
        && unit.len() <= MAX_UNIT_BYTES
        && unit.bytes().all(|byte| byte.is_ascii_graphic())
}

/// An invariant is 1–128 bytes of printable ASCII (spaces allowed inside, not
/// at either end). 0.1 treats it as an opaque annotation; the verifier only
/// enforces this shape, never the truth of the invariant.
fn valid_invariant(invariant: &str) -> bool {
    !invariant.is_empty()
        && invariant.len() <= MAX_INVARIANT_BYTES
        && invariant.trim() == invariant
        && invariant
            .bytes()
            .all(|byte| byte == b' ' || byte.is_ascii_graphic())
}

/// Validate the shape of type annotations (`semantic_tag`, `unit`,
/// `invariants`) and reject reuse of one semantic tag for structurally
/// different types. The annotations remain descriptive: passing this check
/// does not claim any invariant is true.
fn check_type_annotations(ir: &Module, diags: &mut Vec<Diagnostic>) {
    let mut tag_kinds: BTreeMap<&str, (&TypeKind, TypeId)> = BTreeMap::new();
    for (id, definition) in ir.types.iter() {
        if let Some(tag) = &definition.semantic_tag {
            if !valid_semantic_tag(tag) {
                diags.push(Diagnostic::new(
                    DiagCode::InvalidSemanticAnnotation,
                    format!(
                        "type {id} semantic_tag must be an identifier-like token of at most {MAX_SEMANTIC_TAG_BYTES} bytes"
                    ),
                ));
            } else if let Some((kind, first)) = tag_kinds.get(tag.as_str()) {
                if *kind != &definition.kind {
                    diags.push(Diagnostic::new(
                        DiagCode::SemanticTagConflict,
                        format!(
                            "type {id} reuses semantic_tag `{tag}` of type {first} for a different structural type"
                        ),
                    ));
                }
            } else {
                tag_kinds.insert(tag.as_str(), (&definition.kind, id));
            }
        }
        if let Some(unit) = &definition.unit {
            if !valid_unit(unit) {
                diags.push(Diagnostic::new(
                    DiagCode::InvalidSemanticAnnotation,
                    format!(
                        "type {id} unit must be 1-{MAX_UNIT_BYTES} printable ASCII characters without whitespace"
                    ),
                ));
            }
        }
        for (index, invariant) in definition.invariants.iter().enumerate() {
            if !valid_invariant(invariant) {
                diags.push(Diagnostic::new(
                    DiagCode::InvalidSemanticAnnotation,
                    format!(
                        "type {id} invariant #{index} must be 1-{MAX_INVARIANT_BYTES} printable ASCII bytes without leading or trailing whitespace"
                    ),
                ));
            }
        }
    }
}

fn check_function_types(ir: &Module, function: &Function, diags: &mut Vec<Diagnostic>) {
    let fid = function.id;

    for ty in function
        .signature
        .params
        .iter()
        .chain(function.signature.returns.iter())
    {
        if ir.types.get(*ty).is_none() {
            diags.push(
                Diagnostic::new(
                    DiagCode::InvalidTypeReference,
                    format!("function signature references missing type {ty}"),
                )
                .with_function(fid),
            );
        }
    }

    // Pass 1: collect the static kind of every SSA value.
    let mut kinds: BTreeMap<ValueId, TypeKind> = BTreeMap::new();
    for block in &function.blocks {
        for argument in &block.arguments {
            match ir.types.get(argument.ty) {
                Some(definition) => {
                    kinds.insert(argument.value, definition.kind.clone());
                }
                None => diags.push(
                    Diagnostic::new(
                        DiagCode::InvalidTypeReference,
                        format!(
                            "block argument v{} references missing type {}",
                            argument.value, argument.ty
                        ),
                    )
                    .with_function(fid)
                    .with_block(block.id),
                ),
            }
        }
    }
    for block in &function.blocks {
        for instruction in &block.instructions {
            let Some(definition) = lookup(instruction.opcode) else {
                continue;
            };
            if definition.is_terminator {
                continue;
            }
            if instruction.opcode == ids::CALL {
                // CALL is typed by the callee's signature, not by the static
                // placeholder in the registry.
                if let Some(callee) = call_target(instruction).and_then(|id| ir.function(id)) {
                    if callee.signature.returns.len() == 1 {
                        if let Some(result) = instruction.result {
                            if let Some(kind) = ir
                                .types
                                .get(callee.signature.returns[0])
                                .map(|definition| definition.kind.clone())
                            {
                                kinds.insert(result, kind);
                            }
                        }
                    }
                }
                continue;
            }
            if let (Some(result), Some(output)) = (instruction.result, definition.signature.output)
            {
                if let Some(kind) = output.result_kind() {
                    kinds.insert(result, kind);
                }
            }
        }
    }

    // Pass 2: check instructions and terminators against the registry.
    for block in &function.blocks {
        for (index, instruction) in block.instructions.iter().enumerate() {
            let position = index as u32;
            let Some(definition) = lookup(instruction.opcode) else {
                diags.push(diagnostic_at(
                    DiagCode::UnknownOpcode,
                    format!(
                        "opcode 0x{:04X} is not registered in the 0.1 registry",
                        instruction.opcode.raw()
                    ),
                    fid,
                    BasicBlockRef(Some(block.id)),
                    Some(position),
                    Some(instruction.opcode),
                ));
                continue;
            };
            if definition.is_terminator {
                diags.push(diagnostic_at(
                    DiagCode::TerminatorAsInstruction,
                    format!(
                        "{} is a terminator and cannot appear as an instruction",
                        definition.name
                    ),
                    fid,
                    BasicBlockRef(Some(block.id)),
                    Some(position),
                    Some(instruction.opcode),
                ));
                continue;
            }
            if instruction.opcode == ids::CALL {
                check_call_instruction(ir, function, block, position, instruction, &kinds, diags);
                continue;
            }
            if instruction.operands.len() != definition.signature.inputs.len() {
                diags.push(diagnostic_at(
                    DiagCode::OperandCountMismatch,
                    format!(
                        "{} expects {} operands, got {}",
                        definition.name,
                        definition.signature.inputs.len(),
                        instruction.operands.len()
                    ),
                    fid,
                    BasicBlockRef(Some(block.id)),
                    Some(position),
                    Some(instruction.opcode),
                ));
            }
            for (operand_index, operand) in instruction.operands.iter().enumerate() {
                let Some(required) = definition.signature.inputs.get(operand_index) else {
                    continue;
                };
                if let Some(kind) = kinds.get(operand) {
                    if !required.accepts(kind) {
                        diags.push(diagnostic_at(
                            DiagCode::OperandTypeMismatch,
                            format!(
                                "operand {} of {} expects {}, got {}",
                                operand_index,
                                definition.name,
                                operand_type_name(*required),
                                kind.name()
                            ),
                            fid,
                            BasicBlockRef(Some(block.id)),
                            Some(position),
                            Some(instruction.opcode),
                        ));
                    }
                }
                // Values that are not in the map are reported by the CFG pass
                // as undefined or out-of-scope uses.
            }
            let immediate_ok = matches!(
                (definition.signature.immediate, &instruction.immediate),
                (ImmediateKind::None, Immediate::None)
                    | (ImmediateKind::U64, Immediate::U64(_))
                    | (ImmediateKind::Bytes, Immediate::Bytes(_))
                    | (ImmediateKind::CapabilityRef, Immediate::CapabilityRef(_))
            );
            if !immediate_ok {
                diags.push(diagnostic_at(
                    DiagCode::InvalidImmediate,
                    format!(
                        "{} requires immediate {}, got {:?}",
                        definition.name,
                        immediate_kind_name(definition.signature.immediate),
                        immediate_tag(&instruction.immediate)
                    ),
                    fid,
                    BasicBlockRef(Some(block.id)),
                    Some(position),
                    Some(instruction.opcode),
                ));
            }
            match (&instruction.result, definition.signature.output) {
                (None, Some(_)) => diags.push(diagnostic_at(
                    DiagCode::MissingResult,
                    format!("{} must define a result value", definition.name),
                    fid,
                    BasicBlockRef(Some(block.id)),
                    Some(position),
                    Some(instruction.opcode),
                )),
                (Some(_), None) => diags.push(diagnostic_at(
                    DiagCode::UnexpectedResult,
                    format!("{} does not produce a value", definition.name),
                    fid,
                    BasicBlockRef(Some(block.id)),
                    Some(position),
                    Some(instruction.opcode),
                )),
                _ => {}
            }
        }
    }

    // Entry block arguments must match the function parameters exactly.
    if let Some(entry) = function.block(function.entry) {
        if entry.arguments.len() != function.signature.params.len() {
            diags.push(
                Diagnostic::new(
                    DiagCode::BlockArgumentMismatch,
                    format!(
                        "entry block has {} arguments but function declares {} parameters",
                        entry.arguments.len(),
                        function.signature.params.len()
                    ),
                )
                .with_function(fid)
                .with_block(entry.id),
            );
        } else {
            for (argument, param) in entry.arguments.iter().zip(function.signature.params.iter()) {
                if argument.ty != *param {
                    diags.push(
                        Diagnostic::new(
                            DiagCode::BlockArgumentMismatch,
                            format!(
                                "entry argument v{} has type {}, function parameter declares {}",
                                argument.value, argument.ty, param
                            ),
                        )
                        .with_function(fid)
                        .with_block(entry.id),
                    );
                }
            }
        }
    }

    // Terminator typing.
    for block in &function.blocks {
        match &block.terminator {
            Terminator::Branch { target, args } => {
                check_branch(ir, function, block, *target, args, &kinds, diags);
            }
            Terminator::CondBranch {
                condition,
                then_block,
                then_args,
                else_block,
                else_args,
            } => {
                match kinds.get(condition) {
                    Some(TypeKind::Bool) => {}
                    Some(other) => diags.push(
                        Diagnostic::new(
                            DiagCode::OperandTypeMismatch,
                            format!("COND_BRANCH condition must be bool, got {}", other.name()),
                        )
                        .with_function(fid)
                        .with_block(block.id),
                    ),
                    None => {}
                }
                check_branch(ir, function, block, *then_block, then_args, &kinds, diags);
                check_branch(ir, function, block, *else_block, else_args, &kinds, diags);
            }
            Terminator::Return { values } => {
                if values.len() != function.signature.returns.len() {
                    diags.push(
                        Diagnostic::new(
                            DiagCode::ReturnTypeMismatch,
                            format!(
                                "RETURN supplies {} values, signature declares {}",
                                values.len(),
                                function.signature.returns.len()
                            ),
                        )
                        .with_function(fid)
                        .with_block(block.id),
                    );
                    continue;
                }
                for (value, expected) in values.iter().zip(function.signature.returns.iter()) {
                    let Some(expected_def) = ir.types.get(*expected) else {
                        continue;
                    };
                    if let Some(actual) = kinds.get(value) {
                        if *actual != expected_def.kind {
                            diags.push(
                                Diagnostic::new(
                                    DiagCode::ReturnTypeMismatch,
                                    format!(
                                        "RETURN value v{value} has type {}, signature declares {}",
                                        actual.name(),
                                        expected_def.kind.name()
                                    ),
                                )
                                .with_function(fid)
                                .with_block(block.id),
                            );
                        }
                    }
                }
            }
            Terminator::Trap { .. } => {}
        }
    }
}

/// Typed check of one `CALL` instruction against its target function: the
/// immediate must name an existing function returning exactly one value, the
/// operand count and types must match the callee's parameters, and a result
/// must be defined. The result type was bound in pass 1 from the callee
/// signature, so a consumer sees the callee's declared return type.
fn check_call_instruction(
    ir: &Module,
    function: &Function,
    block: &BasicBlock,
    position: u32,
    instruction: &Instruction,
    kinds: &BTreeMap<ValueId, TypeKind>,
    diags: &mut Vec<Diagnostic>,
) {
    let fid = function.id;
    let at = |code: DiagCode, message: String, diags: &mut Vec<Diagnostic>| {
        diags.push(diagnostic_at(
            code,
            message,
            fid,
            BasicBlockRef(Some(block.id)),
            Some(position),
            Some(instruction.opcode),
        ));
    };
    let raw = match instruction.immediate {
        Immediate::U64(raw) => raw,
        _ => {
            at(
                DiagCode::InvalidImmediate,
                "CALL requires a u64 immediate naming the callee function".into(),
                diags,
            );
            return;
        }
    };
    let Ok(callee_id) = u32::try_from(raw) else {
        at(
            DiagCode::InvalidCall,
            format!("CALL target {raw} does not fit a function id"),
            diags,
        );
        return;
    };
    let Some(callee) = ir.function(lbm_core::FunctionId(callee_id)) else {
        at(
            DiagCode::InvalidCall,
            format!("CALL targets undefined function {callee_id}"),
            diags,
        );
        return;
    };
    if callee.signature.returns.len() != 1 {
        at(
            DiagCode::InvalidCall,
            format!(
                "CALL target function {callee_id} returns {} values; CALL requires exactly one",
                callee.signature.returns.len()
            ),
            diags,
        );
        return;
    }
    if instruction.operands.len() != callee.signature.params.len() {
        at(
            DiagCode::OperandCountMismatch,
            format!(
                "CALL to function {callee_id} expects {} operands, got {}",
                callee.signature.params.len(),
                instruction.operands.len()
            ),
            diags,
        );
    } else {
        for (operand_index, operand) in instruction.operands.iter().enumerate() {
            let Some(param_ty) = callee.signature.params.get(operand_index) else {
                continue;
            };
            let Some(expected) = ir.types.get(*param_ty) else {
                continue;
            };
            if let Some(actual) = kinds.get(operand) {
                if *actual != expected.kind {
                    at(
                        DiagCode::OperandTypeMismatch,
                        format!(
                            "operand {operand_index} of CALL to function {callee_id} expects {}, got {}",
                            expected.kind.name(),
                            actual.name()
                        ),
                        diags,
                    );
                }
            }
        }
    }
    if instruction.result.is_none() {
        at(
            DiagCode::MissingResult,
            format!("CALL to function {callee_id} must define a result value"),
            diags,
        );
    }
}

fn check_branch(
    ir: &Module,
    function: &Function,
    block: &BasicBlock,
    target: BlockId,
    args: &[ValueId],
    kinds: &BTreeMap<ValueId, TypeKind>,
    diags: &mut Vec<Diagnostic>,
) {
    let Some(target_block) = function.block(target) else {
        return; // reported by CFG pass
    };
    if args.len() != target_block.arguments.len() {
        diags.push(
            Diagnostic::new(
                DiagCode::BlockArgumentMismatch,
                format!(
                    "branch to block {target} passes {} arguments, target expects {}",
                    args.len(),
                    target_block.arguments.len()
                ),
            )
            .with_function(function.id)
            .with_block(block.id),
        );
        return;
    }
    for (arg, target_arg) in args.iter().zip(target_block.arguments.iter()) {
        let expected = ir
            .types
            .get(target_arg.ty)
            .map(|definition| &definition.kind);
        let actual = kinds.get(arg);
        if let (Some(actual), Some(expected)) = (actual, expected) {
            if actual != expected {
                diags.push(
                    Diagnostic::new(
                        DiagCode::BlockArgumentMismatch,
                        format!(
                            "branch argument v{arg} has type {}, block {target} argument expects {}",
                            actual.name(),
                            expected.name()
                        ),
                    )
                    .with_function(function.id)
                    .with_block(block.id),
                );
            }
        }
    }
}

fn operand_type_name(operand: OperandType) -> &'static str {
    match operand {
        OperandType::U64 => "u64",
        OperandType::Bool => "bool",
        OperandType::Bytes => "bytes",
        OperandType::Hash256 => "hash256",
        OperandType::Any => "any",
    }
}

fn immediate_kind_name(kind: ImmediateKind) -> &'static str {
    match kind {
        ImmediateKind::None => "none",
        ImmediateKind::U64 => "u64",
        ImmediateKind::Bytes => "bytes",
        ImmediateKind::CapabilityRef => "capability-ref",
    }
}

fn immediate_tag(immediate: &Immediate) -> &'static str {
    match immediate {
        Immediate::None => "none",
        Immediate::U64(_) => "u64",
        Immediate::Bytes(_) => "bytes",
        Immediate::CapabilityRef(_) => "capability-ref",
    }
}

// ---------------------------------------------------------------------------
// Control flow, SSA dominance, acyclicity
// ---------------------------------------------------------------------------

struct DefSite {
    block: BlockId,
    instruction: Option<u32>,
}

pub(crate) fn cfg_checks(module: &CanonicalModule) -> Vec<Diagnostic> {
    let ir = module.module();
    let mut diags = Vec::new();

    let mut seen_functions: BTreeSet<FunctionId> = BTreeSet::new();
    for function in &ir.functions {
        if !seen_functions.insert(function.id) {
            diags.push(
                Diagnostic::new(
                    DiagCode::DuplicateFunction,
                    format!("function id {} is declared more than once", function.id),
                )
                .with_function(function.id),
            );
        }
        check_function_cfg(function, &mut diags);
    }
    check_call_graph(ir, &mut diags);
    diags
}

/// Internal calls must form a DAG: a recursive call cycle would make the
/// static fuel bound (and termination) unprovable, so any cycle in the call
/// graph is rejected with `RECURSIVE_CALL` at the edge that closes it.
fn check_call_graph(ir: &Module, diags: &mut Vec<Diagnostic>) {
    // Adjacency: caller -> call sites (callee, block, instruction index).
    let mut edges: BTreeMap<FunctionId, Vec<(FunctionId, BlockId, u32)>> = BTreeMap::new();
    for function in &ir.functions {
        let mut list = Vec::new();
        for block in &function.blocks {
            for (index, instruction) in block.instructions.iter().enumerate() {
                if let Some(callee) = call_target(instruction) {
                    if ir.function(callee).is_some() {
                        list.push((callee, block.id, index as u32));
                    }
                }
            }
        }
        edges.insert(function.id, list);
    }

    // 0 = unvisited, 1 = on stack, 2 = done.
    let mut color: BTreeMap<FunctionId, u8> = BTreeMap::new();
    for root in edges.keys().copied().collect::<Vec<_>>() {
        if color.get(&root).copied().unwrap_or(0) != 0 {
            continue;
        }
        // Stack frames: (function, index of next outgoing edge).
        let mut stack: Vec<(FunctionId, usize)> = vec![(root, 0)];
        color.insert(root, 1);
        while let Some(&(current, child)) = stack.last() {
            let list = edges
                .get(&current)
                .map(|list| list.as_slice())
                .unwrap_or(&[]);
            if child >= list.len() {
                color.insert(current, 2);
                stack.pop();
                continue;
            }
            if let Some(top) = stack.last_mut() {
                top.1 += 1;
            }
            let (callee, block, index) = list[child];
            match color.get(&callee).copied().unwrap_or(0) {
                1 => {
                    diags.push(diagnostic_at(
                        DiagCode::RecursiveCall,
                        format!(
                            "CALL to function {} closes a recursive call cycle starting at function {current}",
                            callee.raw()
                        ),
                        current,
                        BasicBlockRef(Some(block)),
                        Some(index),
                        Some(ids::CALL),
                    ));
                }
                0 => {
                    color.insert(callee, 1);
                    stack.push((callee, 0));
                }
                _ => {}
            }
        }
    }
}

/// The iteration bound declared on a block, if the block starts with a
/// well-formed `LOOP.BOUND` instruction.
fn loop_bound_of_block(block: &BasicBlock) -> Option<u64> {
    match block.instructions.first() {
        Some(instruction) if instruction.opcode == ids::LOOP_BOUND => match instruction.immediate {
            Immediate::U64(bound) if bound > 0 => Some(bound),
            _ => None,
        },
        _ => None,
    }
}

fn check_loop_bound_declarations(function: &Function, diags: &mut Vec<Diagnostic>) {
    let fid = function.id;
    for block in &function.blocks {
        let declarations: Vec<usize> = block
            .instructions
            .iter()
            .enumerate()
            .filter(|(_, instruction)| instruction.opcode == ids::LOOP_BOUND)
            .map(|(index, _)| index)
            .collect();
        for index in &declarations {
            let instruction = &block.instructions[*index];
            let well_formed =
                *index == 0 && matches!(instruction.immediate, Immediate::U64(bound) if bound > 0);
            if !well_formed {
                diags.push(
                    Diagnostic::new(
                        DiagCode::InvalidLoopBound,
                        "LOOP.BOUND must be the first instruction of the block and carry a non-zero u64 bound",
                    )
                    .with_function(fid)
                    .with_block(block.id)
                    .with_instruction(*index as u32, ids::LOOP_BOUND),
                );
            }
        }
        if declarations.len() > 1 {
            diags.push(
                Diagnostic::new(
                    DiagCode::InvalidLoopBound,
                    format!(
                        "block declares LOOP.BOUND {} times; exactly one bound is allowed",
                        declarations.len()
                    ),
                )
                .with_function(fid)
                .with_block(block.id),
            );
        }
    }
}

fn check_function_cfg(function: &Function, diags: &mut Vec<Diagnostic>) {
    let fid = function.id;
    if function.blocks.is_empty() {
        diags.push(
            Diagnostic::new(DiagCode::EmptyFunction, "function has no basic blocks")
                .with_function(fid),
        );
        return;
    }

    // Block ids: unique, entry present.
    let mut block_ids: BTreeSet<BlockId> = BTreeSet::new();
    for block in &function.blocks {
        if !block_ids.insert(block.id) {
            diags.push(
                Diagnostic::new(
                    DiagCode::DuplicateBlock,
                    format!("block id {} is duplicated", block.id),
                )
                .with_function(fid)
                .with_block(block.id),
            );
        }
    }
    if !block_ids.contains(&function.entry) {
        diags.push(
            Diagnostic::new(
                DiagCode::EntryBlockMissing,
                format!("entry block {} does not exist", function.entry),
            )
            .with_function(fid),
        );
    }

    // SSA definition sites: every value defined exactly once.
    let mut defs: HashMap<ValueId, DefSite> = HashMap::new();
    for block in &function.blocks {
        for argument in &block.arguments {
            if defs
                .insert(
                    argument.value,
                    DefSite {
                        block: block.id,
                        instruction: None,
                    },
                )
                .is_some()
            {
                diags.push(
                    Diagnostic::new(
                        DiagCode::DuplicateValueDefinition,
                        format!("value v{} is defined more than once", argument.value),
                    )
                    .with_function(fid)
                    .with_block(block.id),
                );
            }
        }
        for (index, instruction) in block.instructions.iter().enumerate() {
            if let Some(result) = instruction.result {
                if defs
                    .insert(
                        result,
                        DefSite {
                            block: block.id,
                            instruction: Some(index as u32),
                        },
                    )
                    .is_some()
                {
                    diags.push(
                        Diagnostic::new(
                            DiagCode::DuplicateValueDefinition,
                            format!("value v{result} is defined more than once"),
                        )
                        .with_function(fid)
                        .with_block(block.id)
                        .with_instruction(index as u32, instruction.opcode),
                    );
                }
            }
        }
    }

    // Control-flow edges: targets must exist.
    let mut successors: BTreeMap<BlockId, Vec<BlockId>> = BTreeMap::new();
    for block in &function.blocks {
        let mut next = Vec::new();
        for target in block.terminator.targets() {
            if block_ids.contains(&target) {
                next.push(target);
            } else {
                diags.push(
                    Diagnostic::new(
                        DiagCode::UndefinedBlock,
                        format!("terminator targets undefined block {target}"),
                    )
                    .with_function(fid)
                    .with_block(block.id),
                );
            }
        }
        successors.insert(block.id, next);
    }

    // Loop header declarations are checked before edge analysis so that a
    // malformed bound is reported even for unreachable blocks.
    check_loop_bound_declarations(function, diags);

    // Iterative DFS: a back edge is legal only when its target declares a
    // positive `LOOP.BOUND`; otherwise the loop is unbounded and rejected.
    let mut color: HashMap<BlockId, u8> = HashMap::new();
    let mut reachable: BTreeSet<BlockId> = BTreeSet::new();
    if block_ids.contains(&function.entry) {
        let mut stack: Vec<(BlockId, usize)> = vec![(function.entry, 0)];
        color.insert(function.entry, 1);
        reachable.insert(function.entry);
        while let Some(&(block, child)) = stack.last() {
            let next_list = successors
                .get(&block)
                .map(|list| list.as_slice())
                .unwrap_or(&[]);
            if child < next_list.len() {
                if let Some(top) = stack.last_mut() {
                    top.1 += 1;
                }
                let next = next_list[child];
                match color.get(&next).copied().unwrap_or(0) {
                    1 => {
                        let bounded = function.block(next).and_then(loop_bound_of_block).is_some();
                        if !bounded {
                            diags.push(
                                Diagnostic::new(
                                    DiagCode::UnboundedLoop,
                                    format!(
                                        "back edge {block} -> {next} targets a block without a LOOP.BOUND declaration"
                                    ),
                                )
                                .with_function(fid)
                                .with_block(block),
                            );
                        }
                    }
                    0 => {
                        color.insert(next, 1);
                        reachable.insert(next);
                        stack.push((next, 0));
                    }
                    _ => {}
                }
            } else {
                color.insert(block, 2);
                stack.pop();
            }
        }
    }

    for block in &function.blocks {
        if !reachable.contains(&block.id) {
            diags.push(
                Diagnostic::new(
                    DiagCode::UnreachableBlock,
                    format!("block {} is unreachable from entry", block.id),
                )
                .with_function(fid)
                .with_block(block.id),
            );
        }
    }

    // Dominator sets over reachable blocks.
    let order: Vec<BlockId> = function
        .blocks
        .iter()
        .map(|block| block.id)
        .filter(|id| reachable.contains(id))
        .collect();
    let all_reachable: BTreeSet<BlockId> = order.iter().copied().collect();
    let mut predecessors: BTreeMap<BlockId, Vec<BlockId>> = BTreeMap::new();
    for (block, next_list) in &successors {
        if !reachable.contains(block) {
            continue;
        }
        for next in next_list {
            if reachable.contains(next) {
                predecessors.entry(*next).or_default().push(*block);
            }
        }
    }
    let mut dominators: BTreeMap<BlockId, BTreeSet<BlockId>> = BTreeMap::new();
    for id in &order {
        if *id == function.entry {
            let mut set = BTreeSet::new();
            set.insert(*id);
            dominators.insert(*id, set);
        } else {
            dominators.insert(*id, all_reachable.clone());
        }
    }
    loop {
        let mut changed = false;
        for id in &order {
            if *id == function.entry {
                continue;
            }
            let mut intersection: Option<BTreeSet<BlockId>> = None;
            if let Some(preds) = predecessors.get(id) {
                for pred in preds {
                    if let Some(pred_doms) = dominators.get(pred) {
                        intersection = Some(match intersection {
                            None => pred_doms.clone(),
                            Some(current) => current.intersection(pred_doms).copied().collect(),
                        });
                    }
                }
            }
            let mut new_set = intersection.unwrap_or_default();
            new_set.insert(*id);
            if dominators.get(id) != Some(&new_set) {
                dominators.insert(*id, new_set);
                changed = true;
            }
        }
        if !changed {
            break;
        }
    }

    // Definition-use analysis.
    for block in &function.blocks {
        if !reachable.contains(&block.id) {
            continue;
        }
        for (index, instruction) in block.instructions.iter().enumerate() {
            for operand in &instruction.operands {
                check_use(
                    *operand,
                    block,
                    index as u32,
                    Some(instruction.opcode),
                    &defs,
                    &dominators,
                    fid,
                    diags,
                );
            }
        }
        for value in block.terminator.used_values() {
            check_use(
                value,
                block,
                block.instructions.len() as u32,
                None,
                &defs,
                &dominators,
                fid,
                diags,
            );
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn check_use(
    value: ValueId,
    block: &BasicBlock,
    use_index: u32,
    opcode: Option<OpcodeId>,
    defs: &HashMap<ValueId, DefSite>,
    dominators: &BTreeMap<BlockId, BTreeSet<BlockId>>,
    function: FunctionId,
    diags: &mut Vec<Diagnostic>,
) {
    let Some(site) = defs.get(&value) else {
        let mut diagnostic = Diagnostic::new(
            DiagCode::UndefinedValue,
            format!("value v{value} is used but never defined"),
        )
        .with_function(function)
        .with_block(block.id);
        diagnostic.instruction = Some(use_index);
        diagnostic.opcode = opcode;
        diags.push(diagnostic);
        return;
    };
    if site.block == block.id {
        if let Some(defined_at) = site.instruction {
            if defined_at >= use_index {
                let mut diagnostic = Diagnostic::new(
                    DiagCode::UseBeforeDefinition,
                    format!(
                        "value v{value} is defined at instruction {defined_at} and used before that at {use_index}"
                    ),
                )
                .with_function(function)
                .with_block(block.id);
                diagnostic.instruction = Some(use_index);
                diagnostic.opcode = opcode;
                diags.push(diagnostic);
            }
        }
    } else {
        let dominates = dominators
            .get(&block.id)
            .map(|set| set.contains(&site.block))
            .unwrap_or(false);
        if !dominates {
            let mut diagnostic = Diagnostic::new(
                DiagCode::UseBeforeDefinition,
                format!(
                    "value v{value} is defined in block {} which does not dominate block {}",
                    site.block, block.id
                ),
            )
            .with_function(function)
            .with_block(block.id);
            diagnostic.instruction = Some(use_index);
            diagnostic.opcode = opcode;
            diags.push(diagnostic);
        }
    }
}

// ---------------------------------------------------------------------------
// Effects
// ---------------------------------------------------------------------------

pub(crate) fn effect_checks(module: &CanonicalModule, policy: &VerifyPolicy) -> Vec<Diagnostic> {
    let ir = module.module();
    let mut diags = Vec::new();

    if !policy.allowed_effects.contains(ir.effects.declared) {
        diags.push(Diagnostic::new(
            DiagCode::EffectNotAllowed,
            format!(
                "module declares effects {} but policy allows only {}",
                ir.effects.declared, policy.allowed_effects
            ),
        ));
    }

    for function in &ir.functions {
        let fid = function.id;
        if !ir.effects.declared.contains(function.signature.effects) {
            diags.push(
                Diagnostic::new(
                    DiagCode::UndeclaredEffect,
                    format!(
                        "function declares {}, module declares only {}",
                        function.signature.effects, ir.effects.declared
                    ),
                )
                .with_function(fid),
            );
        }
        for block in &function.blocks {
            for (index, instruction) in block.instructions.iter().enumerate() {
                if instruction.opcode == ids::CALL {
                    if let Some(callee) = call_target(instruction).and_then(|id| ir.function(id)) {
                        let callee_effects = callee.signature.effects;
                        if !function.signature.effects.contains(callee_effects) {
                            diags.push(
                                Diagnostic::new(
                                    DiagCode::UndeclaredEffect,
                                    format!(
                                        "CALL to function {} exercises {}, function declares {}",
                                        callee.id.raw(),
                                        callee_effects,
                                        function.signature.effects
                                    ),
                                )
                                .with_function(fid)
                                .with_block(block.id)
                                .with_instruction(index as u32, instruction.opcode),
                            );
                        }
                    }
                    continue;
                }
                let effect = instruction_effect(ir, instruction.opcode, &instruction.immediate);
                if effect.is_pure() {
                    continue;
                }
                if !function.signature.effects.contains(effect) {
                    diags.push(
                        Diagnostic::new(
                            DiagCode::UndeclaredEffect,
                            format!(
                                "instruction exercises {effect}, function declares {}",
                                function.signature.effects
                            ),
                        )
                        .with_function(fid)
                        .with_block(block.id)
                        .with_instruction(index as u32, instruction.opcode),
                    );
                } else if !policy.allowed_effects.contains(effect) {
                    diags.push(
                        Diagnostic::new(
                            DiagCode::EffectNotAllowed,
                            format!(
                                "instruction exercises {effect}, policy allows only {}",
                                policy.allowed_effects
                            ),
                        )
                        .with_function(fid)
                        .with_block(block.id)
                        .with_instruction(index as u32, instruction.opcode),
                    );
                }
            }
        }
    }
    diags
}

// ---------------------------------------------------------------------------
// Capabilities
// ---------------------------------------------------------------------------

pub(crate) fn capability_checks(
    module: &CanonicalModule,
    policy: &VerifyPolicy,
) -> Vec<Diagnostic> {
    let ir = module.module();
    let mut diags = Vec::new();

    let mut seen: BTreeSet<&str> = BTreeSet::new();
    for grant in &ir.capabilities.entries {
        if !seen.insert(grant.capability_id.as_str()) {
            diags.push(Diagnostic::new(
                DiagCode::DuplicateCapability,
                format!(
                    "capability id {} is declared more than once",
                    grant.capability_id
                ),
            ));
        }
        if !is_supported_operation(&grant.operation) {
            diags.push(Diagnostic::new(
                DiagCode::CapabilityNotAllowed,
                format!(
                    "capability {} requests operation {} outside the 0.1 vocabulary",
                    grant.capability_id, grant.operation
                ),
            ));
        } else if grant.required_effect().is_none() {
            diags.push(Diagnostic::new(
                DiagCode::CapabilityNotAllowed,
                format!(
                    "capability {} operation {} has no effect classification",
                    grant.capability_id, grant.operation
                ),
            ));
        } else if !policy
            .allowed_capabilities
            .iter()
            .any(|parent| grant_covers(parent, grant))
        {
            diags.push(Diagnostic::new(
                DiagCode::CapabilityNotAllowed,
                format!(
                    "capability {} ({} on {}) is not covered by any host grant",
                    grant.capability_id, grant.operation, grant.resource_id
                ),
            ));
        }
    }

    for function in &ir.functions {
        let mut calls: u32 = 0;
        for block in &function.blocks {
            for (index, instruction) in block.instructions.iter().enumerate() {
                let Some(definition) = lookup(instruction.opcode) else {
                    continue;
                };
                if !definition.dynamic_effect {
                    continue;
                }
                calls = calls.saturating_add(1);
                if let Immediate::CapabilityRef(capability_index) = instruction.immediate {
                    if ir.capabilities.get(capability_index).is_none() {
                        diags.push(
                            Diagnostic::new(
                                DiagCode::InvalidCapabilityReference,
                                format!(
                                    "CAP.CALL references capability #{capability_index}, only {} declared",
                                    ir.capabilities.entries.len()
                                ),
                            )
                            .with_function(function.id)
                            .with_block(block.id)
                            .with_instruction(index as u32, instruction.opcode),
                        );
                    }
                }
            }
        }
        if calls > ir.resources.capability_call_limit {
            diags.push(
                Diagnostic::new(
                    DiagCode::CapabilityQuotaExceeded,
                    format!(
                        "function performs {calls} capability calls, budget allows {}",
                        ir.resources.capability_call_limit
                    ),
                )
                .with_function(function.id),
            );
        }
    }
    diags
}

// ---------------------------------------------------------------------------
// Resources
// ---------------------------------------------------------------------------

pub(crate) fn resource_checks(module: &CanonicalModule, policy: &VerifyPolicy) -> Vec<Diagnostic> {
    let ir = module.module();
    let mut diags = Vec::new();
    let budget = ir.resources;

    if budget.fuel_limit == 0
        || budget.memory_limit == 0
        || budget.timeout_ms == 0
        || budget.output_limit == 0
    {
        diags.push(Diagnostic::new(
            DiagCode::ResourceBudgetInvalid,
            "fuel, memory, timeout and output limits must be non-zero",
        ));
    }
    if budget.fuel_limit > policy.max_fuel {
        diags.push(Diagnostic::new(
            DiagCode::ResourceLimitExceeded,
            format!(
                "module fuel limit {} exceeds policy max_fuel {}",
                budget.fuel_limit, policy.max_fuel
            ),
        ));
    }
    if budget.memory_limit > policy.max_memory {
        diags.push(Diagnostic::new(
            DiagCode::ResourceLimitExceeded,
            format!(
                "module memory limit {} exceeds policy max_memory {}",
                budget.memory_limit, policy.max_memory
            ),
        ));
    }

    // Unknown-length linear inputs are bounded by both the input cap and the
    // memory cap: inputs are limited at execution entry, allocated bytes by the meter.
    let unknown_length_bound = budget.input_limit.max(budget.memory_limit);
    for function in &ir.functions {
        match estimate_function_fuel_in_module(ir, function.id, unknown_length_bound) {
            None => diags.push(
                Diagnostic::new(
                    DiagCode::StaticFuelExceeded,
                    "cannot bound fuel: unregistered opcode or arithmetic overflow",
                )
                .with_function(function.id),
            ),
            Some(estimate) => {
                if estimate > budget.fuel_limit {
                    diags.push(
                        Diagnostic::new(
                            DiagCode::StaticFuelExceeded,
                            format!(
                                "static fuel bound {estimate} exceeds module fuel_limit {}",
                                budget.fuel_limit
                            ),
                        )
                        .with_function(function.id),
                    );
                }
                if estimate > policy.max_fuel {
                    diags.push(
                        Diagnostic::new(
                            DiagCode::StaticFuelExceeded,
                            format!(
                                "static fuel bound {estimate} exceeds policy max_fuel {}",
                                policy.max_fuel
                            ),
                        )
                        .with_function(function.id),
                    );
                }
            }
        }
        let constant_bytes = static_constant_bytes_in_module(ir, function.id);
        if constant_bytes > budget.memory_limit {
            diags.push(
                Diagnostic::new(
                    DiagCode::ResourceLimitExceeded,
                    format!(
                        "constant payloads ({constant_bytes} bytes) exceed memory_limit {}",
                        budget.memory_limit
                    ),
                )
                .with_function(function.id),
            );
        }
    }
    diags
}
