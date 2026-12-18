//! `lbm-wasm`: a **diagnostic numeric WASM backend** for already-verified LBM
//! modules (ADR-013).
//!
//! The reference interpreter driven through `lbm-runtime` is the **only
//! production execution engine**. This crate exists for differential testing
//! of pure numeric functions: it has no fuel or memory metering, no
//! capability channel, no bytes and no trust token, and nothing in the runtime
//! executes its output. Do not deploy its output as a sandbox for untrusted
//! code.
//!
//! This crate is a translator, not a verifier and not a trust boundary. It
//! only accepts a [`VerifiedModule`] and only translates the closed numeric
//! fragment of LBM 0.1:
//!
//! * module and function effects must be `PURE` (anything else is rejected
//!   before code generation),
//! * every block argument, parameter and the single return value must have
//!   type `u64` or `bool`,
//! * instructions are limited to `CONST.U64`, `ADD/SUB/MUL/DIV_U64`,
//!   `EQ/LT_U64`, `CALL` (to numeric functions of the same module) and the
//!   `LOOP.BOUND` marker (enforced at block entry as a counted loop bound),
//!   with terminators `BRANCH`, `COND_BRANCH`, `RETURN` and `TRAP`.
//!   `HASH_SHA256`, `CAP.CALL`, byte values and all other opcodes are
//!   rejected with [`WasmError::UnsupportedOpcode`].
//!
//! The emitted module is a standalone WebAssembly 1.0 binary. Every function
//! transitively reachable through `CALL` gets its own WASM function; the
//! module exports:
//!
//! * `run`: the requested entry function (`i64` per `u64`, `i32` per `bool`);
//! * `trap`: a mutable `i32` global that receives the LBM [`TrapCode`] right
//!   before the engine executes `unreachable` (WASM traps carry no payload).
//!
//! Semantics mirror the reference interpreter exactly for the supported
//! fragment: unsigned overflow traps (`OVERFLOW = 1`), division by zero
//! traps (`DIVISION_BY_ZERO = 2`), exceeding a loop header's declared bound
//! traps (`LOOP_BOUND = 4`), explicit traps carry their own code. SSA values
//! become WASM locals; arbitrary CFGs (including bounded loops) become a
//! `br_table` state machine inside one `loop`, so no CFG structuring or
//! re-verification is required.
//!
//! [`TrapCode`]: lbm_core::TrapCode

#![forbid(unsafe_code)]
#![deny(missing_docs)]

use std::collections::BTreeMap;

use lbm_core::{BlockId, FunctionId, ValueId, trap};
use lbm_ir::{BasicBlock, Function, Immediate, Instruction, Module, Terminator};
use lbm_opcode::ids;
use lbm_types::{TypeKind, TypeTable};
use lbm_verifier::VerifiedModule;
use thiserror::Error;

/// Name of the exported wrapper function.
pub const EXPORT_FUNCTION: &str = "run";
/// Name of the exported mutable trap-code global.
pub const EXPORT_TRAP_GLOBAL: &str = "trap";

/// Upper bound on locals accepted by the translator (the WASM spec allows
/// 50,000 locals per function).
pub const MAX_LOCALS: usize = 50_000;

/// Reasons the numeric WASM translator rejected a module.
#[derive(Clone, Debug, PartialEq, Eq, Error)]
pub enum WasmError {
    /// The requested entry function does not exist in the module.
    #[error("function {0:?} is not present in the verified module")]
    MissingFunction(FunctionId),
    /// The module or function declares an effect outside `PURE`.
    #[error("effects [{0}] are not supported by the numeric WASM backend")]
    UnsupportedEffect(String),
    /// A type other than `u64` or `bool` appears in the numeric fragment.
    #[error("type '{0}' is not supported by the numeric WASM backend (only u64 and bool)")]
    UnsupportedType(String),
    /// The function returns a number of values other than one.
    #[error("WASM export must return exactly one value, the function returns {0}")]
    UnsupportedReturn(usize),
    /// The opcode is outside the supported numeric fragment.
    #[error("opcode 0x{0:04X} is not supported by the numeric WASM backend")]
    UnsupportedOpcode(u32),
    /// An instruction in verified IR is malformed.
    #[error("malformed verified IR at opcode 0x{opcode:04X}: {reason}")]
    InvalidInstruction {
        /// Opcode of the offending instruction.
        opcode: u32,
        /// Human-readable description of the defect.
        reason: String,
    },
    /// The verified IR is internally inconsistent.
    #[error("inconsistent verified IR: {0}")]
    InvalidState(String),
    /// A value is referenced without a definition.
    #[error("value v{0} is used but never defined")]
    UnknownValue(u32),
    /// A terminator references a block that does not exist.
    #[error("block {0:?} is referenced but missing")]
    MissingBlock(BlockId),
    /// Two definitions give conflicting types for the same value.
    #[error("contradictory types for value v{0}")]
    TypeConflict(u32),
    /// The translated function would need more locals than allowed.
    #[error("function needs {0} locals, exceeding the backend limit of {MAX_LOCALS}")]
    TooManyLocals(usize),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum WasmType {
    I32,
    I64,
}

impl WasmType {
    fn byte(self) -> u8 {
        match self {
            Self::I32 => 0x7F,
            Self::I64 => 0x7E,
        }
    }
}

fn resolve_type(types: &TypeTable, id: lbm_core::TypeId) -> Result<WasmType, WasmError> {
    match types.get(id) {
        Some(definition) => match &definition.kind {
            TypeKind::U64 => Ok(WasmType::I64),
            TypeKind::Bool => Ok(WasmType::I32),
            other => Err(WasmError::UnsupportedType(other.name().to_string())),
        },
        None => Err(WasmError::InvalidState(format!(
            "type id {} is not in the module type table",
            id.raw()
        ))),
    }
}

/// A compiled numeric function: signature plus WASM body (locals + code + end).
struct CompiledFunction {
    params: Vec<WasmType>,
    returns: WasmType,
    body: Vec<u8>,
}

fn call_target_of(instruction: &Instruction) -> Result<FunctionId, WasmError> {
    let invalid = |reason: &str| WasmError::InvalidInstruction {
        opcode: instruction.opcode.raw() as u32,
        reason: reason.to_string(),
    };
    let Immediate::U64(raw) = instruction.immediate else {
        return Err(invalid("CALL requires a u64 function immediate"));
    };
    let raw = u32::try_from(raw).map_err(|_| invalid("CALL target does not fit a function id"))?;
    Ok(FunctionId(raw))
}

/// Compile one function of a verified module into a standalone WASM binary.
///
/// Every function transitively reachable through `CALL` is translated into its
/// own WASM function (the verified call graph is acyclic, so the emitted
/// module has no recursion). All reachable functions must stay inside the
/// pure numeric fragment.
pub fn emit_wasm(module: &VerifiedModule, function_id: FunctionId) -> Result<Vec<u8>, WasmError> {
    let ir = module.module().module();
    let function = ir
        .function(function_id)
        .ok_or(WasmError::MissingFunction(function_id))?;

    // Only closed, effect-free modules are translated. Capability use is
    // additionally rejected at the opcode level (`CAP.CALL`).
    if !ir.effects.declared.is_pure() {
        return Err(WasmError::UnsupportedEffect(
            ir.effects.declared.names().join(","),
        ));
    }
    if !function.signature.effects.is_pure() {
        return Err(WasmError::UnsupportedEffect(
            function.signature.effects.names().join(","),
        ));
    }

    // Transitive closure of numeric callees. The verified call graph is
    // acyclic; the map still guards the walk against repeated visits.
    let mut reachable: BTreeMap<FunctionId, &Function> = BTreeMap::new();
    let mut stack: Vec<FunctionId> = vec![function_id];
    while let Some(id) = stack.pop() {
        if reachable.contains_key(&id) {
            continue;
        }
        let current = ir.function(id).ok_or(WasmError::MissingFunction(id))?;
        if !current.signature.effects.is_pure() {
            return Err(WasmError::UnsupportedEffect(
                current.signature.effects.names().join(","),
            ));
        }
        reachable.insert(id, current);
        for block in &current.blocks {
            for instruction in &block.instructions {
                if instruction.opcode == ids::CALL {
                    stack.push(call_target_of(instruction)?);
                }
            }
        }
    }
    let call_targets: BTreeMap<FunctionId, u32> = reachable
        .keys()
        .enumerate()
        .map(|(index, id)| (*id, index as u32))
        .collect();

    let mut compiled: Vec<CompiledFunction> = Vec::with_capacity(reachable.len());
    for (id, callee) in &reachable {
        let _ = id;
        let (params, returns, body) = compile_function(ir, callee, &call_targets)?;
        compiled.push(CompiledFunction {
            params,
            returns,
            body,
        });
    }

    // Type section entries: unique (params -> result) signatures.
    let mut type_entries: Vec<(Vec<WasmType>, WasmType)> = Vec::new();
    let mut type_indices: Vec<u32> = Vec::with_capacity(compiled.len());
    for callee in &compiled {
        let signature = (callee.params.clone(), callee.returns);
        let index = match type_entries.iter().position(|entry| *entry == signature) {
            Some(index) => index as u32,
            None => {
                type_entries.push(signature);
                (type_entries.len() - 1) as u32
            }
        };
        type_indices.push(index);
    }
    let run_index = *call_targets
        .get(&function_id)
        .ok_or(WasmError::MissingFunction(function_id))?;
    let bodies: Vec<Vec<u8>> = compiled.into_iter().map(|callee| callee.body).collect();
    Ok(assemble(&type_entries, &type_indices, &bodies, run_index))
}

/// Translate one function body into `(param types, return type, body bytes)`.
fn compile_function(
    ir: &Module,
    function: &Function,
    call_targets: &BTreeMap<FunctionId, u32>,
) -> Result<(Vec<WasmType>, WasmType, Vec<u8>), WasmError> {
    let entry = function
        .block(function.entry)
        .ok_or(WasmError::MissingBlock(function.entry))?;
    if entry.arguments.len() != function.signature.params.len() {
        return Err(WasmError::InvalidState(format!(
            "entry block {} has {} arguments but the signature declares {} parameters",
            function.entry.raw(),
            entry.arguments.len(),
            function.signature.params.len()
        )));
    }
    let param_types = function
        .signature
        .params
        .iter()
        .map(|id| resolve_type(&ir.types, *id))
        .collect::<Result<Vec<_>, _>>()?;
    if function.signature.returns.len() != 1 {
        return Err(WasmError::UnsupportedReturn(
            function.signature.returns.len(),
        ));
    }
    let return_type = resolve_type(&ir.types, function.signature.returns[0])?;

    // Collect the WASM type of every SSA value.
    let mut value_types: BTreeMap<ValueId, WasmType> = BTreeMap::new();
    let mut bind = |value: ValueId, ty: WasmType| -> Result<(), WasmError> {
        match value_types.get(&value) {
            Some(existing) if *existing != ty => Err(WasmError::TypeConflict(value.raw())),
            Some(_) => Ok(()),
            None => {
                value_types.insert(value, ty);
                Ok(())
            }
        }
    };
    for (index, argument) in entry.arguments.iter().enumerate() {
        bind(argument.value, param_types[index])?;
    }
    for block in &function.blocks {
        for argument in &block.arguments {
            let ty = resolve_type(&ir.types, argument.ty)?;
            bind(argument.value, ty)?;
        }
        for (instruction_index, instruction) in block.instructions.iter().enumerate() {
            if instruction.opcode == ids::LOOP_BOUND && instruction_index != 0 {
                return Err(WasmError::InvalidInstruction {
                    opcode: instruction.opcode.raw() as u32,
                    reason: "LOOP.BOUND must be the first instruction of its block".into(),
                });
            }
            let produced = check_instruction(ir, instruction)?;
            match (instruction.result, produced) {
                (Some(result), Some(ty)) => bind(result, ty)?,
                (None, None) => {}
                (Some(_), None) => {
                    return Err(WasmError::InvalidInstruction {
                        opcode: instruction.opcode.raw() as u32,
                        reason: "instruction produces no value but defines a result".into(),
                    });
                }
                (None, Some(_)) => {
                    return Err(WasmError::InvalidInstruction {
                        opcode: instruction.opcode.raw() as u32,
                        reason: "instruction must define a result".into(),
                    });
                }
            }
        }
    }

    // Assign WASM locals: parameters first, then SSA values in value order,
    // then the dispatch pc and one visit counter per bounded loop header.
    let mut locals: BTreeMap<ValueId, (u32, WasmType)> = BTreeMap::new();
    for (index, argument) in entry.arguments.iter().enumerate() {
        locals.insert(argument.value, (index as u32, param_types[index]));
    }
    let mut extra_types: Vec<WasmType> = Vec::new();
    let mut next_local = entry.arguments.len() as u32;
    for (value, ty) in &value_types {
        if locals.contains_key(value) {
            continue;
        }
        locals.insert(*value, (next_local, *ty));
        extra_types.push(*ty);
        next_local += 1;
    }
    let pc_local = next_local;
    extra_types.push(WasmType::I32);
    next_local += 1;
    let mut counters: BTreeMap<BlockId, u32> = BTreeMap::new();
    for block in &function.blocks {
        if loop_bound_of_block(block).is_some() {
            counters.insert(block.id, next_local);
            extra_types.push(WasmType::I64);
            next_local += 1;
        }
    }
    if next_local as usize > MAX_LOCALS {
        return Err(WasmError::TooManyLocals(next_local as usize));
    }

    let mut block_indices: BTreeMap<BlockId, u32> = BTreeMap::new();
    for (index, block) in function.blocks.iter().enumerate() {
        block_indices.insert(block.id, index as u32);
    }
    let entry_index = *block_indices
        .get(&function.entry)
        .ok_or(WasmError::MissingBlock(function.entry))?;

    let mut emitter = Emitter {
        function,
        locals,
        counters,
        block_indices,
        pc_local,
        call_targets: call_targets.clone(),
        code: Vec::new(),
    };
    emitter.emit_body(entry_index)?;

    // Function body = locals declaration + code + end.
    let mut body = Vec::new();
    let mut runs: Vec<(u32, WasmType)> = Vec::new();
    for ty in &extra_types {
        match runs.last_mut() {
            Some((count, last)) if last == ty => *count += 1,
            _ => runs.push((1, *ty)),
        }
    }
    uleb(&mut body, runs.len() as u64);
    for (count, ty) in runs {
        uleb(&mut body, u64::from(count));
        body.push(ty.byte());
    }
    body.extend_from_slice(&emitter.code);
    body.push(0x0B); // end of function
    Ok((param_types, return_type, body))
}

/// Type-check one instruction against the supported fragment and return the
/// WASM type it produces (`None` for the `LOOP.BOUND` marker).
fn check_instruction(
    ir: &Module,
    instruction: &Instruction,
) -> Result<Option<WasmType>, WasmError> {
    let opcode = instruction.opcode;
    let invalid = |reason: &str| WasmError::InvalidInstruction {
        opcode: opcode.raw() as u32,
        reason: reason.to_string(),
    };
    let binary = || -> Result<(), WasmError> {
        if instruction.operands.len() != 2 {
            return Err(invalid("binary opcode needs exactly two operands"));
        }
        if instruction.result.is_none() {
            return Err(invalid("binary opcode must define a result"));
        }
        if !matches!(instruction.immediate, Immediate::None) {
            return Err(invalid("binary opcode takes no immediate"));
        }
        Ok(())
    };
    match opcode {
        ids::CONST_U64 => {
            if !matches!(instruction.immediate, Immediate::U64(_)) {
                return Err(invalid("CONST.U64 requires a u64 immediate"));
            }
            if !instruction.operands.is_empty() {
                return Err(invalid("CONST.U64 takes no operands"));
            }
            Ok(Some(WasmType::I64))
        }
        ids::ADD_U64 | ids::SUB_U64 | ids::MUL_U64 | ids::DIV_U64 => {
            binary()?;
            Ok(Some(WasmType::I64))
        }
        ids::EQ_U64 | ids::LT_U64 => {
            binary()?;
            Ok(Some(WasmType::I32))
        }
        ids::CALL => {
            if instruction.result.is_none() {
                return Err(invalid("CALL must define a result"));
            }
            let callee_id = call_target_of(instruction)?;
            let callee = ir
                .function(callee_id)
                .ok_or(WasmError::MissingFunction(callee_id))?;
            if callee.signature.returns.len() != 1 {
                return Err(WasmError::UnsupportedReturn(callee.signature.returns.len()));
            }
            if instruction.operands.len() != callee.signature.params.len() {
                return Err(invalid(
                    "CALL operand count does not match the callee signature",
                ));
            }
            for param in &callee.signature.params {
                resolve_type(&ir.types, *param)?;
            }
            resolve_type(&ir.types, callee.signature.returns[0]).map(Some)
        }
        ids::LOOP_BOUND => {
            if instruction.result.is_some() {
                return Err(invalid("LOOP.BOUND produces no value"));
            }
            if !instruction.operands.is_empty() {
                return Err(invalid("LOOP.BOUND takes no operands"));
            }
            match instruction.immediate {
                Immediate::U64(bound) if bound > 0 => Ok(None),
                _ => Err(invalid("LOOP.BOUND requires a non-zero u64 immediate")),
            }
        }
        other => Err(WasmError::UnsupportedOpcode(other.raw() as u32)),
    }
}

fn loop_bound_of_block(block: &BasicBlock) -> Option<u64> {
    match block.instructions.first() {
        Some(Instruction {
            opcode,
            immediate: Immediate::U64(bound),
            ..
        }) if *opcode == ids::LOOP_BOUND => Some(*bound),
        _ => None,
    }
}

struct Emitter<'a> {
    function: &'a Function,
    locals: BTreeMap<ValueId, (u32, WasmType)>,
    counters: BTreeMap<BlockId, u32>,
    block_indices: BTreeMap<BlockId, u32>,
    pc_local: u32,
    call_targets: BTreeMap<FunctionId, u32>,
    code: Vec<u8>,
}

impl Emitter<'_> {
    fn emit_body(&mut self, entry_index: u32) -> Result<(), WasmError> {
        let block_count = self.function.blocks.len();
        self.i32_const(entry_index);
        self.set(self.pc_local);
        self.op(0x02); // block $exit
        self.op(0x40);
        self.op(0x03); // loop $dispatch
        self.op(0x40);
        for _ in 0..block_count {
            self.op(0x02); // block $B_i
            self.op(0x40);
        }
        // Dispatch: pc -> B_pc; any other pc exits to `$exit` -> unreachable.
        self.get(self.pc_local);
        self.op(0x0E); // br_table
        uleb(&mut self.code, block_count as u64);
        for index in 0..block_count {
            uleb(&mut self.code, index as u64);
        }
        uleb(&mut self.code, block_count as u64 + 1);

        for (index, block) in self.function.blocks.iter().enumerate() {
            self.op(0x0B); // end $B_index: state `index` starts here

            // Bounded loop headers count every entry, matching the interpreter.
            if let Some(bound) = loop_bound_of_block(block) {
                let counter = *self
                    .counters
                    .get(&block.id)
                    .ok_or_else(|| WasmError::InvalidState("missing loop counter local".into()))?;
                self.get(counter);
                self.i64_const(1);
                self.op(0x7C); // i64.add
                self.tee(counter);
                self.i64_const(bound);
                self.op(0x56); // i64.gt_u
                self.op(0x04);
                self.op(0x40);
                self.trap(trap::LOOP_BOUND.raw());
                self.op(0x0B);
            }

            for instruction in &block.instructions {
                if instruction.opcode == ids::LOOP_BOUND {
                    continue;
                }
                self.emit_instruction(instruction)?;
            }
            let loop_depth = (block_count - 1 - index) as u32;
            self.emit_terminator(block, loop_depth)?;
        }
        self.op(0x0B); // end loop $dispatch
        self.op(0x0B); // end block $exit
        self.op(0x00); // unreachable (invalid pc)
        Ok(())
    }

    fn emit_instruction(&mut self, instruction: &Instruction) -> Result<(), WasmError> {
        let result = instruction.result.ok_or(WasmError::InvalidInstruction {
            opcode: instruction.opcode.raw() as u32,
            reason: "instruction must define a result".into(),
        })?;
        let target = self.local(result)?;
        match instruction.opcode {
            ids::CONST_U64 => {
                let Immediate::U64(value) = instruction.immediate else {
                    return Err(WasmError::InvalidInstruction {
                        opcode: instruction.opcode.raw() as u32,
                        reason: "CONST.U64 requires a u64 immediate".into(),
                    });
                };
                self.i64_const(value);
                self.set(target);
            }
            ids::ADD_U64 => {
                let (left, right) = self.binary_operands(instruction)?;
                self.get(left);
                self.get(right);
                self.op(0x7C); // i64.add (wrapping)
                self.set(target);
                // Unsigned overflow iff wrapped result < either operand (check left).
                self.get(target);
                self.get(left);
                self.op(0x54); // i64.lt_u
                self.op(0x04);
                self.op(0x40);
                self.trap(trap::OVERFLOW.raw());
                self.op(0x0B);
            }
            ids::SUB_U64 => {
                let (left, right) = self.binary_operands(instruction)?;
                self.get(left);
                self.get(right);
                self.op(0x7D); // i64.sub
                self.set(target);
                // Underflow iff left < right.
                self.get(left);
                self.get(right);
                self.op(0x54); // i64.lt_u
                self.op(0x04);
                self.op(0x40);
                self.trap(trap::OVERFLOW.raw());
                self.op(0x0B);
            }
            ids::MUL_U64 => {
                let (left, right) = self.binary_operands(instruction)?;
                self.get(left);
                self.get(right);
                self.op(0x7E); // i64.mul
                self.set(target);
                // For right != 0: overflow iff (result /u right) != left.
                self.get(right);
                self.op(0x50); // i64.eqz
                self.op(0x04);
                self.op(0x40);
                self.op(0x05); // else
                self.get(target);
                self.get(right);
                self.op(0x80); // i64.div_u
                self.get(left);
                self.op(0x52); // i64.ne
                self.op(0x04);
                self.op(0x40);
                self.trap(trap::OVERFLOW.raw());
                self.op(0x0B);
                self.op(0x0B);
            }
            ids::DIV_U64 => {
                let (left, right) = self.binary_operands(instruction)?;
                self.get(right);
                self.op(0x50); // i64.eqz
                self.op(0x04);
                self.op(0x40);
                self.trap(trap::DIVISION_BY_ZERO.raw());
                self.op(0x0B);
                self.get(left);
                self.get(right);
                self.op(0x80); // i64.div_u
                self.set(target);
            }
            ids::EQ_U64 => {
                let (left, right) = self.binary_operands(instruction)?;
                self.get(left);
                self.get(right);
                self.op(0x51); // i64.eq
                self.set(target);
            }
            ids::LT_U64 => {
                let (left, right) = self.binary_operands(instruction)?;
                self.get(left);
                self.get(right);
                self.op(0x54); // i64.lt_u
                self.set(target);
            }
            ids::CALL => {
                let callee_id = call_target_of(instruction)?;
                let wasm_index = *self
                    .call_targets
                    .get(&callee_id)
                    .ok_or(WasmError::MissingFunction(callee_id))?;
                let mut arguments = Vec::with_capacity(instruction.operands.len());
                for operand in &instruction.operands {
                    arguments.push(self.local(*operand)?);
                }
                for argument in arguments {
                    self.get(argument);
                }
                self.op(0x10); // call
                uleb(&mut self.code, u64::from(wasm_index));
                self.set(target);
            }
            other => return Err(WasmError::UnsupportedOpcode(other.raw() as u32)),
        }
        Ok(())
    }

    fn emit_terminator(&mut self, block: &BasicBlock, loop_depth: u32) -> Result<(), WasmError> {
        match &block.terminator {
            Terminator::Branch { target, args } => {
                let target_index = self.block_index(*target)?;
                self.copy_args(*target, args)?;
                self.i32_const(target_index);
                self.set(self.pc_local);
                self.branch(loop_depth);
            }
            Terminator::CondBranch {
                condition,
                then_block,
                then_args,
                else_block,
                else_args,
            } => {
                let condition = self.local(*condition)?;
                let then_index = self.block_index(*then_block)?;
                let else_index = self.block_index(*else_block)?;
                self.get(condition);
                self.op(0x04);
                self.op(0x40);
                self.copy_args(*then_block, then_args)?;
                self.i32_const(then_index);
                self.set(self.pc_local);
                self.branch(loop_depth + 1);
                self.op(0x05); // else
                self.copy_args(*else_block, else_args)?;
                self.i32_const(else_index);
                self.set(self.pc_local);
                self.branch(loop_depth + 1);
                self.op(0x0B);
            }
            Terminator::Return { values } => {
                if values.len() != 1 {
                    return Err(WasmError::UnsupportedReturn(values.len()));
                }
                let value = self.local(values[0])?;
                self.get(value);
                self.op(0x0F); // return
            }
            Terminator::Trap { code } => self.trap(code.raw()),
        }
        Ok(())
    }

    /// Parallel copy of branch operands into the target block's argument
    /// locals: push every source first, then pop into destinations in reverse.
    fn copy_args(&mut self, target: BlockId, args: &[ValueId]) -> Result<(), WasmError> {
        let target_block = self
            .function
            .block(target)
            .ok_or(WasmError::MissingBlock(target))?;
        if args.len() != target_block.arguments.len() {
            return Err(WasmError::InvalidState(format!(
                "branch to block {} passes {} arguments, expected {}",
                target.raw(),
                args.len(),
                target_block.arguments.len()
            )));
        }
        let mut sources = Vec::with_capacity(args.len());
        for argument in args {
            sources.push(self.local(*argument)?);
        }
        let mut targets = Vec::with_capacity(target_block.arguments.len());
        for argument in &target_block.arguments {
            targets.push(self.local(argument.value)?);
        }
        for source in sources {
            self.get(source);
        }
        for destination in targets.into_iter().rev() {
            self.set(destination);
        }
        Ok(())
    }

    fn binary_operands(&self, instruction: &Instruction) -> Result<(u32, u32), WasmError> {
        let left = instruction
            .operands
            .first()
            .copied()
            .ok_or_else(|| self.bad_operands(instruction))?;
        let right = instruction
            .operands
            .get(1)
            .copied()
            .ok_or_else(|| self.bad_operands(instruction))?;
        Ok((self.local(left)?, self.local(right)?))
    }

    fn bad_operands(&self, instruction: &Instruction) -> WasmError {
        WasmError::InvalidInstruction {
            opcode: instruction.opcode.raw() as u32,
            reason: "binary opcode needs exactly two operands".into(),
        }
    }

    fn block_index(&self, block: BlockId) -> Result<u32, WasmError> {
        self.block_indices
            .get(&block)
            .copied()
            .ok_or(WasmError::MissingBlock(block))
    }

    fn local(&self, value: ValueId) -> Result<u32, WasmError> {
        self.locals
            .get(&value)
            .map(|(index, _)| *index)
            .ok_or(WasmError::UnknownValue(value.raw()))
    }

    fn get(&mut self, local: u32) {
        self.op(0x20);
        uleb(&mut self.code, u64::from(local));
    }

    fn set(&mut self, local: u32) {
        self.op(0x21);
        uleb(&mut self.code, u64::from(local));
    }

    fn tee(&mut self, local: u32) {
        self.op(0x22);
        uleb(&mut self.code, u64::from(local));
    }

    fn branch(&mut self, depth: u32) {
        self.op(0x0C);
        uleb(&mut self.code, u64::from(depth));
    }

    fn op(&mut self, byte: u8) {
        self.code.push(byte);
    }

    fn i32_const(&mut self, value: u32) {
        self.code.push(0x41);
        sleb64(&mut self.code, i64::from(value));
    }

    fn i64_const(&mut self, value: u64) {
        self.code.push(0x42);
        sleb64(&mut self.code, value as i64);
    }

    /// Record `code` in the exported trap global and trap via `unreachable`.
    fn trap(&mut self, code: u32) {
        self.i32_const(code);
        self.op(0x24); // global.set 0
        uleb(&mut self.code, 0);
        self.op(0x00); // unreachable
    }
}

// ---------------------------------------------------------------------------
// WASM binary assembly
// ---------------------------------------------------------------------------

fn assemble(
    type_entries: &[(Vec<WasmType>, WasmType)],
    function_types: &[u32],
    bodies: &[Vec<u8>],
    run_index: u32,
) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(b"\0asm");
    out.extend_from_slice(&[1, 0, 0, 0]);

    // Type section (id 1): one entry per distinct signature.
    let mut types = Vec::new();
    uleb(&mut types, type_entries.len() as u64);
    for (params, returns) in type_entries {
        types.push(0x60);
        uleb(&mut types, params.len() as u64);
        for ty in params {
            types.push(ty.byte());
        }
        uleb(&mut types, 1);
        types.push(returns.byte());
    }
    section(&mut out, 1, &types);

    // Function section (id 3): type index of every function body.
    let mut functions = Vec::new();
    uleb(&mut functions, function_types.len() as u64);
    for type_index in function_types {
        uleb(&mut functions, u64::from(*type_index));
    }
    section(&mut out, 3, &functions);

    // Global section (id 6): `trap: mut i32 = 0`, a reset per invocation is
    // not needed because the host reads it only after a trap.
    let mut globals = Vec::new();
    uleb(&mut globals, 1);
    globals.push(WasmType::I32.byte());
    globals.push(0x01); // mutable
    globals.push(0x41);
    sleb64(&mut globals, 0); // i32.const 0
    globals.push(0x0B);
    section(&mut out, 6, &globals);

    // Export section (id 7): `run` (the requested entry function) and `trap`
    // (global 0). Callee functions stay internal.
    let mut exports = Vec::new();
    uleb(&mut exports, 2);
    uleb(&mut exports, EXPORT_FUNCTION.len() as u64);
    exports.extend_from_slice(EXPORT_FUNCTION.as_bytes());
    exports.push(0x00);
    uleb(&mut exports, u64::from(run_index));
    uleb(&mut exports, EXPORT_TRAP_GLOBAL.len() as u64);
    exports.extend_from_slice(EXPORT_TRAP_GLOBAL.as_bytes());
    exports.push(0x03);
    uleb(&mut exports, 0);
    section(&mut out, 7, &exports);

    // Code section (id 10): one body per function.
    let mut code = Vec::new();
    uleb(&mut code, bodies.len() as u64);
    for body in bodies {
        uleb(&mut code, body.len() as u64);
        code.extend_from_slice(body);
    }
    section(&mut out, 10, &code);

    // The module hash is embedded nowhere: WASM bytes are a derived artifact
    // of the verified module; the host compares observed semantics against
    // the interpreter instead of trusting the WASM image as identity.
    out
}

fn section(out: &mut Vec<u8>, id: u8, content: &[u8]) {
    out.push(id);
    uleb(out, content.len() as u64);
    out.extend_from_slice(content);
}

fn uleb(out: &mut Vec<u8>, mut value: u64) {
    loop {
        let byte = (value & 0x7F) as u8;
        value >>= 7;
        if value == 0 {
            out.push(byte);
            break;
        }
        out.push(byte | 0x80);
    }
}

fn sleb64(out: &mut Vec<u8>, mut value: i64) {
    loop {
        let byte = (value & 0x7F) as u8;
        value >>= 7;
        let sign_bit = byte & 0x40 != 0;
        if (value == 0 && !sign_bit) || (value == -1 && sign_bit) {
            out.push(byte);
            break;
        }
        out.push(byte | 0x80);
    }
}
