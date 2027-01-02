//! Fuel-metered interpreter for verified `LBM02SC` modules.

use sha2::{Digest, Sha256};

use lbm_sc_core::{
    MAX_BYTES_LEN, MAX_VALUE_BYTES, ScError, ScHash, ScModule, ScOp, ScSpan, ScTrap, ScType,
    ScValue, TypeDescriptor, canonical_eq_values, value_encoded_len, value_matches_type,
};

use crate::evidence::build_evidence;
use crate::{Host, RunOutcome, RunResult, RunStatus};

struct Machine<'a> {
    module: &'a ScModule,
    host: &'a mut dyn Host,
    fuel_left: u64,
    fuel_used: u64,
    memory_limit: u64,
    memory_used: u64,
    memory_peak: u64,
    stack: Vec<ScValue>,
    lengths: Vec<usize>,
    locals: Vec<ScValue>,
    local_lengths: Vec<usize>,
    cap_quota: Vec<u64>,
    capcalls_left: u64,
    current_span: Option<ScSpan>,
}

pub(crate) fn execute(
    verified: &lbm_sc_verifier::VerifiedModule,
    inputs: &[ScValue],
    host: &mut dyn Host,
    policy_hash: ScHash,
) -> RunOutcome {
    let module = verified.module();
    let memory_limit = module.budget.memory.min(MAX_VALUE_BYTES as u64);
    let mut machine = Machine {
        module,
        host,
        fuel_left: module.budget.fuel,
        fuel_used: 0,
        memory_limit,
        memory_used: 0,
        memory_peak: 0,
        stack: Vec::new(),
        lengths: Vec::new(),
        locals: Vec::new(),
        local_lengths: Vec::new(),
        cap_quota: module.effects.grants.iter().map(|g| g.quota).collect(),
        capcalls_left: module.budget.capcalls,
        current_span: None,
    };
    let (status, outputs) = match machine.run(inputs) {
        Ok(outputs) => (RunStatus::Returned, outputs),
        Err(trap) => (RunStatus::Trapped(trap), Vec::new()),
    };
    let outputs_digest =
        lbm_sc_core::digest_outputs(&outputs, &module.type_table).unwrap_or([0u8; 32]);
    let (status_label, trap_span) = match &status {
        RunStatus::Returned => ("RETURNED".to_string(), None),
        RunStatus::Trapped(trap) => (format!("TRAPPED({})", trap.code()), machine.current_span),
    };
    let evidence = build_evidence(
        verified,
        policy_hash,
        status_label,
        outputs_digest,
        outputs.len() as u64,
        machine.fuel_used,
        machine.memory_peak,
    );
    RunOutcome {
        result: RunResult {
            status,
            outputs,
            fuel_consumed: machine.fuel_used,
            memory_peak: machine.memory_peak,
            trap_span,
        },
        evidence,
    }
}

fn map_core_error(err: ScError) -> ScTrap {
    match err {
        ScError::DepthExceeded => ScTrap::DepthOverflow,
        ScError::LimitExceeded | ScError::LengthOverflow | ScError::TrailingBytes => {
            ScTrap::BudgetExhausted
        }
        _ => ScTrap::TypeMismatch,
    }
}

fn resolved_type(index: u32, table: &[TypeDescriptor]) -> Result<ScType, ScTrap> {
    let idx = usize::try_from(index).map_err(|_| ScTrap::TypeMismatch)?;
    let desc = table.get(idx).ok_or(ScTrap::TypeMismatch)?;
    Ok(match desc {
        TypeDescriptor::Struct { .. } => ScType::Struct(index),
        TypeDescriptor::Enum { .. } => ScType::Enum(index),
        TypeDescriptor::Alias { ty, .. } => ty.clone(),
    })
}

fn value_has_type(value: &ScValue, ty: &ScType, table: &[TypeDescriptor]) -> Result<bool, ScTrap> {
    value_encoded_len(value, table).map_err(map_core_error)?;
    let ok = value_matches_type(value, ty, table).map_err(map_core_error)?;
    if !ok {
        return Ok(false);
    }
    if let (ScValue::Array(elem_index, _), ScType::Array(expected_elem, _)) = (value, ty) {
        return Ok(&resolved_type(*elem_index, table)? == expected_elem.as_ref());
    }
    Ok(true)
}

/// Validate both operands' canonical encodings, then compare their tagged trees
/// structurally. `encode_value` is injective on valid values, so this is
/// byte-identical to comparing encoded buffers without allocating.
fn canonical_eq(a: &ScValue, b: &ScValue, table: &[TypeDescriptor]) -> Result<bool, ScTrap> {
    value_encoded_len(a, table).map_err(map_core_error)?;
    value_encoded_len(b, table).map_err(map_core_error)?;
    Ok(canonical_eq_values(a, b))
}

impl Machine<'_> {
    fn charge(&mut self, cost: u64) -> Result<(), ScTrap> {
        if cost > self.fuel_left {
            self.fuel_used = self.fuel_used.saturating_add(self.fuel_left);
            self.fuel_left = 0;
            return Err(ScTrap::BudgetExhausted);
        }
        self.fuel_left -= cost;
        self.fuel_used = self.fuel_used.saturating_add(cost);
        Ok(())
    }

    fn push(&mut self, value: ScValue) -> Result<(), ScTrap> {
        let len = value_encoded_len(&value, &self.module.type_table).map_err(map_core_error)?;
        if len > MAX_VALUE_BYTES {
            return Err(ScTrap::BudgetExhausted);
        }
        let next = self.memory_used.saturating_add(len as u64);
        if next > self.memory_limit {
            return Err(ScTrap::BudgetExhausted);
        }
        self.memory_used = next;
        self.memory_peak = self.memory_peak.max(next);
        self.lengths.push(len);
        self.stack.push(value);
        Ok(())
    }

    fn pop(&mut self) -> Result<ScValue, ScTrap> {
        let value = self.stack.pop().ok_or(ScTrap::TypeMismatch)?;
        let len = self.lengths.pop().ok_or(ScTrap::TypeMismatch)?;
        self.memory_used = self.memory_used.saturating_sub(len as u64);
        Ok(value)
    }

    /// Store into a local slot, replacing any previous value and keeping the
    /// exact metered memory accounting for both the slot and the operand stack.
    fn store_local(&mut self, index: usize, value: ScValue) -> Result<(), ScTrap> {
        let len = value_encoded_len(&value, &self.module.type_table).map_err(map_core_error)?;
        let len_u64 = len as u64;
        if len_u64 > MAX_VALUE_BYTES as u64 {
            return Err(ScTrap::BudgetExhausted);
        }
        if index >= lbm_sc_core::MAX_LOCAL_SLOTS {
            return Err(ScTrap::OutOfBounds);
        }
        let old = if index < self.local_lengths.len() {
            self.local_lengths[index] as u64
        } else {
            0
        };
        let next = self.memory_used.saturating_sub(old).saturating_add(len_u64);
        if next > self.memory_limit {
            return Err(ScTrap::BudgetExhausted);
        }
        if index >= self.locals.len() {
            self.locals.resize_with(index + 1, || ScValue::Unit);
            self.local_lengths.resize(index + 1, 0);
        }
        self.memory_used = next;
        self.memory_peak = self.memory_peak.max(next);
        self.locals[index] = value;
        self.local_lengths[index] = len;
        Ok(())
    }

    fn pop_of_type(&mut self, ty: &ScType) -> Result<ScValue, ScTrap> {
        let value = self.pop()?;
        if !value_has_type(&value, ty, &self.module.type_table)? {
            return Err(ScTrap::TypeMismatch);
        }
        Ok(value)
    }

    fn run(&mut self, inputs: &[ScValue]) -> Result<Vec<ScValue>, ScTrap> {
        let entry = self.module.functions.first().ok_or(ScTrap::TypeMismatch)?;
        if inputs.len() != entry.params.len() {
            return Err(ScTrap::TypeMismatch);
        }
        let mut input_bytes = 0usize;
        for (value, param_ty) in inputs.iter().zip(entry.params.iter()) {
            let encoded_len =
                value_encoded_len(value, &self.module.type_table).map_err(map_core_error)?;
            input_bytes = input_bytes.saturating_add(encoded_len);
            if input_bytes as u64 > self.module.budget.input {
                return Err(ScTrap::BudgetExhausted);
            }
            if !value_has_type(value, param_ty, &self.module.type_table)? {
                return Err(ScTrap::TypeMismatch);
            }
            self.push(value.clone())?;
        }
        let mut pc = 0usize;
        loop {
            let block = entry.blocks.get(pc).ok_or(ScTrap::OutOfBounds)?;
            let mut ii = 0usize;
            while ii < block.instructions.len() {
                let instr = &block.instructions[ii];
                self.current_span = instr.span;
                let structured = matches!(
                    instr.op,
                    ScOp::StructPack { .. }
                        | ScOp::StructGet { .. }
                        | ScOp::EnumMake { .. }
                        | ScOp::EnumCase { .. }
                        | ScOp::EnumPayload { .. }
                        | ScOp::TuplePack { .. }
                        | ScOp::TupleGet { .. }
                        | ScOp::ArrayNew { .. }
                        | ScOp::ArrayGet { .. }
                        | ScOp::ArraySet { .. }
                );
                let before_size = if structured {
                    self.lengths.last().copied().unwrap_or(0) as u64
                } else {
                    0
                };
                self.charge(1u64.saturating_add(before_size))?;
                match &instr.op {
                    ScOp::Return => {
                        if self.stack.len() != entry.returns.len() {
                            return Err(ScTrap::TypeMismatch);
                        }
                        for (value, ty) in self.stack.iter().zip(entry.returns.iter()) {
                            if !value_has_type(value, ty, &self.module.type_table)? {
                                return Err(ScTrap::TypeMismatch);
                            }
                        }
                        return Ok(std::mem::take(&mut self.stack));
                    }
                    ScOp::Jump { target } => {
                        pc = usize::try_from(*target).map_err(|_| ScTrap::OutOfBounds)?;
                        break;
                    }
                    ScOp::BranchIf { target } => {
                        let cond = match self.pop_of_type(&ScType::Bool)? {
                            ScValue::Bool(b) => b,
                            _ => return Err(ScTrap::TypeMismatch),
                        };
                        pc = if cond {
                            usize::try_from(*target).map_err(|_| ScTrap::OutOfBounds)?
                        } else {
                            pc + 1
                        };
                        break;
                    }
                    other => {
                        self.step(other)?;
                        if structured {
                            let after_size = self.lengths.last().copied().unwrap_or(0) as u64;
                            self.charge(after_size)?;
                        }
                    }
                }
                ii += 1;
            }
        }
    }

    fn step(&mut self, op: &ScOp) -> Result<(), ScTrap> {
        let table = &self.module.type_table;
        match op {
            ScOp::Const { index } => {
                let idx = usize::try_from(*index).map_err(|_| ScTrap::OutOfBounds)?;
                let value = self
                    .module
                    .constant_pool
                    .get(idx)
                    .ok_or(ScTrap::OutOfBounds)?
                    .clone();
                self.push(value)
            }
            ScOp::Pop => {
                self.pop()?;
                Ok(())
            }
            ScOp::Dup => {
                let value = self.pop()?;
                self.push(value.clone())?;
                self.push(value)
            }
            ScOp::LoadLocal { index } => {
                let idx = usize::try_from(*index).map_err(|_| ScTrap::OutOfBounds)?;
                let value = self.locals.get(idx).ok_or(ScTrap::OutOfBounds)?.clone();
                self.push(value)
            }
            ScOp::StoreLocal { index } => {
                let idx = usize::try_from(*index).map_err(|_| ScTrap::OutOfBounds)?;
                let value = self.pop()?;
                self.store_local(idx, value)
            }
            ScOp::AddU64 | ScOp::SubU64 | ScOp::MulU64 | ScOp::DivU64 | ScOp::RemU64 => {
                let rhs = self.pop_of_type(&ScType::U64)?;
                let lhs = self.pop_of_type(&ScType::U64)?;
                let (ScValue::U64(a), ScValue::U64(b)) = (lhs, rhs) else {
                    return Err(ScTrap::TypeMismatch);
                };
                let result = match op {
                    ScOp::AddU64 => a.checked_add(b).ok_or(ScTrap::ArithmeticOverflow)?,
                    ScOp::SubU64 => a.checked_sub(b).ok_or(ScTrap::ArithmeticOverflow)?,
                    ScOp::MulU64 => a.checked_mul(b).ok_or(ScTrap::ArithmeticOverflow)?,
                    ScOp::DivU64 => a.checked_div(b).ok_or(ScTrap::DivideByZero)?,
                    ScOp::RemU64 => a.checked_rem(b).ok_or(ScTrap::DivideByZero)?,
                    _ => return Err(ScTrap::TypeMismatch),
                };
                self.push(ScValue::U64(result))
            }
            ScOp::Eq | ScOp::Ne => {
                let rhs = self.pop()?;
                let lhs = self.pop()?;
                let equal = canonical_eq(&lhs, &rhs, table)?;
                let result = if matches!(op, ScOp::Eq) {
                    equal
                } else {
                    !equal
                };
                self.push(ScValue::Bool(result))
            }
            ScOp::LtU64 | ScOp::LeU64 | ScOp::GtU64 | ScOp::GeU64 => {
                let rhs = self.pop_of_type(&ScType::U64)?;
                let lhs = self.pop_of_type(&ScType::U64)?;
                let (ScValue::U64(a), ScValue::U64(b)) = (lhs, rhs) else {
                    return Err(ScTrap::TypeMismatch);
                };
                let result = match op {
                    ScOp::LtU64 => a < b,
                    ScOp::LeU64 => a <= b,
                    ScOp::GtU64 => a > b,
                    ScOp::GeU64 => a >= b,
                    _ => return Err(ScTrap::TypeMismatch),
                };
                self.push(ScValue::Bool(result))
            }
            ScOp::AndBool | ScOp::OrBool => {
                let rhs = self.pop_of_type(&ScType::Bool)?;
                let lhs = self.pop_of_type(&ScType::Bool)?;
                let (ScValue::Bool(a), ScValue::Bool(b)) = (lhs, rhs) else {
                    return Err(ScTrap::TypeMismatch);
                };
                let result = match op {
                    ScOp::AndBool => a && b,
                    ScOp::OrBool => a || b,
                    _ => return Err(ScTrap::TypeMismatch),
                };
                self.push(ScValue::Bool(result))
            }
            ScOp::NotBool => {
                let value = self.pop_of_type(&ScType::Bool)?;
                let ScValue::Bool(b) = value else {
                    return Err(ScTrap::TypeMismatch);
                };
                self.push(ScValue::Bool(!b))
            }
            ScOp::HashSha256 => {
                let value = self.pop_of_type(&ScType::Bytes)?;
                let ScValue::Bytes(raw) = value else {
                    return Err(ScTrap::TypeMismatch);
                };
                let digest = Sha256::digest(&raw);
                let mut hash = [0u8; 32];
                hash.copy_from_slice(&digest);
                self.push(ScValue::Hash256(hash))
            }
            ScOp::CapCall { index } => {
                let arg = self.pop_of_type(&ScType::Bytes)?;
                let idx = usize::try_from(*index).map_err(|_| ScTrap::OutOfBounds)?;
                let quota = self.cap_quota.get_mut(idx).ok_or(ScTrap::OutOfBounds)?;
                if *quota == 0 || self.capcalls_left == 0 {
                    return Err(ScTrap::BudgetExhausted);
                }
                *quota -= 1;
                self.capcalls_left -= 1;
                let result = self.host.invoke_capability(*index, &arg, self.module)?;
                if !value_has_type(&result, &ScType::Bytes, table)? {
                    return Err(ScTrap::TypeMismatch);
                }
                self.push(result)
            }
            ScOp::StructPack { type_index } => {
                let idx = usize::try_from(*type_index).map_err(|_| ScTrap::TypeMismatch)?;
                let Some(TypeDescriptor::Struct { fields, .. }) = table.get(idx) else {
                    return Err(ScTrap::TypeMismatch);
                };
                let mut values = Vec::with_capacity(fields.len());
                for (_, field_ty) in fields.iter().rev() {
                    values.push(self.pop_of_type(field_ty)?);
                }
                values.reverse();
                self.push(ScValue::Struct(*type_index, values))
            }
            ScOp::StructGet {
                type_index,
                field_index,
            } => {
                let value = self.pop_of_type(&ScType::Struct(*type_index))?;
                let ScValue::Struct(vidx, fields) = value else {
                    return Err(ScTrap::TypeMismatch);
                };
                if vidx != *type_index {
                    return Err(ScTrap::TypeMismatch);
                }
                let idx = usize::try_from(*field_index).map_err(|_| ScTrap::OutOfBounds)?;
                let field = fields.get(idx).ok_or(ScTrap::OutOfBounds)?.clone();
                self.push(field)
            }
            ScOp::EnumMake {
                type_index,
                variant_index,
            } => {
                let idx = usize::try_from(*type_index).map_err(|_| ScTrap::TypeMismatch)?;
                let Some(TypeDescriptor::Enum { variants, .. }) = table.get(idx) else {
                    return Err(ScTrap::TypeMismatch);
                };
                let vidx = usize::try_from(*variant_index).map_err(|_| ScTrap::OutOfBounds)?;
                let (_, declared) = variants.get(vidx).ok_or(ScTrap::OutOfBounds)?;
                let payload = match declared {
                    Some(ty) => Some(Box::new(self.pop_of_type(ty)?)),
                    None => None,
                };
                self.push(ScValue::Enum(*type_index, *variant_index, payload))
            }
            ScOp::EnumCase { type_index } => {
                let value = self.pop_of_type(&ScType::Enum(*type_index))?;
                let ScValue::Enum(vidx, variant, payload) = value else {
                    return Err(ScTrap::TypeMismatch);
                };
                if vidx != *type_index {
                    return Err(ScTrap::TypeMismatch);
                }
                self.push(ScValue::Enum(vidx, variant, payload.clone()))?;
                self.push(ScValue::U64(variant as u64))
            }
            ScOp::EnumPayload {
                type_index,
                variant_index,
            } => {
                let value = self.pop_of_type(&ScType::Enum(*type_index))?;
                let ScValue::Enum(vidx, variant, payload) = value else {
                    return Err(ScTrap::TypeMismatch);
                };
                if vidx != *type_index || variant != *variant_index {
                    return Err(ScTrap::InvalidCase);
                }
                let Some(payload) = payload else {
                    return Err(ScTrap::InvalidCase);
                };
                self.push(*payload)
            }
            ScOp::TuplePack { count } => {
                let n = usize::try_from(*count).map_err(|_| ScTrap::OutOfBounds)?;
                let mut elems = Vec::with_capacity(n);
                for _ in 0..n {
                    elems.push(self.pop()?);
                }
                elems.reverse();
                self.push(ScValue::Tuple(elems))
            }
            ScOp::TupleGet { index } => {
                let value = self.pop()?;
                let ScValue::Tuple(elems) = value else {
                    return Err(ScTrap::TypeMismatch);
                };
                let idx = usize::try_from(*index).map_err(|_| ScTrap::OutOfBounds)?;
                let elem = elems.get(idx).ok_or(ScTrap::OutOfBounds)?.clone();
                self.push(elem)
            }
            ScOp::ArrayNew {
                elem_type_index,
                len,
            } => {
                if *len > lbm_sc_core::MAX_ARRAY_LEN {
                    return Err(ScTrap::BudgetExhausted);
                }
                let elem_ty = resolved_type(*elem_type_index, table)?;
                let mut elems = Vec::with_capacity(usize::try_from(*len).unwrap_or(0));
                for _ in 0..*len {
                    elems.push(self.pop_of_type(&elem_ty)?);
                }
                elems.reverse();
                self.push(ScValue::Array(*elem_type_index, elems))
            }
            ScOp::ArrayGet { elem_type_index } => {
                let index = self.pop_of_type(&ScType::U64)?;
                let ScValue::U64(idx) = index else {
                    return Err(ScTrap::TypeMismatch);
                };
                let value = self.pop()?;
                value_encoded_len(&value, table).map_err(map_core_error)?;
                let ScValue::Array(vidx, elems) = value else {
                    return Err(ScTrap::TypeMismatch);
                };
                if vidx != *elem_type_index {
                    return Err(ScTrap::TypeMismatch);
                }
                let i = usize::try_from(idx).map_err(|_| ScTrap::OutOfBounds)?;
                let elem = elems.get(i).ok_or(ScTrap::OutOfBounds)?.clone();
                self.push(elem)
            }
            ScOp::ArraySet { elem_type_index } => {
                let elem_ty = resolved_type(*elem_type_index, table)?;
                let elem = self.pop_of_type(&elem_ty)?;
                let index = self.pop_of_type(&ScType::U64)?;
                let ScValue::U64(idx) = index else {
                    return Err(ScTrap::TypeMismatch);
                };
                let value = self.pop()?;
                value_encoded_len(&value, table).map_err(map_core_error)?;
                let ScValue::Array(vidx, elems) = value else {
                    return Err(ScTrap::TypeMismatch);
                };
                if vidx != *elem_type_index {
                    return Err(ScTrap::TypeMismatch);
                }
                let i = usize::try_from(idx).map_err(|_| ScTrap::OutOfBounds)?;
                if i >= elems.len() {
                    return Err(ScTrap::OutOfBounds);
                }
                let mut updated = elems;
                updated[i] = elem;
                self.push(ScValue::Array(vidx, updated))
            }
            ScOp::BitAndU64 | ScOp::BitOrU64 | ScOp::BitXorU64 | ScOp::ShlU64 | ScOp::ShrU64 => {
                let rhs = self.pop_of_type(&ScType::U64)?;
                let lhs = self.pop_of_type(&ScType::U64)?;
                let (ScValue::U64(a), ScValue::U64(b)) = (lhs, rhs) else {
                    return Err(ScTrap::TypeMismatch);
                };
                let result = match op {
                    ScOp::BitAndU64 => a & b,
                    ScOp::BitOrU64 => a | b,
                    ScOp::BitXorU64 => a ^ b,
                    ScOp::ShlU64 | ScOp::ShrU64 => {
                        if b >= 64 {
                            return Err(ScTrap::ShiftOverflow);
                        }
                        if matches!(op, ScOp::ShlU64) {
                            a << b
                        } else {
                            a >> b
                        }
                    }
                    _ => return Err(ScTrap::TypeMismatch),
                };
                self.push(ScValue::U64(result))
            }
            ScOp::BytesLen => {
                let value = self.pop_of_type(&ScType::Bytes)?;
                let ScValue::Bytes(raw) = value else {
                    return Err(ScTrap::TypeMismatch);
                };
                self.push(ScValue::U64(raw.len() as u64))
            }
            ScOp::BytesGet => {
                let index = self.pop_of_type(&ScType::U64)?;
                let value = self.pop_of_type(&ScType::Bytes)?;
                let (ScValue::U64(i), ScValue::Bytes(raw)) = (index, value) else {
                    return Err(ScTrap::TypeMismatch);
                };
                let i = usize::try_from(i).map_err(|_| ScTrap::OutOfBounds)?;
                let byte = raw.get(i).ok_or(ScTrap::OutOfBounds)?;
                self.push(ScValue::U64(u64::from(*byte)))
            }
            ScOp::BytesSlice => {
                let hi = self.pop_of_type(&ScType::U64)?;
                let lo = self.pop_of_type(&ScType::U64)?;
                let value = self.pop_of_type(&ScType::Bytes)?;
                let (ScValue::U64(hi), ScValue::U64(lo), ScValue::Bytes(raw)) = (hi, lo, value)
                else {
                    return Err(ScTrap::TypeMismatch);
                };
                let lo = usize::try_from(lo).map_err(|_| ScTrap::OutOfBounds)?;
                let hi = usize::try_from(hi).map_err(|_| ScTrap::OutOfBounds)?;
                if lo > hi || hi > raw.len() {
                    return Err(ScTrap::OutOfBounds);
                }
                self.push(ScValue::Bytes(raw[lo..hi].to_vec()))
            }
            ScOp::BytesConcat => {
                let rhs = self.pop_of_type(&ScType::Bytes)?;
                let lhs = self.pop_of_type(&ScType::Bytes)?;
                let (ScValue::Bytes(mut lhs), ScValue::Bytes(rhs)) = (lhs, rhs) else {
                    return Err(ScTrap::TypeMismatch);
                };
                if lhs.len().saturating_add(rhs.len()) > MAX_BYTES_LEN {
                    return Err(ScTrap::BytesLimitExceeded);
                }
                lhs.extend_from_slice(&rhs);
                self.push(ScValue::Bytes(lhs))
            }
            ScOp::Jump { .. } | ScOp::BranchIf { .. } | ScOp::Return => Err(ScTrap::TypeMismatch),
        }
    }
}
