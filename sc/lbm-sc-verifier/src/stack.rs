//! V3: static stack type checking by abstract interpretation of every block.

use lbm_sc_core::{
    MAX_ARRAY_LEN, MAX_LOCAL_SLOTS, ScModule, ScOp, ScType, TypeDescriptor, type_depth,
};

use crate::checks::{MAX_FIELDS, resolved_type, type_of_constant};

/// Abstract state of a local variable slot on every path reaching a block.
///
/// `Maybe` means at least one path has not initialized the slot; loading it is
/// rejected so execution can never read an uninitialized local.
#[derive(Clone, Debug, PartialEq, Eq)]
enum LocalSlot {
    Uninitialized,
    Maybe(ScType),
    Initialized(ScType),
}

fn merge_slot(a: &LocalSlot, b: &LocalSlot) -> Result<LocalSlot, String> {
    use LocalSlot::{Initialized, Maybe, Uninitialized};
    match (a, b) {
        (x, y) if x == y => Ok(x.clone()),
        (Initialized(t), Maybe(u)) | (Maybe(u), Initialized(t)) if t == u => Ok(Maybe(t.clone())),
        (Initialized(t), Uninitialized) | (Uninitialized, Initialized(t)) => Ok(Maybe(t.clone())),
        (Maybe(t), Uninitialized) | (Uninitialized, Maybe(t)) => Ok(Maybe(t.clone())),
        (x, y) => Err(format!("conflicting local types {x:?} and {y:?}")),
    }
}

struct FunctionContext<'a> {
    module: &'a ScModule,
    returns: &'a [ScType],
    blocks: &'a [lbm_sc_core::ScBlock],
    block_index: usize,
}

pub(crate) fn check_functions(module: &ScModule, failures: &mut Vec<String>) {
    for (fi, function) in module.functions.iter().enumerate() {
        for (index, ty) in function
            .params
            .iter()
            .chain(function.returns.iter())
            .chain(function.blocks.iter().flat_map(|b| b.input_types.iter()))
            .enumerate()
        {
            if let Err(err) = type_depth(ty, &module.type_table) {
                failures.push(format!(
                    "V3: function[{fi}] ({}) type slot[{index}] malformed: {err}",
                    function.name
                ));
            }
        }
        if function.blocks.is_empty() {
            failures.push(format!(
                "V3: function[{fi}] ({}) has no basic blocks",
                function.name
            ));
            continue;
        }
        if function.blocks[0].input_types != function.params {
            failures.push(format!(
                "V3: function[{fi}] ({}) entry block input_types {:?} != params {:?}",
                function.name, function.blocks[0].input_types, function.params
            ));
        }
        // Local variable types are inferred by a monotone CFG fixpoint starting
        // with every slot uninitialized. A load is legal only when all paths
        // reaching it initialized the slot with the same type.
        let fresh = || vec![LocalSlot::Uninitialized; MAX_LOCAL_SLOTS];
        // `None` means the block has not been reached by the fixpoint yet;
        // `Some(slots)` records the merged abstract state on all reached paths.
        let mut locals_in: Vec<Option<Vec<LocalSlot>>> = vec![None; function.blocks.len()];
        locals_in[0] = Some(fresh());
        let mut queue = vec![0usize];
        // `queued` tracks blocks already scheduled; only the entry is queued initially.
        let mut queued = vec![false; function.blocks.len()];
        queued[0] = true;
        while let Some(bi) = queue.pop() {
            queued[bi] = false;
            let ctx = FunctionContext {
                module,
                returns: &function.returns,
                blocks: &function.blocks,
                block_index: bi,
            };
            let Some(incoming) = locals_in[bi].as_ref() else {
                continue;
            };
            let Ok(locals_out) = check_block(&ctx, &function.blocks[bi], incoming) else {
                continue;
            };
            for succ in successors(&ctx, &function.blocks[bi]) {
                let mut changed = false;
                match locals_in[succ].as_mut() {
                    None => {
                        locals_in[succ] = Some(locals_out.clone());
                        changed = true;
                    }
                    Some(existing) => {
                        for (index, out) in locals_out.iter().enumerate() {
                            match merge_slot(&existing[index], out) {
                                Ok(merged) if merged != existing[index] => {
                                    existing[index] = merged;
                                    changed = true;
                                }
                                Ok(_) => {}
                                Err(reason) => {
                                    failures.push(format!(
                                        "V3: function[{fi}] ({}) block[{bi}] -> block[{succ}] local[{index}]: {reason}",
                                        function.name
                                    ));
                                }
                            }
                        }
                    }
                }
                if changed && !queued[succ] {
                    queued[succ] = true;
                    queue.push(succ);
                }
            }
        }
        for (bi, block) in function.blocks.iter().enumerate() {
            let ctx = FunctionContext {
                module,
                returns: &function.returns,
                blocks: &function.blocks,
                block_index: bi,
            };
            let incoming = locals_in[bi].clone().unwrap_or_else(fresh);
            if let Err(reason) = check_block(&ctx, block, &incoming) {
                failures.push(format!(
                    "V3: function[{fi}] ({}) block[{bi}]: {reason}",
                    function.name
                ));
            }
        }
    }
}

fn successors(ctx: &FunctionContext<'_>, block: &lbm_sc_core::ScBlock) -> Vec<usize> {
    let Some(last) = block.instructions.last() else {
        return Vec::new();
    };
    match last.op {
        ScOp::Jump { target } => usize::try_from(target).ok().into_iter().collect(),
        ScOp::BranchIf { target } => {
            let mut out = Vec::new();
            if let Ok(target) = usize::try_from(target) {
                out.push(target);
            }
            if ctx.block_index + 1 < ctx.blocks.len() {
                out.push(ctx.block_index + 1);
            }
            out
        }
        _ => Vec::new(),
    }
}

fn check_block(
    ctx: &FunctionContext<'_>,
    block: &lbm_sc_core::ScBlock,
    locals_in: &[LocalSlot],
) -> Result<Vec<LocalSlot>, String> {
    let instrs = &block.instructions;
    if instrs.is_empty() {
        return Err("empty block does not end with terminator (Return/Jump/BranchIf)".to_string());
    }
    let mut stack = block.input_types.clone();
    let mut locals = locals_in.to_vec();
    for (ii, instr) in instrs.iter().enumerate() {
        let is_terminator = matches!(
            instr.op,
            ScOp::Jump { .. } | ScOp::BranchIf { .. } | ScOp::Return
        );
        if is_terminator && ii + 1 != instrs.len() {
            return Err(format!("instr[{ii}] terminator before end of block"));
        }
        step(ctx, &instr.op, &mut stack, &mut locals)
            .map_err(|err| format!("instr[{ii}] {err}"))?;
        if is_terminator {
            return Ok(locals);
        }
    }
    Err("block does not end with terminator (Return/Jump/BranchIf)".to_string())
}

fn pop_any(stack: &mut Vec<ScType>, what: &str) -> Result<ScType, String> {
    stack
        .pop()
        .ok_or_else(|| format!("{what}: stack underflow"))
}

fn pop_exact(stack: &mut Vec<ScType>, expected: &ScType, what: &str) -> Result<(), String> {
    match stack.pop() {
        Some(actual) if &actual == expected => Ok(()),
        Some(actual) => Err(format!(
            "{what}: expected {expected:?}, got {actual:?} (no implicit conversion)"
        )),
        None => Err(format!("{what}: stack underflow")),
    }
}

fn push(stack: &mut Vec<ScType>, ty: ScType, table: &[TypeDescriptor]) -> Result<(), String> {
    type_depth(&ty, table).map_err(|e| format!("result type depth exceeded: {e}"))?;
    stack.push(ty);
    Ok(())
}

fn descriptor_fields(
    ctx: &FunctionContext<'_>,
    index: u32,
    what: &str,
) -> Result<Vec<(String, ScType)>, String> {
    let idx = usize::try_from(index).map_err(|_| format!("{what}: type_index {index} overflow"))?;
    match ctx.module.type_table.get(idx) {
        Some(TypeDescriptor::Struct { fields, .. }) => Ok(fields.clone()),
        _ => Err(format!(
            "{what}: type_index {index} is not a Struct descriptor"
        )),
    }
}

fn descriptor_variants(
    ctx: &FunctionContext<'_>,
    index: u32,
    what: &str,
) -> Result<Vec<(String, Option<ScType>)>, String> {
    let idx = usize::try_from(index).map_err(|_| format!("{what}: type_index {index} overflow"))?;
    match ctx.module.type_table.get(idx) {
        Some(TypeDescriptor::Enum { variants, .. }) => Ok(variants.clone()),
        _ => Err(format!(
            "{what}: type_index {index} is not an Enum descriptor"
        )),
    }
}

fn check_target(
    ctx: &FunctionContext<'_>,
    target: u32,
    stack: &[ScType],
    what: &str,
) -> Result<(), String> {
    let index =
        usize::try_from(target).map_err(|_| format!("{what}: block target {target} overflow"))?;
    let block = ctx.blocks.get(index).ok_or_else(|| {
        format!(
            "{what}: out-of-bounds block target {target} (blocks={})",
            ctx.blocks.len()
        )
    })?;
    if stack != block.input_types.as_slice() {
        return Err(format!(
            "{what}: stack {stack:?} != target block[{index}] input_types {:?}",
            block.input_types
        ));
    }
    Ok(())
}

fn step(
    ctx: &FunctionContext<'_>,
    op: &ScOp,
    stack: &mut Vec<ScType>,
    locals: &mut [LocalSlot],
) -> Result<(), String> {
    let table = &ctx.module.type_table;
    match op {
        ScOp::Const { index } => {
            let idx =
                usize::try_from(*index).map_err(|_| format!("Const({index}): index overflow"))?;
            let value = ctx
                .module
                .constant_pool
                .get(idx)
                .ok_or_else(|| format!("Const({index}): out-of-bounds constant pool index"))?;
            let ty = type_of_constant(value, table)
                .map_err(|err| format!("Const({index}): invalid constant: {err}"))?;
            push(stack, ty, table)
        }
        ScOp::Pop => {
            pop_any(stack, "Pop")?;
            Ok(())
        }
        ScOp::Dup => {
            let ty = pop_any(stack, "Dup")?;
            push(stack, ty.clone(), table)?;
            push(stack, ty, table)
        }
        ScOp::AddU64
        | ScOp::SubU64
        | ScOp::MulU64
        | ScOp::DivU64
        | ScOp::RemU64
        | ScOp::LtU64
        | ScOp::LeU64
        | ScOp::GtU64
        | ScOp::GeU64 => {
            let what = format!("{op:?}");
            pop_exact(stack, &ScType::U64, &what)?;
            pop_exact(stack, &ScType::U64, &what)?;
            push(
                stack,
                if matches!(
                    op,
                    ScOp::AddU64 | ScOp::SubU64 | ScOp::MulU64 | ScOp::DivU64 | ScOp::RemU64
                ) {
                    ScType::U64
                } else {
                    ScType::Bool
                },
                table,
            )
        }
        ScOp::Eq | ScOp::Ne => {
            let what = format!("{op:?}");
            let lhs = pop_any(stack, &what)?;
            pop_exact(stack, &lhs, &what)?;
            push(stack, ScType::Bool, table)
        }
        ScOp::AndBool | ScOp::OrBool => {
            let what = format!("{op:?}");
            pop_exact(stack, &ScType::Bool, &what)?;
            pop_exact(stack, &ScType::Bool, &what)?;
            push(stack, ScType::Bool, table)
        }
        ScOp::NotBool => {
            pop_exact(stack, &ScType::Bool, "NotBool")?;
            push(stack, ScType::Bool, table)
        }
        ScOp::HashSha256 => {
            pop_exact(stack, &ScType::Bytes, "HashSha256")?;
            push(stack, ScType::Hash256, table)
        }
        ScOp::CapCall { .. } => {
            pop_exact(stack, &ScType::Bytes, "CapCall")?;
            push(stack, ScType::Bytes, table)
        }
        ScOp::StructPack { type_index } => {
            let what = format!("StructPack({type_index})");
            let fields = descriptor_fields(ctx, *type_index, &what)?;
            for (_, field_ty) in fields.iter().rev() {
                pop_exact(stack, field_ty, &what)?;
            }
            push(stack, ScType::Struct(*type_index), table)
        }
        ScOp::StructGet {
            type_index,
            field_index,
        } => {
            let what = format!("StructGet({type_index},{field_index})");
            pop_exact(stack, &ScType::Struct(*type_index), &what)?;
            let fields = descriptor_fields(ctx, *type_index, &what)?;
            let idx = usize::try_from(*field_index)
                .map_err(|_| format!("{what}: field_index overflow"))?;
            let (_, field_ty) = fields
                .get(idx)
                .ok_or_else(|| format!("{what}: out-of-bounds field_index"))?;
            push(stack, field_ty.clone(), table)
        }
        ScOp::EnumMake {
            type_index,
            variant_index,
        } => {
            let what = format!("EnumMake({type_index},{variant_index})");
            let variants = descriptor_variants(ctx, *type_index, &what)?;
            let idx = usize::try_from(*variant_index)
                .map_err(|_| format!("{what}: variant_index overflow"))?;
            let (_, payload) = variants
                .get(idx)
                .ok_or_else(|| format!("{what}: out-of-bounds variant_index"))?;
            if let Some(ty) = payload {
                pop_exact(stack, ty, &what)?;
            }
            push(stack, ScType::Enum(*type_index), table)
        }
        ScOp::EnumCase { type_index } => {
            let what = format!("EnumCase({type_index})");
            pop_exact(stack, &ScType::Enum(*type_index), &what)?;
            push(stack, ScType::Enum(*type_index), table)?;
            push(stack, ScType::U64, table)
        }
        ScOp::EnumPayload {
            type_index,
            variant_index,
        } => {
            let what = format!("EnumPayload({type_index},{variant_index})");
            pop_exact(stack, &ScType::Enum(*type_index), &what)?;
            let variants = descriptor_variants(ctx, *type_index, &what)?;
            let idx = usize::try_from(*variant_index)
                .map_err(|_| format!("{what}: variant_index overflow"))?;
            let (_, payload) = variants
                .get(idx)
                .ok_or_else(|| format!("{what}: out-of-bounds variant_index"))?;
            let ty = payload
                .as_ref()
                .ok_or_else(|| format!("{what}: variant has unit payload"))?;
            push(stack, ty.clone(), table)
        }
        ScOp::TuplePack { count } => {
            let what = format!("TuplePack({count})");
            let n = usize::try_from(*count).map_err(|_| format!("{what}: count overflow"))?;
            if n > MAX_FIELDS {
                return Err(format!("{what}: count exceeds MAX_FIELDS ({MAX_FIELDS})"));
            }
            let mut elems = Vec::with_capacity(n);
            for _ in 0..n {
                elems.push(pop_any(stack, &what)?);
            }
            elems.reverse();
            push(stack, ScType::Tuple(elems), table)
        }
        ScOp::TupleGet { index } => {
            let what = format!("TupleGet({index})");
            let ty = pop_any(stack, &what)?;
            let ScType::Tuple(elems) = ty else {
                return Err(format!("{what}: expected Tuple on stack, got {ty:?}"));
            };
            let idx = usize::try_from(*index).map_err(|_| format!("{what}: index overflow"))?;
            let elem = elems
                .get(idx)
                .ok_or_else(|| format!("{what}: out-of-bounds tuple index"))?;
            push(stack, elem.clone(), table)
        }
        ScOp::ArrayNew {
            elem_type_index,
            len,
        } => {
            let what = format!("ArrayNew({elem_type_index},{len})");
            if *len > MAX_ARRAY_LEN {
                return Err(format!(
                    "{what}: len exceeds MAX_ARRAY_LEN ({MAX_ARRAY_LEN})"
                ));
            }
            let elem_ty =
                resolved_type(*elem_type_index, table).map_err(|err| format!("{what}: {err}"))?;
            type_depth(&elem_ty, table).map_err(|err| format!("{what}: {err}"))?;
            for _ in 0..*len {
                pop_exact(stack, &elem_ty, &what)?;
            }
            push(stack, ScType::Array(Box::new(elem_ty), *len), table)
        }
        ScOp::ArrayGet { elem_type_index } => {
            let what = format!("ArrayGet({elem_type_index})");
            let expected =
                resolved_type(*elem_type_index, table).map_err(|err| format!("{what}: {err}"))?;
            pop_exact(stack, &ScType::U64, &what)?;
            let ty = pop_any(stack, &what)?;
            match ty {
                ScType::Array(elem, _) if *elem == expected => push(stack, expected, table),
                other => Err(format!(
                    "{what}: expected Array({expected:?}), got {other:?}"
                )),
            }
        }
        ScOp::ArraySet { elem_type_index } => {
            let what = format!("ArraySet({elem_type_index})");
            let expected =
                resolved_type(*elem_type_index, table).map_err(|err| format!("{what}: {err}"))?;
            pop_exact(stack, &expected, &what)?;
            pop_exact(stack, &ScType::U64, &what)?;
            let ty = pop_any(stack, &what)?;
            match ty {
                ScType::Array(elem, len) if *elem == expected => {
                    push(stack, ScType::Array(elem, len), table)
                }
                other => Err(format!(
                    "{what}: expected Array({expected:?}), got {other:?}"
                )),
            }
        }
        ScOp::Jump { target } => check_target(ctx, *target, stack, &format!("Jump({target})")),
        ScOp::BranchIf { target } => {
            let what = format!("BranchIf({target})");
            pop_exact(stack, &ScType::Bool, &what)?;
            check_target(ctx, *target, stack, &what)?;
            let fallthrough = ctx.block_index + 1;
            let next = ctx
                .blocks
                .get(fallthrough)
                .ok_or_else(|| format!("{what}: no fallthrough block[{fallthrough}]"))?;
            if stack != next.input_types.as_slice() {
                return Err(format!(
                    "{what}: fallthrough block[{fallthrough}] input_types {:?} != stack {stack:?}",
                    next.input_types
                ));
            }
            Ok(())
        }
        ScOp::Return => {
            if stack.as_slice() != ctx.returns {
                return Err(format!(
                    "Return: stack {stack:?} != returns {:?}",
                    ctx.returns
                ));
            }
            Ok(())
        }
        ScOp::LoadLocal { index } => {
            let what = format!("LoadLocal({index})");
            let idx = usize::try_from(*index).map_err(|_| format!("{what}: index overflow"))?;
            if idx >= MAX_LOCAL_SLOTS {
                return Err(format!(
                    "{what}: index exceeds MAX_LOCAL_SLOTS ({MAX_LOCAL_SLOTS})"
                ));
            }
            let LocalSlot::Initialized(ty) = &locals[idx] else {
                return Err(format!(
                    "{what}: local slot is not initialized on all paths"
                ));
            };
            push(stack, ty.clone(), table)
        }
        ScOp::StoreLocal { index } => {
            let what = format!("StoreLocal({index})");
            let idx = usize::try_from(*index).map_err(|_| format!("{what}: index overflow"))?;
            if idx >= MAX_LOCAL_SLOTS {
                return Err(format!(
                    "{what}: index exceeds MAX_LOCAL_SLOTS ({MAX_LOCAL_SLOTS})"
                ));
            }
            let ty = pop_any(stack, &what)?;
            type_depth(&ty, table).map_err(|e| format!("{what}: type depth exceeded: {e}"))?;
            locals[idx] = LocalSlot::Initialized(ty);
            Ok(())
        }
        ScOp::BitAndU64 | ScOp::BitOrU64 | ScOp::BitXorU64 | ScOp::ShlU64 | ScOp::ShrU64 => {
            let what = format!("{op:?}");
            pop_exact(stack, &ScType::U64, &what)?;
            pop_exact(stack, &ScType::U64, &what)?;
            push(stack, ScType::U64, table)
        }
        ScOp::BytesLen => {
            pop_exact(stack, &ScType::Bytes, "BytesLen")?;
            push(stack, ScType::U64, table)
        }
        ScOp::BytesGet => {
            pop_exact(stack, &ScType::U64, "BytesGet")?;
            pop_exact(stack, &ScType::Bytes, "BytesGet")?;
            push(stack, ScType::U64, table)
        }
        ScOp::BytesSlice => {
            pop_exact(stack, &ScType::U64, "BytesSlice")?;
            pop_exact(stack, &ScType::U64, "BytesSlice")?;
            pop_exact(stack, &ScType::Bytes, "BytesSlice")?;
            push(stack, ScType::Bytes, table)
        }
        ScOp::BytesConcat => {
            pop_exact(stack, &ScType::Bytes, "BytesConcat")?;
            pop_exact(stack, &ScType::Bytes, "BytesConcat")?;
            push(stack, ScType::Bytes, table)
        }
    }
}
