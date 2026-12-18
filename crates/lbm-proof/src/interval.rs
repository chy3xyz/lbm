//! Interval abstract interpretation over acyclic pure BSIR functions,
//! including interprocedural analysis through internal `CALL`s and optional
//! re-checkable interval certificates (ADR-016).

use std::collections::{BTreeMap, VecDeque};

use crate::{
    AbstractValue, IntervalBlockState, IntervalCertificate, ProofError, Property,
    interval_certificate_digest,
};
use lbm_core::{BlockId, FunctionId, ValueId};
use lbm_ir::{Function, Immediate, Instruction, Module, Terminator};
use lbm_opcode::ids;
use lbm_types::TypeKind;
use lbm_verifier::VerifiedModule;

type Abs = AbstractValue;
type Env = BTreeMap<ValueId, Abs>;

fn top() -> Abs {
    Abs::Top
}

fn u64_iv(lo: u64, hi: u64) -> Abs {
    Abs::U64 { lo, hi }
}

fn singleton(value: u64) -> Abs {
    u64_iv(value, value)
}

impl Abs {
    fn bounds(&self) -> Option<(u64, u64)> {
        match self {
            Abs::U64 { lo, hi } => Some((*lo, *hi)),
            _ => None,
        }
    }

    fn interval_or_top(&self) -> (u64, u64) {
        self.bounds().unwrap_or((0, u64::MAX))
    }

    fn hull(self, other: Self) -> Self {
        match (self, other) {
            (Abs::U64 { lo: alo, hi: ahi }, Abs::U64 { lo: blo, hi: bhi }) => {
                u64_iv(alo.min(blo), ahi.max(bhi))
            }
            (Abs::Bool(a), Abs::Bool(b)) if a == b => Abs::Bool(a),
            (Abs::Bool(_), Abs::Bool(_)) => Abs::Bool(None),
            _ => top(),
        }
    }

    fn join(&self, other: &Self) -> Self {
        (*self).hull(*other)
    }

    /// `self` is an over-approximation of `other` (abstract containment).
    fn contains(&self, other: &Self) -> bool {
        match (self, other) {
            (Abs::Top, _) => true,
            (Abs::U64 { lo, hi }, Abs::U64 { lo: olo, hi: ohi }) => lo <= olo && hi >= ohi,
            (Abs::Bool(None), Abs::Bool(_)) => true,
            (Abs::Bool(Some(a)), Abs::Bool(Some(b))) => a == b,
            _ => false,
        }
    }
}

fn join_envs(left: &Env, right: &Env) -> Env {
    let mut out = left.clone();
    for (value, abs) in right {
        match out.get(value) {
            Some(existing) => {
                let joined = existing.join(abs);
                out.insert(*value, joined);
            }
            None => {
                out.insert(*value, top());
            }
        }
    }
    for value in left.keys() {
        if !right.contains_key(value) {
            out.insert(*value, top());
        }
    }
    out
}

/// Topological order of blocks; `None` when the CFG has a cycle.
fn topo_order(function: &Function) -> Option<Vec<usize>> {
    let count = function.blocks.len();
    let index_of = |id: BlockId| function.blocks.iter().position(|b| b.id == id);
    let mut indegree = vec![0usize; count];
    let mut edges: Vec<Vec<usize>> = vec![Vec::new(); count];
    for (index, block) in function.blocks.iter().enumerate() {
        for target in block.terminator.targets() {
            if let Some(target_index) = index_of(target) {
                edges[index].push(target_index);
                indegree[target_index] += 1;
            }
        }
    }
    let mut queue: VecDeque<usize> = (0..count).filter(|i| indegree[*i] == 0).collect();
    let mut order = Vec::with_capacity(count);
    while let Some(index) = queue.pop_front() {
        order.push(index);
        for target in &edges[index] {
            indegree[*target] -= 1;
            if indegree[*target] == 0 {
                queue.push_back(*target);
            }
        }
    }
    (order.len() == count).then_some(order)
}

fn param_abs(kind: &TypeKind) -> Abs {
    match kind {
        TypeKind::U64 => u64_iv(0, u64::MAX),
        TypeKind::Bool => Abs::Bool(None),
        _ => top(),
    }
}

/// Aggregate events across the whole call tree of an analysis.
#[derive(Default)]
struct Ctx {
    may_overflow: bool,
    may_div_zero: bool,
    may_trap: bool,
}

fn supported_numeric(opcode: lbm_core::OpcodeId) -> bool {
    opcode == ids::CONST_U64
        || opcode == ids::ADD_U64
        || opcode == ids::SUB_U64
        || opcode == ids::MUL_U64
        || opcode == ids::DIV_U64
        || opcode == ids::EQ_U64
        || opcode == ids::LT_U64
        || opcode == ids::LOOP_BOUND
}

/// Abstract transfer for one non-`CALL` instruction. `None` means the opcode
/// is outside the interval domain (analysis is inconclusive).
fn transfer_numeric(instruction: &Instruction, env: &Env, ctx: &mut Ctx) -> Option<Option<Abs>> {
    let opcode = instruction.opcode;
    if !supported_numeric(opcode) {
        return None;
    }
    if opcode == ids::LOOP_BOUND {
        // A marker without a result; the verifier already established the
        // structural loop bound and the interval domain does not iterate loops.
        return Some(None);
    }
    let bounds = |index: usize| -> (u64, u64) {
        instruction
            .operands
            .get(index)
            .and_then(|value| env.get(value))
            .map(Abs::interval_or_top)
            .unwrap_or((0, u64::MAX))
    };
    let bool_operand = |index: usize| -> Abs {
        instruction
            .operands
            .get(index)
            .and_then(|value| env.get(value))
            .cloned()
            .unwrap_or(top())
    };
    let produced: Abs = if opcode == ids::CONST_U64 {
        match instruction.immediate {
            Immediate::U64(value) => singleton(value),
            _ => return Some(Some(top())),
        }
    } else if opcode == ids::ADD_U64 {
        let (alo, ahi) = bounds(0);
        let (blo, bhi) = bounds(1);
        let lo = alo as u128 + blo as u128;
        let hi = ahi as u128 + bhi as u128;
        let overflow = hi > u64::MAX as u128;
        ctx.may_overflow |= overflow;
        if overflow {
            top()
        } else {
            u64_iv(lo as u64, hi as u64)
        }
    } else if opcode == ids::SUB_U64 {
        let (alo, ahi) = bounds(0);
        let (blo, bhi) = bounds(1);
        let underflow = alo < bhi;
        ctx.may_overflow |= underflow;
        let lo = if underflow { 0 } else { alo - bhi };
        let hi = if ahi >= blo { ahi - blo } else { u64::MAX };
        if lo > hi { top() } else { u64_iv(lo, hi) }
    } else if opcode == ids::MUL_U64 {
        let (alo, ahi) = bounds(0);
        let (blo, bhi) = bounds(1);
        let products = [
            alo as u128 * blo as u128,
            alo as u128 * bhi as u128,
            ahi as u128 * blo as u128,
            ahi as u128 * bhi as u128,
        ];
        let lo = products.iter().min().copied().unwrap_or(0);
        let hi = products.iter().max().copied().unwrap_or(0);
        let overflow = hi > u64::MAX as u128;
        ctx.may_overflow |= overflow;
        if overflow {
            top()
        } else {
            u64_iv(lo as u64, hi as u64)
        }
    } else if opcode == ids::DIV_U64 {
        let (alo, ahi) = bounds(0);
        let (blo, bhi) = bounds(1);
        let div_zero = blo == 0;
        ctx.may_div_zero |= div_zero;
        let non_zero_lo = blo.max(1);
        if non_zero_lo > bhi {
            // Every divisor is zero: no non-trapping result exists.
            top()
        } else {
            u64_iv(alo / bhi.max(1), ahi / non_zero_lo)
        }
    } else if opcode == ids::EQ_U64 {
        let (alo, ahi) = bounds(0);
        let (blo, bhi) = bounds(1);
        let definite = if ahi < blo || bhi < alo {
            Some(false)
        } else if alo == ahi && blo == bhi && alo == blo {
            Some(true)
        } else {
            None
        };
        Abs::Bool(definite)
    } else if opcode == ids::LT_U64 {
        let (alo, ahi) = bounds(0);
        let (blo, bhi) = bounds(1);
        let definite = if ahi < blo {
            Some(true)
        } else if alo >= bhi {
            Some(false)
        } else {
            None
        };
        Abs::Bool(definite)
    } else {
        let _ = bool_operand(0);
        top()
    };
    Some(Some(produced))
}

fn call_target(instruction: &Instruction) -> Option<FunctionId> {
    let Immediate::U64(raw) = instruction.immediate else {
        return None;
    };
    u32::try_from(raw).ok().map(FunctionId)
}

fn propagate(
    function: &Function,
    target: BlockId,
    args: &[ValueId],
    env: &Env,
    states: &mut [Option<Env>],
) {
    let Some(target_index) = function.blocks.iter().position(|block| block.id == target) else {
        return;
    };
    let Some(target_block) = function.blocks.get(target_index) else {
        return;
    };
    let mut projected = env.clone();
    for (argument, source) in target_block.arguments.iter().zip(args.iter()) {
        let abs = env.get(source).cloned().unwrap_or_else(top);
        projected.insert(argument.value, abs);
    }
    match &mut states[target_index] {
        Some(existing) => {
            *existing = join_envs(existing, &projected);
        }
        slot @ None => {
            *slot = Some(projected);
        }
    }
}

fn initial_env(ir: &Module, function: &Function, entry_args: Option<&[Abs]>) -> Env {
    let entry = function.block(function.entry);
    let mut env = Env::new();
    if let Some(entry) = entry {
        let bound = entry_args.filter(|args| args.len() == entry.arguments.len());
        for (index, argument) in entry.arguments.iter().enumerate() {
            let abs = if let Some(args) = bound {
                // Caller-provided abstractions at an internal `CALL` site.
                args[index]
            } else {
                function
                    .signature
                    .params
                    .get(index)
                    .and_then(|param| ir.types.get(*param))
                    .map(|definition| param_abs(&definition.kind))
                    .unwrap_or_else(top)
            };
            env.insert(argument.value, abs);
        }
    }
    env
}

/// Abstract values for every return point of `function`, or `None` when the
/// analysis is unsupported or inconclusive (loops, unknown opcodes, recursive
/// calls, capability calls).
fn analyze_function(
    ir: &Module,
    function: &Function,
    ctx: &mut Ctx,
    stack: &mut Vec<u32>,
    allow_calls: bool,
    record: Option<&mut Vec<IntervalBlockState>>,
    entry_args: Option<&[Abs]>,
) -> Option<Vec<Vec<Abs>>> {
    if stack.contains(&function.id.raw()) {
        return None;
    }
    stack.push(function.id.raw());
    let result = analyze_inner(ir, function, ctx, stack, allow_calls, record, entry_args);
    stack.pop();
    result
}

fn analyze_inner(
    ir: &Module,
    function: &Function,
    ctx: &mut Ctx,
    stack: &mut Vec<u32>,
    allow_calls: bool,
    mut record: Option<&mut Vec<IntervalBlockState>>,
    entry_args: Option<&[Abs]>,
) -> Option<Vec<Vec<Abs>>> {
    let order = topo_order(function)?;

    // Cheap pre-check: every instruction must be in the supported fragment.
    for block in &function.blocks {
        for instruction in &block.instructions {
            let ok = if instruction.opcode == ids::CALL {
                allow_calls
                    && call_target(instruction)
                        .and_then(|target| ir.function(target))
                        .is_some()
            } else {
                supported_numeric(instruction.opcode)
            };
            if !ok {
                return None;
            }
        }
    }

    let mut states: Vec<Option<Env>> = vec![None; function.blocks.len()];
    if let Some(entry_index) = function
        .blocks
        .iter()
        .position(|block| block.id == function.entry)
    {
        states[entry_index] = Some(initial_env(ir, function, entry_args));
    }

    let mut returns: Vec<Vec<Abs>> = Vec::new();

    for block_index in order {
        let Some(entry_env) = states[block_index].clone() else {
            continue;
        };
        let block = &function.blocks[block_index];
        let mut env = entry_env.clone();

        for instruction in &block.instructions {
            let produced: Option<Option<Abs>> = if instruction.opcode == ids::CALL {
                if !allow_calls {
                    return None;
                }
                let target_id = call_target(instruction)?;
                let target = ir.function(target_id)?;
                let mut arguments = Vec::with_capacity(instruction.operands.len());
                for operand in &instruction.operands {
                    arguments.push(env.get(operand).cloned().unwrap_or_else(top));
                }
                if arguments.len() != target.signature.params.len() {
                    return None;
                }
                let callee_returns =
                    analyze_function(ir, target, ctx, stack, true, None, Some(&arguments))?;
                if callee_returns.is_empty() {
                    return None;
                }
                let mut hull: Option<Abs> = None;
                for returned in &callee_returns {
                    if returned.len() != 1 {
                        return None;
                    }
                    let value = returned[0];
                    hull = Some(match hull {
                        Some(existing) => existing.hull(value),
                        None => value,
                    });
                }
                Some(Some(hull.unwrap_or_else(top)))
            } else {
                transfer_numeric(instruction, &env, ctx)
            };
            let produced = produced?;
            if let (Some(result), Some(value)) = (instruction.result, produced) {
                env.insert(result, value);
            }
        }

        match &block.terminator {
            Terminator::Branch { target, args } => {
                propagate(function, *target, args, &env, &mut states);
            }
            Terminator::CondBranch {
                then_block,
                then_args,
                else_block,
                else_args,
                ..
            } => {
                propagate(function, *then_block, then_args, &env, &mut states);
                propagate(function, *else_block, else_args, &env, &mut states);
            }
            Terminator::Return { values } => {
                let outputs = values
                    .iter()
                    .map(|value| env.get(value).copied().unwrap_or_else(top))
                    .collect();
                returns.push(outputs);
            }
            Terminator::Trap { .. } => ctx.may_trap = true,
        }

        if let Some(record) = record.as_deref_mut() {
            let entry_state = entry_env
                .iter()
                .map(|(value, abs)| (value.raw(), *abs))
                .collect();
            let after_state = env.iter().map(|(value, abs)| (value.raw(), *abs)).collect();
            record.push(IntervalBlockState {
                block: block.id.raw(),
                entry: entry_state,
                after: after_state,
            });
        }
    }
    Some(returns)
}

fn property_holds(property: &Property, ctx: &Ctx, returns: &[Vec<Abs>]) -> bool {
    match property {
        Property::NoTrap => !ctx.may_overflow && !ctx.may_div_zero && !ctx.may_trap,
        Property::NoOverflow => !ctx.may_overflow,
        Property::NoDivisionByZero => !ctx.may_div_zero,
        Property::ReturnsConstant(expected) => {
            !returns.is_empty()
                && returns.iter().all(|outputs| {
                    outputs.len() == expected.len()
                        && outputs
                            .iter()
                            .zip(expected.iter())
                            .all(|(abs, want)| matches!(abs, Abs::U64 { lo, hi } if lo == want && hi == want))
                })
        }
    }
}

/// Returns `Ok(Some(blocks))` when the property is proved, `Ok(None)` when the
/// analysis is inconclusive, and `Err` for structurally unsupported input.
pub(crate) fn prove(
    module: &VerifiedModule,
    function: &Function,
    property: &Property,
) -> Result<Option<usize>, ProofError> {
    let ir: &Module = module.module().module();
    let mut ctx = Ctx::default();
    let mut stack = Vec::new();
    let Some(returns) = analyze_function(ir, function, &mut ctx, &mut stack, true, None, None)
    else {
        return Ok(None);
    };
    Ok(property_holds(property, &ctx, &returns).then_some(function.blocks.len()))
}

// ---------------------------------------------------------------------------
// Re-checkable interval certificates
// ---------------------------------------------------------------------------

fn pairs_to_env(pairs: &[(u32, Abs)]) -> Env {
    pairs
        .iter()
        .map(|(value, abs)| (ValueId(*value), *abs))
        .collect()
}

/// Analyze `function` (without interprocedural calls) and, when it proves the
/// property, return the certificate recording every reachable block state.
pub(crate) fn certificate(
    module: &VerifiedModule,
    function: &Function,
    property: &Property,
) -> Result<Option<IntervalCertificate>, ProofError> {
    let ir: &Module = module.module().module();
    let mut ctx = Ctx::default();
    let mut stack = Vec::new();
    let mut blocks: Vec<IntervalBlockState> = Vec::new();
    let Some(returns) = analyze_function(
        ir,
        function,
        &mut ctx,
        &mut stack,
        false,
        Some(&mut blocks),
        None,
    ) else {
        return Ok(None);
    };
    if !property_holds(property, &ctx, &returns) {
        return Ok(None);
    }
    let module_hash = module.module_hash().to_hex();
    let digest = interval_certificate_digest(&module_hash, function.id.raw(), property, &blocks)?;
    Ok(Some(IntervalCertificate {
        module_hash,
        function: function.id.raw(),
        property: property.clone(),
        blocks,
        digest,
    }))
}

/// Re-check a certificate against the verified module **without running the
/// abstract interpreter's fixpoint**: each recorded block state is checked
/// locally (entry over-approximates the joins of predecessor transfers, and
/// every instruction transfer reproduces the recorded result).
pub(crate) fn check_certificate(
    module: &VerifiedModule,
    function: &Function,
    certificate: &IntervalCertificate,
    property: &Property,
) -> Result<(), ProofError> {
    let ir: &Module = module.module().module();
    if certificate.module_hash != module.module_hash().to_hex() {
        return Err(ProofError::InvalidCertificate(
            "module hash does not match the verified module".into(),
        ));
    }
    if certificate.function != function.id.raw() {
        return Err(ProofError::InvalidCertificate(
            "function id does not match".into(),
        ));
    }
    if certificate.property != *property {
        return Err(ProofError::InvalidCertificate(
            "property does not match the certificate".into(),
        ));
    }
    let expected_digest = interval_certificate_digest(
        &certificate.module_hash,
        certificate.function,
        &certificate.property,
        &certificate.blocks,
    )?;
    if expected_digest != certificate.digest {
        return Err(ProofError::InvalidCertificate(
            "digest does not bind the certificate fields".into(),
        ));
    }
    let Some(order) = topo_order(function) else {
        return Err(ProofError::InvalidCertificate(
            "certificates cover acyclic control flow only".into(),
        ));
    };
    let order_ids: Vec<BlockId> = order
        .iter()
        .map(|index| function.blocks[*index].id)
        .collect();
    let checked_ids: Vec<BlockId> = certificate
        .blocks
        .iter()
        .map(|state| BlockId(state.block))
        .collect();
    if checked_ids != order_ids {
        return Err(ProofError::InvalidCertificate(format!(
            "certificate blocks {:?} are not the function's blocks in topological order {:?}",
            checked_ids, order_ids
        )));
    }

    let mut ctx = Ctx::default();
    let mut returns: Vec<Vec<Abs>> = Vec::new();
    let mut pending: BTreeMap<BlockId, Env> = BTreeMap::new();

    for (index, state) in order.iter().zip(certificate.blocks.iter()) {
        let block = &function.blocks[*index];
        if state.block != block.id.raw() {
            return Err(ProofError::InvalidCertificate(
                "certificate block order is inconsistent".into(),
            ));
        }
        let entry = pairs_to_env(&state.entry);
        let after = pairs_to_env(&state.after);

        // 1. Entry state: over-approximates the initial environment (entry
        //    block) or the join of all predecessor transfers.
        let expected_entry = if block.id == function.entry {
            if pending.contains_key(&block.id) {
                return Err(ProofError::InvalidCertificate(
                    "entry block has incoming edges".into(),
                ));
            }
            initial_env(ir, function, None)
        } else {
            pending.remove(&block.id).ok_or_else(|| {
                ProofError::InvalidCertificate(format!(
                    "block {} has no verified predecessor transfer contributing to it",
                    block.id.raw()
                ))
            })?
        };
        check_over_approximates(&expected_entry, &entry, block.id)?;

        // 2. Local transfer: applying each instruction to the recorded entry
        //    state must reproduce the recorded result values exactly.
        let mut recomputed = entry.clone();
        for instruction in &block.instructions {
            let produced =
                transfer_numeric(instruction, &recomputed, &mut ctx).ok_or_else(|| {
                    ProofError::InvalidCertificate(format!(
                        "instruction opcode 0x{:04X} is outside the certificate fragment",
                        instruction.opcode.raw()
                    ))
                })?;
            if let (Some(result), Some(value)) = (instruction.result, produced) {
                recomputed.insert(result, value);
            }
        }
        if recomputed != after {
            return Err(ProofError::InvalidCertificate(format!(
                "recorded block state after block {} is not the result of local transfer",
                block.id.raw()
            )));
        }

        // 3. Terminator: propagate to successors and collect return events.
        match &block.terminator {
            Terminator::Branch { target, args } => {
                record_projection(function, *target, args, &after, &mut pending);
            }
            Terminator::CondBranch {
                then_block,
                then_args,
                else_block,
                else_args,
                ..
            } => {
                record_projection(function, *then_block, then_args, &after, &mut pending);
                record_projection(function, *else_block, else_args, &after, &mut pending);
            }
            Terminator::Return { values } => {
                let outputs = values
                    .iter()
                    .map(|value| after.get(value).cloned().unwrap_or_else(top))
                    .collect();
                returns.push(outputs);
            }
            Terminator::Trap { .. } => ctx.may_trap = true,
        }
    }

    if let Some((target, _)) = pending.iter().next() {
        return Err(ProofError::InvalidCertificate(format!(
            "a transfer reaches block {} but the certificate records no state for it",
            target.raw()
        )));
    }
    if !property_holds(property, &ctx, &returns) {
        return Err(ProofError::InvalidCertificate(
            "the checked block states do not establish the property".into(),
        ));
    }
    Ok(())
}

fn check_over_approximates(expected: &Env, stated: &Env, block: BlockId) -> Result<(), ProofError> {
    if expected.len() != stated.len() {
        return Err(ProofError::InvalidCertificate(format!(
            "block {} entry state has {} value(s), expected {}",
            block.raw(),
            stated.len(),
            expected.len()
        )));
    }
    for (value, expected_abs) in expected {
        match stated.get(value) {
            Some(stated_abs) if stated_abs.contains(expected_abs) => {}
            Some(_) => {
                return Err(ProofError::InvalidCertificate(format!(
                    "block {} entry state narrows value v{} beyond what predecessors establish",
                    block.raw(),
                    value.raw()
                )));
            }
            None => {
                return Err(ProofError::InvalidCertificate(format!(
                    "block {} entry state omits value v{}",
                    block.raw(),
                    value.raw()
                )));
            }
        }
    }
    Ok(())
}

fn record_projection(
    function: &Function,
    target: BlockId,
    args: &[ValueId],
    after: &Env,
    pending: &mut BTreeMap<BlockId, Env>,
) {
    let Some(target_block) = function.blocks.iter().find(|block| block.id == target) else {
        return;
    };
    let mut projected = after.clone();
    for (argument, source) in target_block.arguments.iter().zip(args.iter()) {
        let abs = after.get(source).cloned().unwrap_or_else(top);
        projected.insert(argument.value, abs);
    }
    match pending.get(&target) {
        Some(existing) => {
            let joined = join_envs(existing, &projected);
            pending.insert(target, joined);
        }
        None => {
            pending.insert(target, projected);
        }
    }
}
