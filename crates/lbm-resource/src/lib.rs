//! `lbm-resource`: static resource analysis.
//!
//! A function's worst-case fuel is its straight-line sum over its
//! instructions, multiplied by the product of the declared `LOOP.BOUND`
//! iteration bounds (a function without loops has multiplier 1). The verifier
//! rejects any back edge whose target has no `LOOP.BOUND`, so this product is
//! a true upper bound:
//!
//! * constant-cost opcodes contribute their fixed fuel;
//! * linear opcodes contribute `base + per_unit * units`, where `units` is known
//!   statically for `CONST.BYTES` and for a `HASH.SHA256` applied to a constant
//!   bytes value. Any other linear application is charged at an `unknown_limit`
//!   supplied by the caller, which must bound every possible runtime byte length
//!   (`max(input_limit, memory_limit)`: inputs are capped by `input_limit`, and
//!   every allocated byte — constants, hashes and capability returns — is metered
//!   against `memory_limit`).
//!
//! Because the estimate is an upper bound, a function that passes the static
//! check cannot exceed either the module fuel limit or the policy ceiling.

#![forbid(unsafe_code)]
#![deny(missing_docs)]

use std::collections::{HashMap, HashSet};

use lbm_core::{EffectSet, FunctionId, ValueId};
use lbm_ir::{Function, Immediate, Instruction, Module};
use lbm_opcode::{ids, lookup};

/// Length of every `CONST.BYTES` result in a function, keyed by SSA value.
fn constant_byte_lengths(function: &Function) -> HashMap<ValueId, u64> {
    let mut lengths = HashMap::new();
    for block in &function.blocks {
        for instruction in &block.instructions {
            if instruction.opcode == ids::CONST_BYTES {
                if let (Some(result), Immediate::Bytes(bytes)) =
                    (instruction.result, &instruction.immediate)
                {
                    lengths.insert(result, bytes.len() as u64);
                }
            }
        }
    }
    lengths
}

/// Product of every `LOOP.BOUND` iteration bound declared in a function.
/// Returns `None` when the product overflows `u64`.
pub fn loop_iteration_multiplier(function: &Function) -> Option<u64> {
    let mut product: u64 = 1;
    for block in &function.blocks {
        for instruction in &block.instructions {
            if instruction.opcode == ids::LOOP_BOUND {
                if let Immediate::U64(bound) = instruction.immediate {
                    product = product.checked_mul(bound)?;
                }
            }
        }
    }
    Some(product)
}

/// Callee id encoded in a `CALL` instruction immediate (`Immediate::U64`).
pub fn call_target(instruction: &Instruction) -> Option<FunctionId> {
    if instruction.opcode != ids::CALL {
        return None;
    }
    match instruction.immediate {
        Immediate::U64(raw) => u32::try_from(raw).ok().map(FunctionId),
        _ => None,
    }
}

/// Upper bound on the fuel a single function body costs, with callee costs
/// supplied by `callee_cost`. `None` propagates overflow, unknown opcodes and
/// unresolved callees.
///
/// The total is the sum of local instruction costs (a `CALL` instruction pays
/// its own call overhead plus the whole callee estimate) multiplied by the
/// product of every `LOOP.BOUND` in this function. The callee estimate already
/// contains the callee's own loop multiplier, so the product of both functions
/// is covered.
fn local_fuel_bound<F>(function: &Function, unknown_limit: u64, mut callee_cost: F) -> Option<u64>
where
    F: FnMut(FunctionId) -> Option<u64>,
{
    let const_lengths = constant_byte_lengths(function);
    let mut total: u64 = 0;
    for block in &function.blocks {
        for instruction in &block.instructions {
            let definition = lookup(instruction.opcode)?;
            if instruction.opcode == ids::CALL {
                let target = call_target(instruction)?;
                let callee = callee_cost(target)?;
                let call_overhead = definition.cost.cost(0)?;
                total = total.checked_add(call_overhead)?.checked_add(callee)?;
                continue;
            }
            let units = if definition.cost.is_linear() {
                if instruction.opcode == ids::CONST_BYTES {
                    match &instruction.immediate {
                        Immediate::Bytes(bytes) => bytes.len() as u64,
                        _ => unknown_limit,
                    }
                } else {
                    instruction
                        .operands
                        .first()
                        .and_then(|value| const_lengths.get(value).copied())
                        .unwrap_or(unknown_limit)
                }
            } else {
                0
            };
            total = total.checked_add(definition.cost.cost(units)?)?;
        }
    }
    // Every loop may run its bound number of times; a conservative product of
    // all declared bounds bounds the total number of block visits.
    total.checked_mul(loop_iteration_multiplier(function)?)
}

/// Upper bound on the fuel a function can consume from its own instructions
/// only, or `None` on overflow, an unregistered opcode or a `CALL`
/// instruction (callee costs require module context: use
/// [`estimate_function_fuel_in_module`] for functions that contain calls).
///
/// `unknown_limit` is the unit count charged to linearly-priced instructions
/// whose input length cannot be determined statically. It must be at least the
/// largest byte length any runtime value can reach; `max(input_limit,
/// memory_limit)` is such a bound.
pub fn estimate_function_fuel(function: &Function, unknown_limit: u64) -> Option<u64> {
    local_fuel_bound(function, unknown_limit, |_| None)
}

fn estimate_in_module(
    module: &Module,
    function: FunctionId,
    unknown_limit: u64,
    memo: &mut HashMap<FunctionId, Option<u64>>,
    visiting: &mut HashSet<FunctionId>,
) -> Option<u64> {
    if let Some(cached) = memo.get(&function) {
        return *cached;
    }
    if !visiting.insert(function) {
        // Recursive call graph: no finite bound (the verifier rejects it).
        return None;
    }
    let target = module.function(function)?;
    let estimate = local_fuel_bound(target, unknown_limit, |callee| {
        estimate_in_module(module, callee, unknown_limit, memo, visiting)
    });
    visiting.remove(&function);
    memo.insert(function, estimate);
    estimate
}

/// Interprocedural upper bound on the fuel of `function` in `module`: every
/// `CALL` contributes the call overhead plus the callee's full estimate (which
/// includes the callee's own loops and transitive calls). `None` on overflow,
/// unregistered opcodes, a missing callee or a recursive call cycle.
pub fn estimate_function_fuel_in_module(
    module: &Module,
    function: FunctionId,
    unknown_limit: u64,
) -> Option<u64> {
    let mut memo = HashMap::new();
    let mut visiting = HashSet::new();
    estimate_in_module(module, function, unknown_limit, &mut memo, &mut visiting)
}

/// Number of `CAP.CALL` instructions in a function.
pub fn capability_calls_in_function(function: &Function) -> u32 {
    let mut count = 0u32;
    for block in &function.blocks {
        for instruction in &block.instructions {
            if lookup(instruction.opcode).is_some_and(|definition| definition.dynamic_effect) {
                count = count.saturating_add(1);
            }
        }
    }
    count
}

fn direct_constant_bytes(function: &Function) -> u64 {
    let mut total = 0u64;
    for block in &function.blocks {
        for instruction in &block.instructions {
            if instruction.opcode == ids::CONST_BYTES {
                if let Immediate::Bytes(bytes) = &instruction.immediate {
                    total = total.saturating_add(bytes.len() as u64);
                }
            }
        }
    }
    total
}

/// Total bytes of all `CONST.BYTES` immediates in a function, multiplied by the
/// loop iteration bound (each iteration allocates its constants again); a static
/// floor on the memory the function needs while running. Local constants only:
/// for functions containing `CALL`, use [`static_constant_bytes_in_module`].
pub fn static_constant_bytes(function: &Function) -> u64 {
    direct_constant_bytes(function)
        .saturating_mul(loop_iteration_multiplier(function).unwrap_or(u64::MAX))
}

fn constant_bytes_in_module(
    module: &Module,
    function: FunctionId,
    visiting: &mut HashSet<FunctionId>,
) -> u64 {
    if !visiting.insert(function) {
        return u64::MAX;
    }
    let Some(target) = module.function(function) else {
        return u64::MAX;
    };
    let mut total = direct_constant_bytes(target);
    for block in &target.blocks {
        for instruction in &block.instructions {
            if let Some(callee) = call_target(instruction) {
                total = total.saturating_add(constant_bytes_in_module(module, callee, visiting));
            }
        }
    }
    visiting.remove(&function);
    // The function's loops re-run their own instructions and every call they
    // contain, so the local sum scales by this function's loop multiplier.
    total.saturating_mul(loop_iteration_multiplier(target).unwrap_or(u64::MAX))
}

/// Interprocedural static constant payload bound: this function's direct
/// constants plus the bounds of every callee it can reach, scaled by the
/// caller's loop multiplier. Sat-urating; a call cycle yields `u64::MAX`.
pub fn static_constant_bytes_in_module(module: &Module, function: FunctionId) -> u64 {
    let mut visiting = HashSet::new();
    constant_bytes_in_module(module, function, &mut visiting)
}

/// Module-level static fuel sum over every function (each function's bound
/// includes its transitive callees, so the sum is conservative).
pub fn estimate_module_fuel(module: &Module) -> Option<u64> {
    let mut total: u64 = 0;
    let unknown_limit = module
        .resources
        .input_limit
        .max(module.resources.memory_limit);
    for function in &module.functions {
        total = total.checked_add(estimate_function_fuel_in_module(
            module,
            function.id,
            unknown_limit,
        )?)?;
    }
    Some(total)
}

/// Human-readable summary used by HumanView and the CLI.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ResourceSummary {
    /// Worst-case fuel estimate across every function in the module.
    pub fuel_upper_bound: u64,
    /// Module memory limit in bytes.
    pub memory_limit: u64,
    /// Maximum number of capability calls allowed by the module budget.
    pub capability_call_limit: u32,
    /// Effects the module declares it may perform.
    pub declared_effects: EffectSet,
}

/// Build a [`ResourceSummary`] for `module`, or `None` when the fuel bound
/// cannot be computed.
pub fn summarize(module: &Module) -> Option<ResourceSummary> {
    Some(ResourceSummary {
        fuel_upper_bound: estimate_module_fuel(module)?,
        memory_limit: module.resources.memory_limit,
        capability_call_limit: module.resources.capability_call_limit,
        declared_effects: module.effects.declared,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use lbm_core::{BlockId, ValueId};
    use lbm_ir::{BasicBlock, Function, FunctionSignature, Instruction, Terminator};
    use lbm_opcode::ids;

    fn hash_of_cap_call_function() -> Function {
        Function {
            id: lbm_core::FunctionId(0),
            name_id: "hash_of_cap_result".into(),
            signature: FunctionSignature {
                params: vec![],
                returns: vec![],
                effects: EffectSet::PURE,
            },
            entry: BlockId(0),
            blocks: vec![BasicBlock {
                id: BlockId(0),
                arguments: vec![],
                instructions: vec![
                    Instruction {
                        result: Some(ValueId(1)),
                        opcode: ids::CONST_BYTES,
                        operands: vec![],
                        immediate: Immediate::Bytes(b"abcd".to_vec()),
                    },
                    Instruction {
                        result: Some(ValueId(2)),
                        opcode: ids::CAP_CALL,
                        operands: vec![ValueId(1)],
                        immediate: Immediate::CapabilityRef(0),
                    },
                    Instruction {
                        result: Some(ValueId(3)),
                        opcode: ids::HASH_SHA256,
                        operands: vec![ValueId(2)],
                        immediate: Immediate::None,
                    },
                ],
                terminator: Terminator::Return { values: vec![] },
            }],
        }
    }

    #[test]
    fn linear_cost_of_unknown_length_uses_the_supplied_bound() {
        // CONST.BYTES("abcd") = 1 + 4, CAP.CALL = 10, HASH over CAP result = 5 + unknown_limit.
        let function = hash_of_cap_call_function();
        assert_eq!(estimate_function_fuel(&function, 1_000), Some(1_020));
        assert_eq!(estimate_function_fuel(&function, 65_536), Some(65_556));
    }
}
