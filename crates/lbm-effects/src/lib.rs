//! `lbm-effects`: computes the *actual* effect set of a function or module.
//!
//! Declared effects are data in the IR; actual effects are derived from the
//! opcode registry and, for `CAP.CALL`, from the capability grant referenced by
//! the instruction immediate. A capability with an unknown operation contributes
//! no effect here, which is safe because the capability checker rejects unknown
//! operations independently.

#![forbid(unsafe_code)]
#![deny(missing_docs)]

use lbm_core::EffectSet;
use lbm_ir::{Function, Immediate, Module};
use lbm_opcode::lookup;

/// Effect exercised by one instruction, if it is a registered non-dynamic
/// opcode or a `CAP.CALL` whose grant is known.
pub fn instruction_effect(
    module: &Module,
    opcode: lbm_core::OpcodeId,
    immediate: &Immediate,
) -> EffectSet {
    let Some(definition) = lookup(opcode) else {
        return EffectSet::PURE;
    };
    if !definition.dynamic_effect {
        return definition.effects;
    }
    match immediate {
        Immediate::CapabilityRef(index) => module
            .capabilities
            .get(*index)
            .and_then(|grant| grant.required_effect())
            .unwrap_or(EffectSet::PURE),
        _ => EffectSet::PURE,
    }
}

/// Sum of effects of every instruction in a function.
pub fn function_actual_effects(module: &Module, function: &Function) -> EffectSet {
    let mut actual = EffectSet::PURE;
    for block in &function.blocks {
        for instruction in &block.instructions {
            actual |= instruction_effect(module, instruction.opcode, &instruction.immediate);
        }
    }
    actual
}

/// Sum of effects of every function in a module.
pub fn module_actual_effects(module: &Module) -> EffectSet {
    let mut actual = EffectSet::PURE;
    for function in &module.functions {
        actual |= function_actual_effects(module, function);
    }
    actual
}

/// Union of the effect sets each function declares.
pub fn module_declared_from_functions(module: &Module) -> EffectSet {
    let mut declared = EffectSet::PURE;
    for function in &module.functions {
        declared |= function.signature.effects;
    }
    declared
}

// Compile-time guard: this crate must never depend on `lbm-types` or the
// verifier. The unused import below is intentionally *not* present; the line is
// kept as documentation of the intended dependency direction.
#[allow(dead_code)]
fn _dependency_direction_note() {}
