//! SMT-LIB2 obligation export for acyclic pure functions over `u64`.
//!
//! The emitted script is quantifier-free bit-vector (`QF_BV`) logic: free
//! constants are the parameters, every block argument is the `ite` merge of
//! its incoming edges, and `violation` is the disjunction of all events that
//! break the property. `(check-sat)` returning `unsat` means the property
//! holds for every 64-bit input; `sat` means a counterexample exists.
//!
//! Internal `CALL`s are encoded by inlining the acyclic callee (ADR-016):
//! callee parameters are bound to the call's argument terms, callee events
//! carry the caller's reach condition, and the call result is the `ite` merge
//! of the callee's returns. The verifier guarantees the call graph is acyclic,
//! so the encoding terminates.

use std::collections::HashMap;

use lbm_core::{BlockId, FunctionId, ValueId};
use lbm_ir::{Function, Immediate, Module, Terminator};
use lbm_opcode::ids;
use lbm_types::TypeKind;
use lbm_verifier::VerifiedModule;

use crate::{ProofError, Property, validate_target};

fn hex(value: u64) -> String {
    format!("#x{value:016x}")
}

fn topo_order(function: &Function) -> Result<Vec<usize>, ProofError> {
    let count = function.blocks.len();
    let index_of = |id: BlockId| function.blocks.iter().position(|block| block.id == id);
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
    let mut queue: Vec<usize> = (0..count).filter(|index| indegree[*index] == 0).collect();
    let mut order = Vec::with_capacity(count);
    let mut cursor = 0;
    while cursor < queue.len() {
        let index = queue[cursor];
        cursor += 1;
        order.push(index);
        for target in &edges[index] {
            indegree[*target] -= 1;
            if indegree[*target] == 0 {
                queue.push(*target);
            }
        }
    }
    if order.len() != count {
        return Err(ProofError::Unsupported(
            "SMT encoding supports acyclic control flow only".into(),
        ));
    }
    Ok(order)
}

struct Edge {
    condition: String,
    args: Vec<String>,
}

fn and(left: &str, right: &str) -> String {
    if left == "true" {
        right.to_string()
    } else if right == "true" {
        left.to_string()
    } else {
        format!("(and {left} {right})")
    }
}

fn or_all(events: &[String]) -> String {
    match events {
        [] => "false".to_string(),
        [single] => single.clone(),
        many => format!("(or {})", many.join(" ")),
    }
}

fn property_violation(
    property: &Property,
    overflow: &[String],
    division_by_zero: &[String],
    traps: &[String],
    returns: &[(String, Vec<String>)],
) -> Result<String, ProofError> {
    match property {
        Property::NoTrap => {
            let mut all = Vec::new();
            all.extend(overflow.iter().cloned());
            all.extend(division_by_zero.iter().cloned());
            all.extend(traps.iter().cloned());
            Ok(or_all(&all))
        }
        Property::NoOverflow => Ok(or_all(overflow)),
        Property::NoDivisionByZero => Ok(or_all(division_by_zero)),
        Property::ReturnsConstant(expected) => {
            let mut events = Vec::new();
            for (condition, outputs) in returns {
                if outputs.len() != expected.len() {
                    return Err(ProofError::Unsupported(
                        "RETURNS_CONSTANT arity does not match the function signature".into(),
                    ));
                }
                for (term, want) in outputs.iter().zip(expected.iter()) {
                    events.push(format!(
                        "(and {condition} (distinct {term} {}))",
                        hex(*want)
                    ));
                }
            }
            Ok(or_all(&events))
        }
    }
}

/// Symbolic encoding of one function: return points and violation events.
struct Encoding {
    returns: Vec<(String, Vec<String>)>,
    overflow: Vec<String>,
    div_zero: Vec<String>,
    traps: Vec<String>,
}

#[allow(clippy::too_many_lines)]
fn encode_function(
    ir: &Module,
    function: &Function,
    param_terms: &[String],
    entry_reach: &str,
    stack: &mut Vec<u32>,
) -> Result<Encoding, ProofError> {
    if stack.contains(&function.id.raw()) {
        return Err(ProofError::Unsupported(
            "SMT encoding cannot inline a recursive call".into(),
        ));
    }
    if param_terms.len() != function.signature.params.len() {
        return Err(ProofError::Unsupported(
            "call argument count does not match the callee signature".into(),
        ));
    }
    for ty in &function.signature.params {
        match ir.types.get(*ty).map(|definition| &definition.kind) {
            Some(TypeKind::U64) => {}
            _ => {
                return Err(ProofError::Unsupported(
                    "SMT encoding supports u64 parameters only".into(),
                ));
            }
        }
    }
    let order = topo_order(function)?;

    let mut incoming: HashMap<BlockId, Vec<Edge>> = HashMap::new();
    let mut overflow_events = Vec::new();
    let mut div_zero_events = Vec::new();
    let mut trap_events = Vec::new();
    let mut returns: Vec<(String, Vec<String>)> = Vec::new();
    // Symbolic terms are pure expressions of the parameters, so a value
    // defined in a dominating block stays valid in every successor. SSA
    // dominance (checked by the verifier) rules out cross-branch use.
    let mut values: HashMap<ValueId, String> = HashMap::new();

    for block_index in order {
        let block = &function.blocks[block_index];

        // Merge incoming edges into the block's argument terms.
        let edges = incoming.remove(&block.id).unwrap_or_default();
        let reach: String = match edges.as_slice() {
            [] if block.id == function.entry => entry_reach.to_string(),
            [] => "false".to_string(),
            many => or_all(
                &many
                    .iter()
                    .map(|edge| edge.condition.clone())
                    .collect::<Vec<_>>(),
            ),
        };
        for (position, argument) in block.arguments.iter().enumerate() {
            let term = match edges.as_slice() {
                [] => hex(0),
                many => {
                    let mut term = many[many.len() - 1]
                        .args
                        .get(position)
                        .cloned()
                        .unwrap_or_else(|| hex(0));
                    for edge in many.iter().rev().skip(1) {
                        let branch = edge.args.get(position).cloned().unwrap_or_else(|| hex(0));
                        term = format!("(ite {} {branch} {term})", edge.condition);
                    }
                    term
                }
            };
            values.insert(argument.value, term);
        }
        if block.id == function.entry {
            for (argument, name) in block.arguments.iter().zip(param_terms.iter()) {
                values.insert(argument.value, name.clone());
            }
        }

        // Translate instructions; operands are read from `values` after each
        // instruction inserts its own result.
        for instruction in &block.instructions {
            let read =
                |index: usize, values: &HashMap<ValueId, String>| -> Result<String, ProofError> {
                    let value = instruction.operands.get(index).ok_or_else(|| {
                        ProofError::Unsupported("operand index out of range".into())
                    })?;
                    values.get(value).cloned().ok_or_else(|| {
                        ProofError::Unsupported(format!(
                            "operand v{value} has no symbolic value (unsupported value kind)"
                        ))
                    })
                };
            let produced = match instruction.opcode {
                op if op == ids::CONST_U64 => match instruction.immediate {
                    Immediate::U64(value) => hex(value),
                    _ => {
                        return Err(ProofError::Unsupported(
                            "CONST.U64 without u64 immediate".into(),
                        ));
                    }
                },
                op if op == ids::ADD_U64 => {
                    let a = read(0, &values)?;
                    let b = read(1, &values)?;
                    let sum = format!("(bvadd {a} {b})");
                    overflow_events.push(format!("(and {reach} (bvult {sum} {a}))"));
                    sum
                }
                op if op == ids::SUB_U64 => {
                    let a = read(0, &values)?;
                    let b = read(1, &values)?;
                    overflow_events.push(format!("(and {reach} (bvult {a} {b}))"));
                    format!("(bvsub {a} {b})")
                }
                op if op == ids::MUL_U64 => {
                    let a = read(0, &values)?;
                    let b = read(1, &values)?;
                    let product = format!("(bvmul {a} {b})");
                    overflow_events.push(format!(
                        "(and {reach} (and (distinct {b} {zero}) (distinct (bvudiv {product} {b}) {a})))",
                        zero = hex(0)
                    ));
                    product
                }
                op if op == ids::DIV_U64 => {
                    let a = read(0, &values)?;
                    let b = read(1, &values)?;
                    div_zero_events.push(format!("(and {reach} (= {b} {}))", hex(0)));
                    format!("(bvudiv {a} {b})")
                }
                op if op == ids::EQ_U64 => {
                    let a = read(0, &values)?;
                    let b = read(1, &values)?;
                    format!("(= {a} {b})")
                }
                op if op == ids::LT_U64 => {
                    let a = read(0, &values)?;
                    let b = read(1, &values)?;
                    format!("(bvult {a} {b})")
                }
                op if op == ids::CALL => {
                    let Immediate::U64(raw) = instruction.immediate else {
                        return Err(ProofError::Unsupported(
                            "CALL requires a u64 function immediate".into(),
                        ));
                    };
                    let target_raw = u32::try_from(raw).map_err(|_| {
                        ProofError::Unsupported("CALL target does not fit a function id".into())
                    })?;
                    let callee = ir.function(FunctionId(target_raw)).ok_or_else(|| {
                        ProofError::Unsupported(format!("CALL targets missing function {raw}"))
                    })?;
                    let mut arguments = Vec::with_capacity(instruction.operands.len());
                    for index in 0..instruction.operands.len() {
                        arguments.push(read(index, &values)?);
                    }
                    stack.push(function.id.raw());
                    let encoded = encode_function(ir, callee, &arguments, &reach, stack);
                    stack.pop();
                    let encoded = encoded?;
                    overflow_events.extend(encoded.overflow);
                    div_zero_events.extend(encoded.div_zero);
                    trap_events.extend(encoded.traps);
                    if encoded.returns.is_empty() {
                        return Err(ProofError::Unsupported(
                            "inlined callee has no return point".into(),
                        ));
                    }
                    let mut terms = Vec::with_capacity(encoded.returns.len());
                    for (condition, outputs) in encoded.returns {
                        if outputs.len() != 1 {
                            return Err(ProofError::Unsupported(
                                "CALL requires a callee returning exactly one value".into(),
                            ));
                        }
                        terms.push((condition, outputs[0].clone()));
                    }
                    let (mut merged_condition, mut merged) = terms.remove(0);
                    let _ = &mut merged_condition;
                    for (condition, term) in terms {
                        merged = format!("(ite {condition} {term} {merged})");
                    }
                    merged
                }
                other => {
                    return Err(ProofError::Unsupported(format!(
                        "opcode 0x{:04X} is outside the SMT numeric fragment",
                        other.raw()
                    )));
                }
            };
            if let Some(result) = instruction.result {
                values.insert(result, produced);
            }
        }

        let branch_arg = |args: &[ValueId], values: &HashMap<ValueId, String>| -> Vec<String> {
            args.iter()
                .map(|value| values.get(value).cloned().unwrap_or_else(|| hex(0)))
                .collect()
        };

        match &block.terminator {
            Terminator::Branch { target: to, args } => {
                incoming.entry(*to).or_default().push(Edge {
                    condition: reach,
                    args: branch_arg(args, &values),
                });
            }
            Terminator::CondBranch {
                condition,
                then_block,
                then_args,
                else_block,
                else_args,
            } => {
                let condition_term = values.get(condition).cloned().ok_or_else(|| {
                    ProofError::Unsupported("condition has no symbolic value".into())
                })?;
                incoming.entry(*then_block).or_default().push(Edge {
                    condition: and(&reach, &condition_term),
                    args: branch_arg(then_args, &values),
                });
                incoming.entry(*else_block).or_default().push(Edge {
                    condition: and(&reach, &format!("(not {condition_term})")),
                    args: branch_arg(else_args, &values),
                });
            }
            Terminator::Return { values: outputs } => {
                returns.push((reach.clone(), branch_arg(outputs, &values)));
            }
            Terminator::Trap { .. } => {
                trap_events.push(reach.clone());
            }
        }
    }

    Ok(Encoding {
        returns,
        overflow: overflow_events,
        div_zero: div_zero_events,
        traps: trap_events,
    })
}

/// Emit the SMT-LIB2 obligation for `function` and `property`.
pub fn smtlib2(
    module: &VerifiedModule,
    function: FunctionId,
    property: &Property,
) -> Result<String, ProofError> {
    let ir: &Module = module.module().module();
    let target = ir
        .function(function)
        .ok_or(ProofError::MissingFunction(function))?;
    validate_target(module, function)?;
    let mut param_names = Vec::new();
    for ty in &target.signature.params {
        match ir.types.get(*ty).map(|definition| &definition.kind) {
            Some(TypeKind::U64) => param_names.push(format!("p{}", param_names.len())),
            _ => {
                return Err(ProofError::Unsupported(
                    "SMT encoding supports u64 parameters only".into(),
                ));
            }
        }
    }
    let mut stack = Vec::new();
    let encoded = encode_function(ir, target, &param_names, "true", &mut stack)?;
    let violation = property_violation(
        property,
        &encoded.overflow,
        &encoded.div_zero,
        &encoded.traps,
        &encoded.returns,
    )?;

    let mut script = String::new();
    script.push_str("; LBM 0.1 formal proof obligation (quantifier-free bit-vectors)\n");
    script.push_str(&format!(
        "; module_hash: {}\n",
        module.module_hash().to_hex()
    ));
    script.push_str(&format!("; function: f{}\n", function.raw()));
    script.push_str(&format!("; property: {}\n", property.name()));
    script.push_str("; (check-sat) is unsat iff the property holds for every u64 input.\n");
    script.push_str("(set-logic QF_BV)\n");
    for name in &param_names {
        script.push_str(&format!("(declare-const {name} (_ BitVec 64))\n"));
    }
    script.push_str(&format!("(define-fun violation () Bool {violation})\n"));
    script.push_str("(assert violation)\n");
    script.push_str("(check-sat)\n");
    Ok(script)
}
