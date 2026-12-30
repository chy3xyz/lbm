//! SSA construction for KSIR function bodies (§8.3).

use std::collections::HashMap;

use knot_diagnostics::{Diagnostic, DiagnosticCode, Span};
use knot_ksir::{KsirBinaryOp, KsirExpr, KsirFunction, KsirStmt};
use knot_types::{PrimitiveType, Type};
use lbm_core::{BlockId, FunctionId, OpcodeId, TrapCode, TypeId, ValueId};
use lbm_ir::{
    BasicBlock, BlockArgument, CapabilityTable, Function, FunctionSignature, Immediate,
    Instruction, Terminator,
};
use lbm_opcode::ids;

use crate::TypeMap;

type Env = HashMap<String, (ValueId, TypeId)>;

pub(crate) fn lower_function(
    function: &KsirFunction,
    function_id: u32,
    function_names: &[String],
    type_map: &TypeMap,
    capabilities: &CapabilityTable,
    diagnostics: &mut Vec<Diagnostic>,
) -> Result<Function, Vec<Diagnostic>> {
    let mut builder = SsaBuilder {
        blocks: Vec::new(),
        active: 0,
        next_value: 1,
        env: Env::new(),
        type_map,
        capabilities,
        function_names,
        diagnostics,
    };
    let mut signature_error = false;
    let mut params = Vec::new();
    let mut entry_args = Vec::new();
    for param in &function.params {
        let Some(type_id) = builder.type_id(&param.ty) else {
            signature_error = true;
            continue;
        };
        let value = builder.alloc_value();
        params.push(type_id);
        entry_args.push(BlockArgument { value, ty: type_id });
        builder.env.insert(param.name.clone(), (value, type_id));
    }
    let mut returns = Vec::new();
    for ty in &function.returns {
        match builder.type_id(ty) {
            Some(type_id) => returns.push(type_id),
            None => signature_error = true,
        }
    }
    if signature_error {
        return Err(builder.diagnostics.clone());
    }

    builder.blocks.push(BasicBlock {
        id: BlockId(0),
        arguments: entry_args,
        instructions: Vec::new(),
        terminator: placeholder_terminator(),
    });
    let terminated = builder.lower_block_body(&function.body);
    if !terminated {
        builder.error(
            DiagnosticCode::K801,
            "function body does not terminate with a return",
            Some(function.span),
        );
        return Err(builder.diagnostics.clone());
    }

    if builder.blocks[builder.active].terminator == placeholder_terminator() {
        builder.blocks[builder.active].terminator = Terminator::Return { values: Vec::new() };
    }

    let signature = FunctionSignature {
        params,
        returns,
        effects: lbm_core::EffectSet::from_bits(function.effects)
            .unwrap_or(lbm_core::EffectSet::PURE),
    };

    Ok(Function {
        id: FunctionId(function_id),
        name_id: function.name.clone(),
        signature,
        entry: BlockId(0),
        blocks: builder.blocks,
    })
}

fn placeholder_terminator() -> Terminator {
    Terminator::Trap {
        code: TrapCode(0xFF),
    }
}

struct SsaBuilder<'a> {
    blocks: Vec<BasicBlock>,
    active: usize,
    next_value: u32,
    env: Env,
    type_map: &'a TypeMap,
    capabilities: &'a CapabilityTable,
    function_names: &'a [String],
    diagnostics: &'a mut Vec<Diagnostic>,
}

impl SsaBuilder<'_> {
    fn alloc_value(&mut self) -> ValueId {
        let value = ValueId(self.next_value);
        self.next_value += 1;
        value
    }

    fn alloc_block(&mut self) -> BlockId {
        let id = BlockId(self.blocks.len() as u32);
        self.blocks.push(BasicBlock {
            id,
            arguments: Vec::new(),
            instructions: Vec::new(),
            terminator: placeholder_terminator(),
        });
        id
    }

    fn error(&mut self, code: DiagnosticCode, message: impl Into<String>, span: Option<Span>) {
        self.diagnostics
            .push(Diagnostic::error(code, message, span));
    }

    fn type_id(&mut self, ty: &Type) -> Option<TypeId> {
        match self.type_map.entries.get(&ty.display()) {
            Some(raw) => Some(TypeId(*raw)),
            None => {
                self.error(
                    DiagnosticCode::K801,
                    format!("no executable LBM type mapping for {}", ty.display()),
                    None,
                );
                None
            }
        }
    }

    fn emit(
        &mut self,
        result: Option<ValueId>,
        opcode: OpcodeId,
        operands: &[ValueId],
        immediate: Immediate,
    ) {
        self.blocks[self.active].instructions.push(Instruction {
            result,
            opcode,
            operands: operands.to_vec(),
            immediate,
        });
    }

    fn lower_block_body(&mut self, body: &[KsirStmt]) -> bool {
        for stmt in body {
            match stmt {
                KsirStmt::Let {
                    name,
                    ty,
                    value,
                    span,
                } => {
                    let Some(expected) = self.type_id(ty) else {
                        continue;
                    };
                    let Some(result) = self.lower_expr(value) else {
                        continue;
                    };
                    let Some(actual) = self.type_id(value.ty()) else {
                        continue;
                    };
                    if expected != actual {
                        self.error(
                            DiagnosticCode::K801,
                            format!(
                                "cannot lower `{}`: declared type differs from value type",
                                name
                            ),
                            Some(*span),
                        );
                        continue;
                    }
                    self.env.insert(name.clone(), (result, expected));
                }
                KsirStmt::Return { value, span: _ } => {
                    let values = match value {
                        Some(expr) => match self.lower_expr(expr) {
                            Some(id) => vec![id],
                            None => Vec::new(),
                        },
                        None => Vec::new(),
                    };
                    self.blocks[self.active].terminator = Terminator::Return { values };
                    return true;
                }
                KsirStmt::If {
                    condition,
                    then_body,
                    else_body,
                    span,
                } => {
                    let Some(cond) = self.lower_expr(condition) else {
                        return false;
                    };
                    let both_return = always_returns(then_body) && always_returns(else_body);
                    let then_id = self.alloc_block();
                    let else_id = self.alloc_block();
                    let then_index = self.blocks.len() - 2;
                    let else_index = self.blocks.len() - 1;
                    self.blocks[self.active].terminator = Terminator::CondBranch {
                        condition: cond,
                        then_block: then_id,
                        then_args: Vec::new(),
                        else_block: else_id,
                        else_args: Vec::new(),
                    };
                    let parent_env = self.env.clone();

                    self.active = then_index;
                    self.env = parent_env.clone();
                    let then_terminated = self.lower_block_body(then_body);
                    let then_env = self.env.clone();

                    self.active = else_index;
                    self.env = parent_env.clone();
                    let else_terminated = self.lower_block_body(else_body);
                    let else_env = self.env.clone();

                    if both_return {
                        if !then_terminated || !else_terminated {
                            self.error(
                                DiagnosticCode::K801,
                                "conditional branches failed to lower a return",
                                Some(*span),
                            );
                        }
                        return true;
                    }

                    let join_id = self.alloc_block();
                    let join_index = self.blocks.len() - 1;
                    let mut shared: Vec<(String, TypeId)> = then_env
                        .iter()
                        .filter_map(|(name, (_, then_ty))| {
                            else_env.get(name).and_then(|(_, else_ty)| {
                                (then_ty == else_ty).then_some((name.clone(), *then_ty))
                            })
                        })
                        .collect();
                    shared.sort_by(|a, b| a.0.cmp(&b.0));
                    let mut join_args = Vec::new();
                    let mut join_env = Env::new();
                    for (name, ty) in shared {
                        let value = self.alloc_value();
                        join_args.push(BlockArgument { value, ty });
                        join_env.insert(name, (value, ty));
                    }
                    self.blocks[join_index].arguments = join_args;
                    if !then_terminated {
                        let args = join_env.keys().map(|name| then_env[name].0).collect();
                        self.blocks[then_index].terminator = Terminator::Branch {
                            target: join_id,
                            args,
                        };
                    }
                    if !else_terminated {
                        let args = join_env.keys().map(|name| else_env[name].0).collect();
                        self.blocks[else_index].terminator = Terminator::Branch {
                            target: join_id,
                            args,
                        };
                    }
                    self.active = join_index;
                    self.env = join_env;
                }
            }
        }
        false
    }

    fn lower_expr(&mut self, expr: &KsirExpr) -> Option<ValueId> {
        match expr {
            KsirExpr::Int(value, ty, span) => {
                if *ty != Type::u64() {
                    self.error(
                        DiagnosticCode::K801,
                        "integer literal can only lower to LBM u64",
                        Some(*span),
                    );
                    return None;
                }
                let result = self.alloc_value();
                self.emit(Some(result), ids::CONST_U64, &[], Immediate::U64(*value));
                Some(result)
            }
            KsirExpr::Bool(value, _, span) => {
                // LBM 0.1 has no boolean constant opcode; synthesize one via
                // a pure u64 comparison.
                let result = self.alloc_value();
                let lhs = self.alloc_value();
                let rhs = self.alloc_value();
                self.emit(Some(lhs), ids::CONST_U64, &[], Immediate::U64(0));
                self.emit(
                    Some(rhs),
                    ids::CONST_U64,
                    &[],
                    Immediate::U64(u64::from(*value)),
                );
                self.emit(Some(result), ids::LT_U64, &[lhs, rhs], Immediate::None);
                let _ = span;
                Some(result)
            }
            KsirExpr::Bytes(bytes, _, _) => {
                let result = self.alloc_value();
                self.emit(
                    Some(result),
                    ids::CONST_BYTES,
                    &[],
                    Immediate::Bytes(bytes.clone()),
                );
                Some(result)
            }
            KsirExpr::Str(_, _, span) => {
                self.error(
                    DiagnosticCode::K801,
                    "string values cannot be lowered to LBM 0.1 executable bytes",
                    Some(*span),
                );
                None
            }
            KsirExpr::Var(name, _, span) => match self.env.get(name) {
                Some((value, _)) => Some(*value),
                None => {
                    self.error(
                        DiagnosticCode::K801,
                        format!("variable `{name}` is not in scope during lowering"),
                        Some(*span),
                    );
                    None
                }
            },
            KsirExpr::Binary {
                op, lhs, rhs, span, ..
            } => {
                let lhs_id = self.lower_expr(lhs)?;
                let rhs_id = self.lower_expr(rhs)?;
                let opcode = match op {
                    KsirBinaryOp::Add => ids::ADD_U64,
                    KsirBinaryOp::Sub => ids::SUB_U64,
                    KsirBinaryOp::Mul => ids::MUL_U64,
                    KsirBinaryOp::Div => ids::DIV_U64,
                    KsirBinaryOp::Eq => ids::EQ_U64,
                    KsirBinaryOp::Lt => ids::LT_U64,
                };
                let result = self.alloc_value();
                self.emit(Some(result), opcode, &[lhs_id, rhs_id], Immediate::None);
                let _ = span;
                Some(result)
            }
            KsirExpr::Hash(inner, _, span) => {
                let inner_id = self.lower_expr(inner)?;
                if *inner.ty() != Type::Primitive(PrimitiveType::Bytes) {
                    self.error(
                        DiagnosticCode::K801,
                        "HASH.SHA256 requires bytes operand",
                        Some(*span),
                    );
                    return None;
                }
                let result = self.alloc_value();
                self.emit(Some(result), ids::HASH_SHA256, &[inner_id], Immediate::None);
                Some(result)
            }
            KsirExpr::CapCall {
                index, arg, span, ..
            } => {
                if self.capabilities.get(*index).is_none() {
                    self.error(
                        DiagnosticCode::K801,
                        format!("capability index {index} is not declared"),
                        Some(*span),
                    );
                    return None;
                }
                let arg_id = self.lower_expr(arg)?;
                let result = self.alloc_value();
                self.emit(
                    Some(result),
                    ids::CAP_CALL,
                    &[arg_id],
                    Immediate::CapabilityRef(*index),
                );
                Some(result)
            }
            KsirExpr::Call {
                name, args, span, ..
            } => {
                let mut operands = Vec::new();
                for arg in args {
                    operands.push(self.lower_expr(arg)?);
                }
                let Some(callee_index) = self
                    .function_names
                    .iter()
                    .position(|candidate| candidate == name)
                else {
                    self.error(
                        DiagnosticCode::K801,
                        format!("call target `{name}` has no BSIR function id"),
                        Some(*span),
                    );
                    return None;
                };
                let result = self.alloc_value();
                self.emit(
                    Some(result),
                    ids::CALL,
                    &operands,
                    Immediate::U64(callee_index as u64),
                );
                Some(result)
            }
        }
    }
}

fn always_returns(body: &[KsirStmt]) -> bool {
    body.last().is_some_and(|stmt| match stmt {
        KsirStmt::Return { .. } => true,
        KsirStmt::If {
            then_body,
            else_body,
            ..
        } => always_returns(then_body) && always_returns(else_body),
        KsirStmt::Let { .. } => false,
    })
}
