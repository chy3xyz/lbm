//! Stack-based `ScBlock` code generation from KSIR functions and expressions.

use std::collections::BTreeMap;

use knot_diagnostics::{DiagnosticCode, Span};
use knot_ksir::{
    KsirBinaryOp, KsirBitOp, KsirBytesBuiltin, KsirExpr, KsirFunction, KsirStmt, KsirUnaryOp,
};
use knot_types::{PrimitiveType, Type};
use lbm_sc_core::{
    MAX_ARRAY_LEN, MAX_BLOCKS, MAX_CONSTANT_BYTES, MAX_INSTRUCTIONS, MAX_LOCAL_SLOTS, ScBlock,
    ScFunction, ScInstr, ScOp, ScSpan, ScType, ScValue, TypeDescriptor, encode_value,
};

use crate::Lowerer;

const MAX_INLINE_DEPTH: usize = 64;
const MAX_CODEGEN_FIELDS: usize = 1024;

/// Function-local CFG builder. `Jump`/`BranchIf` targets are block indices.
struct BlockBuilder {
    blocks: Vec<ScBlock>,
    current: usize,
    /// Static operand stack types at `current`, used as `input_types` for every
    /// newly created block and to preserve the stack across inlined CFG calls.
    stack: Vec<ScType>,
}

impl BlockBuilder {
    fn new(params: Vec<ScType>) -> Self {
        Self {
            blocks: vec![ScBlock {
                input_types: params.clone(),
                instructions: Vec::new(),
            }],
            current: 0,
            stack: params,
        }
    }

    fn emit_raw(&mut self, op: ScOp, span: Option<Span>, stack: Vec<ScType>) {
        self.blocks[self.current].instructions.push(ScInstr {
            op,
            span: span.and_then(sc_span),
        });
        self.stack = stack;
    }

    fn new_block(&mut self, input_types: Vec<ScType>) -> usize {
        let index = self.blocks.len();
        self.blocks.push(ScBlock {
            input_types,
            instructions: Vec::new(),
        });
        index
    }

    fn clear_base(&mut self) {
        self.stack.clear();
    }

    fn set_current(&mut self, index: usize) {
        self.current = index;
        self.stack = self.blocks[index].input_types.clone();
    }

    /// Back-patch a placeholder `Jump`/`BranchIf` target once its block exists.
    fn patch_target(&mut self, block: usize, instr: usize, target: usize) -> Result<(), ()> {
        let op = &mut self.blocks[block].instructions[instr].op;
        let target = u32::try_from(target).map_err(|_| ())?;
        match op {
            ScOp::Jump { target: slot } | ScOp::BranchIf { target: slot } => {
                *slot = target;
                Ok(())
            }
            _ => Err(()),
        }
    }

    fn is_terminated(&self) -> bool {
        self.blocks[self.current]
            .instructions
            .last()
            .is_some_and(|instr| {
                matches!(
                    instr.op,
                    ScOp::Return | ScOp::Jump { .. } | ScOp::BranchIf { .. }
                )
            })
    }

    fn instruction_count(&self) -> usize {
        self.blocks
            .iter()
            .map(|block| block.instructions.len())
            .sum()
    }
}

fn sc_span(span: Span) -> Option<ScSpan> {
    (span.start != 0 || span.end != 0).then_some(ScSpan {
        start: span.start,
        end: span.end,
    })
}

/// Alpha-rename bound variable references in an inlined callee expression.
///
/// Callee parameters and locals are renamed to fresh `__inl{depth}_{name}`
/// bindings so caller argument expressions retain their own runtime slot names
/// without capture or self-referential expansion (ADR-039 differential suite).
fn rename_bound_vars(expr: &KsirExpr, mapping: &BTreeMap<String, String>) -> KsirExpr {
    use KsirExpr as E;
    let rename = |name: &String| mapping.get(name).cloned().unwrap_or_else(|| name.clone());
    match expr {
        E::Int(_, _, _) | E::Bool(_, _, _) | E::Str(_, _, _) | E::Bytes(_, _, _) => expr.clone(),
        E::Var(name, ty, span) => E::Var(rename(name), ty.clone(), *span),
        E::Unary {
            op,
            expr: inner,
            ty,
            span,
        } => E::Unary {
            op: *op,
            expr: Box::new(rename_bound_vars(inner, mapping)),
            ty: ty.clone(),
            span: *span,
        },
        E::Binary {
            op,
            lhs,
            rhs,
            ty,
            span,
        } => E::Binary {
            op: *op,
            lhs: Box::new(rename_bound_vars(lhs, mapping)),
            rhs: Box::new(rename_bound_vars(rhs, mapping)),
            ty: ty.clone(),
            span: *span,
        },
        E::BitOp {
            op,
            lhs,
            rhs,
            ty,
            span,
        } => E::BitOp {
            op: *op,
            lhs: Box::new(rename_bound_vars(lhs, mapping)),
            rhs: Box::new(rename_bound_vars(rhs, mapping)),
            ty: ty.clone(),
            span: *span,
        },
        E::Hash(inner, ty, span) => E::Hash(
            Box::new(rename_bound_vars(inner, mapping)),
            ty.clone(),
            *span,
        ),
        E::CapCall {
            index,
            arg,
            ty,
            span,
        } => E::CapCall {
            index: *index,
            arg: Box::new(rename_bound_vars(arg, mapping)),
            ty: ty.clone(),
            span: *span,
        },
        E::Call {
            name,
            args,
            ty,
            span,
        } => E::Call {
            name: name.clone(),
            args: args
                .iter()
                .map(|arg| rename_bound_vars(arg, mapping))
                .collect(),
            ty: ty.clone(),
            span: *span,
        },
        E::StructPack(name, fields, ty, span) => E::StructPack(
            name.clone(),
            fields
                .iter()
                .map(|(field, value)| (field.clone(), rename_bound_vars(value, mapping)))
                .collect(),
            ty.clone(),
            *span,
        ),
        E::StructGet(inner, field, ty, span) => E::StructGet(
            Box::new(rename_bound_vars(inner, mapping)),
            field.clone(),
            ty.clone(),
            *span,
        ),
        E::EnumMake(name, variant, payload, ty, span) => E::EnumMake(
            name.clone(),
            variant.clone(),
            payload
                .as_ref()
                .map(|inner| Box::new(rename_bound_vars(inner, mapping))),
            ty.clone(),
            *span,
        ),
        E::EnumCase(inner, ty, span) => E::EnumCase(
            Box::new(rename_bound_vars(inner, mapping)),
            ty.clone(),
            *span,
        ),
        E::EnumPayload(inner, name, variant, ty, span) => E::EnumPayload(
            Box::new(rename_bound_vars(inner, mapping)),
            name.clone(),
            variant.clone(),
            ty.clone(),
            *span,
        ),
        E::TuplePack(items, ty, span) => E::TuplePack(
            items
                .iter()
                .map(|item| rename_bound_vars(item, mapping))
                .collect(),
            ty.clone(),
            *span,
        ),
        E::TupleGet(inner, index, ty, span) => E::TupleGet(
            Box::new(rename_bound_vars(inner, mapping)),
            *index,
            ty.clone(),
            *span,
        ),
        E::ArrayNew(items, ty, span) => E::ArrayNew(
            items
                .iter()
                .map(|item| rename_bound_vars(item, mapping))
                .collect(),
            ty.clone(),
            *span,
        ),
        E::ArrayGet(array, index, ty, span) => E::ArrayGet(
            Box::new(rename_bound_vars(array, mapping)),
            Box::new(rename_bound_vars(index, mapping)),
            ty.clone(),
            *span,
        ),
        E::ArraySet(array, index, value, ty, span) => E::ArraySet(
            Box::new(rename_bound_vars(array, mapping)),
            Box::new(rename_bound_vars(index, mapping)),
            Box::new(rename_bound_vars(value, mapping)),
            ty.clone(),
            *span,
        ),
        E::BytesBuiltin { op, args, ty, span } => E::BytesBuiltin {
            op: *op,
            args: args
                .iter()
                .map(|arg| rename_bound_vars(arg, mapping))
                .collect(),
            ty: ty.clone(),
            span: *span,
        },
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

impl Lowerer {
    pub(crate) fn lower_functions(&mut self) -> Result<Vec<ScFunction>, ()> {
        let ordered: Vec<KsirFunction> = self.entry_first_functions();
        let mut functions = Vec::with_capacity(ordered.len());
        for function in &ordered {
            functions.push(self.lower_function(function, &ordered)?);
        }
        Ok(functions)
    }

    fn entry_first_functions(&self) -> Vec<KsirFunction> {
        let mut ordered: Vec<KsirFunction> = self
            .ksir
            .functions
            .iter()
            .filter(|f| f.name == "main")
            .cloned()
            .collect();
        ordered.extend(
            self.ksir
                .functions
                .iter()
                .filter(|f| f.name != "main")
                .cloned(),
        );
        ordered
    }

    fn lower_function(
        &mut self,
        function: &KsirFunction,
        ordered: &[KsirFunction],
    ) -> Result<ScFunction, ()> {
        let mut params = Vec::with_capacity(function.params.len());
        for param in &function.params {
            params.push(self.lower_type(&param.ty, 1, &mut Vec::new(), Some(function.span))?);
        }
        let mut returns = Vec::with_capacity(function.returns.len().max(1));
        for ret in &function.returns {
            returns.push(self.lower_type(ret, 1, &mut Vec::new(), Some(function.span))?);
        }
        if returns.is_empty() {
            returns.push(ScType::Unit);
        }
        if function.returns.len() > 1 {
            self.reject(
                DiagnosticCode::K301,
                format!(
                    "function `{}` declares {} return values; Stage A functions return at most one",
                    function.name,
                    function.returns.len()
                ),
                Some(function.span),
            );
            return Err(());
        }

        let mut builder = BlockBuilder::new(params.clone());
        let mut env: BTreeMap<String, KsirExpr> = BTreeMap::new();
        let mut param_names: BTreeMap<String, usize> = BTreeMap::new();
        for (index, param) in function.params.iter().enumerate() {
            param_names.insert(param.name.clone(), index);
        }
        if params.len() > MAX_LOCAL_SLOTS {
            self.reject(
                DiagnosticCode::K301,
                format!(
                    "function `{}` declares {} parameters; Stage A supports at most {}",
                    function.name,
                    params.len(),
                    MAX_LOCAL_SLOTS
                ),
                Some(function.span),
            );
            return Err(());
        }
        self.codegen_ordered = Some(ordered.to_vec());
        self.codegen_params = Some(params.clone());
        self.codegen_param_names = Some(param_names.clone());
        self.codegen_local_slots = Some(BTreeMap::new());
        self.codegen_next_local = params.len();
        self.codegen_terminated = false;
        self.codegen_local_types = vec![None; MAX_LOCAL_SLOTS];
        self.codegen_return_keeps_stack = false;
        // Move the entry stack (params in declaration order) into local slots
        // 0..params.len(). Popping from the top assigns slot `index` exactly
        // its corresponding parameter, so later expressions can read any
        // parameter with `LoadLocal` without stack permutation.
        for index in (0..params.len()).rev() {
            self.emit_op(
                &mut builder,
                ScOp::StoreLocal {
                    index: u32::try_from(index).unwrap_or(u32::MAX),
                },
                Some(function.span),
            );
        }
        builder.clear_base();
        let result = self.lower_stmts(&function.body, &mut env, &mut builder, 0);
        self.codegen_terminated = false;
        if result.is_err() {
            return Err(());
        }
        if !builder.is_terminated() {
            self.reject(
                DiagnosticCode::K301,
                format!(
                    "function `{}` does not return on all paths; Stage A requires explicit returns",
                    function.name
                ),
                Some(function.span),
            );
            return Err(());
        }
        Ok(ScFunction {
            name: function.name.clone(),
            params,
            returns,
            blocks: builder.blocks,
        })
    }

    fn lower_stmts(
        &mut self,
        body: &[KsirStmt],
        env: &mut BTreeMap<String, KsirExpr>,
        builder: &mut BlockBuilder,
        depth: usize,
    ) -> Result<(), ()> {
        for stmt in body {
            if self.codegen_terminated {
                break;
            }
            self.lower_stmt(stmt, env, builder, depth)?;
        }
        Ok(())
    }

    fn lower_stmt(
        &mut self,
        stmt: &KsirStmt,
        env: &mut BTreeMap<String, KsirExpr>,
        builder: &mut BlockBuilder,
        depth: usize,
    ) -> Result<(), ()> {
        match stmt {
            KsirStmt::Let {
                name,
                ty,
                value,
                span,
            } => {
                if value.ty() != ty {
                    self.reject(
                        DiagnosticCode::K301,
                        format!(
                            "local `{}` declares {} but value has type {}",
                            name,
                            ty.display(),
                            value.ty().display()
                        ),
                        Some(*span),
                    );
                    return Err(());
                }
                // Materialise `let` into a real STORE_LOCAL slot instead of
                // expanding its defining expression at every later use. This
                // keeps nested helper calls linear in size and avoids
                // MAX_INLINE_DEPTH on long let chains; V3 checks that every
                // LOAD_LOCAL slot is initialized on all reaching paths.
                let index = self.codegen_next_local;
                if index >= MAX_LOCAL_SLOTS {
                    self.reject(
                        DiagnosticCode::K301,
                        format!(
                            "local `{name}` exceeds Stage A local slot limit ({MAX_LOCAL_SLOTS})"
                        ),
                        Some(*span),
                    );
                    return Err(());
                }
                self.codegen_next_local += 1;
                self.emit_expr(value, env, builder, depth + 1)?;
                self.emit_op(
                    builder,
                    ScOp::StoreLocal {
                        index: u32::try_from(index).unwrap_or(u32::MAX),
                    },
                    Some(*span),
                );
                if let Some(slots) = self.codegen_local_slots.as_mut() {
                    slots.insert(name.clone(), index);
                }
                Ok(())
            }
            KsirStmt::Return { value, span } => {
                let base_len = builder.stack.len();
                // An inlined CFG callee preserves the caller's incoming stack
                // underneath its own return value so the join block can carry
                // `incoming + [ret_ty]`; a top-level function drops any leftover
                // entry stack below its return value.
                let drop_base = base_len > 0 && !self.codegen_return_keeps_stack;
                if let Some(expr) = value {
                    self.emit_expr(expr, env, builder, depth + 1)?;
                    if drop_base {
                        // Drop the untouched parameter stack below the return
                        // value by packing and selecting its last element.
                        self.emit_op(
                            builder,
                            ScOp::TuplePack {
                                count: u32::try_from(base_len + 1).map_err(|_| ())?,
                            },
                            Some(*span),
                        );
                        self.emit_op(
                            builder,
                            ScOp::TupleGet {
                                index: u32::try_from(base_len).map_err(|_| ())?,
                            },
                            Some(*span),
                        );
                    }
                } else {
                    if drop_base {
                        self.emit_op(
                            builder,
                            ScOp::TuplePack {
                                count: u32::try_from(base_len).map_err(|_| ())?,
                            },
                            Some(*span),
                        );
                        self.emit_op(builder, ScOp::Pop, Some(*span));
                    }
                    let index = self.const_value(ScValue::Unit, Some(*span))?;
                    self.emit_op(builder, ScOp::Const { index }, Some(*span));
                }
                self.emit_op(builder, ScOp::Return, Some(*span));
                self.codegen_terminated = true;
                Ok(())
            }
            KsirStmt::If {
                condition,
                then_body,
                else_body,
                span,
            } => {
                let base = builder.stack.clone();
                self.emit_expr(condition, env, builder, depth + 1)?;
                // V3 CFG contract: `BranchIf` fallthrough is `block_index + 1`.
                // Create the else block immediately after the branch block and
                // defer `then`/`join` until the else body is generated, so nested
                // branches still keep their own fallthrough adjacent.
                let branch_block = builder.current;
                self.emit_op(builder, ScOp::BranchIf { target: 0 }, Some(*span));
                let branch_instr = builder.blocks[branch_block].instructions.len() - 1;
                let else_idx = builder.new_block(base.clone());
                let both_return = always_returns(then_body) && always_returns(else_body);

                builder.set_current(else_idx);
                self.codegen_terminated = false;
                let mut else_env = env.clone();
                self.lower_stmts(else_body, &mut else_env, builder, depth + 1)?;
                let mut else_jump = None;
                if !both_return && !self.codegen_terminated {
                    self.emit_op(builder, ScOp::Jump { target: 0 }, Some(*span));
                    let b = builder.current;
                    else_jump = Some((b, builder.blocks[b].instructions.len() - 1));
                }

                let then_idx = builder.new_block(base.clone());
                builder.patch_target(branch_block, branch_instr, then_idx)?;
                builder.set_current(then_idx);
                self.codegen_terminated = false;
                let mut then_env = env.clone();
                self.lower_stmts(then_body, &mut then_env, builder, depth + 1)?;
                let mut then_jump = None;
                if !both_return && !self.codegen_terminated {
                    self.emit_op(builder, ScOp::Jump { target: 0 }, Some(*span));
                    let b = builder.current;
                    then_jump = Some((b, builder.blocks[b].instructions.len() - 1));
                }
                if both_return {
                    self.codegen_terminated = true;
                    return Ok(());
                }
                let join_idx = builder.new_block(base);
                if let Some((b, i)) = else_jump {
                    builder.patch_target(b, i, join_idx)?;
                }
                if let Some((b, i)) = then_jump {
                    builder.patch_target(b, i, join_idx)?;
                }
                builder.set_current(join_idx);
                self.codegen_terminated = false;
                Ok(())
            }
        }
    }

    fn const_value(&mut self, value: ScValue, span: Option<Span>) -> Result<u32, ()> {
        let encoded = encode_value(&value, &self.types.table).map_err(|err| {
            self.reject(
                DiagnosticCode::K301,
                format!("constant cannot be canonically encoded: {err}"),
                span,
            );
        })?;
        if let Some(index) = self.constants.get(&encoded) {
            return Ok(*index);
        }
        self.constant_bytes += encoded.len();
        if self.constant_bytes > MAX_CONSTANT_BYTES {
            self.reject(
                DiagnosticCode::K301,
                format!("constant pool exceeds MAX_CONSTANT_BYTES ({MAX_CONSTANT_BYTES})"),
                span,
            );
            return Err(());
        }
        let index = u32::try_from(self.constant_pool.len()).map_err(|_| ())?;
        self.constant_pool.push(value);
        self.constants.insert(encoded, index);
        Ok(index)
    }

    fn emit_const(
        &mut self,
        value: ScValue,
        builder: &mut BlockBuilder,
        span: Option<Span>,
    ) -> Result<(), ()> {
        let index = self.const_value(value, span)?;
        self.emit_op(builder, ScOp::Const { index }, span);
        Ok(())
    }

    fn check_budget(&mut self, builder: &BlockBuilder, span: Option<Span>) -> Result<(), ()> {
        if builder.instruction_count() > MAX_INSTRUCTIONS {
            self.reject(
                DiagnosticCode::K301,
                format!("generated code exceeds MAX_INSTRUCTIONS ({MAX_INSTRUCTIONS})"),
                span,
            );
            return Err(());
        }
        Ok(())
    }

    fn resolved_type(&self, index: u32) -> Result<ScType, String> {
        match self.types.descriptor(index) {
            Some(TypeDescriptor::Struct { .. }) => Ok(ScType::Struct(index)),
            Some(TypeDescriptor::Enum { .. }) => Ok(ScType::Enum(index)),
            Some(TypeDescriptor::Alias { ty, .. }) => Ok(ty.clone()),
            None => Err(format!("invalid type index {index}")),
        }
    }

    fn type_of_const(&self, value: &ScValue) -> Result<ScType, String> {
        Ok(match value {
            ScValue::Unit => ScType::Unit,
            ScValue::Bool(_) => ScType::Bool,
            ScValue::U64(_) => ScType::U64,
            ScValue::Bytes(_) => ScType::Bytes,
            ScValue::Hash256(_) => ScType::Hash256,
            ScValue::Struct(index, _) => self.resolved_type(*index)?,
            ScValue::Enum(index, _, _) => self.resolved_type(*index)?,
            ScValue::Tuple(elems) => {
                if elems.len() > MAX_CODEGEN_FIELDS {
                    return Err("tuple constant exceeds field limit".to_string());
                }
                let mut tys = Vec::with_capacity(elems.len());
                for elem in elems {
                    tys.push(self.type_of_const(elem)?);
                }
                ScType::Tuple(tys)
            }
            ScValue::Array(elem_index, elems) => {
                if elems.len() as u64 > MAX_ARRAY_LEN {
                    return Err("array constant exceeds length limit".to_string());
                }
                ScType::Array(
                    Box::new(self.resolved_type(*elem_index)?),
                    elems.len() as u64,
                )
            }
        })
    }

    fn pop_exact(stack: &mut Vec<ScType>, expected: &ScType) -> Result<(), String> {
        match stack.pop() {
            Some(actual) if &actual == expected => Ok(()),
            Some(actual) => Err(format!("expected {expected:?}, got {actual:?}")),
            None => Err("stack underflow".to_string()),
        }
    }

    fn pop_any(stack: &mut Vec<ScType>) -> Result<ScType, String> {
        stack.pop().ok_or_else(|| "stack underflow".to_string())
    }

    /// Emit one instruction while tracking the exact static operand stack types
    /// so nested CFG calls preserve surrounding expression operands.
    fn emit_op(&mut self, builder: &mut BlockBuilder, op: ScOp, span: Option<Span>) {
        let mut stack = builder.stack.clone();
        if let Err(reason) = self.stack_effect(&op, &mut stack) {
            self.reject(
                DiagnosticCode::K301,
                format!("Stage A codegen stack error on {op:?}: {reason}"),
                span,
            );
            return;
        }
        builder.emit_raw(op, span, stack);
    }

    fn stack_effect(&mut self, op: &ScOp, stack: &mut Vec<ScType>) -> Result<(), String> {
        match op {
            ScOp::Const { index } => {
                let value = self
                    .constant_pool
                    .get(usize::try_from(*index).map_err(|_| "constant index overflow")?)
                    .ok_or_else(|| "out-of-bounds constant pool index".to_string())?;
                let ty = self.type_of_const(value)?;
                stack.push(ty);
            }
            ScOp::Pop => {
                Self::pop_any(stack)?;
            }
            ScOp::Dup => {
                let ty = Self::pop_any(stack)?;
                stack.push(ty.clone());
                stack.push(ty);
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
                Self::pop_exact(stack, &ScType::U64)?;
                Self::pop_exact(stack, &ScType::U64)?;
                stack.push(
                    if matches!(
                        op,
                        ScOp::AddU64 | ScOp::SubU64 | ScOp::MulU64 | ScOp::DivU64 | ScOp::RemU64
                    ) {
                        ScType::U64
                    } else {
                        ScType::Bool
                    },
                );
            }
            ScOp::Eq | ScOp::Ne => {
                let lhs = Self::pop_any(stack)?;
                Self::pop_exact(stack, &lhs)?;
                stack.push(ScType::Bool);
            }
            ScOp::AndBool | ScOp::OrBool => {
                Self::pop_exact(stack, &ScType::Bool)?;
                Self::pop_exact(stack, &ScType::Bool)?;
                stack.push(ScType::Bool);
            }
            ScOp::NotBool => {
                Self::pop_exact(stack, &ScType::Bool)?;
                stack.push(ScType::Bool);
            }
            ScOp::HashSha256 => {
                Self::pop_exact(stack, &ScType::Bytes)?;
                stack.push(ScType::Hash256);
            }
            ScOp::CapCall { .. } => {
                Self::pop_exact(stack, &ScType::Bytes)?;
                stack.push(ScType::Bytes);
            }
            ScOp::StructPack { type_index } => {
                match self.types.descriptor(*type_index) {
                    Some(TypeDescriptor::Struct { fields, .. }) => {
                        for (_, field_ty) in fields.iter().rev() {
                            Self::pop_exact(stack, field_ty)?;
                        }
                    }
                    _ => return Err(format!("invalid struct descriptor {type_index}")),
                }
                stack.push(ScType::Struct(*type_index));
            }
            ScOp::StructGet {
                type_index,
                field_index,
            } => {
                Self::pop_exact(stack, &ScType::Struct(*type_index))?;
                let fields = match self.types.descriptor(*type_index) {
                    Some(TypeDescriptor::Struct { fields, .. }) => fields,
                    _ => return Err(format!("invalid struct descriptor {type_index}")),
                };
                let field = fields
                    .get(usize::try_from(*field_index).map_err(|_| "field index overflow")?)
                    .ok_or_else(|| "out-of-bounds field index".to_string())?;
                stack.push(field.1.clone());
            }
            ScOp::EnumMake {
                type_index,
                variant_index,
            } => {
                let variants = match self.types.descriptor(*type_index) {
                    Some(TypeDescriptor::Enum { variants, .. }) => variants,
                    _ => return Err(format!("invalid enum descriptor {type_index}")),
                };
                let payload = variants
                    .get(usize::try_from(*variant_index).map_err(|_| "variant index overflow")?)
                    .ok_or_else(|| "out-of-bounds variant index".to_string())?
                    .1
                    .clone();
                if let Some(ty) = payload {
                    Self::pop_exact(stack, &ty)?;
                }
                stack.push(ScType::Enum(*type_index));
            }
            ScOp::EnumCase { type_index } => {
                Self::pop_exact(stack, &ScType::Enum(*type_index))?;
                stack.push(ScType::Enum(*type_index));
                stack.push(ScType::U64);
            }
            ScOp::EnumPayload {
                type_index,
                variant_index,
            } => {
                Self::pop_exact(stack, &ScType::Enum(*type_index))?;
                let variants = match self.types.descriptor(*type_index) {
                    Some(TypeDescriptor::Enum { variants, .. }) => variants,
                    _ => return Err(format!("invalid enum descriptor {type_index}")),
                };
                let payload = variants
                    .get(usize::try_from(*variant_index).map_err(|_| "variant index overflow")?)
                    .ok_or_else(|| "out-of-bounds variant index".to_string())?
                    .1
                    .as_ref()
                    .ok_or_else(|| "unit enum variant has no payload".to_string())?;
                stack.push(payload.clone());
            }
            ScOp::TuplePack { count } => {
                let n = usize::try_from(*count).map_err(|_| "tuple count overflow")?;
                if n > MAX_CODEGEN_FIELDS {
                    return Err("tuple exceeds field limit".to_string());
                }
                let mut elems = Vec::with_capacity(n);
                for _ in 0..n {
                    elems.push(Self::pop_any(stack)?);
                }
                elems.reverse();
                stack.push(ScType::Tuple(elems));
            }
            ScOp::TupleGet { index } => match Self::pop_any(stack)? {
                ScType::Tuple(elems) => {
                    let elem = elems
                        .get(usize::try_from(*index).map_err(|_| "tuple index overflow")?)
                        .ok_or_else(|| "out-of-bounds tuple index".to_string())?;
                    stack.push(elem.clone());
                }
                other => return Err(format!("expected Tuple on stack, got {other:?}")),
            },
            ScOp::ArrayNew {
                elem_type_index,
                len,
            } => {
                if *len > MAX_ARRAY_LEN {
                    return Err("array length exceeds limit".to_string());
                }
                let elem_ty = self.resolved_type(*elem_type_index)?;
                for _ in 0..*len {
                    Self::pop_exact(stack, &elem_ty)?;
                }
                stack.push(ScType::Array(Box::new(elem_ty), *len));
            }
            ScOp::ArrayGet { elem_type_index } => {
                let expected = self.resolved_type(*elem_type_index)?;
                Self::pop_exact(stack, &ScType::U64)?;
                match Self::pop_any(stack)? {
                    ScType::Array(elem, _) if *elem == expected => stack.push(expected),
                    other => return Err(format!("expected Array({expected:?}), got {other:?}")),
                }
            }
            ScOp::ArraySet { elem_type_index } => {
                let expected = self.resolved_type(*elem_type_index)?;
                Self::pop_exact(stack, &expected)?;
                Self::pop_exact(stack, &ScType::U64)?;
                match Self::pop_any(stack)? {
                    ScType::Array(elem, len) if *elem == expected => {
                        stack.push(ScType::Array(elem, len));
                    }
                    other => return Err(format!("expected Array({expected:?}), got {other:?}")),
                }
            }
            ScOp::Jump { .. } => {}
            ScOp::BranchIf { .. } => {
                Self::pop_exact(stack, &ScType::Bool)?;
            }
            ScOp::LoadLocal { index } => {
                let slot = self
                    .codegen_local_types
                    .get(usize::try_from(*index).map_err(|_| "local slot overflow")?);
                match slot.and_then(|ty| ty.clone()) {
                    Some(ty) => stack.push(ty),
                    None => return Err(format!("local slot {index} has no static type")),
                }
            }
            ScOp::StoreLocal { index } => {
                let ty = Self::pop_any(stack)?;
                let idx = usize::try_from(*index).map_err(|_| "local slot overflow")?;
                if idx >= MAX_LOCAL_SLOTS {
                    return Err("local slot exceeds limit".to_string());
                }
                if self.codegen_local_types.len() < MAX_LOCAL_SLOTS {
                    self.codegen_local_types.resize(MAX_LOCAL_SLOTS, None);
                }
                self.codegen_local_types[idx] = Some(ty);
            }
            ScOp::BitAndU64 | ScOp::BitOrU64 | ScOp::BitXorU64 | ScOp::ShlU64 | ScOp::ShrU64 => {
                Self::pop_exact(stack, &ScType::U64)?;
                Self::pop_exact(stack, &ScType::U64)?;
                stack.push(ScType::U64);
            }
            ScOp::BytesLen => {
                Self::pop_exact(stack, &ScType::Bytes)?;
                stack.push(ScType::U64);
            }
            ScOp::BytesGet => {
                Self::pop_exact(stack, &ScType::U64)?;
                Self::pop_exact(stack, &ScType::Bytes)?;
                stack.push(ScType::U64);
            }
            ScOp::BytesSlice => {
                Self::pop_exact(stack, &ScType::U64)?;
                Self::pop_exact(stack, &ScType::U64)?;
                Self::pop_exact(stack, &ScType::Bytes)?;
                stack.push(ScType::Bytes);
            }
            ScOp::BytesConcat => {
                Self::pop_exact(stack, &ScType::Bytes)?;
                Self::pop_exact(stack, &ScType::Bytes)?;
                stack.push(ScType::Bytes);
            }
            ScOp::Return => {}
        }
        Ok(())
    }

    fn emit_expr(
        &mut self,
        expr: &KsirExpr,
        env: &BTreeMap<String, KsirExpr>,
        builder: &mut BlockBuilder,
        depth: usize,
    ) -> Result<(), ()> {
        if depth > MAX_INLINE_DEPTH {
            self.reject(
                DiagnosticCode::K301,
                "Stage A expression inlining exceeds maximum recursion depth",
                Some(expr.span()),
            );
            return Err(());
        }
        self.check_budget(builder, Some(expr.span()))?;
        let span = Some(expr.span());
        match expr {
            KsirExpr::Int(value, ty, _) => {
                if *ty != Type::u64() {
                    self.reject(
                        DiagnosticCode::K301,
                        format!("integer literal has non-u64 type {}", ty.display()),
                        span,
                    );
                    return Err(());
                }
                self.emit_const(ScValue::U64(*value), builder, span)
            }
            KsirExpr::Bool(value, ty, _) => {
                if *ty != Type::bool() {
                    self.reject(
                        DiagnosticCode::K301,
                        format!("boolean literal has non-bool type {}", ty.display()),
                        span,
                    );
                    return Err(());
                }
                self.emit_const(ScValue::Bool(*value), builder, span)
            }
            KsirExpr::Bytes(bytes, ty, _) => {
                if *ty != Type::Primitive(PrimitiveType::Bytes) {
                    self.reject(
                        DiagnosticCode::K301,
                        format!("byte literal has unsupported type {}", ty.display()),
                        span,
                    );
                    return Err(());
                }
                self.emit_const(ScValue::Bytes(bytes.clone()), builder, span)
            }
            KsirExpr::Str(_, _, _) => {
                self.reject(
                    DiagnosticCode::K301,
                    "UTF-8 string values are not executable in Stage A",
                    span,
                );
                Err(())
            }
            KsirExpr::Var(name, ty, _) => {
                // Inlined callee environments bind parameters to the caller's
                // already-substituted argument expressions. When such an
                // argument is a plain `Var` (a caller parameter), expanding it
                // through the callee env can self-reference or cycle (e.g.
                // `add(a, b)` followed by `add(b, a)`), hitting
                // MAX_INLINE_DEPTH. Resolve the alias to the caller's runtime
                // argument slot instead while preserving any permutation.
                let slot_name = match env.get(name).cloned() {
                    Some(KsirExpr::Var(alias, def_ty, _)) => {
                        if &def_ty != ty {
                            self.reject(
                                DiagnosticCode::K301,
                                format!("local `{name}` type differs from its defining expression"),
                                span,
                            );
                            return Err(());
                        }
                        alias
                    }
                    Some(definition) => {
                        if definition.ty() != ty {
                            self.reject(
                                DiagnosticCode::K301,
                                format!("local `{name}` type differs from its defining expression"),
                                span,
                            );
                            return Err(());
                        }
                        return self.emit_expr(&definition, env, builder, depth + 1);
                    }
                    None => name.clone(),
                };
                let slot_index = self
                    .codegen_local_slots
                    .as_ref()
                    .and_then(|slots| slots.get(&slot_name).copied())
                    .or_else(|| {
                        self.codegen_param_names
                            .as_ref()
                            .and_then(|names| names.get(&slot_name).copied())
                    });
                if let Some(index) = slot_index {
                    if index >= MAX_LOCAL_SLOTS {
                        self.reject(
                            DiagnosticCode::K301,
                            format!("runtime local `{name}` exceeds local slot limit"),
                            span,
                        );
                        return Err(());
                    }
                    self.emit_op(
                        builder,
                        ScOp::LoadLocal {
                            index: u32::try_from(index).unwrap_or(u32::MAX),
                        },
                        span,
                    );
                    return Ok(());
                }
                self.reject(
                    DiagnosticCode::K301,
                    format!("undefined local `{name}` in Stage A lowering"),
                    span,
                );
                Err(())
            }
            KsirExpr::Unary { op, expr, .. } => {
                self.emit_expr(expr, env, builder, depth + 1)?;
                match op {
                    KsirUnaryOp::Not => self.emit_op(builder, ScOp::NotBool, span),
                }
                Ok(())
            }
            KsirExpr::Binary { op, lhs, rhs, .. } => match op {
                KsirBinaryOp::And | KsirBinaryOp::Or => {
                    self.emit_short_circuit(*op, lhs, rhs, env, builder, depth)
                }
                _ => {
                    self.emit_expr(lhs, env, builder, depth + 1)?;
                    self.emit_expr(rhs, env, builder, depth + 1)?;
                    let sc_op = match op {
                        KsirBinaryOp::Add => ScOp::AddU64,
                        KsirBinaryOp::Sub => ScOp::SubU64,
                        KsirBinaryOp::Mul => ScOp::MulU64,
                        KsirBinaryOp::Div => ScOp::DivU64,
                        KsirBinaryOp::Rem => ScOp::RemU64,
                        KsirBinaryOp::Eq => ScOp::Eq,
                        KsirBinaryOp::Ne => ScOp::Ne,
                        KsirBinaryOp::Lt => ScOp::LtU64,
                        KsirBinaryOp::Le => ScOp::LeU64,
                        KsirBinaryOp::Ge => ScOp::GeU64,
                        KsirBinaryOp::And | KsirBinaryOp::Or => unreachable!(),
                    };
                    self.emit_op(builder, sc_op, span);
                    Ok(())
                }
            },
            KsirExpr::Hash(inner, _, _) => {
                self.emit_expr(inner, env, builder, depth + 1)?;
                self.emit_op(builder, ScOp::HashSha256, span);
                Ok(())
            }
            KsirExpr::CapCall { index, arg, .. } => {
                self.emit_expr(arg, env, builder, depth + 1)?;
                self.emit_op(builder, ScOp::CapCall { index: *index }, span);
                Ok(())
            }
            KsirExpr::Call {
                name, args, span, ..
            } => self.emit_call(name, args, env, builder, depth, Some(*span)),
            KsirExpr::StructPack(type_name, fields, ty, _) => {
                let ScType::Struct(type_index) = self.lower_type(ty, 1, &mut Vec::new(), span)?
                else {
                    self.reject(
                        DiagnosticCode::K301,
                        format!("struct pack `{type_name}` has no Stage A struct descriptor"),
                        span,
                    );
                    return Err(());
                };
                let descriptors = match self.types.descriptor(type_index) {
                    Some(TypeDescriptor::Struct { fields, .. }) => fields.clone(),
                    _ => {
                        self.reject(
                            DiagnosticCode::K301,
                            format!("invalid struct descriptor for `{type_name}`"),
                            span,
                        );
                        return Err(());
                    }
                };
                for (field_name, _) in &descriptors {
                    let Some((_, value)) = fields.iter().find(|(name, _)| name == field_name)
                    else {
                        self.reject(
                            DiagnosticCode::K301,
                            format!("missing field `{field_name}` in struct pack `{type_name}`"),
                            span,
                        );
                        return Err(());
                    };
                    self.emit_expr(value, env, builder, depth + 1)?;
                }
                self.emit_op(builder, ScOp::StructPack { type_index }, span);
                Ok(())
            }
            KsirExpr::StructGet(inner, field, _, _) => {
                let ScType::Struct(type_index) =
                    self.lower_type(inner.ty(), 1, &mut Vec::new(), span)?
                else {
                    self.reject(
                        DiagnosticCode::K301,
                        "struct projection requires a Stage A struct type",
                        span,
                    );
                    return Err(());
                };
                let field_index = match self.types.descriptor(type_index) {
                    Some(TypeDescriptor::Struct { fields, .. }) => {
                        fields.iter().position(|(name, _)| name == field)
                    }
                    _ => None,
                };
                let Some(field_index) = field_index else {
                    self.reject(
                        DiagnosticCode::K301,
                        format!("unknown struct field `{field}`"),
                        span,
                    );
                    return Err(());
                };
                self.emit_expr(inner, env, builder, depth + 1)?;
                self.emit_op(
                    builder,
                    ScOp::StructGet {
                        type_index,
                        field_index: u32::try_from(field_index).map_err(|_| ())?,
                    },
                    span,
                );
                Ok(())
            }
            KsirExpr::EnumMake(enum_name, variant, payload, ty, _) => {
                let ScType::Enum(type_index) = self.lower_type(ty, 1, &mut Vec::new(), span)?
                else {
                    self.reject(
                        DiagnosticCode::K301,
                        format!("enum construction `{enum_name}` has no Stage A enum descriptor"),
                        span,
                    );
                    return Err(());
                };
                let variant_index = match self.types.descriptor(type_index) {
                    Some(TypeDescriptor::Enum { variants, .. }) => {
                        variants.iter().position(|(name, _)| name == variant)
                    }
                    _ => None,
                };
                let Some(variant_index) = variant_index else {
                    self.reject(
                        DiagnosticCode::K301,
                        format!("unknown variant `{enum_name}::{variant}`"),
                        span,
                    );
                    return Err(());
                };
                if let Some(payload) = payload {
                    self.emit_expr(payload, env, builder, depth + 1)?;
                }
                self.emit_op(
                    builder,
                    ScOp::EnumMake {
                        type_index,
                        variant_index: u32::try_from(variant_index).map_err(|_| ())?,
                    },
                    span,
                );
                Ok(())
            }
            KsirExpr::EnumCase(inner, _, _) => {
                let ScType::Enum(type_index) =
                    self.lower_type(inner.ty(), 1, &mut Vec::new(), span)?
                else {
                    self.reject(
                        DiagnosticCode::K301,
                        "`case_of` requires a Stage A enum",
                        span,
                    );
                    return Err(());
                };
                self.emit_expr(inner, env, builder, depth + 1)?;
                self.emit_op(builder, ScOp::EnumCase { type_index }, span);
                // EnumCase leaves [enum, u64]; select the u64 without stack
                // permutation by packing and projecting.
                self.emit_op(builder, ScOp::TuplePack { count: 2 }, span);
                self.emit_op(builder, ScOp::TupleGet { index: 1 }, span);
                Ok(())
            }
            KsirExpr::EnumPayload(inner, enum_name, variant, _, _) => {
                let ScType::Enum(type_index) =
                    self.lower_type(inner.ty(), 1, &mut Vec::new(), span)?
                else {
                    self.reject(
                        DiagnosticCode::K301,
                        "`payload_of` requires a Stage A enum",
                        span,
                    );
                    return Err(());
                };
                let variant_index = match self.types.descriptor(type_index) {
                    Some(TypeDescriptor::Enum { variants, .. }) => {
                        variants.iter().position(|(name, _)| name == variant)
                    }
                    _ => None,
                };
                let Some(variant_index) = variant_index else {
                    self.reject(
                        DiagnosticCode::K301,
                        format!("unknown variant `{enum_name}::{variant}` in `payload_of`"),
                        span,
                    );
                    return Err(());
                };
                self.emit_expr(inner, env, builder, depth + 1)?;
                self.emit_op(
                    builder,
                    ScOp::EnumPayload {
                        type_index,
                        variant_index: u32::try_from(variant_index).map_err(|_| ())?,
                    },
                    span,
                );
                Ok(())
            }
            KsirExpr::TuplePack(items, _, _) => {
                for item in items {
                    self.emit_expr(item, env, builder, depth + 1)?;
                }
                self.emit_op(
                    builder,
                    ScOp::TuplePack {
                        count: u32::try_from(items.len()).map_err(|_| ())?,
                    },
                    span,
                );
                Ok(())
            }
            KsirExpr::TupleGet(inner, index, _, _) => {
                self.emit_expr(inner, env, builder, depth + 1)?;
                self.emit_op(builder, ScOp::TupleGet { index: *index }, span);
                Ok(())
            }
            KsirExpr::ArrayNew(items, ty, _) => {
                let Type::Array(elem_ty, len) = ty else {
                    self.reject(
                        DiagnosticCode::K301,
                        "array construction requires a fixed-size array type",
                        span,
                    );
                    return Err(());
                };
                let ScType::Array(elem_sc, sc_len) =
                    self.lower_type(ty, 1, &mut Vec::new(), span)?
                else {
                    self.reject(
                        DiagnosticCode::K301,
                        "array construction has no Stage A array type",
                        span,
                    );
                    return Err(());
                };
                if sc_len as usize != items.len() || *len != items.len() {
                    self.reject(
                        DiagnosticCode::K301,
                        format!(
                            "array literal has {} elements but declared length is {len}",
                            items.len()
                        ),
                        span,
                    );
                    return Err(());
                }
                let elem_type_index = self.types.ensure_alias(&elem_sc, &elem_ty.display())?;
                for item in items {
                    self.emit_expr(item, env, builder, depth + 1)?;
                }
                self.emit_op(
                    builder,
                    ScOp::ArrayNew {
                        elem_type_index,
                        len: sc_len,
                    },
                    span,
                );
                Ok(())
            }
            KsirExpr::ArrayGet(array, index, _, _) => {
                let elem_type_index = self.array_elem_alias(array.ty(), span)?;
                self.emit_expr(array, env, builder, depth + 1)?;
                self.emit_expr(index, env, builder, depth + 1)?;
                self.emit_op(builder, ScOp::ArrayGet { elem_type_index }, span);
                Ok(())
            }
            KsirExpr::ArraySet(array, index, value, _, _) => {
                let elem_type_index = self.array_elem_alias(array.ty(), span)?;
                self.emit_expr(array, env, builder, depth + 1)?;
                self.emit_expr(index, env, builder, depth + 1)?;
                self.emit_expr(value, env, builder, depth + 1)?;
                self.emit_op(builder, ScOp::ArraySet { elem_type_index }, span);
                Ok(())
            }
            KsirExpr::BitOp { op, lhs, rhs, .. } => {
                let sc_op = match op {
                    KsirBitOp::And => ScOp::BitAndU64,
                    KsirBitOp::Or => ScOp::BitOrU64,
                    KsirBitOp::Xor => ScOp::BitXorU64,
                    KsirBitOp::Shl => ScOp::ShlU64,
                    KsirBitOp::Shr => ScOp::ShrU64,
                };
                self.emit_expr(lhs, env, builder, depth + 1)?;
                self.emit_expr(rhs, env, builder, depth + 1)?;
                self.emit_op(builder, sc_op, span);
                Ok(())
            }
            KsirExpr::BytesBuiltin { op, args, .. } => {
                let sc_op = match op {
                    KsirBytesBuiltin::Len => ScOp::BytesLen,
                    KsirBytesBuiltin::Get => ScOp::BytesGet,
                    KsirBytesBuiltin::Slice => ScOp::BytesSlice,
                    KsirBytesBuiltin::Concat => ScOp::BytesConcat,
                };
                for arg in args {
                    self.emit_expr(arg, env, builder, depth + 1)?;
                }
                self.emit_op(builder, sc_op, span);
                Ok(())
            }
        }
    }

    fn array_elem_alias(&mut self, ty: &Type, span: Option<Span>) -> Result<u32, ()> {
        let Type::Array(elem_ty, _) = ty else {
            self.reject(
                DiagnosticCode::K301,
                "array operation requires a fixed-size array type",
                span,
            );
            return Err(());
        };
        let elem_sc = self.lower_type(elem_ty, 1, &mut Vec::new(), span)?;
        self.types.ensure_alias(&elem_sc, &elem_ty.display())
    }

    /// Emit short-circuit `&&` / `||` using `BranchIf`, `Jump` and matching
    /// block `input_types`.
    fn emit_short_circuit(
        &mut self,
        op: KsirBinaryOp,
        lhs: &KsirExpr,
        rhs: &KsirExpr,
        env: &BTreeMap<String, KsirExpr>,
        builder: &mut BlockBuilder,
        depth: usize,
    ) -> Result<(), ()> {
        let span = Some(lhs.span());
        let mut input_with_bool = builder.stack.clone();
        input_with_bool.push(ScType::Bool);
        self.emit_expr(lhs, env, builder, depth + 1)?;
        // V3 CFG contract: `BranchIf` fallthrough is `block_index + 1`, so the
        // fallthrough block is created immediately after the branch and nested
        // short-circuit blocks are appended only after it is emitted.
        let branch_block = builder.current;
        self.emit_op(builder, ScOp::Dup, span);
        self.emit_op(builder, ScOp::BranchIf { target: 0 }, span);
        let branch_instr = builder.blocks[branch_block].instructions.len() - 1;
        let fallthrough = builder.new_block(input_with_bool.clone());

        // `false` lhs path (fallthrough).
        builder.set_current(fallthrough);
        self.emit_op(builder, ScOp::Pop, span);
        if op == KsirBinaryOp::And {
            self.emit_const(ScValue::Bool(false), builder, Some(rhs.span()))?;
        } else {
            self.emit_expr(rhs, env, builder, depth + 1)?;
        }
        self.emit_op(builder, ScOp::Jump { target: 0 }, Some(rhs.span()));
        let fallthrough_jump_block = builder.current;

        // `true` lhs path (branch target).
        let rhs_block = builder.new_block(input_with_bool.clone());
        builder.patch_target(branch_block, branch_instr, rhs_block)?;
        builder.set_current(rhs_block);
        self.emit_op(builder, ScOp::Pop, span);
        if op == KsirBinaryOp::Or {
            self.emit_const(ScValue::Bool(true), builder, Some(rhs.span()))?;
        } else {
            self.emit_expr(rhs, env, builder, depth + 1)?;
        }
        self.emit_op(builder, ScOp::Jump { target: 0 }, Some(rhs.span()));
        let rhs_jump_block = builder.current;
        let rhs_jump_instr = builder.blocks[rhs_jump_block].instructions.len() - 1;

        let join = builder.new_block(input_with_bool);
        let fallthrough_jump_instr = builder.blocks[fallthrough_jump_block].instructions.len() - 1;
        builder.patch_target(fallthrough_jump_block, fallthrough_jump_instr, join)?;
        builder.patch_target(rhs_jump_block, rhs_jump_instr, join)?;
        builder.set_current(join);
        Ok(())
    }

    /// `ScOp` has no call instruction; inline pure single-return callees by
    /// expression substitution and dispatch callees with `if` control flow to
    /// [`Self::emit_cfg_call`].
    fn emit_call(
        &mut self,
        name: &str,
        args: &[KsirExpr],
        env: &BTreeMap<String, KsirExpr>,
        builder: &mut BlockBuilder,
        depth: usize,
        span: Option<Span>,
    ) -> Result<(), ()> {
        let callee = self
            .codegen_ordered
            .as_ref()
            .and_then(|ordered| ordered.iter().find(|f| f.name == name))
            .cloned();
        let Some(callee) = callee else {
            self.reject(
                DiagnosticCode::K301,
                format!("call target `{name}` is not declared in the module"),
                span,
            );
            return Err(());
        };
        if callee.params.len() != args.len() {
            self.reject(
                DiagnosticCode::K301,
                format!(
                    "call to `{name}` expects {} arguments, got {}",
                    callee.params.len(),
                    args.len()
                ),
                span,
            );
            return Err(());
        }
        if callee
            .body
            .iter()
            .any(|stmt| matches!(stmt, KsirStmt::If { .. }))
        {
            return self.emit_cfg_call(&callee, args, env, builder, depth, span);
        }
        let mut mapping: BTreeMap<String, String> = BTreeMap::new();
        for param in &callee.params {
            mapping.insert(param.name.clone(), format!("__inl{depth}_{}", param.name));
        }
        let mut callee_env: BTreeMap<String, KsirExpr> = BTreeMap::new();
        for (param, arg) in callee.params.iter().zip(args.iter()) {
            let resolved = self.resolve_vars(arg, env, 0)?;
            let bound = mapping
                .get(&param.name)
                .cloned()
                .unwrap_or_else(|| param.name.clone());
            callee_env.insert(bound, resolved);
        }
        let mut let_bindings: Vec<(String, KsirExpr)> = Vec::new();
        for stmt in &callee.body {
            match stmt {
                KsirStmt::Let { name, value, .. } => {
                    let bound = format!("__inl{depth}_{name}");
                    mapping.insert(name.clone(), bound.clone());
                    let_bindings.push((bound, rename_bound_vars(value, &mapping)))
                }
                KsirStmt::Return {
                    value: Some(value), ..
                } => {
                    for (local, expr) in &let_bindings {
                        callee_env.insert(local.clone(), expr.clone());
                    }
                    let renamed = rename_bound_vars(value, &mapping);
                    return self.emit_expr(&renamed, &callee_env, builder, depth + 1);
                }
                _ => {
                    self.reject(
                        DiagnosticCode::K301,
                        format!(
                            "call to `{name}` contains control flow that cannot be inlined into Stage A ScOp"
                        ),
                        span,
                    );
                    return Err(());
                }
            }
        }
        self.reject(
            DiagnosticCode::K301,
            format!("callee `{name}` has no return expression"),
            span,
        );
        Err(())
    }

    /// Inline a callee with control flow by splicing its basic-block CFG into
    /// the caller's block list.
    ///
    /// Callee parameters and `let` bindings live in fresh local slots allocated
    /// from the caller's `codegen_next_local`, so caller and callee names can
    /// collide without capture. Blocks are spliced contiguously so the V3
    /// `BranchIf` fallthrough contract (`block_index + 1`) stays intact, and all
    /// callee `Return` instructions jump to a single typed join block.
    fn emit_cfg_call(
        &mut self,
        callee: &KsirFunction,
        args: &[KsirExpr],
        env: &BTreeMap<String, KsirExpr>,
        builder: &mut BlockBuilder,
        depth: usize,
        span: Option<Span>,
    ) -> Result<(), ()> {
        if self
            .codegen_call_stack
            .iter()
            .any(|name| name == &callee.name)
        {
            self.reject(
                DiagnosticCode::K301,
                format!(
                    "recursive call to `{}` cannot be inlined into Stage A",
                    callee.name
                ),
                span,
            );
            return Err(());
        }
        // The operand stack already held at the call site must be preserved
        // underneath the call's result: every spliced block declares it as
        // `input_types`, and each callee `Return` jumps to a join expecting
        // `incoming + [ret_ty]`.
        let incoming = builder.stack.clone();
        if callee.returns.len() > 1 {
            self.reject(
                DiagnosticCode::K301,
                format!(
                    "function `{}` declares {} return values; Stage A functions return at most one",
                    callee.name,
                    callee.returns.len()
                ),
                span,
            );
            return Err(());
        }
        let ret_ty = match callee.returns.first() {
            Some(ty) => self.lower_type(ty, 1, &mut Vec::new(), span)?,
            None => ScType::Unit,
        };
        // Evaluate arguments before reserving this call's parameter slots: a
        // nested `emit_cfg_call` inside an argument allocates from
        // `codegen_next_local`, so reserving `slot_base` up front would alias
        // the nested callee's locals and fail V3 with conflicting static slot
        // types (e.g. Bool vs U64).
        let mut arg_slots = Vec::with_capacity(args.len());
        for (index, (param, arg)) in callee.params.iter().zip(args.iter()).enumerate() {
            if *arg.ty() != param.ty {
                self.reject(
                    DiagnosticCode::K301,
                    format!(
                        "call to `{}` argument {} declares {} but value has {}",
                        callee.name,
                        index,
                        param.ty.display(),
                        arg.ty().display()
                    ),
                    span,
                );
                return Err(());
            }
            self.emit_expr(arg, env, builder, depth + 1)?;
            let slot = self.codegen_next_local;
            if slot >= MAX_LOCAL_SLOTS {
                self.reject(
                    DiagnosticCode::K301,
                    format!(
                        "inlined call to `{}` exceeds Stage A local slot limit ({MAX_LOCAL_SLOTS})",
                        callee.name
                    ),
                    span,
                );
                return Err(());
            }
            self.codegen_next_local += 1;
            arg_slots.push(slot);
        }
        for &slot in arg_slots.iter().rev() {
            self.emit_op(
                builder,
                ScOp::StoreLocal {
                    index: u32::try_from(slot).map_err(|_| ())?,
                },
                span,
            );
        }

        let mut param_names = BTreeMap::new();
        for (param, slot) in callee.params.iter().zip(arg_slots.iter()) {
            param_names.insert(param.name.clone(), *slot);
        }
        let saved_param_names = self.codegen_param_names.replace(param_names);
        let saved_local_slots = self.codegen_local_slots.replace(BTreeMap::new());
        let saved_terminated = self.codegen_terminated;
        let saved_return_keeps_stack = self.codegen_return_keeps_stack;
        self.codegen_terminated = false;
        self.codegen_return_keeps_stack = true;
        self.codegen_call_stack.push(callee.name.clone());

        let mut callee_builder = BlockBuilder::new(incoming.clone());
        let result = self.lower_stmts(
            &callee.body,
            &mut BTreeMap::new(),
            &mut callee_builder,
            depth + 1,
        );

        // V3 assigns one static type per local slot across the whole function.
        // Keep the callee's allocated range reserved in the caller so two
        // inlined calls with different parameter or `let` types never alias
        // the same slot (which would fail V3 with a conflicting local type).
        let callee_local_end = self.codegen_next_local;
        self.codegen_param_names = saved_param_names;
        self.codegen_local_slots = saved_local_slots;
        self.codegen_next_local = callee_local_end;
        self.codegen_terminated = saved_terminated;
        self.codegen_return_keeps_stack = saved_return_keeps_stack;
        self.codegen_call_stack.pop();
        result?;
        if !callee_builder.is_terminated() {
            self.reject(
                DiagnosticCode::K301,
                format!(
                    "function `{}` does not return on all paths; Stage A requires explicit returns",
                    callee.name
                ),
                span,
            );
            return Err(());
        }
        let callee_blocks = callee_builder.blocks;
        if callee_blocks.is_empty()
            || matches!(
                callee_blocks
                    .last()
                    .and_then(|block| block.instructions.last())
                    .map(|instr| &instr.op),
                Some(ScOp::BranchIf { .. })
            )
        {
            self.reject(
                DiagnosticCode::K301,
                format!("callee `{}` produces a malformed Stage A CFG", callee.name),
                span,
            );
            return Err(());
        }
        let start = builder.blocks.len();
        let count = callee_blocks.len();
        if start
            .checked_add(count)
            .and_then(|end| end.checked_add(1))
            .is_none_or(|end| end > MAX_BLOCKS)
        {
            self.reject(
                DiagnosticCode::K301,
                format!("inlined Stage A CFG exceeds MAX_BLOCKS ({MAX_BLOCKS})"),
                span,
            );
            return Err(());
        }
        self.emit_op(
            builder,
            ScOp::Jump {
                target: u32::try_from(start).map_err(|_| ())?,
            },
            span,
        );
        let join = start + count;
        for block in callee_blocks {
            let mut block = block;
            for instr in &mut block.instructions {
                match instr.op {
                    ScOp::Jump { ref mut target } | ScOp::BranchIf { ref mut target } => {
                        *target = target
                            .checked_add(u32::try_from(start).map_err(|_| ())?)
                            .ok_or(())?;
                    }
                    ScOp::Return => {
                        instr.op = ScOp::Jump {
                            target: u32::try_from(join).map_err(|_| ())?,
                        };
                    }
                    _ => {}
                }
            }
            builder.blocks.push(block);
        }
        let mut join_input = incoming;
        join_input.push(ret_ty);
        builder.new_block(join_input);
        builder.set_current(join);
        self.codegen_terminated = false;
        self.check_budget(builder, span)
    }

    /// Substitute caller-local `Var` references with their defining expressions
    /// before entering a callee's scope.
    fn resolve_vars(
        &mut self,
        expr: &KsirExpr,
        env: &BTreeMap<String, KsirExpr>,
        depth: usize,
    ) -> Result<KsirExpr, ()> {
        if depth > MAX_INLINE_DEPTH {
            self.reject(
                DiagnosticCode::K301,
                "variable substitution exceeds maximum recursion depth",
                Some(expr.span()),
            );
            return Err(());
        }
        use KsirExpr as E;
        Ok(match expr {
            E::Var(name, ty, span) => {
                // Caller runtime parameter slots must never be substituted from
                // a callee environment: when a callee parameter shares the name
                // with a caller parameter and is bound to a caller-local
                // expression referencing that parameter, substitution would
                // capture itself and recurse until MAX_INLINE_DEPTH.
                let is_runtime_slot = self
                    .codegen_param_names
                    .as_ref()
                    .is_some_and(|names| names.contains_key(name))
                    || self
                        .codegen_local_slots
                        .as_ref()
                        .is_some_and(|slots| slots.contains_key(name));
                if is_runtime_slot {
                    return Ok(E::Var(name.clone(), ty.clone(), *span));
                }
                // Match `emit_expr`: a pure `Var` alias points at the caller's
                // runtime slot. Recursing into it would self-reference when a
                // callee parameter is bound to a caller parameter of the same
                // name (e.g. `turn_dir(dir, turn)`), hitting MAX_INLINE_DEPTH.
                match env.get(name) {
                    Some(E::Var(alias, def_ty, _)) => E::Var(alias.clone(), def_ty.clone(), *span),
                    Some(definition) => self.resolve_vars(definition, env, depth + 1)?,
                    None => E::Var(name.clone(), ty.clone(), *span),
                }
            }
            E::Int(_, _, _) | E::Bool(_, _, _) | E::Str(_, _, _) | E::Bytes(_, _, _) => {
                expr.clone()
            }
            E::Unary {
                op,
                expr: inner,
                ty,
                span,
            } => E::Unary {
                op: *op,
                expr: Box::new(self.resolve_vars(inner, env, depth)?),
                ty: ty.clone(),
                span: *span,
            },
            E::Binary {
                op,
                lhs,
                rhs,
                ty,
                span,
            } => E::Binary {
                op: *op,
                lhs: Box::new(self.resolve_vars(lhs, env, depth)?),
                rhs: Box::new(self.resolve_vars(rhs, env, depth)?),
                ty: ty.clone(),
                span: *span,
            },
            E::Hash(inner, ty, span) => E::Hash(
                Box::new(self.resolve_vars(inner, env, depth)?),
                ty.clone(),
                *span,
            ),
            E::CapCall {
                index,
                arg,
                ty,
                span,
            } => E::CapCall {
                index: *index,
                arg: Box::new(self.resolve_vars(arg, env, depth)?),
                ty: ty.clone(),
                span: *span,
            },
            E::Call {
                name,
                args,
                ty,
                span,
            } => E::Call {
                name: name.clone(),
                args: args
                    .iter()
                    .map(|arg| self.resolve_vars(arg, env, depth))
                    .collect::<Result<Vec<_>, ()>>()?,
                ty: ty.clone(),
                span: *span,
            },
            E::StructPack(name, fields, ty, span) => E::StructPack(
                name.clone(),
                fields
                    .iter()
                    .map(|(field, value)| {
                        Ok((field.clone(), self.resolve_vars(value, env, depth)?))
                    })
                    .collect::<Result<Vec<_>, ()>>()?,
                ty.clone(),
                *span,
            ),
            E::StructGet(inner, field, ty, span) => E::StructGet(
                Box::new(self.resolve_vars(inner, env, depth)?),
                field.clone(),
                ty.clone(),
                *span,
            ),
            E::EnumMake(name, variant, payload, ty, span) => E::EnumMake(
                name.clone(),
                variant.clone(),
                payload
                    .as_ref()
                    .map(|p| self.resolve_vars(p, env, depth).map(Box::new))
                    .transpose()?,
                ty.clone(),
                *span,
            ),
            E::EnumCase(inner, ty, span) => E::EnumCase(
                Box::new(self.resolve_vars(inner, env, depth)?),
                ty.clone(),
                *span,
            ),
            E::EnumPayload(inner, name, variant, ty, span) => E::EnumPayload(
                Box::new(self.resolve_vars(inner, env, depth)?),
                name.clone(),
                variant.clone(),
                ty.clone(),
                *span,
            ),
            E::TuplePack(items, ty, span) => E::TuplePack(
                items
                    .iter()
                    .map(|item| self.resolve_vars(item, env, depth))
                    .collect::<Result<Vec<_>, ()>>()?,
                ty.clone(),
                *span,
            ),
            E::TupleGet(inner, index, ty, span) => E::TupleGet(
                Box::new(self.resolve_vars(inner, env, depth)?),
                *index,
                ty.clone(),
                *span,
            ),
            E::ArrayNew(items, ty, span) => E::ArrayNew(
                items
                    .iter()
                    .map(|item| self.resolve_vars(item, env, depth))
                    .collect::<Result<Vec<_>, ()>>()?,
                ty.clone(),
                *span,
            ),
            E::ArrayGet(items, index, ty, span) => E::ArrayGet(
                Box::new(self.resolve_vars(items, env, depth)?),
                Box::new(self.resolve_vars(index, env, depth)?),
                ty.clone(),
                *span,
            ),
            E::ArraySet(items, index, value, ty, span) => E::ArraySet(
                Box::new(self.resolve_vars(items, env, depth)?),
                Box::new(self.resolve_vars(index, env, depth)?),
                Box::new(self.resolve_vars(value, env, depth)?),
                ty.clone(),
                *span,
            ),
            E::BitOp {
                op,
                lhs,
                rhs,
                ty,
                span,
            } => E::BitOp {
                op: *op,
                lhs: Box::new(self.resolve_vars(lhs, env, depth)?),
                rhs: Box::new(self.resolve_vars(rhs, env, depth)?),
                ty: ty.clone(),
                span: *span,
            },
            E::BytesBuiltin { op, args, ty, span } => E::BytesBuiltin {
                op: *op,
                args: args
                    .iter()
                    .map(|arg| self.resolve_vars(arg, env, depth))
                    .collect::<Result<Vec<_>, ()>>()?,
                ty: ty.clone(),
                span: *span,
            },
        })
    }
}
