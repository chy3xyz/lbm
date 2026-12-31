//! Stack-based `ScBlock` code generation from KSIR functions and expressions.

use std::collections::BTreeMap;

use knot_diagnostics::{DiagnosticCode, Span};
use knot_ksir::{KsirBinaryOp, KsirExpr, KsirFunction, KsirStmt, KsirUnaryOp};
use knot_types::{PrimitiveType, Type};
use lbm_sc_core::{
    MAX_CONSTANT_BYTES, MAX_INSTRUCTIONS, MAX_LOCAL_SLOTS, ScBlock, ScFunction, ScInstr, ScOp,
    ScSpan, ScType, ScValue, TypeDescriptor, encode_value,
};

use crate::Lowerer;

const MAX_INLINE_DEPTH: usize = 64;

/// Function-local CFG builder. `Jump`/`BranchIf` targets are block indices.
struct BlockBuilder {
    blocks: Vec<ScBlock>,
    current: usize,
    base_stack: Vec<ScType>,
}

impl BlockBuilder {
    fn new(params: Vec<ScType>) -> Self {
        Self {
            blocks: vec![ScBlock {
                input_types: params.clone(),
                instructions: Vec::new(),
            }],
            current: 0,
            base_stack: params,
        }
    }

    fn emit(&mut self, op: ScOp, span: Option<Span>) {
        self.blocks[self.current].instructions.push(ScInstr {
            op,
            span: span.and_then(sc_span),
        });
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
        self.base_stack.clear();
    }

    fn set_current(&mut self, index: usize) {
        self.current = index;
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
        self.codegen_terminated = false;
        // Move the entry stack (params in declaration order) into local slots
        // 0..params.len(). Popping from the top assigns slot `index` exactly
        // its corresponding parameter, so later expressions can read any
        // parameter with `LoadLocal` without stack permutation.
        for index in (0..params.len()).rev() {
            builder.emit(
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
                self.emit_expr(value, env, builder, depth + 1)?;
                builder.emit(ScOp::Pop, Some(*span));
                env.insert(name.clone(), value.clone());
                Ok(())
            }
            KsirStmt::Return { value, span } => {
                let base_len = builder.base_stack.len();
                if let Some(expr) = value {
                    self.emit_expr(expr, env, builder, depth + 1)?;
                    if base_len > 0 {
                        // Drop the untouched parameter stack below the return
                        // value by packing and selecting its last element.
                        builder.emit(
                            ScOp::TuplePack {
                                count: u32::try_from(base_len + 1).map_err(|_| ())?,
                            },
                            Some(*span),
                        );
                        builder.emit(
                            ScOp::TupleGet {
                                index: u32::try_from(base_len).map_err(|_| ())?,
                            },
                            Some(*span),
                        );
                    }
                } else {
                    if base_len > 0 {
                        builder.emit(
                            ScOp::TuplePack {
                                count: u32::try_from(base_len).map_err(|_| ())?,
                            },
                            Some(*span),
                        );
                        builder.emit(ScOp::Pop, Some(*span));
                    }
                    let index = self.const_value(ScValue::Unit, Some(*span))?;
                    builder.emit(ScOp::Const { index }, Some(*span));
                }
                builder.emit(ScOp::Return, Some(*span));
                self.codegen_terminated = true;
                Ok(())
            }
            KsirStmt::If {
                condition,
                then_body,
                else_body,
                span,
            } => {
                self.emit_expr(condition, env, builder, depth + 1)?;
                let base = builder.base_stack.clone();
                let mut with_bool = base.clone();
                with_bool.push(ScType::Bool);

                // Fallthrough of BranchIf must be `current + 1`.
                let else_idx = builder.new_block(base.clone());
                let then_idx = builder.new_block(base.clone());
                let both_return = always_returns(then_body) && always_returns(else_body);
                let join_idx = if both_return {
                    None
                } else {
                    Some(builder.new_block(base.clone()))
                };
                builder.emit(
                    ScOp::BranchIf {
                        target: u32::try_from(then_idx).map_err(|_| ())?,
                    },
                    Some(*span),
                );

                builder.set_current(else_idx);
                self.codegen_terminated = false;
                let mut else_env = env.clone();
                self.lower_stmts(else_body, &mut else_env, builder, depth + 1)?;
                if let Some(join) = join_idx {
                    if !self.codegen_terminated {
                        builder.emit(
                            ScOp::Jump {
                                target: u32::try_from(join).map_err(|_| ())?,
                            },
                            Some(*span),
                        );
                    }
                }
                let _ = with_bool;

                builder.set_current(then_idx);
                self.codegen_terminated = false;
                let mut then_env = env.clone();
                self.lower_stmts(then_body, &mut then_env, builder, depth + 1)?;
                if let Some(join) = join_idx {
                    if !self.codegen_terminated {
                        builder.emit(
                            ScOp::Jump {
                                target: u32::try_from(join).map_err(|_| ())?,
                            },
                            Some(*span),
                        );
                    }
                    builder.set_current(join);
                    self.codegen_terminated = false;
                } else {
                    self.codegen_terminated = true;
                }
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
        builder.emit(ScOp::Const { index }, span);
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
                let param_index = self
                    .codegen_param_names
                    .as_ref()
                    .and_then(|names| names.get(&slot_name).copied());
                if let Some(index) = param_index {
                    if index >= MAX_LOCAL_SLOTS {
                        self.reject(
                            DiagnosticCode::K301,
                            format!("runtime parameter `{name}` exceeds local slot limit"),
                            span,
                        );
                        return Err(());
                    }
                    builder.emit(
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
                    KsirUnaryOp::Not => builder.emit(ScOp::NotBool, span),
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
                    builder.emit(sc_op, span);
                    Ok(())
                }
            },
            KsirExpr::Hash(inner, _, _) => {
                self.emit_expr(inner, env, builder, depth + 1)?;
                builder.emit(ScOp::HashSha256, span);
                Ok(())
            }
            KsirExpr::CapCall { index, arg, .. } => {
                self.emit_expr(arg, env, builder, depth + 1)?;
                builder.emit(ScOp::CapCall { index: *index }, span);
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
                builder.emit(ScOp::StructPack { type_index }, span);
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
                builder.emit(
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
                builder.emit(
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
                builder.emit(ScOp::EnumCase { type_index }, span);
                // EnumCase leaves [enum, u64]; select the u64 without stack
                // permutation by packing and projecting.
                builder.emit(ScOp::TuplePack { count: 2 }, span);
                builder.emit(ScOp::TupleGet { index: 1 }, span);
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
                builder.emit(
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
                builder.emit(
                    ScOp::TuplePack {
                        count: u32::try_from(items.len()).map_err(|_| ())?,
                    },
                    span,
                );
                Ok(())
            }
            KsirExpr::TupleGet(inner, index, _, _) => {
                self.emit_expr(inner, env, builder, depth + 1)?;
                builder.emit(ScOp::TupleGet { index: *index }, span);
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
                builder.emit(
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
                builder.emit(ScOp::ArrayGet { elem_type_index }, span);
                Ok(())
            }
            KsirExpr::ArraySet(array, index, value, _, _) => {
                let elem_type_index = self.array_elem_alias(array.ty(), span)?;
                self.emit_expr(array, env, builder, depth + 1)?;
                self.emit_expr(index, env, builder, depth + 1)?;
                self.emit_expr(value, env, builder, depth + 1)?;
                builder.emit(ScOp::ArraySet { elem_type_index }, span);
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
        let mut input_with_bool = builder.base_stack.clone();
        input_with_bool.push(ScType::Bool);
        self.emit_expr(lhs, env, builder, depth + 1)?;
        builder.emit(ScOp::Dup, span);
        let fallthrough = builder.new_block(input_with_bool.clone());
        let rhs_block = builder.new_block(input_with_bool.clone());
        let join = builder.new_block(input_with_bool);
        builder.emit(
            ScOp::BranchIf {
                target: u32::try_from(rhs_block).map_err(|_| ())?,
            },
            span,
        );

        // `false` lhs path (fallthrough).
        builder.set_current(fallthrough);
        builder.emit(ScOp::Pop, span);
        if op == KsirBinaryOp::And {
            self.emit_const(ScValue::Bool(false), builder, Some(rhs.span()))?;
        } else {
            self.emit_expr(rhs, env, builder, depth + 1)?;
        }
        builder.emit(
            ScOp::Jump {
                target: u32::try_from(join).map_err(|_| ())?,
            },
            Some(rhs.span()),
        );

        // `true` lhs path (branch target).
        builder.set_current(rhs_block);
        builder.emit(ScOp::Pop, span);
        if op == KsirBinaryOp::Or {
            self.emit_const(ScValue::Bool(true), builder, Some(rhs.span()))?;
        } else {
            self.emit_expr(rhs, env, builder, depth + 1)?;
        }
        builder.emit(
            ScOp::Jump {
                target: u32::try_from(join).map_err(|_| ())?,
            },
            Some(rhs.span()),
        );
        builder.set_current(join);
        Ok(())
    }

    /// `ScOp` has no call instruction; inline pure KSIR calls by substituting
    /// arguments into the callee's single-return body.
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
        let mut callee_env: BTreeMap<String, KsirExpr> = BTreeMap::new();
        for (param, arg) in callee.params.iter().zip(args.iter()) {
            let resolved = self.resolve_vars(arg, env, 0)?;
            callee_env.insert(param.name.clone(), resolved);
        }
        let mut let_bindings: Vec<(String, KsirExpr)> = Vec::new();
        for stmt in &callee.body {
            match stmt {
                KsirStmt::Let { name, value, .. } => {
                    let_bindings.push((name.clone(), value.clone()))
                }
                KsirStmt::Return {
                    value: Some(value), ..
                } => {
                    for (local, expr) in &let_bindings {
                        callee_env.insert(local.clone(), expr.clone());
                    }
                    return self.emit_expr(value, &callee_env, builder, depth + 1);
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
                if let Some(definition) = env.get(name) {
                    self.resolve_vars(definition, env, depth + 1)?
                } else {
                    E::Var(name.clone(), ty.clone(), *span)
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
        })
    }
}
